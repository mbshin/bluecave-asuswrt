/*
 * WireGuard client (outbound VPN) for bluecave-ng (RTCONFIG_WIREGUARD).
 * Router mode only. One tunnel, interface wgc1. Configure it in the web UI
 * (VPN -> WireGuard Client, Advanced_WireGuardClient.asp: fields or an
 * imported provider .conf) or with nvram, then `service restart_wgc`.
 *
 *   wgc1_enable   1 to run the client (default 0)
 *   wgc1_priv     [Interface] PrivateKey
 *   wgc1_addr     [Interface] Address, one IPv4 address with prefix (a.b.c.d/32)
 *   wgc1_dns      [Interface] DNS, IPv4 addresses (the first one is used)
 *   wgc1_mtu      [Interface] MTU (1280-1500, default 1420)
 *   wgc1_ppub     [Peer] PublicKey
 *   wgc1_psk      [Peer] PresharedKey (optional)
 *   wgc1_ep_addr  [Peer] Endpoint host name or address
 *   wgc1_ep_port  [Peer] Endpoint port
 *   wgc1_aips     [Peer] AllowedIPs, comma separated (default 0.0.0.0/0)
 *   wgc1_alive    [Peer] PersistentKeepalive seconds (0 = off, default 25)
 *   wgc1_nat      1 to masquerade LAN clients behind the tunnel address
 *   wgc1_rt       0: the whole LAN uses the tunnel, 1: only wgc1_rt_list
 *   wgc1_rt_list  "<name>a.b.c.d" or "<name>a.b.c.d/nn" entries
 *   wgc1_kill     1: the LAN (wgc1_rt 0) or the listed devices (wgc1_rt 1)
 *                 get no WAN access while the tunnel is down
 *   wgc1_dnsmode  1: redirect DNS (port 53) of those clients to the tunnel DNS
 *   wgc1_state    0 off, 1 up, 2 error (not saved)
 *
 * Routing: table 151 gets a copy of the main table, then the AllowedIPs
 * routes via wgc1 (0.0.0.0/0 replaces the default route). `ip rule` entries
 * at priority 10051 send the LAN subnet or the listed devices to table 151.
 * The router's own traffic, the encrypted tunnel included, keeps using the
 * main table and the WAN. Kernel 3.10 has no suppress_prefixlength, hence
 * the copy; it is refreshed on WAN up (add_multi_routes), firewall restart
 * and server start.
 *
 * Firewall: chain WGC1 (filter FORWARD) holds the kill switch and MSS
 * clamping, WGC1_NAT (nat POSTROUTING) the masquerade, WGC1_DNS (nat
 * PREROUTING) the DNS redirect. They are rebuilt from nvram on every call,
 * so changed settings never leave stale rules behind.
 */

#include <stdio.h>
#include <ctype.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <arpa/inet.h>
#include <sys/stat.h>

#include "rc.h"
#include <shared.h>
#include <shutils.h>

#define WGC_IF		"wgc1"
#define WGC_SYSDIR	"/sys/class/net/" WGC_IF
#define WGC_TABLE	"151"
#define WGC_PREF	"10051"
#define WGC_CONF	"/tmp/wgc1.conf"
#define WGC_FWD		"WGC1"
#define WGC_NAT		"WGC1_NAT"
#define WGC_DNS		"WGC1_DNS"
#define WGC_MAX_SRC	32
#define WGC_MAX_AIPS	32

/* ---- validation: pure functions, unit-tested on the host ---- */

static int wgc_valid_key(const char *k)
{
	int i;

	if (!k || strlen(k) != 44 || k[43] != '=')
		return 0;
	for (i = 0; i < 43; i++)
		if (!isalnum((unsigned char) k[i]) && k[i] != '+' && k[i] != '/')
			return 0;
	/* 32 bytes: the last base64 digit carries 4 zero bits */
	return strchr("AEIMQUYcgkosw048", k[42]) != NULL;
}

static int wgc_digits(const char *s, size_t maxlen)
{
	size_t n = strlen(s), i;

	if (n == 0 || n > maxlen)
		return 0;
	for (i = 0; i < n; i++)
		if (!isdigit((unsigned char) s[i]))
			return 0;
	return 1;
}

/* "a.b.c.d" or "a.b.c.d/n": address in host order, prefix 32 when absent */
static int wgc_parse_cidr4(const char *s, unsigned int *ip, int *bits)
{
	char buf[24], *slash;
	struct in_addr a;
	int b = 32;
	size_t n = strlen(s);

	if (n == 0 || n >= sizeof(buf))
		return 0;
	memcpy(buf, s, n + 1);
	if ((slash = strchr(buf, '/')) != NULL) {
		*slash++ = '\0';
		if (!wgc_digits(slash, 2))
			return 0;
		b = atoi(slash);
		if (b > 32)
			return 0;
	}
	/* dotted quad only; inet_pton rejects "1", "1.2", hex and leading zeros */
	if (inet_pton(AF_INET, buf, &a) != 1)
		return 0;
	*ip = ntohl(a.s_addr);
	*bits = b;
	return 1;
}

static unsigned int wgc_mask(int bits)
{
	return bits <= 0 ? 0 : 0xffffffffU << (32 - bits);
}

static int wgc_valid_cidr6(const char *s)
{
	char buf[48], *slash;
	struct in6_addr a;
	size_t n = strlen(s);

	if (n == 0 || n >= sizeof(buf) || !strchr(s, ':'))
		return 0;
	memcpy(buf, s, n + 1);
	if ((slash = strchr(buf, '/')) != NULL) {
		*slash++ = '\0';
		if (!wgc_digits(slash, 3) || atoi(slash) > 128)
			return 0;
	}
	return inet_pton(AF_INET6, buf, &a) == 1;
}

/* host name (letters, digits, '-', '.'), IPv4 or bare IPv6 address */
static int wgc_valid_host(const char *h)
{
	struct in6_addr a6;
	size_t n = strlen(h), i;

	if (n == 0 || n > 253)
		return 0;
	if (strchr(h, ':'))
		return inet_pton(AF_INET6, h, &a6) == 1;
	if (h[0] == '-' || h[0] == '.' || h[n - 1] == '-' || h[n - 1] == '.' || strstr(h, ".."))
		return 0;
	for (i = 0; i < n; i++)
		if (!isalnum((unsigned char) h[i]) && h[i] != '-' && h[i] != '.')
			return 0;
	return 1;
}

static int wgc_valid_port(const char *p)
{
	return wgc_digits(p, 5) && atoi(p) >= 1 && atoi(p) <= 65535;
}

/* comma/space separated IPv4/IPv6 networks; returns the count or -1 */
static int wgc_valid_aips(const char *list)
{
	char buf[1024], *tok, *save;
	unsigned int ip;
	int bits, n = 0;

	if (strlen(list) >= sizeof(buf))
		return -1;
	strcpy(buf, list);
	for (tok = strtok_r(buf, ", \t", &save); tok; tok = strtok_r(NULL, ", \t", &save)) {
		if (!wgc_parse_cidr4(tok, &ip, &bits) && !wgc_valid_cidr6(tok))
			return -1;
		if (++n > WGC_MAX_AIPS)
			return -1;
	}
	return n;
}

/* first IPv4 address of a DNS list; every entry must be an IPv4/IPv6 address */
static int wgc_dns4(const char *list, char *out, size_t len)
{
	char buf[128], *tok, *save;
	struct in_addr a;
	struct in6_addr a6;

	*out = '\0';
	if (strlen(list) >= sizeof(buf))
		return -1;
	strcpy(buf, list);
	for (tok = strtok_r(buf, ", \t", &save); tok; tok = strtok_r(NULL, ", \t", &save)) {
		if (inet_pton(AF_INET, tok, &a) == 1) {
			if (!*out)
				strlcpy(out, tok, len);
		} else if (inet_pton(AF_INET6, tok, &a6) != 1)
			return -1;
	}
	return 0;
}

/* "<name>src<name>src": the valid source networks, at most max */
static int wgc_parse_devlist(const char *list, char src[][24], int max)
{
	char buf[2048], *next, *ent, *ip;
	unsigned int a;
	int bits, n = 0;

	if (strlen(list) >= sizeof(buf))
		return 0;
	strcpy(buf, list);
	next = buf;
	while ((ent = strsep(&next, "<")) != NULL && n < max) {
		if (!*ent)
			continue;
		strsep(&ent, ">");	/* name */
		ip = strsep(&ent, ">");
		if (!ip || !wgc_parse_cidr4(ip, &a, &bits) || bits < 8)
			continue;
		a &= wgc_mask(bits);
		snprintf(src[n++], 24, "%u.%u.%u.%u/%d", a >> 24, (a >> 16) & 255, (a >> 8) & 255, a & 255, bits);
	}
	return n;
}

/* ---- nvram ---- */

static int wgc_enabled(void)
{
	return nvram_get_int("wgc1_enable") == 1;
}

static int wgc_mtu(void)
{
	int mtu = nvram_get_int("wgc1_mtu");
	return (mtu >= 1280 && mtu <= 1500) ? mtu : 1420;
}

static int wgc_lan(unsigned int *net, int *bits)
{
	struct in_addr ip, mask;
	unsigned int m;
	int b = 0;

	if (inet_pton(AF_INET, nvram_safe_get("lan_ipaddr"), &ip) != 1 ||
	    inet_pton(AF_INET, nvram_safe_get("lan_netmask"), &mask) != 1)
		return 0;
	for (m = ntohl(mask.s_addr); m & 0x80000000U; m <<= 1)
		b++;
	*bits = b;
	*net = ntohl(ip.s_addr) & wgc_mask(b);
	return b > 0;
}

/* the LAN subnet or the listed devices */
static int wgc_sources(char src[][24], int max)
{
	unsigned int net;
	int bits;

	if (nvram_get_int("wgc1_rt") == 1)
		return wgc_parse_devlist(nvram_safe_get("wgc1_rt_list"), src, max);
	if (!wgc_lan(&net, &bits) || max < 1)
		return 0;
	snprintf(src[0], 24, "%u.%u.%u.%u/%d", net >> 24, (net >> 16) & 255, (net >> 8) & 255, net & 255, bits);
	return 1;
}

/* checks every setting start_wgc() uses; logs the first problem */
static int wgc_config_ok(void)
{
	unsigned int ip;
	int bits;
	char dns[16];
	const char *alive = nvram_safe_get("wgc1_alive");
	const char *psk = nvram_safe_get("wgc1_psk");
	const char *why = NULL;

	if (!wgc_valid_key(nvram_safe_get("wgc1_priv")))
		why = "private key";
	else if (!wgc_parse_cidr4(nvram_safe_get("wgc1_addr"), &ip, &bits) || bits < 1)
		why = "address";
	else if (!wgc_valid_key(nvram_safe_get("wgc1_ppub")))
		why = "peer public key";
	else if (*psk && !wgc_valid_key(psk))
		why = "preshared key";
	else if (!wgc_valid_host(nvram_safe_get("wgc1_ep_addr")))
		why = "endpoint address";
	else if (!wgc_valid_port(nvram_safe_get("wgc1_ep_port")))
		why = "endpoint port";
	else if (wgc_valid_aips(nvram_safe_get("wgc1_aips")) < 1)
		why = "allowed IPs";
	else if (*alive && !(wgc_digits(alive, 5) && atoi(alive) <= 65535))
		why = "keepalive";
	else if (wgc_dns4(nvram_safe_get("wgc1_dns"), dns, sizeof(dns)) != 0)
		why = "DNS";
	if (why)
		logmessage("WireGuard", "client: invalid %s, not started", why);
	return why == NULL;
}

/* ---- tunnel ---- */

static int wgc_write_conf(void)
{
	const char *psk = nvram_safe_get("wgc1_psk");
	const char *ep = nvram_safe_get("wgc1_ep_addr");
	const char *alive = nvram_safe_get("wgc1_alive");
	FILE *fp;

	umask(077);
	fp = fopen(WGC_CONF, "w");
	umask(022);
	if (!fp)
		return -1;
	fprintf(fp, "[Interface]\nPrivateKey = %s\n\n[Peer]\nPublicKey = %s\n",
		nvram_safe_get("wgc1_priv"), nvram_safe_get("wgc1_ppub"));
	if (*psk)
		fprintf(fp, "PresharedKey = %s\n", psk);
	fprintf(fp, strchr(ep, ':') ? "Endpoint = [%s]:%s\n" : "Endpoint = %s:%s\n", ep, nvram_safe_get("wgc1_ep_port"));
	fprintf(fp, "AllowedIPs = %s\n", nvram_safe_get("wgc1_aips"));
	if (*alive && atoi(alive) > 0)
		fprintf(fp, "PersistentKeepalive = %d\n", atoi(alive));
	fclose(fp);
	return 0;
}

static int wgc_setconf(void)
{
	int ret;

	if (wgc_write_conf() != 0)
		return -1;
	/* wg retries a failing name lookup; don't block rc for long */
	setenv("WG_ENDPOINT_RESOLUTION_RETRIES", "5", 1);
	ret = eval("wg", "setconf", WGC_IF, WGC_CONF);
	unsetenv("WG_ENDPOINT_RESOLUTION_RETRIES");
	unlink(WGC_CONF);
	return ret;
}

#define WGC_MAX_ROUTES	64
#define WGC_RLEN	160

static int wgc_is_flag(const char *tok)
{
	/* status flags `ip route` prints but doesn't take */
	return !strcmp(tok, "linkdown") || !strcmp(tok, "dead") || !strcmp(tok, "notify") ||
	       !strcmp(tok, "offload") || !strcmp(tok, "pervasive");
}

static int wgc_is_type(const char *tok)
{
	static const char *types[] = { "unicast", "local", "broadcast", "multicast", "throw",
		"unreachable", "prohibit", "blackhole", "nat", "anycast", NULL };
	int i;

	for (i = 0; types[i]; i++)
		if (!strcmp(tok, types[i]))
			return 1;
	return 0;
}

/* the routes of a table, one normalized line each (single spaces, no flags) */
static int wgc_read_routes(const char *table, char lines[][WGC_RLEN], int max)
{
	char cmd[64], line[256], *tok, *save;
	size_t ofs;
	int n = 0;
	FILE *fp;

	snprintf(cmd, sizeof(cmd), "ip route show table %s", table);
	if ((fp = popen(cmd, "r")) == NULL)
		return 0;
	while (fgets(line, sizeof(line), fp)) {
		if (isspace((unsigned char) line[0]) || n >= max)
			continue;	/* multipath nexthop lines */
		ofs = 0;
		lines[n][0] = '\0';
		for (tok = strtok_r(line, " \t\r\n", &save); tok; tok = strtok_r(NULL, " \t\r\n", &save))
			if (!wgc_is_flag(tok) && ofs < WGC_RLEN)
				ofs += snprintf(lines[n] + ofs, WGC_RLEN - ofs, "%s%s", ofs ? " " : "", tok);
		if (ofs > 0 && ofs < WGC_RLEN)
			n++;
	}
	pclose(fp);
	return n;
}

/* destination of a route line: "default", "a.b.c.d" or "a.b.c.d/n" */
static void wgc_route_dst(const char *line, char *dst, size_t len)
{
	char buf[WGC_RLEN], *tok, *save;

	strlcpy(buf, line, sizeof(buf));
	tok = strtok_r(buf, " ", &save);
	if (tok && wgc_is_type(tok))
		tok = strtok_r(NULL, " ", &save);
	strlcpy(dst, tok ? tok : "", len);
}

/* `ip route <cmd> table 151 <line>` */
static void wgc_route_cmd(const char *cmd, const char *line)
{
	char buf[WGC_RLEN], *argv[40], *tok, *save;
	int n = 0;

	strlcpy(buf, line, sizeof(buf));
	argv[n++] = "ip";
	argv[n++] = "route";
	argv[n++] = (char *) cmd;
	argv[n++] = "table";
	argv[n++] = WGC_TABLE;
	for (tok = strtok_r(buf, " ", &save); tok && n < 39; tok = strtok_r(NULL, " ", &save))
		argv[n++] = tok;
	argv[n] = NULL;
	_eval(argv, ">/dev/null", 0, NULL);
}

static void wgc_fmt_net(char *out, size_t len, unsigned int ip, int bits)
{
	if (bits == 0)
		strlcpy(out, "default", len);
	else if (bits == 32)
		snprintf(out, len, "%u.%u.%u.%u", ip >> 24, (ip >> 16) & 255, (ip >> 8) & 255, ip & 255);
	else
		snprintf(out, len, "%u.%u.%u.%u/%d", ip >> 24, (ip >> 16) & 255, (ip >> 8) & 255, ip & 255, bits);
}

/* the IPv4 AllowedIPs as route destinations; IPv6 ones are left to wg */
static int wgc_aips_dsts(char dst[][24], int max)
{
	char buf[1024], *tok, *save;
	unsigned int ip, lan_net = 0;
	int bits, lan_bits = 0, have_lan = wgc_lan(&lan_net, &lan_bits), n = 0;

	strlcpy(buf, nvram_safe_get("wgc1_aips"), sizeof(buf));
	for (tok = strtok_r(buf, ", \t", &save); tok && n < max; tok = strtok_r(NULL, ", \t", &save)) {
		if (!wgc_parse_cidr4(tok, &ip, &bits))
			continue;
		ip &= wgc_mask(bits);
		/* the LAN itself, or a part of it, must stay on the LAN */
		if (have_lan && bits >= lan_bits && (ip & wgc_mask(lan_bits)) == lan_net)
			continue;
		wgc_fmt_net(dst[n++], 24, ip, bits);
	}
	return n;
}

static int wgc_in(const char *s, char list[][24], int n)
{
	int i;

	for (i = 0; i < n; i++)
		if (!strcmp(s, list[i]))
			return 1;
	return 0;
}

/* Table 151 = the main table, with the AllowedIPs via wgc1 on top. Updated
 * in place (replace, then drop what main lost), so the tunnel clients never
 * see an empty table. stop_wgc() flushes it. */
static void wgc_sync_table(void)
{
	static char mainr[WGC_MAX_ROUTES][WGC_RLEN], cur[WGC_MAX_ROUTES][WGC_RLEN];
	static char maind[WGC_MAX_ROUTES][24];
	char aips[WGC_MAX_AIPS][24], dst[24];
	int i, nmain, ncur, naips = wgc_aips_dsts(aips, WGC_MAX_AIPS);

	nmain = wgc_read_routes("main", mainr, WGC_MAX_ROUTES);
	for (i = 0; i < nmain; i++) {
		wgc_route_dst(mainr[i], maind[i], sizeof(maind[i]));
		if (strstr(mainr[i], " dev " WGC_IF) || wgc_in(maind[i], aips, naips))
			continue;	/* the tunnel route wins */
		wgc_route_cmd("replace", mainr[i]);
	}
	for (i = 0; i < naips; i++)
		eval("ip", "route", "replace", aips[i], "dev", WGC_IF, "table", WGC_TABLE);

	ncur = wgc_read_routes(WGC_TABLE, cur, WGC_MAX_ROUTES);
	for (i = 0; i < ncur; i++) {
		wgc_route_dst(cur[i], dst, sizeof(dst));
		if (strstr(cur[i], " dev " WGC_IF) ? wgc_in(dst, aips, naips) : wgc_in(dst, maind, nmain))
			continue;
		wgc_route_cmd("del", cur[i]);
	}
}

static void wgc_del_rules(void)
{
	int i;

	for (i = 0; i < 2 * WGC_MAX_SRC; i++)
		if (_eval((char *[]) { "ip", "rule", "del", "pref", WGC_PREF, NULL }, ">/dev/null", 0, NULL) != 0)
			break;
}

/* `ip rule` entries for the sources, in place: add the missing ones,
 * delete the extra ones and duplicates */
static void wgc_sync_rules(void)
{
	char want[WGC_MAX_SRC][24], have[2 * WGC_MAX_SRC][24], line[256], *tok, *save, *p;
	int i, nwant = wgc_sources(want, WGC_MAX_SRC), nhave = 0;
	size_t plen = strlen(WGC_PREF ":");
	FILE *fp;

	for (i = 0; i < nwant; i++)	/* `ip rule` prints hosts without /32 */
		if ((p = strstr(want[i], "/32")) != NULL && p[3] == '\0')
			*p = '\0';
	if ((fp = popen("ip rule show", "r")) != NULL) {
		while (fgets(line, sizeof(line), fp)) {
			if (strncmp(line, WGC_PREF ":", plen) != 0)
				continue;
			tok = strtok_r(line + plen, " \t\r\n", &save);
			if (tok && !strcmp(tok, "from") && (tok = strtok_r(NULL, " \t\r\n", &save)) != NULL &&
			    nhave < 2 * WGC_MAX_SRC)
				strlcpy(have[nhave++], tok, sizeof(have[0]));
		}
		pclose(fp);
	}
	for (i = 0; i < nhave; i++)
		if (!wgc_in(have[i], want, nwant) || wgc_in(have[i], have, i))
			eval("ip", "rule", "del", "pref", WGC_PREF, "from", have[i], "table", WGC_TABLE);
	for (i = 0; i < nwant; i++)
		if (!wgc_in(want[i], have, nhave))
			eval("ip", "rule", "add", "from", want[i], "table", WGC_TABLE, "pref", WGC_PREF);
	eval("ip", "route", "flush", "cache");
}

static int wgc_running(void)
{
	return wgc_enabled() && d_exists(WGC_SYSDIR) && nvram_get_int("wgc1_state") == 1;
}

/* main table changed (WAN up, add_multi_routes() flushed all rules, server
 * routes): copy it again and put the rules back */
void wgc_refresh(void)
{
	if (!wgc_running())
		return;
	wgc_sync_table();
	wgc_sync_rules();
}

/* ---- firewall ---- */

static int wgc_ipt(const char *table, char *const spec[])
{
	char *argv[32];
	int i, n = 0;

	argv[n++] = "iptables";
	argv[n++] = "-t";
	argv[n++] = (char *) table;
	for (i = 0; spec[i] && n < 31; i++)
		argv[n++] = spec[i];
	argv[n] = NULL;
	return _eval(argv, ">/dev/null", 0, NULL);
}

/* empty user chain, jumped to from the top of its parent */
static void wgc_chain(const char *table, char *chain, char *parent)
{
	int i;

	wgc_ipt(table, (char *[]) { "-N", chain, NULL });
	wgc_ipt(table, (char *[]) { "-F", chain, NULL });
	for (i = 0; i < 8 && wgc_ipt(table, (char *[]) { "-D", parent, "-j", chain, NULL }) == 0; i++)
		;
	wgc_ipt(table, (char *[]) { "-I", parent, "1", "-j", chain, NULL });
}

static void wgc_unchain(const char *table, char *chain, char *parent)
{
	int i;

	for (i = 0; i < 8 && wgc_ipt(table, (char *[]) { "-D", parent, "-j", chain, NULL }) == 0; i++)
		;
	wgc_ipt(table, (char *[]) { "-F", chain, NULL });
	wgc_ipt(table, (char *[]) { "-X", chain, NULL });
}

static int wgc_kill(void)
{
	return wgc_enabled() && nvram_get_int("wgc1_kill") == 1 && is_router_mode();
}

/* Rebuilds the client's chains from nvram. Called from start_firewall()
 * and start_nat_rules() (which replace the tables) and by start/stop. */
void wgc_firewall(void)
{
	char src[WGC_MAX_SRC][24], wan[2][IFNAMSIZ + 1], dns[16], name[64];
	char *lan_if = nvram_safe_get("lan_ifname");
	int up = wgc_running();
	int kill = wgc_kill();
	int i, j, n, nwan = 0, unit = wan_primary_ifunit();

	/* off: nothing to do, the callers rebuilt the tables without our chains */
	if (!up && !kill)
		return;

	n = wgc_sources(src, WGC_MAX_SRC);

	/* the WAN interface, and the physical one under PPPoE/PPTP/L2TP */
	strlcpy(wan[nwan], get_wan_ifname(unit), sizeof(wan[0]));
	if (*wan[nwan])
		nwan++;
	snprintf(name, sizeof(name), "wan%d_ifname", unit);
	strlcpy(wan[nwan], nvram_safe_get(name), sizeof(wan[0]));
	if (*wan[nwan] && (nwan == 0 || strcmp(wan[0], wan[nwan])))
		nwan++;

	wgc_chain("filter", WGC_FWD, "FORWARD");
	if (kill)
		for (i = 0; i < n; i++)
			for (j = 0; j < nwan; j++)
				wgc_ipt("filter", (char *[]) { "-A", WGC_FWD, "-i", lan_if, "-s", src[i], "-o", wan[j],
					"-j", "REJECT", "--reject-with", "icmp-net-prohibited", NULL });
	if (up)
		wgc_ipt("filter", (char *[]) { "-A", WGC_FWD, "-o", WGC_IF, "-p", "tcp", "-m", "tcp",
			"--tcp-flags", "SYN,RST", "SYN", "-j", "TCPMSS", "--clamp-mss-to-pmtu", NULL });

	if (up && nvram_get_int("wgc1_nat") == 1) {
		wgc_chain("nat", WGC_NAT, "POSTROUTING");
		wgc_ipt("nat", (char *[]) { "-A", WGC_NAT, "-o", WGC_IF, "-j", "MASQUERADE", NULL });
	} else
		wgc_unchain("nat", WGC_NAT, "POSTROUTING");

	if (up && nvram_get_int("wgc1_dnsmode") == 1 &&
	    wgc_dns4(nvram_safe_get("wgc1_dns"), dns, sizeof(dns)) == 0 && *dns) {
		wgc_chain("nat", WGC_DNS, "PREROUTING");
		for (i = 0; i < n; i++) {
			wgc_ipt("nat", (char *[]) { "-A", WGC_DNS, "-i", lan_if, "-s", src[i], "-p", "udp", "--dport", "53",
				"-j", "DNAT", "--to-destination", dns, NULL });
			wgc_ipt("nat", (char *[]) { "-A", WGC_DNS, "-i", lan_if, "-s", src[i], "-p", "tcp", "--dport", "53",
				"-j", "DNAT", "--to-destination", dns, NULL });
		}
	} else
		wgc_unchain("nat", WGC_DNS, "PREROUTING");

	if (up) {
		/* start_firewall() sets rp_filter 1 everywhere; replies come back
		 * on wgc1 for LAN addresses, so check loosely here */
		f_write_string("/proc/sys/net/ipv4/conf/" WGC_IF "/rp_filter", "2", 0, 0);
		wgc_refresh();
	}
}

/* ---- service ---- */

void stop_wgc(void)
{
	wgc_del_rules();
	eval("ip", "route", "flush", "table", WGC_TABLE);
	if (d_exists(WGC_SYSDIR))
		eval("ip", "link", "del", WGC_IF);
	unlink(WGC_CONF);
	nvram_set("wgc1_state", "0");
	wgc_unchain("nat", WGC_NAT, "POSTROUTING");
	wgc_unchain("nat", WGC_DNS, "PREROUTING");
	/* the kill switch stays while the client is enabled */
	if (wgc_kill())
		wgc_firewall();
	else
		wgc_unchain("filter", WGC_FWD, "FORWARD");
}

void start_wgc(void)
{
	char mtu[8];

	/* disabled and never started (the default): touch nothing */
	if (!wgc_enabled() && !d_exists(WGC_SYSDIR))
		return;
	stop_wgc();
	if (!wgc_enabled())
		return;

	if (!is_router_mode()) {
		logmessage("WireGuard", "client: router mode only");
		return;
	}
	nvram_set("wgc1_state", "2");
	if (!wgc_config_ok())
		return;
	if (wireguard_load_module() != 0) {
		logmessage("WireGuard", "client: can't load wireguard.ko");
		return;
	}
	if (eval("ip", "link", "add", "dev", WGC_IF, "type", "wireguard") != 0) {
		logmessage("WireGuard", "client: can't create " WGC_IF);
		return;
	}
	if (wgc_setconf() != 0) {
		logmessage("WireGuard", "client: wg setconf failed (endpoint %s not resolved?)", nvram_safe_get("wgc1_ep_addr"));
		eval("ip", "link", "del", WGC_IF);
		return;
	}
	snprintf(mtu, sizeof(mtu), "%d", wgc_mtu());
	eval("ip", "addr", "add", nvram_safe_get("wgc1_addr"), "dev", WGC_IF);
	if (eval("ip", "link", "set", "dev", WGC_IF, "mtu", mtu, "up") != 0) {
		logmessage("WireGuard", "client: can't bring " WGC_IF " up");
		eval("ip", "link", "del", WGC_IF);
		return;
	}
	nvram_set("wgc1_state", "1");
	wgc_firewall();		/* also builds table 151 and the rules */

	logmessage("WireGuard", "client up: %s, peer %s:%s, %s", nvram_safe_get("wgc1_addr"),
		nvram_safe_get("wgc1_ep_addr"), nvram_safe_get("wgc1_ep_port"),
		nvram_get_int("wgc1_rt") == 1 ? "listed devices" : "whole LAN");
}

/* WAN (re)connected: start the tunnel, or re-resolve the endpoint of a
 * running one (add_multi_routes() already refreshed its routes) */
void wgc_wan_up(void)
{
	char ep[300];
	const char *host = nvram_safe_get("wgc1_ep_addr");

	if (!wgc_enabled() || !is_router_mode())
		return;
	if (!wgc_running() || !wgc_config_ok()) {
		start_wgc();
		return;
	}
	snprintf(ep, sizeof(ep), strchr(host, ':') ? "[%s]:%s" : "%s:%s", host, nvram_safe_get("wgc1_ep_port"));
	setenv("WG_ENDPOINT_RESOLUTION_RETRIES", "5", 1);
	eval("wg", "set", WGC_IF, "peer", nvram_safe_get("wgc1_ppub"), "endpoint", ep);
	unsetenv("WG_ENDPOINT_RESOLUTION_RETRIES");
	wgc_firewall();
}
