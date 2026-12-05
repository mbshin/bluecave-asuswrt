/*
 * WireGuard client (outbound VPN) for bluecave-ng (RTCONFIG_WIREGUARD).
 * Router mode only. One tunnel, interface wgc1. Configure it in the web UI
 * (VPN -> WireGuard Client, Advanced_WireGuardClient.asp: fields or an
 * imported provider .conf) or with nvram, then `service restart_wgc`.
 *
 *   wgc1_enable   1 to run the client (default 0)
 *   wgc1_priv     [Interface] PrivateKey
 *   wgc1_addr     [Interface] Address: one IPv4 address with prefix (a.b.c.d/32),
 *                 optionally one IPv6 address ("10.64.0.2/32, fd00::2/128")
 *   wgc1_dns      [Interface] DNS, IPv4/IPv6 addresses (the first IPv4 one is used)
 *   wgc1_mtu      [Interface] MTU (1280-1500, default 1420)
 *   wgc1_ppub     [Peer] PublicKey
 *   wgc1_psk      [Peer] PresharedKey (optional)
 *   wgc1_ep_addr  [Peer] Endpoint host name or address
 *   wgc1_ep_port  [Peer] Endpoint port
 *   wgc1_aips     [Peer] AllowedIPs, comma separated (default 0.0.0.0/0)
 *   wgc1_alive    [Peer] PersistentKeepalive seconds (0 = off, default 25)
 *   wgc1_nat      1 to masquerade LAN clients behind the tunnel address
 *   wgc1_rt       0: the whole LAN uses the tunnel, 1: only wgc1_rt_list
 *   wgc1_rt_list  "<name>a.b.c.d" or "<name>a.b.c.d/nn" entries, optionally
 *                 with the device's MAC: "<name>a.b.c.d>aa:bb:cc:dd:ee:ff"
 *   wgc1_kill     1: the LAN (wgc1_rt 0) or the listed devices (wgc1_rt 1)
 *                 get no WAN access while the tunnel is down
 *   wgc1_dnsmode  1: redirect DNS (port 53) of those clients to the tunnel DNS
 *   wgc1_ipv6     IPv6 of those clients when the tunnel can't carry it:
 *                 0 blocked (default), 1 allowed via the WAN (not with the
 *                 kill switch, which always blocks it)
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
 *
 * Port forwards: connections that come in from anywhere but the LAN and the
 * tunnel (port forwards, DMZ, UPnP, VPN servers) get connmark 0x1000000 in
 * mangle PREROUTING (chain WGC1_MARK); their packets from the LAN get it as
 * fwmark, and `ip rule` 10050 sends them to the main table, so the replies
 * leave where the connection came in. The kill switch lets them pass
 * (conntrack reply direction).
 *
 * IPv6: the kernel has no IPv6 NAT, so the tunnel carries the clients' IPv6
 * only when it is routed: NAT off and IPv6 networks in AllowedIPs (a site
 * to site tunnel whose peer routes the LAN prefix back). Then ip -6 table
 * 151 holds those networks via wgc1 and a copy of the other main table
 * routes (LAN, WAN, local), and `ip -6 rule` 10051 sends the
 * LAN (iif) or the listed devices (fwmark 0x2000000, set by MAC in mangle
 * WGC1_MARK) there. Otherwise the clients' IPv6 is rejected in ip6tables
 * WGC1 (FORWARD) unless wgc1_ipv6 is 1 and the kill switch is off. Listed
 * devices are matched by MAC: the entry's own, else the DHCP manual
 * assignments, leases and the ARP table. With the DNS redirect, their DNS
 * queries to the router over IPv6 are rejected too (ip6tables WGC1_IN), so
 * they fall back to IPv4, which is redirected.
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
#define WGC_MARKC	"WGC1_MARK"
#define WGC_IN6		"WGC1_IN"
#define WGC_PREF_PF	"10050"
#define WGC_MARK_PF	"0x1000000/0x1000000"
#define WGC_MARK_DEV6	"0x2000000/0x2000000"
#define WGC_MAX_SRC	32
#define WGC_MAX_AIPS	32
#define WGC_MAX_MAC	64
#define WGC_DLEN	48	/* a route destination, IPv6 included */
#ifndef WGC_LEASES
#define WGC_LEASES	"/var/lib/misc/dnsmasq.leases"
#endif
#ifndef WGC_ARP
#define WGC_ARP		"/proc/net/arp"
#endif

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

/* "v6addr" or "v6addr/n": prefix 128 when absent */
static int wgc_parse_cidr6(const char *s, struct in6_addr *a, int *bits)
{
	char buf[48], *slash;
	size_t n = strlen(s);
	int b = 128;

	if (n == 0 || n >= sizeof(buf) || !strchr(s, ':'))
		return 0;
	memcpy(buf, s, n + 1);
	if ((slash = strchr(buf, '/')) != NULL) {
		*slash++ = '\0';
		if (!wgc_digits(slash, 3) || (b = atoi(slash)) > 128)
			return 0;
	}
	if (inet_pton(AF_INET6, buf, a) != 1)
		return 0;
	*bits = b;
	return 1;
}

static int wgc_valid_cidr6(const char *s)
{
	struct in6_addr a;
	int bits;

	return wgc_parse_cidr6(s, &a, &bits);
}

/* the network as `ip -6 route` prints it: "default", "addr" or "addr/n" */
static void wgc_fmt_net6(char *out, size_t len, struct in6_addr a, int bits)
{
	char s[INET6_ADDRSTRLEN];
	int i, keep;

	for (i = 0; i < 16; i++) {
		keep = bits - 8 * i;
		if (keep <= 0)
			a.s6_addr[i] = 0;
		else if (keep < 8)
			a.s6_addr[i] &= (unsigned char) (0xff << (8 - keep));
	}
	if (!inet_ntop(AF_INET6, &a, s, sizeof(s)))
		*s = '\0';
	if (bits == 0)
		strlcpy(out, "default", len);
	else if (bits == 128)
		strlcpy(out, s, len);
	else
		snprintf(out, len, "%s/%d", s, bits);
}

/* wgc1_addr: exactly one IPv4 address with a prefix of 1-32 bits and at
 * most one IPv6 address (/128 when it has no prefix); 0 when valid */
static int wgc_parse_addrs(const char *list, char *a4, size_t l4, char *a6, size_t l6)
{
	char buf[128], *tok, *save;
	struct in6_addr a;
	unsigned int ip;
	int bits, n4 = 0, n6 = 0;

	*a4 = *a6 = '\0';
	if (strlen(list) >= sizeof(buf))
		return -1;
	strcpy(buf, list);
	for (tok = strtok_r(buf, ", \t", &save); tok; tok = strtok_r(NULL, ", \t", &save)) {
		if (wgc_parse_cidr4(tok, &ip, &bits)) {
			if (n4++ || bits < 1)
				return -1;
			strlcpy(a4, tok, l4);
		} else if (wgc_parse_cidr6(tok, &a, &bits)) {
			if (n6++ || bits < 1)
				return -1;
			snprintf(a6, l6, strchr(tok, '/') ? "%s" : "%s/128", tok);
		} else
			return -1;
	}
	return n4 == 1 ? 0 : -1;
}

/* "aa:bb:cc:dd:ee:ff", unicast, not all zero */
static int wgc_valid_mac(const char *m)
{
	int i;

	if (!m || strlen(m) != 17)
		return 0;
	for (i = 0; i < 17; i++)
		if (i % 3 == 2 ? m[i] != ':' : !isxdigit((unsigned char) m[i]))
			return 0;
	if (strtol(m, NULL, 16) & 1)
		return 0;
	return strcmp(m, "00:00:00:00:00:00") != 0;
}

/* adds a valid MAC (lower case) unless it is listed already */
static int wgc_add_mac(char macs[][18], int n, int max, const char *mac)
{
	char m[18];
	int i;

	if (n >= max || !wgc_valid_mac(mac))
		return n;
	for (i = 0; i < 17; i++)
		m[i] = tolower((unsigned char) mac[i]);
	m[17] = '\0';
	for (i = 0; i < n; i++)
		if (!strcmp(macs[i], m))
			return n;
	strcpy(macs[n], m);
	return n + 1;
}

/* MACs of the IPv4 addresses inside net/bits, from a file of whitespace
 * separated columns: the ARP table (ip 0, mac 3) or dnsmasq leases (2, 1) */
static int wgc_macs_file(const char *path, int ipcol, int maccol, unsigned int net, int bits,
	char macs[][18], int n, int max)
{
	char line[256], *tok, *save, *ip, *mac;
	unsigned int a;
	int b, col;
	FILE *fp;

	if ((fp = fopen(path, "r")) == NULL)
		return n;
	while (fgets(line, sizeof(line), fp)) {
		ip = mac = NULL;
		for (col = 0, tok = strtok_r(line, " \t\r\n", &save); tok; tok = strtok_r(NULL, " \t\r\n", &save), col++) {
			if (col == ipcol)
				ip = tok;
			if (col == maccol)
				mac = tok;
		}
		if (ip && mac && wgc_parse_cidr4(ip, &a, &b) && b == 32 && (a & wgc_mask(bits)) == net)
			n = wgc_add_mac(macs, n, max, mac);
	}
	fclose(fp);
	return n;
}

/* the MACs of the listed devices: an entry's own ("<name>ip>mac"), else
 * every MAC that the DHCP manual assignments ("<mac>ip>..."), the leases or
 * the ARP table have for an address in the entry's network. *missing
 * counts the entries without any. */
static int wgc_dev_macs(const char *list, const char *statics, const char *leases, const char *arp,
	char macs[][18], int max, int *missing)
{
	char buf[2048], sbuf[3072], *next, *ent, *ip, *mac, *snext, *sent, *smac, *sip;
	unsigned int a, sa;
	int bits, sbits, n = 0, before;

	*missing = 0;
	if (strlen(list) >= sizeof(buf))
		return 0;
	strcpy(buf, list);
	next = buf;
	while ((ent = strsep(&next, "<")) != NULL) {
		if (!*ent)
			continue;
		strsep(&ent, ">");	/* name */
		ip = strsep(&ent, ">");
		mac = strsep(&ent, ">");
		if (!ip || !wgc_parse_cidr4(ip, &a, &bits) || bits < 8)
			continue;
		a &= wgc_mask(bits);
		before = n;
		if (mac && *mac) {
			n = wgc_add_mac(macs, n, max, mac);
			if (wgc_valid_mac(mac))
				continue;
		}
		if (strlen(statics) < sizeof(sbuf)) {
			strcpy(sbuf, statics);
			snext = sbuf;
			while ((sent = strsep(&snext, "<")) != NULL) {
				smac = strsep(&sent, ">");
				sip = strsep(&sent, ">");
				if (smac && sip && wgc_parse_cidr4(sip, &sa, &sbits) && sbits == 32 &&
				    (sa & wgc_mask(bits)) == a)
					n = wgc_add_mac(macs, n, max, smac);
			}
		}
		n = wgc_macs_file(leases, 2, 1, a, bits, macs, n, max);
		n = wgc_macs_file(arp, 0, 3, a, bits, macs, n, max);
		if (n == before)
			(*missing)++;
	}
	return n;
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

/* IPv6 sources: the whole LAN (*whole, one source without a MAC) or the
 * MACs of the listed devices */
static int wgc_sources6(char macs[][18], int max, int *whole, int log)
{
	int missing = 0, n;

	*whole = nvram_get_int("wgc1_rt") != 1;
	if (*whole) {
		*macs[0] = '\0';
		return 1;
	}
	n = wgc_dev_macs(nvram_safe_get("wgc1_rt_list"), nvram_safe_get("dhcp_staticlist"), WGC_LEASES, WGC_ARP,
		macs, max, &missing);
	if (log && missing)
		logmessage("WireGuard", "client: no MAC address known for %d listed device(s), their IPv6 is not covered;"
			" add the MAC to the list", missing);
	return n;
}

/* the IPv6 AllowedIPs as route destinations */
static int wgc_aips6_dsts(char dst[][WGC_DLEN], int max)
{
	char buf[1024], *tok, *save;
	struct in6_addr a;
	int bits, n = 0;

	strlcpy(buf, nvram_safe_get("wgc1_aips"), sizeof(buf));
	for (tok = strtok_r(buf, ", \t", &save); tok && n < max; tok = strtok_r(NULL, ", \t", &save))
		if (wgc_parse_cidr6(tok, &a, &bits))
			wgc_fmt_net6(dst[n++], WGC_DLEN, a, bits);
	return n;
}

/* the tunnel carries the clients' IPv6: no IPv6 NAT in this kernel, so only
 * when routed (NAT off) and AllowedIPs has IPv6 networks */
static int wgc_route6(void)
{
	char dst[1][WGC_DLEN];

	return nvram_get_int("wgc1_nat") != 1 && wgc_aips6_dsts(dst, 1) > 0;
}

/* checks every setting start_wgc() uses; logs the first problem */
static int wgc_config_ok(void)
{
	char dns[16], a4[24], a6[52];
	const char *alive = nvram_safe_get("wgc1_alive");
	const char *psk = nvram_safe_get("wgc1_psk");
	const char *why = NULL;

	if (!wgc_valid_key(nvram_safe_get("wgc1_priv")))
		why = "private key";
	else if (wgc_parse_addrs(nvram_safe_get("wgc1_addr"), a4, sizeof(a4), a6, sizeof(a6)) != 0)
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

static int wgc_is_flag2(const char *tok)
{
	/* "<key> <value>" pairs `ip -6 route` prints but doesn't take back
	 * (expires) or the kernel fills in (error of throw/unreachable) */
	return !strcmp(tok, "expires") || !strcmp(tok, "error") || !strcmp(tok, "pref");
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
static int wgc_read_routes(int v6, const char *table, char lines[][WGC_RLEN], int max)
{
	char cmd[64], line[256], *tok, *save;
	size_t ofs;
	int n = 0;
	FILE *fp;

	snprintf(cmd, sizeof(cmd), "ip %sroute show table %s", v6 ? "-6 " : "", table);
	if ((fp = popen(cmd, "r")) == NULL)
		return 0;
	while (fgets(line, sizeof(line), fp)) {
		if (isspace((unsigned char) line[0]) || n >= max)
			continue;	/* multipath nexthop lines */
		ofs = 0;
		lines[n][0] = '\0';
		for (tok = strtok_r(line, " \t\r\n", &save); tok; tok = strtok_r(NULL, " \t\r\n", &save)) {
			if (wgc_is_flag2(tok)) {
				strtok_r(NULL, " \t\r\n", &save);
				continue;
			}
			if (!wgc_is_flag(tok) && ofs < WGC_RLEN)
				ofs += snprintf(lines[n] + ofs, WGC_RLEN - ofs, "%s%s", ofs ? " " : "", tok);
		}
		if (ofs > 0 && ofs < WGC_RLEN)
			n++;
	}
	pclose(fp);
	return n;
}

/* destination of a route line: "default", "a.b.c.d", "a.b.c.d/n" or IPv6 */
static void wgc_route_dst(const char *line, char *dst, size_t len)
{
	char buf[WGC_RLEN], *tok, *save;

	strlcpy(buf, line, sizeof(buf));
	tok = strtok_r(buf, " ", &save);
	if (tok && wgc_is_type(tok))
		tok = strtok_r(NULL, " ", &save);
	strlcpy(dst, tok ? tok : "", len);
}

/* `ip [-6] route <cmd> table 151 <line>` */
static void wgc_route_cmd(int v6, const char *cmd, const char *line)
{
	char buf[WGC_RLEN], *argv[40], *tok, *save;
	int n = 0;

	strlcpy(buf, line, sizeof(buf));
	argv[n++] = "ip";
	if (v6)
		argv[n++] = "-6";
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

/* the IPv4 AllowedIPs as route destinations */
static int wgc_aips_dsts(char dst[][WGC_DLEN], int max)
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
		wgc_fmt_net(dst[n++], WGC_DLEN, ip, bits);
	}
	return n;
}

static int wgc_in_(const char *s, const char *list, size_t stride, int n)
{
	int i;

	for (i = 0; i < n; i++)
		if (!strcmp(s, list + i * stride))
			return 1;
	return 0;
}
#define wgc_in(s, list, n)	wgc_in_(s, (const char *) (list), sizeof((list)[0]), n)

/* Table 151 = the main table, with the AllowedIPs via wgc1 on top. Updated
 * in place (replace, then drop what main lost), so the tunnel clients never
 * see an empty table. stop_wgc() flushes it. */
static void wgc_sync_table(void)
{
	static char mainr[WGC_MAX_ROUTES][WGC_RLEN], cur[WGC_MAX_ROUTES][WGC_RLEN];
	static char maind[WGC_MAX_ROUTES][WGC_DLEN];
	char aips[WGC_MAX_AIPS][WGC_DLEN], dst[WGC_DLEN];
	int i, nmain, ncur, naips = wgc_aips_dsts(aips, WGC_MAX_AIPS);

	nmain = wgc_read_routes(0, "main", mainr, WGC_MAX_ROUTES);
	for (i = 0; i < nmain; i++) {
		wgc_route_dst(mainr[i], maind[i], sizeof(maind[i]));
		if (strstr(mainr[i], " dev " WGC_IF) || wgc_in(maind[i], aips, naips))
			continue;	/* the tunnel route wins */
		wgc_route_cmd(0, "replace", mainr[i]);
	}
	for (i = 0; i < naips; i++)
		eval("ip", "route", "replace", aips[i], "dev", WGC_IF, "table", WGC_TABLE);

	ncur = wgc_read_routes(0, WGC_TABLE, cur, WGC_MAX_ROUTES);
	for (i = 0; i < ncur; i++) {
		wgc_route_dst(cur[i], dst, sizeof(dst));
		if (strstr(cur[i], " dev " WGC_IF) ? wgc_in(dst, aips, naips) : wgc_in(dst, maind, nmain))
			continue;
		wgc_route_cmd(0, "del", cur[i]);
	}
}

/* the route line has "dev <dev>" */
static int wgc_has_dev(const char *line, const char *dev)
{
	const char *p = line;
	size_t n = strlen(dev);

	while ((p = strstr(p, " dev ")) != NULL) {
		p += 5;
		if (!strncmp(p, dev, n) && (p[n] == ' ' || p[n] == '\0'))
			return 1;
	}
	return 0;
}

/* IPv6 table 151: the IPv6 AllowedIPs via wgc1 and a copy of the main
 * table's other routes but its default and link-local ones, so the LAN,
 * the WAN subnet and other local networks stay where they are, and what no
 * route matches falls through to the next rule, main (split tunnel).
 * Kernel 3.10 has no IPv6 `throw` that falls through, hence the copy. The
 * routes are compared as whole lines; stale ones go before new ones are
 * added, as `ip -6 route replace` of 3.10 only adds. */
static void wgc_sync_table6(void)
{
	static char mainr[WGC_MAX_ROUTES][WGC_RLEN], want[WGC_MAX_ROUTES][WGC_RLEN], cur[WGC_MAX_ROUTES][WGC_RLEN];
	char aips[WGC_MAX_AIPS][WGC_DLEN], have[WGC_MAX_AIPS][WGC_DLEN], dst[WGC_DLEN];
	char *lan_if = nvram_safe_get("lan_ifname");
	int i, j, nmain, nwant = 0, ncur, nhave = 0, naips = wgc_aips6_dsts(aips, WGC_MAX_AIPS);

	nmain = wgc_read_routes(1, "main", mainr, WGC_MAX_ROUTES);
	for (i = 0; i < nmain; i++) {
		wgc_route_dst(mainr[i], dst, sizeof(dst));
		if (!strcmp(dst, "default") || !strncmp(dst, "fe80:", 5) || !strncmp(dst, "ff00:", 5) ||
		    wgc_has_dev(mainr[i], WGC_IF))
			continue;
		if (wgc_in(dst, aips, naips)) {
			/* the tunnel wins, but not over the LAN prefix itself */
			if (!wgc_has_dev(mainr[i], lan_if))
				continue;
			for (j = 0; j < naips; j++)
				if (!strcmp(aips[j], dst))
					*aips[j] = '\0';
		}
		strlcpy(want[nwant++], mainr[i], WGC_RLEN);
	}

	ncur = wgc_read_routes(1, WGC_TABLE, cur, WGC_MAX_ROUTES);
	for (i = 0; i < ncur; i++) {
		wgc_route_dst(cur[i], dst, sizeof(dst));
		if (wgc_has_dev(cur[i], WGC_IF) ? wgc_in(dst, aips, naips) && !wgc_in(dst, have, nhave) : wgc_in(cur[i], want, nwant)) {
			if (wgc_has_dev(cur[i], WGC_IF) && nhave < WGC_MAX_AIPS)
				strlcpy(have[nhave++], dst, WGC_DLEN);
			continue;
		}
		wgc_route_cmd(1, "del", cur[i]);
	}
	for (i = 0; i < nwant; i++)
		if (!wgc_in(want[i], cur, ncur))
			wgc_route_cmd(1, "add", want[i]);
	for (i = 0; i < naips; i++)
		if (*aips[i] && !wgc_in(aips[i], have, nhave))
			eval("ip", "-6", "route", "add", aips[i], "dev", WGC_IF, "table", WGC_TABLE);
}

static void wgc_del_rules_at(int v6, const char *pref)
{
	int i;

	for (i = 0; i < 2 * WGC_MAX_SRC; i++)
		if (_eval((char *[]) { "ip", v6 ? "-6" : "-4", "rule", "del", "pref", (char *) pref, NULL },
			  ">/dev/null", 0, NULL) != 0)
			break;
}

static void wgc_del_rules(void)
{
	wgc_del_rules_at(0, WGC_PREF);
	wgc_del_rules_at(0, WGC_PREF_PF);
	wgc_del_rules_at(1, WGC_PREF);
	wgc_del_rules_at(1, WGC_PREF_PF);
}

/* a single `ip rule` at pref: kept when it is there once and its line
 * has key1 and key2, else all rules at pref are replaced by `add` (none
 * when add is NULL) */
static void wgc_sync_rule(int v6, const char *pref, const char *key1, const char *key2, char *const add[])
{
	char line[256];
	size_t plen = strlen(pref);
	int n = 0, match = 0;
	FILE *fp;

	if ((fp = popen(v6 ? "ip -6 rule show" : "ip -4 rule show", "r")) != NULL) {
		while (fgets(line, sizeof(line), fp)) {
			if (strncmp(line, pref, plen) != 0 || line[plen] != ':')
				continue;
			n++;
			if (key1 && strstr(line, key1) && (!key2 || strstr(line, key2)))
				match++;
		}
		pclose(fp);
	}
	if (add && n == 1 && match == 1)
		return;
	if (n)
		wgc_del_rules_at(v6, pref);
	if (add)
		_eval(add, NULL, 0, NULL);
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

	/* replies of connections from outside (port forwards): main table */
	wgc_sync_rule(0, WGC_PREF_PF, "fwmark " WGC_MARK_PF, "lookup main",
		(char *[]) { "ip", "-4", "rule", "add", "fwmark", WGC_MARK_PF, "lookup", "main", "pref", WGC_PREF_PF, NULL });
	eval("ip", "route", "flush", "cache");
}

/* IPv6 rules: the LAN (iif) or the marked devices to table 151, the port
 * forward replies to main; none when the tunnel doesn't carry IPv6 */
static void wgc_sync_rules6(int route6)
{
	char *lan_if = nvram_safe_get("lan_ifname"), key[IFNAMSIZ + 8];
	int whole = nvram_get_int("wgc1_rt") != 1;

	snprintf(key, sizeof(key), "iif %s ", lan_if);
	if (!route6) {
		wgc_sync_rule(1, WGC_PREF, NULL, NULL, NULL);
		wgc_sync_rule(1, WGC_PREF_PF, NULL, NULL, NULL);
		return;
	}
	if (whole)
		wgc_sync_rule(1, WGC_PREF, key, "lookup " WGC_TABLE,
			(char *[]) { "ip", "-6", "rule", "add", "iif", lan_if, "lookup", WGC_TABLE, "pref", WGC_PREF, NULL });
	else
		wgc_sync_rule(1, WGC_PREF, "fwmark " WGC_MARK_DEV6, "lookup " WGC_TABLE,
			(char *[]) { "ip", "-6", "rule", "add", "fwmark", WGC_MARK_DEV6, "lookup", WGC_TABLE, "pref", WGC_PREF, NULL });
	wgc_sync_rule(1, WGC_PREF_PF, "fwmark " WGC_MARK_PF, "lookup main",
		(char *[]) { "ip", "-6", "rule", "add", "fwmark", WGC_MARK_PF, "lookup", "main", "pref", WGC_PREF_PF, NULL });
	eval("ip", "-6", "route", "flush", "cache");
}

static int wgc_running(void)
{
	return wgc_enabled() && d_exists(WGC_SYSDIR) && nvram_get_int("wgc1_state") == 1;
}

/* main table changed (WAN up, add_multi_routes() flushed all rules, server
 * routes): copy it again and put the rules back */
void wgc_refresh(void)
{
	int route6;

	if (!wgc_running())
		return;
	route6 = wgc_route6();
	wgc_sync_table();
	wgc_sync_rules();
	if (route6)
		wgc_sync_table6();
	else
		_eval((char *[]) { "ip", "-6", "route", "flush", "table", WGC_TABLE, NULL }, ">/dev/null", 0, NULL);
	wgc_sync_rules6(route6);
}

/* ---- firewall ---- */

static int wgc_xt(int v6, const char *table, char *const spec[])
{
	char *argv[32];
	int i, n = 0;

	argv[n++] = v6 ? "ip6tables" : "iptables";
	argv[n++] = "-t";
	argv[n++] = (char *) table;
	for (i = 0; spec[i] && n < 31; i++)
		argv[n++] = spec[i];
	argv[n] = NULL;
	return _eval(argv, ">/dev/null", 0, NULL);
}
static int wgc_ipt(const char *table, char *const spec[])
{
	return wgc_xt(0, table, spec);
}

static int wgc_ipt6(const char *table, char *const spec[])
{
	return wgc_xt(1, table, spec);
}

/* -A <chain> -i <lan> [-m mac --mac-source <mac>] <rest> */
static int wgc_xt_src(int v6, const char *table, char *chain, char *lan_if, char *mac, char *const rest[])
{
	char *argv[32];
	int i, n = 0;

	argv[n++] = "-A";
	argv[n++] = chain;
	argv[n++] = "-i";
	argv[n++] = lan_if;
	if (mac && *mac) {
		argv[n++] = "-m";
		argv[n++] = "mac";
		argv[n++] = "--mac-source";
		argv[n++] = mac;
	}
	for (i = 0; rest[i] && n < 31; i++)
		argv[n++] = rest[i];
	argv[n] = NULL;
	return wgc_xt(v6, table, argv);
}

/* empty user chain, jumped to from the top of its parent */
static void wgc_chain(int v6, const char *table, char *chain, char *parent)
{
	int i;

	wgc_xt(v6, table, (char *[]) { "-N", chain, NULL });
	wgc_xt(v6, table, (char *[]) { "-F", chain, NULL });
	for (i = 0; i < 8 && wgc_xt(v6, table, (char *[]) { "-D", parent, "-j", chain, NULL }) == 0; i++)
		;
	wgc_xt(v6, table, (char *[]) { "-I", parent, "1", "-j", chain, NULL });
}

static void wgc_unchain(int v6, const char *table, char *chain, char *parent)
{
	int i;

	for (i = 0; i < 8 && wgc_xt(v6, table, (char *[]) { "-D", parent, "-j", chain, NULL }) == 0; i++)
		;
	wgc_xt(v6, table, (char *[]) { "-F", chain, NULL });
	wgc_xt(v6, table, (char *[]) { "-X", chain, NULL });
}

static int wgc_kill(void)
{
	return wgc_enabled() && nvram_get_int("wgc1_kill") == 1 && is_router_mode();
}

/* connmark for connections from outside, fwmark for all their packets:
 * from the LAN for `ip rule` 10050, from outside for the reverse path
 * check (src_valid_mark), which would else see table 151 for the LAN */
static void wgc_mark_rules(int v6, char *lan_if)
{
	wgc_xt(v6, "mangle", (char *[]) { "-A", WGC_MARKC, "-i", lan_if, "-m", "connmark", "--mark", WGC_MARK_PF,
		"-j", "MARK", "--set-xmark", WGC_MARK_PF, NULL });
	wgc_xt(v6, "mangle", (char *[]) { "-A", WGC_MARKC, "-i", lan_if, "-j", "RETURN", NULL });
	wgc_xt(v6, "mangle", (char *[]) { "-A", WGC_MARKC, "-i", WGC_IF, "-j", "RETURN", NULL });
	wgc_xt(v6, "mangle", (char *[]) { "-A", WGC_MARKC, "-m", "conntrack", "--ctstate", "NEW",
		"-j", "CONNMARK", "--set-xmark", WGC_MARK_PF, NULL });
	wgc_xt(v6, "mangle", (char *[]) { "-A", WGC_MARKC, "-m", "connmark", "--mark", WGC_MARK_PF,
		"-j", "MARK", "--set-xmark", WGC_MARK_PF, NULL });
}

/* mangle PREROUTING chain WGC1_MARK, both families (see the top). QoS
 * replaces the mangle table, so add_iQosRules() and del_iQosRules() call
 * this again. Nothing to do unless the tunnel is up; stop_wgc() removes it. */
void wgc_mangle(void)
{
	char macs[WGC_MAX_MAC][18], *lan_if = nvram_safe_get("lan_ifname");
	int i, n, whole;

	if (!wgc_running())
		return;
	wgc_chain(0, "mangle", WGC_MARKC, "PREROUTING");
	wgc_mark_rules(0, lan_if);
	if (!wgc_route6()) {
		wgc_unchain(1, "mangle", WGC_MARKC, "PREROUTING");
		return;
	}
	wgc_chain(1, "mangle", WGC_MARKC, "PREROUTING");
	n = wgc_sources6(macs, WGC_MAX_MAC, &whole, 0);
	/* the device marks first: the chain RETURNs for the LAN */
	for (i = 0; !whole && i < n; i++)
		wgc_xt_src(1, "mangle", WGC_MARKC, lan_if, macs[i],
			(char *[]) { "-j", "MARK", "--set-xmark", WGC_MARK_DEV6, NULL });
	wgc_mark_rules(1, lan_if);
}

/* ip6tables: WGC1 (FORWARD) passes the clients' IPv6 into a routed tunnel
 * and rejects it towards anything but the LAN and the tunnel unless it may
 * use the WAN; WGC1_IN (INPUT) rejects their DNS to the router while their
 * DNS is redirected. Replies of connections from outside always pass. */
static void wgc_firewall6(int up, int kill)
{
	char macs[WGC_MAX_MAC][18], dns[16], *lan_if = nvram_safe_get("lan_ifname");
	int route6 = up && wgc_route6();
	int block = !route6 && !(nvram_get_int("wgc1_ipv6") == 1 && !kill);
	int i, n, whole;

	n = wgc_sources6(macs, WGC_MAX_MAC, &whole, 0);

	if (route6 || block || kill) {
		wgc_chain(1, "filter", WGC_FWD, "FORWARD");
		if (route6) {
			wgc_ipt6("filter", (char *[]) { "-A", WGC_FWD, "-o", WGC_IF, "-p", "tcp", "-m", "tcp",
				"--tcp-flags", "SYN,RST", "SYN", "-j", "TCPMSS", "--clamp-mss-to-pmtu", NULL });
			for (i = 0; i < n; i++)
				wgc_xt_src(1, "filter", WGC_FWD, lan_if, macs[i], (char *[]) { "-o", WGC_IF, "-j", "ACCEPT", NULL });
		}
		if (block || kill) {
			wgc_ipt6("filter", (char *[]) { "-A", WGC_FWD, "-m", "conntrack", "--ctdir", "REPLY", "-j", "RETURN", NULL });
			wgc_ipt6("filter", (char *[]) { "-A", WGC_FWD, "-o", lan_if, "-j", "RETURN", NULL });
			for (i = 0; i < n; i++)
				if (wgc_xt_src(1, "filter", WGC_FWD, lan_if, macs[i],
					(char *[]) { "-j", "REJECT", "--reject-with", "icmp6-adm-prohibited", NULL }) != 0)
					wgc_xt_src(1, "filter", WGC_FWD, lan_if, macs[i], (char *[]) { "-j", "DROP", NULL });
		}
	} else
		wgc_unchain(1, "filter", WGC_FWD, "FORWARD");

	if (up && nvram_get_int("wgc1_dnsmode") == 1 &&
	    wgc_dns4(nvram_safe_get("wgc1_dns"), dns, sizeof(dns)) == 0 && *dns) {
		wgc_chain(1, "filter", WGC_IN6, "INPUT");
		for (i = 0; i < n; i++) {
			wgc_xt_src(1, "filter", WGC_IN6, lan_if, macs[i], (char *[]) { "-p", "udp", "--dport", "53",
				"-j", "REJECT", "--reject-with", "icmp6-adm-prohibited", NULL });
			wgc_xt_src(1, "filter", WGC_IN6, lan_if, macs[i], (char *[]) { "-p", "tcp", "--dport", "53",
				"-j", "REJECT", "--reject-with", "tcp-reset", NULL });
		}
	} else
		wgc_unchain(1, "filter", WGC_IN6, "INPUT");
}

/* the WAN interface, and the physical one under PPPoE/PPTP/L2TP */
static int wgc_wans(char wan[2][IFNAMSIZ + 1])
{
	char name[64];
	int nwan = 0, unit = wan_primary_ifunit();

	strlcpy(wan[nwan], get_wan_ifname(unit), sizeof(wan[0]));
	if (*wan[nwan])
		nwan++;
	snprintf(name, sizeof(name), "wan%d_ifname", unit);
	strlcpy(wan[nwan], nvram_safe_get(name), sizeof(wan[0]));
	if (*wan[nwan] && (nwan == 0 || strcmp(wan[0], wan[nwan])))
		nwan++;
	return nwan;
}

/* the reverse path check (rp_filter) on the WAN uses the fwmark */
static void wgc_src_valid_mark(const char *val)
{
	char wan[2][IFNAMSIZ + 1], path[96];
	int i, nwan = wgc_wans(wan);

	for (i = 0; i < nwan; i++) {
		snprintf(path, sizeof(path), "/proc/sys/net/ipv4/conf/%s/src_valid_mark", wan[i]);
		if (f_exists(path))
			f_write_string(path, val, 0, 0);
	}
}

/* Rebuilds the client's chains from nvram. Called from start_firewall()
 * and start_nat_rules() (which replace the tables) and by start/stop. */
void wgc_firewall(void)
{
	char src[WGC_MAX_SRC][24], wan[2][IFNAMSIZ + 1], dns[16];
	char *lan_if = nvram_safe_get("lan_ifname");
	int up = wgc_running();
	int kill = wgc_kill();
	int i, j, n, nwan;

	/* off: nothing to do, the callers rebuilt the tables without our chains */
	if (!up && !kill)
		return;

	n = wgc_sources(src, WGC_MAX_SRC);
	nwan = wgc_wans(wan);

	wgc_chain(0, "filter", WGC_FWD, "FORWARD");
	if (up)
		wgc_ipt("filter", (char *[]) { "-A", WGC_FWD, "-o", WGC_IF, "-p", "tcp", "-m", "tcp",
			"--tcp-flags", "SYN,RST", "SYN", "-j", "TCPMSS", "--clamp-mss-to-pmtu", NULL });
	if (kill) {
		/* replies of port forwards & co. leave via the WAN */
		wgc_ipt("filter", (char *[]) { "-A", WGC_FWD, "-m", "conntrack", "--ctdir", "REPLY", "-j", "RETURN", NULL });
		for (i = 0; i < n; i++)
			for (j = 0; j < nwan; j++)
				wgc_ipt("filter", (char *[]) { "-A", WGC_FWD, "-i", lan_if, "-s", src[i], "-o", wan[j],
					"-j", "REJECT", "--reject-with", "icmp-net-prohibited", NULL });
	}

	if (up && nvram_get_int("wgc1_nat") == 1) {
		wgc_chain(0, "nat", WGC_NAT, "POSTROUTING");
		wgc_ipt("nat", (char *[]) { "-A", WGC_NAT, "-o", WGC_IF, "-j", "MASQUERADE", NULL });
	} else
		wgc_unchain(0, "nat", WGC_NAT, "POSTROUTING");

	if (up && nvram_get_int("wgc1_dnsmode") == 1 &&
	    wgc_dns4(nvram_safe_get("wgc1_dns"), dns, sizeof(dns)) == 0 && *dns) {
		wgc_chain(0, "nat", WGC_DNS, "PREROUTING");
		for (i = 0; i < n; i++) {
			wgc_ipt("nat", (char *[]) { "-A", WGC_DNS, "-i", lan_if, "-s", src[i], "-p", "udp", "--dport", "53",
				"-j", "DNAT", "--to-destination", dns, NULL });
			wgc_ipt("nat", (char *[]) { "-A", WGC_DNS, "-i", lan_if, "-s", src[i], "-p", "tcp", "--dport", "53",
				"-j", "DNAT", "--to-destination", dns, NULL });
		}
	} else
		wgc_unchain(0, "nat", WGC_DNS, "PREROUTING");

	wgc_firewall6(up, kill);

	if (up) {
		wgc_mangle();
		/* start_firewall() sets rp_filter 1 everywhere; replies come back
		 * on wgc1 for LAN addresses, so check loosely here */
		f_write_string("/proc/sys/net/ipv4/conf/" WGC_IF "/rp_filter", "2", 0, 0);
		wgc_src_valid_mark("1");
		wgc_refresh();
	}
}

/* ---- service ---- */

void stop_wgc(void)
{
	int was_up = d_exists(WGC_SYSDIR);

	wgc_del_rules();
	eval("ip", "route", "flush", "table", WGC_TABLE);
	_eval((char *[]) { "ip", "-6", "route", "flush", "table", WGC_TABLE, NULL }, ">/dev/null", 0, NULL);
	if (was_up)
		eval("ip", "link", "del", WGC_IF);
	unlink(WGC_CONF);
	nvram_set("wgc1_state", "0");
	wgc_unchain(0, "nat", WGC_NAT, "POSTROUTING");
	wgc_unchain(0, "nat", WGC_DNS, "PREROUTING");
	wgc_unchain(0, "mangle", WGC_MARKC, "PREROUTING");
	wgc_unchain(1, "mangle", WGC_MARKC, "PREROUTING");
	wgc_unchain(1, "filter", WGC_IN6, "INPUT");
	if (was_up)
		wgc_src_valid_mark("0");
	/* the kill switch stays while the client is enabled */
	if (wgc_kill())
		wgc_firewall();
	else {
		wgc_unchain(0, "filter", WGC_FWD, "FORWARD");
		wgc_unchain(1, "filter", WGC_FWD, "FORWARD");
	}
}

void start_wgc(void)
{
	char mtu[8], a4[24], a6[52], macs[WGC_MAX_MAC][18];
	int whole;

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
	wgc_parse_addrs(nvram_safe_get("wgc1_addr"), a4, sizeof(a4), a6, sizeof(a6));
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
	eval("ip", "addr", "add", a4, "dev", WGC_IF);
	if (*a6 && eval("ip", "-6", "addr", "add", a6, "dev", WGC_IF, "nodad") != 0)
		logmessage("WireGuard", "client: can't add the IPv6 address %s (IPv6 disabled?)", a6);
	if (eval("ip", "link", "set", "dev", WGC_IF, "mtu", mtu, "up") != 0) {
		logmessage("WireGuard", "client: can't bring " WGC_IF " up");
		eval("ip", "link", "del", WGC_IF);
		return;
	}
	nvram_set("wgc1_state", "1");
	wgc_firewall();		/* also builds table 151 and the rules */

	logmessage("WireGuard", "client up: %s%s%s, peer %s:%s, %s", a4, *a6 ? ", " : "", a6,
		nvram_safe_get("wgc1_ep_addr"), nvram_safe_get("wgc1_ep_port"),
		nvram_get_int("wgc1_rt") == 1 ? "listed devices" : "whole LAN");
	wgc_sources6(macs, WGC_MAX_MAC, &whole, 1);
	if (wgc_route6())
		logmessage("WireGuard", "client: IPv6 of the tunneled devices goes through the tunnel (routed, no NAT)");
	else if (nvram_get_int("wgc1_ipv6") == 1 && !wgc_kill())
		logmessage("WireGuard", "client: IPv6 of the tunneled devices uses the WAN (not the tunnel)");
	else
		logmessage("WireGuard", "client: IPv6 of the tunneled devices is blocked (%s)",
			nvram_get_int("wgc1_nat") == 1 ? "no IPv6 NAT in this kernel" : "no IPv6 in AllowedIPs");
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
