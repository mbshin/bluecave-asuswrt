/*
 * WireGuard server for bluecave-ng (RTCONFIG_WIREGUARD).
 *
 * Configure it in the web UI (VPN -> WireGuard, Advanced_WireGuard.asp) or
 * with nvram over SSH, then `service restart_wireguard`.
 *
 *   wgs_enable  1 to run the server (default 0)
 *   wgs_addr    server address and tunnel subnet, CIDR (default 10.6.0.1/24)
 *   wgs_port    UDP listen port (default 51820)
 *   wgs_priv    base64 private key; generated on first start when empty
 *   wgs_pub     public key (written by rc; give this to the peers)
 *   wgs_clients web UI clients, "<name>ip>pubkey>privkey" each. A client
 *               without a public key gets a key pair generated here; its
 *               private key stays in nvram so the page can show its config
 *   wgs_dns, wgs_endpoint  only used by the page for client configs
 *   wgs_state   1 while the server runs (not saved)
 *
 * More peers can go in /jffs/configs/wireguard/wg0.conf in `wg setconf` format
 * (only [Peer] sections are needed; it is applied with `wg addconf`):
 *
 *   [Peer]
 *   PublicKey = <peer public key>
 *   AllowedIPs = 10.6.0.2/32
 *
 * Every peer AllowedIPs network gets a route via wg0. The firewall accepts
 * the listen port on INPUT, forwards wg0 traffic both ways and masquerades
 * the tunnel subnet out of the WAN, so peers reach the LAN and the internet.
 * /jffs/scripts/firewall-start can add stricter rules.
 */

#include <stdio.h>
#include <ctype.h>
#include <arpa/inet.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <sys/stat.h>
#include <sys/utsname.h>

#include "rc.h"
#include <shared.h>
#include <shutils.h>

#define WG_IF		"wg0"
#define WG_KEYFILE	"/tmp/wg0.key"
#define WG_PEERS	"/jffs/configs/wireguard/wg0.conf"
#define WG_CLIENTS	"/tmp/wg0-clients.conf"
#define WG_CKEYFILE	"/tmp/wg0-client.key"

static int wg_enabled(void)
{
	return nvram_get_int("wgs_enable") == 1;
}

static int wg_port(void)
{
	int port = nvram_get_int("wgs_port");
	return (port > 0 && port < 65536) ? port : 51820;
}

static const char *wg_addr(void)
{
	const char *a = nvram_safe_get("wgs_addr");
	return *a ? a : "10.6.0.1/24";
}

int wireguard_load_module(void)
{
	struct utsname u;
	char path[128];

	if (d_exists("/sys/module/wireguard"))
		return 0;
	if (uname(&u) != 0)
		return -1;
	snprintf(path, sizeof(path), "/lib/modules/%s/kernel/drivers/net/wireguard.ko", u.release);
	return eval("insmod", path);
}

/* first line of a command's output, newline stripped */
static int wg_read_cmd(const char *cmd, char *buf, size_t len)
{
	FILE *fp = popen(cmd, "r");
	char *p;

	buf[0] = '\0';
	if (!fp)
		return -1;
	if (!fgets(buf, len, fp))
		buf[0] = '\0';
	pclose(fp);
	if ((p = strpbrk(buf, "\r\n")))
		*p = '\0';
	return buf[0] ? 0 : -1;
}

static int wg_ensure_keys(void)
{
	char key[64], pub[64], cmd[128];
	FILE *fp;

	if (!*nvram_safe_get("wgs_priv")) {
		if (wg_read_cmd("wg genkey", key, sizeof(key)) != 0) {
			logmessage("WireGuard", "can't generate a private key");
			return -1;
		}
		nvram_set("wgs_priv", key);
		nvram_commit();
	}

	umask(077);
	if (!(fp = fopen(WG_KEYFILE, "w"))) {
		umask(022);
		return -1;
	}
	fprintf(fp, "%s\n", nvram_safe_get("wgs_priv"));
	fclose(fp);
	umask(022);

	snprintf(cmd, sizeof(cmd), "wg pubkey < %s", WG_KEYFILE);
	if (wg_read_cmd(cmd, pub, sizeof(pub)) == 0 && strcmp(pub, nvram_safe_get("wgs_pub")) != 0)
		nvram_set("wgs_pub", pub);
	return 0;
}

static int wg_valid_key(const char *k)
{
	int i;

	if (strlen(k) != 44 || k[43] != '=')
		return 0;
	for (i = 0; i < 43; i++)
		if (!isalnum((unsigned char) k[i]) && k[i] != '+' && k[i] != '/')
			return 0;
	return 1;
}

static int wg_valid_ip(const char *ip)
{
	struct in_addr a;

	return inet_pton(AF_INET, ip, &a) == 1;
}

static int wg_genpair(char *priv, char *pub, size_t len)
{
	char cmd[64];
	FILE *fp;

	if (wg_read_cmd("wg genkey", priv, len) != 0 || !wg_valid_key(priv))
		return -1;
	umask(077);
	fp = fopen(WG_CKEYFILE, "w");
	umask(022);
	if (!fp)
		return -1;
	fprintf(fp, "%s\n", priv);
	fclose(fp);
	snprintf(cmd, sizeof(cmd), "wg pubkey < %s", WG_CKEYFILE);
	wg_read_cmd(cmd, pub, len);
	unlink(WG_CKEYFILE);
	return wg_valid_key(pub) ? 0 : -1;
}

/* wgs_clients -> WG_CLIENTS ([Peer] list), generating missing key pairs */
static void wg_sync_clients(void)
{
	char *list, *out, *next, *ent, *name, *ip, *pub, *priv, *p;
	char npriv[64], npub[64];
	size_t outlen, ofs = 0;
	int n = 0, changed = 0;
	FILE *fp;

	unlink(WG_CLIENTS);
	if (!(list = strdup(nvram_safe_get("wgs_clients"))))
		return;
	for (p = list; *p; p++)
		if (*p == '<')
			n++;
	outlen = strlen(list) + n * 96 + 1;
	if (!(out = calloc(1, outlen))) {
		free(list);
		return;
	}
	fp = fopen(WG_CLIENTS, "w");

	next = list;
	while ((ent = strsep(&next, "<")) != NULL) {
		if (!*ent)
			continue;
		name = strsep(&ent, ">");
		ip = strsep(&ent, ">");
		pub = strsep(&ent, ">");
		priv = strsep(&ent, ">");
		if (!ip)
			continue;
		if (!pub)
			pub = "";
		if (!priv)
			priv = "";
		if (!*pub && wg_genpair(npriv, npub, sizeof(npub)) == 0) {
			pub = npub;
			priv = npriv;
			changed = 1;
		}
		ofs += snprintf(out + ofs, outlen - ofs, "<%s>%s>%s>%s", name, ip, pub, priv);
		if (ofs >= outlen)
			ofs = outlen - 1;
		if (fp && wg_valid_key(pub) && wg_valid_ip(ip))
			fprintf(fp, "[Peer]\nPublicKey = %s\nAllowedIPs = %s/32\n\n", pub, ip);
		else if (*pub || *ip)
			logmessage("WireGuard", "client %s skipped (bad address or key)", name);
	}
	if (fp)
		fclose(fp);
	if (changed) {
		nvram_set("wgs_clients", out);
		nvram_commit();
	}
	memset(npriv, 0, sizeof(npriv));
	free(out);
	free(list);
}

/* route each peer's AllowedIPs via wg0 */
static void wg_add_peer_routes(void)
{
	FILE *fp = popen("wg show " WG_IF " allowed-ips", "r");
	char line[1024], *p, *tok, *save;

	if (!fp)
		return;
	while (fgets(line, sizeof(line), fp)) {
		if ((p = strpbrk(line, "\r\n")))
			*p = '\0';
		/* "<pubkey>\t<net> <net> ..." or "<pubkey>\t(none)" */
		if (!(p = strchr(line, '\t')))
			continue;
		for (tok = strtok_r(p + 1, " ", &save); tok; tok = strtok_r(NULL, " ", &save)) {
			if (!strchr(tok, '/') || strchr(tok, ':'))
				continue;	/* IPv4 only */
			if (!strcmp(strchr(tok, '/'), "/0"))
				continue;	/* never route the default route into the tunnel */
			eval("ip", "route", "replace", tok, "dev", WG_IF);
		}
	}
	pclose(fp);
}

/* delete then insert, so repeated calls don't stack duplicate rules */
static void wg_rule(const char *table, const char *chain, char *const spec[])
{
	char *argv[24];
	int i, n = 0;

	argv[n++] = "iptables";
	argv[n++] = "-t";
	argv[n++] = (char *) table;
	argv[n++] = "-D";
	argv[n++] = (char *) chain;
	for (i = 0; spec[i] && n < 22; i++)
		argv[n++] = spec[i];
	argv[n] = NULL;
	while (_eval(argv, ">/dev/null", 0, NULL) == 0)
		;
	argv[3] = "-I";
	_eval(argv, NULL, 0, NULL);
}

static void wg_unrule(const char *table, const char *chain, char *const spec[])
{
	char *argv[24];
	int i, n = 0;

	argv[n++] = "iptables";
	argv[n++] = "-t";
	argv[n++] = (char *) table;
	argv[n++] = "-D";
	argv[n++] = (char *) chain;
	for (i = 0; spec[i] && n < 22; i++)
		argv[n++] = spec[i];
	argv[n] = NULL;
	while (_eval(argv, ">/dev/null", 0, NULL) == 0)
		;
}

static void wg_firewall_rules(int add)
{
	char port[8], wan_if[IFNAMSIZ + 1];
	char *in[] = { "-p", "udp", "--dport", port, "-j", "ACCEPT", NULL };
	char *fwd_in[] = { "-i", WG_IF, "-j", "ACCEPT", NULL };
	char *fwd_out[] = { "-o", WG_IF, "-j", "ACCEPT", NULL };
	char *masq[] = { "-s", (char *) wg_addr(), "-o", wan_if, "-j", "MASQUERADE", NULL };
	void (*f)(const char *, const char *, char *const []) = add ? wg_rule : wg_unrule;

	snprintf(port, sizeof(port), "%d", wg_port());
	strlcpy(wan_if, get_wan_ifname(wan_primary_ifunit()), sizeof(wan_if));

	f("filter", "INPUT", in);
	f("filter", "FORWARD", fwd_in);
	f("filter", "FORWARD", fwd_out);
	if (*wan_if)
		f("nat", "POSTROUTING", masq);
}

/* called from start_firewall(), which rebuilds the tables */
void wireguard_firewall(void)
{
	if (wg_enabled() && d_exists("/sys/class/net/" WG_IF))
		wg_firewall_rules(1);
}

void stop_wireguard(void)
{
	wg_firewall_rules(0);
	if (d_exists("/sys/class/net/" WG_IF))
		eval("ip", "link", "del", WG_IF);
	unlink(WG_KEYFILE);
	unlink(WG_CLIENTS);
	nvram_set("wgs_state", "0");
}

void start_wireguard(void)
{
	char port[8];

	/* disabled and never started (the default, e.g. on AiMesh nodes): touch nothing */
	if (!wg_enabled() && !d_exists("/sys/class/net/" WG_IF))
		return;
	stop_wireguard();
	if (!wg_enabled())
		return;

	if (wireguard_load_module() != 0) {
		logmessage("WireGuard", "can't load wireguard.ko");
		return;
	}
	if (wg_ensure_keys() != 0) {
		logmessage("WireGuard", "no private key");
		return;
	}
	if (eval("ip", "link", "add", "dev", WG_IF, "type", "wireguard") != 0) {
		logmessage("WireGuard", "can't create " WG_IF);
		return;
	}

	snprintf(port, sizeof(port), "%d", wg_port());
	eval("wg", "set", WG_IF, "listen-port", port, "private-key", WG_KEYFILE);
	unlink(WG_KEYFILE);
	wg_sync_clients();
	if (f_exists(WG_CLIENTS))
		eval("wg", "addconf", WG_IF, WG_CLIENTS);
	if (f_exists(WG_PEERS))
		eval("wg", "addconf", WG_IF, WG_PEERS);

	eval("ip", "addr", "add", (char *) wg_addr(), "dev", WG_IF);
	eval("ip", "link", "set", "dev", WG_IF, "mtu", "1420", "up");
	wg_add_peer_routes();
	wg_firewall_rules(1);
	nvram_set("wgs_state", "1");
	wgc_refresh();	/* the client copies the main table, peer routes included */

	logmessage("WireGuard", "server up on %s, UDP port %s", wg_addr(), port);
}
