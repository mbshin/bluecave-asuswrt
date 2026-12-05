/*
 * Blue Cave NG: per-device traffic statistics (Tools -> Traffic).
 *
 * /sbin/trafficmon (rc applet) runs from cron every minute when
 * trafficmon_enable=1 (router mode only). Each run adds the bytes every LAN
 * client sent and received across the LAN bridge since the last run to
 * hourly, daily and monthly totals in TM_DB (RAM), which Tools -> Traffic
 * reads through the trafficmon_data() ej function.
 *
 * Counting. Lantiq PPA moves established flows off the CPU, either to the
 * PAE/MPE hardware or to the PPA software fast path. Those packets never
 * reach netfilter, so iptables (and conntrack) counters only see what is
 * forwarded by the CPU. PPA does not copy its counters back to conntrack.
 * So two sources are added up:
 *  - iptables: chains TM_CHAIN_UP/TM_CHAIN_DN, jumped to from FORWARD for
 *    packets leaving / entering lan_ifname, with one "-s ip -j RETURN"
 *    (resp. "-d ip") rule per client. They count the CPU path exactly.
 *  - PPA: "ppacmd getlansessions -a" (LAN entries = upload) and
 *    "ppacmd getwansessions -a" (WAN entries = download) list every routed
 *    session with its accelerated byte counter (hw mib; hardware and
 *    software fast path, both bypass netfilter). The growth of that
 *    counter since the previous run is added to the session's LAN client.
 * Bytes a session accelerated after the last run before it was deleted
 * are lost; conntrack keeps finished TCP sessions for about 2 minutes,
 * so at one run per minute that is rare.
 *
 * All counters are handled as deltas against the previous run; a counter
 * that went down (firewall restart, session re-added, ppacmd clearmib) is
 * taken as restarted from 0.
 *
 * This program is free software; you can redistribute it and/or
 * modify it under the terms of the GNU General Public License as
 * published by the Free Software Foundation; either version 2 of
 * the License, or (at your option) any later version.
 */

#ifndef TRAFFICMON_TEST
#include <rc.h>
#else
#include "trafficmon_test.h"
#endif
#include <stdio.h>
#include <stdlib.h>
#include <stdarg.h>
#include <string.h>
#include <ctype.h>
#include <fcntl.h>
#include <time.h>
#include <unistd.h>
#include <stdint.h>
#include <sys/file.h>
#include <sys/stat.h>
#include <sys/time.h>
#include <arpa/inet.h>
#include <netinet/in.h>

#ifndef TM_ROOT
#define TM_ROOT ""			/* tests point this at a fake / */
#endif

#define TM_DIR		TM_ROOT "/tmp/trafficmon"
#define TM_DB		TM_DIR "/traffic.txt"
#define TM_IPT_STATE	TM_DIR "/ipt.state"
#define TM_PPA_STATE	TM_DIR "/ppa.state"
#define TM_LOCK		TM_DIR "/.lock"
#define TM_OUT		TM_DIR "/.out"
#define TM_JFFS_DIR	TM_ROOT "/jffs/trafficmon"
#define TM_JFFS_DB	TM_JFFS_DIR "/traffic.txt"
#define TM_ARP		TM_ROOT "/proc/net/arp"
#define TM_LEASES	TM_ROOT "/var/lib/misc/dnsmasq.leases"
#define TM_MOUNTS	TM_ROOT "/proc/mounts"

#define TM_CHAIN_UP	"NG_TMON_UP"
#define TM_CHAIN_DN	"NG_TMON_DN"
#define TM_MAX_CLIENTS	256		/* iptables rules per direction */
#define TM_MAX_IDS	512		/* devices kept in the history */
#define TM_MAX_SESS	32768
#define TM_GRACE	3600		/* keep a client's rules 1 h after it was last seen */
#define TM_HOURS	48
#define TM_MONTHS	24
#define TM_DAYS_DEF	62
#define TM_DAYS_MIN	7
#define TM_DAYS_MAX	400
#define TM_DB_MAX	(2 * 1024 * 1024)
#define TM_OUT_MAX	(8 * 1024 * 1024)
#define TM_JFFS_MAX	(256 * 1024)
#define TM_JFFS_AGE	(24 * 3600)
#define TM_CMD_TIMEOUT	20
#define TM_ID_LEN	18		/* "aa:bb:cc:dd:ee:ff" or a dotted IP */
#define TM_NAME_LEN	33

typedef unsigned long long u64;

/* ---------------------------------------------------------------- utils */

static char *read_file(const char *path, size_t max, size_t *len)
{
	FILE *fp;
	char *buf;
	size_t n;

	if ((fp = fopen(path, "r")) == NULL)
		return NULL;
	if ((buf = malloc(max + 1)) == NULL) {
		fclose(fp);
		return NULL;
	}
	n = fread(buf, 1, max, fp);
	fclose(fp);
	buf[n] = '\0';
	if (len)
		*len = n;
	return buf;
}

/* next line of a buffer, NUL-terminated in place; NULL at the end */
static char *next_line(char **p)
{
	char *s = *p, *e;

	if (!s || !*s)
		return NULL;
	if ((e = strchr(s, '\n')) != NULL) {
		*e = '\0';
		*p = e + 1;
	} else
		*p = s + strlen(s);
	return s;
}

static int parse_ip(const char *s, uint32_t *ip)
{
	struct in_addr a;

	if (!s || inet_aton(s, &a) == 0)
		return -1;
	*ip = ntohl(a.s_addr);
	return 0;
}

static const char *ip_str(uint32_t ip, char *buf)
{
	sprintf(buf, "%u.%u.%u.%u", ip >> 24, (ip >> 16) & 255, (ip >> 8) & 255, ip & 255);
	return buf;
}

/* "AA-bb:CC..." -> "aa:bb:cc:dd:ee:ff"; -1 unless a unicast, non-zero MAC */
int tm_norm_mac(const char *s, char *out)
{
	unsigned int b[6];
	int i;

	if (!s || sscanf(s, "%2x%*1[:-]%2x%*1[:-]%2x%*1[:-]%2x%*1[:-]%2x%*1[:-]%2x",
			&b[0], &b[1], &b[2], &b[3], &b[4], &b[5]) != 6)
		return -1;
	if ((b[0] | b[1] | b[2] | b[3] | b[4] | b[5]) == 0 || (b[0] & 1))
		return -1;
	for (i = 0; i < 6; i++)
		sprintf(out + i * 3, "%02x%s", b[i], i < 5 ? ":" : "");
	return 0;
}

/* device names go into a space separated file and the web page */
void tm_clean_name(const char *s, char *out, int size)
{
	int n = 0;

	for (; s && *s && n < size - 1; s++)
		out[n++] = (isalnum((unsigned char)*s) || *s == '.' || *s == '-' || *s == '_') ? *s : '_';
	out[n] = '\0';
}

static u64 delta(u64 cur, u64 prev)
{
	return cur >= prev ? cur - prev : cur;	/* went down: counter restarted */
}

/* ------------------------------------------------------------- clients */

struct tm_client {
	uint32_t ip;
	char mac[TM_ID_LEN];
	char name[TM_NAME_LEN];
};

struct tm_net {
	uint32_t net, mask, self;
};

static int in_lan(const struct tm_net *n, uint32_t ip)
{
	return n->mask && (ip & n->mask) == n->net && ip != n->self &&
		ip != (n->net | ~n->mask) && ip != n->net;
}

static struct tm_client *client_find(struct tm_client *c, int n, uint32_t ip)
{
	int i;

	for (i = 0; i < n; i++)
		if (c[i].ip == ip)
			return &c[i];
	return NULL;
}

static struct tm_client *client_add(struct tm_client *c, int *n, const struct tm_net *net,
	uint32_t ip, const char *mac, const char *name)
{
	struct tm_client *e;
	char m[TM_ID_LEN];

	if (!in_lan(net, ip))
		return NULL;
	if ((e = client_find(c, *n, ip)) == NULL) {
		if (*n >= TM_MAX_CLIENTS)
			return NULL;
		e = &c[(*n)++];
		memset(e, 0, sizeof(*e));
		e->ip = ip;
	}
	if (!e->mac[0] && mac && tm_norm_mac(mac, m) == 0)
		strcpy(e->mac, m);
	if (!e->name[0] && name && *name && strcmp(name, "*"))
		tm_clean_name(name, e->name, sizeof(e->name));
	return e;
}

/* name for a MAC from custom_clientlist ("<name>MAC>...<name>MAC>...") */
static void custom_name(const char *list, const char *mac, char *out, int size)
{
	const char *p = list, *q, *g;
	char m[TM_ID_LEN], nm[64];

	out[0] = '\0';
	while (p && (p = strchr(p, '<')) != NULL) {
		p++;
		if ((g = strchr(p, '>')) == NULL)
			return;
		q = strchr(p, '<');
		if (tm_norm_mac(g + 1, m) == 0 && strcmp(m, mac) == 0 && g - p > 0) {
			snprintf(nm, sizeof(nm), "%.*s", (int)(g - p), p);
			tm_clean_name(nm, out, size);
			return;
		}
		p = q;
	}
}

/* clients from the ARP table (complete entries on the LAN bridge),
 * the DHCP leases and the static list (dhcp_staticlist "<mac>ip>dns>name") */
int tm_get_clients(struct tm_client *c, const struct tm_net *net, const char *lanif)
{
	char *buf, *p, *line, ip[64], mac[64], dev[32], name[64], *nv, *e, *f[4];
	unsigned int flags;
	uint32_t a;
	int n = 0, i, k;

	if ((buf = read_file(TM_ARP, 256 * 1024, NULL)) != NULL) {
		p = buf;
		next_line(&p);	/* header */
		while ((line = next_line(&p)) != NULL) {
			if (sscanf(line, "%63s %*s %x %63s %*s %31s", ip, &flags, mac, dev) != 4)
				continue;
			if (!(flags & 2) || strcmp(dev, lanif) || parse_ip(ip, &a))
				continue;
			client_add(c, &n, net, a, mac, NULL);
		}
		free(buf);
	}
	if ((buf = read_file(TM_LEASES, 256 * 1024, NULL)) != NULL) {
		p = buf;
		while ((line = next_line(&p)) != NULL) {
			if (sscanf(line, "%*s %63s %63s %63s", mac, ip, name) != 3 || parse_ip(ip, &a))
				continue;
			client_add(c, &n, net, a, mac, name);
		}
		free(buf);
	}
	if ((nv = strdup(nvram_safe_get("dhcp_staticlist"))) != NULL) {
		p = nv;
		while ((e = strsep(&p, "<")) != NULL) {
			memset(f, 0, sizeof(f));
			for (k = 0; k < 4 && e; k++)
				f[k] = strsep(&e, ">");
			if (!f[1] || parse_ip(f[1], &a))
				continue;
			client_add(c, &n, net, a, f[0], f[3]);
		}
		free(nv);
	}
	/* a name set in the client list wins */
	nv = nvram_safe_get("custom_clientlist");
	for (i = 0; i < n && *nv; i++) {
		if (!c[i].mac[0])
			continue;
		custom_name(nv, c[i].mac, name, sizeof(name));
		if (name[0])
			snprintf(c[i].name, sizeof(c[i].name), "%.32s", name);
	}
	return n;
}

/* ------------------------------------------------------------ iptables */

struct tm_rule {
	uint32_t ip;
	char mac[TM_ID_LEN];
	long seen;
	u64 up, dn;		/* counters at the previous run */
	int has_up, has_dn;	/* rule present now */
	u64 cur_up, cur_dn;
};

struct tm_ctr {
	uint32_t ip;
	u64 bytes;
};

/* "iptables -nvxL CHAIN" output -> (ip, bytes) per rule. The address is
 * the source (want_dst=0) or destination (want_dst=1) column, which are the
 * last two columns because no rule has options. */
int tm_parse_ipt(const char *out, int want_dst, struct tm_ctr *res, int max)
{
	char *buf, *p, *line, *tok[16], *s, *save;
	int n = 0, nt;
	uint32_t ip;

	if (!out || (buf = strdup(out)) == NULL)
		return 0;
	p = buf;
	while ((line = next_line(&p)) != NULL && n < max) {
		nt = 0;
		for (s = strtok_r(line, " \t", &save); s && nt < 16; s = strtok_r(NULL, " \t", &save))
			tok[nt++] = s;
		if (nt < 4 || !isdigit((unsigned char)tok[0][0]) || !isdigit((unsigned char)tok[1][0]))
			continue;
		s = tok[nt - 2 + want_dst];
		if (strchr(s, '/') && strcmp(strchr(s, '/'), "/32"))
			continue;	/* not a single host */
		if (strchr(s, '/'))
			*strchr(s, '/') = '\0';
		if (parse_ip(s, &ip))
			continue;
		res[n].ip = ip;
		res[n].bytes = strtoull(tok[1], NULL, 10);
		n++;
	}
	free(buf);
	return n;
}

/* run a command with its output in TM_OUT; malloc'd output or NULL */
static char *run_out(char *const argv[], int *status)
{
	char *s;
	int st;

	unlink(TM_OUT);
	st = _eval(argv, ">" TM_OUT, TM_CMD_TIMEOUT, NULL);
	if (status)
		*status = st;
	s = read_file(TM_OUT, TM_OUT_MAX, NULL);
	unlink(TM_OUT);
	return s;
}

/* iptables -w <args...>, NULL terminated; returns the exit status */
static int ipt(const char *a0, ...) __attribute__((sentinel));
static int ipt(const char *a0, ...)
{
	char *argv[16];
	va_list ap;
	int n = 2;

	argv[0] = "iptables";
	argv[1] = "-w";
	va_start(ap, a0);
	for (argv[n] = (char *)a0; argv[n] && n < 15; argv[n] = va_arg(ap, char *))
		n++;
	va_end(ap);
	argv[n] = NULL;
	return _eval(argv, NULL, TM_CMD_TIMEOUT, NULL);
}

static int ipt_rule(const char *op, const char *chain, int dst, uint32_t ip)
{
	char a[20];

	ip_str(ip, a);
	return ipt(op, chain, dst ? "-d" : "-s", a, "-j", "RETURN", NULL);
}

/* create the chains and FORWARD jumps if missing; 1 if a chain was (re)created */
static int ipt_ensure(const char *lanif)
{
	int created = 0;
	char *li = (char *)lanif;

	if (ipt("-nL", TM_CHAIN_UP, NULL) != 0) {
		ipt("-N", TM_CHAIN_UP, NULL);
		created = 1;
	}
	if (ipt("-nL", TM_CHAIN_DN, NULL) != 0) {
		ipt("-N", TM_CHAIN_DN, NULL);
		created = 1;
	}
	if (ipt("-C", "FORWARD", "-i", li, "!", "-o", li, "-j", TM_CHAIN_UP, NULL) != 0)
		ipt("-I", "FORWARD", "1", "-i", li, "!", "-o", li, "-j", TM_CHAIN_UP, NULL);
	if (ipt("-C", "FORWARD", "-o", li, "!", "-i", li, "-j", TM_CHAIN_DN, NULL) != 0)
		ipt("-I", "FORWARD", "1", "-o", li, "!", "-i", li, "-j", TM_CHAIN_DN, NULL);
	return created;
}

static void ipt_remove(const char *lanif)
{
	char *li = (char *)lanif;
	int i;

	for (i = 0; i < 8 && ipt("-D", "FORWARD", "-i", li, "!", "-o", li, "-j", TM_CHAIN_UP, NULL) == 0; i++)
		;
	for (i = 0; i < 8 && ipt("-D", "FORWARD", "-o", li, "!", "-i", li, "-j", TM_CHAIN_DN, NULL) == 0; i++)
		;
	ipt("-F", TM_CHAIN_UP, NULL);
	ipt("-X", TM_CHAIN_UP, NULL);
	ipt("-F", TM_CHAIN_DN, NULL);
	ipt("-X", TM_CHAIN_DN, NULL);
}

static int ipt_read(const char *chain, int dst, struct tm_ctr *res, int max, int *ok)
{
	char *argv[] = { "iptables", "-w", "-nvxL", (char *)chain, NULL };
	char *out;
	int n = 0, st;

	*ok = 0;
	if ((out = run_out(argv, &st)) != NULL) {
		if (st == 0) {
			n = tm_parse_ipt(out, dst, res, max);
			*ok = 1;
		}
		free(out);
	}
	return n;
}

static struct tm_rule *rule_find(struct tm_rule *r, int n, uint32_t ip)
{
	int i;

	for (i = 0; i < n; i++)
		if (r[i].ip == ip)
			return &r[i];
	return NULL;
}

/* ipt.state: "ip mac|- seen up dn" per client with rules */
static int rules_load(struct tm_rule *r, int max)
{
	char *buf, *p, *line, ip[32], mac[32];
	long seen;
	u64 up, dn;
	int n = 0;

	if ((buf = read_file(TM_IPT_STATE, 256 * 1024, NULL)) == NULL)
		return 0;
	p = buf;
	while ((line = next_line(&p)) != NULL && n < max) {
		if (sscanf(line, "%31s %31s %ld %llu %llu", ip, mac, &seen, &up, &dn) != 5)
			continue;
		memset(&r[n], 0, sizeof(r[n]));
		if (parse_ip(ip, &r[n].ip) || rule_find(r, n, r[n].ip))
			continue;
		if (tm_norm_mac(mac, r[n].mac))
			r[n].mac[0] = '\0';
		r[n].seen = seen;
		r[n].up = up;
		r[n].dn = dn;
		n++;
	}
	free(buf);
	return n;
}

static int write_atomic(const char *path, const char *data, size_t len)
{
	char tmp[256];
	FILE *fp;
	int ok;

	snprintf(tmp, sizeof(tmp), "%s.tmp", path);
	if ((fp = fopen(tmp, "w")) == NULL)
		return -1;
	ok = fwrite(data, 1, len, fp) == len;
	ok = (fclose(fp) == 0) && ok;
	if (!ok || rename(tmp, path) != 0) {
		unlink(tmp);
		return -1;
	}
	return 0;
}

/* growable text buffer */
struct tm_buf {
	char *s;
	size_t len, cap;
	int err;
};

static void bprintf(struct tm_buf *b, const char *fmt, ...)
	__attribute__((format(printf, 2, 3)));
static void bprintf(struct tm_buf *b, const char *fmt, ...)
{
	va_list ap;
	int n;
	char *s;

	if (b->err)
		return;
	for (;;) {
		if (b->cap - b->len < 256 || !b->s) {
			if ((s = realloc(b->s, b->cap * 2 + 4096)) == NULL) {
				b->err = 1;
				return;
			}
			b->s = s;
			b->cap = b->cap * 2 + 4096;
		}
		va_start(ap, fmt);
		n = vsnprintf(b->s + b->len, b->cap - b->len, fmt, ap);
		va_end(ap);
		if (n < 0) {
			b->err = 1;
			return;
		}
		if ((size_t)n < b->cap - b->len) {
			b->len += n;
			return;
		}
		if ((s = realloc(b->s, b->len + n + 4096)) == NULL) {
			b->err = 1;
			return;
		}
		b->s = s;
		b->cap = b->len + n + 4096;
	}
}

static void rules_save(struct tm_rule *r, int n)
{
	struct tm_buf b = { NULL, 0, 0, 0 };
	char a[20];
	int i;

	for (i = 0; i < n; i++)
		bprintf(&b, "%s %s %ld %llu %llu\n", ip_str(r[i].ip, a), r[i].mac[0] ? r[i].mac : "-",
			r[i].seen, r[i].up, r[i].dn);
	if (!b.err)
		write_atomic(TM_IPT_STATE, b.s ? b.s : "", b.len);
	free(b.s);
}

/* ----------------------------------------------------------------- PPA */

struct tm_sess {
	uint32_t addr;			/* PPA session (conntrack) address */
	uint32_t src, dst, nat;
	uint16_t sport, dport;
	uint8_t dir;			/* 0 LAN entry (upload), 1 WAN entry (download) */
	u64 hw;
};

/* "(192.168.  1. 10/ 5353)" -> ip, port; -1 for IPv6 or garbage */
static const char *ppa_addr(const char *p, uint32_t *ip, uint16_t *port)
{
	char buf[64];
	int n = 0;
	char *sl;

	if ((p = strchr(p, '(')) == NULL)
		return NULL;
	for (p++; *p && *p != ')'; p++) {
		if (*p == ' ')
			continue;
		if (n >= (int)sizeof(buf) - 1)
			return NULL;
		buf[n++] = *p;
	}
	if (*p != ')')
		return NULL;
	buf[n] = '\0';
	if ((sl = strchr(buf, '/')) == NULL || strchr(buf, ':'))
		return NULL;
	*sl = '\0';
	if (parse_ip(buf, ip))
		return NULL;
	*port = (uint16_t)strtoul(sl + 1, NULL, 10);
	return p + 1;
}

/* One unicast session line of ppacmd get{lan,wan}sessions:
 * "[001]tcp: br0 (192.168. 50. 10/51234) -> eth1 (  1.  2.  3.  4/  443)
 *  NAT (  5.  6.  7.  8/51234) (1234:5678(hw mib in byte))  @session0x8e1c2a00 ..."
 * (mips bytes : accelerated bytes). Returns 1 ok, 0 not a session line,
 * 2 for a session whose hw mib counts packets. */
int tm_parse_ppa_line(const char *line, int dir, struct tm_sess *s)
{
	const char *p, *at;
	char *e;
	uint16_t natport;

	memset(s, 0, sizeof(*s));
	if ((at = strstr(line, "@session0x")) == NULL)
		return 0;
	s->addr = (uint32_t)strtoul(at + 10, NULL, 16);
	s->dir = (uint8_t)dir;
	if ((p = ppa_addr(line, &s->src, &s->sport)) == NULL || (p = strstr(p, "->")) == NULL ||
	    (p = ppa_addr(p, &s->dst, &s->dport)) == NULL || (p = strstr(p, "NAT")) == NULL)
		return 0;
	if ((p = ppa_addr(p, &s->nat, &natport)) == NULL)
		return 0;
	if ((p = strchr(p, '(')) == NULL || p > at)
		return 0;
	strtoull(p + 1, &e, 10);		/* mips bytes, counted by iptables */
	if (*e != ':')
		return 0;
	s->hw = strtoull(e + 1, &e, 10);
	if (e > at)
		return 0;
	if (strstr(e, "packet") && strstr(e, "packet") < at)
		return 2;
	return 1;
}

static int sess_cmp(const void *a, const void *b)
{
	const struct tm_sess *x = a, *y = b;

#define C(f) if (x->f != y->f) return x->f < y->f ? -1 : 1
	C(addr); C(dir); C(src); C(dst); C(sport); C(dport);
#undef C
	return 0;
}

/* run ppacmd for one direction, append parsed sessions; -1 if ppacmd failed */
static int ppa_read(int dir, struct tm_sess *s, int *n, int max, int *packets)
{
	char *argv[] = { "ppacmd", dir ? "getwansessions" : "getlansessions", "-a", NULL };
	char *out, *p, *line;
	int st, r, lines = 0;

	if ((out = run_out(argv, &st)) == NULL)
		return -1;
	p = out;
	while ((line = next_line(&p)) != NULL && *n < max) {
		r = tm_parse_ppa_line(line, dir, &s[*n]);
		if (r == 2)
			(*packets)++;
		else if (r == 1)
			(*n)++;
		lines += r != 0;
	}
	free(out);
	/* the exit status of ppacmd is not reliable; output with sessions is */
	return (st == 0 || lines) ? 0 : -1;
}

/* ppa.state: "addr dir src sport dst dport hw" for sessions with hw > 0 */
static int ppa_load(struct tm_sess *s, int max, int *exists)
{
	char *buf, *p, *line;
	unsigned int addr, dir, src, dst, sport, dport;
	u64 hw;
	int n = 0;

	*exists = 0;
	if ((buf = read_file(TM_PPA_STATE, TM_OUT_MAX, NULL)) == NULL)
		return 0;
	*exists = 1;
	p = buf;
	while ((line = next_line(&p)) != NULL && n < max) {
		if (sscanf(line, "%x %u %x %u %x %u %llu", &addr, &dir, &src, &sport, &dst, &dport, &hw) != 7)
			continue;
		memset(&s[n], 0, sizeof(s[n]));
		s[n].addr = addr;
		s[n].dir = dir;
		s[n].src = src;
		s[n].sport = sport;
		s[n].dst = dst;
		s[n].dport = dport;
		s[n].hw = hw;
		n++;
	}
	free(buf);
	qsort(s, n, sizeof(*s), sess_cmp);
	return n;
}

static void ppa_save(struct tm_sess *s, int n)
{
	struct tm_buf b = { NULL, 0, 0, 0 };
	int i;

	for (i = 0; i < n; i++)
		if (s[i].hw)
			bprintf(&b, "%x %u %x %u %x %u %llu\n", s[i].addr, s[i].dir, s[i].src,
				s[i].sport, s[i].dst, s[i].dport, s[i].hw);
	if (!b.err)
		write_atomic(TM_PPA_STATE, b.s ? b.s : "", b.len);
	free(b.s);
}

/* LAN client of a session: upload -> source first, download -> the
 * de-NAT address first */
static uint32_t sess_client(const struct tm_sess *s, const struct tm_net *net)
{
	uint32_t c[3];
	int i;

	if (s->dir == 0) {
		c[0] = s->src; c[1] = s->nat; c[2] = s->dst;
	} else {
		c[0] = s->nat; c[1] = s->dst; c[2] = s->src;
	}
	for (i = 0; i < 3; i++)
		if (in_lan(net, c[i]))
			return c[i];
	return 0;
}

/* ---------------------------------------------------------- history db */

struct tm_id {
	char id[TM_ID_LEN];
	char ip[16];
	long seen;
	char name[TM_NAME_LEN];
	int used;
};

struct tm_ent {
	char type;			/* h, d, m */
	uint32_t key;			/* YYYYMMDDHH, YYYYMMDD, YYYYMM */
	int id;
	u64 up, dn;
};

struct tm_db {
	struct tm_id *ids;
	int nids;
	struct tm_ent *ents;
	int nents, cap;
};

void tm_db_free(struct tm_db *db)
{
	free(db->ids);
	free(db->ents);
	memset(db, 0, sizeof(*db));
}

static int db_id(struct tm_db *db, const char *id, int create)
{
	int i;

	for (i = 0; i < db->nids; i++)
		if (strcmp(db->ids[i].id, id) == 0)
			return i;
	if (!create || db->nids >= TM_MAX_IDS)
		return -1;
	if (!db->ids && (db->ids = calloc(TM_MAX_IDS, sizeof(*db->ids))) == NULL)
		return -1;
	memset(&db->ids[db->nids], 0, sizeof(db->ids[0]));
	snprintf(db->ids[db->nids].id, TM_ID_LEN, "%s", id);
	return db->nids++;
}

static struct tm_ent *db_ent(struct tm_db *db, char type, uint32_t key, int id)
{
	struct tm_ent *e;
	int i;

	for (i = db->nents - 1; i >= 0; i--) {
		e = &db->ents[i];
		if (e->id == id && e->key == key && e->type == type)
			return e;
	}
	if (db->nents >= db->cap) {
		e = realloc(db->ents, (db->cap * 2 + 256) * sizeof(*e));
		if (!e)
			return NULL;
		db->ents = e;
		db->cap = db->cap * 2 + 256;
	}
	e = &db->ents[db->nents++];
	memset(e, 0, sizeof(*e));
	e->type = type;
	e->key = key;
	e->id = id;
	return e;
}

static int valid_id(const char *s)
{
	char m[TM_ID_LEN];
	uint32_t ip;

	return tm_norm_mac(s, m) == 0 ? strcmp(m, s) == 0 : (parse_ip(s, &ip) == 0 && strchr(s, '.'));
}

/* text -> db; unknown lines are ignored */
int tm_db_parse(struct tm_db *db, char *text)
{
	char *p = text, *line, t[4], a[64], b[64], c[64], d[64];
	unsigned long key;
	u64 up, dn;
	long seen;
	int id;
	struct tm_ent *e;

	memset(db, 0, sizeof(*db));
	while ((line = next_line(&p)) != NULL) {
		if (line[0] == 'c' && line[1] == ' ') {
			d[0] = '\0';
			if (sscanf(line, "%3s %63s %63s %ld %63s", t, a, b, &seen, d) < 4 || !valid_id(a))
				continue;
			if ((id = db_id(db, a, 1)) < 0)
				continue;
			snprintf(db->ids[id].ip, sizeof(db->ids[id].ip), "%.15s", strcmp(b, "-") ? b : "");
			db->ids[id].seen = seen;
			tm_clean_name(strcmp(d, "-") ? d : "", db->ids[id].name, TM_NAME_LEN);
		} else if ((line[0] == 'h' || line[0] == 'd' || line[0] == 'm') && line[1] == ' ') {
			if (sscanf(line, "%3s %lu %63s %llu %llu", t, &key, c, &up, &dn) != 5 || !valid_id(c))
				continue;
			if ((id = db_id(db, c, 1)) < 0 || (e = db_ent(db, line[0], key, id)) == NULL)
				continue;
			e->up += up;
			e->dn += dn;
		}
	}
	return 0;
}

static int db_load(struct tm_db *db, const char *path)
{
	char *buf;

	memset(db, 0, sizeof(*db));
	if ((buf = read_file(path, TM_DB_MAX, NULL)) == NULL)
		return -1;
	tm_db_parse(db, buf);
	free(buf);
	return 0;
}

static void keys(time_t t, uint32_t *h, uint32_t *d, uint32_t *m)
{
	struct tm tm;

	localtime_r(&t, &tm);
	*m = (tm.tm_year + 1900) * 100 + tm.tm_mon + 1;
	*d = *m * 100 + tm.tm_mday;
	*h = *d * 100 + tm.tm_hour;
}

/* add bytes for a device (MAC, or IP when the MAC is unknown) at time t */
int tm_db_add(struct tm_db *db, const char *id, const char *ip, const char *name, time_t t, u64 up, u64 dn)
{
	uint32_t kh, kd, km;
	struct tm_ent *e;
	int i;

	if ((i = db_id(db, id, 1)) < 0)
		return -1;
	if (ip && *ip)
		snprintf(db->ids[i].ip, sizeof(db->ids[i].ip), "%s", ip);
	if (name && *name)
		tm_clean_name(name, db->ids[i].name, TM_NAME_LEN);
	db->ids[i].seen = (long)t;
	if (!up && !dn)
		return 0;
	keys(t, &kh, &kd, &km);
	if ((e = db_ent(db, 'h', kh, i)) != NULL) { e->up += up; e->dn += dn; }
	if ((e = db_ent(db, 'd', kd, i)) != NULL) { e->up += up; e->dn += dn; }
	if ((e = db_ent(db, 'm', km, i)) != NULL) { e->up += up; e->dn += dn; }
	return 0;
}

/* drop hours older than TM_HOURS, days older than `days`, months older
 * than TM_MONTHS and devices without data that were not seen in `days` */
void tm_db_prune(struct tm_db *db, time_t now, int days)
{
	uint32_t kh, kd, km, x;
	struct tm tm;
	int i, j;

	keys(now - TM_HOURS * 3600 + 3600, &kh, &x, &x);
	keys(now - (time_t)(days - 1) * 86400, &x, &kd, &x);
	localtime_r(&now, &tm);
	km = (tm.tm_year + 1900) * 100 + tm.tm_mon + 1 - (TM_MONTHS - 1) / 12 * 100;
	if ((int)(km % 100) - (TM_MONTHS - 1) % 12 < 1)
		km -= 100 - 12;	/* borrow a year */
	km -= (TM_MONTHS - 1) % 12;
	for (i = 0; i < db->nids; i++)
		db->ids[i].used = 0;
	for (i = j = 0; i < db->nents; i++) {
		struct tm_ent *e = &db->ents[i];
		if ((e->type == 'h' && e->key < kh) || (e->type == 'd' && e->key < kd) ||
		    (e->type == 'm' && e->key < km) || (!e->up && !e->dn))
			continue;
		db->ids[e->id].used = 1;
		db->ents[j++] = *e;
	}
	db->nents = j;
	for (i = 0; i < db->nids; i++)
		if (now - db->ids[i].seen < (time_t)days * 86400)
			db->ids[i].used = 1;
}

/* db -> text. hours: include hourly lines; min_day: drop days before. */
static void db_text(struct tm_db *db, struct tm_buf *b, const char *status, int hours, uint32_t min_day)
{
	struct tm_id *d;
	struct tm_ent *e;
	int i;
	static const char types[] = "mdh";
	const char *t;

	bprintf(b, "v 1\n%s", status ? status : "");
	for (i = 0; i < db->nids; i++) {
		d = &db->ids[i];
		if (d->used)
			bprintf(b, "c %s %s %ld %s\n", d->id, d->ip[0] ? d->ip : "-", d->seen,
				d->name[0] ? d->name : "-");
	}
	for (t = types; *t; t++) {
		if (*t == 'h' && !hours)
			continue;
		for (i = 0; i < db->nents; i++) {
			e = &db->ents[i];
			if (e->type != *t || (*t == 'd' && e->key < min_day))
				continue;
			bprintf(b, "%c %u %s %llu %llu\n", e->type, e->key, db->ids[e->id].id, e->up, e->dn);
		}
	}
}

/* write the db; with max > 0 keep the file under max bytes by dropping
 * the hourly lines first, then the oldest days */
int tm_db_save(struct tm_db *db, const char *path, const char *status, size_t max)
{
	struct tm_buf b = { NULL, 0, 0, 0 };
	uint32_t min_day = 0, oldest;
	int hours = 1, i, r;

	for (;;) {
		b.len = 0;
		db_text(db, &b, status, hours, min_day);
		if (b.err) {
			free(b.s);
			return -1;
		}
		if (!max || b.len <= max)
			break;
		if (hours) {
			hours = 0;
			continue;
		}
		/* drop the oldest remaining day */
		oldest = 0;
		for (i = 0; i < db->nents; i++)
			if (db->ents[i].type == 'd' && db->ents[i].key >= min_day &&
			    (!oldest || db->ents[i].key < oldest))
				oldest = db->ents[i].key;
		if (!oldest)
			break;		/* only months left: write what we have */
		min_day = oldest + 1;
	}
	r = write_atomic(path, b.s ? b.s : "", b.len);
	free(b.s);
	return r;
}

/* -------------------------------------------------------------- sample */

static int jffs_mounted(void)
{
	char *m = read_file(TM_MOUNTS, 16 * 1024, NULL);
	int r = m && strstr(m, " /jffs ") != NULL;

	free(m);
	return r;
}

static int tm_days(void)
{
	int d = nvram_get_int("trafficmon_days");

	if (d <= 0)
		d = TM_DAYS_DEF;
	return d < TM_DAYS_MIN ? TM_DAYS_MIN : d > TM_DAYS_MAX ? TM_DAYS_MAX : d;
}

static int lan_net(struct tm_net *n)
{
	uint32_t ip, mask;

	memset(n, 0, sizeof(*n));
	if (parse_ip(nvram_safe_get("lan_ipaddr"), &ip) || parse_ip(nvram_safe_get("lan_netmask"), &mask) ||
	    mask == 0 || mask == 0xffffffff)
		return -1;
	n->mask = mask;
	n->net = ip & mask;
	n->self = ip;
	return 0;
}

static const char *lan_ifname(void)
{
	const char *s = nvram_safe_get("lan_ifname");
	int i;

	for (i = 0; s[i]; i++)
		if (!isalnum((unsigned char)s[i]) && s[i] != '.' && s[i] != '_' && s[i] != '-')
			return "br0";
	return (*s && i < 16) ? s : "br0";
}

struct tm_acc {
	uint32_t ip;
	u64 up, dn;
};

static struct tm_acc *acc_get(struct tm_acc *a, int *n, int max, uint32_t ip)
{
	int i;

	for (i = 0; i < *n; i++)
		if (a[i].ip == ip)
			return &a[i];
	if (*n >= max)
		return NULL;
	memset(&a[*n], 0, sizeof(a[0]));
	a[*n].ip = ip;
	return &a[(*n)++];
}

static void tm_stop(void)
{
	int lock = file_lock("firewall");

	ipt_remove(lan_ifname());
	file_unlock(lock);
	unlink(TM_IPT_STATE);
	unlink(TM_PPA_STATE);
}

static int tm_sample(void)
{
	static struct tm_client cl[TM_MAX_CLIENTS];
	static struct tm_rule rl[TM_MAX_CLIENTS * 2];
	static struct tm_ctr cu[TM_MAX_CLIENTS * 2], cd[TM_MAX_CLIENTS * 2];
	static struct tm_acc acc[TM_MAX_CLIENTS * 4];
	struct tm_sess *cur = NULL, *prev = NULL, *ps;
	struct tm_net net;
	struct tm_db db;
	struct tm_client *c;
	struct tm_rule *r;
	struct tm_acc *a;
	const char *lanif = lan_ifname();
	char status[256], ipb[20], id[TM_ID_LEN];
	const char *ppa_st = "ok";
	int ncl, nrl, nu, nd, nacc = 0, ncur = 0, nprev = 0, prev_exists, packets = 0;
	int i, j, created, oku, okd, lock, nrules = 0;
	uint32_t kh, kd, km;
	time_t now = time(NULL);
	struct timeval t0, t1;
	struct stat st;
	u64 dl;

	gettimeofday(&t0, NULL);
	if (lan_net(&net))
		return 1;

	/* RAM history; after a reboot continue from the /jffs copy */
	if (db_load(&db, TM_DB) != 0 && nvram_match("trafficmon_jffs", "1"))
		db_load(&db, TM_JFFS_DB);

	ncl = tm_get_clients(cl, &net, lanif);
	nrl = rules_load(rl, TM_MAX_CLIENTS * 2);

	/* --- iptables (CPU path) */
	lock = file_lock("firewall");
	created = ipt_ensure(lanif);
	nu = ipt_read(TM_CHAIN_UP, 0, cu, TM_MAX_CLIENTS * 2, &oku);
	nd = ipt_read(TM_CHAIN_DN, 1, cd, TM_MAX_CLIENTS * 2, &okd);
	for (i = 0; i < nrl; i++) {
		r = &rl[i];
		r->has_up = r->has_dn = 0;
		for (j = 0; j < nu; j++)
			if (cu[j].ip == r->ip) {
				r->has_up = 1;
				r->cur_up = cu[j].bytes;
			}
		for (j = 0; j < nd; j++)
			if (cd[j].ip == r->ip) {
				r->has_dn = 1;
				r->cur_dn = cd[j].bytes;
			}
		if (created) {
			r->up = r->dn = 0;	/* chains are new: counters start at 0 */
		}
		if ((c = client_find(cl, ncl, r->ip)) != NULL) {
			r->seen = (long)now;
			if (c->mac[0])
				strcpy(r->mac, c->mac);
		}
		if ((a = acc_get(acc, &nacc, TM_MAX_CLIENTS * 4, r->ip)) == NULL)
			continue;
		/* a failed listing leaves the previous counters alone */
		if (r->has_up) {
			a->up += delta(r->cur_up, r->up);
			r->up = r->cur_up;
		} else if (oku)
			r->up = 0;	/* rule gone: a new one starts at 0 */
		if (r->has_dn) {
			a->dn += delta(r->cur_dn, r->dn);
			r->dn = r->cur_dn;
		} else if (okd)
			r->dn = 0;
	}
	/* rule set: current clients plus clients seen within TM_GRACE */
	for (i = 0; i < ncl && nrl < TM_MAX_CLIENTS * 2; i++)
		if (!rule_find(rl, nrl, cl[i].ip)) {
			memset(&rl[nrl], 0, sizeof(rl[0]));
			rl[nrl].ip = cl[i].ip;
			strcpy(rl[nrl].mac, cl[i].mac);
			rl[nrl].seen = (long)now;
			nrl++;
		}
	for (i = j = 0; i < nrl; i++) {
		r = &rl[i];
		if (!in_lan(&net, r->ip) || now - r->seen > TM_GRACE || r->seen > now + 60 ||
		    nrules >= TM_MAX_CLIENTS) {
			if (r->has_up)
				ipt_rule("-D", TM_CHAIN_UP, 0, r->ip);
			if (r->has_dn)
				ipt_rule("-D", TM_CHAIN_DN, 1, r->ip);
			continue;
		}
		if (!r->has_up && oku)
			ipt_rule("-A", TM_CHAIN_UP, 0, r->ip);
		if (!r->has_dn && okd)
			ipt_rule("-A", TM_CHAIN_DN, 1, r->ip);
		rl[j++] = *r;
		nrules++;
	}
	nrl = j;
	file_unlock(lock);
	rules_save(rl, nrl);

	/* --- PPA (hardware and software fast path) */
	cur = malloc(TM_MAX_SESS * sizeof(*cur));
	prev = malloc(TM_MAX_SESS * sizeof(*prev));
	if (!cur || !prev)
		ppa_st = "nomem";
	else if (ppa_read(0, cur, &ncur, TM_MAX_SESS, &packets) != 0 ||
		 ppa_read(1, cur, &ncur, TM_MAX_SESS, &packets) != 0)
		ppa_st = "none";
	else if (packets && !ncur)
		ppa_st = "packets";	/* session mib counts packets, not bytes */
	else {
		nprev = ppa_load(prev, TM_MAX_SESS, &prev_exists);
		for (i = 0; i < ncur; i++) {
			if (!cur[i].hw)
				continue;
			ps = bsearch(&cur[i], prev, nprev, sizeof(*prev), sess_cmp);
			dl = ps ? delta(cur[i].hw, ps->hw) : cur[i].hw;
			if (!prev_exists || !dl)
				continue;	/* first run: baseline only */
			if (!(kh = sess_client(&cur[i], &net)))
				continue;
			if ((a = acc_get(acc, &nacc, TM_MAX_CLIENTS * 4, kh)) == NULL)
				continue;
			if (cur[i].dir == 0)
				a->up += dl;
			else
				a->dn += dl;
		}
		ppa_save(cur, ncur);
	}
	free(cur);
	free(prev);

	/* --- history */
	for (i = 0; i < nacc; i++) {
		a = &acc[i];
		c = client_find(cl, ncl, a->ip);
		r = rule_find(rl, nrl, a->ip);
		ip_str(a->ip, ipb);
		if (c && c->mac[0])
			strcpy(id, c->mac);
		else if (r && r->mac[0])
			strcpy(id, r->mac);
		else
			strcpy(id, ipb);
		if (!c && !a->up && !a->dn)
			continue;	/* gone and idle: do not touch "last seen" */
		tm_db_add(&db, id, ipb, c ? c->name : NULL, now, a->up, a->dn);
	}
	tm_db_prune(&db, now, tm_days());
	keys(now, &kh, &kd, &km);
	gettimeofday(&t1, NULL);
	snprintf(status, sizeof(status), "s %ld %u %u %u %d %d %s %ld\n", (long)now, kh, kd, km, nrl, ncur,
		ppa_st, (long)((t1.tv_sec - t0.tv_sec) * 1000 + (t1.tv_usec - t0.tv_usec) / 1000));
	tm_db_save(&db, TM_DB, status, 0);

	/* daily copy to /jffs (trafficmon_jffs=1), at most TM_JFFS_MAX */
	if (nvram_match("trafficmon_jffs", "1") && jffs_mounted() &&
	    !(stat(TM_JFFS_DB, &st) == 0 && st.st_mtime <= now && now - st.st_mtime < TM_JFFS_AGE)) {
		mkdir(TM_JFFS_DIR, 0700);
		tm_db_save(&db, TM_JFFS_DB, status, TM_JFFS_MAX);
	}
	tm_db_free(&db);
	return 0;
}

int trafficmon_main(int argc, char *argv[])
{
	int fd, r;

	mkdir(TM_DIR, 0700);
	if (argc > 1 && strcmp(argv[1], "stop") == 0) {
		tm_stop();
		return 0;
	}
	if (!nvram_match("trafficmon_enable", "1") || !is_router_mode())
		return 0;
	/* local time buckets need a set clock */
	if (!nvram_match("ntp_ready", "1"))
		return 0;

	alarm(55);
	if ((fd = open(TM_LOCK, O_RDWR | O_CREAT, 0600)) < 0)
		return 1;
	if (flock(fd, LOCK_EX | LOCK_NB) != 0) {
		close(fd);
		return 0;
	}
	r = tm_sample();
	close(fd);
	return r;
}

#ifndef TRAFFICMON_TEST
/* (re)install the cron job and take a first sample, or remove the rules */
void restart_trafficmon(void)
{
	char *sample[] = { "/sbin/trafficmon", NULL };
	char *stop[] = { "/sbin/trafficmon", "stop", NULL };
	pid_t pid;

	eval("cru", "d", "TrafficMon");
	if (!nvram_match("trafficmon_enable", "1") || !is_router_mode()) {
		_eval(stop, NULL, 0, NULL);
		return;
	}
	eval("cru", "a", "TrafficMon", "* * * * * /sbin/trafficmon");
	_eval(sample, NULL, 0, &pid);
}

/* end of start_firewall: the restore dropped our chains, put them back */
void trafficmon_firewall(void)
{
	char *sample[] = { "/sbin/trafficmon", NULL };
	pid_t pid;

	if (nvram_match("trafficmon_enable", "1") && is_router_mode())
		_eval(sample, NULL, 0, &pid);
}
#endif
