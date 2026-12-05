/*
 * DNS ad-blocking for bluecave-ng: blocklists turned into a dnsmasq
 * conf-file (a light "Diversion"). Router mode only, like the rest of
 * the dnsmasq DNS setup. Configure it in the web UI (LAN -> Ad-blocking,
 * Advanced_AdBlock_Content.asp) or with nvram, then `service restart_adblock`.
 *
 *   adblock_enable  1 to block (default 0)
 *   adblock_lists   "<url<url..." https:// blocklists (at most 8)
 *   adblock_allow   allowlist: domains separated by '<', blanks or commas;
 *                   a domain also allows its subdomains
 *   adblock_update  hour of the daily download (0-23), empty or -1: manual
 *   adblock_mode    0: answer NXDOMAIN, 1: answer 0.0.0.0 / ::
 *   adblock_jffs    1: keep the last good list on /jffs, so blocking works
 *                   right after boot, before the first download
 *   adblock_state, adblock_status, adblock_count, adblock_time: status for
 *                   the web page (not saved)
 *
 * `adblock update [-f]` downloads the lists with curl (https only, verified
 * TLS, timeouts, 20 MB cap each), parses them, merges and de-duplicates
 * them, and rebuilds the dnsmasq file; -f even when the last download is
 * less than 20 hours old. It runs from cron (cru AdBlock), on WAN up and on
 * the first NTP sync (TLS needs the time). `adblock build` rebuilds the
 * dnsmasq file from the saved list, after an allowlist or mode change.
 * `adblock convert [-l] [-m 0|1] [-a allow] file...` prints the dnsmasq lines
 * (-l: the normalised list) for local list files, for tests.
 *
 * Input formats, detected per line: hosts ("0.0.0.0 name [name...]"), plain
 * domains (also "*.name"), dnsmasq ("address=/name/...", "local=/name/",
 * "server=/name/"), AdBlock-style "||name^" (optionally "$important") and
 * the exceptions "@@||name^" / "@@name". Anything else is skipped. Every name
 * is checked strictly before it can reach dnsmasq: ASCII letters, digits,
 * '-' and '_' only, two labels or more, labels of 1-63 characters, at most
 * 253 in all, no numeric top level label (addresses) and no special-use
 * suffix (arpa, local, localhost, localdomain, lan). So no list can inject
 * dnsmasq options ('/', '#', '=', blanks and control characters never pass).
 *
 * A name blocks its subdomains too (address=/name/), so names under another
 * listed name are dropped: smaller and faster for dnsmasq. One serv_local
 * struct (12 bytes) plus the name per entry; an addn-hosts file costs a
 * struct crec (~80 bytes) per address instead, and blocks exact names only.
 * Allowed names are removed; an allowed name under a blocked one gets
 * "server=/name/#" (normal upstream servers). The router's own domains (NTP
 * servers, list hosts, connectivity check, router.asus.com, ...) are always
 * allowed.
 *
 * Files: /tmp/adblock/l-<hash>.lst  one parsed list (kept: if a download
 *                                   fails, the previous copy is used)
 *        /tmp/adblock/blocked.lst   merged list before the allowlist
 *        /tmp/adblock/adblock.conf  the dnsmasq conf-file (start_dnsmasq)
 *        /jffs/adblock/blocked.lst  copy of blocked.lst (adblock_jffs)
 * Every file is written to a temporary name and renamed. A new dnsmasq file
 * must pass `dnsmasq --test` first; on any failure the previous one stays.
 */

#include <stdio.h>
#include <stdlib.h>
#include <stdarg.h>
#include <string.h>
#include <errno.h>
#include <unistd.h>
#include <fcntl.h>
#include <time.h>
#include <dirent.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/file.h>

#ifndef ADBLOCK_STANDALONE
#include "rc.h"
#include <shared.h>
#include <shutils.h>
#endif

#define AB_DIR		"/tmp/adblock"
#define AB_LIST		AB_DIR "/blocked.lst"
#define AB_CONF_FILE	AB_DIR "/adblock.conf"
#define AB_STAMP	AB_DIR "/.updated"
#define AB_JFFS_DIR	"/jffs/adblock"
#define AB_JFFS_LIST	AB_JFFS_DIR "/blocked.lst"
#define AB_LOCK		"/var/lock/adblock.lock"
#define AB_MAX_DOWNLOAD	(20 * 1024 * 1024)	/* bytes per list */
#define AB_MAX_NAMES	500000			/* after merging */
#define AB_MAX_LINE	1024
#define AB_MAX_LISTS	8
#define AB_MAX_URL	512
#define AB_FRESH	(20 * 3600)

/* ---- name sets ---------------------------------------------------------
 * Names are stored reversed ("com.example.ads" as "moc.elpmaxe.sda") in one
 * buffer. Sorted with '.' below every other character, a domain is directly
 * followed by its subdomains, so one pass drops duplicates and covered
 * names, and a parent lookup is a binary search.
 */
struct ab_set {
	char *buf;
	size_t len, cap;
	unsigned int *off;
	size_t n, ncap;
	size_t max;		/* 0: no limit */
	int err;		/* 1: over max, 2: out of memory */
};

struct ab_stats {
	unsigned long lines, comments, names, excepts, skipped;
};

static void ab_set_free(struct ab_set *s)
{
	free(s->buf);
	free(s->off);
	memset(s, 0, sizeof(*s));
}

static int ab_set_add(struct ab_set *s, const char *name, size_t l)
{
	size_t i;

	if (s->max && s->n >= s->max) {
		s->err = 1;
		return -1;
	}
	if (s->len + l + 1 > s->cap) {
		size_t cap = s->cap ? s->cap * 2 : 65536;
		char *p;

		while (cap < s->len + l + 1)
			cap *= 2;
		if ((p = realloc(s->buf, cap)) == NULL) {
			s->err = 2;
			return -1;
		}
		s->buf = p;
		s->cap = cap;
	}
	if (s->n == s->ncap) {
		size_t ncap = s->ncap ? s->ncap * 2 : 4096;
		unsigned int *p = realloc(s->off, ncap * sizeof(*p));

		if (p == NULL) {
			s->err = 2;
			return -1;
		}
		s->off = p;
		s->ncap = ncap;
	}
	s->off[s->n++] = s->len;
	for (i = 0; i < l; i++)
		s->buf[s->len + i] = name[l - 1 - i];
	s->buf[s->len + l] = 0;
	s->len += l + 1;
	return 0;
}

static inline int ab_key(unsigned char c)
{
	return c == '.' ? 1 : c;
}

static int ab_cmp(const char *a, const char *b)
{
	while (*a && *a == *b) {
		a++;
		b++;
	}
	return ab_key(*a) - ab_key(*b);
}

static const char *ab_sort_base;

static int ab_qcmp(const void *x, const void *y)
{
	return ab_cmp(ab_sort_base + *(const unsigned int *)x,
		      ab_sort_base + *(const unsigned int *)y);
}

/* sort, drop duplicates and, with collapse, names under another name */
static void ab_set_finish(struct ab_set *s, int collapse)
{
	const char *last = NULL;
	size_t i, j = 0, lastlen = 0;

	if (s->n == 0)
		return;
	ab_sort_base = s->buf;
	qsort(s->off, s->n, sizeof(*s->off), ab_qcmp);
	for (i = 0; i < s->n; i++) {
		const char *c = s->buf + s->off[i];

		if (last && (strcmp(c, last) == 0 ||
		    (collapse && strncmp(c, last, lastlen) == 0 && c[lastlen] == '.')))
			continue;
		s->off[j++] = s->off[i];
		last = c;
		lastlen = strlen(c);
	}
	s->n = j;
}

static int ab_set_has(const struct ab_set *s, const char *rev)
{
	size_t lo = 0, hi = s->n;

	while (lo < hi) {
		size_t mid = lo + (hi - lo) / 2;
		int c = ab_cmp(s->buf + s->off[mid], rev);

		if (c == 0)
			return 1;
		if (c < 0)
			lo = mid + 1;
		else
			hi = mid;
	}
	return 0;
}

/* is a parent domain of rev (or, with self, rev itself) in the set? */
static int ab_set_covers(const struct ab_set *s, const char *rev, int self)
{
	char tmp[256];
	size_t i, l = strlen(rev);

	if (s->n == 0 || l >= sizeof(tmp))
		return 0;
	for (i = 1; i < l; i++) {
		if (rev[i] != '.')
			continue;
		memcpy(tmp, rev, i);
		tmp[i] = 0;
		if (ab_set_has(s, tmp))
			return 1;
	}
	return self && ab_set_has(s, rev);
}

static void ab_put_name(FILE *f, const char *rev)
{
	size_t l = strlen(rev);

	while (l)
		putc(rev[--l], f);
}

/* ---- validation and parsing ---------------------------------------------- */

/* Lower case a name in place, drop one trailing dot, check it strictly.
 * Returns its length, or 0 when it is not an acceptable domain name. */
static size_t ab_valid_name(char *d)
{
	static const char *special[] = { "arpa", "local", "localhost", "localdomain", "lan", NULL };
	size_t l = strlen(d), i, lab = 0, labels = 1, tld;
	int k;

	if (l && d[l - 1] == '.')
		d[--l] = 0;
	if (l == 0 || l > 253)
		return 0;
	for (i = 0; i < l; i++) {
		unsigned char c = d[i];

		if (c >= 'A' && c <= 'Z')
			d[i] = c = c - 'A' + 'a';
		if (c == '.') {
			if (lab == 0 || d[i - 1] == '-')
				return 0;
			labels++;
			lab = 0;
			continue;
		}
		if (!((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-' || c == '_'))
			return 0;
		if (c == '-' && lab == 0)
			return 0;
		if (++lab > 63)
			return 0;
	}
	if (lab == 0 || d[l - 1] == '-' || labels < 2)
		return 0;
	for (tld = l; d[tld - 1] != '.'; tld--)
		;
	for (i = tld; i < l && d[i] >= '0' && d[i] <= '9'; i++)
		;
	if (i == l)
		return 0;	/* numeric: an IPv4 address or garbage */
	for (k = 0; special[k]; k++)
		if (strcmp(d + tld, special[k]) == 0)
			return 0;
	return l;
}

static void ab_name(char *name, struct ab_set *set, struct ab_stats *st, int except)
{
	size_t l;

	if (name[0] == '*' && name[1] == '.')
		name += 2;
	if ((l = ab_valid_name(name)) == 0) {
		st->skipped++;
		return;
	}
	if (set == NULL || ab_set_add(set, name, l) != 0)
		return;
	if (except)
		st->excepts++;
	else
		st->names++;
}

/* hosts file address column: dotted digits, or anything with ':' (IPv6) */
static int ab_is_addr(const char *t)
{
	if (strchr(t, ':'))
		return 1;
	for (; *t; t++)
		if (!((*t >= '0' && *t <= '9') || *t == '.'))
			return 0;
	return 1;
}

static void ab_parse_line(char *p, struct ab_set *blk, struct ab_set *exc, struct ab_stats *st)
{
	char *e, *tok, *save = NULL;
	int except = 0;

	st->lines++;
	while (*p == ' ' || *p == '\t')
		p++;
	e = p + strlen(p);
	while (e > p && (e[-1] == ' ' || e[-1] == '\t' || e[-1] == '\r'))
		*--e = 0;
	if (*p == 0 || *p == '#' || *p == '!' || *p == '[') {
		st->comments++;
		return;
	}
	if (p[0] == '@' && p[1] == '@') {
		except = 1;
		p += 2;
	}

	/* AdBlock style: ||name^ or ||name^$important, nothing else */
	if (p[0] == '|' && p[1] == '|') {
		char *c = strchr(p + 2, '^');

		if (c == NULL || !(c[1] == 0 || strcmp(c + 1, "|") == 0 || strcmp(c + 1, "$important") == 0)) {
			st->skipped++;
			return;
		}
		*c = 0;
		ab_name(p + 2, except ? exc : blk, st, except);
		return;
	}

	/* dnsmasq: address=/name[/name...]/[value], local=/name/, server=/name/ */
	if (!except && (strncmp(p, "address=/", 9) == 0 || strncmp(p, "local=/", 7) == 0 ||
			strncmp(p, "server=/", 8) == 0)) {
		char *first = strchr(p, '/') + 1, *last = strrchr(p, '/');

		if (last < first || (*p == 's' && last[1])) {	/* server=/x/addr forwards */
			st->skipped++;
			return;
		}
		*last = 0;
		while ((tok = strsep(&first, "/")) != NULL)
			ab_name(tok, blk, st, 0);
		return;
	}

	/* hosts or plain domains; " #" starts a comment. A '#' inside a word is
	 * an AdBlock element hiding rule (site.com##.ad): not a domain to block */
	if ((e = strchr(p, '#')) != NULL) {
		if (e[-1] != ' ' && e[-1] != '\t') {
			st->skipped++;
			return;
		}
		*e = 0;
	}
	if ((tok = strtok_r(p, " \t", &save)) == NULL) {
		st->comments++;
		return;
	}
	if ((e = strtok_r(NULL, " \t", &save)) == NULL) {
		ab_name(tok, except ? exc : blk, st, except);
		return;
	}
	if (except || !ab_is_addr(tok)) {
		st->skipped++;
		return;
	}
	do
		ab_name(e, blk, st, 0);
	while ((e = strtok_r(NULL, " \t", &save)) != NULL);
}

struct ab_reader {
	int fd;
	size_t pos, len;
	char buf[32768];
};

/* Next line without the '\n'. Returns 0 at the end, -1 for a line that is
 * too long or holds a NUL byte (dropped whole), 1 otherwise. */
static int ab_getline(struct ab_reader *r, char *line, size_t size)
{
	size_t n = 0;
	int bad = 0, got = 0;

	for (;;) {
		char c;

		if (r->pos == r->len) {
			ssize_t k = read(r->fd, r->buf, sizeof(r->buf));

			if (k < 0 && errno == EINTR)
				continue;
			if (k <= 0)
				break;
			r->len = k;
			r->pos = 0;
		}
		c = r->buf[r->pos++];
		got = 1;
		if (c == '\n')
			break;
		if (c == 0 || n + 1 >= size)
			bad = 1;
		else
			line[n++] = c;
	}
	line[n] = 0;
	if (!got)
		return 0;
	return bad ? -1 : 1;
}

static int ab_parse_file(const char *path, struct ab_set *blk, struct ab_set *exc, struct ab_stats *st)
{
	struct ab_reader *r;
	char line[AB_MAX_LINE];
	int k;

	if ((r = calloc(1, sizeof(*r))) == NULL)
		return -1;
	if ((r->fd = open(path, O_RDONLY)) < 0) {
		free(r);
		return -1;
	}
	while ((k = ab_getline(r, line, sizeof(line))) != 0) {
		if (k < 0) {
			st->lines++;
			st->skipped++;
			continue;
		}
		ab_parse_line(line, blk, exc, st);
		if (blk->err || (exc && exc->err))
			break;
	}
	close(r->fd);
	free(r);
	return 0;
}

/* allowlist text: names separated by '<', '>', blanks, commas or ';' */
static void ab_parse_allow(const char *text, struct ab_set *allow)
{
	struct ab_stats st;
	char *s, *p, *tok;

	memset(&st, 0, sizeof(st));
	if ((s = p = strdup(text)) == NULL)
		return;
	while ((tok = strsep(&p, "<> \t\r\n,;")) != NULL)
		if (*tok)
			ab_name(tok, allow, &st, 1);
	free(s);
}

/* normalised list: "@@name" exceptions, then the names */
static int ab_write_list(FILE *f, const struct ab_set *blk, const struct ab_set *exc)
{
	size_t i;

	for (i = 0; exc && i < exc->n; i++) {
		fputs("@@", f);
		ab_put_name(f, exc->buf + exc->off[i]);
		putc('\n', f);
	}
	for (i = 0; i < blk->n; i++) {
		ab_put_name(f, blk->buf + blk->off[i]);
		putc('\n', f);
	}
	return ferror(f) ? -1 : 0;
}

/* the dnsmasq lines; returns the number of blocked names */
static long ab_write_conf(FILE *f, const struct ab_set *blk, const struct ab_set *allow, int mode)
{
	const char *end = mode == 1 ? "/#\n" : "/\n";
	long count = 0;
	size_t i;

	fputs("# DNS ad-blocking: generated by adblock, do not edit\n", f);
	for (i = 0; i < blk->n; i++) {
		const char *r = blk->buf + blk->off[i];

		if (ab_set_covers(allow, r, 1))
			continue;
		fputs("address=/", f);
		ab_put_name(f, r);
		fputs(end, f);
		count++;
	}
	/* allowed names under a blocked domain: back to the normal servers */
	for (i = 0; i < allow->n; i++) {
		const char *r = allow->buf + allow->off[i];

		if (!ab_set_covers(blk, r, 0))
			continue;
		fputs("server=/", f);
		ab_put_name(f, r);
		fputs("/#\n", f);
	}
	return ferror(f) ? -1 : count;
}

static int ab_convert_main(int argc, char *argv[])
{
	struct ab_set blk, allow;
	struct ab_stats st;
	int i, mode = 0, list = 0;
	long n;

	memset(&blk, 0, sizeof(blk));
	memset(&allow, 0, sizeof(allow));
	memset(&st, 0, sizeof(st));
	blk.max = AB_MAX_NAMES;
	for (i = 1; i < argc && argv[i][0] == '-' && argv[i][1]; i++) {
		if (strcmp(argv[i], "-m") == 0 && i + 1 < argc)
			mode = atoi(argv[++i]);
		else if (strcmp(argv[i], "-a") == 0 && i + 1 < argc)
			ab_parse_allow(argv[++i], &allow);
		else if (strcmp(argv[i], "-l") == 0)
			list = 1;	/* normalised list instead */
		else {
			fprintf(stderr, "usage: adblock convert [-l] [-m 0|1] [-a allowlist] file...\n");
			return 2;
		}
	}
	for (; i < argc; i++) {
		if (ab_parse_file(argv[i], &blk, &allow, &st) != 0) {
			perror(argv[i]);
			return 1;
		}
		if (blk.err) {
			fprintf(stderr, "%s\n", blk.err == 1 ? "too many names" : "out of memory");
			return 1;
		}
	}
	ab_set_finish(&blk, 1);
	ab_set_finish(&allow, 1);
	n = list ? ab_write_list(stdout, &blk, &allow) : ab_write_conf(stdout, &blk, &allow, mode);
	fprintf(stderr, "lines %lu, comments %lu, names %lu, exceptions %lu, skipped %lu, unique %lu, written %ld\n",
		st.lines, st.comments, st.names, st.excepts, st.skipped, (unsigned long)blk.n, n);
	ab_set_free(&blk);
	ab_set_free(&allow);
	return n < 0;
}

#ifdef ADBLOCK_STANDALONE
int main(int argc, char *argv[])
{
	if (argc > 1 && strcmp(argv[1], "convert") == 0)
		return ab_convert_main(argc - 1, argv + 1);
	fprintf(stderr, "usage: %s convert [-l] [-m 0|1] [-a allowlist] file...\n", argv[0]);
	return 2;
}
#else	/* !ADBLOCK_STANDALONE: the router side */

/* always allowed: the router's own names */
static const char *ab_builtin_allow[] = {
	"router.asus.com", "asusrouter.com",
	"dlcdnets.asus.com", "nw-dlcdnet.asus.com", "liveupdate01v2.asus.com",
	"pool.ntp.org", "time.nist.gov", "time.google.com", "time.cloudflare.com",
	"dns.msftncsi.com", "www.msftncsi.com", "www.msftconnecttest.com",
	"raw.githubusercontent.com", "objects.githubusercontent.com",
	NULL
};

static int ab_valid_url(const char *u)
{
	size_t l = strlen(u), i;

	if (l < 12 || l > AB_MAX_URL || strncmp(u, "https://", 8) != 0)
		return 0;
	for (i = 8; i < l; i++) {
		unsigned char c = u[i];

		if (!((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') ||
		      strchr("-._~:/?#[]@!$&()*+,;=%", c)))
			return 0;
	}
	return u[8] != '/' && u[8] != ':' && u[8] != '@';
}

/* host part of a valid URL into the set */
static void ab_allow_url_host(const char *u, struct ab_set *allow)
{
	char host[256], *p;
	struct ab_stats st;

	memset(&st, 0, sizeof(st));
	snprintf(host, sizeof(host), "%s", u + 8);
	host[strcspn(host, "/?#")] = 0;
	if ((p = strrchr(host, '@')) != NULL)
		memmove(host, p + 1, strlen(p));
	host[strcspn(host, ":")] = 0;
	ab_name(host, allow, &st, 1);
}

static unsigned int ab_hash(const char *s)
{
	unsigned int h = 2166136261u;

	while (*s)
		h = (h ^ (unsigned char)*s++) * 16777619u;
	return h;
}

static void ab_status(const char *fmt, ...)
{
	char buf[256];
	va_list ap;

	va_start(ap, fmt);
	vsnprintf(buf, sizeof(buf), fmt, ap);
	va_end(ap);
	nvram_set("adblock_status", buf);
	logmessage("adblock", "%s", buf);
}

static int ab_lock(void)
{
	int fd = open(AB_LOCK, O_RDWR | O_CREAT, 0600);

	if (fd >= 0 && flock(fd, LOCK_EX | LOCK_NB) != 0) {
		close(fd);
		return -1;
	}
	return fd;
}

static int ab_same_file(const char *a, const char *b)
{
	char x[4096], y[4096];
	FILE *fa, *fb;
	size_t na, nb;
	int same = 0;

	if ((fa = fopen(a, "r")) == NULL)
		return 0;
	if ((fb = fopen(b, "r")) == NULL) {
		fclose(fa);
		return 0;
	}
	do {
		na = fread(x, 1, sizeof(x), fa);
		nb = fread(y, 1, sizeof(y), fb);
		if (na != nb || memcmp(x, y, na) != 0)
			goto out;
	} while (na == sizeof(x));
	same = 1;
out:
	fclose(fa);
	fclose(fb);
	return same;
}

/* write with fn to path.tmp, then rename */
static int ab_write_atomic(const char *path, int (*fn)(FILE *, void *), void *arg)
{
	char tmp[128];
	FILE *f;
	int ret;

	snprintf(tmp, sizeof(tmp), "%s.tmp", path);
	if ((f = fopen(tmp, "w")) == NULL)
		return -1;
	ret = fn(f, arg);
	if (fflush(f) != 0 || fsync(fileno(f)) != 0)
		ret = -1;
	if (fclose(f) != 0)
		ret = -1;
	if (ret < 0 || rename(tmp, path) != 0) {
		unlink(tmp);
		return -1;
	}
	return ret;
}

struct ab_lists {
	const struct ab_set *blk, *exc;
};

static int ab_list_writer(FILE *f, void *arg)
{
	struct ab_lists *l = arg;

	return ab_write_list(f, l->blk, l->exc);
}

/* Rebuild the dnsmasq file from the saved list (/tmp, else /jffs) with the
 * current allowlist and mode. restart: restart dnsmasq if it changed.
 * Returns the number of blocked names, -1 on error (old file kept). */
static long ab_build(int restart)
{
	struct ab_set blk, allow;
	struct ab_stats st;
	const char *src = f_exists(AB_LIST) || !nvram_get_int("adblock_jffs") ? AB_LIST : AB_JFFS_LIST;
	char tmp[64], *nv, *p, *url, *argv[] = { "/usr/sbin/dnsmasq", "--test", "-C", tmp, NULL };
	long n = -1;
	FILE *f;
	int k;

	if (!f_exists(src))
		return -1;
	memset(&blk, 0, sizeof(blk));
	memset(&allow, 0, sizeof(allow));
	memset(&st, 0, sizeof(st));
	blk.max = AB_MAX_NAMES;
	mkdir(AB_DIR, 0700);

	/* the saved list's own exceptions go to the allowlist */
	if (ab_parse_file(src, &blk, &allow, &st) != 0 || blk.err || allow.err) {
		ab_status("Error: cannot read %s", src);
		goto out;
	}
	ab_parse_allow(nvram_safe_get("adblock_allow"), &allow);
	for (k = 0; ab_builtin_allow[k]; k++)
		ab_parse_allow(ab_builtin_allow[k], &allow);
	ab_parse_allow(nvram_safe_get("ntp_server0"), &allow);
	ab_parse_allow(nvram_safe_get("ntp_server1"), &allow);
	ab_parse_allow(nvram_safe_get("dns_probe_host"), &allow);
	ab_parse_allow(nvram_safe_get("ddns_hostname_x"), &allow);
	if ((nv = p = strdup(nvram_safe_get("adblock_lists"))) != NULL) {
		while ((url = strsep(&p, "<> \t\r\n")) != NULL)
			if (ab_valid_url(url))
				ab_allow_url_host(url, &allow);
		free(nv);
	}
	ab_set_finish(&blk, 1);
	ab_set_finish(&allow, 1);

	/* own name: "adblock update" and a settings change may build at once */
	snprintf(tmp, sizeof(tmp), AB_CONF_FILE ".%d", (int)getpid());
	if ((f = fopen(tmp, "w")) == NULL)
		goto out;
	n = ab_write_conf(f, &blk, &allow, nvram_get_int("adblock_mode"));
	if (fclose(f) != 0)
		n = -1;
	if (n < 0) {
		ab_status("Error: cannot write %s (out of space?)", AB_CONF_FILE);
		goto fail;
	}
	if (_eval(argv, NULL, 120, NULL) != 0) {
		ab_status("Error: dnsmasq rejects the new list; previous list kept");
		n = -1;
		goto fail;
	}
	if (ab_same_file(tmp, AB_CONF_FILE)) {
		unlink(tmp);
	} else if (rename(tmp, AB_CONF_FILE) != 0) {
		n = -1;
		goto fail;
	} else if (restart)
		notify_rc("restart_dnsmasq");
	nvram_set_int("adblock_count", n);
	goto out;
fail:
	unlink(tmp);
out:
	ab_set_free(&blk);
	ab_set_free(&allow);
	return n;
}

static int ab_fetch(const char *url, const char *path)
{
	char maxsize[16];
	const char *ca = f_exists("/etc/ssl/certs/ca-certificates.crt") ?
		"/etc/ssl/certs/ca-certificates.crt" : "/rom/etc/ssl/certs/ca-certificates.crt";
	char *argv[] = { "/usr/sbin/curl", "-f", "-s", "-L", "-g", "--max-redirs", "5",
		"--proto", "=https", "--proto-redir", "=https", "--tlsv1.2", "--cacert", (char *)ca,
		"--connect-timeout", "20", "--max-time", "300", "--max-filesize", maxsize,
		"-o", (char *)path, "--url", (char *)url, NULL };
	struct stat sb;
	int ret;

	snprintf(maxsize, sizeof(maxsize), "%d", AB_MAX_DOWNLOAD);
	unlink(path);
	ret = _eval(argv, NULL, 330, NULL);
	if (ret == 0 && (stat(path, &sb) != 0 || sb.st_size > AB_MAX_DOWNLOAD))
		ret = 63;	/* as curl's "maximum file size exceeded" */
	return ret;
}

static void ab_cache_name(char *buf, size_t size, unsigned int hash)
{
	snprintf(buf, size, AB_DIR "/l-%08x.lst", hash);
}

/* download one list into its cache file; 0 ok, else curl's exit code, or
 * -1 nothing usable in it, -2 out of memory */
static int ab_get_list(const char *url, const char *cache, struct ab_stats *st)
{
	struct ab_set blk, exc;
	struct ab_lists l = { &blk, &exc };
	const char *dl = AB_DIR "/download.tmp";
	int ret;

	if ((ret = ab_fetch(url, dl)) != 0) {
		unlink(dl);
		return ret;
	}
	memset(&blk, 0, sizeof(blk));
	memset(&exc, 0, sizeof(exc));
	blk.max = AB_MAX_NAMES;
	ab_parse_file(dl, &blk, &exc, st);
	unlink(dl);
	if (blk.err == 2 || exc.err == 2)
		ret = -2;
	else if (blk.n == 0)
		ret = -1;	/* an error page, or not a blocklist */
	else {
		ab_set_finish(&blk, 1);
		ab_set_finish(&exc, 1);
		if (ab_write_atomic(cache, ab_list_writer, &l) < 0)
			ret = -2;
	}
	ab_set_free(&blk);
	ab_set_free(&exc);
	return ret;
}

static int ab_jffs_ok(void)
{
	struct stat a, b;

	/* mounted, i.e. not the directory of the read-only root */
	return nvram_get_int("adblock_jffs") && stat("/jffs", &a) == 0 && stat("/", &b) == 0 &&
	       a.st_dev != b.st_dev;
}

static int ab_copy_writer(FILE *f, void *arg)
{
	char buf[8192];
	size_t n;
	FILE *in = arg;

	while ((n = fread(buf, 1, sizeof(buf), in)) > 0)
		if (fwrite(buf, 1, n, f) != n)
			return -1;
	return ferror(in) ? -1 : 0;
}

static void ab_save_jffs(void)
{
	FILE *in;

	if (!ab_jffs_ok() || ab_same_file(AB_LIST, AB_JFFS_LIST))
		return;
	mkdir(AB_JFFS_DIR, 0700);
	if ((in = fopen(AB_LIST, "r")) == NULL)
		return;
	if (ab_write_atomic(AB_JFFS_LIST, ab_copy_writer, in) < 0)
		logmessage("adblock", "cannot save the list on /jffs");
	fclose(in);
}

static int ab_update(int force)
{
	unsigned int hash[AB_MAX_LISTS];
	char cache[64], path[300], *nv, *p, *url;
	struct ab_set blk, exc;
	struct ab_lists l = { &blk, &exc };
	struct ab_stats st;
	struct stat sb;
	int lock, i, n = 0, total = 0, ok = 0, old = 0, bad = 0, ret;
	long count;
	DIR *dir;
	struct dirent *de;

	if (!is_router_mode() || !nvram_get_int("adblock_enable"))
		return 0;
	if ((lock = ab_lock()) < 0)
		return 0;	/* already running */
	if (!force && stat(AB_STAMP, &sb) == 0 && time(NULL) - sb.st_mtime < AB_FRESH &&
	    time(NULL) >= sb.st_mtime)
		goto unlock;
	if (!nvram_get_int("ntp_ready")) {
		ab_status("Waiting for the time to be set (needed for TLS)");
		goto unlock;
	}
	nvram_set("adblock_state", "1");
	nvram_set_int("adblock_time", time(NULL));
	mkdir(AB_DIR, 0700);
	memset(&blk, 0, sizeof(blk));
	memset(&exc, 0, sizeof(exc));
	memset(&st, 0, sizeof(st));

	if ((nv = p = strdup(nvram_safe_get("adblock_lists"))) == NULL)
		goto done;
	while ((url = strsep(&p, "<> \t\r\n")) != NULL) {
		if (*url == 0)
			continue;
		total++;
		if (!ab_valid_url(url) || n >= AB_MAX_LISTS) {
			logmessage("adblock", "list %d: ignored (not an https URL, or more than %d lists)", total, AB_MAX_LISTS);
			bad++;
			continue;
		}
		hash[n] = ab_hash(url);
		ab_cache_name(cache, sizeof(cache), hash[n++]);
		ret = ab_get_list(url, cache, &st);
		if (ret == 0) {
			ok++;
			continue;
		}
		if (f_exists(cache))
			old++;
		else
			bad++;
		logmessage("adblock", "%s: %s%s", url,
			ret == -1 ? "no domains in it" : ret == -2 ? "out of memory or space" :
			ret == 22 ? "HTTP error" : ret == 28 ? "timeout" : ret == 60 ? "TLS certificate not valid" :
			ret == 63 ? "larger than 20 MB" : ret == 6 ? "host not found" : "download failed",
			f_exists(cache) ? ", using the previous copy" : "");
	}
	free(nv);

	/* drop lists no longer configured */
	if ((dir = opendir(AB_DIR)) != NULL) {
		while ((de = readdir(dir)) != NULL) {
			unsigned int h;
			char c;

			if (sscanf(de->d_name, "l-%8x.ls%c", &h, &c) != 2 || c != 't' || strlen(de->d_name) != 14)
				continue;
			for (i = 0; i < n && hash[i] != h; i++)
				;
			if (i == n) {
				snprintf(path, sizeof(path), AB_DIR "/%s", de->d_name);
				unlink(path);
			}
		}
		closedir(dir);
	}

	/* merge */
	memset(&st, 0, sizeof(st));
	blk.max = AB_MAX_NAMES;
	for (i = 0; i < n; i++) {
		ab_cache_name(cache, sizeof(cache), hash[i]);
		if (f_exists(cache))
			ab_parse_file(cache, &blk, &exc, &st);
		if (blk.err)
			break;
	}
	if (blk.err) {
		ab_status(blk.err == 1 ? "Failed: more than %d domains; previous list kept" :
			  "Failed: out of memory; previous list kept", AB_MAX_NAMES);
		goto done;
	}
	if (blk.n == 0) {
		ab_status("Failed: no list could be downloaded%s", f_exists(AB_CONF_FILE) ? "; previous list kept" : "");
		goto done;
	}
	ab_set_finish(&blk, 1);
	ab_set_finish(&exc, 1);
	if (ab_write_atomic(AB_LIST, ab_list_writer, &l) < 0) {
		ab_status("Failed: cannot write %s (out of space?)", AB_LIST);
		goto done;
	}
	ab_set_free(&blk);
	ab_set_free(&exc);
	ab_save_jffs();
	unlink(AB_STAMP);
	f_write(AB_STAMP, NULL, 0, 0, 0600);

	if ((count = ab_build(1)) < 0)
		goto done;	/* status set */
	if (bad || old)
		ab_status("Partial: %ld domains; %d of %d lists failed%s", count, bad + old, total,
			  old ? " (previous copy used)" : "");
	else
		ab_status("OK: %ld domains from %d list%s", count, ok, ok == 1 ? "" : "s");
done:
	ab_set_free(&blk);
	ab_set_free(&exc);
	nvram_set("adblock_state", "0");
unlock:
	close(lock);
	return 0;
}

/* remove the generated files (adblock off) */
static void ab_clean(void)
{
	DIR *dir;
	struct dirent *de;
	char path[300];

	if ((dir = opendir(AB_DIR)) == NULL)
		return;
	while ((de = readdir(dir)) != NULL) {
		if (de->d_name[0] == '.' && (de->d_name[1] == 0 || (de->d_name[1] == '.' && de->d_name[2] == 0)))
			continue;
		snprintf(path, sizeof(path), AB_DIR "/%s", de->d_name);
		unlink(path);
	}
	closedir(dir);
	rmdir(AB_DIR);
}

/* start_dnsmasq: include the blocklist (after boot, built from /jffs) */
void adblock_dnsmasq(FILE *fp)
{
	if (!is_router_mode() || !nvram_get_int("adblock_enable"))
		return;
	if (!f_exists(AB_CONF_FILE))
		ab_build(0);
	if (f_exists(AB_CONF_FILE))
		fprintf(fp, "conf-file=%s\n", AB_CONF_FILE);
}

/* daily download, at adblock_update o'clock */
void adblock_cron(void)
{
	char buf[64], *v = nvram_safe_get("adblock_update"), *mac = get_lan_hwaddr();
	int hour = atoi(v), min = 0;

	eval("cru", "d", "AdBlock");
	if (!is_router_mode() || !nvram_get_int("adblock_enable") || *v == 0 || hour < 0 || hour > 23)
		return;
	/* spread the routers over the hour */
	while (mac && *mac)
		min += (unsigned char)*mac++;
	snprintf(buf, sizeof(buf), "%d %d * * * /sbin/adblock update", min % 60, hour);
	eval("cru", "a", "AdBlock", buf);
}

/* restart_adblock: settings changed. The caller restarts dnsmasq. */
void start_adblock(void)
{
	adblock_cron();
	if (!nvram_get_int("adblock_jffs"))
		unlink(AB_JFFS_LIST);
	if (!is_router_mode() || !nvram_get_int("adblock_enable")) {
		ab_clean();
		nvram_set("adblock_count", "0");
		nvram_set("adblock_status", "");
		return;
	}
	if (ab_build(0) < 0 && !f_exists(AB_LIST) && !f_exists(AB_JFFS_LIST))
		nvram_set("adblock_status", "No list yet: downloading");
	if (!f_exists(AB_LIST) || !f_exists(AB_STAMP))
		xstart("adblock", "update");
}

/* WAN up and first NTP sync: download if due */
void adblock_check(void)
{
	if (is_router_mode() && nvram_get_int("adblock_enable") && nvram_get_int("ntp_ready"))
		xstart("adblock", "update");
}

int adblock_main(int argc, char *argv[])
{
	long n;

	if (argc > 1 && strcmp(argv[1], "update") == 0)
		return ab_update(argc > 2 && strcmp(argv[2], "-f") == 0);
	if (argc > 1 && strcmp(argv[1], "build") == 0) {
		if ((n = ab_build(1)) < 0)
			return 1;
		printf("%ld domains\n", n);
		return 0;
	}
	if (argc > 1 && strcmp(argv[1], "convert") == 0)
		return ab_convert_main(argc - 1, argv + 1);
	fprintf(stderr, "usage: adblock update [-f] | build | convert [-l] [-m 0|1] [-a allowlist] file...\n");
	return 2;
}
#endif	/* ADBLOCK_STANDALONE */
