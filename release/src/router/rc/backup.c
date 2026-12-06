/*
 * Blue Cave NG: scheduled settings backup and restore.
 *
 * A backup is a pair of files in backup_dir (default /jffs/backups, or a
 * directory on a mounted USB disk under /tmp/mnt):
 *   ngbackup_<productid>_<YYYYmmdd-HHMMSS>.CFG       `nvram save` output, the
 *                                                     same format as
 *                                                     Administration > Save setting
 *   ngbackup_<productid>_<YYYYmmdd-HHMMSS>.jffs.tgz  tarball of /jffs (optional)
 * Both are mode 0600. The last backup_keep (default 5) are kept.
 *
 * Nothing outside nvram and /jffs goes into a backup. Excluded from the
 * tarball: the backup directory itself, the files listed in jffs_skip_top /
 * jffs_skip_sub (logs, traffic/AiProtection databases, signature engine,
 * Entware) and anything on another filesystem.
 *
 * nvram:
 *   backup_enable  0/1   scheduled backup
 *   backup_freq    0 daily, 1 weekly
 *   backup_day     0-6 (Sunday = 0), weekly only
 *   backup_hour, backup_min
 *   backup_dir     target directory
 *   backup_keep    1-30
 *   backup_jffs    0/1   include /jffs
 *
 * Usage (rc applet):
 *   ngbackup run                  make a backup now (cron, service run_backup)
 *   ngbackup list                 JSON for the web page
 *   ngbackup check <id> [jffs]    exit 0 if <id> can be restored here
 *   ngbackup restore <id> [jffs]  restore nvram (and /jffs), commit, reboot
 * rc services: restart_backup (cron job), run_backup, restore_backup <id> <0|1>.
 */

#include "rc.h"
#include <stdio.h>
#include <stdarg.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <fcntl.h>
#include <errno.h>
#include <ctype.h>
#include <time.h>
#include <dirent.h>
#include <fnmatch.h>
#include <glob.h>
#include <limits.h>
#include <sys/types.h>
#include <sys/stat.h>
#include <sys/statvfs.h>
#include <sys/file.h>

#ifndef NGB_JFFS
#define NGB_JFFS	"/jffs"
#endif
#ifndef NGB_USB_ROOT
#define NGB_USB_ROOT	"/tmp/mnt"
#endif
#ifndef NGB_TMP
#define NGB_TMP		"/tmp"
#endif
#ifndef NGB_NVRAM
#define NGB_NVRAM	"/bin/nvram"
#endif
#ifndef NGB_TAR
#define NGB_TAR		"/bin/tar"
#endif
#ifndef NGB_SELF
#define NGB_SELF	"/sbin/ngbackup"
#endif

#define NGB_DEFAULT_DIR	NGB_JFFS "/backups"
#define NGB_PREFIX	"ngbackup_"
#define NGB_CFG		".CFG"
#define NGB_TGZ		".jffs.tgz"
#define NGB_LOCK	NGB_TMP "/.ngbackup.lock"
#define NGB_STATUS	NGB_TMP "/ngbackup.status"
#define NGB_JFFS_MIN_FREE	(1024 * 1024)
#define NGB_USB_MIN_FREE	(64 * 1024)
#define NGB_KEEP_MAX	30
#define NGB_MAX_ITEMS	256
#define NGB_ID_LEN	64
#define NGB_CFG_MAX	(1024 * 1024)
#define NGB_CRU_ID	"NGBackup"

/* same header as nvram/nvram.c */
#define NGB_HDR_OLD	"HDR1"
#ifdef RTCONFIG_DSL
#define NGB_HDR_NEW	"N55U"
#elif defined(RTCONFIG_QCA)
#define NGB_HDR_NEW	"AC55U"
#elif defined(RTCONFIG_LANTIQ)
#define NGB_HDR_NEW	"BLUE"
#else
#define NGB_HDR_NEW	"HDR2"
#endif

/* top-level /jffs entries left out (fnmatch) */
static const char *jffs_skip_top[] = {
	"syslog.log", "syslog.log-*",	/* logs */
	"db_*.tgz",			/* Lantiq Wi-Fi db, removed by a settings restore anyway */
	"TM",				/* TrendMicro engine and signatures, downloaded again */
	"opt", "entware",		/* Entware */
	".tordb", "oops", "pppoe.pcap", "lost+found", "core*",
	".ngbackup.*",
	NULL
};
/* deeper paths left out (busybox tar -X, matched from the start of a member name) */
static const char *jffs_skip_sub[] = {
	".sys/RA_SQLite", ".sys/TrafficAnalyzer", ".sys/WebHistory",
	".sys/AiProtectionMonitor", ".sys/nc", ".sys/diag_db",
	NULL
};

enum { NGB_KIND_JFFS = 1, NGB_KIND_USB = 2 };

static char ngb_err[160];

static void ngb_seterr(const char *fmt, ...) __attribute__((format(printf, 1, 2)));
static void ngb_seterr(const char *fmt, ...)
{
	va_list ap;

	va_start(ap, fmt);
	vsnprintf(ngb_err, sizeof(ngb_err), fmt, ap);
	va_end(ap);
}

static void ngb_status(int ok, const char *msg)
{
	char buf[256];
	time_t now = time(NULL);
	struct tm tm;

	localtime_r(&now, &tm);
	snprintf(buf, sizeof(buf), "%d %04d-%02d-%02d %02d:%02d:%02d %s\n", ok,
		tm.tm_year + 1900, tm.tm_mon + 1, tm.tm_mday, tm.tm_hour, tm.tm_min, tm.tm_sec, msg);
	f_write_string(NGB_STATUS, buf, 0, 0);
}

/* a mount point: different device from its parent, or the root */
static int ngb_is_mnt(const char *path)
{
	char parent[PATH_MAX];
	struct stat a, b;

	if (stat(path, &a) != 0 || !S_ISDIR(a.st_mode))
		return 0;
	snprintf(parent, sizeof(parent), "%s/..", path);
	if (stat(parent, &b) != 0)
		return 0;
	return a.st_dev != b.st_dev || a.st_ino == b.st_ino;
}

static int ngb_jffs_ok(void)
{
	return ngb_is_mnt(NGB_JFFS);
}

/* "ngbackup_<tag>_<YYYYmmdd-HHMMSS>"; tag [A-Za-z0-9-]{1,32} */
static int ngb_valid_id(const char *id)
{
	const char *p, *us;
	size_t n, i;

	if (!id || strncmp(id, NGB_PREFIX, sizeof(NGB_PREFIX) - 1))
		return 0;
	p = id + sizeof(NGB_PREFIX) - 1;
	us = strrchr(p, '_');
	if (!us || us == p || us - p > 32)
		return 0;
	for (; p < us; p++)
		if (!isalnum((unsigned char) *p) && *p != '-')
			return 0;
	p = us + 1;
	n = strlen(p);
	if (n != 15 || p[8] != '-')
		return 0;
	for (i = 0; i < n; i++)
		if (i != 8 && !isdigit((unsigned char) p[i]))
			return 0;
	return 1;
}

static void ngb_tag(char *out, size_t len)
{
	const char *p = nvram_safe_get("productid");
	size_t i = 0;

	for (; *p && i + 1 < len && i < 32; p++)
		out[i++] = (isalnum((unsigned char) *p) || *p == '-') ? *p : '-';
	out[i] = 0;
	if (!i)
		strlcpy(out, "router", len);
}

/* mkdir -p below an existing base, mode 0700 for new directories */
static int ngb_mkdirs(const char *base, const char *path)
{
	char buf[PATH_MAX];
	size_t blen = strlen(base);
	char *p;

	if (strlcpy(buf, path, sizeof(buf)) >= sizeof(buf))
		return -1;
	for (p = buf + blen + 1; ; p++) {
		if (*p == '/' || *p == 0) {
			char c = *p;

			*p = 0;
			if (mkdir(buf, 0700) != 0 && errno != EEXIST)
				return -1;
			*p = c;
			if (!c)
				break;
		}
	}
	return 0;
}

/*
 * Resolve backup_dir (created if needed) into dir; returns NGB_KIND_* or -1.
 * Allowed: a directory below /jffs (JFFS mounted), or /tmp/mnt/<disk>[/...]
 * (/mnt/... accepted as an alias) where /tmp/mnt/<disk> is a mount point.
 * With create == 0 nothing is created (listing / restore).
 */
static int ngb_dir(char *dir, size_t len, int create)
{
	char raw[PATH_MAX], base[PATH_MAX], real[PATH_MAX], rbase[PATH_MAX];
	const char *p, *seg;
	int kind;
	size_t n;
	struct stat st;

	p = nvram_safe_get("backup_dir");
	if (!*p)
		p = NGB_DEFAULT_DIR;
	if (!strncmp(p, "/mnt/", 5))
		snprintf(raw, sizeof(raw), NGB_USB_ROOT "%s", p + 4);
	else
		strlcpy(raw, p, sizeof(raw));
	n = strlen(raw);
	while (n > 1 && raw[n - 1] == '/')
		raw[--n] = 0;
	if (n >= 200 || raw[0] != '/') {
		ngb_seterr("invalid backup directory");
		return -1;
	}
	for (p = raw; *p; p++) {
		if ((unsigned char) *p < 0x20 || *p == 0x7f || strchr("\"'\\`*?[]$", *p)) {
			ngb_seterr("invalid character in backup directory");
			return -1;
		}
	}
	/* no empty, "." or ".." components */
	for (seg = raw + 1; ; ) {
		const char *e = strchr(seg, '/');
		size_t sl = e ? (size_t) (e - seg) : strlen(seg);

		if (sl == 0 || (sl == 1 && seg[0] == '.') || (sl == 2 && seg[0] == '.' && seg[1] == '.')) {
			ngb_seterr("invalid backup directory");
			return -1;
		}
		if (!e)
			break;
		seg = e + 1;
	}

	if (!strncmp(raw, NGB_JFFS "/", sizeof(NGB_JFFS))) {
		kind = NGB_KIND_JFFS;
		strlcpy(base, NGB_JFFS, sizeof(base));
		if (!ngb_jffs_ok()) {
			ngb_seterr("JFFS is not mounted");
			return -1;
		}
	}
	else if (!strncmp(raw, NGB_USB_ROOT "/", sizeof(NGB_USB_ROOT))) {
		const char *disk = raw + sizeof(NGB_USB_ROOT);
		const char *e = strchr(disk, '/');

		kind = NGB_KIND_USB;
		snprintf(base, sizeof(base), "%.*s", (int) (e ? (size_t) (e - raw) : strlen(raw)), raw);
		if (!ngb_is_mnt(base)) {
			ngb_seterr("USB disk not mounted");
			return -1;
		}
	}
	else {
		ngb_seterr("backup directory must be under " NGB_JFFS "/ or " NGB_USB_ROOT "/");
		return -1;
	}

	if (create && strcmp(raw, base) && ngb_mkdirs(base, raw) != 0) {
		ngb_seterr("cannot create backup directory");
		return -1;
	}
	if (!realpath(raw, real) || !realpath(base, rbase)) {
		ngb_seterr("backup directory not found");
		return -1;
	}
	/* symlinks must not lead out of the base filesystem */
	n = strlen(rbase);
	if (strncmp(real, rbase, n) || (real[n] != '/' && real[n] != 0) ||
	    (kind == NGB_KIND_JFFS && real[n] == 0)) {
		ngb_seterr("backup directory leaves %s", base);
		return -1;
	}
	if (stat(real, &st) != 0 || !S_ISDIR(st.st_mode)) {
		ngb_seterr("backup directory not found");
		return -1;
	}
	strlcpy(dir, real, len);
	return kind;
}

static int ngb_lock(void)
{
	int fd = open(NGB_LOCK, O_RDWR | O_CREAT, 0600);

	if (fd < 0)
		return -1;
	if (flock(fd, LOCK_EX | LOCK_NB) != 0) {
		close(fd);
		return -1;
	}
	return fd;
}

static long long ngb_fsize(const char *path)
{
	struct stat st;

	if (stat(path, &st) != 0 || !S_ISREG(st.st_mode))
		return -1;
	return st.st_size;
}

/* newest first: by the "YYYYmmdd-HHMMSS" suffix, then by name */
static int ngb_cmp_desc(const void *a, const void *b)
{
	const char *x = *(char * const *) a, *y = *(char * const *) b;
	size_t lx = strlen(x), ly = strlen(y);
	int r = strcmp(y + ly - 15, x + lx - 15);

	return r ? r : strcmp(y, x);
}

/*
 * Backup ids in dir, newest first (ids sort by time within one tag).
 * tag != NULL: only that product tag. Returns count; ids malloc'ed.
 */
static int ngb_scan(const char *dir, const char *tag, char **ids, int max)
{
	DIR *d;
	struct dirent *de;
	int n = 0;
	char id[NGB_ID_LEN + 8], pre[64];
	size_t l;

	if (!(d = opendir(dir)))
		return 0;
	if (tag)
		snprintf(pre, sizeof(pre), NGB_PREFIX "%s_", tag);
	while ((de = readdir(d)) != NULL && n < max) {
		l = strlen(de->d_name);
		if (l <= sizeof(NGB_CFG) - 1 || l >= sizeof(id) ||
		    strcmp(de->d_name + l - (sizeof(NGB_CFG) - 1), NGB_CFG))
			continue;
		snprintf(id, sizeof(id), "%.*s", (int) (l - (sizeof(NGB_CFG) - 1)), de->d_name);
		if (!ngb_valid_id(id) || (tag && strncmp(id, pre, strlen(pre))))
			continue;
		if ((ids[n] = strdup(id)) != NULL)
			n++;
	}
	closedir(d);
	qsort(ids, n, sizeof(char *), ngb_cmp_desc);
	return n;
}

static void ngb_free(char **ids, int n)
{
	while (n > 0)
		free(ids[--n]);
}

static void ngb_path(char *out, size_t len, const char *dir, const char *id, const char *ext)
{
	snprintf(out, len, "%s/%s%s", dir, id, ext);
}

/* bytes rotation to keep "keep" sets would free (dry) or frees (!dry) */
static long long ngb_rotate(const char *dir, const char *tag, int keep, int dry)
{
	char *ids[NGB_MAX_ITEMS], path[PATH_MAX], pre[64], name[NGB_ID_LEN + 16];
	int n, i;
	long long freed = 0, s;
	DIR *d;
	struct dirent *de;

	n = ngb_scan(dir, tag, ids, NGB_MAX_ITEMS);
	for (i = keep; i < n; i++) {
		ngb_path(path, sizeof(path), dir, ids[i], NGB_CFG);
		if ((s = ngb_fsize(path)) > 0)
			freed += s;
		if (!dry)
			unlink(path);
		ngb_path(path, sizeof(path), dir, ids[i], NGB_TGZ);
		if ((s = ngb_fsize(path)) > 0)
			freed += s;
		if (!dry)
			unlink(path);
	}

	/* tarballs whose .CFG is gone and copies left by an interrupted backup */
	if (!dry && (d = opendir(dir)) != NULL) {
		snprintf(pre, sizeof(pre), NGB_PREFIX "%s_", tag);
		while ((de = readdir(d)) != NULL) {
			size_t l = strlen(de->d_name);

			if (de->d_name[0] == '.' && !strncmp(de->d_name + 1, pre, strlen(pre)) &&
			    l > 5 && !strcmp(de->d_name + l - 5, ".part")) {
				snprintf(path, sizeof(path), "%s/%s", dir, de->d_name);
				unlink(path);
				continue;
			}
			if (strncmp(de->d_name, pre, strlen(pre)) || l <= sizeof(NGB_TGZ) - 1 || l >= sizeof(name) ||
			    strcmp(de->d_name + l - (sizeof(NGB_TGZ) - 1), NGB_TGZ))
				continue;
			snprintf(name, sizeof(name), "%.*s", (int) (l - (sizeof(NGB_TGZ) - 1)), de->d_name);
			if (!ngb_valid_id(name))
				continue;
			ngb_path(path, sizeof(path), dir, name, NGB_CFG);
			if (access(path, F_OK) != 0) {
				ngb_path(path, sizeof(path), dir, name, NGB_TGZ);
				unlink(path);
			}
		}
		closedir(d);
	}
	ngb_free(ids, n);
	return freed;
}

/* copy src to dst (created 0600, must not exist) */
static int ngb_copy(const char *src, const char *dst)
{
	char buf[16384];
	int in, out, ok = 0;
	ssize_t r;

	if ((in = open(src, O_RDONLY)) < 0)
		return -1;
	if ((out = open(dst, O_WRONLY | O_CREAT | O_EXCL, 0600)) < 0) {
		close(in);
		return -1;
	}
	while ((r = read(in, buf, sizeof(buf))) > 0) {
		char *p = buf;

		while (r > 0) {
			ssize_t w = write(out, p, r);

			if (w <= 0) {
				ok = -1;
				goto done;
			}
			p += w;
			r -= w;
		}
	}
	if (r < 0)
		ok = -1;
	if (fsync(out) != 0)
		ok = -1;
done:
	if (close(out) != 0)
		ok = -1;
	close(in);
	if (ok != 0)
		unlink(dst);
	return ok;
}

/* move a finished file from the staging dir into place as dst (0600) */
static int ngb_install(const char *src, const char *dir, const char *id, const char *ext, int same_fs)
{
	char dst[PATH_MAX], part[PATH_MAX];

	ngb_path(dst, sizeof(dst), dir, id, ext);
	if (access(dst, F_OK) == 0) {
		errno = EEXIST;
		return -1;
	}
	chmod(src, 0600);
	if (same_fs)
		return rename(src, dst);
	snprintf(part, sizeof(part), "%s/.%s%s.part", dir, id, ext);
	unlink(part);
	if (ngb_copy(src, part) != 0)
		return -1;
	if (rename(part, dst) != 0) {
		unlink(part);
		return -1;
	}
	return 0;
}

/* first line of a file into buf (for tar's error message) */
static void ngb_first_line(const char *path, char *buf, size_t len)
{
	FILE *fp;
	char *p;

	buf[0] = 0;
	if ((fp = fopen(path, "r")) != NULL) {
		if (fgets(buf, len, fp) && (p = strpbrk(buf, "\r\n")))
			*p = 0;
		fclose(fp);
	}
}

static int ngb_skip_top(const char *name)
{
	int i;

	for (i = 0; jffs_skip_top[i]; i++)
		if (fnmatch(jffs_skip_top[i], name, 0) == 0)
			return 1;
	return 0;
}

/* tar /jffs into tgz; skip_rel: backup dir relative to /jffs (or NULL) */
static int ngb_tar_jffs(const char *stage, const char *tgz, const char *skip_rel)
{
	char *argv[8 + NGB_MAX_ITEMS + 1], excl[PATH_MAX], errf[PATH_MAX], msg[128], top[NAME_MAX + 1];
	char *names[NGB_MAX_ITEMS];
	struct stat jst, st;
	DIR *d;
	struct dirent *de;
	FILE *fp;
	int n = 0, argc = 0, i, r;
	size_t tl = 0;

	if (stat(NGB_JFFS, &jst) != 0 || !(d = opendir(NGB_JFFS)))
		return -1;
	if (skip_rel) {
		tl = strcspn(skip_rel, "/");
		snprintf(top, sizeof(top), "%.*s", (int) tl, skip_rel);
	}
	while ((de = readdir(d)) != NULL) {
		char p[PATH_MAX];

		if (!strcmp(de->d_name, ".") || !strcmp(de->d_name, ".."))
			continue;
		if (ngb_skip_top(de->d_name))
			continue;
		/* the backup directory itself (when it sits at the top) */
		if (skip_rel && skip_rel[tl] == 0 && !strcmp(de->d_name, top))
			continue;
		snprintf(p, sizeof(p), NGB_JFFS "/%s", de->d_name);
		if (lstat(p, &st) != 0 || st.st_dev != jst.st_dev || S_ISSOCK(st.st_mode) || S_ISFIFO(st.st_mode))
			continue;
		if (n >= NGB_MAX_ITEMS)
			break;
		if ((names[n] = strdup(de->d_name)) != NULL)
			n++;
	}
	closedir(d);
	if (n == 0)
		return 1;	/* nothing to save */

	snprintf(excl, sizeof(excl), "%s/exclude", stage);
	if (!(fp = fopen(excl, "w"))) {
		ngb_free(names, n);
		return -1;
	}
	for (i = 0; jffs_skip_sub[i]; i++)
		fprintf(fp, "%s\n", jffs_skip_sub[i]);
	if (skip_rel && skip_rel[tl] != 0)
		fprintf(fp, "%s\n", skip_rel);
	fclose(fp);

	argv[argc++] = NGB_TAR;
	argv[argc++] = "-czf";
	argv[argc++] = (char *) tgz;
	argv[argc++] = "-C";
	argv[argc++] = NGB_JFFS;
	argv[argc++] = "-X";
	argv[argc++] = excl;
	for (i = 0; i < n; i++)
		argv[argc++] = names[i];
	argv[argc] = NULL;

	snprintf(errf, sizeof(errf), ">%s/tar.err", stage);
	r = _eval(argv, errf, 0, NULL);
	ngb_free(names, n);
	unlink(excl);
	if (r != 0 || ngb_fsize(tgz) <= 0) {
		ngb_first_line(errf + 1, msg, sizeof(msg));
		ngb_seterr("tar of " NGB_JFFS " failed (%d)%s%s", r, msg[0] ? ": " : "", msg);
		unlink(errf + 1);
		return -1;
	}
	unlink(errf + 1);
	return 0;
}

static void ngb_rmstage(const char *stage)
{
	static const char *files[] = { "settings.CFG", "jffs.tgz", "exclude", "tar.err", NULL };
	char p[PATH_MAX];
	int i;

	for (i = 0; files[i]; i++) {
		snprintf(p, sizeof(p), "%s/%s", stage, files[i]);
		unlink(p);
	}
	rmdir(stage);
}

static int ngb_run(void)
{
	char dir[PATH_MAX], stage[PATH_MAX], cfg[PATH_MAX], tgz[PATH_MAX], tag[40], id[NGB_ID_LEN];
	char msg[200], *argv[4];
	const char *skip_rel = NULL;
	int kind, keep, lock, have_tgz = 0, r, ret = -1;
	long long need, cfgsz, tgzsz = 0;
	struct statvfs vfs;
	unsigned long long avail;
	time_t now;
	struct tm tm;

	if ((lock = ngb_lock()) < 0) {
		logmessage("backup", "a backup or restore is already running");
		return 1;
	}

	now = time(NULL);
	localtime_r(&now, &tm);
	if (tm.tm_year + 1900 < 2020) {
		ngb_seterr("clock not set yet");
		goto out;
	}
	if ((kind = ngb_dir(dir, sizeof(dir), 1)) < 0)
		goto out;
	keep = nvram_get_int("backup_keep");
	if (keep < 1)
		keep = 5;
	if (keep > NGB_KEEP_MAX)
		keep = NGB_KEEP_MAX;
	ngb_tag(tag, sizeof(tag));
	snprintf(id, sizeof(id), NGB_PREFIX "%s_%04d%02d%02d-%02d%02d%02d", tag,
		tm.tm_year + 1900, tm.tm_mon + 1, tm.tm_mday, tm.tm_hour, tm.tm_min, tm.tm_sec);

	/* stage in RAM for /jffs (to measure before writing there), on the disk for USB */
	snprintf(stage, sizeof(stage), "%s/.ngbackup.XXXXXX", kind == NGB_KIND_JFFS ? NGB_TMP : dir);
	if (!mkdtemp(stage)) {
		ngb_seterr("cannot create staging directory");
		goto out;
	}
	chmod(stage, 0700);
	snprintf(cfg, sizeof(cfg), "%s/settings.CFG", stage);
	snprintf(tgz, sizeof(tgz), "%s/jffs.tgz", stage);

	argv[0] = NGB_NVRAM;
	argv[1] = "save";
	argv[2] = cfg;
	argv[3] = NULL;
	_eval(argv, NULL, 0, NULL);
	if ((cfgsz = ngb_fsize(cfg)) < 8) {
		ngb_seterr("nvram save failed");
		goto clean;
	}
	chmod(cfg, 0600);

	if (nvram_get_int("backup_jffs") && ngb_jffs_ok()) {
		if (kind == NGB_KIND_JFFS) {
			char rjffs[PATH_MAX];

			if (realpath(NGB_JFFS, rjffs) && !strncmp(dir, rjffs, strlen(rjffs)) && dir[strlen(rjffs)] == '/')
				skip_rel = dir + strlen(rjffs) + 1;
		}
		r = ngb_tar_jffs(stage, tgz, skip_rel);
		if (r < 0) {
			if (!ngb_err[0])
				ngb_seterr("tar of " NGB_JFFS " failed");
			goto clean;
		}
		if (r == 0) {
			have_tgz = 1;
			chmod(tgz, 0600);
			tgzsz = ngb_fsize(tgz);
		}
	}

	need = cfgsz + tgzsz;
	if (statvfs(dir, &vfs) != 0) {
		ngb_seterr("cannot read free space");
		goto clean;
	}
	avail = (unsigned long long) vfs.f_bavail * vfs.f_bsize;
	if (kind == NGB_KIND_JFFS) {
		if (avail < (unsigned long long) need + NGB_JFFS_MIN_FREE) {
			/* would dropping the oldest sets (they go anyway) make room? */
			long long freeable = ngb_rotate(dir, tag, keep - 1, 1);

			if (avail + freeable < (unsigned long long) need + NGB_JFFS_MIN_FREE) {
				ngb_seterr("not enough space on " NGB_JFFS ": %llu KB free, backup needs %lld KB + 1024 KB reserve",
					avail >> 10, (need + 1023) >> 10);
				goto clean;
			}
			ngb_rotate(dir, tag, keep - 1, 0);
		}
	}
	else if (avail < (unsigned long long) need + NGB_USB_MIN_FREE) {
		ngb_seterr("not enough space on the disk");
		goto clean;
	}

	/* tarball first: the .CFG marks a complete backup */
	if (have_tgz && ngb_install(tgz, dir, id, NGB_TGZ, kind == NGB_KIND_USB) != 0) {
		ngb_seterr("writing the /jffs tarball failed (%s)", strerror(errno));
		goto clean;
	}
	if (ngb_install(cfg, dir, id, NGB_CFG, kind == NGB_KIND_USB) != 0) {
		char p[PATH_MAX];

		ngb_seterr("writing the settings file failed (%s)", strerror(errno));
		if (have_tgz) {
			ngb_path(p, sizeof(p), dir, id, NGB_TGZ);
			unlink(p);
		}
		goto clean;
	}
	ngb_rotate(dir, tag, keep, 0);
	sync();
	ret = 0;
	snprintf(msg, sizeof(msg), "saved %s (%lld KB%s) in %s", id, (need + 1023) >> 10,
		have_tgz ? ", with JFFS" : "", dir);
	logmessage("backup", "%s", msg);
	ngb_status(1, msg);

clean:
	ngb_rmstage(stage);
out:
	if (ret != 0) {
		snprintf(msg, sizeof(msg), "backup failed: %s", ngb_err[0] ? ngb_err : "unknown error");
		logmessage("backup", "%s", msg);
		ngb_status(0, msg);
	}
	close(lock);
	return ret ? 1 : 0;
}

/*
 * Product of a settings file: decode it the way nvram_restore_new() does and
 * return the productid value. 0 ok, -1 unreadable, -2 not a settings file,
 * -3 no productid.
 */
static int ngb_cfg_product(const char *path, char *prod, size_t len)
{
	unsigned char hdr[8], *buf;
	FILE *fp;
	size_t n, i, s;
	int newfmt, ret = -3;

	if (!(fp = fopen(path, "r")))
		return -1;
	if (fread(hdr, 1, 8, fp) != 8) {
		fclose(fp);
		return -2;
	}
	if (!memcmp(hdr, NGB_HDR_NEW, 4))
		newfmt = 1;
	else if (!memcmp(hdr, NGB_HDR_OLD, 4))
		newfmt = 0;
	else {
		fclose(fp);
		return -2;
	}
	if (!(buf = malloc(NGB_CFG_MAX + 1))) {
		fclose(fp);
		return -1;
	}
	n = fread(buf, 1, NGB_CFG_MAX, fp);
	fclose(fp);
	for (i = 0; newfmt && i < n; i++)
		buf[i] = (buf[i] > 0xfc) ? 0 : (unsigned char) (0xff + hdr[7] - buf[i]);
	buf[n] = 0;
	for (s = 0; s < n; s += strlen((char *) buf + s) + 1) {
		if (!strncmp((char *) buf + s, "productid=", 10)) {
			strlcpy(prod, (char *) buf + s + 10, len);
			ret = 0;
			break;
		}
	}
	free(buf);
	return ret;
}

/*
 * Is any existing path matching the glob pattern a symlink? busybox tar
 * lists a name with control or non-printable characters with a '?' for
 * each of them (CVE-2025-46394 fix), so such a listed name stands for
 * every name that has any characters in those places.
 */
static int ngb_glob_symlink(const char *path)
{
	char pat[2 * PATH_MAX];
	char *d = pat;
	glob_t g;
	struct stat st;
	size_t i;
	int r = 0;

	for (; *path && d < pat + sizeof(pat) - 3; path++) {
		if (*path == '?') {
			*d++ = '*';
			continue;
		}
		if (*path == '*' || *path == '[' || *path == '\\')
			*d++ = '\\';
		*d++ = *path;
	}
	*d = 0;
	if (glob(pat, 0, NULL, &g) != 0)
		return 0;
	for (i = 0; i < g.gl_pathc; i++)
		if (lstat(g.gl_pathv[i], &st) == 0 && S_ISLNK(st.st_mode))
			r = 1;
	globfree(&g);
	return r;
}

/* is any leading component of name (below /jffs) an existing symlink? */
static int ngb_jffs_symlink_prefix(const char *name)
{
	char p[PATH_MAX];
	const char *s;
	struct stat st;

	for (s = strchr(name, '/'); s; s = strchr(s + 1, '/')) {
		snprintf(p, sizeof(p), NGB_JFFS "/%.*s", (int) (s - name), name);
		if (strchr(p, '?') ? ngb_glob_symlink(p) : (lstat(p, &st) == 0 && S_ISLNK(st.st_mode)))
			return 1;
	}
	return 0;
}

/*
 * The tarball may only write below /jffs: no absolute or ".." member names,
 * no member below a symlink from the archive or an existing one in /jffs,
 * no hard link to an absolute or ".." target. 0 ok, -1 unreadable, -2 unsafe.
 */
static int ngb_tgz_check(const char *tgz)
{
	char cmd[PATH_MAX + 32], line[PATH_MAX + 64], *links[NGB_MAX_ITEMS];
	int nlinks = 0, ret = 0, lines = 0, i;
	FILE *fp;

	if (strchr(tgz, '\''))
		return -1;
	snprintf(cmd, sizeof(cmd), NGB_TAR " -tvzf '%s' 2>/dev/null", tgz);
	if (!(fp = popen(cmd, "r")))
		return -1;
	while (fgets(line, sizeof(line), fp)) {
		char *p = line, *name, *arrow, *q;
		int f;
		size_t l = strlen(line);

		if (l && line[l - 1] == '\n')
			line[--l] = 0;
		lines++;
		/* "<mode> <uid>/<gid> <size> <date> <time> <name>[ -> <target>]" */
		for (f = 0; f < 5 && p; f++) {
			p = strchr(p, ' ');
			while (p && *p == ' ')
				p++;
		}
		if (!p || !*p) {
			ret = -2;
			continue;
		}
		name = p;
		arrow = strstr(name, " -> ");
		if (arrow) {
			*arrow = 0;
			arrow += 4;
		}
		l = strlen(name);
		while (l > 1 && name[l - 1] == '/')
			name[--l] = 0;
		if (name[0] == '/' || !strcmp(name, "..") || !strncmp(name, "../", 3) ||
		    strstr(name, "/../") || (l >= 3 && !strcmp(name + l - 3, "/..")))
			ret = -2;
		if (arrow && line[0] != 'l' &&
		    (arrow[0] == '/' || !strncmp(arrow, "../", 3) || strstr(arrow, "/../") || !strcmp(arrow, "..")))
			ret = -2;	/* hard link out of the tree */
		for (i = 0; i < nlinks; i++) {
			size_t ll = strlen(links[i]);

			if (!strncmp(name, links[i], ll) && name[ll] == '/')
				ret = -2;
		}
		if (strchr(name, '/') && ngb_jffs_symlink_prefix(name))
			ret = -2;
		if (arrow && line[0] == 'l' && nlinks < NGB_MAX_ITEMS && (q = strdup(name)) != NULL)
			links[nlinks++] = q;
	}
	if (pclose(fp) != 0 && ret == 0)
		ret = -1;
	if (lines == 0 && ret == 0)
		ret = -1;
	while (nlinks > 0)
		free(links[--nlinks]);
	return ret;
}

/* exit codes of "ngbackup check" (httpd maps them to messages) */
enum {
	NGB_OK = 0, NGB_E_ARGS = 2, NGB_E_DIR = 3, NGB_E_NOFILE = 4, NGB_E_FORMAT = 5,
	NGB_E_MODEL = 6, NGB_E_NOJFFS = 7, NGB_E_TAR = 8, NGB_E_BUSY = 9, NGB_E_JFFSMNT = 10
};

static int ngb_check(const char *id, int jffs, char *dir, size_t dlen)
{
	char cfg[PATH_MAX], tgz[PATH_MAX], prod[64];
	int r;

	if (!ngb_valid_id(id)) {
		ngb_seterr("invalid backup name");
		return NGB_E_ARGS;
	}
	if (ngb_dir(dir, dlen, 0) < 0)
		return NGB_E_DIR;
	ngb_path(cfg, sizeof(cfg), dir, id, NGB_CFG);
	if (ngb_fsize(cfg) < 8) {
		ngb_seterr("backup %s not found", id);
		return NGB_E_NOFILE;
	}
	r = ngb_cfg_product(cfg, prod, sizeof(prod));
	if (r == -1 || r == -2) {
		ngb_seterr("%s is not a settings file for this router", id);
		return NGB_E_FORMAT;
	}
	if (r == -3 || strcmp(prod, nvram_safe_get("productid"))) {
		ngb_seterr("%s is for another model (%s)", id, r ? "unknown" : prod);
		return NGB_E_MODEL;
	}
	if (jffs) {
		ngb_path(tgz, sizeof(tgz), dir, id, NGB_TGZ);
		if (ngb_fsize(tgz) <= 0) {
			ngb_seterr("backup %s has no JFFS tarball", id);
			return NGB_E_NOJFFS;
		}
		if (!ngb_jffs_ok()) {
			ngb_seterr("JFFS is not mounted");
			return NGB_E_JFFSMNT;
		}
		if (ngb_tgz_check(tgz) != 0) {
			ngb_seterr("JFFS tarball of %s is damaged or unsafe", id);
			return NGB_E_TAR;
		}
	}
	return NGB_OK;
}

static int ngb_restore(const char *id, int jffs)
{
	char dir[PATH_MAX], cfg[PATH_MAX], tgz[PATH_MAX], msg[200], *argv[6];
	int lock, r;
	DIR *d;
	struct dirent *de;

	if ((lock = ngb_lock()) < 0) {
		logmessage("backup", "restore refused: a backup or restore is running");
		return NGB_E_BUSY;
	}
	if ((r = ngb_check(id, jffs, dir, sizeof(dir))) != NGB_OK) {
		snprintf(msg, sizeof(msg), "restore refused: %s", ngb_err);
		logmessage("backup", "%s", msg);
		ngb_status(0, msg);
		close(lock);
		return r;
	}
	ngb_path(cfg, sizeof(cfg), dir, id, NGB_CFG);
	ngb_path(tgz, sizeof(tgz), dir, id, NGB_TGZ);
	logmessage("backup", "restoring %s%s, the router will reboot", id, jffs ? " with JFFS" : "");

	if (jffs) {
		argv[0] = NGB_TAR;
		argv[1] = "-xzf";
		argv[2] = tgz;
		argv[3] = "-C";
		argv[4] = NGB_JFFS;
		argv[5] = NULL;
		r = _eval(argv, NULL, 0, NULL);
		if (r != 0)
			logmessage("backup", "JFFS restore from %s: tar returned %d, continuing with nvram", id, r);
		else
			logmessage("backup", "JFFS restored from %s", id);
	}

	/* as do_upload_cgi() (Administration > Restore setting) */
	argv[0] = NGB_NVRAM;
	argv[1] = "restore";
	argv[2] = cfg;
	argv[3] = NULL;
	_eval(argv, NULL, 0, NULL);
#ifdef RTCONFIG_LANTIQ
	if ((d = opendir(NGB_JFFS)) != NULL) {
		while ((de = readdir(d)) != NULL) {
			if (fnmatch("db_*.tgz", de->d_name, 0) == 0) {
				char p[PATH_MAX];

				snprintf(p, sizeof(p), NGB_JFFS "/%s", de->d_name);
				unlink(p);
			}
		}
		closedir(d);
	}
#else
	(void) d;
	(void) de;
#endif
	nvram_commit();
	snprintf(msg, sizeof(msg), "restored %s%s, rebooting", id, jffs ? " with JFFS" : "");
	ngb_status(1, msg);
	logmessage("backup", "settings restored from %s, rebooting", id);
	sync();
	close(lock);
	notify_rc("reboot");
	return NGB_OK;
}

static int ngb_is_running(void)
{
	int fd = ngb_lock();

	if (fd < 0)
		return 1;
	close(fd);
	return 0;
}

static void ngb_json_str(const char *s)
{
	putchar('"');
	for (; *s; s++) {
		unsigned char c = *s;

		if (c == '"' || c == '\\')
			printf("\\%c", c);
		else if (c < 0x20 || c == 0x7f || c == '<' || c == '>' || c == '&')
			printf("\\u%04x", c);
		else
			putchar(c);
	}
	putchar('"');
}

static int ngb_list(void)
{
	char dir[PATH_MAX], path[PATH_MAX], status[256], tag[40], *ids[NGB_MAX_ITEMS], *p;
	int n = 0, i, kind;
	long long s;
	struct statvfs vfs;

	ngb_err[0] = 0;
	kind = ngb_dir(dir, sizeof(dir), 0);
	ngb_tag(tag, sizeof(tag));
	printf("{\"ok\":%d,\"dir\":", kind > 0);
	ngb_json_str(kind > 0 ? dir : nvram_safe_get("backup_dir"));
	printf(",\"err\":");
	ngb_json_str(kind > 0 ? "" : ngb_err);
	if (kind > 0 && statvfs(dir, &vfs) == 0)
		printf(",\"free\":%llu", ((unsigned long long) vfs.f_bavail * vfs.f_bsize) >> 10);
	status[0] = 0;
	f_read_string(NGB_STATUS, status, sizeof(status));
	if ((p = strpbrk(status, "\r\n")) != NULL)
		*p = 0;
	printf(",\"status\":");
	ngb_json_str(status);
	printf(",\"running\":%d", ngb_is_running());
	printf(",\"items\":[");
	if (kind > 0)
		n = ngb_scan(dir, NULL, ids, NGB_MAX_ITEMS);
	for (i = 0; i < n; i++) {
		printf("%s{\"id\":\"%s\"", i ? "," : "", ids[i]);	/* ids are [A-Za-z0-9_-] */
		ngb_path(path, sizeof(path), dir, ids[i], NGB_CFG);
		printf(",\"cfg\":%lld", ngb_fsize(path));
		ngb_path(path, sizeof(path), dir, ids[i], NGB_TGZ);
		s = ngb_fsize(path);
		printf(",\"jffs\":%lld", s < 0 ? -1LL : s);
		printf(",\"own\":%d}", !strncmp(ids[i] + sizeof(NGB_PREFIX) - 1, tag, strlen(tag)) &&
			ids[i][sizeof(NGB_PREFIX) - 1 + strlen(tag)] == '_');
	}
	ngb_free(ids, n);
	printf("]}\n");
	return 0;
}

/* cron job */
void stop_backup(void)
{
	eval("cru", "d", NGB_CRU_ID);
}

void start_backup(void)
{
	char buf[96];
	int h = nvram_get_int("backup_hour"), m = nvram_get_int("backup_min");
	int weekly = nvram_get_int("backup_freq") == 1, day = nvram_get_int("backup_day");

	stop_backup();
	if (!nvram_get_int("backup_enable"))
		return;
	if (h < 0 || h > 23 || m < 0 || m > 59 || day < 0 || day > 6) {
		logmessage("backup", "invalid schedule, no scheduled backup");
		return;
	}
	if (weekly)
		snprintf(buf, sizeof(buf), "%d %d * * %d " NGB_SELF " run", m, h, day);
	else
		snprintf(buf, sizeof(buf), "%d %d * * * " NGB_SELF " run", m, h);
	eval("cru", "a", NGB_CRU_ID, buf);
}

/* rc service run_backup / restore_backup: work in the background */
void run_backup_bg(void)
{
	char *argv[] = { NGB_SELF, "run", NULL };
	pid_t pid;

	_eval(argv, NULL, 0, &pid);
}

void restore_backup_bg(const char *id, int jffs)
{
	char *argv[] = { NGB_SELF, "restore", (char *) id, jffs ? "jffs" : NULL, NULL };
	pid_t pid;

	if (!ngb_valid_id(id)) {
		logmessage("backup", "restore_backup: invalid backup name");
		return;
	}
	_eval(argv, NULL, 0, &pid);
}

int ngbackup_main(int argc, char *argv[])
{
	char dir[PATH_MAX];
	int r, jffs;

	umask(077);
	if (argc < 2)
		goto usage;
	jffs = (argc > 3 && !strcmp(argv[3], "jffs"));
	if (!strcmp(argv[1], "run"))
		return ngb_run();
	if (!strcmp(argv[1], "list")) {
		r = ngb_list();
		return r;
	}
	if (!strcmp(argv[1], "check") && argc > 2) {
		if (ngb_is_running()) {
			printf("busy\n");
			return NGB_E_BUSY;
		}
		r = ngb_check(argv[2], jffs, dir, sizeof(dir));
		printf("%s\n", r ? ngb_err : "ok");
		return r;
	}
	if (!strcmp(argv[1], "restore") && argc > 2) {
		r = ngb_restore(argv[2], jffs);
		if (r)
			fprintf(stderr, "%s\n", ngb_err);
		return r;
	}
usage:
	fprintf(stderr, "usage: ngbackup run | list | check <id> [jffs] | restore <id> [jffs]\n");
	return NGB_E_ARGS;
}
