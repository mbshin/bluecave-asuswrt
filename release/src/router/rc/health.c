/*
 * Blue Cave NG: health history sampler.
 *
 * /sbin/health_sample (rc applet) is run by cron every 5 minutes. Each run
 * appends one CSV line to a ring buffer in RAM (HEALTH_CSV, last
 * HEALTH_MAX_LINES samples = 48 h) that Tools -> Health reads through the
 * health_data() ej function. With health_jffs=1 a copy is written to /jffs
 * once a day and used to seed the RAM file after a reboot.
 *
 * Empty fields mean "not available". time is 0 until NTP has synced.
 *
 * This program is free software; you can redistribute it and/or
 * modify it under the terms of the GNU General Public License as
 * published by the Free Software Foundation; either version 2 of
 * the License, or (at your option) any later version.
 */

#ifndef HEALTH_TEST
#include <rc.h>
#else
#include "health_test.h"
#endif
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <ctype.h>
#include <fcntl.h>
#include <glob.h>
#include <time.h>
#include <unistd.h>
#include <sys/file.h>
#include <sys/stat.h>

#ifndef HEALTH_ROOT
#define HEALTH_ROOT ""			/* tests point this at a fake / */
#endif

#define HEALTH_DIR		HEALTH_ROOT "/tmp/health"
#define HEALTH_CSV		HEALTH_DIR "/health.csv"
#define HEALTH_LOCK		HEALTH_DIR "/.lock"
#define HEALTH_OUT		HEALTH_DIR "/.out"
#define HEALTH_JFFS_DIR		HEALTH_ROOT "/jffs/health"
#define HEALTH_JFFS_CSV		HEALTH_JFFS_DIR "/health.csv"
#define HEALTH_MAX_LINES	576	/* 48 h at 5 min */
#define HEALTH_MAX_BYTES	(HEALTH_MAX_LINES * 160)
#define HEALTH_JFFS_AGE		(24 * 3600)
#define HEALTH_CMD_TIMEOUT	8	/* seconds per iw/iwpriv call */

#define HEALTH_HEADER "time,uptime,load1,load5,load15,memfree_kb,memcache_kb," \
	"cpu_c,wifi24_c,wifi5_c,wlc0_state,wlc1_state,wlc_band,rssi24,rssi5," \
	"eth1,clients24,clients5"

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

static int read_line(const char *path, char *buf, int size)
{
	FILE *fp;

	buf[0] = '\0';
	if ((fp = fopen(path, "r")) == NULL)
		return -1;
	if (fgets(buf, size, fp) == NULL)
		buf[0] = '\0';
	fclose(fp);
	buf[strcspn(buf, "\r\n")] = '\0';
	return buf[0] ? 0 : -1;
}

/* value of "Key:   123 kB" in /proc/meminfo, -1 if missing */
static long meminfo_kb(const char *mi, const char *key)
{
	const char *p = mi;
	size_t kl = strlen(key);

	while (p && *p) {
		if (strncmp(p, key, kl) == 0 && p[kl] == ':')
			return strtol(p + kl + 1, NULL, 10);
		if ((p = strchr(p, '\n')) != NULL)
			p++;
	}
	return -1;
}

/* millidegrees (or degrees) -> "45.5", "" if implausible */
static void fmt_temp(long v, char *out, int size)
{
	if (v > 1000 || v < -1000)
		v = v / 100;		/* millidegrees -> tenths */
	else
		v = v * 10;
	if (v <= -400 || v >= 1500 || v == 0) {
		out[0] = '\0';
		return;
	}
	snprintf(out, size, "%ld.%ld", v / 10, labs(v % 10));
}

/* GRX350 die temperature: ltq_temp debugfs (as the stock UI reads it),
 * else an ltq hwmon device, else any hwmon temp1_input */
static void cpu_temp(char *out, int size)
{
	static const char *pats[] = {
		HEALTH_ROOT "/sys/class/hwmon/hwmon*/temp1_input",
		HEALTH_ROOT "/sys/class/hwmon/hwmon*/device/temp1_input",
	};
	char buf[256], name[64], *p;
	glob_t g;
	int i, pass;
	size_t j;
	long v;

	out[0] = '\0';
	if (read_line(HEALTH_ROOT "/sys/kernel/debug/ltq_tempsensor/allsensors", buf, sizeof(buf)) == 0 &&
	    (p = strstr(buf, "TEMP")) != NULL && (p = strchr(p, '=')) != NULL) {
		fmt_temp(strtol(p + 1, NULL, 10), out, size);
		if (out[0])
			return;
	}

	/* pass 0: only hwmon devices whose name mentions ltq; pass 1: any */
	for (pass = 0; pass < 2; pass++) {
		for (i = 0; i < (int)(sizeof(pats) / sizeof(pats[0])); i++) {
			if (glob(pats[i], 0, NULL, &g) != 0)
				continue;
			for (j = 0; j < g.gl_pathc; j++) {
				if (pass == 0) {
					if (snprintf(buf, sizeof(buf), "%s", g.gl_pathv[j]) >= (int)sizeof(buf) - 8 ||
					    (p = strrchr(buf, '/')) == NULL)
						continue;
					strcpy(p, "/name");
					if (read_line(buf, name, sizeof(name)) != 0 || strstr(name, "ltq") == NULL)
						continue;
				}
				if (read_line(g.gl_pathv[j], buf, sizeof(buf)) == 0) {
					v = strtol(buf, NULL, 10);
					fmt_temp(v, out, size);
					if (out[0]) {
						globfree(&g);
						return;
					}
				}
			}
			globfree(&g);
		}
	}
}

static int valid_ifname(const char *s)
{
	if (!s || !*s || strlen(s) >= 16)
		return 0;
	for (; *s; s++)
		if (!isalnum((unsigned char)*s) && *s != '.' && *s != '-' && *s != '_')
			return 0;
	return 1;
}

/* run a command, output in HEALTH_OUT; returns malloc'd output or NULL */
static char *run_cmd(char *const argv[])
{
	unlink(HEALTH_OUT);
	_eval(argv, ">" HEALTH_OUT, HEALTH_CMD_TIMEOUT, NULL);
	return read_file(HEALTH_OUT, 64 * 1024, NULL);
}

/* "wlan0     gTemperature:47 47 ..." -> "47" */
int health_parse_iwpriv_temp(const char *s, char *out, int size)
{
	const char *p;
	long v;

	out[0] = '\0';
	if (!s || (p = strstr(s, "gTemperature:")) == NULL)
		return -1;
	p += 13;
	if (!isdigit((unsigned char)*p) && *p != '-')
		return -1;
	v = strtol(p, NULL, 10);
	fmt_temp(v, out, size);
	return out[0] ? 0 : -1;
}

/* "iw dev X link" output -> "-65", "" when not connected */
int health_parse_iw_signal(const char *s, char *out, int size)
{
	const char *p;
	long v;

	out[0] = '\0';
	if (!s || strstr(s, "Connected to") == NULL || (p = strstr(s, "signal:")) == NULL)
		return -1;
	p += 7;
	while (*p == ' ' || *p == '\t')
		p++;
	if (*p != '-' && !isdigit((unsigned char)*p))
		return -1;
	v = strtol(p, NULL, 10);
	if (v < -120 || v > 0)
		return -1;
	snprintf(out, size, "%ld", v);
	return 0;
}

/* "iw dev X station dump" output -> number of stations */
int health_count_stations(const char *s)
{
	int n = 0;
	const char *p = s;

	while (p && *p) {
		if (strncmp(p, "Station ", 8) == 0)
			n++;
		if ((p = strchr(p, '\n')) != NULL)
			p++;
	}
	return n;
}

static void radio_temp(const char *ifname, char *out, int size)
{
	char *argv[] = { "iwpriv", (char *)ifname, "gTemperature", NULL };
	char *s;

	out[0] = '\0';
	if (!valid_ifname(ifname))
		return;
	if ((s = run_cmd(argv)) != NULL) {
		health_parse_iwpriv_temp(s, out, size);
		free(s);
	}
}

static void sta_rssi(const char *ifname, char *out, int size)
{
	char *argv[] = { "iw", "dev", (char *)ifname, "link", NULL };
	char *s;

	out[0] = '\0';
	if (!valid_ifname(ifname))
		return;
	if ((s = run_cmd(argv)) != NULL) {
		health_parse_iw_signal(s, out, size);
		free(s);
	}
}

/* stations on an AP interface; -1 if the interface does not answer */
static int ap_clients(const char *ifname)
{
	char *argv[] = { "iw", "dev", (char *)ifname, "station", "dump", NULL };
	char path[256], *s;
	int n;

	if (!valid_ifname(ifname))
		return -1;
	snprintf(path, sizeof(path), HEALTH_ROOT "/sys/class/net/%s", ifname);
	if (access(path, F_OK) != 0)
		return -1;
	if ((s = run_cmd(argv)) == NULL)
		return -1;
	n = health_count_stations(s);
	free(s);
	return n;
}

/* clients on wl<unit>_ifname plus its guest interfaces (wl<unit>_vifs) */
static void band_clients(int unit, char *out, int size)
{
	char key[32], vifs[128], *v, *next;
	int n, total;

	out[0] = '\0';
	snprintf(key, sizeof(key), "wl%d_ifname", unit);
	if ((total = ap_clients(nvram_safe_get(key))) < 0)
		return;
	snprintf(key, sizeof(key), "wl%d_vifs", unit);
	snprintf(vifs, sizeof(vifs), "%s", nvram_safe_get(key));
	for (v = strtok_r(vifs, " ", &next); v; v = strtok_r(NULL, " ", &next))
		if ((n = ap_clients(v)) > 0)
			total += n;
	snprintf(out, size, "%d", total);
}

static void nv_int(const char *key, char *out, int size)
{
	char *v = nvram_get(key);

	if (v && *v && (isdigit((unsigned char)*v) || (*v == '-' && isdigit((unsigned char)v[1]))))
		snprintf(out, size, "%ld", strtol(v, NULL, 10));
	else
		out[0] = '\0';
}

/* build one CSV line (no newline) */
int health_sample_line(char *line, int size)
{
	char up[32] = "", la[64] = "", l1[16] = "", l5[16] = "", l15[16] = "";
	char cpu[16], t24[16] = "", t5[16] = "", w0[8], w1[8], band[8];
	char r24[8] = "", r5[8] = "", eth1[8] = "", c24[8] = "", c5[8] = "";
	char mf[16] = "", mc[16] = "", sta[64], *s0, *s1, *next, *mi;
	long v, b, c;
	time_t now = 0;

	if (read_line(HEALTH_ROOT "/proc/uptime", up, sizeof(up)) == 0)
		up[strcspn(up, ". ")] = '\0';
	if (read_line(HEALTH_ROOT "/proc/loadavg", la, sizeof(la)) == 0)
		sscanf(la, "%15s %15s %15s", l1, l5, l15);
	if ((mi = read_file(HEALTH_ROOT "/proc/meminfo", 4096, NULL)) != NULL) {
		if ((v = meminfo_kb(mi, "MemFree")) >= 0)
			snprintf(mf, sizeof(mf), "%ld", v);
		b = meminfo_kb(mi, "Buffers");
		c = meminfo_kb(mi, "Cached");
		if (b >= 0 && c >= 0)
			snprintf(mc, sizeof(mc), "%ld", b + c);
		free(mi);
	}
	cpu_temp(cpu, sizeof(cpu));
	radio_temp(nvram_safe_get("wl0_ifname"), t24, sizeof(t24));
	radio_temp(nvram_safe_get("wl1_ifname"), t5, sizeof(t5));

	nv_int("wlc0_state", w0, sizeof(w0));
	nv_int("wlc1_state", w1, sizeof(w1));
	nv_int("wlc_band", band, sizeof(band));
	/* sta_ifnames: backhaul STA interfaces, 2.4 GHz then 5 GHz (node only) */
	snprintf(sta, sizeof(sta), "%s", nvram_safe_get("sta_ifnames"));
	s0 = strtok_r(sta, " ", &next);
	s1 = s0 ? strtok_r(NULL, " ", &next) : NULL;
	if (s0)
		sta_rssi(s0, r24, sizeof(r24));
	if (s1)
		sta_rssi(s1, r5, sizeof(r5));

	if (read_line(HEALTH_ROOT "/sys/class/net/eth1/carrier", eth1, sizeof(eth1)) != 0 ||
	    (strcmp(eth1, "0") && strcmp(eth1, "1")))
		eth1[0] = '\0';
	band_clients(0, c24, sizeof(c24));
	band_clients(1, c5, sizeof(c5));

	if (nvram_match("ntp_ready", "1"))
		now = time(NULL);

	return snprintf(line, size, "%ld,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s",
		(long)now, up, l1, l5, l15, mf, mc, cpu, t24, t5, w0, w1, band, r24, r5, eth1, c24, c5);
}

static int copy_file(const char *from, const char *to)
{
	char tmp[256], *buf;
	size_t len;
	FILE *fp;
	int ok;

	if ((buf = read_file(from, HEALTH_MAX_BYTES, &len)) == NULL)
		return -1;
	snprintf(tmp, sizeof(tmp), "%s.tmp", to);
	if ((fp = fopen(tmp, "w")) == NULL) {
		free(buf);
		return -1;
	}
	ok = fwrite(buf, 1, len, fp) == len;
	ok = (fclose(fp) == 0) && ok;
	free(buf);
	if (!ok || rename(tmp, to) != 0) {
		unlink(tmp);
		return -1;
	}
	return 0;
}

/* Append line to the ring file, keeping the header and the last
 * max_lines-1 old samples. Written to a temp file and renamed so httpd
 * never sees a half-written file. */
int health_ring_append(const char *path, const char *line, int max_lines)
{
	char tmp[256], *buf = NULL, *p, *start;
	size_t len = 0;
	int n = 0, skip;
	FILE *fp;
	int ok;

	buf = read_file(path, HEALTH_MAX_BYTES, &len);
	start = NULL;
	if (buf && strncmp(buf, "time,", 5) == 0 && (p = strchr(buf, '\n')) != NULL) {
		start = p + 1;
		/* a header from another column layout: start over */
		if ((size_t)(p - buf) != strlen(HEALTH_HEADER) || strncmp(buf, HEALTH_HEADER, p - buf))
			start = NULL;
	}
	if (start) {
		/* drop a trailing partial line */
		len = strlen(start);
		while (len && start[len - 1] != '\n')
			start[--len] = '\0';
		for (p = start; *p; p++)
			if (*p == '\n')
				n++;
		for (skip = n - (max_lines - 1); skip > 0; skip--)
			start = strchr(start, '\n') + 1;
	}

	snprintf(tmp, sizeof(tmp), "%s.tmp", path);
	if ((fp = fopen(tmp, "w")) == NULL) {
		free(buf);
		return -1;
	}
	fprintf(fp, "%s\n", HEALTH_HEADER);
	if (start)
		fputs(start, fp);
	fprintf(fp, "%s\n", line);
	ok = (fclose(fp) == 0);
	free(buf);
	if (!ok || rename(tmp, path) != 0) {
		unlink(tmp);
		return -1;
	}
	return 0;
}

static int jffs_mounted(void)
{
	char *m = read_file(HEALTH_ROOT "/proc/mounts", 16 * 1024, NULL);
	int r = m && strstr(m, " /jffs ") != NULL;

	free(m);
	return r;
}

/* daily copy to /jffs (health_jffs=1): at most HEALTH_MAX_BYTES, one file */
static void health_persist(void)
{
	struct stat st;
	time_t now = time(NULL);

	if (!nvram_match("health_jffs", "1") || !nvram_match("ntp_ready", "1") || !jffs_mounted())
		return;
	if (stat(HEALTH_JFFS_CSV, &st) == 0 && st.st_mtime <= now && now - st.st_mtime < HEALTH_JFFS_AGE)
		return;
	mkdir(HEALTH_JFFS_DIR, 0700);
	copy_file(HEALTH_CSV, HEALTH_JFFS_CSV);
}

int health_sample_main(int argc, char *argv[])
{
	char line[256];
	int fd;

	if (!nvram_match("health_enable", "1"))
		return 0;

	/* never pile up behind a stuck driver call */
	alarm(120);
	mkdir(HEALTH_DIR, 0700);
	if ((fd = open(HEALTH_LOCK, O_RDWR | O_CREAT, 0600)) < 0)
		return 1;
	if (flock(fd, LOCK_EX | LOCK_NB) != 0) {
		close(fd);
		return 0;
	}

	/* after a reboot, continue from the /jffs copy */
	if (access(HEALTH_CSV, F_OK) != 0 && nvram_match("health_jffs", "1") &&
	    access(HEALTH_JFFS_CSV, F_OK) == 0)
		copy_file(HEALTH_JFFS_CSV, HEALTH_CSV);

	health_sample_line(line, sizeof(line));
	health_ring_append(HEALTH_CSV, line, HEALTH_MAX_LINES);
	unlink(HEALTH_OUT);
	health_persist();

	close(fd);
	return 0;
}

#ifndef HEALTH_TEST
/* (re)install the cron job; take a first sample now */
void restart_health(void)
{
	char *sample[] = { "/sbin/health_sample", NULL };
	pid_t pid;

	eval("cru", "d", "HealthSample");
	if (!nvram_match("health_enable", "1"))
		return;
	eval("cru", "a", "HealthSample", "*/5 * * * * /sbin/health_sample");
	_eval(sample, NULL, 0, &pid);
}
#endif
