/*
 * Blue Cave NG: runtime kernel and network hardening (sysctl).
 *
 * harden_sysctls() is called from start_lan() (every mode, at boot and on
 * LAN restarts) and at the end of start_firewall() (router mode). It is
 * idempotent and only writes values that exist in the 3.10 kernel.
 *
 * Deliberately NOT touched (owned by other code or unsafe here):
 *   rp_filter (start_firewall() sets 1 per interface, wgclient sets 2 on
 *   wgc), src_valid_mark (wgclient), ip_forward/forwarding, accept_ra,
 *   conntrack timeouts (Other Settings), log_martians (log spam),
 *   randomize_va_space=2 (kernel built with CONFIG_COMPAT_BRK=y, heap
 *   randomization could break prebuilt blobs), perf_event_paranoid
 *   (CONFIG_PERF_EVENTS is not set).
 *
 * nvram ng_harden=0 turns it off; the kernel defaults come back after a
 * reboot (nothing else writes these values).
 *
 * This program is free software; you can redistribute it and/or
 * modify it under the terms of the GNU General Public License as
 * published by the Free Software Foundation; either version 2 of
 * the License, or (at your option) any later version.
 */

#ifndef HARDEN_TEST
#include <rc.h>
#else
#include "harden_test.h"
#endif
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <dirent.h>
#include <unistd.h>

#ifndef HARDEN_PROC_SYS
#define HARDEN_PROC_SYS	"/proc/sys"
#endif

/* write only if the sysctl exists (never create files) */
static void harden_set(const char *rel, const char *val)
{
	char path[384];

	snprintf(path, sizeof(path), HARDEN_PROC_SYS "/%s", rel);
	if (access(path, W_OK) == 0)
		f_write_string(path, val, 0, 0);
}

/* raise to at least min, never lower a stricter value set by the user */
static void harden_min(const char *rel, int min)
{
	char path[256], buf[16];

	snprintf(path, sizeof(path), HARDEN_PROC_SYS "/%s", rel);
	if (access(path, W_OK) != 0)
		return;
	if (f_read_string(path, buf, sizeof(buf)) > 0 && atoi(buf) >= min)
		return;
	snprintf(buf, sizeof(buf), "%d", min);
	f_write_string(path, buf, 0, 0);
}

/* set name=val for conf/all, conf/default and every existing interface */
static void harden_conf(const char *family, const char *name, const char *val)
{
	char rel[320];
	DIR *dir;
	struct dirent *de;

	/* default first: in ipv4 it is copied to interfaces created later */
	snprintf(rel, sizeof(rel), "net/%s/conf/default/%s", family, name);
	harden_set(rel, val);
	snprintf(rel, sizeof(rel), "net/%s/conf/all/%s", family, name);
	harden_set(rel, val);

	snprintf(rel, sizeof(rel), HARDEN_PROC_SYS "/net/%s/conf", family);
	if ((dir = opendir(rel)) == NULL)
		return;
	while ((de = readdir(dir)) != NULL) {
		if (de->d_name[0] == '.' || !strcmp(de->d_name, "all") ||
		    !strcmp(de->d_name, "default"))
			continue;
		snprintf(rel, sizeof(rel), "net/%s/conf/%s/%s", family, de->d_name, name);
		harden_set(rel, val);
	}
	closedir(dir);
}

void harden_sysctls(void)
{
	char *v = nvram_get("ng_harden");

	if (v && strcmp(v, "0") == 0)
		return;

	/* kernel: root (everything in rc/httpd) keeps full access */
	harden_min("kernel/kptr_restrict", 1);
	harden_min("kernel/dmesg_restrict", 1);
	harden_min("kernel/randomize_va_space", 1);
	harden_min("fs/protected_symlinks", 1);
	harden_min("fs/protected_hardlinks", 1);

	/* ipv4 globals (start_firewall sets the same in router mode) */
	harden_set("net/ipv4/tcp_syncookies", "1");
	harden_set("net/ipv4/icmp_echo_ignore_broadcasts", "1");
	harden_set("net/ipv4/icmp_ignore_bogus_error_responses", "1");

	/* ICMP redirects: send/secure are OR'ed over all+iface, accept is
	 * OR'ed on non-forwarding interfaces, so set every interface */
	harden_conf("ipv4", "accept_redirects", "0");
	harden_conf("ipv4", "secure_redirects", "0");
	harden_conf("ipv4", "send_redirects", "0");
	/* AND'ed with all (already 0); keep default consistent */
	harden_set("net/ipv4/conf/all/accept_source_route", "0");
	harden_set("net/ipv4/conf/default/accept_source_route", "0");

	/* ipv6 redirects only (RA handling via accept_ra is untouched) */
	harden_conf("ipv6", "accept_redirects", "0");
}
