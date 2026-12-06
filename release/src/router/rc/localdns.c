/*
 * Blue Cave NG: the router's own DNS lookups through dnsmasq.
 *
 * /etc/resolv.conf (a link to /tmp/resolv.conf) is what the router's own
 * programs use (uClibc's resolver: ntpclient, DDNS, curl, openvpn, the
 * update check...). The writers (update_resolvconf() in wan.c,
 * vpnc_update_resolvconf() in vpnc.c, update_lan_resolvconf() in lan.c) put
 * the WAN (or VPN) DNS servers there. uClibc 0.9.33's resolver is weak
 * (predictable query IDs, CVE-2022-30295, fixed source port per lookup);
 * dnsmasq randomizes IDs and source ports, caches, and sends the router's
 * lookups over DoT (stubby) when that is on. DNSFilter only DNATs LAN
 * clients (PREROUTING), so it doesn't change anything for the router; the
 * ad-blocking list does apply to the router's own lookups too.
 *
 * ng_resolvconf() is called after every writer and whenever dnsmasq or the
 * clock state changes (start_dnsmasq, stop_dnsmasq, dnsmasq_check, the
 * first NTP sync). Under the "resolv" lock it:
 *   - saves a writer's list (any /tmp/resolv.conf without our marker line)
 *     to /tmp/resolv.wan;
 *   - in router mode, with nvram ng_local_resolver != 0, ntp_ready=1,
 *     dnsmasq running and SmartDNS off, writes /tmp/resolv.conf as
 *     "nameserver 127.0.0.1" only;
 *   - otherwise puts the saved WAN list back (if the file is ours).
 *
 * Why it is safe: in router mode dnsmasq never reads /tmp/resolv.conf
 * (NORESOLV: "no-resolv" + servers-file=/tmp/resolv.dnsmasq), so pointing
 * resolv.conf at 127.0.0.1 can't loop. In repeater mode dnsmasq does use
 * resolv-file=/tmp/resolv.conf and in AP mode / on an AiMesh node there is
 * no dnsmasq at all, so non-router modes are never touched. SmartDNS falls
 * back to /etc/resolv.conf when it has no servers, so it is excluded.
 *
 * Before the first NTP sync the WAN servers stay: with DoT, stubby can't
 * verify certificates before the clock is set, and NTP itself has to
 * resolve its server names.
 *
 * No fallback "nameserver <WAN>" lines after 127.0.0.1: uClibc moves to the
 * next server on a timeout, i.e. exactly when an attacker delays dnsmasq's
 * upstream, and with DoT on it would leak the router's lookups in clear
 * text. Availability comes from switching back to the WAN list whenever
 * dnsmasq is not running (stop_dnsmasq, and dnsmasq_check before it
 * restarts a dead dnsmasq).
 *
 * nvram ng_local_resolver=0 turns it off (then `service restart_dnsmasq`).
 *
 * This program is free software; you can redistribute it and/or
 * modify it under the terms of the GNU General Public License as
 * published by the Free Software Foundation; either version 2 of
 * the License, or (at your option) any later version.
 */

#ifndef LOCALDNS_TEST
#include <rc.h>
#else
#include "localdns_test.h"
#endif
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <sys/stat.h>

#ifndef LOCALDNS_DIR
#define LOCALDNS_DIR	"/tmp"
#endif
#define RESOLV_CONF	LOCALDNS_DIR "/resolv.conf"	/* /etc/resolv.conf */
#define RESOLV_WAN	LOCALDNS_DIR "/resolv.wan"	/* the writers' list */
#define RESOLV_MARK	"# ng_local_resolver: via dnsmasq, WAN servers in " RESOLV_WAN "\n"
#define RESOLV_LOCAL	RESOLV_MARK "nameserver 127.0.0.1\n"

/* whole file into buf (NUL terminated); -1 if it can't be opened */
static int read_file(const char *path, char *buf, size_t size)
{
	FILE *fp;
	size_t n;

	buf[0] = '\0';
	if ((fp = fopen(path, "r")) == NULL)
		return -1;
	n = fread(buf, 1, size - 1, fp);
	buf[n] = '\0';
	fclose(fp);
	return (int) n;
}

/* write through a temporary file and rename(), so readers never see a
 * half written file */
static int write_file(const char *path, const char *data)
{
	char tmp[64];
	FILE *fp;
	int err;

	snprintf(tmp, sizeof(tmp), "%s.ng", path);
	if ((fp = fopen(tmp, "w")) == NULL)
		return -1;
	fputs(data, fp);
	err = ferror(fp);
	if (fclose(fp) != 0 || err || chmod(tmp, 0644) != 0 || rename(tmp, path) != 0) {
		unlink(tmp);
		return -1;
	}
	return 0;
}

/* should the router's own lookups go to dnsmasq now? */
int ng_local_resolver_wanted(void)
{
	const char *v = nvram_get("ng_local_resolver");

	if (v && strcmp(v, "0") == 0)		/* kill switch, default 1 */
		return 0;
	if (!is_routing_enabled())		/* AP, repeater, AiMesh node */
		return 0;
	if (!nvram_match("ntp_ready", "1"))	/* NTP must resolve first */
		return 0;
#ifdef RTCONFIG_SMARTDNS
	if (nvram_match("smartdns_enable", "1"))	/* may read resolv.conf */
		return 0;
#endif
	if (!pids("dnsmasq"))
		return 0;
	return 1;
}

void ng_resolvconf(void)
{
	char cur[2048], wan[2048];
	const char *want;
	int lock, ours;

	lock = file_lock("resolv");

	ours = read_file(RESOLV_CONF, cur, sizeof(cur)) >= 0 &&
	       strncmp(cur, RESOLV_MARK, strlen(RESOLV_MARK)) == 0;

	if (!ours) {
		/* a writer's list (or nothing yet): leave non-router modes
		 * exactly as they were */
		if (!is_routing_enabled())
			goto out;
		write_file(RESOLV_WAN, cur);
	}

	if (ng_local_resolver_wanted())
		want = RESOLV_LOCAL;
	else {
		if (!ours)
			goto out;	/* the writer's list is already there */
		read_file(RESOLV_WAN, wan, sizeof(wan));
		want = wan;
	}

	if (strcmp(cur, want) != 0 && write_file(RESOLV_CONF, want) == 0)
		logmessage("localdns", "%s", want == wan ?
			   "router lookups: WAN DNS servers" :
			   "router lookups: dnsmasq (127.0.0.1)");
out:
	file_unlock(lock);
}
