/*

	Tomato Firmware
	Copyright (C) 2006-2009 Jonathan Zarate

	bluecave-ng: ported from Asuswrt-Merlin (main) for dropbear 2026.x:
	host keys persisted in /jffs/.ssh, ed25519 added, DSS dropped,
	multiple authorized keys ('>' separated), port validation,
	TCP forwarding opt-in. Keeps SWRT's bind-to-LAN-IP for "LAN only".

*/

#include <shared.h>
#include <sys/stat.h>
#include <sys/types.h>
#include "rc.h"

/* Note: eval() below is the asuswrt rc macro wrapping _eval(argv) -> fork/execvp
 * with a fixed argv (no shell); all arguments are constants or fixed paths. */
static const char *host_key_types[] = { "rsa", "ecdsa", "ed25519", NULL };

/* nvram variables where stock/SWRT firmware kept host keys; migrating them
 * keeps the host key fingerprint across the upgrade. */
static const char *legacy_nvram_key(const char *type)
{
	if (!strcmp(type, "rsa"))
		return "sshd_hostkey";
	if (!strcmp(type, "ecdsa"))
		return "sshd_ecdsakey";
	return NULL;
}

/* f_size() returns (unsigned long)-1 for a missing file */
static int key_ok(const char *path)
{
	unsigned long n = f_size(path);

	return n != (unsigned long)-1 && n > 0;
}

/* Put a host key at path: legacy nvram copy first, else generate one. */
static int make_host_key(const char *type, const char *path)
{
	const char *nv = legacy_nvram_key(type);

	if (nv && *nvram_safe_get(nv) && nvram_get_file(nv, path, 2048) && key_ok(path)) {
		chmod(path, 0600);	/* nvram_get_file() writes 0644 */
		return 0;
	}
	unlink(path);
	eval("dropbearkey", "-t", (char *)type, "-f", (char *)path);
	return key_ok(path) ? 0 : -1;
}

static void check_host_keys(void)
{
	char src[64], dst[64];
	const char **t;
	int nojffs = 0;

	if (!d_exists("/jffs/.ssh") && mkdir("/jffs/.ssh", 0700)) {
		logmessage("dropbear", "JFFS unwritable - creating temporary keys in RAM");
		nojffs = 1;
	}

	for (t = host_key_types; *t; t++) {
		snprintf(dst, sizeof(dst), "/etc/dropbear/dropbear_%s_host_key", *t);
		unlink(dst);
		if (!nojffs) {
			snprintf(src, sizeof(src), "/jffs/.ssh/dropbear_%s_host_key", *t);
			if ((key_ok(src) || make_host_key(*t, src) == 0) &&
			    symlink(src, dst) == 0)
				continue;
			logmessage("dropbear", "cannot use %s - %s host key in RAM", src, *t);
		}
		if (make_host_key(*t, dst))
			logmessage("dropbear", "failed to create %s host key", *t);
	}

	/* DSS is no longer supported by dropbear; drop the stale key */
	unlink("/etc/dropbear/dropbear_dss_host_key");
}

/* sshd_bfp on a non-routing unit (AP / AiMesh node / repeater), where
 * start_firewall() does nothing and the filter table is otherwise empty:
 * a small chain of its own, hooked into INPUT for TCP SYNs only (no conntrack
 * needed). The chain checks the port itself, so the INPUT jump never changes
 * and can be removed reliably after a port change. Routers get the same
 * limits from filter_setting(). */
#define NODE_BFP_JUMP "INPUT", "-p", "tcp", "--syn", "-j", "SSHBFP"

static void node_bfp_clear(void)
{
	int i;

	for (i = 0; i < 4; i++) {
		char *chk[] = { "iptables", "-C", NODE_BFP_JUMP, NULL };
		char *del[] = { "iptables", "-D", NODE_BFP_JUMP, NULL };

		if (_eval(chk, ">/dev/null", 0, NULL) != 0)
			break;
		_eval(del, ">/dev/null", 0, NULL);
	}
	{
		char *flush[] = { "iptables", "-F", "SSHBFP", NULL };
		char *drop[] = { "iptables", "-X", "SSHBFP", NULL };

		/* quiet: the chain is usually absent */
		_eval(flush, ">/dev/null", 0, NULL);
		_eval(drop, ">/dev/null", 0, NULL);
	}
}

static void node_bfp_set(void)
{
	char port[8];
	char *jump[] = { "iptables", "-I", NODE_BFP_JUMP, NULL };

	if (is_routing_enabled())
		return;
	node_bfp_clear();
	if (!nvram_get_int("sshd_enable") || !nvram_match("sshd_bfp", "1"))
		return;

	snprintf(port, sizeof(port), "%d", nvram_get_int("sshd_port") ? : 22);
	if (eval("iptables", "-N", "SSHBFP") != 0)
		return;
	eval("iptables", "-A", "SSHBFP", "-p", "tcp", "!", "--dport", port, "-j", "RETURN");
	eval("iptables", "-A", "SSHBFP", "-m", "recent", "--set", "--name", "SSH", "--rsource");
	eval("iptables", "-A", "SSHBFP", "-m", "recent", "--update", "--seconds", "60",
		"--hitcount", "4", "--name", "SSH", "--rsource", "-j", "DROP");
	_eval(jump, NULL, 0, NULL);
}

int start_sshd(void)
{
	char buf[3500], *port;
	char *dropbear_argv[] = { "dropbear",
		"-p", buf,	/* -p [address:]port */
		NULL,		/* -s */
		NULL, NULL,	/* -W receive_window_buffer */
		NULL, NULL,	/* -I idle_timeout */
		NULL, NULL,	/* -a or -j -k */
		NULL };
	char idle[12];
	int index = 3, haskey;

	/* An invalid port falls back to 22; never turn SSH off here, since on a
	 * wireless-only node that would lock the admin out. */
	if (nvram_get_int("sshd_port") <= 0 || nvram_get_int("sshd_port") > 65535)
		nvram_set("sshd_port", "22");

	if (!nvram_get_int("sshd_enable"))
		return 0;

	if (getpid() != 1) {
		notify_rc("start_sshd");
		return 0;
	}

	mkdir("/etc/dropbear", 0700);
	mkdir("/root/.ssh", 0700);

	strlcpy(buf, nvram_safe_get("sshd_authkeys"), sizeof(buf));
	replace_char(buf, '>', '\n');
	f_write_string("/root/.ssh/authorized_keys", buf, 0, 0600);
	haskey = strstr(buf, "ssh-") || strstr(buf, "ecdsa-") || strstr(buf, "sk-");

	check_host_keys();
	node_bfp_set();

	port = buf;
	/* sshd_enable: 1 = LAN & WAN, 2 = LAN only -> bind to the LAN address */
	if (is_routing_enabled() && nvram_get_int("sshd_enable") != 1)
		port += snprintf(buf, sizeof(buf), "%s:", nvram_safe_get("lan_ipaddr"));
	snprintf(port, sizeof(buf) - (port - buf), "%d", nvram_get_int("sshd_port") ? : 22);

	/* sshd_pass=0 -> -s (no password logins for anyone). The web UI refuses
	 * that without an authorized key; if it was set anyway (nvram CLI, a
	 * cleared key list) keep passwords on rather than lock the admin out of
	 * a node that may have no other console. -g (root only) is not used:
	 * the admin account is uid 0, so it would be the same as -s. */
	if (!nvram_get_int("sshd_pass")) {
		if (haskey)
			dropbear_argv[index++] = "-s";
		else
			logmessage("dropbear", "no authorized key - password login stays enabled");
	}

	if (nvram_get_int("sshd_rwb")) {
		dropbear_argv[index++] = "-W";
		dropbear_argv[index++] = nvram_safe_get("sshd_rwb");
	}

	/* sshd_idle_timeout: drop connections idle for this many seconds
	 * (dropbear -I, also covers scp/forwarding; 0 = off). The shell's own
	 * auto-logout stays shell_timeout (TMOUT in /etc/profile). */
	if (nvram_get_int("sshd_idle_timeout") > 0) {
		snprintf(idle, sizeof(idle), "%d", nvram_get_int("sshd_idle_timeout"));
		dropbear_argv[index++] = "-I";
		dropbear_argv[index++] = idle;
	}

	if (nvram_get_int("sshd_forwarding")) {
		dropbear_argv[index++] = "-a";
	} else {
		dropbear_argv[index++] = "-j";
		dropbear_argv[index++] = "-k";
	}

	return _eval(dropbear_argv, NULL, 0, NULL);
}

void stop_sshd(void)
{
	if (getpid() != 1) {
		notify_rc("stop_sshd");
		return;
	}

	if (pids("dropbear"))
		killall_tk("dropbear");
	if (!is_routing_enabled())
		node_bfp_clear();
}
