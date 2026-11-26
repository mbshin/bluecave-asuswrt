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
		if (nojffs) {
			eval("dropbearkey", "-t", (char *)*t, "-f", dst);
			continue;
		}
		snprintf(src, sizeof(src), "/jffs/.ssh/dropbear_%s_host_key", *t);
		if (!f_exists(src))
			eval("dropbearkey", "-t", (char *)*t, "-f", src);
		unlink(dst);
		eval("ln", "-s", src, dst);
	}

	/* DSS is no longer supported by dropbear; drop the stale key */
	unlink("/etc/dropbear/dropbear_dss_host_key");
}

int start_sshd(void)
{
	char buf[3500], *port;
	char *dropbear_argv[] = { "dropbear",
		"-p", buf,	/* -p [address:]port */
		NULL,		/* -s */
		NULL, NULL,	/* -W receive_window_buffer */
		NULL, NULL,	/* -a or -j -k */
		NULL };
	int index = 3;

	if (nvram_get_int("sshd_port") <= 0 || nvram_get_int("sshd_port") > 65535) {
		nvram_set_int("sshd_enable", 0);
		nvram_set("sshd_port", "22");
	}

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

	check_host_keys();

	port = buf;
	/* sshd_enable: 1 = LAN & WAN, 2 = LAN only -> bind to the LAN address */
	if (is_routing_enabled() && nvram_get_int("sshd_enable") != 1)
		port += snprintf(buf, sizeof(buf), "%s:", nvram_safe_get("lan_ipaddr"));
	snprintf(port, sizeof(buf) - (port - buf), "%d", nvram_get_int("sshd_port") ? : 22);

	if (!nvram_get_int("sshd_pass"))
		dropbear_argv[index++] = "-s";

	if (nvram_get_int("sshd_rwb")) {
		dropbear_argv[index++] = "-W";
		dropbear_argv[index++] = nvram_safe_get("sshd_rwb");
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
}
