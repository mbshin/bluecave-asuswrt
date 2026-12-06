/*
 * Blue Cave NG: Bluetooth only while the router is not set up yet.
 *
 * The firmware uses Bluetooth for one thing: setting up a new (or reset)
 * router from the ASUS Router app over BLE, served by the prebuilt
 * bluetoothd ("-p aqis": only the ASUS GATT setup plugin). hotplug2 runs
 * start_bluetooth_service when hci0 appears unless x_Setting=1, the
 * service itself skips the start once x_Setting=1, and after a setup over
 * BLE the watchdog (bt_turn_off_service) stops bluetoothd. What stays on
 * in the stock firmware: dbus-daemon (only bluetoothd uses it) is started
 * in every mode, init brings hci0 up at boot, and a bluetoothd started
 * before a setup done in the web UI or before AiMesh onboarding keeps
 * running until the next reboot.
 *
 * Here, unless nvram ng_bt_keep=1 (stock behaviour):
 *   - ng_bt_wanted() is 0 once x_Setting=1 or on an AiMesh node (re_mode=1)
 *   - start_services() starts dbus-daemon only when it is wanted
 *   - start_bluetooth_service() skips the start when it is not wanted
 *   - the watchdog stops bluetoothd and dbus-daemon and takes hci0 down
 *     NG_BT_GRACE seconds after it first sees the router set up, while no
 *     BLE setup is being finished (bt_turn_off_service pending) and no
 *     Bluetooth connection is open. Once, so a bluetoothd started by hand
 *     afterwards (restart_bluetoothd) keeps running.
 * A reset router (x_Setting=0) boots with Bluetooth as before.
 *
 * This program is free software; you can redistribute it and/or
 * modify it under the terms of the GNU General Public License as
 * published by the Free Software Foundation; either version 2 of
 * the License, or (at your option) any later version.
 */

#ifndef NGBT_TEST
#include <rc.h>
#include <sys/ioctl.h>
#include <bluetooth/bluetooth.h>
#include <bluetooth/hci.h>
#else
#include "ngbt_test.h"
#endif
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#define NG_BT_GRACE	300	/* seconds */

int ng_bt_keep(void)
{
	return nvram_match("ng_bt_keep", "1");
}

/* should the BLE setup service run now? */
int ng_bt_wanted(void)
{
	if (nvram_get_int("x_Setting") == 1)	/* stock rule */
		return 0;
	if (ng_bt_keep())
		return 1;
	if (nvram_get_int("re_mode") == 1)	/* AiMesh node, onboarded */
		return 0;
	return 1;
}

#ifndef NGBT_TEST
/* open ACL/LE connections on hci0, 0 if none or no adapter */
static int ng_bt_connections(void)
{
	struct {
		struct hci_conn_list_req req;
		struct hci_conn_info info[8];
	} cl;
	int fd, n = 0;

	if ((fd = socket(AF_BLUETOOTH, SOCK_RAW | SOCK_CLOEXEC, BTPROTO_HCI)) < 0)
		return 0;
	memset(&cl, 0, sizeof(cl));
	cl.req.dev_id = 0;
	cl.req.conn_num = 8;
	if (ioctl(fd, HCIGETCONNLIST, (void *) &cl) == 0)
		n = cl.req.conn_num;
	close(fd);
	return n;
}

static void ng_bt_off(void)
{
	extern int check_bluetooth_device(const char *bt_dev);

	stop_bluetooth_service();
	if (pids("dbus-daemon"))
		kill_pidfile_tk("/var/run/dbus.pid");
	if (check_bluetooth_device("hci0") == 0)
		eval("hciconfig", "hci0", "down");
	logmessage("BLE", "router is set up: Bluetooth off (nvram ng_bt_keep=1 keeps it on)");
}
#endif

/* from the watchdog, about once a second */
void ng_bt_watchdog(void)
{
	static long since;	/* uptime when first seen set up, 0: not set up */
	static int done;
	long now;

	if (ng_bt_keep() || ng_bt_wanted()) {
		since = 0;
		done = 0;
		return;
	}
	if (done)
		return;
	now = uptime();
	if (!since) {
		since = now ? now : 1;
		return;
	}
	if (now - since < NG_BT_GRACE)
		return;
	if (*nvram_safe_get("bt_turn_off_service"))	/* BLE setup finishing */
		return;
	if (ng_bt_connections())
		return;
	done = 1;
	ng_bt_off();
}
