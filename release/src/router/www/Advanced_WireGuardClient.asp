<!DOCTYPE html PUBLIC "-//W3C//DTD XHTML 1.0 Transitional//EN" "http://www.w3.org/TR/xhtml1/DTD/xhtml1-transitional.dtd">
<html xmlns="http://www.w3.org/1999/xhtml">
<html xmlns:v>
<head>
<meta http-equiv="X-UA-Compatible" content="IE=Edge"/>
<meta http-equiv="Content-Type" content="text/html; charset=utf-8" />
<meta HTTP-EQUIV="Pragma" CONTENT="no-cache">
<meta HTTP-EQUIV="Expires" CONTENT="-1">
<link rel="shortcut icon" href="images/favicon.png">
<link rel="icon" href="images/favicon.png">
<title><#Web_Title#> - WireGuard Client</title>
<link rel="stylesheet" type="text/css" href="index_style.css">
<link rel="stylesheet" type="text/css" href="form_style.css">
<style>
.wg_conf { width:98%; height:170px; font-family:monospace; font-size:12px; background:#2f3a3e; color:#fff; border:1px solid #929ea1; }
.wg_key { font-family:monospace; }
#wgc_devs td { text-align:center; }
#wgc_import_msg { margin-top:4px; }
</style>
<script language="JavaScript" type="text/javascript" src="/state.js"></script>
<script language="JavaScript" type="text/javascript" src="/general.js"></script>
<script language="JavaScript" type="text/javascript" src="/validator.js"></script>
<script language="JavaScript" type="text/javascript" src="/popup.js"></script>
<script language="JavaScript" type="text/javascript" src="/help.js"></script>
<script language="JavaSCript" type="text/javascript" src="/js/jquery.js"></script>
<script>
var lan_ipaddr = '<% nvram_get("lan_ipaddr"); %>';
var lan_netmask = '<% nvram_get("lan_netmask"); %>';
var wgc_enable_orig = '<% nvram_get("wgc1_enable"); %>';
var wgc_status = { state: '<% nvram_get("wgc1_state"); %>', now: 0, hs: 0, rx: 0, tx: 0, ep: "" };
var dhcp_staticlist = decodeURIComponent('<% nvram_char_to_ascii("", "dhcp_staticlist"); %>');
var devs = [];	/* [name, ip, mac] */

/* WGC-PARSER-BEGIN: pure functions, unit-tested with node */
var WGC = (function() {
	function octets(s) {
		var p = s.split(".");
		if (p.length != 4) return null;
		for (var i = 0; i < 4; i++) {
			if (!/^(0|[1-9]\d{0,2})$/.test(p[i]) || parseInt(p[i], 10) > 255) return null;
			p[i] = parseInt(p[i], 10);
		}
		return p;
	}
	function isIPv4(s) { return octets(s) != null; }
	/* "a.b.c.d" or "a.b.c.d/n" -> {ip, bits, net}; bits 32 when absent */
	function cidr4(s) {
		var m = /^([0-9.]{7,15})(?:\/(\d{1,2}))?$/.exec(s), o;
		if (!m || !(o = octets(m[1]))) return null;
		var bits = m[2] === undefined ? 32 : parseInt(m[2], 10);
		if (bits > 32) return null;
		var ip = ((o[0] << 24) >>> 0) + (o[1] << 16) + (o[2] << 8) + o[3];
		var mask = bits == 0 ? 0 : (0xffffffff << (32 - bits)) >>> 0;
		return { ip: ip, bits: bits, net: (ip & mask) >>> 0 };
	}
	function isIPv6(s) {
		if (!/^[0-9A-Fa-f:.]{2,45}$/.test(s) || s.indexOf(":") < 0) return false;
		var dbl = s.split("::");
		if (dbl.length > 2) return false;
		var groups = 0, parts = [];
		for (var d = 0; d < dbl.length; d++) {
			if (dbl[d] === "") continue;
			var g = dbl[d].split(":");
			for (var i = 0; i < g.length; i++) parts.push(g[i]);
		}
		for (var j = 0; j < parts.length; j++) {
			if (j == parts.length - 1 && parts[j].indexOf(".") >= 0) {
				if (!isIPv4(parts[j])) return false;
				groups += 2;
			} else if (/^[0-9A-Fa-f]{1,4}$/.test(parts[j])) groups++;
			else return false;
		}
		return dbl.length == 2 ? groups <= 7 : groups == 8;
	}
	function cidr6(s) {
		var m = /^([^\/]+)(?:\/(\d{1,3}))?$/.exec(s);
		return !!m && isIPv6(m[1]) && (m[2] === undefined || parseInt(m[2], 10) <= 128);
	}
	/* Address: one IPv4 address with a prefix, at most one IPv6 address -> {a4, a6} or null */
	function addrs(v) {
		var l = list(v), r = { a4: null, a6: null }, c;
		for (var i = 0; i < l.length; i++) {
			if ((c = cidr4(l[i]))) { if (r.a4 || c.bits < 1) return null; r.a4 = l[i]; }
			else if (cidr6(l[i])) { if (r.a6 || /\/0+$/.test(l[i])) return null; r.a6 = l[i]; }
			else return null;
		}
		return r.a4 ? r : null;
	}
	function validMac(m) { return /^([0-9A-Fa-f]{2}:){5}[0-9A-Fa-f]{2}$/.test(m) && !(parseInt(m.substr(0, 2), 16) & 1) && !/^(00:){5}00$/.test(m); }
	function validKey(k) { return /^[A-Za-z0-9+\/]{42}[AEIMQUYcgkosw048]=$/.test(k); }
	function validHost(h) {
		if (h.length < 1 || h.length > 253) return false;
		if (h.indexOf(":") >= 0) return isIPv6(h);
		return /^[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?(\.[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?)*$/.test(h);
	}
	function validPort(p) { return /^\d{1,5}$/.test(p) && +p >= 1 && +p <= 65535; }
	function list(v) { return String(v).split(/[,\s]+/).filter(function(x) { return x !== ""; }); }
	/* "host:port", "a.b.c.d:port" or "[v6]:port" */
	function endpoint(v) {
		var m = /^\[([0-9A-Fa-f:.]+)\]:(\d{1,5})$/.exec(v) || /^([^:\[\]\s]+):(\d{1,5})$/.exec(v);
		if (!m || !validHost(m[1]) || !validPort(m[2])) return null;
		return { host: m[1], port: m[2] };
	}

	/* the form fields; returns "" or what is wrong */
	function validate(f) {
		var a;
		if (!validKey(f.priv)) return "Private key: not a WireGuard key (44 characters of base64).";
		if (f.addr.length > 127 || !(a = addrs(f.addr))) return "Address: one IPv4 address of this tunnel, optionally one IPv6 address, e.g. 10.64.0.2/32, fd00::2/128.";
		var dns = list(f.dns);
		if (f.dns.length > 127) return "DNS: too long.";
		for (var i = 0; i < dns.length; i++)
			if (!isIPv4(dns[i]) && !isIPv6(dns[i])) return "DNS: " + dns[i] + " is not an IP address.";
		if (f.mtu !== "" && !(/^\d{4}$/.test(f.mtu) && +f.mtu >= 1280 && +f.mtu <= 1500)) return "MTU: 1280 to 1500.";
		if (!validKey(f.ppub)) return "Peer public key: not a WireGuard key.";
		if (f.psk !== "" && !validKey(f.psk)) return "Preshared key: not a WireGuard key.";
		if (!validHost(f.ep_addr)) return "Endpoint: a host name or IP address.";
		if (!validPort(f.ep_port)) return "Endpoint port: 1 to 65535.";
		var aips = list(f.aips);
		if (aips.length < 1 || aips.length > 32 || f.aips.length > 1023) return "Allowed IPs: 1 to 32 networks.";
		for (var j = 0; j < aips.length; j++)
			if (!cidr4(aips[j]) && !cidr6(aips[j])) return "Allowed IPs: " + aips[j] + " is not a network.";
		if (f.alive !== "" && !(/^\d{1,5}$/.test(f.alive) && +f.alive <= 65535)) return "Keepalive: 0 to 65535 seconds.";
		return "";
	}

	var IGNORED = { listenport: 1, fwmark: 1, table: 1, preup: 1, postup: 1, predown: 1, postdown: 1, saveconfig: 1 };
	var MULTI = { address: 1, dns: 1, allowedips: 1 };
	var IFACE = { privatekey: 1, address: 1, dns: 1, mtu: 1 };
	var PEER = { publickey: 1, presharedkey: 1, endpoint: 1, allowedips: 1, persistentkeepalive: 1 };

	/* a provider's wg-quick .conf -> { fields, warnings }; throws Error */
	function parseConf(text) {
		if (typeof text != "string" || text.length > 16384) throw new Error("The file is too large for a WireGuard config.");
		text = text.replace(/^﻿/, "");
		if (/[\x00-\x08\x0B\x0C\x0E-\x1F\x7F]/.test(text)) throw new Error("The file has binary data; it is not a WireGuard config.");
		var peers = (text.match(/^[ \t]*\[[ \t]*peer[ \t]*\]/gim) || []).length;
		if (peers > 1) throw new Error("The file has " + peers + " peers; only one is supported.");
		var lines = text.split(/\r\n|\r|\n/), sec = "", nIf = 0, nPeer = 0, kv = { "interface": {}, peer: {} }, warn = [];
		for (var n = 0; n < lines.length; n++) {
			var line = lines[n].replace(/#.*$/, "").replace(/^\s+|\s+$/g, ""), m;
			if (line === "") continue;
			if ((m = /^\[\s*([A-Za-z]+)\s*\]$/.exec(line))) {
				sec = m[1].toLowerCase();
				if (sec == "interface") nIf++;
				else if (sec == "peer") nPeer++;
				else throw new Error("Line " + (n + 1) + ": unknown section [" + m[1] + "].");
				continue;
			}
			if (!(m = /^([A-Za-z]+)\s*=\s*(.*)$/.exec(line))) throw new Error("Line " + (n + 1) + ": expected \"Key = Value\".");
			if (!sec) throw new Error("Line " + (n + 1) + ": outside [Interface] or [Peer].");
			var key = m[1].toLowerCase(), val = m[2];
			if (sec == "interface" && IGNORED[key]) { warn.push(m[1] + " is ignored."); continue; }
			if (!(sec == "interface" ? IFACE : PEER)[key]) throw new Error("Line " + (n + 1) + ": unknown key " + m[1] + " in [" + sec + "].");
			var t = kv[sec];
			if (t[key] !== undefined && !MULTI[key]) throw new Error(m[1] + " appears twice.");
			t[key] = t[key] === undefined ? val : t[key] + "," + val;
		}
		if (nIf != 1) throw new Error(nIf ? "More than one [Interface]." : "No [Interface] section.");
		if (nPeer != 1) throw new Error(nPeer ? "The file has " + nPeer + " peers; only one is supported." : "No [Peer] section.");
		var I = kv["interface"], P = kv.peer, f = {}, i;

		f.priv = I.privatekey || "";
		var a4 = [], a6 = [], ad = list(I.address || "");
		for (i = 0; i < ad.length; i++) {
			if (cidr4(ad[i])) a4.push(ad[i].indexOf("/") < 0 ? ad[i] + "/32" : ad[i]);
			else if (cidr6(ad[i])) a6.push(ad[i].indexOf("/") < 0 ? ad[i] + "/128" : ad[i]);
			else throw new Error("Address: " + ad[i] + " is not an address.");
		}
		if (!a4.length) throw new Error("Address: no IPv4 address (IPv6-only tunnels are not supported).");
		if (a4.length > 1) warn.push("Only the first IPv4 address is used.");
		if (a6.length > 1) warn.push("Only the first IPv6 address is used.");
		f.addr = a4[0] + (a6.length ? ", " + a6[0] : "");

		var dns = [], dd = list(I.dns || "");
		for (i = 0; i < dd.length; i++) {
			if (isIPv4(dd[i]) || isIPv6(dd[i])) dns.push(dd[i]);
			else if (validHost(dd[i])) warn.push("DNS search domain " + dd[i] + " is ignored.");
			else throw new Error("DNS: " + dd[i] + " is not an address.");
		}
		f.dns = dns.join(", ");
		f.mtu = I.mtu === undefined ? "" : I.mtu;

		f.ppub = P.publickey || "";
		f.psk = P.presharedkey || "";
		if (P.endpoint === undefined) throw new Error("[Peer] has no Endpoint.");
		var ep = endpoint(P.endpoint);
		if (!ep) throw new Error("Endpoint: \"" + P.endpoint + "\" is not host:port.");
		f.ep_addr = ep.host;
		f.ep_port = ep.port;
		f.aips = list(P.allowedips || "").join(", ");
		var ka = P.persistentkeepalive;
		f.alive = ka === undefined ? "" : (/^off$/i.test(ka) ? "0" : ka);

		var err = validate(f);
		if (err) throw new Error(err);
		return { fields: f, warnings: warn };
	}

	return { cidr4: cidr4, isIPv4: isIPv4, isIPv6: isIPv6, cidr6: cidr6, addrs: addrs, validMac: validMac, validKey: validKey,
		validHost: validHost, validPort: validPort, endpoint: endpoint, validate: validate, parseConf: parseConf };
})();
/* WGC-PARSER-END */

var FIELDS = ["priv", "addr", "dns", "mtu", "ppub", "psk", "ep_addr", "ep_port", "aips", "alive"];

function htmlEsc(s) {
	return String(s).replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;").replace(/"/g, "&quot;");
}
function fld(k) { return document.form["wgc1_" + k]; }
function getFields() {
	var f = {};
	for (var i = 0; i < FIELDS.length; i++) f[FIELDS[i]] = fld(FIELDS[i]).value.replace(/^\s+|\s+$/g, "");
	return f;
}
function lanNet() {
	return WGC.cidr4(lan_ipaddr + "/" + (function(m) {
		var c = WGC.cidr4(m), b = 0;
		for (var i = 31; c && i >= 0 && ((c.ip >>> i) & 1); i--) b++;
		return b;
	})(lan_netmask));
}

function doImport() {
	var msg = document.getElementById("wgc_import_msg");
	try {
		var r = WGC.parseConf(document.getElementById("wgc_conf").value);
		for (var i = 0; i < FIELDS.length; i++) fld(FIELDS[i]).value = r.fields[FIELDS[i]];
		msg.style.color = "#66FF66";
		msg.innerHTML = "Imported. Check the settings below, then click Apply." +
			(r.warnings.length ? "<br>" + htmlEsc(r.warnings.join(" ")) : "");
		document.getElementById("wgc_conf").value = "";
	} catch (e) {
		msg.style.color = "#FFCC00";
		msg.innerHTML = "Not imported: " + htmlEsc(e.message);
	}
}

function loadFile(input) {
	var f = input.files && input.files[0];
	if (!f) return;
	if (f.size > 16384) { alert("The file is too large for a WireGuard config."); input.value = ""; return; }
	var rd = new FileReader();
	rd.onload = function() { document.getElementById("wgc_conf").value = rd.result; doImport(); input.value = ""; };
	rd.readAsText(f);
}

function parseDevs() {
	var raw = decodeURIComponent('<% nvram_char_to_ascii("", "wgc1_rt_list"); %>');
	var ents = raw.split("<");
	for (var i = 0; i < ents.length; i++) {
		if (!ents[i]) continue;
		var f = ents[i].split(">");
		devs.push([f[0] || "", f[1] || "", f[2] || ""]);
	}
}

function drawDevs() {
	var h = '<table width="100%" border="1" align="center" cellpadding="4" cellspacing="0" class="list_table" id="wgc_devs">';
	if (devs.length == 0)
		h += '<tr><td style="color:#FFCC00;" colspan="4"><#IPConnection_VSList_Norule#></td></tr>';
	for (var i = 0; i < devs.length; i++)
		h += '<tr><td width="28%">' + htmlEsc(devs[i][0]) + '</td><td width="26%">' + htmlEsc(devs[i][1]) + '</td>' +
			'<td width="30%">' + (devs[i][2] ? htmlEsc(devs[i][2]) : '<span style="color:#FFCC00;" title="Looked up from DHCP and ARP when the tunnel starts">auto</span>') + '</td>' +
			'<td width="16%"><input class="remove_btn" type="button" onclick="delDev(' + i + ');" value=""></td></tr>';
	document.getElementById("wgc_devs_block").innerHTML = h + '</table>';
}

function addDev() {
	var name = document.form.wgc_new_name.value.replace(/^\s+|\s+$/g, "");
	var ip = document.form.wgc_new_ip.value.replace(/^\s+|\s+$/g, "");
	var mac = document.form.wgc_new_mac.value.replace(/^\s+|\s+$/g, "").replace(/-/g, ":").toUpperCase();
	var c = WGC.cidr4(ip), lan = lanNet();
	if (!/^[A-Za-z0-9 _.\-]{0,32}$/.test(name)) { alert("Name: up to 32 letters, digits, space, - _ ."); return; }
	if (!c || c.bits < 24) { alert("Address: a LAN device IP (or a range up to /24, e.g. 192.168.50.64/26)."); document.form.wgc_new_ip.focus(); return; }
	if (lan && (c.bits < lan.bits || ((c.net ^ lan.net) >>> (32 - lan.bits)) != 0)) { alert("Address: must be inside the LAN, " + lan_ipaddr + "/" + lan.bits + "."); return; }
	if (c.bits == 32 && c.ip == WGC.cidr4(lan_ipaddr).ip) { alert("That is the router."); return; }
	if (mac !== "" && !WGC.validMac(mac)) { alert("MAC address: e.g. 02:11:22:33:44:55, or empty."); document.form.wgc_new_mac.focus(); return; }
	if (mac === "" && c.bits == 32) mac = staticMac(ip);
	for (var i = 0; i < devs.length; i++)
		if (devs[i][1] == ip) { alert("This address is already listed."); return; }
	if (devs.length >= 32) { alert("Up to 32 devices."); return; }
	devs.push([name, ip, mac]);
	document.form.wgc_new_name.value = "";
	document.form.wgc_new_ip.value = "";
	document.form.wgc_new_mac.value = "";
	drawDevs();
}

/* the MAC of a DHCP manual assignment ("<mac>ip>...") */
function staticMac(ip) {
	var ents = dhcp_staticlist.split("<");
	for (var i = 0; i < ents.length; i++) {
		var f = ents[i].split(">");
		if (f[1] == ip && WGC.validMac(f[0])) return f[0].toUpperCase();
	}
	return "";
}

function delDev(i) { devs.splice(i, 1); drawDevs(); }

function showMode() {
	var dev = document.form.wgc1_rt.value == "1";
	document.getElementById("wgc_devs_tbl").style.display = dev ? "" : "none";
	document.getElementById("wgc_devs_block").style.display = dev ? "" : "none";
	document.getElementById("wgc_kill_desc").innerHTML = dev ? "The listed devices" : "The whole LAN";
}

function fmtBytes(n) {
	var u = ["B", "KiB", "MiB", "GiB", "TiB"], i = 0;
	while (n >= 1024 && i < u.length - 1) { n /= 1024; i++; }
	return (i ? n.toFixed(1) : n) + " " + u[i];
}

function drawStatus() {
	var s = wgc_status, t;
	if (s.state == "1") {
		if (!s.hs) t = "Connecting: no handshake yet";
		else {
			var age = Math.max(0, s.now - s.hs);
			t = (age > 180 ? '<span style="color:#FFCC00;">No handshake for ' : "Connected, last handshake ") +
				(age < 120 ? age + " s" : Math.round(age / 60) + " min") + " ago" + (age > 180 ? "</span>" : "");
		}
		t += " &nbsp; received " + fmtBytes(s.rx) + ", sent " + fmtBytes(s.tx);
		if (s.ep) t += " &nbsp; endpoint " + htmlEsc(s.ep);
	} else if (s.state == "2" || wgc_enable_orig == "1")
		t = '<span style="color:#FFCC00;">Not running: see System Log</span>';
	else
		t = "Off";
	document.getElementById("wgc_status").innerHTML = t;
}

function updateStatus() {
	$.ajax({
		url: "/ajax_wgc_status.asp",
		dataType: "script",
		error: function() { setTimeout(updateStatus, 10000); },
		success: function() { drawStatus(); setTimeout(updateStatus, 3000); }
	});
}

function initial() {
	show_menu();
	parseDevs();
	drawDevs();
	showMode();
	drawStatus();
	if (wgc_enable_orig == "1") updateStatus();
}

function applyRule() {
	var f = getFields();
	if (document.form.wgc1_enable[0].checked || f.priv || f.ppub) {
		var err = WGC.validate(f);
		if (err) { alert(err); return; }
		var a = WGC.cidr4(WGC.addrs(f.addr).a4), lan = lanNet();
		if (lan && a && a.bits >= lan.bits && ((a.net ^ lan.net) >>> (32 - lan.bits)) == 0) { alert("Address: the tunnel address is inside the LAN."); return; }
	}
	if (document.form.wgc1_rt.value == "1" && devs.length == 0 && document.form.wgc1_enable[0].checked) {
		alert("Add at least one device, or send the whole LAN through the tunnel.");
		return;
	}
	if (document.form.wgc1_kill[0].checked && document.form.wgc1_rt.value == "0" &&
	    !confirm("Kill switch with the whole LAN: no device has internet access while the tunnel is down. Continue?"))
		return;
	for (var i = 0; i < FIELDS.length; i++) fld(FIELDS[i]).value = f[FIELDS[i]];
	var s = "";
	for (var j = 0; j < devs.length; j++) s += "<" + devs[j][0] + ">" + devs[j][1] + (devs[j][2] ? ">" + devs[j][2] : "");
	document.form.wgc1_rt_list.value = s;
	showLoading();
	document.form.submit();
}
</script>
</head>
<body onload="initial();" onunLoad="return unload_body();" class="bg">
<div id="TopBanner"></div>
<div id="Loading" class="popup_bg"></div>
<iframe name="hidden_frame" id="hidden_frame" src="" width="0" height="0" frameborder="0"></iframe>
<form method="post" name="form" id="ruleForm" action="/start_apply.htm" target="hidden_frame">
<input type="hidden" name="current_page" value="Advanced_WireGuardClient.asp">
<input type="hidden" name="next_page" value="Advanced_WireGuardClient.asp">
<input type="hidden" name="modified" value="0">
<input type="hidden" name="action_mode" value="apply">
<input type="hidden" name="action_script" value="restart_wgc">
<input type="hidden" name="action_wait" value="5">
<input type="hidden" name="first_time" value="">
<input type="hidden" name="preferred_lang" id="preferred_lang" value="<% nvram_get("preferred_lang"); %>">
<input type="hidden" name="firmver" value="<% nvram_get("firmver"); %>">
<input type="hidden" name="wgc1_rt_list" value="">

<table class="content" align="center" cellpadding="0" cellspacing="0">
  <tr>
    <td width="17">&nbsp;</td>
    <td valign="top" width="202">
      <div id="mainMenu"></div>
      <div id="subMenu"></div></td>
    <td valign="top">
      <div id="tabMenu" class="submenuBlock"></div>
      <table width="98%" border="0" align="left" cellpadding="0" cellspacing="0">
        <tr>
          <td valign="top">
            <table width="760px" border="0" cellpadding="4" cellspacing="0" bordercolor="#6b8fa3" class="FormTitle" id="FormTitle">
              <tbody>
              <tr bgcolor="#4D595D">
              <td valign="top">
                <div>&nbsp;</div>
                <div class="formfonttitle">VPN - WireGuard Client</div>
                <div style="margin:10px 0 10px 5px;" class="splitLine"></div>
                <div class="formfontdesc">Connects this router to a WireGuard VPN provider or server, and sends the whole LAN or selected devices through it. The router's own traffic keeps using the WAN. Import the <b>.conf</b> file from your provider, or fill in the fields, then click <b>Apply</b>.</div>

                <table width="100%" border="1" align="center" cellpadding="4" cellspacing="0" bordercolor="#6b8fa3" class="FormTable">
                  <thead><tr><td colspan="2">Client</td></tr></thead>
                  <tr>
                    <th>Enable WireGuard client</th>
                    <td>
                      <input type="radio" name="wgc1_enable" class="input" value="1" <% nvram_match_x("", "wgc1_enable", "1", "checked"); %>><#checkbox_Yes#>
                      <input type="radio" name="wgc1_enable" class="input" value="0" <% nvram_match_x("", "wgc1_enable", "0", "checked"); %>><#checkbox_No#>
                    </td>
                  </tr>
                  <tr>
                    <th>Status</th>
                    <td><span id="wgc_status"></span></td>
                  </tr>
                </table>

                <table width="100%" border="1" align="center" cellpadding="4" cellspacing="0" bordercolor="#6b8fa3" class="FormTable" style="margin-top:8px;">
                  <thead><tr><td colspan="2">Import a config file</td></tr></thead>
                  <tr>
                    <th>Provider .conf file</th>
                    <td>
                      <input type="file" accept=".conf,.txt,text/plain" onchange="loadFile(this);">
                      <div class="formfontdesc" style="margin:4px 0;">or paste it here:</div>
                      <textarea class="wg_conf" id="wgc_conf" spellcheck="false" autocorrect="off" autocapitalize="off" placeholder="[Interface]&#10;PrivateKey = ...&#10;Address = 10.64.0.2/32&#10;DNS = 10.64.0.1&#10;&#10;[Peer]&#10;PublicKey = ...&#10;Endpoint = vpn.example.com:51820&#10;AllowedIPs = 0.0.0.0/0"></textarea>
                      <input type="button" class="button_gen" onclick="doImport();" value="Import">
                      <div id="wgc_import_msg" class="formfontdesc"></div>
                    </td>
                  </tr>
                </table>

                <table width="100%" border="1" align="center" cellpadding="4" cellspacing="0" bordercolor="#6b8fa3" class="FormTable" style="margin-top:8px;">
                  <thead><tr><td colspan="2">Interface</td></tr></thead>
                  <tr>
                    <th>Private key</th>
                    <td><input type="password" maxlength="44" class="input_32_table wg_key" name="wgc1_priv" value="<% nvram_get("wgc1_priv"); %>" autocomplete="off" autocorrect="off" autocapitalize="off">
                      <input type="checkbox" onclick="document.form.wgc1_priv.type = this.checked ? 'text' : 'password';"> show</td>
                  </tr>
                  <tr>
                    <th>Address</th>
                    <td><input type="text" maxlength="127" class="input_32_table" name="wgc1_addr" value="<% nvram_get("wgc1_addr"); %>" autocorrect="off" autocapitalize="off"> <span>e.g. 10.64.0.2/32, fd00::2/128 (IPv6 optional)</span></td>
                  </tr>
                  <tr>
                    <th>DNS servers</th>
                    <td><input type="text" maxlength="127" class="input_32_table" name="wgc1_dns" value="<% nvram_get("wgc1_dns"); %>" autocorrect="off" autocapitalize="off"></td>
                  </tr>
                  <tr>
                    <th>MTU</th>
                    <td><input type="text" maxlength="4" class="input_6_table" name="wgc1_mtu" onKeyPress="return validator.isNumber(this,event);" value="<% nvram_get("wgc1_mtu"); %>"> <span>Default: 1420</span></td>
                  </tr>
                </table>

                <table width="100%" border="1" align="center" cellpadding="4" cellspacing="0" bordercolor="#6b8fa3" class="FormTable" style="margin-top:8px;">
                  <thead><tr><td colspan="2">Peer (server)</td></tr></thead>
                  <tr>
                    <th>Public key</th>
                    <td><input type="text" maxlength="44" class="input_32_table wg_key" name="wgc1_ppub" value="<% nvram_get("wgc1_ppub"); %>" autocorrect="off" autocapitalize="off"></td>
                  </tr>
                  <tr>
                    <th>Preshared key (optional)</th>
                    <td><input type="password" maxlength="44" class="input_32_table wg_key" name="wgc1_psk" value="<% nvram_get("wgc1_psk"); %>" autocomplete="off" autocorrect="off" autocapitalize="off"></td>
                  </tr>
                  <tr>
                    <th>Endpoint address</th>
                    <td><input type="text" maxlength="253" class="input_32_table" name="wgc1_ep_addr" value="<% nvram_get("wgc1_ep_addr"); %>" autocorrect="off" autocapitalize="off"></td>
                  </tr>
                  <tr>
                    <th>Endpoint port</th>
                    <td><input type="text" maxlength="5" class="input_6_table" name="wgc1_ep_port" onKeyPress="return validator.isNumber(this,event);" value="<% nvram_get("wgc1_ep_port"); %>"></td>
                  </tr>
                  <tr>
                    <th>Allowed IPs</th>
                    <td><input type="text" maxlength="1023" class="input_32_table" name="wgc1_aips" value="<% nvram_get("wgc1_aips"); %>" autocorrect="off" autocapitalize="off"> <span>0.0.0.0/0: all internet traffic</span></td>
                  </tr>
                  <tr>
                    <th>Persistent keepalive (s)</th>
                    <td><input type="text" maxlength="5" class="input_6_table" name="wgc1_alive" onKeyPress="return validator.isNumber(this,event);" value="<% nvram_get("wgc1_alive"); %>"> <span>0: off. Default: 25</span></td>
                  </tr>
                </table>

                <table width="100%" border="1" align="center" cellpadding="4" cellspacing="0" bordercolor="#6b8fa3" class="FormTable" style="margin-top:8px;">
                  <thead><tr><td colspan="2">Routing</td></tr></thead>
                  <tr>
                    <th>Send through the tunnel</th>
                    <td>
                      <select name="wgc1_rt" class="input_option" onchange="showMode();">
                        <option value="0" <% nvram_match_x("", "wgc1_rt", "0", "selected"); %>>The whole LAN</option>
                        <option value="1" <% nvram_match_x("", "wgc1_rt", "1", "selected"); %>>Only the devices listed below</option>
                      </select>
                    </td>
                  </tr>
                  <tr>
                    <th>Kill switch</th>
                    <td>
                      <input type="radio" name="wgc1_kill" class="input" value="1" <% nvram_match_x("", "wgc1_kill", "1", "checked"); %>><#checkbox_Yes#>
                      <input type="radio" name="wgc1_kill" class="input" value="0" <% nvram_match_x("", "wgc1_kill", "0", "checked"); %>><#checkbox_No#>
                      <div class="formfontdesc" style="margin-top:4px;"><span id="wgc_kill_desc"></span> get no internet access while the tunnel is down (also while it is still connecting).</div>
                    </td>
                  </tr>
                  <tr>
                    <th>NAT (masquerade)</th>
                    <td>
                      <input type="radio" name="wgc1_nat" class="input" value="1" <% nvram_match_x("", "wgc1_nat", "1", "checked"); %>><#checkbox_Yes#>
                      <input type="radio" name="wgc1_nat" class="input" value="0" <% nvram_match_x("", "wgc1_nat", "0", "checked"); %>><#checkbox_No#>
                      <span>Yes for VPN providers</span>
                    </td>
                  </tr>
                  <tr>
                    <th>DNS of the tunneled devices</th>
                    <td>
                      <select name="wgc1_dnsmode" class="input_option">
                        <option value="0" <% nvram_match_x("", "wgc1_dnsmode", "0", "selected"); %>>Unchanged (the router's DNS)</option>
                        <option value="1" <% nvram_match_x("", "wgc1_dnsmode", "1", "selected"); %>>Redirect to the tunnel DNS server</option>
                      </select>
                      <div class="formfontdesc" style="margin-top:4px;">Redirect sends their DNS queries (port 53) to the first IPv4 DNS server above, through the tunnel, and refuses their DNS queries to the router over IPv6. Local host names then don't resolve for them.</div>
                    </td>
                  </tr>
                  <tr>
                    <th>IPv6 of the tunneled devices</th>
                    <td>
                      <select name="wgc1_ipv6" class="input_option">
                        <option value="0" <% nvram_match_x("", "wgc1_ipv6", "0", "selected"); %>>Block (recommended)</option>
                        <option value="1" <% nvram_match_x("", "wgc1_ipv6", "1", "selected"); %>>Allow outside the tunnel (via the WAN)</option>
                      </select>
                      <div class="formfontdesc" style="margin-top:4px;">This firmware has no IPv6 NAT, so the tunnel carries their IPv6 only when NAT is off and Allowed IPs has IPv6 networks (a routed or site-to-site tunnel whose server routes the LAN's IPv6 prefix back). Otherwise their IPv6 is blocked, so it can't bypass the tunnel, and they use IPv4; Allow lets it use the WAN instead. The kill switch always blocks it.</div>
                    </td>
                  </tr>
                </table>

                <table width="100%" border="1" align="center" cellpadding="4" cellspacing="0" class="FormTable_table" style="margin-top:8px;" id="wgc_devs_tbl">
                  <thead><tr><td colspan="4">Devices using the tunnel (max 32)</td></tr></thead>
                  <tr>
                    <th width="28%">Name</th><th width="26%">IP address</th><th width="30%">MAC address (for IPv6)</th><th width="16%"><#list_add_delete#></th>
                  </tr>
                  <tr>
                    <td width="28%"><input type="text" maxlength="32" class="input_15_table" name="wgc_new_name" autocorrect="off" autocapitalize="off"></td>
                    <td width="26%"><input type="text" maxlength="18" class="input_15_table" name="wgc_new_ip" autocorrect="off" autocapitalize="off"></td>
                    <td width="30%"><input type="text" maxlength="17" class="input_18_table" name="wgc_new_mac" placeholder="auto" autocorrect="off" autocapitalize="off"></td>
                    <td width="16%"><input type="button" class="add_btn" onClick="addDev();" value=""></td>
                  </tr>
                </table>
                <div id="wgc_devs_block"></div>
                <div class="formfontdesc" style="margin-top:6px;">Give listed devices a fixed address (LAN - DHCP Server - manual assignment). Their IPv6 is matched by MAC address: leave it empty to take it from the manual assignment, the DHCP leases or the ARP table when the tunnel starts (a device not seen yet is then not covered until the next restart; the System Log says so).</div>

                <div class="apply_gen">
                  <input name="button" type="button" class="button_gen" onclick="applyRule();" value="<#CTL_apply#>"/>
                </div>
              </td></tr>
              </tbody>
            </table>
          </td>
        </tr>
      </table>
    </td>
    <td width="10" align="center" valign="top">&nbsp;</td>
  </tr>
</table>
<div id="footer"></div>
</form>
</body>
</html>
