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
<title><#Web_Title#> - WireGuard</title>
<link rel="stylesheet" type="text/css" href="index_style.css">
<link rel="stylesheet" type="text/css" href="form_style.css">
<style>
.wg_conf { width:98%; height:190px; font-family:monospace; font-size:12px; background:#2f3a3e; color:#fff; border:1px solid #929ea1; }
.wg_key { font-family:monospace; font-size:12px; word-break:break-all; }
#wg_clients td { text-align:center; }
</style>
<script language="JavaScript" type="text/javascript" src="/state.js"></script>
<script language="JavaScript" type="text/javascript" src="/general.js"></script>
<script language="JavaScript" type="text/javascript" src="/validator.js"></script>
<script language="JavaScript" type="text/javascript" src="/popup.js"></script>
<script language="JavaScript" type="text/javascript" src="/help.js"></script>
<script language="JavaSCript" type="text/javascript" src="/js/jquery.js"></script>
<script language="JavaScript" type="text/javascript" src="/js/qrcode.js"></script>
<script>
<% wanlink(); %>
var wgs_pub = '<% nvram_get("wgs_pub"); %>';
var wgs_state = '<% nvram_get("wgs_state"); %>';
var wgs_enable_orig = '<% nvram_get("wgs_enable"); %>';
var lan_ipaddr = '<% nvram_get("lan_ipaddr"); %>';
var lan_netmask = '<% nvram_get("lan_netmask"); %>';
var ddns_enable = '<% nvram_get("ddns_enable_x"); %>';
var ddns_host = '<% nvram_get("ddns_hostname_x"); %>';
var clients = [];	/* [name, ip, pub, priv] */

function ip2int(ip) {
	var p = ip.split(".");
	return ((parseInt(p[0]) << 24) >>> 0) + (parseInt(p[1]) << 16) + (parseInt(p[2]) << 8) + parseInt(p[3]);
}
function int2ip(n) {
	return [(n >>> 24) & 255, (n >>> 16) & 255, (n >>> 8) & 255, n & 255].join(".");
}
function isIPv4(s) {
	return /^(25[0-5]|2[0-4]\d|1?\d?\d)(\.(25[0-5]|2[0-4]\d|1?\d?\d)){3}$/.test(s);
}
function parseCidr(s) {
	var m = /^([0-9.]+)\/(\d{1,2})$/.exec(s);
	if (!m || !isIPv4(m[1]) || m[2] < 8 || m[2] > 30) return null;
	var bits = parseInt(m[2]);
	var mask = bits == 0 ? 0 : (0xffffffff << (32 - bits)) >>> 0;
	var ip = ip2int(m[1]);
	return { ip: ip, bits: bits, net: (ip & mask) >>> 0, bcast: ((ip & mask) | (~mask >>> 0)) >>> 0 };
}
function lanCidr() {
	var mask = ip2int(lan_netmask), bits = 0;
	for (var i = 31; i >= 0; i--) { if (mask & (1 << i)) bits++; else break; }
	return int2ip((ip2int(lan_ipaddr) & mask) >>> 0) + "/" + bits;
}
function htmlEsc(s) {
	return String(s).replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;").replace(/"/g, "&quot;");
}
function validKey(k) {
	return /^[A-Za-z0-9+\/]{42}[AEIMQUYcgkosw048]=$/.test(k);
}

function parseClients() {
	var raw = decodeURIComponent('<% nvram_char_to_ascii("", "wgs_clients"); %>');
	var ents = raw.split("<");
	for (var i = 0; i < ents.length; i++) {
		if (!ents[i]) continue;
		var f = ents[i].split(">");
		clients.push([f[0] || "", f[1] || "", f[2] || "", f[3] || ""]);
	}
}

function serialize() {
	var s = "";
	for (var i = 0; i < clients.length; i++)
		s += "<" + clients[i].join(">");
	return s;
}

function endpointHost() {
	var e = document.form.wgs_endpoint.value.trim();
	if (e) return e;
	if (ddns_enable == "1" && ddns_host) return ddns_host;
	return wanlink_ipaddr();
}

function clientConf(i) {
	var c = clients[i];
	var dns = document.form.wgs_dns.value.trim() || lan_ipaddr;
	var srv = parseCidr(document.form.wgs_addr.value);
	var allowed = document.form.wg_route.value == "all" ? "0.0.0.0/0" :
		(srv ? int2ip(srv.net) + "/" + srv.bits : document.form.wgs_addr.value) + ", " + lanCidr();
	var host = endpointHost();
	if (host.indexOf(":") >= 0) host = "[" + host + "]";
	return "[Interface]\n" +
		"PrivateKey = " + (c[3] ? c[3] : "<this client's private key>") + "\n" +
		"Address = " + c[1] + "/32\n" +
		"DNS = " + dns + "\n\n" +
		"[Peer]\n" +
		"PublicKey = " + wgs_pub + "\n" +
		"AllowedIPs = " + allowed + "\n" +
		"Endpoint = " + host + ":" + document.form.wgs_port.value + "\n" +
		"PersistentKeepalive = 25\n";
}

function showConf(i) {
	var c = clients[i];
	var box = document.getElementById("wg_conf_box");
	if (!c[2] || !wgs_pub) {
		document.getElementById("wg_conf_title").innerHTML = htmlEsc(c[0]);
		document.getElementById("wg_conf").value = "Keys are generated when you click Apply with the server enabled.";
		document.getElementById("wg_conf_dl").style.display = "none";
		document.getElementById("wg_qr").style.display = "none";
	} else {
		document.getElementById("wg_conf_title").innerHTML = "Client config: " + htmlEsc(c[0]);
		document.getElementById("wg_conf").value = clientConf(i);
		document.getElementById("wg_conf_dl").style.display = "";
		document.getElementById("wg_conf_dl").setAttribute("data-idx", i);
		showQR(clientConf(i));
	}
	box.style.display = "";
}

function showQR(text) {
	var q = document.getElementById("wg_qr");
	try {
		var qr = qrcode(0, "L");
		qr.addData(text);
		qr.make();
		q.innerHTML = qr.createSvgTag({ cellSize: 4, margin: 4 });
		q.style.display = "inline-block";
	} catch (e) {
		q.style.display = "none";
	}
}

function downloadConf() {
	var i = parseInt(document.getElementById("wg_conf_dl").getAttribute("data-idx"));
	var name = clients[i][0].replace(/[^A-Za-z0-9_.-]/g, "_") || "client";
	var blob = new Blob([clientConf(i)], { type: "text/plain" });
	var a = document.createElement("a");
	if (window.navigator.msSaveOrOpenBlob) { window.navigator.msSaveOrOpenBlob(blob, name + ".conf"); return; }
	a.href = URL.createObjectURL(blob);
	a.download = name + ".conf";
	document.body.appendChild(a);
	a.click();
	document.body.removeChild(a);
}

function drawClients() {
	var h = '<table width="100%" border="1" align="center" cellpadding="4" cellspacing="0" class="list_table" id="wg_clients">';
	if (clients.length == 0)
		h += '<tr><td style="color:#FFCC00;" colspan="4"><#IPConnection_VSList_Norule#></td></tr>';
	for (var i = 0; i < clients.length; i++) {
		var c = clients[i];
		var state = c[2] ? (c[3] ? "ready" : "own key") : "keys on Apply";
		h += '<tr><td width="30%">' + htmlEsc(c[0]) + '</td><td width="25%">' + htmlEsc(c[1]) + '</td><td width="20%">' + state + '</td>' +
			'<td width="25%"><input class="button_gen" style="min-width:60px;" type="button" value="Config" onclick="showConf(' + i + ');">' +
			' <input class="remove_btn" type="button" onclick="delClient(' + i + ');" value=""></td></tr>';
	}
	h += '</table>';
	document.getElementById("wg_clients_block").innerHTML = h;
}

function nextFreeIP() {
	var srv = parseCidr(document.form.wgs_addr.value);
	if (!srv) return "";
	var used = {};
	used[srv.ip] = 1;
	for (var i = 0; i < clients.length; i++) if (isIPv4(clients[i][1])) used[ip2int(clients[i][1])] = 1;
	for (var n = srv.net + 1; n < srv.bcast; n++) if (!used[n]) return int2ip(n);
	return "";
}

function addClient() {
	var name = document.form.wg_new_name.value.trim();
	var ip = document.form.wg_new_ip.value.trim() || nextFreeIP();
	var pub = document.form.wg_new_pub.value.trim();
	var srv = parseCidr(document.form.wgs_addr.value);
	if (!/^[A-Za-z0-9 _.\-]{1,32}$/.test(name)) { alert("Name: 1-32 letters, digits, space, - _ ."); document.form.wg_new_name.focus(); return; }
	if (!isIPv4(ip) || !srv || ip2int(ip) <= srv.net || ip2int(ip) >= srv.bcast || ip2int(ip) == srv.ip) { alert("Address must be a free host address inside " + document.form.wgs_addr.value); document.form.wg_new_ip.focus(); return; }
	if (pub && !validKey(pub)) { alert("The public key is not a valid WireGuard key."); document.form.wg_new_pub.focus(); return; }
	for (var i = 0; i < clients.length; i++) {
		if (clients[i][0] == name) { alert("A client with this name exists."); return; }
		if (clients[i][1] == ip) { alert("This address is already used."); return; }
		if (pub && clients[i][2] == pub) { alert("This key is already used."); return; }
	}
	if (clients.length >= 16) { alert("Up to 16 clients."); return; }
	clients.push([name, ip, pub, ""]);
	document.form.wg_new_name.value = "";
	document.form.wg_new_ip.value = "";
	document.form.wg_new_pub.value = "";
	drawClients();
	document.form.wg_new_ip.placeholder = nextFreeIP();
}

function delClient(i) {
	clients.splice(i, 1);
	document.getElementById("wg_conf_box").style.display = "none";
	drawClients();
	document.form.wg_new_ip.placeholder = nextFreeIP();
}

function initial() {
	show_menu();
	parseClients();
	drawClients();
	document.form.wg_new_ip.placeholder = nextFreeIP();
	document.form.wgs_dns.placeholder = lan_ipaddr;
	document.getElementById("wg_endpoint_auto").innerHTML = htmlEsc(endpointHost() || "-");
	var st = wgs_state == "1" ? "Running" : (wgs_enable_orig == "1" ? "Not running: see System Log" : "Off");
	document.getElementById("wg_status").innerHTML = st;
	document.getElementById("wg_pub").innerHTML = wgs_pub ? htmlEsc(wgs_pub) : "(generated on first start)";
	if (isIPv4(wanlink_ipaddr()) && validator.isPrivateIP(wanlink_ipaddr()) && ddns_enable != "1")
		document.getElementById("wg_private_wan").style.display = "";
}

function applyRule() {
	var srv = parseCidr(document.form.wgs_addr.value.trim());
	if (!srv) { alert("Server address: an IPv4 address with a prefix, e.g. 10.6.0.1/24"); document.form.wgs_addr.focus(); return; }
	if (srv.ip == srv.net || srv.ip == srv.bcast) { alert("Server address must be a host address, e.g. 10.6.0.1/24"); return; }
	var lan = parseCidr(lanCidr());
	if (lan && srv.net <= lan.bcast && lan.net <= srv.bcast) { alert("The tunnel subnet overlaps the LAN."); document.form.wgs_addr.focus(); return; }
	if (!validator.numberRange(document.form.wgs_port, 1, 65535)) return;
	var dns = document.form.wgs_dns.value.trim();
	if (dns && !isIPv4(dns)) { alert("DNS: an IPv4 address, or empty for the router."); document.form.wgs_dns.focus(); return; }
	if (!/^[A-Za-z0-9.\-:]*$/.test(document.form.wgs_endpoint.value.trim())) { alert("Endpoint: a host name or IP address."); document.form.wgs_endpoint.focus(); return; }
	for (var i = 0; i < clients.length; i++) {
		var c = ip2int(clients[i][1]);
		if (c <= srv.net || c >= srv.bcast || c == srv.ip) { alert("Client " + clients[i][0] + " (" + clients[i][1] + ") is outside the new tunnel subnet."); return; }
	}
	document.form.wgs_addr.value = document.form.wgs_addr.value.trim();
	document.form.wgs_dns.value = dns;
	document.form.wgs_endpoint.value = document.form.wgs_endpoint.value.trim();
	document.form.wgs_clients.value = serialize();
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
<input type="hidden" name="current_page" value="Advanced_WireGuard.asp">
<input type="hidden" name="next_page" value="Advanced_WireGuard.asp">
<input type="hidden" name="modified" value="0">
<input type="hidden" name="action_mode" value="apply">
<input type="hidden" name="action_script" value="restart_wireguard">
<input type="hidden" name="action_wait" value="5">
<input type="hidden" name="first_time" value="">
<input type="hidden" name="preferred_lang" id="preferred_lang" value="<% nvram_get("preferred_lang"); %>">
<input type="hidden" name="firmver" value="<% nvram_get("firmver"); %>">
<input type="hidden" name="wgs_clients" value="">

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
                <div class="formfonttitle">VPN - WireGuard Server</div>
                <div style="margin:10px 0 10px 5px;" class="splitLine"></div>
                <div class="formfontdesc">Lets your phone or laptop reach your home network, and optionally use your home internet connection, from anywhere. Add a client below, click <b>Apply</b>, then open its <b>Config</b> and import it into the WireGuard app.</div>
                <div class="formfontdesc" id="wg_private_wan" style="display:none;color:#FFCC00;">Your WAN address is private (another router or the ISP is in front of this one). Clients can only connect if UDP port <% nvram_get("wgs_port"); %> is forwarded to this router.</div>

                <table width="100%" border="1" align="center" cellpadding="4" cellspacing="0" bordercolor="#6b8fa3" class="FormTable">
                  <thead><tr><td colspan="2">Server</td></tr></thead>
                  <tr>
                    <th>Enable WireGuard server</th>
                    <td>
                      <input type="radio" name="wgs_enable" class="input" value="1" <% nvram_match_x("", "wgs_enable", "1", "checked"); %>><#checkbox_Yes#>
                      <input type="radio" name="wgs_enable" class="input" value="0" <% nvram_match_x("", "wgs_enable", "0", "checked"); %>><#checkbox_No#>
                      &nbsp;&nbsp;<span id="wg_status"></span>
                    </td>
                  </tr>
                  <tr>
                    <th>Server address / tunnel subnet</th>
                    <td><input type="text" maxlength="18" class="input_20_table" name="wgs_addr" value="<% nvram_get("wgs_addr"); %>" autocorrect="off" autocapitalize="off"> <span>Default: 10.6.0.1/24</span></td>
                  </tr>
                  <tr>
                    <th>Listen port (UDP)</th>
                    <td><input type="text" maxlength="5" class="input_6_table" name="wgs_port" onKeyPress="return validator.isNumber(this,event);" value="<% nvram_get("wgs_port"); %>"> <span>Default: 51820</span></td>
                  </tr>
                  <tr>
                    <th>Server public key</th>
                    <td><span class="wg_key" id="wg_pub"></span></td>
                  </tr>
                </table>

                <table width="100%" border="1" align="center" cellpadding="4" cellspacing="0" bordercolor="#6b8fa3" class="FormTable" style="margin-top:8px;">
                  <thead><tr><td colspan="2">Client configs</td></tr></thead>
                  <tr>
                    <th>Endpoint (how clients reach you)</th>
                    <td><input type="text" maxlength="128" class="input_25_table" name="wgs_endpoint" value="<% nvram_get("wgs_endpoint"); %>" autocorrect="off" autocapitalize="off"> <span>Empty: <span id="wg_endpoint_auto"></span></span></td>
                  </tr>
                  <tr>
                    <th>DNS server for clients</th>
                    <td><input type="text" maxlength="15" class="input_15_table" name="wgs_dns" value="<% nvram_get("wgs_dns"); %>" autocorrect="off" autocapitalize="off"> <span>Empty: this router</span></td>
                  </tr>
                  <tr>
                    <th>Clients send through the tunnel</th>
                    <td>
                      <select name="wg_route" class="input_option">
                        <option value="all" selected>All traffic (internet via home)</option>
                        <option value="lan">Only the home network</option>
                      </select>
                    </td>
                  </tr>
                </table>

                <table width="100%" border="1" align="center" cellpadding="4" cellspacing="0" class="FormTable_table" style="margin-top:8px;">
                  <thead><tr><td colspan="4">Clients (max 16)</td></tr></thead>
                  <tr>
                    <th width="30%">Name</th><th width="25%">Address</th><th width="20%">Keys</th><th width="25%"><#list_add_delete#></th>
                  </tr>
                  <tr>
                    <td width="30%"><input type="text" maxlength="32" class="input_15_table" name="wg_new_name" autocorrect="off" autocapitalize="off"></td>
                    <td width="25%"><input type="text" maxlength="15" class="input_15_table" name="wg_new_ip" autocorrect="off" autocapitalize="off"></td>
                    <td width="20%"><input type="text" maxlength="44" class="input_12_table" name="wg_new_pub" placeholder="own public key (optional)" autocorrect="off" autocapitalize="off"></td>
                    <td width="25%"><input type="button" class="add_btn" onClick="addClient();" value=""></td>
                  </tr>
                </table>
                <div id="wg_clients_block"></div>

                <div id="wg_conf_box" style="display:none;margin-top:10px;">
                  <div class="formfontdesc" id="wg_conf_title"></div>
                  <textarea class="wg_conf" id="wg_conf" readonly></textarea>
                  <div id="wg_qr" style="display:none;background:#fff;padding:4px;margin-top:6px;" title="Scan with the WireGuard app: + / Create from QR code"></div>
                  <div style="margin-top:4px;"><input type="button" class="button_gen" id="wg_conf_dl" onclick="downloadConf();" value="Download .conf"></div>
                  <div class="formfontdesc" style="margin-top:4px;">Scan the QR code with the WireGuard phone app (+ → Create from QR code), or download the file. Both hold the client's private key: show or share them only with that device.</div>
                </div>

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
