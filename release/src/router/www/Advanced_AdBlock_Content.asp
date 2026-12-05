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
<title><#Web_Title#> - DNS Ad-blocking</title>
<link rel="stylesheet" type="text/css" href="index_style.css">
<link rel="stylesheet" type="text/css" href="form_style.css">
<style>
.adb_text { width:98%; height:110px; font-family:monospace; font-size:12px; background:#2f3a3e; color:#fff; border:1px solid #929ea1; }
.adb_preset { margin:2px 0; }
.adb_hint { color:#FFCC00; }
</style>
<script language="JavaScript" type="text/javascript" src="/state.js"></script>
<script language="JavaScript" type="text/javascript" src="/general.js"></script>
<script language="JavaScript" type="text/javascript" src="/validator.js"></script>
<script language="JavaScript" type="text/javascript" src="/popup.js"></script>
<script language="JavaScript" type="text/javascript" src="/help.js"></script>
<script language="JavaSCript" type="text/javascript" src="/js/jquery.js"></script>
<script>
var adblock_enable_orig = '<% nvram_get("adblock_enable"); %>';
var adblock_status = { state: "", status: "", count: "", time: "" };

/* ADB-PARSER-BEGIN: pure functions, unit-tested with node */
var ADB = (function() {
	var PRESETS = [
		{ url: "https://small.oisd.nl/dnsmasq2", name: "OISD small", desc: "ads and trackers, very few false positives (~65k domains)" },
		{ url: "https://big.oisd.nl/dnsmasq2", name: "OISD big", desc: "ads, trackers, malware, phishing; includes OISD small (~215k)" },
		{ url: "https://raw.githubusercontent.com/StevenBlack/hosts/master/hosts", name: "StevenBlack hosts", desc: "unified hosts file, ads and malware (~85k)" },
		{ url: "https://adguardteam.github.io/AdGuardSDNSFilter/Filters/filter.txt", name: "AdGuard DNS filter", desc: "AdGuard's DNS list (~200k)" }
	];
	var MAX_LISTS = 8, MAX_LISTS_LEN = 2048, MAX_ALLOW_LEN = 2999;
	var SPECIAL = { arpa: 1, local: 1, localhost: 1, localdomain: 1, lan: 1 };

	/* same rules as ab_valid_url() in rc/adblock.c */
	function validUrl(u) {
		if (u.length < 12 || u.length > 512 || u.indexOf("https://") != 0) return false;
		if (!/^[A-Za-z0-9\-._~:\/?#\[\]@!$&()*+,;=%]*$/.test(u.substring(8))) return false;
		return "/:@".indexOf(u.charAt(8)) < 0;
	}
	/* same rules as ab_valid_name(): returns the normalised name or "" */
	function validName(d) {
		d = d.toLowerCase();
		if (d.charAt(d.length - 1) == ".") d = d.substring(0, d.length - 1);
		if (d.length == 0 || d.length > 253) return "";
		var labels = d.split(".");
		if (labels.length < 2) return "";
		for (var i = 0; i < labels.length; i++)
			if (!/^[a-z0-9_]([a-z0-9_-]{0,61}[a-z0-9_])?$/.test(labels[i])) return "";
		var tld = labels[labels.length - 1];
		if (/^[0-9]+$/.test(tld) || SPECIAL[tld]) return "";
		return d;
	}
	function words(text) {
		return text.split(/[\s<>,;]+/).filter(function(w) { return w.length > 0; });
	}
	/* -> {value: "<url<url", error} */
	function buildLists(presetUrls, customText) {
		var out = [], seen = {}, i, all = presetUrls.concat(words(customText));
		for (i = 0; i < all.length; i++) {
			if (seen[all[i]]) continue;
			if (!validUrl(all[i])) return { error: "Not an https:// list address: " + all[i] };
			seen[all[i]] = 1;
			out.push(all[i]);
		}
		if (out.length > MAX_LISTS) return { error: "At most " + MAX_LISTS + " lists." };
		var v = out.length ? "<" + out.join("<") : "";
		if (v.length > MAX_LISTS_LEN) return { error: "The list addresses are too long (" + MAX_LISTS_LEN + " characters at most)." };
		return { value: v, count: out.length };
	}
	/* -> {value: "<name<name", error} */
	function buildAllow(text) {
		var out = [], seen = {}, w = words(text), i, n;
		for (i = 0; i < w.length; i++) {
			n = validName(w[i].replace(/^\*\./, ""));
			if (!n) return { error: "Not a domain name: " + w[i] };
			if (!seen[n]) { seen[n] = 1; out.push(n); }
		}
		var v = out.length ? "<" + out.join("<") : "";
		if (v.length > MAX_ALLOW_LEN) return { error: "The allowlist is too long (" + MAX_ALLOW_LEN + " characters at most)." };
		return { value: v, count: out.length };
	}
	/* nvram value -> [presets checked], custom text */
	function splitLists(value) {
		var urls = value.split("<").filter(function(u) { return u.length > 0; }), checked = [], custom = [];
		for (var i = 0; i < urls.length; i++) {
			var p = -1;
			for (var j = 0; j < PRESETS.length; j++) if (PRESETS[j].url == urls[i]) p = j;
			if (p >= 0) checked.push(p); else custom.push(urls[i]);
		}
		return { checked: checked, custom: custom.join("\n") };
	}
	function statusText(s, enabled, now) {
		var t = "";
		if (s.state == "1") return "Downloading the lists...";
		if (!enabled) return "Off";
		if (s.status) t = s.status;
		else t = "No list yet";
		if (s.time && parseInt(s.time, 10) > 0) {
			var age = Math.max(0, Math.round((now - parseInt(s.time, 10) * 1000) / 60000));
			t += " (last download " + (age < 60 ? age + " min" : age < 2880 ? Math.round(age / 60) + " h" : Math.round(age / 1440) + " days") + " ago)";
		}
		return t;
	}
	return { PRESETS: PRESETS, validUrl: validUrl, validName: validName, buildLists: buildLists,
		 buildAllow: buildAllow, splitLists: splitLists, statusText: statusText };
})();
/* ADB-PARSER-END */

function htmlEsc(s) {
	return String(s).replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;").replace(/"/g, "&quot;");
}

function drawPresets(checked) {
	var h = "";
	for (var i = 0; i < ADB.PRESETS.length; i++) {
		var p = ADB.PRESETS[i];
		h += '<div class="adb_preset"><input type="checkbox" id="adb_p' + i + '"' + (checked.indexOf(i) >= 0 ? " checked" : "") + '>' +
		     '<label for="adb_p' + i + '"> <b>' + htmlEsc(p.name) + '</b> - ' + htmlEsc(p.desc) + '</label></div>';
	}
	document.getElementById("adb_presets").innerHTML = h;
}

function decodeEnt(v) {
	return String(v).replace(/&#(\d+);/g, function(m, c) { return String.fromCharCode(parseInt(c, 10)); });
}

function drawStatus() {
	var s = { state: decodeEnt(adblock_status.state), status: decodeEnt(adblock_status.status),
		  count: decodeEnt(adblock_status.count), time: decodeEnt(adblock_status.time) };
	var enabled = adblock_enable_orig == "1";
	var t = htmlEsc(ADB.statusText(s, enabled, Date.now()));
	if (/^(Failed|Error|Partial)/.test(s.status) && s.state != "1")
		t = '<span class="adb_hint">' + t + '</span>';
	document.getElementById("adb_status").innerHTML = t;
	document.getElementById("adb_count").innerHTML = enabled && s.count ? htmlEsc(s.count) : "-";
}

function updateStatus() {
	$.ajax({
		url: "/ajax_adblock_status.asp",
		dataType: "script",
		error: function() { setTimeout(updateStatus, 10000); },
		success: function() { drawStatus(); setTimeout(updateStatus, adblock_status.state == "1" ? 2000 : 10000); }
	});
}

function initial() {
	show_menu();
	var l = ADB.splitLists(document.getElementById("adb_lists_nv").value);
	drawPresets(l.checked);
	document.getElementById("adb_custom").value = l.custom;
	document.getElementById("adb_allow").value = document.getElementById("adb_allow_nv").value.split("<").filter(function(x) { return x; }).join("\n");
	var hour = '<% nvram_get("adblock_update"); %>', sel = document.form.adblock_update;
	for (var h = -1; h < 24; h++)
		sel.options[sel.options.length] = new Option(h < 0 ? "Manual only" : "Daily at " + h + ":00 (random minute)", String(h), false, String(h) == hour || (h < 0 && (hour == "" || parseInt(hour, 10) < 0)));
	drawStatus();
	updateStatus();
}

function applyRule() {
	var presets = [];
	for (var i = 0; i < ADB.PRESETS.length; i++)
		if (document.getElementById("adb_p" + i).checked) presets.push(ADB.PRESETS[i].url);
	var lists = ADB.buildLists(presets, document.getElementById("adb_custom").value);
	if (lists.error) { alert(lists.error); return; }
	var allow = ADB.buildAllow(document.getElementById("adb_allow").value);
	if (allow.error) { alert(allow.error); return; }
	if (document.form.adblock_enable[0].checked && lists.count == 0) { alert("Choose at least one blocklist."); return; }
	document.form.adblock_lists.value = lists.value;
	document.form.adblock_allow.value = allow.value;
	showLoading();
	document.form.submit();
}

function updateNow() {
	if (adblock_enable_orig != "1") { alert("Enable ad-blocking and apply first."); return; }
	adblock_status.state = "1";
	drawStatus();
	document.upd_form.submit();
	setTimeout(updateStatus, 2000);
}
</script>
</head>
<body onload="initial();" onunLoad="return unload_body();" class="bg">
<div id="TopBanner"></div>
<div id="Loading" class="popup_bg"></div>
<iframe name="hidden_frame" id="hidden_frame" src="" width="0" height="0" frameborder="0"></iframe>
<form method="post" name="upd_form" action="/start_apply.htm" target="hidden_frame">
<input type="hidden" name="current_page" value="Advanced_AdBlock_Content.asp">
<input type="hidden" name="next_page" value="">
<input type="hidden" name="action_mode" value="apply">
<input type="hidden" name="action_script" value="start_adblock_update">
<input type="hidden" name="action_wait" value="1">
</form>
<form method="post" name="form" id="ruleForm" action="/start_apply.htm" target="hidden_frame">
<input type="hidden" name="current_page" value="Advanced_AdBlock_Content.asp">
<input type="hidden" name="next_page" value="Advanced_AdBlock_Content.asp">
<input type="hidden" name="modified" value="0">
<input type="hidden" name="action_mode" value="apply">
<input type="hidden" name="action_script" value="restart_adblock">
<input type="hidden" name="action_wait" value="10">
<input type="hidden" name="first_time" value="">
<input type="hidden" name="preferred_lang" id="preferred_lang" value="<% nvram_get("preferred_lang"); %>">
<input type="hidden" name="firmver" value="<% nvram_get("firmver"); %>">
<input type="hidden" name="adblock_lists" value="">
<input type="hidden" name="adblock_allow" value="">
<textarea id="adb_lists_nv" style="display:none;"><% nvram_clean_get("adblock_lists"); %></textarea>
<textarea id="adb_allow_nv" style="display:none;"><% nvram_clean_get("adblock_allow"); %></textarea>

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
                <div class="formfonttitle">LAN - DNS Ad-blocking</div>
                <div style="margin:10px 0 10px 5px;" class="splitLine"></div>
                <div class="formfontdesc">Blocks ads, trackers and malware domains for every device that uses this router as its DNS server: the router's DNS server (dnsmasq) answers listed domains, and their subdomains, itself. The lists are downloaded over verified HTTPS once a day. Devices with their own DNS settings, browsers using DNS-over-HTTPS, and DNSFilter clients sent to another DNS server are not filtered. DNS-over-TLS (WAN - DNS Privacy) works together with it.</div>

                <table width="100%" border="1" align="center" cellpadding="4" cellspacing="0" bordercolor="#6b8fa3" class="FormTable">
                  <thead><tr><td colspan="2">Ad-blocking</td></tr></thead>
                  <tr>
                    <th>Enable DNS ad-blocking</th>
                    <td>
                      <input type="radio" name="adblock_enable" class="input" value="1" <% nvram_match_x("", "adblock_enable", "1", "checked"); %>><#checkbox_Yes#>
                      <input type="radio" name="adblock_enable" class="input" value="0" <% nvram_match_x("", "adblock_enable", "0", "checked"); %>><#checkbox_No#>
                    </td>
                  </tr>
                  <tr>
                    <th>Status</th>
                    <td><span id="adb_status"></span></td>
                  </tr>
                  <tr>
                    <th>Blocked domains</th>
                    <td><span id="adb_count">-</span>
                      <div class="formfontdesc" style="margin-top:4px;">After merging the lists: a domain that is under another listed domain is counted once.</div></td>
                  </tr>
                  <tr>
                    <th>Download the lists now</th>
                    <td><input type="button" class="button_gen" onclick="updateNow();" value="Update now">
                      <div class="formfontdesc" style="margin-top:4px;">Uses the applied settings. Results also go to the System Log.</div></td>
                  </tr>
                </table>

                <table width="100%" border="1" align="center" cellpadding="4" cellspacing="0" bordercolor="#6b8fa3" class="FormTable" style="margin-top:8px;">
                  <thead><tr><td colspan="2">Blocklists</td></tr></thead>
                  <tr>
                    <th>Lists</th>
                    <td><div id="adb_presets"></div></td>
                  </tr>
                  <tr>
                    <th>Other lists<br><span style="font-weight:normal;">one https:// address per line</span></th>
                    <td>
                      <textarea class="adb_text" id="adb_custom" spellcheck="false" autocorrect="off" autocapitalize="off" placeholder="https://example.com/blocklist.txt"></textarea>
                      <div class="formfontdesc" style="margin-top:4px;">Formats: hosts files (0.0.0.0 name), plain domain lists, dnsmasq lists (address=/name/, local=/name/), and the ||name^ rules of AdBlock-style DNS lists. Other rules are ignored. At most 8 lists, 20 MB each, 500,000 domains in all.</div>
                    </td>
                  </tr>
                </table>

                <table width="100%" border="1" align="center" cellpadding="4" cellspacing="0" bordercolor="#6b8fa3" class="FormTable" style="margin-top:8px;">
                  <thead><tr><td colspan="2">Allowlist</td></tr></thead>
                  <tr>
                    <th>Never block<br><span style="font-weight:normal;">one domain per line</span></th>
                    <td>
                      <textarea class="adb_text" id="adb_allow" spellcheck="false" autocorrect="off" autocapitalize="off" placeholder="example.com"></textarea>
                      <div class="formfontdesc" style="margin-top:4px;">A domain also allows its subdomains. The router's own domains (NTP servers, the list servers, the connectivity check, router.asus.com) are always allowed.</div>
                    </td>
                  </tr>
                </table>

                <table width="100%" border="1" align="center" cellpadding="4" cellspacing="0" bordercolor="#6b8fa3" class="FormTable" style="margin-top:8px;">
                  <thead><tr><td colspan="2">Options</td></tr></thead>
                  <tr>
                    <th>Download</th>
                    <td><select name="adblock_update" class="input_option"></select>
                      <div class="formfontdesc" style="margin-top:4px;">Also on WAN up and after the time is set at boot, when the last download is older than 20 hours.</div></td>
                  </tr>
                  <tr>
                    <th>Answer for blocked domains</th>
                    <td><select name="adblock_mode" class="input_option">
                        <option value="0" <% nvram_match_x("", "adblock_mode", "0", "selected"); %>>NXDOMAIN (domain does not exist)</option>
                        <option value="1" <% nvram_match_x("", "adblock_mode", "1", "selected"); %>>0.0.0.0 and ::</option>
                      </select></td>
                  </tr>
                  <tr>
                    <th>Keep the list on JFFS</th>
                    <td>
                      <input type="radio" name="adblock_jffs" class="input" value="1" <% nvram_match_x("", "adblock_jffs", "1", "checked"); %>><#checkbox_Yes#>
                      <input type="radio" name="adblock_jffs" class="input" value="0" <% nvram_match_x("", "adblock_jffs", "0", "checked"); %>><#checkbox_No#>
                      <div class="formfontdesc" style="margin-top:4px;">Blocking starts right after a reboot, before the first download. Written only when the list changed.</div>
                    </td>
                  </tr>
                </table>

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
