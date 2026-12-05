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
<title><#Web_Title#> - Other Settings</title>
<link rel="stylesheet" type="text/css" href="index_style.css">
<link rel="stylesheet" type="text/css" href="form_style.css">

<script language="JavaScript" type="text/javascript" src="/state.js"></script>
<script language="JavaScript" type="text/javascript" src="/general.js"></script>
<script language="JavaScript" type="text/javascript" src="/validator.js"></script>
<script language="JavaScript" type="text/javascript" src="/popup.js"></script>
<script language="JavaScript" type="text/javascript" src="/help.js"></script>
<script language="JavaSCript" type="text/javascript" src="/js/jquery.js"></script>
<script>
function initial() {
	show_menu();
	initConntrackValues();
	initLedValues();
	initWpa3();
}

/* NG16: WPA3 (SAE) on the main APs; ng_wpa3_* exist only in NG_WPA3 builds */
var wpa3_orig = ["<% nvram_get("ng_wpa3_2g"); %>", "<% nvram_get("ng_wpa3_5g"); %>"];
var wl_auth = ["<% nvram_get("wl0_auth_mode_x"); %>", "<% nvram_get("wl1_auth_mode_x"); %>"];
var wl_crypto = ["<% nvram_get("wl0_crypto"); %>", "<% nvram_get("wl1_crypto"); %>"];

function initWpa3() {
	var sel = [document.form.ng_wpa3_2g, document.form.ng_wpa3_5g];
	var i, ok;

	if (wpa3_orig[0] == "" || wpa3_orig[1] == "") {
		/* not built with NG_WPA3: hide, and keep the fields out of the form */
		sel[0].disabled = sel[1].disabled = true;
		return;
	}
	document.getElementById("wpa3_table").style.display = "";
	for (i = 0; i < 2; i++) {
		sel[i].value = wpa3_orig[i];
		ok = (wl_auth[i] == "psk2" && wl_crypto[i] == "aes");
		document.getElementById("wpa3_note" + i).innerHTML = ok ? "" :
			"Needs WPA2-Personal with AES on this band (Wireless &gt; General); until then this setting has no effect.";
	}
}

function wpa3Changed() {
	return !document.form.ng_wpa3_2g.disabled &&
		(document.form.ng_wpa3_2g.value != wpa3_orig[0] ||
		 document.form.ng_wpa3_5g.value != wpa3_orig[1]);
}

function pad2(n) {
	return (n < 10 ? "0" : "") + n;
}

function fillTimeSelect(sel, max, step, cur) {
	var i, seen = false;
	sel.options.length = 0;
	for (i = 0; i < max; i += step) {
		sel.options[sel.options.length] = new Option(pad2(i), pad2(i));
		if (i == cur) seen = true;
	}
	if (!seen && cur >= 0 && cur < max)
		sel.options[sel.options.length] = new Option(pad2(cur), pad2(cur));
	sel.value = pad2(cur);
}

function initLedValues() {
	var m = /^(\d\d)(\d\d)-(\d\d)(\d\d)$/.exec(document.form.led_sched.value);
	var t = m ? [parseInt(m[1], 10), parseInt(m[2], 10), parseInt(m[3], 10), parseInt(m[4], 10)] : [23, 0, 7, 0];
	fillTimeSelect(document.form.led_off_h, 24, 1, t[0]);
	fillTimeSelect(document.form.led_off_m, 60, 5, t[1]);
	fillTimeSelect(document.form.led_on_h, 24, 1, t[2]);
	fillTimeSelect(document.form.led_on_m, 60, 5, t[3]);
	changeLedCtrl();
}

function changeLedCtrl() {
	document.getElementById("led_sched_tr").style.display =
		(document.form.led_ctrl.value == "2") ? "" : "none";
}

function initConntrackValues() {
	var tcp_array = document.form.ct_tcp_timeout.value.split(" ");
	document.form.tcp_established.value = tcp_array[1];
	document.form.tcp_syn_sent.value = tcp_array[2];
	document.form.tcp_syn_recv.value = tcp_array[3];
	document.form.tcp_fin_wait.value = tcp_array[4];
	document.form.tcp_time_wait.value = tcp_array[5];
	document.form.tcp_close.value = tcp_array[6];
	document.form.tcp_close_wait.value = tcp_array[7];
	document.form.tcp_last_ack.value = tcp_array[8];
	var udp_array = document.form.ct_udp_timeout.value.split(" ");
	document.form.udp_unreplied.value = udp_array[0];
	document.form.udp_assured.value = udp_array[1];
}

function applyRule() {
	if (!validator.numberRange(document.form.ct_max, 256, 300000) ||
	    !validator.numberRange(document.form.tcp_established, 1, 432000) ||
	    !validator.numberRange(document.form.tcp_syn_sent, 1, 86400) ||
	    !validator.numberRange(document.form.tcp_syn_recv, 1, 86400) ||
	    !validator.numberRange(document.form.tcp_fin_wait, 1, 86400) ||
	    !validator.numberRange(document.form.tcp_time_wait, 1, 86400) ||
	    !validator.numberRange(document.form.tcp_close, 1, 86400) ||
	    !validator.numberRange(document.form.tcp_close_wait, 1, 86400) ||
	    !validator.numberRange(document.form.tcp_last_ack, 1, 86400) ||
	    !validator.numberRange(document.form.udp_assured, 1, 86400) ||
	    !validator.numberRange(document.form.udp_unreplied, 1, 86400))
		return false;

	document.form.ct_tcp_timeout.value = "0 " +
		document.form.tcp_established.value + " " +
		document.form.tcp_syn_sent.value + " " +
		document.form.tcp_syn_recv.value + " " +
		document.form.tcp_fin_wait.value + " " +
		document.form.tcp_time_wait.value + " " +
		document.form.tcp_close.value + " " +
		document.form.tcp_close_wait.value + " " +
		document.form.tcp_last_ack.value + " 0";
	document.form.ct_udp_timeout.value = document.form.udp_unreplied.value + " " + document.form.udp_assured.value;

	if (document.form.led_ctrl.value == "2") {
		var off = document.form.led_off_h.value + document.form.led_off_m.value;
		var on = document.form.led_on_h.value + document.form.led_on_m.value;
		if (off == on) {
			alert("The LED off and on times must differ.");
			document.form.led_on_h.focus();
			return false;
		}
		document.form.led_sched.value = off + "-" + on;
	}

	if (wpa3Changed()) {
		if (!confirm("Changing WPA3 restarts Wi-Fi on this router (on an AiMesh node also the wireless backhaul, briefly). Clients reconnect; with WPA3 only, devices without WPA3 can no longer join. Continue?"))
			return false;
		document.form.action_script.value += ";restart_wireless";
		document.form.action_wait.value = "30";
	}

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
<input type="hidden" name="current_page" value="Tools_OtherSettings.asp">
<input type="hidden" name="next_page" value="Tools_OtherSettings.asp">
<input type="hidden" name="modified" value="0">
<input type="hidden" name="action_mode" value="apply">
<input type="hidden" name="action_script" value="restart_conntrack;restart_leds">
<input type="hidden" name="action_wait" value="5">
<input type="hidden" name="first_time" value="">
<input type="hidden" name="SystemCmd" value="">
<input type="hidden" name="preferred_lang" id="preferred_lang" value="<% nvram_get("preferred_lang"); %>">
<input type="hidden" name="firmver" value="<% nvram_get("firmver"); %>">
<input type="hidden" name="ct_tcp_timeout" value="<% nvram_get("ct_tcp_timeout"); %>">
<input type="hidden" name="ct_udp_timeout" value="<% nvram_get("ct_udp_timeout"); %>">
<input type="hidden" name="led_sched" value="<% nvram_get("led_sched"); %>">

<table class="content" align="center" cellpadding="0" cellspacing="0">
  <tr>
    <td width="17">&nbsp;</td>
    <td valign="top" width="202">
      <div id="mainMenu"></div>
      <div id="subMenu"></div></td>
    <td valign="top">
        <div id="tabMenu" class="submenuBlock"></div>

      <!--===================================Beginning of Main Content===========================================-->
      <table width="98%" border="0" align="left" cellpadding="0" cellspacing="0">
        <tr>
          <td valign="top">
            <table width="760px" border="0" cellpadding="4" cellspacing="0" bordercolor="#6b8fa3"  class="FormTitle" id="FormTitle">
                <tbody>
                <tr bgcolor="#4D595D">
                <td valign="top">
			<div>&nbsp;</div>
			<div class="formfonttitle">Tools - Other Settings</div>
			<div style="margin:10px 0 10px 5px;" class="splitLine"></div>
				<table width="100%" border="1" align="center" cellpadding="4" cellspacing="0" bordercolor="#6b8fa3"  class="FormTable">
					<thead>
						<tr>
							<td colspan="2">TCP/IP settings</td>
						</tr>
					</thead>
					<tr>
						<th>TCP connections limit</th>
						<td>
							<input type="text" maxlength="6" class="input_12_table" name="ct_max" onKeyPress="return validator.isNumber(this,event);" value="<% nvram_get("ct_max"); %>">
						</td>
					</tr>

					<tr>
						<th>TCP Timeout: Established</th>
						<td>
							<input type="text" maxlength="6" class="input_6_table" name="tcp_established" onKeyPress="return validator.isNumber(this,event);" value="">
							<span id="ct_established_default">Default: 1200</span>
						</td>

					</tr>

					<tr>
						<th>TCP Timeout: syn_sent</th>
						<td>
							<input type="text" maxlength="5" class="input_6_table" name="tcp_syn_sent" onKeyPress="return validator.isNumber(this,event);" value="">
							<span>Default: 120</span>
						</td>
					</tr>

					<tr>
						<th>TCP Timeout: syn_recv</th>
						<td>
							<input type="text" maxlength="5" class="input_6_table" name="tcp_syn_recv" onKeyPress="return validator.isNumber(this,event);" value="">
							<span>Default: 60</span>
						</td>
					</tr>

					<tr>
						<th>TCP Timeout: fin_wait</th>
						<td>
							<input type="text" maxlength="5" class="input_6_table" name="tcp_fin_wait" onKeyPress="return validator.isNumber(this,event);" value="">
							<span>Default: 120</span>
						</td>
					</tr>

					<tr>
						<th>TCP Timeout: time_wait</th>
						<td>
							<input type="text" maxlength="5" class="input_6_table" name="tcp_time_wait" onKeyPress="return validator.isNumber(this,event);" value="">
							<span>Default: 120</span>
						</td>
					</tr>

					<tr>
						<th>TCP Timeout: close</th>
						<td>
							<input type="text" maxlength="5" class="input_6_table" name="tcp_close" onKeyPress="return validator.isNumber(this,event);" value="">
							<span>Default: 10</span>
						</td>
					</tr>

					<tr>
						<th>TCP Timeout: close_wait</th>
						<td>
							<input type="text" maxlength="5" class="input_6_table" name="tcp_close_wait" onKeyPress="return validator.isNumber(this,event);" value="">
							<span>Default: 60</span>
						</td>
					</tr>

					<tr>
						<th>TCP Timeout: last_ack</th>
						<td>
							<input type="text" maxlength="5" class="input_6_table" name="tcp_last_ack" onKeyPress="return validator.isNumber(this,event);" value="">
							<span>Default: 30</span>
						</td>
					</tr>

					<tr>
						<th>UDP Timeout: Assured</th>
						<td>
							<input type="text" maxlength="5" class="input_6_table" name="udp_assured" onKeyPress="return validator.isNumber(this,event);" value="">
							<span>Default: 180</span>
						</td>
					</tr>

					<tr>
						<th>UDP Timeout: Unreplied</th>
						<td>
							<input type="text" maxlength="5" class="input_6_table" name="udp_unreplied" onKeyPress="return validator.isNumber(this,event);" value="">
							<span>Default: 30</span>
						</td>
					</tr>
				</table>
				<table width="100%" border="1" align="center" cellpadding="4" cellspacing="0" bordercolor="#6b8fa3"  class="FormTable">
					<thead>
						<tr>
							<td colspan="2">Advanced Tweaks</td>
						</tr>
					</thead>
					<tr>
						<th>Disable Asusnat tunnel</th>
						<td>
							<input type="radio" name="aae_disable_force" class="input" value="1" <% nvram_match_x("", "aae_disable_force", "1", "checked"); %>><#checkbox_Yes#>
							<input type="radio" name="aae_disable_force" class="input" value="0" <% nvram_match_x("", "aae_disable_force", "0", "checked"); %>><#checkbox_No#>
						</td>
					</tr>
				</table>
				<table width="100%" border="1" align="center" cellpadding="4" cellspacing="0" bordercolor="#6b8fa3"  class="FormTable">
					<thead>
						<tr>
							<td colspan="2">LED control</td>
						</tr>
					</thead>
					<tr>
						<th>LEDs (light ring and status light)</th>
						<td>
							<select name="led_ctrl" class="input_option" onchange="changeLedCtrl();">
								<option value="0" <% nvram_match("led_ctrl", "0", "selected"); %>>Normal</option>
								<option value="1" <% nvram_match("led_ctrl", "1", "selected"); %>>Always off</option>
								<option value="2" <% nvram_match("led_ctrl", "2", "selected"); %>>Off during the night schedule</option>
							</select>
						</td>
					</tr>
					<tr id="led_sched_tr" style="display:none;">
						<th>Night schedule (router time)</th>
						<td>
							Off at
							<select name="led_off_h" class="input_option"></select> :
							<select name="led_off_m" class="input_option"></select>
							&nbsp;&nbsp;On at
							<select name="led_on_h" class="input_option"></select> :
							<select name="led_on_m" class="input_option"></select>
							<br><span>Takes effect once the router clock is synced (NTP). The WPS / reset button still blinks the status light.</span>
						</td>
					</tr>
				</table>
				<table id="wpa3_table" style="display:none;" width="100%" border="1" align="center" cellpadding="4" cellspacing="0" bordercolor="#6b8fa3"  class="FormTable">
					<thead>
						<tr>
							<td colspan="2">WPA3 (experimental)</td>
						</tr>
					</thead>
					<tr>
						<th>2.4 GHz main network</th>
						<td>
							<select name="ng_wpa3_2g" class="input_option">
								<option value="0">WPA2 only (as set in Wireless)</option>
								<option value="1">WPA2/WPA3 transitional (PMF optional)</option>
								<option value="2">WPA3 only (PMF required, no WPS)</option>
							</select>
							<br><span id="wpa3_note0"></span>
						</td>
					</tr>
					<tr>
						<th>5 GHz main network</th>
						<td>
							<select name="ng_wpa3_5g" class="input_option">
								<option value="0">WPA2 only (as set in Wireless)</option>
								<option value="1">WPA2/WPA3 transitional (PMF optional)</option>
								<option value="2">WPA3 only (PMF required, no WPS)</option>
							</select>
							<br><span id="wpa3_note1"></span>
						</td>
					</tr>
					<tr>
						<td colspan="2">Applies to this router's own main 2.4/5 GHz networks only, not to guest networks or the AiMesh backhaul. Uses SAE group 19 (P-256). Not yet tested on the Blue Cave's Wi-Fi hardware: if clients cannot connect, set this back to WPA2. The setting is local to this device: AiMesh does not sync it to or from the main router.</td>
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
      <!--===================================Ending of Main Content===========================================-->
    </td>
    <td width="10" align="center" valign="top">&nbsp;</td>
  </tr>
</table>
<div id="footer"></div>
</form>
</body>
</html>
