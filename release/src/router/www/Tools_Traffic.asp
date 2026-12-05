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
<title><#Web_Title#> - Traffic</title>
<link rel="stylesheet" type="text/css" href="index_style.css">
<link rel="stylesheet" type="text/css" href="form_style.css">
<style>
#tm_chart {
	display: block;
	margin: 6px 0 2px 0;
}
#tm_table th.tm_sort {
	cursor: pointer;
	text-align: center;
	white-space: nowrap;
}
#tm_table th.tm_sorted {
	color: #FFCC00;
}
#tm_table td {
	text-align: right;
	white-space: nowrap;
}
#tm_table td:first-child, #tm_table td:nth-child(2) {
	text-align: left;
}
#tm_table tr.tm_row {
	cursor: pointer;
}
#tm_table tr.tm_row:hover td {
	background-color: #3F4D51;
}
#tm_table tr.tm_sel td {
	background-color: #4D6A73;
}
#tm_range a {
	color: #FFFFFF;
	margin-right: 10px;
	cursor: pointer;
	text-decoration: underline;
}
#tm_range a.sel {
	color: #FFCC00;
	text-decoration: none;
	font-weight: bold;
}
</style>
<script language="JavaScript" type="text/javascript" src="/state.js"></script>
<script language="JavaScript" type="text/javascript" src="/general.js"></script>
<script language="JavaScript" type="text/javascript" src="/popup.js"></script>
<script language="JavaScript" type="text/javascript" src="/help.js"></script>
<script language="JavaScript" type="text/javascript" src="/js/jquery.js"></script>
<script language="JavaScript" type="text/javascript" src="/health.js"></script>
<script language="JavaScript" type="text/javascript" src="/trafficmon.js"></script>
<script>
var tm_text = "";
var tm_db = null;
var tm_rows = [];
var tm_col = "monTotal";
var tm_desc = true;
var tm_sel = null;		/* selected device id, null = all */
var tm_view = "d30";
var tm_timer = null;
var tm_enabled = "<% nvram_get("trafficmon_enable"); %>" == "1";

function initial() {
	show_menu();
	tm_load();
}

function tm_load() {
	if (tm_timer)
		clearTimeout(tm_timer);
	$.ajax({
		url: "/ajax_trafficmon.asp",
		dataType: "text",
		cache: false,
		error: function() {
			tm_timer = setTimeout(tm_load, 30000);
		},
		success: function(text) {
			tm_text = text;
			tm_db = tmParse(text);
			tm_rows = tmSummary(tm_db);
			tm_render();
			tm_timer = setTimeout(tm_load, 60000);
		}
	});
}

function tm_status() {
	var s = tm_db.s, el = document.getElementById("tm_status"), msg;
	if (!tm_enabled) {
		el.innerHTML = "Recording is off. Turn it on below; the first totals appear a minute later.";
		return;
	}
	if (!s) {
		el.innerHTML = "No sample yet. The sampler runs every minute once the clock is set.";
		return;
	}
	msg = "Last sample " + new Date(s.t * 1000).toLocaleString() + ": " + s.rules + " devices counted, " +
		s.sessions + " PPA sessions read in " + s.ms + " ms.";
	if (s.ppa == "none")
		msg += " <span style=\"color:#FFCC00;\">ppacmd gave no session list: hardware-accelerated traffic is not counted.</span>";
	else if (s.ppa == "packets")
		msg += " <span style=\"color:#FFCC00;\">The PPA session counters are set to count packets (ppacmd setmib): hardware-accelerated traffic is not counted.</span>";
	el.innerHTML = msg;
}

function tm_chart() {
	var cv = document.getElementById("tm_chart"), ctx, ratio, W = 730, H = 190, type, count, label, i;
	if (!cv.getContext || !tm_db.s)
		return;
	type = tm_view == "h48" ? "h" : "d";
	count = tm_view == "h48" ? 48 : tm_view == "d62" ? 62 : 30;
	label = "All devices";
	for (i = 0; i < tm_rows.length; i++)
		if (tm_rows[i].id === tm_sel)
			label = tm_rows[i].label;
	ratio = window.devicePixelRatio || 1;
	cv.width = W * ratio;
	cv.height = H * ratio;
	cv.style.width = W + "px";
	cv.style.height = H + "px";
	ctx = cv.getContext("2d");
	ctx.setTransform(ratio, 0, 0, ratio, 0, 0);
	tmDrawChart(ctx, { width: W, height: H, type: type, series: tmSeries(tm_db, type, tm_sel, count),
		title: label + (type == "h" ? ", per hour" : ", per day") });
}

function tm_render() {
	var t = document.getElementById("tm_table"), i, a;
	tm_status();
	tmSort(tm_rows, tm_col, tm_desc);
	t.innerHTML = tmTableHtml(tm_rows, tm_col, tm_desc, tm_sel);
	$(t).find("th.tm_sort").click(function() {
		var c = $(this).attr("data-col");
		if (c == tm_col)
			tm_desc = !tm_desc;
		else {
			tm_col = c;
			tm_desc = !(c == "label" || c == "ip");
		}
		tm_render();
	});
	$(t).find("tr.tm_row").click(function() {
		var id = $(this).attr("data-id");
		tm_sel = id ? id : null;
		tm_render();
	});
	a = document.getElementById("tm_range").getElementsByTagName("a");
	for (i = 0; i < a.length; i++)
		a[i].className = a[i].getAttribute("data-v") == tm_view ? "sel" : "";
	tm_chart();
}

function tm_range(v) {
	tm_view = v;
	tm_render();
}

function tm_download() {
	var blob = new Blob([tm_text], { type: "text/plain" }), a = document.createElement("a");
	a.href = URL.createObjectURL(blob);
	a.download = "traffic.txt";
	document.body.appendChild(a);
	a.click();
	setTimeout(function() {
		URL.revokeObjectURL(a.href);
		document.body.removeChild(a);
	}, 1000);
}

function applyRule() {
	var d = parseInt(document.form.trafficmon_days.value, 10);
	if (isNaN(d) || d < 7 || d > 400) {
		alert("Days to keep: 7 to 400.");
		document.form.trafficmon_days.focus();
		return;
	}
	document.form.trafficmon_days.value = d;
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
<input type="hidden" name="current_page" value="Tools_Traffic.asp">
<input type="hidden" name="next_page" value="Tools_Traffic.asp">
<input type="hidden" name="modified" value="0">
<input type="hidden" name="action_mode" value="apply">
<input type="hidden" name="action_script" value="restart_trafficmon">
<input type="hidden" name="action_wait" value="3">
<input type="hidden" name="first_time" value="">
<input type="hidden" name="SystemCmd" value="">
<input type="hidden" name="preferred_lang" id="preferred_lang" value="<% nvram_get("preferred_lang"); %>">
<input type="hidden" name="firmver" value="<% nvram_get("firmver"); %>">
<input type="hidden" name="productid" value="<% nvram_get("productid"); %>" disabled>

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
			<div class="formfonttitle">Tools - Traffic</div>
			<div style="margin:10px 0 10px 5px;" class="splitLine"></div>
			<div class="formfontdesc">Bytes each LAN device sent (up) and received (down) through the router, counted every minute (IPv4, router mode). Traffic between LAN devices and to the router itself is not included. Hardware-accelerated traffic is read from the PPA session counters, so totals can lag by up to a minute and may differ from your ISP's count by a few percent (header overhead). Click a column to sort, a device to chart it.</div>
				<div id="tm_status" style="margin:0 0 8px 5px;"></div>
				<table width="100%" border="1" align="center" cellpadding="4" cellspacing="0" bordercolor="#6b8fa3" class="FormTable" id="tm_table"></table>
				<div style="margin:10px 0 0 5px;">
					<span id="tm_range">Chart:
						<a data-v="h48" onclick="tm_range('h48');">48 hours</a>
						<a data-v="d30" onclick="tm_range('d30');">30 days</a>
						<a data-v="d62" onclick="tm_range('d62');">62 days</a>
					</span>
					<input type="button" class="button_gen" style="margin-left:20px;" onclick="tm_download();" value="Download data">
					<input type="button" class="button_gen" onclick="tm_load();" value="Refresh">
				</div>
				<div style="margin:6px 0 10px 5px;"><canvas id="tm_chart"></canvas></div>
				<table width="100%" border="1" align="center" cellpadding="4" cellspacing="0" bordercolor="#6b8fa3" class="FormTable">
					<thead>
						<tr>
							<td colspan="2">Settings</td>
						</tr>
					</thead>
					<tr>
						<th>Record per-device traffic</th>
						<td>
							<input type="radio" name="trafficmon_enable" class="input" value="1" <% nvram_match_x("", "trafficmon_enable", "1", "checked"); %>><#checkbox_Yes#>
							<input type="radio" name="trafficmon_enable" class="input" value="0" <% nvram_match_x("", "trafficmon_enable", "0", "checked"); %>><#checkbox_No#>
							<br><span>Adds two small iptables chains and reads the PPA session list once a minute. Router mode only.</span>
						</td>
					</tr>
					<tr>
						<th>Days to keep</th>
						<td>
							<input type="text" maxlength="3" class="input_6_table" name="trafficmon_days" value="<% nvram_get("trafficmon_days"); %>" autocorrect="off" autocapitalize="off"> (7 - 400; hourly totals are kept 48 hours, monthly totals 24 months)
						</td>
					</tr>
					<tr>
						<th>Keep a daily copy on JFFS</th>
						<td>
							<input type="radio" name="trafficmon_jffs" class="input" value="1" <% nvram_match_x("", "trafficmon_jffs", "1", "checked"); %>><#checkbox_Yes#>
							<input type="radio" name="trafficmon_jffs" class="input" value="0" <% nvram_match_x("", "trafficmon_jffs", "0", "checked"); %>><#checkbox_No#>
							<br><span>One file, /jffs/trafficmon/traffic.txt (at most 256 KB; hourly totals, then the oldest days are left out when it would be larger), rewritten once a day. After a reboot the totals continue from it; up to a day of counts can be lost.</span>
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
      <!--===================================Ending of Main Content===========================================-->
    </td>
    <td width="10" align="center" valign="top">&nbsp;</td>
  </tr>
</table>
<div id="footer"></div>
</form>
</body>
</html>
