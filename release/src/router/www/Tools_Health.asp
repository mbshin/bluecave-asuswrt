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
<title><#Web_Title#> - Health</title>
<link rel="stylesheet" type="text/css" href="index_style.css">
<link rel="stylesheet" type="text/css" href="form_style.css">
<style>
.health_chart {
	display: block;
	margin: 6px 0 2px 0;
}
.FormTable td.health_val {
	text-align: left;
}
#health_range a {
	color: #FFFFFF;
	margin-right: 10px;
	cursor: pointer;
	text-decoration: underline;
}
#health_range a.sel {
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
<script>
var health_csv = "";
var health_rows = [];
var health_hours = 48;
var health_timer = null;

function initial() {
	show_menu();
	health_load();
}

function health_load() {
	if (health_timer)
		clearTimeout(health_timer);
	$.ajax({
		url: "/ajax_health.asp",
		dataType: "text",
		cache: false,
		error: function() {
			health_timer = setTimeout(health_load, 30000);
		},
		success: function(text) {
			health_csv = text;
			health_rows = healthFixTimes(healthParse(text).rows, Math.floor(new Date().getTime() / 1000));
			health_render();
			health_timer = setTimeout(health_load, 300000);
		}
	});
}

function health_fmt(v, unit, digits) {
	if (v === null || v === undefined)
		return "<i>n/a</i>";
	return (digits !== undefined ? v.toFixed(digits) : v) + (unit ? " " + unit : "");
}

function health_uptime(s) {
	var d = Math.floor(s / 86400), h = Math.floor(s % 86400 / 3600), m = Math.floor(s % 3600 / 60);
	return (d ? d + "d " : "") + h + "h " + m + "m";
}

function health_current() {
	var r = health_rows[health_rows.length - 1], el = document.getElementById("health_now"), html = [];
	if (!r) {
		el.innerHTML = "<tr><td colspan=\"2\">No samples yet. The first one is taken when the sampler starts, then every 5 minutes.</td></tr>";
		return;
	}
	function row(name, val) {
		html.push("<tr><th>" + name + "</th><td class=\"health_val\">" + val + "</td></tr>");
	}
	row("Last sample", (r.t ? new Date(r.t * 1000).toLocaleString() : "<i>clock not set</i>") +
		" (uptime " + health_uptime(r.uptime) + ", " + health_rows.length + " samples)");
	row("Load average", health_fmt(r.load1) + " / " + health_fmt(r.load5) + " / " + health_fmt(r.load15));
	row("Free memory", health_fmt(r.memfree_kb === null ? null : r.memfree_kb / 1024, "MB", 1) +
		" (+ " + health_fmt(r.memcache_kb === null ? null : r.memcache_kb / 1024, "MB", 1) + " buffers/cache)");
	row("Temperature", "CPU " + health_fmt(r.cpu_c, "&deg;C") + " &nbsp; 2.4 GHz " + health_fmt(r.wifi24_c, "&deg;C") +
		" &nbsp; 5 GHz " + health_fmt(r.wifi5_c, "&deg;C"));
	row("Backhaul", "wlc0_state " + health_fmt(r.wlc0_state) + ", wlc1_state " + health_fmt(r.wlc1_state) +
		", wlc_band " + health_fmt(r.wlc_band) + " &nbsp; signal 2.4 GHz " + health_fmt(r.rssi24, "dBm") +
		", 5 GHz " + health_fmt(r.rssi5, "dBm"));
	row("Wired uplink (eth1)", r.eth1 === null ? "<i>n/a</i>" : (r.eth1 ? "link up" : "no link"));
	row("Wi-Fi clients", "2.4 GHz " + health_fmt(r.clients24) + " &nbsp; 5 GHz " + health_fmt(r.clients5));
	el.innerHTML = html.join("");
}

function health_charts() {
	var box = document.getElementById("health_charts"), i, j, c, cv, ctx, ratio, series, tmax = 0, tmin;
	var W = 730, H = 150, reboots = healthReboots(health_rows);
	for (i = 0; i < health_rows.length; i++)
		if (health_rows[i].t !== null && health_rows[i].t > tmax)
			tmax = health_rows[i].t;
	if (!tmax) {
		box.innerHTML = "";
		return;
	}
	tmin = tmax - health_hours * 3600;
	ratio = window.devicePixelRatio || 1;
	for (i = 0; i < HEALTH_CHARTS.length; i++) {
		c = HEALTH_CHARTS[i];
		cv = document.getElementById("health_cv_" + c.id);
		if (!cv) {
			cv = document.createElement("canvas");
			cv.id = "health_cv_" + c.id;
			cv.className = "health_chart";
			box.appendChild(cv);
		}
		if (!cv.getContext)
			return;
		cv.width = W * ratio;
		cv.height = H * ratio;
		cv.style.width = W + "px";
		cv.style.height = H + "px";
		ctx = cv.getContext("2d");
		ctx.setTransform(ratio, 0, 0, ratio, 0, 0);
		series = [];
		for (j = 0; j < c.series.length; j++)
			series.push({ name: c.series[j].name, color: c.series[j].color, points: healthSeries(health_rows, c.series[j].f) });
		healthDrawChart(ctx, { width: W, height: H, tmin: tmin, tmax: tmax, title: c.title, unit: c.unit,
			ymin: c.ymin, ymax: c.ymax, step: c.step, series: series, reboots: reboots });
	}
}

function health_render() {
	var i, a = document.getElementById("health_range").getElementsByTagName("a");
	for (i = 0; i < a.length; i++)
		a[i].className = (parseInt(a[i].getAttribute("data-h"), 10) == health_hours) ? "sel" : "";
	health_current();
	health_charts();
}

function health_range(h) {
	health_hours = h;
	health_render();
}

function health_download() {
	var name = "health-" + (document.form.productid.value || "router") + ".csv", blob, a;
	if (!health_csv)
		return;
	if (window.navigator && window.navigator.msSaveBlob) {
		window.navigator.msSaveBlob(new Blob([health_csv], { type: "text/csv" }), name);
		return;
	}
	blob = new Blob([health_csv], { type: "text/csv" });
	a = document.createElement("a");
	a.href = URL.createObjectURL(blob);
	a.download = name;
	document.body.appendChild(a);
	a.click();
	setTimeout(function() {
		URL.revokeObjectURL(a.href);
		document.body.removeChild(a);
	}, 1000);
}

function applyRule() {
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
<input type="hidden" name="current_page" value="Tools_Health.asp">
<input type="hidden" name="next_page" value="Tools_Health.asp">
<input type="hidden" name="modified" value="0">
<input type="hidden" name="action_mode" value="apply">
<input type="hidden" name="action_script" value="restart_health">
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
			<div class="formfonttitle">Tools - Health</div>
			<div style="margin:10px 0 10px 5px;" class="splitLine"></div>
			<div class="formfontdesc">A sample every 5 minutes, the last 48 hours kept in RAM. Dashed red lines mark reboots. Missing values mean the source is not available on this unit or in this mode (backhaul signal exists only on an AiMesh node).</div>
				<table width="100%" border="1" align="center" cellpadding="4" cellspacing="0" bordercolor="#6b8fa3" class="FormTable">
					<thead>
						<tr>
							<td colspan="2">Current</td>
						</tr>
					</thead>
					<tbody id="health_now"></tbody>
				</table>
				<div style="margin:10px 0 0 5px;">
					<span id="health_range">Show:
						<a data-h="6" onclick="health_range(6);">6 h</a>
						<a data-h="24" onclick="health_range(24);">24 h</a>
						<a data-h="48" onclick="health_range(48);">48 h</a>
					</span>
					<input type="button" class="button_gen" style="margin-left:20px;" onclick="health_download();" value="Download CSV">
					<input type="button" class="button_gen" onclick="health_load();" value="Refresh">
				</div>
				<div id="health_charts" style="margin:6px 0 10px 5px;"></div>
				<table width="100%" border="1" align="center" cellpadding="4" cellspacing="0" bordercolor="#6b8fa3" class="FormTable">
					<thead>
						<tr>
							<td colspan="2">Settings</td>
						</tr>
					</thead>
					<tr>
						<th>Record health history</th>
						<td>
							<input type="radio" name="health_enable" class="input" value="1" <% nvram_match_x("", "health_enable", "1", "checked"); %>><#checkbox_Yes#>
							<input type="radio" name="health_enable" class="input" value="0" <% nvram_match_x("", "health_enable", "0", "checked"); %>><#checkbox_No#>
						</td>
					</tr>
					<tr>
						<th>Keep a daily copy on JFFS</th>
						<td>
							<input type="radio" name="health_jffs" class="input" value="1" <% nvram_match_x("", "health_jffs", "1", "checked"); %>><#checkbox_Yes#>
							<input type="radio" name="health_jffs" class="input" value="0" <% nvram_match_x("", "health_jffs", "0", "checked"); %>><#checkbox_No#>
							<br><span>One file, /jffs/health/health.csv (at most about 90 KB), rewritten once a day after the clock is set. After a reboot the history continues from it.</span>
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
