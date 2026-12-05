/* Blue Cave NG: Tools -> Health. CSV parsing and canvas line charts
 * (no libraries). Data: ajax_health.asp, written by rc/health.c. */

var HEALTH_INTERVAL = 300;	/* seconds between samples */

/* CSV text -> { cols: [...], rows: [{col: number|null}] } */
function healthParse(text) {
	var lines = String(text || "").split("\n"), cols, rows = [], i, j, f, r, v;
	if (!lines.length || lines[0].indexOf("time,") != 0)
		return { cols: [], rows: [] };
	cols = lines[0].replace(/\s+$/, "").split(",");
	for (i = 1; i < lines.length; i++) {
		if (!lines[i])
			continue;
		f = lines[i].replace(/\s+$/, "").split(",");
		if (f.length != cols.length)
			continue;
		r = {};
		for (j = 0; j < cols.length; j++) {
			v = f[j] === "" ? null : Number(f[j]);
			r[cols[j]] = (v === null || isNaN(v)) ? null : v;
		}
		if (r.uptime === null)
			continue;
		rows.push(r);
	}
	return { cols: cols, rows: rows };
}

/* Samples taken before NTP synced have time 0. Give them a time from a
 * later sample of the same boot (time - uptime difference); for the
 * current boot without any NTP sample, use the browser clock with the
 * newest sample taken as "now". Sets r.t (seconds) or null. */
function healthFixTimes(rows, nowSec) {
	var i, r, ref = null, next = null;
	for (i = rows.length - 1; i >= 0; i--) {
		r = rows[i];
		if (next && r.uptime > next.uptime)
			ref = null;		/* reboot between r and next */
		if (r.time && r.time > 1e9)
			ref = { t: r.time, up: r.uptime };
		r.t = ref ? ref.t - (ref.up - r.uptime) : null;
		next = r;
	}
	/* boot number, for breaking lines and marking reboots */
	for (i = 0; i < rows.length; i++)
		rows[i].boot = (i && rows[i].uptime < rows[i - 1].uptime) ? rows[i - 1].boot + 1 : (i ? rows[i - 1].boot : 0);
	/* current boot, never synced: anchor the newest sample at nowSec */
	if (rows.length && rows[rows.length - 1].t === null && nowSec) {
		var last = rows[rows.length - 1];
		for (i = rows.length - 1; i >= 0; i--) {
			if (i < rows.length - 1 && rows[i].uptime > rows[i + 1].uptime)
				break;
			rows[i].t = nowSec - (last.uptime - rows[i].uptime);
		}
	}
	return rows;
}

/* "nice" axis ticks covering [min, max] */
function healthTicks(min, max, count) {
	var span, step, mag, err, ticks = [], v;
	if (!(max > min)) {
		max = min + 1;
		min = min - 1;
	}
	span = max - min;
	mag = Math.pow(10, Math.floor(Math.log(span / count) / Math.LN10));
	err = span / count / mag;
	step = mag * (err >= 7.5 ? 10 : err >= 3.5 ? 5 : err >= 1.5 ? 2 : 1);
	for (v = Math.floor(min / step) * step; v <= max + step * 1e-9; v += step)
		ticks.push(Math.round(v / step) * step);
	if (ticks[ticks.length - 1] < max)
		ticks.push(ticks[ticks.length - 1] + step);
	return { min: ticks[0], max: ticks[ticks.length - 1], step: step, ticks: ticks };
}

function healthPad(n) {
	return (n < 10 ? "0" : "") + n;
}

/* Split a series into drawable runs: break on missing values, reboots
 * reboots (third element: boot number) and gaps longer than two
 * sample intervals. */
function healthRuns(points) {
	var runs = [], cur = [], i, p, prev = null;
	for (i = 0; i < points.length; i++) {
		p = points[i];
		if (p[1] === null || p[0] === null ||
		    (prev && (p[0] - prev[0] > 2.5 * HEALTH_INTERVAL || p[0] < prev[0] || p[2] !== prev[2]))) {
			if (cur.length)
				runs.push(cur);
			cur = [];
		}
		if (p[1] !== null && p[0] !== null)
			cur.push(p);
		prev = (p[0] !== null) ? p : prev;
	}
	if (cur.length)
		runs.push(cur);
	return runs;
}

/* Draw a line chart. opt: { width, height, tmin, tmax, title, unit,
 * series: [{ name, color, points: [[t, v, boot], ...] }], step, ymin,
 * ymax, labels: {value: text} for the y axis, reboots: [t, ...] } */
function healthDrawChart(ctx, opt) {
	var W = opt.width, H = opt.height, L = 46, R = 8, T = 22, B = 20;
	var pw = W - L - R, ph = H - T - B, s, i, j, k, run, x, y, vmin = Infinity, vmax = -Infinity;
	var tmin = opt.tmin, tmax = opt.tmax, ax, txt, d, step, t0, lx;

	for (i = 0; i < opt.series.length; i++)
		for (j = 0; j < opt.series[i].points.length; j++) {
			k = opt.series[i].points[j];
			if (k[1] === null || k[0] === null || k[0] < tmin || k[0] > tmax)
				continue;
			if (k[1] < vmin) vmin = k[1];
			if (k[1] > vmax) vmax = k[1];
		}
	if (opt.ymin !== undefined) vmin = Math.min(opt.ymin, vmin);
	if (opt.ymax !== undefined) vmax = Math.max(opt.ymax, vmax);
	if (vmin === Infinity) {
		vmin = 0;
		vmax = 1;
	}
	ax = healthTicks(vmin, vmax, 4);

	ctx.fillStyle = "#2F3A3E";
	ctx.fillRect(0, 0, W, H);
	ctx.font = "11px Arial, sans-serif";
	ctx.lineWidth = 1;

	/* y grid */
	ctx.textAlign = "right";
	ctx.textBaseline = "middle";
	for (i = 0; i < ax.ticks.length; i++) {
		y = T + ph - (ax.ticks[i] - ax.min) / (ax.max - ax.min) * ph;
		ctx.strokeStyle = "#475A5F";
		ctx.beginPath();
		ctx.moveTo(L, Math.round(y) + 0.5);
		ctx.lineTo(L + pw, Math.round(y) + 0.5);
		ctx.stroke();
		ctx.fillStyle = "#CCCCCC";
		txt = opt.labels && opt.labels[ax.ticks[i]] !== undefined ? opt.labels[ax.ticks[i]] :
			String(Math.round(ax.ticks[i] * 100) / 100);
		ctx.fillText(txt, L - 4, y);
	}

	/* x grid: every 1/3/6/12 h depending on span */
	d = tmax - tmin;
	step = d <= 6 * 3600 ? 3600 : d <= 24 * 3600 ? 3 * 3600 : d <= 48 * 3600 ? 6 * 3600 : 12 * 3600;
	t0 = Math.ceil(tmin / 3600) * 3600;
	ctx.textAlign = "center";
	ctx.textBaseline = "top";
	for (k = t0; k <= tmax; k += 3600) {
		var dt = new Date(k * 1000);
		if (dt.getHours() % (step / 3600))
			continue;
		x = L + (k - tmin) / d * pw;
		ctx.strokeStyle = "#475A5F";
		ctx.beginPath();
		ctx.moveTo(Math.round(x) + 0.5, T);
		ctx.lineTo(Math.round(x) + 0.5, T + ph);
		ctx.stroke();
		ctx.fillStyle = "#CCCCCC";
		txt = healthPad(dt.getHours()) + ":00";
		if (dt.getHours() == 0)
			txt = (dt.getMonth() + 1) + "/" + dt.getDate();
		ctx.fillText(txt, x, T + ph + 4);
	}

	/* reboots: dashed red line at the boot time */
	if (opt.reboots) {
		ctx.strokeStyle = "#FF6A6A";
		for (i = 0; i < opt.reboots.length; i++) {
			if (opt.reboots[i] < tmin || opt.reboots[i] > tmax)
				continue;
			x = Math.round(L + (opt.reboots[i] - tmin) / d * pw) + 0.5;
			for (y = T; y < T + ph; y += 6) {
				ctx.beginPath();
				ctx.moveTo(x, y);
				ctx.lineTo(x, Math.min(y + 3, T + ph));
				ctx.stroke();
			}
		}
	}

	/* series */
	for (i = 0; i < opt.series.length; i++) {
		s = opt.series[i];
		ctx.strokeStyle = s.color;
		ctx.fillStyle = s.color;
		ctx.lineWidth = 1.5;
		run = healthRuns(s.points);
		for (j = 0; j < run.length; j++) {
			ctx.beginPath();
			for (k = 0; k < run[j].length; k++) {
				x = L + (run[j][k][0] - tmin) / d * pw;
				y = T + ph - (run[j][k][1] - ax.min) / (ax.max - ax.min) * ph;
				if (x < L - 0.5 || x > L + pw + 0.5)
					continue;
				if (k == 0) {
					ctx.moveTo(x, y);
				} else {
					if (opt.step) {
						ctx.lineTo(x, T + ph - (run[j][k - 1][1] - ax.min) / (ax.max - ax.min) * ph);
					}
					ctx.lineTo(x, y);
				}
			}
			if (run[j].length == 1)
				ctx.fillRect(x - 1, y - 1, 3, 3);
			else
				ctx.stroke();
		}
		ctx.lineWidth = 1;
	}

	/* frame, title, legend */
	ctx.strokeStyle = "#6B8FA3";
	ctx.strokeRect(L + 0.5, T + 0.5, pw - 1, ph - 1);
	ctx.textAlign = "left";
	ctx.textBaseline = "alphabetic";
	ctx.fillStyle = "#FFFFFF";
	ctx.font = "bold 12px Arial, sans-serif";
	ctx.fillText(opt.title + (opt.unit ? " (" + opt.unit + ")" : ""), L, 15);
	ctx.font = "11px Arial, sans-serif";
	lx = L + pw;
	ctx.textAlign = "right";
	for (i = opt.series.length - 1; i >= 0; i--) {
		s = opt.series[i];
		ctx.fillStyle = "#FFFFFF";
		ctx.fillText(s.name, lx, 15);
		lx -= ctx.measureText(s.name).width + 4;
		ctx.fillStyle = s.color;
		ctx.fillRect(lx - 10, 9, 10, 3);
		lx -= 18;
	}
}

/* rows -> [[t, f(row)], ...] */
function healthSeries(rows, f) {
	var pts = [], i, v;
	for (i = 0; i < rows.length; i++) {
		v = f(rows[i]);
		pts.push([rows[i].t, (v === null || v === undefined || isNaN(v)) ? null : v, rows[i].boot]);
	}
	return pts;
}

function healthCol(name, scale) {
	return function(r) {
		return r[name] === null ? null : (scale ? r[name] * scale : r[name]);
	};
}

/* boot times (seconds) of every boot after the first in rows */
function healthReboots(rows) {
	var out = [], i;
	for (i = 1; i < rows.length; i++)
		if (rows[i].boot !== rows[i - 1].boot && rows[i].t !== null)
			out.push(rows[i].t - rows[i].uptime);
	return out;
}

/* chart definitions used by the page */
var HEALTH_CHARTS = [
	{ id: "load", title: "Load average", ymin: 0, series: [
		{ name: "1 min", color: "#FFCC00", f: healthCol("load1") },
		{ name: "15 min", color: "#00FFE4", f: healthCol("load15") } ] },
	{ id: "mem", title: "Memory", unit: "MB", ymin: 0, series: [
		{ name: "free", color: "#1CFE16", f: healthCol("memfree_kb", 1 / 1024) },
		{ name: "free + cache", color: "#7FB2FF", f: function(r) {
			return r.memfree_kb === null || r.memcache_kb === null ? null : (r.memfree_kb + r.memcache_kb) / 1024; } } ] },
	{ id: "temp", title: "Temperature", unit: "°C", series: [
		{ name: "CPU", color: "#FF6A6A", f: healthCol("cpu_c") },
		{ name: "2.4 GHz", color: "#FFCC00", f: healthCol("wifi24_c") },
		{ name: "5 GHz", color: "#00FFE4", f: healthCol("wifi5_c") } ] },
	{ id: "rssi", title: "Backhaul signal", unit: "dBm", series: [
		{ name: "2.4 GHz", color: "#FFCC00", f: healthCol("rssi24") },
		{ name: "5 GHz", color: "#00FFE4", f: healthCol("rssi5") } ] },
	{ id: "clients", title: "Wi-Fi clients", ymin: 0, series: [
		{ name: "2.4 GHz", color: "#FFCC00", f: healthCol("clients24") },
		{ name: "5 GHz", color: "#00FFE4", f: healthCol("clients5") } ] },
	{ id: "link", title: "Uplink state", step: true, ymin: 0, series: [
		{ name: "eth1 carrier", color: "#1CFE16", f: healthCol("eth1") },
		{ name: "wlc0_state", color: "#FFCC00", f: healthCol("wlc0_state") },
		{ name: "wlc1_state", color: "#00FFE4", f: healthCol("wlc1_state") } ] }
];

if (typeof module !== "undefined" && module.exports)
	module.exports = { healthParse: healthParse, healthFixTimes: healthFixTimes, healthTicks: healthTicks,
		healthRuns: healthRuns, healthDrawChart: healthDrawChart, healthSeries: healthSeries, healthReboots: healthReboots,
		HEALTH_CHARTS: HEALTH_CHARTS };
