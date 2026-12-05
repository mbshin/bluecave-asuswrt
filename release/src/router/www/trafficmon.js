/* Blue Cave NG: Tools -> Traffic. Parses the per-device history written by
 * rc/trafficmon.c (ajax_trafficmon.asp), builds the device table and draws
 * a daily or hourly bar chart (canvas, no libraries; axis ticks from
 * health.js healthTicks()).
 *
 * File lines:
 *   s <time> <hour YYYYMMDDHH> <day YYYYMMDD> <month YYYYMM> <rules> <ppa sessions> <ppa state> <ms>
 *   c <id> <ip> <last seen> <name>
 *   h|d|m <key> <id> <up bytes> <down bytes>
 */

var TM_UP_COLOR = "#FFB84D";
var TM_DN_COLOR = "#5DC1F7";

function tmParse(text) {
	var db = { s: null, clients: {}, ids: [], h: [], d: [], m: [] }, lines = String(text || "").split("\n"), i, f;
	for (i = 0; i < lines.length; i++) {
		f = lines[i].replace(/\s+$/, "").split(" ");
		if (f[0] == "s" && f.length >= 9) {
			db.s = { t: Number(f[1]), hour: f[2], day: f[3], month: f[4], rules: Number(f[5]),
				sessions: Number(f[6]), ppa: f[7], ms: Number(f[8]) };
		} else if (f[0] == "c" && f.length >= 5) {
			if (!db.clients[f[1]])
				db.ids.push(f[1]);
			db.clients[f[1]] = { id: f[1], ip: f[2] == "-" ? "" : f[2], seen: Number(f[3]),
				name: f[4] == "-" ? "" : f[4] };
		} else if ((f[0] == "h" || f[0] == "d" || f[0] == "m") && f.length == 5) {
			if (isNaN(Number(f[3])) || isNaN(Number(f[4])))
				continue;
			db[f[0]].push({ key: f[1], id: f[2], up: Number(f[3]), dn: Number(f[4]) });
			if (!db.clients[f[2]]) {
				db.clients[f[2]] = { id: f[2], ip: "", seen: 0, name: "" };
				db.ids.push(f[2]);
			}
		}
	}
	return db;
}

/* one row per device: today and this month (router's local time) */
function tmSummary(db) {
	var rows = [], byId = {}, i, e, r, id, c;
	for (i = 0; i < db.ids.length; i++) {
		id = db.ids[i];
		c = db.clients[id];
		r = { id: id, name: c.name || "", ip: c.ip || "", seen: c.seen || 0,
			dayUp: 0, dayDn: 0, monUp: 0, monDn: 0 };
		r.label = r.name || r.ip || id;
		byId[id] = r;
		rows.push(r);
	}
	if (!db.s)
		return rows;
	for (i = 0; i < db.d.length; i++) {
		e = db.d[i];
		if (e.key == db.s.day && byId[e.id]) {
			byId[e.id].dayUp += e.up;
			byId[e.id].dayDn += e.dn;
		}
	}
	for (i = 0; i < db.m.length; i++) {
		e = db.m[i];
		if (e.key == db.s.month && byId[e.id]) {
			byId[e.id].monUp += e.up;
			byId[e.id].monDn += e.dn;
		}
	}
	return rows;
}

function tmTotal(rows) {
	var t = { dayUp: 0, dayDn: 0, monUp: 0, monDn: 0 }, i;
	for (i = 0; i < rows.length; i++) {
		t.dayUp += rows[i].dayUp;
		t.dayDn += rows[i].dayDn;
		t.monUp += rows[i].monUp;
		t.monDn += rows[i].monDn;
	}
	return t;
}

/* sort in place by a column; text columns ascending, numbers descending
 * by default; "ip" sorts numerically */
function tmSort(rows, col, desc) {
	function ipNum(s) {
		var p = String(s).split("."), n = 0, i;
		if (p.length != 4)
			return -1;
		for (i = 0; i < 4; i++)
			n = n * 256 + (parseInt(p[i], 10) || 0);
		return n;
	}
	rows.sort(function(a, b) {
		var x, y, r;
		if (col == "label") {
			x = a.label.toLowerCase();
			y = b.label.toLowerCase();
			r = x < y ? -1 : x > y ? 1 : 0;
		} else if (col == "ip") {
			r = ipNum(a.ip) - ipNum(b.ip);
		} else if (col == "dayTotal") {
			r = (a.dayUp + a.dayDn) - (b.dayUp + b.dayDn);
		} else if (col == "monTotal") {
			r = (a.monUp + a.monDn) - (b.monUp + b.monDn);
		} else {
			r = (a[col] || 0) - (b[col] || 0);
		}
		if (r == 0)
			r = a.id < b.id ? -1 : a.id > b.id ? 1 : 0;
		return desc ? -r : r;
	});
	return rows;
}

/* "YYYYMMDD" <-> UTC day number, "YYYYMMDDHH" <-> UTC hour number */
function tmDayNum(k) {
	k = String(k);
	return Math.round(Date.UTC(+k.substr(0, 4), +k.substr(4, 2) - 1, +k.substr(6, 2)) / 86400000);
}
function tmDayKey(n) {
	var d = new Date(n * 86400000);
	return "" + d.getUTCFullYear() + tmPad(d.getUTCMonth() + 1) + tmPad(d.getUTCDate());
}
function tmHourNum(k) {
	return tmDayNum(String(k).substr(0, 8)) * 24 + +String(k).substr(8, 2);
}
function tmHourKey(n) {
	return tmDayKey(Math.floor(n / 24)) + tmPad(n % 24);
}
function tmPad(n) {
	return (n < 10 ? "0" : "") + n;
}

/* contiguous series of `count` days (type "d") or hours ("h") ending at
 * the sample's day/hour, for one device id or all (id null). Missing
 * buckets are 0. */
function tmSeries(db, type, id, count) {
	var out = [], idx = {}, i, e, end, k, b, num = type == "h" ? tmHourNum : tmDayNum, key = type == "h" ? tmHourKey : tmDayKey;
	if (!db.s)
		return out;
	end = num(type == "h" ? db.s.hour : db.s.day);
	for (i = count - 1; i >= 0; i--) {
		k = key(end - i);
		b = { key: k, up: 0, dn: 0 };
		idx[k] = b;
		out.push(b);
	}
	for (i = 0; i < db[type].length; i++) {
		e = db[type][i];
		if ((id === null || e.id == id) && idx[e.key]) {
			idx[e.key].up += e.up;
			idx[e.key].dn += e.dn;
		}
	}
	return out;
}

function tmFmtBytes(n) {
	var u = ["B", "KB", "MB", "GB", "TB"], i = 0;
	n = Number(n) || 0;
	while (n >= 1024 && i < u.length - 1) {
		n /= 1024;
		i++;
	}
	return (i ? n.toFixed(n < 10 ? 2 : n < 100 ? 1 : 0) : String(Math.round(n))) + " " + u[i];
}

/* bytes -> axis unit for a maximum value */
function tmUnit(max) {
	var u = ["B", "KB", "MB", "GB", "TB"], i = 0, d = 1;
	while (max / d >= 1024 && i < u.length - 1) {
		d *= 1024;
		i++;
	}
	return { name: u[i], div: d };
}

function tmEsc(s) {
	return String(s).replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;").replace(/"/g, "&quot;");
}

/* side-by-side up/down bars per bucket. opt: width, height, title, series
 * (from tmSeries), type ("d"/"h"). Returns the number of bars drawn. */
function tmDrawChart(ctx, opt) {
	var W = opt.width, H = opt.height, L = 50, R = 8, T = 22, B = 20, pw = W - L - R, ph = H - T - B;
	var s = opt.series, n = s.length, max = 0, i, y, x, bw, gw, unit, ax, h, bars = 0, lx, txt, every;

	for (i = 0; i < n; i++)
		max = Math.max(max, s[i].up, s[i].dn);
	unit = tmUnit(max);
	ax = healthTicks(0, max / unit.div || 1, 4);

	ctx.fillStyle = "#2F3A3E";
	ctx.fillRect(0, 0, W, H);
	ctx.font = "11px Arial, sans-serif";
	ctx.lineWidth = 1;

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
		ctx.fillText(String(Math.round(ax.ticks[i] * 100) / 100), L - 4, y);
	}

	gw = n ? pw / n : pw;
	bw = Math.max(1, Math.floor(gw * 0.4));
	every = opt.type == "h" ? 6 : n > 40 ? 7 : n > 15 ? 3 : 1;
	ctx.textAlign = "center";
	ctx.textBaseline = "top";
	for (i = 0; i < n; i++) {
		x = L + i * gw + gw / 2;
		h = s[i].up / unit.div / (ax.max - ax.min) * ph;
		if (h > 0) {
			ctx.fillStyle = TM_UP_COLOR;
			ctx.fillRect(Math.round(x - bw), T + ph - h, bw, h);
			bars++;
		}
		h = s[i].dn / unit.div / (ax.max - ax.min) * ph;
		if (h > 0) {
			ctx.fillStyle = TM_DN_COLOR;
			ctx.fillRect(Math.round(x), T + ph - h, bw, h);
			bars++;
		}
		/* labels: day of month (month/day on the 1st), or hour */
		if (opt.type == "h") {
			if (+s[i].key.substr(8, 2) % every)
				continue;
			txt = s[i].key.substr(8, 2) == "00" ? +s[i].key.substr(4, 2) + "/" + +s[i].key.substr(6, 2) : s[i].key.substr(8, 2) + ":00";
		} else {
			if ((n - 1 - i) % every)
				continue;
			txt = +s[i].key.substr(4, 2) + "/" + +s[i].key.substr(6, 2);
		}
		ctx.fillStyle = "#CCCCCC";
		ctx.fillText(txt, x, T + ph + 4);
	}

	ctx.strokeStyle = "#6B8FA3";
	ctx.strokeRect(L + 0.5, T + 0.5, pw - 1, ph - 1);
	ctx.textAlign = "left";
	ctx.textBaseline = "alphabetic";
	ctx.fillStyle = "#FFFFFF";
	ctx.font = "bold 12px Arial, sans-serif";
	ctx.fillText(opt.title + " (" + unit.name + ")", L, 15);
	ctx.font = "11px Arial, sans-serif";
	ctx.textAlign = "right";
	lx = L + pw;
	ctx.fillText("Download", lx, 15);
	lx -= ctx.measureText("Download").width + 4;
	ctx.fillStyle = TM_DN_COLOR;
	ctx.fillRect(lx - 10, 7, 10, 8);
	lx -= 18;
	ctx.fillStyle = "#FFFFFF";
	ctx.fillText("Upload", lx, 15);
	lx -= ctx.measureText("Upload").width + 4;
	ctx.fillStyle = TM_UP_COLOR;
	ctx.fillRect(lx - 10, 7, 10, 8);
	return bars;
}

/* device table HTML; sel: selected id */
function tmTableHtml(rows, sortCol, sortDesc, sel) {
	var cols = [["label", "Device"], ["ip", "IP"], ["dayUp", "Today up"], ["dayDn", "Today down"],
		["monUp", "Month up"], ["monDn", "Month down"], ["monTotal", "Month total"]];
	var h = [], i, r, t = tmTotal(rows);
	h.push("<tr>");
	for (i = 0; i < cols.length; i++)
		h.push("<th class=\"tm_sort" + (cols[i][0] == sortCol ? " tm_sorted" : "") + "\" data-col=\"" + cols[i][0] + "\">" +
			cols[i][1] + (cols[i][0] == sortCol ? (sortDesc ? " &#9660;" : " &#9650;") : "") + "</th>");
	h.push("</tr>");
	h.push("<tr class=\"tm_row" + (sel === null ? " tm_sel" : "") + "\" data-id=\"\"><td><b>All devices</b></td><td></td><td>" +
		tmFmtBytes(t.dayUp) + "</td><td>" + tmFmtBytes(t.dayDn) + "</td><td>" + tmFmtBytes(t.monUp) + "</td><td>" +
		tmFmtBytes(t.monDn) + "</td><td>" + tmFmtBytes(t.monUp + t.monDn) + "</td></tr>");
	for (i = 0; i < rows.length; i++) {
		r = rows[i];
		h.push("<tr class=\"tm_row" + (sel === r.id ? " tm_sel" : "") + "\" data-id=\"" + tmEsc(r.id) + "\" title=\"" + tmEsc(r.id) +
			"\"><td>" + tmEsc(r.label) + "</td><td>" + tmEsc(r.ip) + "</td><td>" + tmFmtBytes(r.dayUp) + "</td><td>" +
			tmFmtBytes(r.dayDn) + "</td><td>" + tmFmtBytes(r.monUp) + "</td><td>" + tmFmtBytes(r.monDn) + "</td><td>" +
			tmFmtBytes(r.monUp + r.monDn) + "</td></tr>");
	}
	return h.join("");
}

if (typeof module !== "undefined")
	module.exports = { tmParse: tmParse, tmSummary: tmSummary, tmTotal: tmTotal, tmSort: tmSort, tmSeries: tmSeries,
		tmFmtBytes: tmFmtBytes, tmUnit: tmUnit, tmDrawChart: tmDrawChart, tmTableHtml: tmTableHtml,
		tmDayNum: tmDayNum, tmDayKey: tmDayKey, tmHourNum: tmHourNum, tmHourKey: tmHourKey };
