/* Architectural blueprint hero illustrations matching runkiri.com. */
(function () {
  var segs = location.pathname.split("/").filter(Boolean);
  var pLang = document.documentElement.getAttribute("lang") || "en";
  if (pLang !== "en" && segs.length && segs[0].toLowerCase() === pLang.toLowerCase()) segs = segs.slice(1);
  var seg = segs[0] || "";
  var INK = "var(--ink)", ACC = "var(--ember)", W = 1200, H = 600, MONO = "JetBrains Mono, ui-monospace, monospace";
  var key = segs.join("/") || "home", seed = 0;
  for (var c = 0; c < key.length; c++) seed = (seed * 31 + key.charCodeAt(c)) | 0;
  function rng(s) { return function () { s |= 0; s = (s + 0x6d2b79f5) | 0; var t = Math.imul(s ^ (s >>> 15), 1 | s); t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t; return ((t ^ (t >>> 14)) >>> 0) / 4294967296; }; }
  var r = rng(seed || 7);
  function f(n) { return Math.round(n * 10) / 10; }
  function mix(col, pct) { return "color-mix(in srgb, " + col + " " + pct + "%, var(--bg))"; }
  function st(o, op) { return ' stroke="' + (o.col || (o.acc ? ACC : INK)) + '" stroke-opacity="' + op + '"' + (o.dash ? ' stroke-dasharray="' + o.dash + '"' : "") + (o.w ? ' stroke-width="' + o.w + '"' : "") + (o.round ? ' stroke-linecap="round"' : ""); }
  function ln(x1, y1, x2, y2, op, o) { return '<line x1="' + f(x1) + '" y1="' + f(y1) + '" x2="' + f(x2) + '" y2="' + f(y2) + '"' + st(o || {}, op) + "/>"; }
  function lp(a, b, op, o) { return ln(a[0], a[1], b[0], b[1], op, o); }
  function pa(d, op, o) { o = o || {}; return '<path d="' + d + '" style="fill:' + (o.fill || "none") + '"' + st(o, op) + ' stroke-linejoin="round"/>'; }
  function pg(pts, fill, op, o) { return '<polygon points="' + pts.map(function (p) { return f(p[0]) + "," + f(p[1]); }).join(" ") + '" style="fill:' + fill + '"' + st(o || {}, op) + ' stroke-linejoin="round"/>'; }
  function ci(cx, cy, rr, op, o) { o = o || {}; return '<circle cx="' + f(cx) + '" cy="' + f(cy) + '" r="' + f(rr) + '" style="fill:' + (o.fill || "none") + '"' + st(o, op) + "/>"; }
  function rc(x, y, w, h, fill, op, o) { o = o || {}; return '<rect x="' + f(x) + '" y="' + f(y) + '" width="' + f(w) + '" height="' + f(h) + '" rx="' + (o.rx == null ? 1 : o.rx) + '" style="fill:' + fill + '"' + st(o, op) + "/>"; }
  function tx(x, y, t, op, o) { o = o || {}; return '<text x="' + f(x) + '" y="' + f(y) + '" font-family="' + MONO + '" font-size="' + (o.size || 9) + '" letter-spacing="' + (o.ls == null ? 1.2 : o.ls) + '"' + (o.anchor ? ' text-anchor="' + o.anchor + '"' : "") + ' style="fill:' + (o.acc ? ACC : INK) + '" fill-opacity="' + op + '">' + t + "</text>"; }
  function code() { return "KIRU " + String(100000 + Math.floor(r() * 899999)) + " " + Math.floor(r() * 10); }
  function pol(cx, cy, rad, deg) { var a = (deg - 90) * Math.PI / 180; return [cx + Math.cos(a) * rad, cy + Math.sin(a) * rad]; }

  // a container seen from the side: ribbed walls, top and bottom rails, corner castings
  function ctr(x, y, w, h, hot) {
    var o = rc(x, y, w, h, hot ? mix(ACC, 70) : mix(INK, 5), hot ? 0.95 : 0.26, { acc: hot, rx: 0.8 }), k;
    for (k = x + 4; k < x + w - 2; k += 3.6) o += ln(k, y + 2.5, k, y + h - 2.5, hot ? 0.22 : 0.08, { col: hot ? "#1A1400" : null });
    o += ln(x + 1, y + 1.8, x + w - 1, y + 1.8, hot ? 0.25 : 0.1, { col: hot ? "#1A1400" : null }) + ln(x + 1, y + h - 1.8, x + w - 1, y + h - 1.8, hot ? 0.25 : 0.1, { col: hot ? "#1A1400" : null });
    [[x, y], [x + w - 2.6, y], [x, y + h - 2.6], [x + w - 2.6, y + h - 2.6]].forEach(function (p) { o += rc(p[0], p[1], 2.6, 2.6, hot ? "#1A1400" : INK, 0, { rx: 0.3 }).replace('style="fill:', 'fill-opacity="' + (hot ? 0.35 : 0.16) + '" style="fill:'); });
    return o;
  }
  // a container seen from above
  function ctrTop(x, y, w, h, hot) {
    var o = rc(x, y, w, h, hot ? mix(ACC, 70) : mix(INK, 5), hot ? 0.95 : 0.24, { acc: hot, rx: 1 }), k;
    for (k = x + 4; k < x + w - 2; k += 4) o += ln(k, y + 2, k, y + h - 2, hot ? 0.2 : 0.07, { col: hot ? "#1A1400" : null });
    return o;
  }
  // isometric box: three faces, ribs on the long side, doors on the end
  function iso(ox, oy, s) { return function (x, y, z) { return [ox + (x - y) * 0.866 * s, oy + (x + y) * 0.5 * s - z * s]; }; }
  function isoBox(pj, x, y, z, w, d, h, hot) {
    var P = function (a, b, cc) { return pj(x + a, y + b, z + cc); }, o = "", so = hot ? 0.95 : 0.24, dark = hot ? "#1A1400" : null, k;
    o += pg([P(0, d, 0), P(w, d, 0), P(w, d, h), P(0, d, h)], hot ? mix(ACC, 55) : mix(INK, 4), so, { acc: hot });
    o += pg([P(w, 0, 0), P(w, d, 0), P(w, d, h), P(w, 0, h)], hot ? mix(ACC, 38) : mix(INK, 9), so, { acc: hot });
    o += pg([P(0, 0, h), P(w, 0, h), P(w, d, h), P(0, d, h)], hot ? mix(ACC, 75) : mix(INK, 6.5), so, { acc: hot });
    var n = Math.max(3, Math.round(w / 0.2));
    for (k = 1; k < n; k++) o += lp(P(k * w / n, d, h * 0.12), P(k * w / n, d, h * 0.88), hot ? 0.25 : 0.08, { col: dark });
    o += lp(P(w, d / 2, h * 0.06), P(w, d / 2, h * 0.94), hot ? 0.35 : 0.14, { col: dark });
    [0.24, 0.76].forEach(function (t) { o += lp(P(w, d * t, h * 0.12), P(w, d * t, h * 0.88), hot ? 0.25 : 0.07, { col: dark }); });
    return o;
  }
  function isoFloor(pj, x0, x1, y0, y1, step, op) {
    var o = "", g;
    for (g = x0; g <= x1; g += step) o += lp(pj(g, y0, 0), pj(g, y1, 0), op);
    for (g = y0; g <= y1; g += step) o += lp(pj(x0, g, 0), pj(x1, g, 0), op);
    return o;
  }

  // ---- home: the yard, in isometric ----
  function stack() {
    var pj = iso(760, 110, 34), o = isoFloor(pj, -2, 20, -2, 12, 1.375, 0.04), boxes = [], tops = [], ph = r() * 6, i, j, z;
    o += lp(pj(-2, 3 * 1.3 + 0.55, 0), pj(20, 3 * 1.3 + 0.55, 0), 0.16, { dash: "10 8" });
    for (i = 0; i < 7; i++) for (j = 0; j < 8; j++) {
      if (j === 3) continue;
      var h = Math.max(0, Math.min(4, Math.round(1.8 + 1.5 * Math.sin(i * 0.8 + j * 0.45 + ph) + r() * 1.4 - 0.5)));
      for (z = 0; z < h; z++) boxes.push({ x: i * 2.75, y: j * 1.3, z: z });
      if (h) tops.push(boxes[boxes.length - 1]);
    }
    tops.sort(function (a, b) { return (b.x + b.y) - (a.x + a.y); });
    var hot = [tops[2 + Math.floor(r() * 4)], tops[8 + Math.floor(r() * 6)]];
    boxes.sort(function (a, b) { return (a.x + a.y) - (b.x + b.y) || a.z - b.z; });
    boxes.forEach(function (b) { o += isoBox(pj, b.x, b.y, b.z, 2.4, 1, 1, hot.indexOf(b) >= 0); });
    hot.forEach(function (b) { if (!b) return; var p = pj(b.x, b.y, b.z + 1); o += lp(p, [p[0], p[1] - 26], 0.3) + tx(p[0] + 4, p[1] - 20, code(), 0.42, { size: 8.5 }); });
    return o;
  }
  // ---- one VM opened up, its containers inside ----
  function nest() {
    var pj = iso(780, 200, 40), o = isoFloor(pj, -3, 14, -3, 9, 1, 0.04), BW = 7.2, BD = 3, BH = 2.5, LIFT = 1.5, i, j;
    var A = pj(0, 0, 0), B = pj(BW, 0, 0), C = pj(BW, BD, 0), D = pj(0, BD, 0), A2 = pj(0, 0, BH), B2 = pj(BW, 0, BH), C2 = pj(BW, BD, BH), D2 = pj(0, BD, BH);
    o += lp(A, B, 0.16, { dash: "3 4" }) + lp(A, D, 0.16, { dash: "3 4" }) + lp(A, A2, 0.16, { dash: "3 4" });
    var items = [], hotAt = Math.floor(r() * 5);
    for (i = 0; i < 3; i++) for (j = 0; j < 2; j++) { items.push({ x: 0.3 + i * 2.32, y: 0.3 + j * 1.3, z: 0 }); if ((i + j + Math.floor(r() * 2)) % 2 === 0) items.push({ x: 0.3 + i * 2.32, y: 0.3 + j * 1.3, z: 1.08 }); }
    items.sort(function (a, b) { return (a.x + a.y) - (b.x + b.y) || a.z - b.z; });
    items.forEach(function (b, k) { o += isoBox(pj, b.x, b.y, b.z, 2.05, 1.05, 1.0, k === hotAt + 3); });
    [[B, C], [C, D], [B, B2], [C, C2], [D, D2], [A2, B2], [B2, C2], [C2, D2], [D2, A2]].forEach(function (e) { o += lp(e[0], e[1], 0.3); });
    var L = [pj(0, 0, BH + LIFT), pj(BW, 0, BH + LIFT), pj(BW, BD, BH + LIFT), pj(0, BD, BH + LIFT)];
    [A2, B2, C2, D2].forEach(function (p, k) { o += lp(p, L[k], 0.2, { dash: "2 4" }); });
    o += pg(L, mix(INK, 6), 0.3);
    for (i = 1; i < 36; i++) o += lp(pj(i * BW / 36, 0, BH + LIFT), pj(i * BW / 36, BD, BH + LIFT), 0.07);
    var m1 = pj(0, BD + 0.7, 0), m2 = pj(BW, BD + 0.7, 0);
    o += lp(m1, m2, 0.22) + lp(pj(0, BD + 0.5, 0), pj(0, BD + 0.9, 0), 0.22) + lp(pj(BW, BD + 0.5, 0), pj(BW, BD + 0.9, 0), 0.22);
    return o;
  }
  // ---- a container ship ----
  function ship() {
    var o = "", wl = 470, x0 = 560, x1 = 1250, deck = 402, k, b;
    for (k = 0; k < 8; k++) { var y = wl + 10 + k * 13; o += ln(x0 - 260, y, W + 40, y, (0.13 - k * 0.013).toFixed(3), { dash: (3 + k * 3) + " " + (5 + k * 4) }); }
    o += pa("M" + (x0 + 8) + " " + deck + " L" + (x1 - 80) + " " + deck + " Q" + (x1 - 16) + " " + (deck - 3) + " " + (x1 + 14) + " " + (deck - 22) + " L" + (x1 - 34) + " " + (wl + 4) + " L" + (x0 + 44) + " " + (wl + 4) + " Q" + (x0 + 14) + " " + (wl - 10) + " " + (x0 + 8) + " " + deck + " Z", 0.3, { fill: mix(INK, 6) });
    o += ln(x0 + 14, deck + 22, x1 - 30, deck + 22, 0.1) + ln(x0 + 26, deck + 44, x1 - 44, deck + 44, 0.1) + ln(x0 + 40, wl - 6, x1 - 40, wl - 6, 0.18, { dash: "1 3" });
    o += rc(x0 + 40, deck - 168, 64, 168, mix(INK, 6), 0.28, { rx: 1 });
    for (k = 0; k < 9; k++) o += rc(x0 + 46 + (k % 3) * 20, deck - 160 + Math.floor(k / 3) * 12, 14, 5, mix(INK, 14), 0.16, { rx: 0.5 });
    o += ln(x0 + 34, deck - 168, x0 + 110, deck - 168, 0.3) + ln(x0 + 72, deck - 168, x0 + 72, deck - 214, 0.24) + ln(x0 + 60, deck - 196, x0 + 84, deck - 196, 0.2);
    var hotBay = 4 + Math.floor(r() * 6), bay = 0, hx = 0, hy = 0;
    for (b = x0 + 124; b < x1 - 118; b += 49) {
      var mid = 1 - Math.abs((b - (x0 + 124)) / (x1 - x0 - 240) - 0.5) * 1.4, tiers = Math.max(3, Math.round(4 + mid * 4 + r() * 2 - 1));
      for (k = 0; k < tiers; k++) { var hot = bay === hotBay && k === tiers - 1; o += ctr(b, deck - (k + 1) * 17, 46, 16, hot); if (hot) { hx = b; hy = deck - (k + 1) * 17; } }
      o += ln(b + 47.5, deck, b + 47.5, deck - 36, 0.12) + ln(b + 47.5, deck - 36, b + 46, deck - 2, 0.06);
      bay++;
    }
    if (hx) o += ln(hx + 23, hy, hx + 23, hy - 22, 0.3) + tx(hx + 27, hy - 14, code(), 0.42, { size: 8.5 });
    return o;
  }
  // ---- a rail yard from above ----
  function rails() {
    var o = "", ys = [70, 138, 206, 300, 368, 436, 530], x0 = 500, k;
    ys.forEach(function (y) {
      for (k = x0; k < W + 20; k += 10) o += ln(k, y - 9, k, y + 9, 0.07);
      o += ln(x0, y - 4, W + 20, y - 4, 0.2) + ln(x0, y + 4, W + 20, y + 4, 0.2);
    });
    [[0, 1, 620], [2, 3, 760], [3, 4, 980], [5, 6, 700], [4, 5, 1080]].forEach(function (s) {
      var a = ys[s[0]], b = ys[s[1]], x = s[2] + Math.floor(r() * 60), d = "M" + x + " " + a + " C" + (x + 120) + " " + a + " " + (x + 120) + " " + b + " " + (x + 240) + " " + b;
      o += pa(d, 0.2, { w: 9 }) + pa(d, 1, { w: 7, col: "var(--bg)" });
    });
    var hotSet = false;
    ys.forEach(function (y, i) {
      var x = x0 + 60 + Math.floor(r() * 260), n = 3 + Math.floor(r() * 5);
      for (k = 0; k < n && x < W + 40; k++) { var w = r() < 0.4 ? 44 : 92, hot = !hotSet && i === 3 && k === 1; if (hot) hotSet = true; o += ctrTop(x, y - 10, w, 20, hot); if (hot) o += tx(x, y - 16, code(), 0.42, { size: 8.5 }); x += w + 7; }
    });
    for (k = 0; k < 5; k++) { var sx = x0 + 120 + k * 150 + Math.floor(r() * 60), sy = ys[Math.floor(r() * ys.length)] + 17; o += ci(sx, sy, 3.5, 0.26) + ci(sx, sy, 1.2, 0.4, { fill: INK }); }
    return o;
  }
  // ---- share: a sea chart, with the link's route ----
  function chart() {
    var o = "", x, y, k, L;
    for (x = 540; x <= W; x += 90) o += ln(x, 0, x, H, 0.055);
    for (y = 30; y <= H; y += 90) o += ln(520, y, W, y, 0.055);
    for (x = 540; x <= W; x += 9) o += ln(x, 0, x, (x - 540) % 45 === 0 ? 9 : 4, 0.18);
    [[960 + r() * 80, 470 + r() * 40, 90], [1180, 110, 70], [640, 600, 80]].forEach(function (b) {
      var hs = [r() * 0.18, r() * 0.12, r() * 0.08], ps = [r() * 6, r() * 6, r() * 6];
      for (L = 0; L < 7; L++) {
        var R = b[2] * (1 + L * 0.34), d = "";
        for (k = 0; k <= 96; k++) { var t = k / 96 * Math.PI * 2, rr = R * (1 + hs[0] * Math.sin(2 * t + ps[0]) + hs[1] * Math.sin(3 * t + ps[1]) + hs[2] * Math.sin(5 * t + ps[2])); d += (k ? " L" : "M") + f(b[0] + Math.cos(t) * rr * 1.25) + " " + f(b[1] + Math.sin(t) * rr); }
        o += pa(d + " Z", L === 0 ? 0.3 : (0.17 - L * 0.018).toFixed(3), L === 0 ? { fill: mix(INK, 7) } : (L % 3 === 2 ? { dash: "2 4" } : {}));
      }
    });
    for (k = 0; k < 34; k++) o += tx(560 + r() * 620, 20 + r() * 560, String(3 + Math.floor(r() * 40)), 0.2, { size: 8, ls: 0 });
    var ports = [[600 + r() * 40, 170 + r() * 60], [880 + r() * 40, 300 + r() * 30], [1110, 250 + r() * 60], [820, 90 + r() * 30]];
    function route(a, b, bend, op, o2) { var mx = (a[0] + b[0]) / 2 + (b[1] - a[1]) * bend, my = (a[1] + b[1]) / 2 - (b[0] - a[0]) * bend; return pa("M" + f(a[0]) + " " + f(a[1]) + " Q" + f(mx) + " " + f(my) + " " + f(b[0]) + " " + f(b[1]), op, o2); }
    o += route(ports[1], ports[3], 0.25, 0.26, { dash: "1 5", round: true, w: 1.4 }) + route(ports[1], ports[2], -0.2, 0.26, { dash: "1 5", round: true, w: 1.4 });
    o += route(ports[0], ports[1], 0.22, 0.85, { acc: true, dash: "6 5", w: 1.4 });
    ports.forEach(function (p, i) { o += ci(p[0], p[1], 7, i < 2 ? 0.7 : 0.3, { acc: i < 2 }) + ci(p[0], p[1], 2.5, 1, { fill: i < 2 ? ACC : INK, acc: i < 2 }); });
    var cx = 1050, cy = 150, i;
    o += ci(cx, cy, 82, 0.2) + ci(cx, cy, 72, 0.16) + ci(cx, cy, 30, 0.12, { dash: "1 3" });
    for (i = 0; i < 72; i++) o += lp(pol(cx, cy, 72, i * 5), pol(cx, cy, i % 9 === 0 ? 82 : i % 3 === 0 ? 78 : 75, i * 5), 0.22);
    for (i = 0; i < 8; i++) {
      var len = i % 2 ? 42 : 66, a = i * 45, tip = pol(cx, cy, len, a), lft = pol(cx, cy, 8, a - 45), rgt = pol(cx, cy, 8, a + 45);
      o += pg([[cx, cy], tip, lft], i === 0 ? mix(ACC, 70) : mix(INK, i % 2 ? 6 : 12), i === 0 ? 0.8 : 0.26, { acc: i === 0 }) + pg([[cx, cy], tip, rgt], "var(--bg)", i === 0 ? 0.8 : 0.26, { acc: i === 0 });
    }
    o += tx(cx, cy - 90, "N", 0.5, { anchor: "middle", size: 10, ls: 0 });
    return o;
  }
  // ---- benchmarks: a stopwatch dial with the measured medians (docker run, ms) ----
  function gauge() {
    var o = "", cx = 1050, cy = 320, R = 236, x, y, i;
    for (x = 520; x <= W; x += 16) o += ln(x, 0, x, H, (x - 520) % 80 === 0 ? 0.075 : 0.032);
    for (y = 0; y <= H; y += 16) o += ln(520, y, W, y, y % 80 === 0 ? 0.075 : 0.032);
    o += ci(cx, cy, R + 26, 0.1, { dash: "1 4" }) + ci(cx, cy, R, 0.28, { fill: mix(INK, 3) }) + ci(cx, cy, R - 12, 0.14) + ci(cx, cy, R - 70, 0.1, { dash: "2 5" });
    var A0 = -135, SW = 270, MAX = 300;
    function ang(ms) { return A0 + SW * ms / MAX; }
    for (i = 0; i <= 150; i++) { var a = A0 + SW * i / 150, maj = i % 15 === 0, mid = i % 5 === 0; o += lp(pol(cx, cy, R - 12, a), pol(cx, cy, R - 12 - (maj ? 18 : mid ? 10 : 5), a), maj ? 0.4 : 0.18); if (maj) { var p = pol(cx, cy, R - 48, a); o += tx(p[0], p[1] + 3, String(i * 2), 0.36, { anchor: "middle", size: 9, ls: 0 }); } }
    var k0 = pol(cx, cy, R - 12, A0), k1 = pol(cx, cy, R - 12, ang(22));
    o += pa("M" + f(k0[0]) + " " + f(k0[1]) + " A" + (R - 12) + " " + (R - 12) + " 0 0 1 " + f(k1[0]) + " " + f(k1[1]), 0.9, { acc: true, w: 3 });
    [152, 178, 279].forEach(function (ms) { o += lp(pol(cx, cy, R - 4, ang(ms)), pol(cx, cy, R + 10, ang(ms)), 0.32, { w: 1.5 }); });
    var tip = pol(cx, cy, R - 30, ang(22)), tail = pol(cx, cy, 34, ang(22) + 180);
    o += lp(tail, tip, 0.95, { acc: true, w: 2 }) + ci(cx, cy, 13, 0.9, { acc: true, fill: "var(--bg)" }) + ci(cx, cy, 4, 1, { acc: true, fill: ACC });
    o += tx(cx, cy + 70, "MS", 0.36, { anchor: "middle", size: 10 });
    o += rc(cx - 22, cy - R - 38, 44, 18, mix(INK, 6), 0.26, { rx: 2 }) + rc(cx - 8, cy - R - 20, 16, 20, mix(INK, 6), 0.22, { rx: 0 });
    return o;
  }
  // ---- releases: a container train crossing a viaduct ----
  function viaduct() {
    var o = "", dk = 372, x, k, p;
    for (x = 540; x <= W; x += 12) o += ln(x, 96, x, x % 120 === 0 ? 108 : 101, x % 120 === 0 ? 0.3 : 0.14);
    o += ln(520, 96, W, 96, 0.16);
    for (x = 540; x <= W; x += 120) o += pg([[x, 114], [x + 4, 118], [x, 122], [x - 4, 118]], mix(INK, 12), 0.3);
    for (p = 480; p < W + 130; p += 124) {
      o += pa("M" + (p + 12) + " " + H + " L" + (p + 12) + " " + (dk + 84) + " A50 50 0 0 1 " + (p + 112) + " " + (dk + 84) + " L" + (p + 112) + " " + H, 0.22);
      o += rc(p - 12, dk + 20, 24, H - dk, mix(INK, 5), 0.24, { rx: 0 });
      for (k = dk + 34; k < H; k += 14) o += ln(p - 12, k, p + 12, k, 0.08);
    }
    o += rc(470, dk, W + 40 - 470, 20, mix(INK, 7), 0.28, { rx: 0 });
    for (x = 474; x < W + 20; x += 12) o += ln(x, dk - 1, x, dk - 9, 0.12);
    o += ln(470, dk - 9, W + 20, dk - 9, 0.16);
    x = 520 + Math.floor(r() * 40);
    var hotAt = 3 + Math.floor(r() * 3), n = 0;
    while (x < W + 60) {
      o += rc(x, dk - 22, 104, 7, mix(INK, 10), 0.3, { rx: 0.5 }) + ci(x + 14, dk - 13, 3.5, 0.3) + ci(x + 24, dk - 13, 3.5, 0.3) + ci(x + 80, dk - 13, 3.5, 0.3) + ci(x + 90, dk - 13, 3.5, 0.3);
      var hot = n === hotAt;
      if (r() < 0.5) { o += ctr(x + 4, dk - 50, 96, 27, hot); if (r() < 0.45) o += ctr(x + 4, dk - 78, 96, 27, false); }
      else { o += ctr(x + 4, dk - 50, 46, 27, hot) + ctr(x + 54, dk - 50, 46, 27, false); }
      if (hot) o += ln(x + 30, dk - 50, x + 30, dk - 120, 0.3) + tx(x + 34, dk - 112, code(), 0.42, { size: 8.5 });
      x += 110; n++;
    }
    for (k = 0; k < 4; k++) o += ln(500, 560 + k * 12, W, 560 + k * 12, 0.07, { dash: (6 + k * 4) + " " + (8 + k * 5) });
    return o;
  }
  // ---- download: a quay crane lowering one container ----
  function crane() {
    var o = "", q = 500, k, x;
    for (x = 760; x < W + 20; x += 12) o += ln(x, q + 2, x - 12, q + 14, 0.08);
    o += ln(760, q, W + 20, q, 0.3) + ln(760, q + 14, W + 20, q + 14, 0.14);
    for (k = 0; k < 7; k++) o += ln(380, q + 20 + k * 13, 760, q + 20 + k * 13, (0.12 - k * 0.012).toFixed(3), { dash: (4 + k * 3) + " " + (6 + k * 4) });
    o += pa("M470 " + (q - 70) + " L742 " + (q - 70) + " L730 " + (q + 12) + " L490 " + (q + 12) + " Z", 0.28, { fill: mix(INK, 6) });
    for (k = 0; k < 5; k++) { var t = 1 + Math.floor(r() * 3); for (var j = 0; j < t; j++) o += ctr(500 + k * 48, q - 70 - (j + 1) * 17, 46, 16, false); }
    var Lx = 850, Rx = 1010, top = 214;
    o += ln(Lx, q, Lx + 10, top, 0.32, { w: 1.5 }) + ln(Rx, q, Rx - 10, top, 0.32, { w: 1.5 }) + ln(Lx + 4, 300, Rx - 4, 300, 0.28);
    o += ln(Lx + 5, 300, Rx - 8, top + 16, 0.14) + ln(Rx - 5, 300, Lx + 8, top + 16, 0.14) + ln(Lx + 2, q - 40, Rx - 2, q - 40, 0.2);
    o += ln(Lx + 3, 300, Rx - 3, q - 40, 0.1) + ln(Rx - 3, 300, Lx + 3, q - 40, 0.1);
    [Lx - 8, Lx + 8, Rx - 8, Rx + 8].forEach(function (w) { o += ci(w, q - 4, 3.5, 0.3); });
    var b0 = 600, b1 = W + 30;
    o += ln(b0, top, b1, top, 0.32) + ln(b0, top + 16, b1, top + 16, 0.32);
    for (x = b0, k = 0; x < b1; x += 16, k++) o += ln(x, k % 2 ? top : top + 16, x + 16, k % 2 ? top + 16 : top, 0.13);
    var ax = 930, ay = 92;
    o += ln(Lx + 10, top, ax, ay, 0.28) + ln(Rx - 10, top, ax, ay, 0.28) + ln(ax, ay, b0 + 8, top, 0.2) + ln(ax, ay, b0 + 160, top, 0.14) + ln(ax, ay, b1 - 40, top, 0.2) + ln(ax, ay, b1 - 160, top, 0.14);
    o += ci(ax, ay - 6, 3, 0.9, { acc: true, fill: ACC }) + rc(1110, top - 30, 96, 30, mix(INK, 7), 0.28, { rx: 1 });
    var tx0 = 700 + Math.floor(r() * 30), sy = 368;
    o += rc(tx0, top + 16, 44, 10, mix(INK, 10), 0.3, { rx: 1 });
    [6, 16, 28, 38].forEach(function (d) { o += ln(tx0 + d, top + 26, tx0 + d + (d < 22 ? -6 : 6), sy - 10, 0.26); });
    o += rc(tx0 - 14, sy - 10, 72, 6, mix(INK, 12), 0.3, { rx: 0.5 }) + ctr(tx0 - 32, sy - 4, 108, 26, true) + tx(tx0 + 84, sy + 12, code(), 0.42, { size: 8.5 });
    o += ln(tx0 + 22, sy + 26, tx0 + 22, q - 90, 0.18, { dash: "2 4" });
    return o;
  }
  // ---- Kubernetes pages: a ship's wheel ----
  function helm() {
    var o = "", cx = 1030, cy = 300, i;
    o += ci(cx, cy, 282, 0.08) + ci(cx, cy, 262, 0.1, { dash: "1 4" });
    for (i = 0; i < 120; i++) o += lp(pol(cx, cy, 262, i * 3), pol(cx, cy, i % 10 === 0 ? 276 : 268, i * 3), i % 10 === 0 ? 0.24 : 0.1);
    var rot = r() * 22;
    for (i = 0; i < 8; i++) {
      var a = rot + i * 45, hot = i === 0;
      var s1 = pol(cx, cy, 44, a - 4), s2 = pol(cx, cy, 44, a + 4), e1 = pol(cx, cy, 152, a - 1.6), e2 = pol(cx, cy, 152, a + 1.6);
      o += pg([s1, e1, e2, s2], mix(INK, 7), 0.26);
      var h1 = pol(cx, cy, 172, a - 1.4), h2 = pol(cx, cy, 172, a + 1.4), k1 = pol(cx, cy, 196, a - 2.2), k2 = pol(cx, cy, 196, a + 2.2), n1 = pol(cx, cy, 212, a - 0.9), n2 = pol(cx, cy, 212, a + 0.9), kn = pol(cx, cy, 222, a);
      o += pg([h1, k1, n1, n2, k2, h2], hot ? mix(ACC, 65) : mix(INK, 7), hot ? 0.9 : 0.26, { acc: hot }) + ci(kn[0], kn[1], 9, hot ? 0.9 : 0.26, { acc: hot, fill: hot ? mix(ACC, 65) : mix(INK, 7) });
    }
    o += ci(cx, cy, 172, 0.3) + ci(cx, cy, 152, 0.3);
    for (i = 0; i < 90; i++) o += lp(pol(cx, cy, 154, i * 4), pol(cx, cy, 170, i * 4), 0.07);
    o += ci(cx, cy, 44, 0.3, { fill: mix(INK, 6) }) + ci(cx, cy, 28, 0.22) + ci(cx, cy, 10, 0.3, { fill: mix(INK, 14) });
    for (i = 0; i < 8; i++) { var b = pol(cx, cy, 36, rot + 22.5 + i * 45); o += ci(b[0], b[1], 2.2, 0.3, { fill: mix(INK, 20) }); }
    return o;
  }

  // ---- the three platform pages: that system's own desktop, with Kiri's containers on it ----
  function ov(cx, cy, rx, ry, op, o) { o = o || {}; return '<ellipse cx="' + f(cx) + '" cy="' + f(cy) + '" rx="' + f(rx) + '" ry="' + f(ry) + '" style="fill:' + (o.fill || "none") + '"' + st(o, op) + "/>"; }
  // Kiri's mark, small: the block, its two eyes, the speed lines behind it
  function mark(x, y, s, op) {
    var o = rc(x + s * 0.42, y, s, s * 0.94, mix(INK, 10), op, { rx: s * 0.26 });
    o += ci(x + s * 0.92, y + s * 0.4, s * 0.07, op, { fill: INK }) + ci(x + s * 1.16, y + s * 0.4, s * 0.07, op, { fill: INK });
    [0.22, 0.48, 0.74].forEach(function (t, i) { o += ln(x + (i === 1 ? 0 : s * 0.12), y + s * t, x + s * 0.3, y + s * t, op, { round: true }); });
    return o;
  }
  // a block of containers, side on, rows of them on a floor line; one is the yellow one
  function block(x, y, cols, rows, cw, ch, gap) {
    var o = "", hotC = Math.floor(r() * cols), i, j, hx = 0, hy = 0;
    for (i = 0; i < cols; i++) {
      var n = i === hotC ? rows : Math.max(1, rows - Math.floor(r() * 3));
      for (j = 0; j < n; j++) {
        var hot = i === hotC && j === n - 1, cx = x + i * (cw + gap), cy = y - (j + 1) * (ch + 1);
        o += ctr(cx, cy, cw, ch, hot);
        if (hot) { hx = cx; hy = cy; }
      }
    }
    return { svg: o, hx: hx, hy: hy };
  }
  // ---- mac: a Mac desktop. The menu bar with Kiri in it, a window holding the one small VM, the Dock ----
  function macdesk() {
    var o = "", k, x0 = 560, mb = 50;
    o += ln(x0, mb + 24, W + 20, mb + 24, 0.2);
    ["Kiri", "File", "Edit", "View", "Window", "Help"].forEach(function (t, i) { o += tx(742 + i * 46, mb + 16, t, i ? 0.24 : 0.4, { size: 9, ls: 0.3 }); });
    // the right of the menu bar: Kiri, Wi-Fi, battery, the clock
    var sx = 1034;
    o += mark(sx, mb + 6, 12, 0.42);
    [9, 6, 3].forEach(function (rad) { o += pa("M" + f(sx + 42 - rad) + " " + f(mb + 17 - rad * 0.55) + " A" + f(rad * 1.3) + " " + f(rad * 1.3) + " 0 0 1 " + f(sx + 42 + rad) + " " + f(mb + 17 - rad * 0.55), 0.3, { round: true }); });
    o += rc(sx + 62, mb + 8, 21, 10, "none", 0.3, { rx: 2.5 }) + rc(sx + 64, mb + 10, 13, 6, mix(INK, 30), 0, { rx: 1 }) + ln(sx + 85, mb + 11, sx + 85, mb + 15, 0.3, { round: true });
    o += tx(sx + 96, mb + 16, "Fri 14:02", 0.34, { size: 9, ls: 0.3 });
    // the window: traffic lights, a sidebar, and the VM with its containers
    var wx = 716, wy = 110, ww = 356, wh = 232;
    o += rc(wx, wy, ww, wh, mix(INK, 4), 0.3, { rx: 12 }) + ln(wx, wy + 30, wx + ww, wy + 30, 0.14);
    for (k = 0; k < 3; k++) o += ci(wx + 18 + k * 16, wy + 15, 4.8, 0.36, { fill: mix(INK, 14) });
    o += tx(wx + ww / 2 - 20, wy + 19, "Kiri", 0.36, { anchor: "middle", size: 9, ls: 0.3 }) + ln(wx + 84, wy + 30, wx + 84, wy + wh, 0.12);
    for (k = 0; k < 5; k++) o += rc(wx + 13, wy + 46 + k * 21, 9, 9, mix(INK, 12), 0.2, { rx: 2.5 }) + ln(wx + 29, wy + 50.5 + k * 21, wx + 54 + (k * 13) % 18, wy + 50.5 + k * 21, k ? 0.16 : 0.34, { w: 2, round: true });
    var vx = wx + 100, vy = wy + 46, vw = ww - 116, vh = wh - 78;
    o += rc(vx, vy, vw, vh, "none", 0.26, { rx: 7, dash: "3 4" }) + ln(vx + 10, vy + vh - 12, vx + vw - 10, vy + vh - 12, 0.2);
    var b = block(vx + 14, vy + vh - 12, 3, 5, 66, 20, 6);
    o += b.svg + ln(b.hx + 33, b.hy, b.hx + 33, b.hy - 14, 0.3) + tx(b.hx + 37, b.hy - 6, code(), 0.42, { size: 8 });
    o += tx(vx + vw / 2, vy + vh + 19, "ONE SMALL LINUX VM", 0.38, { anchor: "middle", size: 8.5 });
    // Kiri's menu, open under its mark
    var px = sx - 22, py = mb + 34;
    o += rc(px, py, 170, 112, mix(INK, 6), 0.3, { rx: 9 }) + tx(px + 14, py + 20, "3 RUNNING", 0.4, { size: 8 }) + ln(px + 10, py + 30, px + 160, py + 30, 0.12);
    for (k = 0; k < 3; k++) o += ci(px + 18, py + 46 + k * 21, 3, 0.4, { fill: k ? mix(INK, 30) : INK }) + ln(px + 30, py + 46 + k * 21, px + 82 + (k * 23) % 40, py + 46 + k * 21, 0.24, { w: 2, round: true }) + ln(px + 134, py + 46 + k * 21, px + 154, py + 46 + k * 21, 0.12, { w: 2, round: true });
    // the Dock
    var dn = 8, dx = 760, dy = 362;
    o += rc(dx, dy, dn * 40 + 34, 50, mix(INK, 5), 0.28, { rx: 15 });
    for (k = 0; k < dn; k++) {
      var ix = dx + 11 + k * 40 + (k > 5 ? 12 : 0);
      o += rc(ix, dy + 8, 32, 32, mix(INK, k === 2 ? 3 : 9), 0.26, { rx: 8 });
      if (k === 2) o += mark(ix + 4.5, dy + 15.5, 14, 0.5);
      if (k === 0 || k === 2 || k === 4) o += ci(ix + 16, dy + 45, 1.5, 0.45, { fill: INK });
    }
    o += ln(dx + 11 + 6 * 40 + 4, dy + 11, dx + 11 + 6 * 40 + 4, dy + 39, 0.16);
    return o;
  }
  // ---- windows: a Windows desktop. Four panes on the wall, a window with WSL2 and its containers, PowerShell, the taskbar ----
  function windesk() {
    var o = "", k, x0 = 560, tb = 372;
    // the four panes, seen at an angle
    var q = function (u, v) { return [952 + u * 250, 50 + v * 216 + (1 - u) * (v - 0.5) * -50]; };
    [[0, 0], [0.52, 0], [0, 0.52], [0.52, 0.52]].forEach(function (c) { o += pg([q(c[0], c[1]), q(c[0] + 0.48, c[1]), q(c[0] + 0.48, c[1] + 0.48), q(c[0], c[1] + 0.48)], mix(INK, 3), 0.18); });
    function chrome(x, y, w, title) {
      var s = ln(x, y + 28, x + w, y + 28, 0.14) + tx(x + 14, y + 18, title, 0.36, { size: 9, ls: 0.3 }), cx = x + w - 76;
      s += ln(cx, y + 15, cx + 9, y + 15, 0.36) + rc(cx + 26, y + 10.5, 9, 9, "none", 0.36, { rx: 0.5 }) + ln(cx + 52, y + 10.5, cx + 61, y + 19.5, 0.36) + ln(cx + 61, y + 10.5, cx + 52, y + 19.5, 0.36);
      return s;
    }
    // Kiri's window, with the engine inside WSL2
    var wx = 690, wy = 78, ww = 372, wh = 222;
    o += rc(wx, wy, ww, wh, mix(INK, 4), 0.3, { rx: 6 }) + chrome(wx, wy, ww, "Kiri");
    var vx = wx + 20, vy = wy + 58, vw = ww - 40, vh = wh - 76;
    o += rc(vx, vy, vw, vh, "none", 0.26, { rx: 2, dash: "3 4" }) + tx(vx + 2, vy - 8, "WSL2", 0.4, { size: 8.5 }) + ln(vx + 10, vy + vh - 12, vx + vw - 10, vy + vh - 12, 0.2);
    var b = block(vx + 14, vy + vh - 12, 3, 5, 68, 20, 6);
    o += b.svg + ln(b.hx + 34, b.hy, b.hx + 34, b.hy - 14, 0.3) + tx(b.hx + 38, b.hy - 6, code(), 0.42, { size: 8 });
    // PowerShell, in front
    var fx = 906, fy = 224, fw = 282, fh = 124;
    o += rc(fx, fy, fw, fh, mix(INK, 7), 0.3, { rx: 6 }) + chrome(fx, fy, fw, "Windows PowerShell");
    ["PS C:\\> docker run --rm hello-world", "Hello from Docker!", "PS C:\\> docker compose up -d", "PS C:\\> _"].forEach(function (t, i) { o += tx(fx + 14, fy + 48 + i * 19, t, i === 1 ? 0.26 : 0.4, { size: 8.5, ls: 0.2 }); });
    // the taskbar: Start, search, the pinned apps, the clock
    o += ln(x0, tb, W + 20, tb, 0.2);
    var cx = 790, cy = tb + 11;
    [[0, 0], [10, 0], [0, 10], [10, 10]].forEach(function (d) { o += rc(cx + d[0], cy + d[1], 8.5, 8.5, mix(INK, 16), 0.38, { rx: 1 }); });
    o += rc(cx + 34, cy - 1, 84, 21, "none", 0.24, { rx: 10.5 }) + ci(cx + 47, cy + 9, 3.6, 0.3) + ln(cx + 49.6, cy + 11.8, cx + 52.4, cy + 14.6, 0.3, { round: true });
    for (k = 0; k < 5; k++) {
      var ix = cx + 132 + k * 32;
      o += rc(ix, cy - 2, 23, 23, mix(INK, k === 1 ? 3 : 9), 0.26, { rx: 4.5 });
      if (k === 1) o += mark(ix + 3.5, cy + 4, 10.5, 0.5);
      if (k < 3) o += ln(ix + (k === 1 ? 5 : 9), cy + 26, ix + (k === 1 ? 18 : 14), cy + 26, k === 1 ? 0.55 : 0.3, { w: 2, round: true });
    }
    o += pa("M1092 " + (cy + 12) + " l5 -5 l5 5", 0.3, { round: true }) + tx(1180, cy + 6, "14:02", 0.36, { size: 8.5, ls: 0.3, anchor: "end" }) + tx(1180, cy + 19, "06/12/2026", 0.26, { size: 8.5, ls: 0.3, anchor: "end" });
    return o;
  }
  // ---- linux: a Linux desktop. Tiled terminals under a status bar, containers straight on the kernel, and the penguin ----
  function linuxdesk() {
    var o = "", k, x0 = 560, bar = 66;
    o += ln(x0, bar + 22, W + 20, bar + 22, 0.2);
    for (k = 0; k < 4; k++) o += rc(700 + k * 22, bar + 5, 16, 13, k === 1 ? mix(INK, 22) : "none", k === 1 ? 0.4 : 0.2, { rx: 1.5 }) + tx(708 + k * 22, bar + 15, String(k + 1), k === 1 ? 0.5 : 0.28, { size: 8, ls: 0, anchor: "middle" });
    o += tx(1182, bar + 15, "kiri.service active   load 0.42   14:02", 0.34, { size: 8.5, ls: 0.3, anchor: "end" });
    // the left tile: a terminal
    var ax = 690, ay = 98, aw = 246, ah = 274;
    o += rc(ax, ay, aw, ah, mix(INK, 4), 0.3, { rx: 2 });
    ["$ systemctl status kiri", "  kiri.service - Kiri", "  Loaded: enabled", "  Active: active (running)", "", "$ kiri run --rm hello-world", "Hello from Docker!", "", "$ docker compose up -d", " Container web  Started", " Container db   Started", "", "$ _"].forEach(function (t, i) {
      if (t) o += tx(ax + 14, ay + 24 + i * 19.6, t, t.charAt(0) === "$" ? 0.42 : 0.26, { size: 8.5, ls: 0.2 });
    });
    o += ci(ax + 17, ay + 40.6, 2.6, 0.5, { fill: INK });
    // top right: containers standing straight on the kernel, no VM between
    var kx = 946, ky = 98, kw = 240, kh = 128;
    o += rc(kx, ky, kw, kh, mix(INK, 4), 0.3, { rx: 2 });
    o += rc(kx + 12, ky + kh - 28, kw - 24, 17, mix(INK, 10), 0.3, { rx: 1 }) + tx(kx + kw / 2, ky + kh - 16.5, "YOUR KERNEL", 0.42, { size: 8, anchor: "middle" });
    var b = block(kx + 16, ky + kh - 29, 3, 3, 65, 19, 6);
    o += b.svg + tx(b.hx + 2, b.hy - 6, code(), 0.42, { size: 8 });
    // bottom right: the meters
    var hx = 946, hy = 236, hw = 240, hh = 136;
    o += rc(hx, hy, hw, hh, mix(INK, 4), 0.3, { rx: 2 });
    [0.34, 0.12, 0.58, 0.08, 0.22].forEach(function (v, i) {
      var yy = hy + 24 + i * 19;
      o += tx(hx + 14, yy + 3, i < 4 ? String(i) : "Mem", 0.34, { size: 8, ls: 0 }) + rc(hx + 38, yy - 5, 86, 9, "none", 0.22, { rx: 0.5 });
      for (var g = 0; g < Math.round(v * 20); g++) o += ln(hx + 41 + g * 4, yy - 2.5, hx + 41 + g * 4, yy + 1.5, 0.4);
    });
    // the penguin, in front of the meters. Its beak and feet are the yellow in this one.
    var p = "";
    p += ov(-24, 84, 25, 9, 0.9, { acc: true, fill: mix(ACC, 62) }) + ov(24, 84, 25, 9, 0.9, { acc: true, fill: mix(ACC, 62) });
    p += pa("M-44 -6 C-76 16 -76 54 -56 64 C-50 40 -46 22 -40 10 Z", 0.34, { fill: mix(INK, 14) }) + pa("M44 -6 C76 16 76 54 56 64 C50 40 46 22 40 10 Z", 0.34, { fill: mix(INK, 14) });
    p += ov(0, 22, 54, 66, 0.36, { fill: mix(INK, 13) }) + ov(0, 34, 37, 50, 0.24, { fill: mix(INK, 2) }) + ov(0, -50, 36, 40, 0.36, { fill: mix(INK, 13) });
    p += ov(-12, -58, 8.5, 11.5, 0.3, { fill: mix(INK, 2) }) + ov(12, -58, 8.5, 11.5, 0.3, { fill: mix(INK, 2) }) + ci(-9.5, -56, 2.8, 0.6, { fill: INK }) + ci(9.5, -56, 2.8, 0.6, { fill: INK });
    p += pa("M-15 -41 Q0 -52 15 -41 Q0 -26 -15 -41 Z", 0.9, { acc: true, fill: mix(ACC, 68) }) + ln(-12, -40.5, 12, -40.5, 0.3, { col: "#1A1400" });
    o += '<g transform="translate(1122 300) scale(0.8)">' + p + "</g>";
    return o;
  }

  // ---- experimental (Kiri Linux): one node drawn open. Workloads on top, kiri-init and its API, two system copies, the kernel, and the penguin ----
  function kirilinux() {
    var o = "", nx = 660, ny = 104, nw = 420, nh = 372, i;
    o += ln(560, 82, W + 20, 82, 0.2);
    o += tx(1182, 74, "kiri-init   api: mTLS   ssh: off", 0.34, { size: 8.5, ls: 0.3, anchor: "end" });
    // the node
    o += rc(nx, ny, nw, nh, mix(INK, 4), 0.32, { rx: 3 });
    o += tx(nx + 16, ny + 22, "NODE  EDGE-01", 0.42, { size: 8.5 });
    o += rc(nx + nw - 92, ny + 11, 78, 16, "none", 0.28, { rx: 2 }) + tx(nx + nw - 53, ny + 22.5, "IMAGE-BASED", 0.4, { size: 7.5, anchor: "middle" });
    o += ln(nx, ny + 36, nx + nw, ny + 36, 0.18);
    // workloads, as equals
    var wy = ny + 54, ww = 120, wh = 108, wg = 14, wx = nx + 16;
    o += tx(wx, wy - 4, "WORKLOADS", 0.3, { size: 7.5 });
    for (i = 0; i < 3; i++) o += rc(wx + i * (ww + wg), wy + 4, ww, wh, mix(INK, 3), 0.28, { rx: 2 });
    // a VM: a machine inside the box
    var vx = wx + 22, vy = wy + 22;
    o += rc(vx, vy, 76, 52, mix(INK, 8), 0.36, { rx: 2 }) + rc(vx + 8, vy + 8, 60, 30, "none", 0.26, { rx: 1 });
    for (i = 0; i < 3; i++) o += ln(vx + 14, vy + 15 + i * 8, vx + 14 + [40, 28, 34][i], vy + 15 + i * 8, 0.3);
    o += ln(vx + 26, vy + 52, vx + 50, vy + 52, 0.3) + tx(wx + ww / 2, wy + 100, "DOCKER", 0.42, { size: 8, anchor: "middle" });
    // containers
    var cx0 = wx + ww + wg;
    var b = block(cx0 + 14, wy + 82, 3, 3, 28, 16, 3);
    o += b.svg + tx(cx0 + ww / 2, wy + 100, "CONTAINERS", 0.42, { size: 8, anchor: "middle" });
    // kubernetes: the wheel
    var kx = wx + 2 * (ww + wg) + ww / 2, ky = wy + 46, pts = [], spk = "";
    for (i = 0; i < 7; i++) { var a = -Math.PI / 2 + i * 2 * Math.PI / 7; pts.push(f(kx + 30 * Math.cos(a)) + " " + f(ky + 30 * Math.sin(a))); spk += ln(kx, ky, kx + 20 * Math.cos(a), ky + 20 * Math.sin(a), 0.34); }
    o += pa("M" + pts.join(" L") + " Z", 0.36, { fill: mix(INK, 8) }) + ci(kx, ky, 20, 0.3) + spk + ci(kx, ky, 5, 0.4, { fill: mix(INK, 14) });
    o += tx(kx, wy + 100, "KUBERNETES", 0.42, { size: 8, anchor: "middle" });
    // kiri-init, PID 1, with its API port
    var iy = wy + wh + 22;
    o += rc(wx, iy, nw - 32, 26, mix(ACC, 14), 0.55, { acc: true, rx: 2 });
    o += tx(wx + 12, iy + 16.5, "KIRI-INIT  PID 1", 0.85, { size: 8.5, acc: true }) + tx(wx + nw - 44, iy + 16.5, "API", 0.6, { size: 8, anchor: "end" });
    for (i = 0; i < 3; i++) o += pa("M" + (wx + 8 + i * 134 + 52) + " " + (wy + wh + 4) + " V" + iy, 0.28, { dash: "2 3" });
    // the API goes out to Kiri Deck, over mTLS
    var ax = nx + nw, ay = iy + 13, dx = 1104, dy = 226;
    o += pa("M" + ax + " " + ay + " H" + (ax + 20) + " Q" + (ax + 34) + " " + ay + " " + (ax + 34) + " " + (ay - 14) + " V" + (dy + 52), 0.5, { acc: true, dash: "3 4" });
    o += rc(dx - 22, dy - 6, 96, 64, mix(INK, 6), 0.34, { rx: 3 }) + ln(dx - 22, dy + 8, dx + 74, dy + 8, 0.24);
    for (i = 0; i < 3; i++) o += ci(dx - 14 + i * 6, dy + 1, 1.6, 0.4);
    for (i = 0; i < 3; i++) o += rc(dx - 14, dy + 16 + i * 11, 80, 7, i === 0 ? mix(ACC, 30) : "none", i === 0 ? 0.5 : 0.24, { rx: 1, acc: i === 0 });
    o += tx(dx + 26, dy + 76, "KIRI DECK", 0.4, { size: 7.5, anchor: "middle" });
    // the lock on the wire
    var lx = ax + 34, ly = ay - 44;
    o += rc(lx - 8, ly, 16, 12, mix(INK, 10), 0.5, { rx: 1.5 }) + pa("M" + (lx - 5) + " " + ly + " V" + (ly - 4) + " a5 5 0 0 1 10 0 V" + ly, 0.5);
    // two copies of the system, with the way back
    var sy = iy + 50, sw = (nw - 32 - 14) / 2;
    o += tx(wx, sy - 6, "SYSTEM", 0.3, { size: 7.5 });
    o += rc(wx, sy, sw, 50, mix(INK, 6), 0.34, { rx: 2 }) + tx(wx + 12, sy + 19, "COPY A", 0.46, { size: 8.5 }) + tx(wx + 12, sy + 36, "kept", 0.3, { size: 8, ls: 0.3 });
    var bx = wx + sw + 14;
    o += rc(bx, sy, sw, 50, mix(ACC, 12), 0.7, { acc: true, rx: 2 }) + tx(bx + 12, sy + 19, "COPY B", 0.85, { size: 8.5, acc: true }) + tx(bx + 12, sy + 36, "running", 0.5, { size: 8, ls: 0.3, acc: true });
    // the 90 second check, and the dashed way back to A
    var tcx = bx + sw - 26, tcy = sy + 25;
    o += ci(tcx, tcy, 14, 0.3) + pa("M" + tcx + " " + (tcy - 14) + " A14 14 0 1 1 " + f(tcx - 13.3) + " " + f(tcy - 4.3), 0.85, { acc: true, w: 2 });
    o += tx(tcx, tcy + 3, "90s", 0.6, { size: 7, ls: 0, anchor: "middle" });
    o += pa("M" + (bx + 40) + " " + (sy + 50) + " C" + (bx + 30) + " " + (sy + 82) + " " + (wx + sw - 30) + " " + (sy + 82) + " " + (wx + sw - 40) + " " + (sy + 54), 0.45, { dash: "4 4" });
    o += pa("M" + (wx + sw - 45) + " " + (sy + 60) + " L" + (wx + sw - 40) + " " + (sy + 53) + " L" + (wx + sw - 33) + " " + (sy + 58), 0.45);
    o += tx(wx + sw + 7, sy + 86, "NO ANSWER: BACK TO A", 0.32, { size: 7, anchor: "middle" });
    // the kernel under everything
    var ky2 = ny + nh - 36;
    o += rc(wx, ky2, nw - 32, 20, mix(INK, 10), 0.3, { rx: 1 }) + tx(nx + nw / 2, ky2 + 13.5, "LINUX KERNEL", 0.42, { size: 8, anchor: "middle" });
    // the penguin at the node's foot. Its beak and feet are the yellow.
    var p = "";
    p += ov(-24, 84, 25, 9, 0.9, { acc: true, fill: mix(ACC, 62) }) + ov(24, 84, 25, 9, 0.9, { acc: true, fill: mix(ACC, 62) });
    p += pa("M-44 -6 C-76 16 -76 54 -56 64 C-50 40 -46 22 -40 10 Z", 0.34, { fill: mix(INK, 14) }) + pa("M44 -6 C76 16 76 54 56 64 C50 40 46 22 40 10 Z", 0.34, { fill: mix(INK, 14) });
    p += ov(0, 22, 54, 66, 0.36, { fill: mix(INK, 13) }) + ov(0, 34, 37, 50, 0.24, { fill: mix(INK, 2) }) + ov(0, -50, 36, 40, 0.36, { fill: mix(INK, 13) });
    p += ov(-12, -58, 8.5, 11.5, 0.3, { fill: mix(INK, 2) }) + ov(12, -58, 8.5, 11.5, 0.3, { fill: mix(INK, 2) }) + ci(-9.5, -56, 2.8, 0.6, { fill: INK }) + ci(9.5, -56, 2.8, 0.6, { fill: INK });
    p += pa("M-15 -41 Q0 -52 15 -41 Q0 -26 -15 -41 Z", 0.9, { acc: true, fill: mix(ACC, 68) }) + ln(-12, -40.5, 12, -40.5, 0.3, { col: "#1A1400" });
    o += '<g transform="translate(1124 478) scale(0.62)">' + p + "</g>";
    return '<g transform="translate(-196 -42) scale(1.15)">' + o + "</g>";
  }

  var DRAW = { stack: stack, nest: nest, ship: ship, rails: rails, chart: chart, gauge: gauge, viaduct: viaduct, crane: crane, helm: helm, macdesk: macdesk, windesk: windesk, linuxdesk: linuxdesk, kirilinux: kirilinux };
  var PAGE = { "": "kirilinux", install: "crane", kubernetes: "helm", fleet: "chart", security: "nest", benchmarks: "gauge" };
  var names = Object.keys(DRAW).slice(0, 9), pick = PAGE[seg] || names[Math.abs(seed) % names.length];
  var el = document.querySelector("main > .hero") || document.querySelector("main > .phero");
  if (el && !el.querySelector(":scope > .pat-wrap")) el.insertAdjacentHTML("afterbegin", '<div class="pat-wrap art art-' + pick + '" aria-hidden="true"><svg viewBox="0 0 ' + W + " " + H + '" preserveAspectRatio="xMaxYMid slice">' + DRAW[pick]() + "</svg></div>");

})();
