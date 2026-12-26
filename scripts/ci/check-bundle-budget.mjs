#!/usr/bin/env node
// Enforces size budgets on crates/kiri-fleetd/web/dist so the embedded
// Fleet Console stays lean inside the single-binary kiri-fleetd executable.

import fs from "node:fs";
import path from "node:path";
import zlib from "node:zlib";

const DIST = path.resolve("crates/kiri-fleetd/web/dist");
const MAX_TOTAL_BYTES = 1_750_000;
const MAX_MAIN_JS_GZ = 140_000;
const MAX_CSS_GZ = 32_000;

function walk(dir) {
  const out = [];
  for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
    const full = path.join(dir, entry.name);
    if (entry.isDirectory()) out.push(...walk(full));
    else out.push(full);
  }
  return out;
}

if (!fs.existsSync(path.join(DIST, "index.html"))) {
  console.error(`Missing ${path.join(DIST, "index.html")}; run npm run build first.`);
  process.exit(1);
}

let total = 0;
let mainJsGz = 0;
let cssGz = 0;

for (const file of walk(DIST)) {
  const buf = fs.readFileSync(file);
  total += buf.length;
  const rel = path.relative(DIST, file);
  if (/^assets\/index-.*\.js$/.test(rel)) {
    mainJsGz = zlib.gzipSync(buf).length;
  } else if (/^assets\/index-.*\.css$/.test(rel)) {
    cssGz = zlib.gzipSync(buf).length;
  }
}

console.log(
  `check-bundle-budget: total=${(total / 1024).toFixed(1)} KB, main_js_gz=${(mainJsGz / 1024).toFixed(1)} KB, css_gz=${(cssGz / 1024).toFixed(1)} KB`,
);

const errors = [];
if (total > MAX_TOTAL_BYTES) errors.push(`total dist (${total}) exceeds ${MAX_TOTAL_BYTES}`);
if (mainJsGz === 0) errors.push("could not find assets/index-*.js");
if (mainJsGz > MAX_MAIN_JS_GZ) errors.push(`main JS gzipped (${mainJsGz}) exceeds ${MAX_MAIN_JS_GZ}`);
if (cssGz === 0) errors.push("could not find assets/index-*.css");
if (cssGz > MAX_CSS_GZ) errors.push(`CSS gzipped (${cssGz}) exceeds ${MAX_CSS_GZ}`);

if (errors.length) {
  console.error("Bundle budget check failed:\n- " + errors.join("\n- "));
  process.exit(1);
}
