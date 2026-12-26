#!/usr/bin/env node
// Verifies every npm package in crates/kiri-fleetd/web/package-lock.json uses
// an approved permissive license (plus OFL-1.1 for bundled web fonts).

import fs from "node:fs";
import path from "node:path";

const ALLOWED = new Set([
  "MIT",
  "Apache-2.0",
  "BSD-2-Clause",
  "BSD-3-Clause",
  "ISC",
  "0BSD",
  "CC0-1.0",
  "Unlicense",
  "OFL-1.1",
  "BlueOak-1.0.0",
  "Python-2.0",
  "MIT-0",
  "Zlib",
]);

function licenseOk(expr) {
  if (!expr || typeof expr !== "string") return false;
  const cleaned = expr.replace(/[()]/g, " ").trim();
  if (ALLOWED.has(cleaned)) return true;
  // Disjunction ("A OR B"): acceptable if at least one branch is allowed.
  if (/\s+OR\s+/i.test(cleaned)) {
    return cleaned.split(/\s+OR\s+/i).some((part) => licenseOk(part));
  }
  // Conjunction ("A AND B"): every branch must be allowed.
  if (/\s+AND\s+/i.test(cleaned)) {
    return cleaned.split(/\s+AND\s+/i).every((part) => licenseOk(part));
  }
  return false;
}

const lockPath = path.resolve("crates/kiri-fleetd/web/package-lock.json");
const lock = JSON.parse(fs.readFileSync(lockPath, "utf8"));
const bad = [];
let checked = 0;

for (const [pkgPath, meta] of Object.entries(lock.packages ?? {})) {
  if (!pkgPath) continue;
  checked += 1;
  const lic = meta.license;
  if (!licenseOk(lic)) {
    bad.push(`${pkgPath}: ${lic ?? "MISSING"}`);
  }
}

if (bad.length) {
  console.error("Disallowed or missing npm licenses:\n" + bad.join("\n"));
  process.exit(1);
}
console.log(`check-web-licenses: ${checked} npm packages OK.`);
