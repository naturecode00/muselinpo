#!/usr/bin/env node

import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { execFileSync } from "node:child_process";

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const errors = [];
const checks = [];

function exists(rel) {
  return fs.existsSync(path.join(ROOT, rel));
}

function read(rel) {
  const file = path.join(ROOT, rel);
  return fs.existsSync(file) ? fs.readFileSync(file, "utf8") : null;
}

function assert(cond, msg) {
  if (cond) checks.push(`OK: ${msg}`);
  else errors.push(`FAIL: ${msg}`);
}

function skip(msg) {
  checks.push(`SKIP: ${msg}`);
}

// Version parity for manifests that exist in this checkout.
const pkg = JSON.parse(read("package.json"));
assert(Boolean(pkg.version), `package.json version present (${pkg.version || ""})`);

if (exists("macos/Info.plist")) {
  const plist = read("macos/Info.plist");
  const plistVer = (plist.match(/<key>CFBundleShortVersionString<\/key>\s*<string>([^<]+)<\/string>/) || [])[1]?.trim();
  assert(plistVer === pkg.version, `macos/Info.plist version (${plistVer || ""}) matches package.json (${pkg.version})`);
}

if (exists("windows/src-tauri/Cargo.toml")) {
  const cargo = read("windows/src-tauri/Cargo.toml");
  const cargoVer = (cargo.match(/^version\s*=\s*"([^"]+)"/m) || [])[1]?.trim();
  assert(cargoVer === pkg.version, `windows/src-tauri/Cargo.toml version (${cargoVer || ""}) matches package.json (${pkg.version})`);
}

if (exists("windows/src-tauri/tauri.conf.json")) {
  const tauri = JSON.parse(read("windows/src-tauri/tauri.conf.json"));
  assert(String(tauri.version || "") === pkg.version, `windows/src-tauri/tauri.conf.json version (${tauri.version || ""}) matches package.json (${pkg.version})`);
}

if (process.env.GITHUB_REF_TYPE === "tag" && process.env.GITHUB_REF_NAME) {
  const tagVer = process.env.GITHUB_REF_NAME.replace(/^v/, "");
  assert(tagVer === pkg.version, `git tag (${tagVer}) matches package.json (${pkg.version})`);
}

// Run source-specific checks only when source files are present.
if (exists("src/mobile/main.ts")) {
  const mobileMain = read("src/mobile/main.ts");
  assert(!mobileMain.includes('${transportStatus.hostOnline ? "电脑端在线" : transportStatus.error'), "src/mobile/main.ts: transportStatus.error escaped");
  assert(mobileMain.includes("function safeImageDataUrl("), "src/mobile/main.ts: safeImageDataUrl validator present");
  assert(mobileMain.includes("function sanitizeSpaceHtml("), "src/mobile/main.ts: sanitizeSpaceHtml sanitizer present");
  assert(mobileMain.includes("ev.source !== liveFrame.contentWindow"), "src/mobile/main.ts: postMessage ev.source verified");
  assert(mobileMain.includes("data.nonce !== spaceBridgeNonce"), "src/mobile/main.ts: postMessage per-render nonce verified");
} else {
  skip("mobile source invariants (src/mobile/main.ts not present)");
}

for (const cssPath of ["src/renderer/styles.css", "src/mobile/styles.css"]) {
  const css = read(cssPath);
  if (css === null) {
    skip(`${cssPath}: CSS source not present`);
    continue;
  }
  const defined = new Set([...css.matchAll(/(--[a-zA-Z0-9_-]+)\s*:/g)].map((m) => m[1]));
  const missing = new Set([...css.matchAll(/var\(\s*(--[a-zA-Z0-9_-]+)\s*[,)]/g)]
    .map((m) => m[1])
    .filter((name) => !defined.has(name)));
  assert(missing.size === 0, `${cssPath}: zero undefined CSS variables${missing.size ? ` (missing: ${[...missing].join(", ")})` : ""}`);
}

if (exists("relay-worker/src/worker.js")) {
  const worker = read("relay-worker/src/worker.js");
  assert(worker.includes("version: 2") && worker.includes("authHeader: true"), "relay-worker: advertises v2 authHeader capability on /health");
  assert(worker.includes('"Sec-WebSocket-Protocol": selectedProto'), "relay-worker: echoes Sec-WebSocket-Protocol on 101");
  assert(worker.includes("MAX_CLIENTS_PER_ROOM"), "relay-worker: enforces client connection cap");
  assert(worker.includes("message.byteLength"), "relay-worker: checks binary size before TextDecoder");
  try {
    execFileSync(process.execPath, ["--check", path.join(ROOT, "relay-worker/src/worker.js")], { stdio: "pipe" });
    checks.push("OK: relay-worker/src/worker.js passes node --check");
  } catch (err) {
    errors.push(`FAIL: relay-worker/src/worker.js syntax error: ${err.message}`);
  }
} else {
  skip("relay-worker source checks (relay-worker/src/worker.js not present)");
}

if (exists("windows/src-tauri/src/lib.rs")) {
  const winLib = read("windows/src-tauri/src/lib.rs");
  assert(!winLib.includes("block_on("), "Windows lib.rs: no main-thread block_on deadlock");
}

if (exists("windows/src-tauri/src/manager.rs")) {
  const winMgr = read("windows/src-tauri/src/manager.rs");
  assert(winMgr.includes("fn is_safe_account_id(") && winMgr.includes("fn safe_profile_dir("), "Windows manager.rs: account profile path traversal guard present");
  assert(winMgr.includes("fn is_safe_external_http_url("), "Windows manager.rs: openExternalUrl http/https scheme guard present");
}

if (exists("windows/src-tauri/src/muse_code_proxy.rs")) {
  const winProxy = read("windows/src-tauri/src/muse_code_proxy.rs");
  assert(winProxy.includes("is_allowed_loopback_host") && winProxy.includes("MAX_PROXY_RESPONSE_BYTES"), "Windows muse_code_proxy.rs: loopback host & response cap present");
}

console.log(`[audit:gate] ${checks.length} passed, ${errors.length} failed.`);
if (errors.length > 0) {
  for (const e of errors) console.error(`  ${e}`);
  process.exit(1);
}
