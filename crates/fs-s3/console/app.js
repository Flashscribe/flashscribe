// Flashscribe Console: a dependency-free single-page app over the S3 and
// admin APIs of the server that serves it. Requests are SigV4-signed here,
// in the browser (SHA-256 and HMAC are implemented below, so the console
// also works over plain HTTP, where WebCrypto is unavailable).
"use strict";

// ---------------------------------------------------------------- crypto
const K = new Uint32Array([
  0x428a2f98,0x71374491,0xb5c0fbcf,0xe9b5dba5,0x3956c25b,0x59f111f1,0x923f82a4,0xab1c5ed5,
  0xd807aa98,0x12835b01,0x243185be,0x550c7dc3,0x72be5d74,0x80deb1fe,0x9bdc06a7,0xc19bf174,
  0xe49b69c1,0xefbe4786,0x0fc19dc6,0x240ca1cc,0x2de92c6f,0x4a7484aa,0x5cb0a9dc,0x76f988da,
  0x983e5152,0xa831c66d,0xb00327c8,0xbf597fc7,0xc6e00bf3,0xd5a79147,0x06ca6351,0x14292967,
  0x27b70a85,0x2e1b2138,0x4d2c6dfc,0x53380d13,0x650a7354,0x766a0abb,0x81c2c92e,0x92722c85,
  0xa2bfe8a1,0xa81a664b,0xc24b8b70,0xc76c51a3,0xd192e819,0xd6990624,0xf40e3585,0x106aa070,
  0x19a4c116,0x1e376c08,0x2748774c,0x34b0bcb5,0x391c0cb3,0x4ed8aa4a,0x5b9cca4f,0x682e6ff3,
  0x748f82ee,0x78a5636f,0x84c87814,0x8cc70208,0x90befffa,0xa4506ceb,0xbef9a3f7,0xc67178f2]);
function sha256(bytes) {
  const h = new Uint32Array([0x6a09e667,0xbb67ae85,0x3c6ef372,0xa54ff53a,0x510e527f,0x9b05688c,0x1f83d9ab,0x5be0cd19]);
  const l = bytes.length, total = ((l + 9 + 63) >> 6) << 6;
  const m = new Uint8Array(total); m.set(bytes); m[l] = 0x80;
  const dv = new DataView(m.buffer);
  dv.setUint32(total - 8, Math.floor(l / 0x20000000)); dv.setUint32(total - 4, (l << 3) >>> 0);
  const w = new Uint32Array(64);
  for (let o = 0; o < total; o += 64) {
    for (let i = 0; i < 16; i++) w[i] = dv.getUint32(o + i * 4);
    for (let i = 16; i < 64; i++) {
      const a = w[i - 15], b = w[i - 2];
      const s0 = ((a >>> 7) | (a << 25)) ^ ((a >>> 18) | (a << 14)) ^ (a >>> 3);
      const s1 = ((b >>> 17) | (b << 15)) ^ ((b >>> 19) | (b << 13)) ^ (b >>> 10);
      w[i] = (w[i - 16] + s0 + w[i - 7] + s1) >>> 0;
    }
    let [a, b, c, d, e, f, g, hh] = h;
    for (let i = 0; i < 64; i++) {
      const S1 = ((e >>> 6) | (e << 26)) ^ ((e >>> 11) | (e << 21)) ^ ((e >>> 25) | (e << 7));
      const t1 = (hh + S1 + ((e & f) ^ (~e & g)) + K[i] + w[i]) >>> 0;
      const S0 = ((a >>> 2) | (a << 30)) ^ ((a >>> 13) | (a << 19)) ^ ((a >>> 22) | (a << 10));
      const t2 = (S0 + ((a & b) ^ (a & c) ^ (b & c))) >>> 0;
      hh = g; g = f; f = e; e = (d + t1) >>> 0; d = c; c = b; b = a; a = (t1 + t2) >>> 0;
    }
    h[0] += a; h[1] += b; h[2] += c; h[3] += d; h[4] += e; h[5] += f; h[6] += g; h[7] += hh;
  }
  const out = new Uint8Array(32), odv = new DataView(out.buffer);
  for (let i = 0; i < 8; i++) odv.setUint32(i * 4, h[i]);
  return out;
}
const utf8 = s => new TextEncoder().encode(s);
const hex = b => Array.from(b, x => x.toString(16).padStart(2, "0")).join("");
function hmac(key, msg) {
  key = typeof key === "string" ? utf8(key) : key;
  msg = typeof msg === "string" ? utf8(msg) : msg;
  if (key.length > 64) key = sha256(key);
  const k = new Uint8Array(64); k.set(key);
  const ipad = k.map(x => x ^ 0x36), opad = k.map(x => x ^ 0x5c);
  const inner = new Uint8Array(64 + msg.length); inner.set(ipad); inner.set(msg, 64);
  const outer = new Uint8Array(96); outer.set(opad); outer.set(sha256(inner), 64);
  return sha256(outer);
}

// ---------------------------------------------------------------- signing
function uriEncode(s, encodeSlash) {
  let out = "";
  for (const b of utf8(s)) {
    const c = String.fromCharCode(b);
    if (/[A-Za-z0-9\-_.~]/.test(c) || (c === "/" && !encodeSlash)) out += c;
    else out += "%" + b.toString(16).toUpperCase().padStart(2, "0");
  }
  return out;
}
function amzDate(d = new Date()) { return d.toISOString().replace(/[-:]/g, "").replace(/\.\d{3}/, ""); }
function canonQuery(q) {
  return q.map(([k, v]) => [uriEncode(k, true), uriEncode(v ?? "", true)]).sort((a, b) => a[0] < b[0] ? -1 : a[0] > b[0] ? 1 : (a[1] < b[1] ? -1 : 1)).map(([k, v]) => `${k}=${v}`).join("&");
}
function signingKey(sk, date) { return hmac(hmac(hmac(hmac("AWS4" + sk, date), "us-east-1"), "s3"), "aws4_request"); }
function sign(method, path, query, headers, payloadHash) {
  const { ak, sk } = creds();
  const t = amzDate(), date = t.slice(0, 8);
  const all = { ...Object.fromEntries(Object.entries(headers).map(([k, v]) => [k.toLowerCase(), String(v).trim()])), host: location.host, "x-amz-content-sha256": payloadHash, "x-amz-date": t };
  const names = Object.keys(all).filter(n => n === "host" || n.startsWith("x-amz-") || n === "content-md5" || n === "content-type").sort();
  const canonical = [method, uriEncode(path, false), canonQuery(query), names.map(n => `${n}:${all[n]}\n`).join(""), names.join(";"), payloadHash].join("\n");
  const scope = `${date}/us-east-1/s3/aws4_request`;
  const sts = ["AWS4-HMAC-SHA256", t, scope, hex(sha256(utf8(canonical)))].join("\n");
  const sig = hex(hmac(signingKey(sk, date), sts));
  const out = { ...headers, "x-amz-content-sha256": payloadHash, "x-amz-date": t };
  out.authorization = `AWS4-HMAC-SHA256 Credential=${ak}/${scope}, SignedHeaders=${names.join(";")}, Signature=${sig}`;
  return out;
}
function presign(path, expires = 3600) {
  const { ak, sk } = creds();
  const t = amzDate(), date = t.slice(0, 8), scope = `${date}/us-east-1/s3/aws4_request`;
  const q = [["X-Amz-Algorithm", "AWS4-HMAC-SHA256"], ["X-Amz-Credential", `${ak}/${scope}`], ["X-Amz-Date", t], ["X-Amz-Expires", String(expires)], ["X-Amz-SignedHeaders", "host"]];
  const canonical = ["GET", uriEncode(path, false), canonQuery(q), `host:${location.host}\n`, "host", "UNSIGNED-PAYLOAD"].join("\n");
  const sts = ["AWS4-HMAC-SHA256", t, scope, hex(sha256(utf8(canonical)))].join("\n");
  q.push(["X-Amz-Signature", hex(hmac(signingKey(sk, date), sts))]);
  return `${location.origin}${uriEncode(path, false)}?${canonQuery(q)}`;
}

// ---------------------------------------------------------------- API
const creds = () => JSON.parse(sessionStorage.getItem("fs-creds") || "{}");
const EMPTY = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";
class ApiError extends Error { constructor(status, code, msg) { super(msg || code || `HTTP ${status}`); this.status = status; this.code = code; } }
const xmlText = (doc, tag) => doc.getElementsByTagName(tag)[0]?.textContent ?? "";
async function s3(method, bucket = "", key = "", query = [], headers = {}, body = null) {
  const path = bucket ? (key ? `/${bucket}/${key}` : `/${bucket}`) : "/";
  let hash = EMPTY;
  if (body instanceof Blob) hash = "UNSIGNED-PAYLOAD";
  else if (body != null) { body = typeof body === "string" ? utf8(body) : body; hash = hex(sha256(body)); }
  const h = sign(method, path, query, headers, hash);
  const qs = query.map(([k, v]) => v === "" ? uriEncode(k, true) : `${uriEncode(k, true)}=${uriEncode(v, true)}`).join("&");
  const r = await fetch(uriEncode(path, false) + (qs ? "?" + qs : ""), { method, headers: h, body });
  if (!r.ok) {
    const t = await r.text().catch(() => "");
    const d = t ? new DOMParser().parseFromString(t, "application/xml") : null;
    throw new ApiError(r.status, d && xmlText(d, "Code"), d && xmlText(d, "Message"));
  }
  return r;
}
async function s3xml(...a) { return new DOMParser().parseFromString(await (await s3(...a)).text(), "application/xml"); }
async function admin(op, body = null, query = []) {
  const path = `/flashscribe/admin/v1/${op}`;
  const data = body ? utf8(JSON.stringify(body)) : null;
  const h = sign(body ? "POST" : "GET", path, query, body ? { "content-type": "application/json" } : {}, data ? hex(sha256(data)) : EMPTY);
  const qs = query.map(([k, v]) => `${uriEncode(k, true)}=${uriEncode(v, true)}`).join("&");
  const r = await fetch(path + (qs ? "?" + qs : ""), { method: body ? "POST" : "GET", headers: h, body: data });
  if (!r.ok) {
    const t = await r.text();
    const d = new DOMParser().parseFromString(t, "application/xml");
    throw new ApiError(r.status, xmlText(d, "Code"), xmlText(d, "Message") || t);
  }
  return r.json();
}

// ---------------------------------------------------------------- UI helpers
const $ = s => document.querySelector(s);
const esc = s => String(s ?? "").replace(/[&<>"']/g, c => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
// Sizes the way S3 tools print them: 1024-based, one decimal.
function size(n) { n = Number(n); if (n < 1024) return `${n} B`; const u = ["KB", "MB", "GB", "TB", "PB"]; let i = -1; do { n /= 1024; i++; } while (n >= 1024 && i < u.length - 1); return `${n.toFixed(1)} ${u[i]}`; }
const when = s => s ? new Date(s).toLocaleString(undefined, { year: "numeric", month: "short", day: "numeric", hour: "2-digit", minute: "2-digit" }) : "";
// Phosphor Icons 2.1.1, Light weight (MIT licence), the subset curated by the
// Flashscribe design system. One meaning per icon; see its Icons notes.
const ICONS = {
  "database": '<path d="M128,26C75.29,26,34,49.72,34,80v96c0,30.28,41.29,54,94,54s94-23.72,94-54V80C222,49.72,180.71,26,128,26Zm0,12c44.45,0,82,19.23,82,42s-37.55,42-82,42S46,102.77,46,80,83.55,38,128,38Zm82,138c0,22.77-37.55,42-82,42s-82-19.23-82-42V154.79C62,171.16,92.37,182,128,182s66-10.84,82-27.21Zm0-48c0,22.77-37.55,42-82,42s-82-19.23-82-42V106.79C62,123.16,92.37,134,128,134s66-10.84,82-27.21Z"></path>',
  "folder": '<path d="M216,74H130.49l-27.9-27.9a13.94,13.94,0,0,0-9.9-4.1H40A14,14,0,0,0,26,56V200.62A13.39,13.39,0,0,0,39.38,214H216.89A13.12,13.12,0,0,0,230,200.89V88A14,14,0,0,0,216,74ZM40,54H92.69a2,2,0,0,1,1.41.59L113.51,74H38V56A2,2,0,0,1,40,54ZM218,200.89a1.11,1.11,0,0,1-1.11,1.11H39.38A1.4,1.4,0,0,1,38,200.62V86H216a2,2,0,0,1,2,2Z"></path>',
  "file": '<path d="M212.24,83.76l-56-56A6,6,0,0,0,152,26H56A14,14,0,0,0,42,40V216a14,14,0,0,0,14,14H200a14,14,0,0,0,14-14V88A6,6,0,0,0,212.24,83.76ZM158,46.48,193.52,82H158ZM200,218H56a2,2,0,0,1-2-2V40a2,2,0,0,1,2-2h90V88a6,6,0,0,0,6,6h50V216A2,2,0,0,1,200,218Z"></path>',
  "file-text": '<path d="M212.24,83.76l-56-56A6,6,0,0,0,152,26H56A14,14,0,0,0,42,40V216a14,14,0,0,0,14,14H200a14,14,0,0,0,14-14V88A6,6,0,0,0,212.24,83.76ZM158,46.48,193.52,82H158ZM200,218H56a2,2,0,0,1-2-2V40a2,2,0,0,1,2-2h90V88a6,6,0,0,0,6,6h50V216A2,2,0,0,1,200,218Zm-34-82a6,6,0,0,1-6,6H96a6,6,0,0,1,0-12h64A6,6,0,0,1,166,136Zm0,32a6,6,0,0,1-6,6H96a6,6,0,0,1,0-12h64A6,6,0,0,1,166,168Z"></path>',
  "file-image": '<path d="M109,148.67a6,6,0,0,0-10,0L76.46,182.5,65.05,164.76a6,6,0,0,0-10.1,0l-36,56A6,6,0,0,0,24,230H152a6,6,0,0,0,5-9.33ZM35,218l25-38.9,11.32,17.6a6,6,0,0,0,10,.08l22.64-34L140.79,218ZM212.24,83.76l-56-56A6,6,0,0,0,152,26H56A14,14,0,0,0,42,40v88a6,6,0,0,0,12,0V40a2,2,0,0,1,2-2h90V88a6,6,0,0,0,6,6h50V216a2,2,0,0,1-2,2h-8a6,6,0,0,0,0,12h8a14,14,0,0,0,14-14V88A6,6,0,0,0,212.24,83.76ZM158,46.48,193.52,82H158Z"></path>',
  "file-zip": '<path d="M184,146H168a6,6,0,0,0-6,6v56a6,6,0,0,0,12,0V198h10a26,26,0,0,0,0-52Zm0,40H174V158h10a14,14,0,0,1,0,28Zm-50-34v56a6,6,0,0,1-12,0V152a6,6,0,0,1,12,0ZM94,208a6,6,0,0,1-6,6H56a6,6,0,0,1-5.21-9l26.87-47H56a6,6,0,0,1,0-12H88a6,6,0,0,1,5.21,9L66.34,202H88A6,6,0,0,1,94,208ZM212.24,83.76l-56-56A6,6,0,0,0,152,26H56A14,14,0,0,0,42,40v72a6,6,0,0,0,12,0V40a2,2,0,0,1,2-2h90V88a6,6,0,0,0,6,6h50v18a6,6,0,0,0,12,0V88A6,6,0,0,0,212.24,83.76ZM158,82V46.48L193.52,82Z"></path>',
  "hard-drive": '<path d="M224,66H32A14,14,0,0,0,18,80v96a14,14,0,0,0,14,14H224a14,14,0,0,0,14-14V80A14,14,0,0,0,224,66Zm2,110a2,2,0,0,1-2,2H32a2,2,0,0,1-2-2V80a2,2,0,0,1,2-2H224a2,2,0,0,1,2,2Zm-28-48a10,10,0,1,1-10-10A10,10,0,0,1,198,128Z"></path>',
  "hard-drives": '<path d="M208,138H48a14,14,0,0,0-14,14v48a14,14,0,0,0,14,14H208a14,14,0,0,0,14-14V152A14,14,0,0,0,208,138Zm2,62a2,2,0,0,1-2,2H48a2,2,0,0,1-2-2V152a2,2,0,0,1,2-2H208a2,2,0,0,1,2,2ZM208,42H48A14,14,0,0,0,34,56v48a14,14,0,0,0,14,14H208a14,14,0,0,0,14-14V56A14,14,0,0,0,208,42Zm2,62a2,2,0,0,1-2,2H48a2,2,0,0,1-2-2V56a2,2,0,0,1,2-2H208a2,2,0,0,1,2,2ZM190,80a10,10,0,1,1-10-10A10,10,0,0,1,190,80Zm0,96a10,10,0,1,1-10-10A10,10,0,0,1,190,176Z"></path>',
  "upload-simple": '<path d="M222,144v64a6,6,0,0,1-6,6H40a6,6,0,0,1-6-6V144a6,6,0,0,1,12,0v58H210V144a6,6,0,0,1,12,0ZM92.24,76.24,122,46.49V144a6,6,0,0,0,12,0V46.49l29.76,29.75a6,6,0,0,0,8.48-8.48l-40-40a6,6,0,0,0-8.48,0l-40,40a6,6,0,0,0,8.48,8.48Z"></path>',
  "download-simple": '<path d="M222,144v64a6,6,0,0,1-6,6H40a6,6,0,0,1-6-6V144a6,6,0,0,1,12,0v58H210V144a6,6,0,0,1,12,0Zm-98.24,4.24a6,6,0,0,0,8.48,0l40-40a6,6,0,0,0-8.48-8.48L134,129.51V32a6,6,0,0,0-12,0v97.51L92.24,99.76a6,6,0,0,0-8.48,8.48Z"></path>',
  "link": '<path d="M238,88.18a52.42,52.42,0,0,1-15.4,35.66l-34.75,34.75A52.28,52.28,0,0,1,150.62,174h-.05A52.63,52.63,0,0,1,98,119.9a6,6,0,0,1,6-5.84h.17a6,6,0,0,1,5.83,6.16A40.62,40.62,0,0,0,150.58,162h0a40.4,40.4,0,0,0,28.73-11.9l34.75-34.74A40.63,40.63,0,0,0,156.63,57.9l-11,11a6,6,0,0,1-8.49-8.49l11-11a52.62,52.62,0,0,1,74.43,0A52.83,52.83,0,0,1,238,88.18Zm-127.62,98.9-11,11A40.36,40.36,0,0,1,70.6,210h0a40.63,40.63,0,0,1-28.7-69.36L76.62,105.9A40.63,40.63,0,0,1,146,135.77a6,6,0,0,0,5.83,6.16H152a6,6,0,0,0,6-5.84A52.63,52.63,0,0,0,68.14,97.42L33.38,132.16A52.63,52.63,0,0,0,70.56,222h0a52.26,52.26,0,0,0,37.22-15.42l11-11a6,6,0,1,0-8.49-8.48Z"></path>',
  "key": '<path d="M215.15,40.85A78,78,0,0,0,86.2,121.31l-56.1,56.1a13.94,13.94,0,0,0-4.1,9.9V216a14,14,0,0,0,14,14H72a6,6,0,0,0,6-6V206H96a6,6,0,0,0,6-6V182h18a6,6,0,0,0,4.24-1.76l10.45-10.44A77.59,77.59,0,0,0,160,174h.1A78,78,0,0,0,215.15,40.85ZM226,98.16c-1.12,35.16-30.67,63.8-65.88,63.84a65.93,65.93,0,0,1-24.51-4.67,6,6,0,0,0-6.64,1.26L117.51,170H96a6,6,0,0,0-6,6v18H72a6,6,0,0,0-6,6v18H40a2,2,0,0,1-2-2V187.31a2,2,0,0,1,.58-1.41l58.83-58.83a6,6,0,0,0,1.26-6.64A65.61,65.61,0,0,1,94,95.92C94,60.71,122.68,31.16,157.83,30A66,66,0,0,1,226,98.16ZM190,76a10,10,0,1,1-10-10A10,10,0,0,1,190,76Z"></path>',
  "lock-simple": '<path d="M208,82H174V56a46,46,0,0,0-92,0V82H48A14,14,0,0,0,34,96V208a14,14,0,0,0,14,14H208a14,14,0,0,0,14-14V96A14,14,0,0,0,208,82ZM94,56a34,34,0,0,1,68,0V82H94ZM210,208a2,2,0,0,1-2,2H48a2,2,0,0,1-2-2V96a2,2,0,0,1,2-2H208a2,2,0,0,1,2,2Z"></path>',
  "shield-check": '<path d="M208,42H48A14,14,0,0,0,34,56v56c0,51.94,25.12,83.4,46.2,100.64,22.73,18.6,45.27,24.89,46.22,25.15a6,6,0,0,0,3.16,0c.95-.26,23.49-6.55,46.22-25.15C196.88,195.4,222,163.94,222,112V56A14,14,0,0,0,208,42Zm2,70c0,37.76-13.94,68.39-41.44,91.06A131.17,131.17,0,0,1,128,225.72a130.94,130.94,0,0,1-40.56-22.66C59.94,180.39,46,149.76,46,112V56a2,2,0,0,1,2-2H208a2,2,0,0,1,2,2ZM172.24,99.76a6,6,0,0,1,0,8.48l-56,56a6,6,0,0,1-8.48,0l-24-24a6,6,0,0,1,8.48-8.48L112,151.51l51.76-51.75A6,6,0,0,1,172.24,99.76Z"></path>',
  "users": '<path d="M112.6,158.43a58,58,0,1,0-57.2,0A93.83,93.83,0,0,0,5.21,196.72a6,6,0,0,0,10.05,6.56,82,82,0,0,1,137.48,0,6,6,0,0,0,10-6.56A93.83,93.83,0,0,0,112.6,158.43ZM38,108a46,46,0,1,1,46,46A46.06,46.06,0,0,1,38,108Zm211,97a6,6,0,0,1-8.3-1.74A81.8,81.8,0,0,0,172,166a6,6,0,0,1,0-12,46,46,0,1,0-17.08-88.73,6,6,0,1,1-4.46-11.14,58,58,0,0,1,50.14,104.3,93.83,93.83,0,0,1,50.19,38.29A6,6,0,0,1,249,205Z"></path>',
  "clock-counter-clockwise": '<path d="M134,80v44.6l37.09,22.25a6,6,0,0,1-6.18,10.3l-40-24A6,6,0,0,1,122,128V80a6,6,0,0,1,12,0Zm-6-46A93.4,93.4,0,0,0,61.51,61.56c-8.58,8.68-16,17-23.51,25.8V64a6,6,0,0,0-12,0v40a6,6,0,0,0,6,6H72a6,6,0,0,0,0-12H44.73C52.86,88.29,60.79,79.35,70,70a82,82,0,1,1,1.7,117.62,6,6,0,1,0-8.24,8.72A94,94,0,1,0,128,34Z"></path>',
  "clock": '<path d="M128,26A102,102,0,1,0,230,128,102.12,102.12,0,0,0,128,26Zm0,192a90,90,0,1,1,90-90A90.1,90.1,0,0,1,128,218Zm62-90a6,6,0,0,1-6,6H128a6,6,0,0,1-6-6V72a6,6,0,0,1,12,0v50h50A6,6,0,0,1,190,128Z"></path>',
  "pulse": '<path d="M238,128a6,6,0,0,1-6,6H203.71l-38.34,76.68A6,6,0,0,1,160,214h-.3a6,6,0,0,1-5.31-3.85L95.51,55.57,61.46,130.48A6,6,0,0,1,56,134H24a6,6,0,0,1,0-12H52.14l38.4-84.48a6,6,0,0,1,11.07.34L160.74,193.1l33.89-67.78A6,6,0,0,1,200,122h32A6,6,0,0,1,238,128Z"></path>',
  "check-circle": '<path d="M172.24,99.76a6,6,0,0,1,0,8.48l-56,56a6,6,0,0,1-8.48,0l-24-24a6,6,0,0,1,8.48-8.48L112,151.51l51.76-51.75A6,6,0,0,1,172.24,99.76ZM230,128A102,102,0,1,1,128,26,102.12,102.12,0,0,1,230,128Zm-12,0a90,90,0,1,0-90,90A90.1,90.1,0,0,0,218,128Z"></path>',
  "warning-circle": '<path d="M128,26A102,102,0,1,0,230,128,102.12,102.12,0,0,0,128,26Zm0,192a90,90,0,1,1,90-90A90.1,90.1,0,0,1,128,218Zm-6-82V80a6,6,0,0,1,12,0v56a6,6,0,0,1-12,0Zm16,36a10,10,0,1,1-10-10A10,10,0,0,1,138,172Z"></path>',
  "warning": '<path d="M235.07,189.09,147.61,37.22h0a22.75,22.75,0,0,0-39.22,0L20.93,189.09a21.53,21.53,0,0,0,0,21.72A22.35,22.35,0,0,0,40.55,222h174.9a22.35,22.35,0,0,0,19.6-11.19A21.53,21.53,0,0,0,235.07,189.09ZM224.66,204.8a10.46,10.46,0,0,1-9.21,5.2H40.55a10.46,10.46,0,0,1-9.21-5.2,9.51,9.51,0,0,1,0-9.72L118.79,43.21a10.75,10.75,0,0,1,18.42,0l87.46,151.87A9.51,9.51,0,0,1,224.66,204.8ZM122,144V104a6,6,0,0,1,12,0v40a6,6,0,0,1-12,0Zm16,36a10,10,0,1,1-10-10A10,10,0,0,1,138,180Z"></path>',
  "plus": '<path d="M222,128a6,6,0,0,1-6,6H134v82a6,6,0,0,1-12,0V134H40a6,6,0,0,1,0-12h82V40a6,6,0,0,1,12,0v82h82A6,6,0,0,1,222,128Z"></path>',
  "gear-six": '<path d="M128,82a46,46,0,1,0,46,46A46.06,46.06,0,0,0,128,82Zm0,80a34,34,0,1,1,34-34A34,34,0,0,1,128,162Zm108-54.4a6,6,0,0,0-2.92-4L202.64,86.22l-.42-.71L202.1,51.2A6,6,0,0,0,200,46.64a110.12,110.12,0,0,0-36.07-20.31,6,6,0,0,0-4.84.45L128.46,43.86h-1L96.91,26.76a6,6,0,0,0-4.86-.44A109.92,109.92,0,0,0,56,46.68a6,6,0,0,0-2.12,4.55l-.16,34.34c-.14.23-.28.47-.41.71L22.91,103.57A6,6,0,0,0,20,107.62a104.81,104.81,0,0,0,0,40.78,6,6,0,0,0,2.92,4l30.42,17.33.42.71.12,34.31A6,6,0,0,0,56,209.36a110.12,110.12,0,0,0,36.07,20.31,6,6,0,0,0,4.84-.45l30.61-17.08h1l30.56,17.1A6.09,6.09,0,0,0,162,230a5.83,5.83,0,0,0,1.93-.32,109.92,109.92,0,0,0,36-20.36,6,6,0,0,0,2.12-4.55l.16-34.34c.14-.23.28-.47.41-.71l30.42-17.29a6,6,0,0,0,2.92-4.05A104.81,104.81,0,0,0,236,107.6Zm-11.25,35.79L195.32,160.1a6.07,6.07,0,0,0-2.28,2.3c-.59,1-1.21,2.11-1.86,3.14a6,6,0,0,0-.91,3.16l-.16,33.21a98.15,98.15,0,0,1-27.52,15.53L133,200.88a6,6,0,0,0-2.93-.77h-.14c-1.24,0-2.5,0-3.74,0a6,6,0,0,0-3.07.76L93.45,217.43a98,98,0,0,1-27.56-15.49l-.12-33.17a6,6,0,0,0-.91-3.16c-.64-1-1.27-2.08-1.86-3.14a6,6,0,0,0-2.27-2.3L31.3,143.4a93,93,0,0,1,0-30.79L60.68,95.9A6.07,6.07,0,0,0,63,93.6c.59-1,1.21-2.11,1.86-3.14a6,6,0,0,0,.91-3.16l.16-33.21A98.15,98.15,0,0,1,93.41,38.56L123,55.12a5.81,5.81,0,0,0,3.07.76c1.24,0,2.5,0,3.74,0a6,6,0,0,0,3.07-.76l29.65-16.56a98,98,0,0,1,27.56,15.49l.12,33.17a6,6,0,0,0,.91,3.16c.64,1,1.27,2.08,1.86,3.14a6,6,0,0,0,2.27,2.3L224.7,112.6A93,93,0,0,1,224.73,143.39Z"></path>',
  "trash": '<path d="M216,50H174V40a22,22,0,0,0-22-22H104A22,22,0,0,0,82,40V50H40a6,6,0,0,0,0,12H50V208a14,14,0,0,0,14,14H192a14,14,0,0,0,14-14V62h10a6,6,0,0,0,0-12ZM94,40a10,10,0,0,1,10-10h48a10,10,0,0,1,10,10V50H94ZM194,208a2,2,0,0,1-2,2H64a2,2,0,0,1-2-2V62H194ZM110,104v64a6,6,0,0,1-12,0V104a6,6,0,0,1,12,0Zm48,0v64a6,6,0,0,1-12,0V104a6,6,0,0,1,12,0Z"></path>',
};
const icon = (n, cls = "i") => `<svg class="${cls}" viewBox="0 0 256 256" aria-hidden="true">${ICONS[n]}</svg>`;
// Object icon by type.
const fileIcon = key => /\.(png|jpe?g|gif|webp|svg|avif|bmp|tiff?)$/i.test(key) ? "file-image" : /\.(zip|tar|gz|tgz|bz2|xz|zst|7z|rar)$/i.test(key) ? "file-zip" : /\.(txt|md|csv|json|jsonl|xml|ya?ml|log|html?|parquet)$/i.test(key) ? "file-text" : "file";
// A page header: title (or breadcrumbs) on the left, tools on the right.
const pageHead = (title, tools = "") => `<div class="page-head"><h1>${title}</h1>${tools ? `<div class="tools">${tools}</div>` : ""}</div>`;
const crumbs = items => `<span class="crumbs">${items.map((c, i) => i === items.length - 1 ? `<span class="here">${c[0]}</span>` : `<a href="${c[1]}">${c[0]}</a><span class="sep">/</span>`).join("")}</span>`;
const emptyRow = (cols, title, hint = "") => `<tr><td colspan="${cols}" class="empty"><strong>${title}</strong>${hint}</td></tr>`;
// Icon-only row action: 32px square, labelled for screen readers and on hover.
const iconBtn = (ic, label, attrs, cls = "") => `<button class="icon ${cls}" ${attrs} title="${esc(label)}" aria-label="${esc(label)}">${icon(ic)}</button>`;
// Status always carries a word, and an icon where it signals health.
const badge = (kind, text) => `<span class="badge ${kind}">${kind === "ok" ? icon("check-circle") : kind === "bad" ? icon("warning-circle") : kind === "warn" ? icon("warning") : ""}${text}</span>`;
let toastTimer;
function toast(msg, err = false, busy = false) { const t = $("#toast"); t.innerHTML = (busy ? icon("upload-simple") : err ? icon("warning-circle") : icon("check-circle")) + `<span>${esc(msg)}</span>`; t.className = "toast" + (err ? " err" : busy ? " busy" : ""); clearTimeout(toastTimer); toastTimer = setTimeout(() => t.classList.add("hidden"), err ? 6000 : 2500); }
async function guard(fn) { try { return await fn(); } catch (e) { toast(e.message, true); throw e; } }
function dialog(title, fields, submit = "Save", submitClass = "primary") {
  return new Promise(resolve => {
    const d = document.createElement("dialog");
    d.innerHTML = `<form method="dialog"><h2>${esc(title)}</h2>${fields}<div class="dlg-actions"><button value="cancel">Cancel</button><button value="ok" class="${submitClass}">${esc(submit)}</button></div></form>`;
    document.body.append(d);
    // Cancel is not a submit button, so Enter in a field confirms instead of cancelling.
    const cancel = d.querySelector("button[value=cancel]");
    cancel.type = "button"; cancel.onclick = () => d.close("cancel");
    d.addEventListener("close", () => { const ok = d.returnValue === "ok"; const data = Object.fromEntries(new FormData(d.querySelector("form"))); d.querySelectorAll("input[type=checkbox]").forEach(c => data[c.name] = c.checked); d.remove(); resolve(ok ? data : null); });
    d.showModal();
  });
}
// Ask before a destructive action, in the console's own dialog.
const confirmDanger = async (title, body, action = "Delete") => !!(await dialog(title, `<p class="muted">${body}</p>`, action, "danger-solid"));
let isAdmin = false;
let justWritten = new Set(); // keys uploaded by the last action: their row gets the flash

// ---------------------------------------------------------------- shell: nav and theme
$("#nav-links").innerHTML = [["overview", "#/", "hard-drives", "Overview"], ["buckets", "#/buckets", "database", "Buckets"], ["identity", "#/identity", "users", "Identity", true], ["monitoring", "#/monitoring", "pulse", "Monitoring", true]]
  .map(([v, href, ic, label, adm]) => `<a href="${href}" data-view="${v}"${adm ? ' class="admin-only"' : ""}>${icon(ic, "i lg")}${label}</a>`).join("");
// Dark is the primary theme; light is a full peer. The choice is per browser.
function setTheme(t) {
  document.documentElement.dataset.theme = t;
  try { localStorage.setItem("fs-theme", t); } catch {}
  $("#theme").textContent = t === "dark" ? "Light theme" : "Dark theme";
}
setTheme((() => { try { return localStorage.getItem("fs-theme"); } catch { return null; } })() || "dark");
$("#theme").onclick = () => setTheme(document.documentElement.dataset.theme === "dark" ? "light" : "dark");

function healSummary(r) {
  if (!r) return "not run yet";
  const f = Object.fromEntries([...r.matchAll(/(\w+): (\d+)/g)].map(m => [m[1], Number(m[2])]));
  const n = (v, one, many) => `${v} ${v === 1 ? one : many}`;
  const parts = [`${n(f.objects_checked ?? 0, "object", "objects")} checked`];
  if (f.shards_rebuilt) parts.push(`${n(f.shards_rebuilt, "shard", "shards")} rebuilt`);
  if (f.meta_replicas_restored) parts.push(`${n(f.meta_replicas_restored, "metadata replica", "metadata replicas")} restored`);
  parts.push(f.parts_unrecoverable ? `${n(f.parts_unrecoverable, "part", "parts")} unrecoverable` : "nothing unrecoverable");
  return parts.join(", ");
}

// ---------------------------------------------------------------- views
async function overview(main) {
  main.innerHTML = pageHead("Overview") + `<div id="ov" class="loading">Loading…</div>`;
  let info = null;
  try { info = await admin("info"); isAdmin = true; } catch { isAdmin = false; }
  document.querySelectorAll(".admin-only").forEach(e => e.classList.toggle("hidden", !isAdmin));
  const buckets = [...(await s3xml("GET")).getElementsByTagName("Bucket")];
  if (!info) { $("#ov").outerHTML = `<div class="strip" style="grid-template-columns:1fr"><div><div class="l">Buckets</div><div class="v">${buckets.length.toLocaleString()}</div></div></div>`; return; }
  const online = new Set(info.onlineDrives);
  const usage = info.usage || {};
  const totals = Object.values(usage).reduce((a, u) => ({ objects: a.objects + u.objects, bytes: a.bytes + u.bytes }), { objects: 0, bytes: 0 });
  const [num, unit] = size(totals.bytes).split(" ");
  const drives = Array.from({ length: info.drives }, (_, i) => `<div class="drive ${online.has(i) ? "on" : "off"}">${icon("hard-drive")}<b>${i + 1}</b><span class="state"><span class="dot ${online.has(i) ? "" : "bad"}"></span>${online.has(i) ? "Online" : "Offline"}</span></div>`).join("");
  const p = info.parityShards;
  $("#ov").outerHTML = `
    <div class="strip">
      <div><div class="l">Health</div><div class="health ${info.ready ? "" : "bad"}">${icon(info.ready ? "check-circle" : "warning-circle")}${info.ready ? "Ready" : "Degraded"}</div></div>
      <div><div class="l">Buckets</div><div class="v">${Number(info.buckets).toLocaleString()}</div></div>
      <div><div class="l">Objects</div><div class="v">${totals.objects.toLocaleString()}</div></div>
      <div><div class="l">Stored</div><div class="v">${num}<span class="unit">${unit}</span></div></div>
    </div>
    <div class="grid">
      <div class="card"><div class="card-head"><h2>Drives</h2>${badge(online.size === info.drives ? "ok" : "bad", `${online.size} of ${info.drives} online`)}</div>
        <div class="drives">${drives}</div>
        <p class="desc">Each object is split into ${info.dataShards} data and ${p} parity shards, so up to ${p} drive${p === 1 ? "" : "s"} can fail without losing data. Metadata replicas in sync: ${info.metadataReplicasInSync}.</p></div>
      <div class="card"><div class="card-head"><h2>Server</h2></div>
        <dl class="kv"><dt>Version</dt><dd class="mono">${esc(info.version)}</dd><dt>Region</dt><dd class="mono">${esc(info.region)}</dd><dt>Last heal</dt><dd>${esc(healSummary(info.lastHeal))}</dd></dl>
        <div class="actions-row"><button id="heal">Run heal now</button></div></div>
    </div>
    <div class="card flush"><div class="card-head"><h2>Usage by bucket</h2></div><table><thead><tr><th>Bucket</th><th class="num">Objects</th><th class="num hide-sm">Versions</th><th class="num">Size</th></tr></thead><tbody>
      ${Object.entries(usage).map(([b, u]) => `<tr><td><a class="name" href="#/b/${encodeURIComponent(b)}/">${icon("database")}${esc(b)}</a></td><td class="num">${u.objects.toLocaleString()}</td><td class="num hide-sm">${u.versions.toLocaleString()}</td><td class="num">${size(u.bytes)}</td></tr>`).join("") || emptyRow(4, "No usage figures yet", "The usage scan runs every few minutes. New buckets and objects appear after the next scan.")}
    </tbody></table></div>`;
  $("#heal").onclick = () => guard(async () => { toast("Healing…", false, true); const r = await admin("heal", { deep: false }); toast(r.clean ? "Heal finished: all shards and metadata replicas intact" : "Heal finished: " + r.report, !r.clean); });
}

async function bucketsView(main) {
  const doc = await s3xml("GET");
  const rows = [...doc.getElementsByTagName("Bucket")].map(b => ({ name: xmlText(b, "Name"), created: xmlText(b, "CreationDate") }));
  main.innerHTML = pageHead("Buckets", `<button id="mk" class="primary">${icon("plus")}Create bucket</button>`) + `
    <div class="card flush"><table><thead><tr><th>Name</th><th class="hide-sm">Created</th><th class="act"></th></tr></thead><tbody>
    ${rows.map(r => `<tr><td><a class="name" href="#/b/${encodeURIComponent(r.name)}/">${icon("database")}${esc(r.name)}</a></td><td class="hide-sm when">${when(r.created)}</td><td class="act"><div class="actions"><a class="btn icon" href="#/b/${encodeURIComponent(r.name)}/?settings" title="Bucket settings" aria-label="Bucket settings">${icon("gear-six")}</a>${iconBtn("trash", "Delete bucket", `data-rm="${esc(r.name)}"`, "danger")}</div></td></tr>`).join("") || emptyRow(3, "No buckets yet", "Create one here, or run <code>fsc mb ALIAS/my-bucket</code>.")}
    </tbody></table></div>`;
  $("#mk").onclick = async () => {
    const d = await dialog("Create bucket", `<label>Name<input name="name" class="mono" required pattern="[a-z0-9][a-z0-9.\\-]{1,61}[a-z0-9]" placeholder="my-bucket" spellcheck="false" autofocus></label>
      <p class="hint">3–63 characters: lowercase letters, numbers, dots and hyphens.</p>
      <label class="check"><input type="checkbox" name="versioning"> Versioning: keep every version of each object</label>
      <label class="check"><input type="checkbox" name="lock"> Object lock (turns on versioning; can't be turned off later)</label>`, "Create bucket");
    if (!d) return;
    await guard(async () => {
      await s3("PUT", d.name, "", [], d.lock ? { "x-amz-bucket-object-lock-enabled": "true" } : {});
      if (d.versioning && !d.lock) await s3("PUT", d.name, "", [["versioning", ""]], {}, "<VersioningConfiguration><Status>Enabled</Status></VersioningConfiguration>");
      toast(`Created ${d.name}`); route();
    });
  };
  main.querySelectorAll("[data-rm]").forEach(b => b.onclick = async () => {
    if (!await confirmDanger(`Delete ${b.dataset.rm}?`, "Only an empty bucket can be deleted. This can't be undone.", "Delete bucket")) return;
    await guard(async () => { await s3("DELETE", b.dataset.rm); toast(`Deleted ${b.dataset.rm}`); route(); });
  });
}

async function upload(bucket, key, file, onProgress) {
  const PART = 16 * 1024 * 1024;
  const ct = { "content-type": file.type || "application/octet-stream" };
  if (file.size <= 64 * 1024 * 1024) { await s3("PUT", bucket, key, [], ct, file); onProgress(1); return; }
  const id = xmlText(await s3xml("POST", bucket, key, [["uploads", ""]], ct), "UploadId");
  const parts = [];
  try {
    for (let n = 1, off = 0; off < file.size; n++, off += PART) {
      const r = await s3("PUT", bucket, key, [["partNumber", String(n)], ["uploadId", id]], {}, file.slice(off, off + PART));
      parts.push(`<Part><PartNumber>${n}</PartNumber><ETag>${r.headers.get("etag")}</ETag></Part>`);
      onProgress(Math.min(1, (off + PART) / file.size));
    }
    await s3("POST", bucket, key, [["uploadId", id]], {}, `<CompleteMultipartUpload>${parts.join("")}</CompleteMultipartUpload>`);
  } catch (e) { await s3("DELETE", bucket, key, [["uploadId", id]]).catch(() => {}); throw e; }
}

async function browser(main, bucket, prefix, opts) {
  if (opts.has("settings")) return settings(main, bucket);
  const versions = opts.has("versions");
  const trail = [["Buckets", "#/buckets"], [esc(bucket), `#/b/${encodeURIComponent(bucket)}/`]];
  let acc = "";
  for (const p of prefix.split("/").filter(Boolean)) { acc += p + "/"; trail.push([esc(p), `#/b/${encodeURIComponent(bucket)}/${acc.split("/").map(encodeURIComponent).join("/")}`]); }
  main.innerHTML = pageHead(crumbs(trail), `
    <label class="check inline"><input type="checkbox" id="vers" ${versions ? "checked" : ""}> Show versions</label>
    <a class="btn" href="#/b/${encodeURIComponent(bucket)}/?settings">${icon("gear-six")}Settings</a>
    <button id="mkdir">${icon("folder")}New folder</button><label class="btn primary" tabindex="0">${icon("upload-simple")}<input id="files" type="file" multiple class="hidden">Upload</label>`) + `
    <div id="drop" class="drop">${icon("upload-simple")}<span>Drop files here to upload them to <code>${esc(bucket)}/${esc(prefix)}</code></span></div>
    <div class="card flush"><table><thead><tr><th>Name</th><th class="num">Size</th><th class="hide-sm">Modified</th><th class="act"></th></tr></thead><tbody id="rows"><tr><td colspan="4" class="empty">Loading objects…</td></tr></tbody></table></div>`;
  const reload = () => browser(main, bucket, prefix, opts);
  $("#vers").onchange = e => { location.hash = `#/b/${encodeURIComponent(bucket)}/${prefix.split("/").map(encodeURIComponent).join("/")}${e.target.checked ? "?versions" : ""}`; };
  const doUpload = async files => {
    const keys = [];
    for (const f of files) {
      const key = prefix + (f.webkitRelativePath || f.name);
      toast(`Uploading ${f.name}…`, false, true);
      await guard(() => upload(bucket, key, f, p => toast(`Uploading ${f.name}: ${Math.round(p * 100)}%`, false, true)));
      keys.push(key);
    }
    toast(files.length === 1 ? `Uploaded ${files[0].name}` : `Uploaded ${files.length} objects`);
    justWritten = new Set(keys); reload();
  };
  $("#files").onchange = e => doUpload([...e.target.files]);
  const drop = $("#drop");
  drop.ondragover = e => { e.preventDefault(); drop.classList.add("over"); };
  drop.ondragleave = () => drop.classList.remove("over");
  drop.ondrop = e => { e.preventDefault(); drop.classList.remove("over"); doUpload([...e.dataTransfer.files]); };
  $("#mkdir").onclick = async () => {
    const d = await dialog("New folder", `<label>Name<input name="name" class="mono" required spellcheck="false" autofocus></label><p class="hint">A folder is a key prefix. This writes an empty object ending in <code>/</code> so the prefix shows up.</p>`, "Create folder");
    if (d) await guard(async () => { await s3("PUT", bucket, prefix + d.name.replace(/\/*$/, "/"), [], {}, ""); toast(`Created ${d.name.replace(/\/*$/, "/")}`); reload(); });
  };
  let html = "";
  if (versions) {
    const doc = await s3xml("GET", bucket, "", [["versions", ""], ["prefix", prefix]]);
    for (const v of doc.querySelectorAll("Version, DeleteMarker")) {
      const key = xmlText(v, "Key"), vid = xmlText(v, "VersionId"), marker = v.tagName === "DeleteMarker";
      const latest = xmlText(v, "IsLatest") === "true";
      html += `<tr><td><span class="name">${icon(marker ? "trash" : fileIcon(key))}<span>${esc(key)} ${marker ? badge("warn", "Delete marker") : latest ? badge("ok", "Latest") : badge("", "Older")}<span class="sub">${esc(vid)}</span></span></span></td>
        <td class="num">${marker ? "" : size(xmlText(v, "Size"))}</td><td class="hide-sm when">${when(xmlText(v, "LastModified"))}</td>
        <td class="act"><div class="actions">${marker ? "" : iconBtn("download-simple", "Download this version", `data-get="${esc(key)}" data-vid="${esc(vid)}"`)}${iconBtn("trash", "Delete version", `data-rm="${esc(key)}" data-vid="${esc(vid)}"`, "danger")}</div></td></tr>`;
    }
  } else {
    const doc = await s3xml("GET", bucket, "", [["list-type", "2"], ["prefix", prefix], ["delimiter", "/"]]);
    for (const p of doc.getElementsByTagName("CommonPrefixes")) {
      const name = xmlText(p, "Prefix");
      html += `<tr><td><a class="name folder" href="#/b/${encodeURIComponent(bucket)}/${name.split("/").map(encodeURIComponent).join("/")}">${icon("folder")}${esc(name.slice(prefix.length))}</a></td><td class="num muted"></td><td class="hide-sm"></td><td class="act"></td></tr>`;
    }
    for (const c of doc.getElementsByTagName("Contents")) {
      const key = xmlText(c, "Key");
      if (key === prefix) continue;
      html += `<tr><td><span class="name${justWritten.has(key) ? " flashed" : ""}">${icon(fileIcon(key))}${esc(key.slice(prefix.length))}</span></td><td class="num">${size(xmlText(c, "Size"))}</td><td class="hide-sm when">${when(xmlText(c, "LastModified"))}</td>
        <td class="act"><div class="actions">${iconBtn("download-simple", "Download", `data-get="${esc(key)}"`)}${iconBtn("link", "Presigned URL", `data-share="${esc(key)}"`)}${iconBtn("trash", "Delete object", `data-rm="${esc(key)}"`, "danger")}</div></td></tr>`;
    }
  }
  $("#rows").innerHTML = html || emptyRow(4, "No objects yet", `Drop files above, or run <code>fsc cp ./data ALIAS/${esc(bucket)}/${esc(prefix)}</code>.`);
  justWritten = new Set();
  const objPath = k => `/${bucket}/${k}`;
  main.querySelectorAll("[data-get]").forEach(b => b.onclick = () => {
    let url = presign(objPath(b.dataset.get));
    if (b.dataset.vid) url += `&versionId=${encodeURIComponent(b.dataset.vid)}`;
    const a = document.createElement("a"); a.href = url; a.download = b.dataset.get.split("/").pop(); a.click();
  });
  main.querySelectorAll("[data-share]").forEach(b => b.onclick = async () => {
    const url = presign(objPath(b.dataset.share), 7 * 86400);
    const copied = await navigator.clipboard?.writeText(url).then(() => true, () => false);
    await dialog("Presigned URL", `<p class="muted">Anyone with this URL can download <code>${esc(b.dataset.share)}</code> for 7 days.${copied ? " Copied to your clipboard." : ""}</p><textarea readonly spellcheck="false" style="min-height:120px">${esc(url)}</textarea>`, "Done");
  });
  main.querySelectorAll("[data-rm]").forEach(b => b.onclick = async () => {
    const what = b.dataset.rm.split("/").pop() || b.dataset.rm;
    if (!await confirmDanger(`Delete ${what}?`, b.dataset.vid ? `This permanently removes version <span class="mono">${esc(b.dataset.vid)}</span>.` : "In a versioned bucket this adds a delete marker. Otherwise the object is removed for good.", b.dataset.vid ? "Delete version" : "Delete")) return;
    await guard(async () => { await s3("DELETE", bucket, b.dataset.rm, b.dataset.vid ? [["versionId", b.dataset.vid]] : []); toast(`Deleted ${what}`); reload(); });
  });
}

async function settings(main, bucket) {
  const get = async sub => { try { return await (await s3("GET", bucket, "", [[sub, ""]])).text(); } catch (e) { if (e.status === 404) return ""; throw e; } };
  const [ver, enc, pol, life, notif, lock] = await Promise.all(["versioning", "encryption", "policy", "lifecycle", "notification", "object-lock"].map(get));
  const vd = new DOMParser().parseFromString(ver || "<x/>", "application/xml");
  const status = xmlText(vd, "Status") || "Off";
  const encOn = enc.includes("SSEAlgorithm");
  let anon = "private";
  try { const p = JSON.parse(pol); const acts = p.Statement.flatMap(s => [].concat(s.Action)); anon = acts.includes("s3:PutObject") ? (acts.includes("s3:GetObject") ? "public" : "upload") : acts.includes("s3:GetObject") ? "download" : "custom"; } catch { anon = pol ? "custom" : "private"; }
  const verOn = status === "Enabled";
  const lockMode = (lock.match(/<Mode>(.*?)<\/Mode>/) || [])[1] || "";
  const lockFor = (lock.match(/<(Days|Years)>(\d+)</) || []).slice(1).reverse().join(" ").toLowerCase();
  const anonText = { private: "Only signed-in users can read or write.", download: "Anyone can list and download objects.", upload: "Anyone can upload objects, but not read them.", public: "Anyone can list, download and upload objects.", custom: "A hand-written policy is in place; edit it below." };
  main.innerHTML = pageHead(crumbs([["Buckets", "#/buckets"], [esc(bucket), `#/b/${encodeURIComponent(bucket)}/`], ["Settings"]])) + `
    <div class="grid">
      <div class="card"><div class="card-head">${icon("clock-counter-clockwise")}<h2>Versioning</h2>${badge(verOn ? "ok" : "", esc(status === "Off" ? "Off" : status))}</div>
        <p class="desc">Keeps every version of an object, so overwrites and deletes can be undone.</p>
        <div class="actions-row">${verOn ? `<button id="ver-off" ${lock ? "disabled title='Object lock requires versioning'" : ""}>Suspend</button>` : `<button id="ver-on">Turn on</button>`}</div></div>
      <div class="card"><div class="card-head">${icon("lock-simple")}<h2>Encryption</h2>${badge(encOn ? "ok" : "", encOn ? "SSE-S3" : "Off")}</div>
        <p class="desc">${encOn ? "New objects are encrypted at rest with a server-managed key." : "New objects are stored unencrypted unless the upload asks for encryption."}</p>
        <div class="actions-row">${encOn ? `<button id="enc-off">Turn off</button>` : `<button id="enc-on">Encrypt new objects</button>`}</div></div>
      <div class="card"><div class="card-head">${icon("users")}<h2>Anonymous access</h2>${badge(anon === "private" ? "" : "warn", anon[0].toUpperCase() + anon.slice(1))}</div>
        <p class="desc">${anonText[anon]}</p>
        <div class="actions-row"><select id="anon" aria-label="Anonymous access">${["private", "download", "upload", "public"].map(o => `<option value="${o}" ${o === anon ? "selected" : ""}>${o[0].toUpperCase() + o.slice(1)}</option>`).join("")}${anon === "custom" ? `<option value="custom" selected>Custom</option>` : ""}</select></div></div>
      <div class="card"><div class="card-head">${icon("lock-simple")}<h2>Object lock</h2>${badge(lock ? "ok" : "", lock ? "On" : "Off")}</div>
        <p class="desc">${lock ? (lockMode ? `Default retention: ${esc(lockMode.toLowerCase())} mode${lockFor ? ` for ${esc(lockFor)}` : ""}.` : "Objects can be locked; no default retention is set.") : "Object lock can only be chosen when a bucket is created."}</p></div>
    </div>
    <div class="card section"><div class="card-head">${icon("shield-check")}<h2>Bucket policy</h2></div><textarea id="pol" placeholder="No policy. Paste a JSON policy document to add one." spellcheck="false">${esc(pol)}</textarea>
      <div class="actions-row"><button id="pol-save">Save policy</button><button id="pol-del" class="danger">Remove policy</button></div></div>
    <div class="grid">
      <div class="card"><div class="card-head">${icon("clock")}<h2>Lifecycle rules</h2></div><textarea id="life" placeholder="No lifecycle rules. Paste a LifecycleConfiguration XML document." spellcheck="false">${esc(life)}</textarea>
        <div class="actions-row"><button id="life-save">Save rules</button><button id="life-del" class="danger">Remove rules</button></div></div>
      <div class="card"><div class="card-head"><h2>Event notifications</h2></div><textarea id="notif" placeholder="No event notifications. Paste a NotificationConfiguration XML document." spellcheck="false">${esc(notif)}</textarea>
        <div class="actions-row"><button id="notif-save">Save notifications</button></div></div>
    </div>`;
  const put = (sub, body) => guard(async () => { await s3("PUT", bucket, "", [[sub, ""]], {}, body); toast(`Saved ${sub} configuration`); settings(main, bucket); });
  const del = sub => guard(async () => { await s3("DELETE", bucket, "", [[sub, ""]]); toast(`Removed ${sub} configuration`); settings(main, bucket); });
  const on = (sel, fn) => { const el = $(sel); if (el) el.onclick = fn; };
  on("#ver-on", () => put("versioning", "<VersioningConfiguration><Status>Enabled</Status></VersioningConfiguration>"));
  on("#ver-off", () => put("versioning", "<VersioningConfiguration><Status>Suspended</Status></VersioningConfiguration>"));
  on("#enc-on", () => put("encryption", "<ServerSideEncryptionConfiguration><Rule><ApplyServerSideEncryptionByDefault><SSEAlgorithm>AES256</SSEAlgorithm></ApplyServerSideEncryptionByDefault></Rule></ServerSideEncryptionConfiguration>"));
  on("#enc-off", () => del("encryption"));
  $("#anon").onchange = e => {
    const p = e.target.value;
    if (p === "private") return del("policy");
    const bucketActs = { download: ["s3:GetBucketLocation", "s3:ListBucket"], upload: ["s3:GetBucketLocation", "s3:ListBucketMultipartUploads"], public: ["s3:GetBucketLocation", "s3:ListBucket", "s3:ListBucketMultipartUploads"] }[p];
    const objActs = { download: ["s3:GetObject"], upload: ["s3:AbortMultipartUpload", "s3:DeleteObject", "s3:ListMultipartUploadParts", "s3:PutObject"], public: ["s3:AbortMultipartUpload", "s3:DeleteObject", "s3:GetObject", "s3:ListMultipartUploadParts", "s3:PutObject"] }[p];
    if (!bucketActs) return;
    put("policy", JSON.stringify({ Version: "2012-10-17", Statement: [
      { Effect: "Allow", Principal: { AWS: ["*"] }, Action: bucketActs, Resource: [`arn:aws:s3:::${bucket}`] },
      { Effect: "Allow", Principal: { AWS: ["*"] }, Action: objActs, Resource: [`arn:aws:s3:::${bucket}/*`] }] }));
  };
  $("#pol-save").onclick = () => put("policy", $("#pol").value);
  $("#pol-del").onclick = () => del("policy");
  $("#life-save").onclick = () => put("lifecycle", $("#life").value);
  $("#life-del").onclick = () => del("lifecycle");
  $("#notif-save").onclick = () => put("notification", $("#notif").value || "<NotificationConfiguration/>");
}

async function identity(main, tab) {
  tab = tab || "users";
  const TABS = { users: "Users", groups: "Groups", policies: "Policies", "service accounts": "Service accounts" };
  main.innerHTML = pageHead("Identity") + `<div class="tabs" role="tablist">${Object.entries(TABS).map(([t, l]) => `<button role="tab" data-tab="${t}" class="${t === tab ? "active" : ""}">${l}</button>`).join("")}</div><div id="tab"><div class="loading">Loading…</div></div>`;
  main.querySelectorAll("[data-tab]").forEach(b => b.onclick = () => identity(main, b.dataset.tab));
  const el = $("#tab"), again = () => identity(main, tab);
  const policies = (await admin("policy/list")).policies;
  const list = items => items.length ? items.map(esc).join(", ") : `<span class="muted">None</span>`;
  const sub = (left, btn) => `<div class="subhead">${left || ""}<span class="spacer"></span>${btn}</div>`;
  if (tab === "users") {
    const users = (await admin("user/list")).users;
    el.innerHTML = sub(`<span class="muted">${users.length} user${users.length === 1 ? "" : "s"}</span>`, `<button id="add" class="primary">${icon("plus")}Add user</button>`) + `<div class="card flush"><table><thead><tr><th>Access key</th><th>Status</th><th class="hide-sm">Policies</th><th class="act"></th></tr></thead><tbody>
      ${users.map(u => `<tr><td><span class="name">${icon("key")}<span>${esc(u.accessKey)}${u.displayName ? `<span class="sub">${esc(u.displayName)}</span>` : ""}</span></span></td><td>${badge(u.status === "enabled" ? "ok" : "bad", u.status === "enabled" ? "Enabled" : "Disabled")}</td><td class="hide-sm">${list(u.policies)}</td>
        <td class="act"><div class="actions"><button data-pol="${esc(u.accessKey)}">Policies</button><button data-st="${esc(u.accessKey)}" data-to="${u.status === "enabled" ? "disabled" : "enabled"}">${u.status === "enabled" ? "Disable" : "Enable"}</button>${iconBtn("trash", "Delete user", `data-rm="${esc(u.accessKey)}"`, "danger")}</div></td></tr>`).join("") || emptyRow(4, "No users yet", `<div class="small">Add a user to give someone their own access key.</div>`)}
      </tbody></table></div>`;
    $("#add").onclick = async () => {
      const d = await dialog("Add user", `<label>Access key<input name="accessKey" required minlength="3" autofocus></label><label>Secret key<input name="secretKey" type="password" required minlength="8"></label><p class="hint">At least 8 characters.</p>
        <label>Policy<select name="policy"><option value="">None</option>${policies.map(p => `<option>${esc(p)}</option>`).join("")}</select></label>`, "Add user");
      if (d) await guard(async () => { await admin("user/add", { accessKey: d.accessKey, secretKey: d.secretKey, policies: d.policy ? [d.policy] : [] }); toast(`Added ${d.accessKey}`); again(); });
    };
    el.querySelectorAll("[data-st]").forEach(b => b.onclick = () => guard(async () => { await admin("user/status", { accessKey: b.dataset.st, status: b.dataset.to }); toast(`${b.dataset.to === "enabled" ? "Enabled" : "Disabled"} ${b.dataset.st}`); again(); }));
    el.querySelectorAll("[data-rm]").forEach(b => b.onclick = async () => { if (await confirmDanger(`Delete ${b.dataset.rm}?`, "The user's access key stops working immediately.", "Delete user")) await guard(async () => { await admin("user/remove", { accessKey: b.dataset.rm }); toast(`Deleted ${b.dataset.rm}`); again(); }); });
    el.querySelectorAll("[data-pol]").forEach(b => b.onclick = async () => {
      const u = users.find(x => x.accessKey === b.dataset.pol);
      const d = await dialog(`Policies for ${u.accessKey}`, policies.map(p => `<label class="check"><input type="checkbox" name="${esc(p)}" ${u.policies.includes(p) ? "checked" : ""}> ${esc(p)}</label>`).join("") || `<p class="muted">No policies exist yet.</p>`, "Save policies");
      if (!d) return;
      await guard(async () => {
        const want = policies.filter(p => d[p]), drop = u.policies.filter(p => !d[p]);
        if (drop.length) await admin("policy/detach", { policies: drop, user: u.accessKey });
        if (want.length) await admin("policy/attach", { policies: want, user: u.accessKey });
        toast("Policies saved"); again();
      });
    });
  } else if (tab === "groups") {
    const groups = (await admin("group/list")).groups;
    const infos = await Promise.all(groups.map(g => admin("group/info", null, [["group", g]])));
    el.innerHTML = sub(`<span class="muted">${infos.length} group${infos.length === 1 ? "" : "s"}</span>`, `<button id="add" class="primary">${icon("plus")}Add members</button>`) + `<div class="card flush"><table><thead><tr><th>Group</th><th>Members</th><th class="hide-sm">Policies</th><th class="act"></th></tr></thead><tbody>
      ${infos.map(g => `<tr><td><span class="name">${icon("users")}${esc(g.group)}</span></td><td>${list(g.members)}</td><td class="hide-sm">${list(g.policies)}</td><td class="act"><div class="actions"><button data-gp="${esc(g.group)}">Attach policy</button></div></td></tr>`).join("") || emptyRow(4, "No groups yet", `<div class="small">Adding members to a new group name creates the group.</div>`)}
      </tbody></table></div>`;
    $("#add").onclick = async () => {
      const d = await dialog("Add members to a group", `<label>Group<input name="group" required autofocus></label><label>Members<input name="members" required placeholder="alice, bob"></label><p class="hint">Access keys, separated by commas. A new group name creates the group.</p>`, "Add members");
      if (d) await guard(async () => { await admin("group/add", { group: d.group, members: d.members.split(",").map(s => s.trim()).filter(Boolean) }); toast(`Added members to ${d.group}`); again(); });
    };
    el.querySelectorAll("[data-gp]").forEach(b => b.onclick = async () => {
      const d = await dialog(`Attach a policy to ${b.dataset.gp}`, `<label>Policy<select name="p">${policies.map(p => `<option>${esc(p)}</option>`).join("")}</select></label>`, "Attach policy");
      if (d) await guard(async () => { await admin("policy/attach", { policies: [d.p], group: b.dataset.gp }); toast("Policy attached"); again(); });
    });
  } else if (tab === "policies") {
    el.innerHTML = sub(`<span class="muted">${policies.length} polic${policies.length === 1 ? "y" : "ies"}</span>`, `<button id="add" class="primary">${icon("plus")}Create policy</button>`) + `<div class="card flush"><table><thead><tr><th>Name</th><th class="act"></th></tr></thead><tbody>
      ${policies.map(p => `<tr><td><span class="name">${icon("shield-check")}${esc(p)}</span></td><td class="act"><div class="actions"><button data-view="${esc(p)}">View</button></div></td></tr>`).join("") || emptyRow(2, "No policies yet")}</tbody></table></div>`;
    $("#add").onclick = async () => {
      const d = await dialog("Create policy", `<label>Name<input name="name" required autofocus></label><label>Policy document (JSON)<textarea name="policy" spellcheck="false">{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":["s3:GetObject"],"Resource":["arn:aws:s3:::my-bucket/*"]}]}</textarea></label>`, "Create policy");
      if (d) await guard(async () => { await admin("policy/add", { name: d.name, policy: d.policy }); toast(`Created ${d.name}`); again(); });
    };
    el.querySelectorAll("[data-view]").forEach(b => b.onclick = async () => {
      const r = await admin("policy/info", null, [["name", b.dataset.view]]);
      await dialog(b.dataset.view, `<textarea readonly spellcheck="false">${esc(JSON.stringify(r.policy, null, 2))}</textarea>`, "Close");
    });
  } else {
    const me = creds().ak;
    const accts = (await admin("svcacct/list", null, [["parent", me]])).accounts;
    el.innerHTML = sub(`<span class="muted">Service accounts belonging to <b>${esc(me)}</b></span>`, `<button id="add" class="primary">${icon("plus")}Create service account</button>`) + `<div class="card flush"><table><thead><tr><th>Access key</th><th class="hide-sm">Name</th><th>Status</th><th class="act"></th></tr></thead><tbody>
      ${accts.map(a => `<tr><td><span class="name">${icon("key")}${esc(a.accessKey)}</span></td><td class="hide-sm">${esc(a.name) || `<span class="muted">Unnamed</span>`}</td><td>${badge(a.status === "enabled" ? "ok" : "bad", a.status === "enabled" ? "Enabled" : "Disabled")}</td><td class="act"><div class="actions">${iconBtn("trash", "Delete service account", `data-rm="${esc(a.accessKey)}"`, "danger")}</div></td></tr>`).join("") || emptyRow(4, "No service accounts yet", `<div class="small">Service accounts give apps their own keys with your permissions or fewer.</div>`)}</tbody></table></div>`;
    $("#add").onclick = async () => {
      const d = await dialog("Create service account", `<label>Name<input name="name" autofocus placeholder="backup-job"></label><label>Restricting policy (optional JSON)<textarea name="policy" spellcheck="false" placeholder="Leave empty to inherit all of your permissions."></textarea></label>`, "Create service account");
      if (!d) return;
      await guard(async () => {
        const r = await admin("svcacct/add", { name: d.name, policy: d.policy || undefined });
        await dialog("Service account created", `<p class="muted">Copy the secret key now. It won't be shown again.</p><label>Access key<input readonly class="mono" value="${esc(r.accessKey)}"></label><label>Secret key<input readonly class="mono" value="${esc(r.secretKey)}"></label>`, "Done");
        again();
      });
    };
    el.querySelectorAll("[data-rm]").forEach(b => b.onclick = async () => { if (await confirmDanger("Delete this service account?", `Apps using <span class="mono">${esc(b.dataset.rm)}</span> lose access immediately.`, "Delete service account")) await guard(async () => { await admin("svcacct/remove", { accessKey: b.dataset.rm }); toast("Service account deleted"); again(); }); });
  }
}

async function monitoring(main) {
  main.innerHTML = pageHead("Monitoring", `<button id="refresh">Refresh</button>`) + `<div id="mon" class="loading">Loading…</div>`;
  $("#refresh").onclick = () => monitoring(main);
  const tok = await admin("prometheus/token");
  const text = await (await fetch(tok.path, { headers: tok.public ? {} : { authorization: `Bearer ${tok.token}` } })).text();
  const series = {};
  for (const line of text.split("\n")) {
    const m = line.match(/^([a-zA-Z0-9_:]+)(?:\{([^}]*)\})? (.+)$/);
    if (!m) continue;
    const labels = Object.fromEntries([...(m[2] || "").matchAll(/(\w+)="([^"]*)"/g)].map(x => [x[1], x[2]]));
    (series[m[1]] ||= []).push({ labels, v: Number(m[3]) });
  }
  const one = n => series[n]?.[0]?.v ?? 0;
  const apis = (series.minio_s3_requests_total || []).map(s => ({ api: s.labels.api, n: s.v,
    e4: series.minio_s3_requests_4xx_errors_total?.find(x => x.labels.api === s.labels.api)?.v || 0,
    e5: series.minio_s3_requests_5xx_errors_total?.find(x => x.labels.api === s.labels.api)?.v || 0 })).sort((a, b) => b.n - a.n);
  const max = Math.max(1, ...apis.map(a => a.n));
  const bytes = n => { const [v, u] = size(n).split(" "); return `${v}<span class="unit">${u}</span>`; };
  $("#mon").outerHTML = `<div class="strip">
      <div><div class="l">Requests</div><div class="v">${apis.reduce((a, x) => a + x.n, 0).toLocaleString()}</div></div>
      <div><div class="l">In flight</div><div class="v">${one("minio_s3_requests_inflight_total").toLocaleString()}</div></div>
      <div><div class="l">Received</div><div class="v">${bytes(one("minio_s3_traffic_received_bytes"))}</div></div>
      <div><div class="l">Sent</div><div class="v">${bytes(one("minio_s3_traffic_sent_bytes"))}</div></div>
    </div>
    <div class="card flush"><div class="card-head"><h2>Requests by API</h2></div><table><thead><tr><th>API</th><th class="num">Requests</th><th class="num">4xx</th><th class="num">5xx</th><th class="hide-sm" style="width:30%">Share</th></tr></thead><tbody>
    ${apis.map(a => `<tr><td><span class="name">${esc(a.api)}</span></td><td class="num">${a.n.toLocaleString()}</td><td class="num ${a.e4 ? "" : "muted"}">${a.e4.toLocaleString()}</td><td class="num">${a.e5 ? `${badge("bad", a.e5.toLocaleString())}` : `<span class="muted">0</span>`}</td><td class="hide-sm"><div class="bar"><div style="width:${(a.n / max * 100).toFixed(1)}%"></div></div></td></tr>`).join("") || emptyRow(5, "No requests counted yet")}
    </tbody></table><div class="foot caption">Prometheus endpoint: <code>${esc(location.origin + tok.path)}</code>. Generate a scrape config with <code>fsc admin prometheus generate ALIAS</code>.</div></div>`;
}

// ---------------------------------------------------------------- router
async function route() {
  const main = $("#main");
  const [path, qs] = (location.hash.slice(1) || "/").split("?");
  const opts = new URLSearchParams(qs || "");
  const parts = path.split("/").filter(Boolean).map(decodeURIComponent);
  const view = parts[0] === "b" ? "buckets" : parts[0] || "overview";
  document.querySelectorAll(".nav a").forEach(a => a.classList.toggle("active", a.dataset.view === view));
  try {
    if (parts[0] === "b") await browser(main, parts[1], parts.slice(2).map(p => p + "/").join(""), opts);
    else if (view === "buckets") await bucketsView(main);
    else if (view === "identity") await identity(main);
    else if (view === "monitoring") await monitoring(main);
    else await overview(main);
  } catch (e) {
    if (e.status === 403 && e.code === "InvalidAccessKeyId") return logout();
    main.innerHTML = pageHead("Couldn't load this page") + `<div class="card"><p class="error">${esc(e.message)}</p><div class="actions-row"><button id="retry">Try again</button></div></div>`;
    $("#retry").onclick = route;
  }
}
function logout() { sessionStorage.removeItem("fs-creds"); show(); }
function show() {
  const signedIn = !!creds().ak;
  $("#login").classList.toggle("hidden", signedIn);
  $("#app").classList.toggle("hidden", !signedIn);
  if (signedIn) { $("#who").textContent = creds().ak; $("#who-icon").innerHTML = icon("key"); route(); }
}
$("#login-form").onsubmit = async e => {
  e.preventDefault();
  sessionStorage.setItem("fs-creds", JSON.stringify({ ak: $("#ak").value.trim(), sk: $("#sk").value }));
  try { await s3("GET"); $("#login-error").textContent = ""; show(); }
  catch (err) { sessionStorage.removeItem("fs-creds"); $("#login-error").textContent = err.code === "InvalidAccessKeyId" || err.code === "SignatureDoesNotMatch" ? "Wrong access key or secret key." : err.message; }
};
$("#logout").onclick = logout;
window.addEventListener("hashchange", route);
show();
