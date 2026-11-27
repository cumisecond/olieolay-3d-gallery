/**
 * Cloudflare Worker — olieolay.co.uk 3D Dual-Wing Virtual Gallery (v2, HARDENED 21 Nov 2026)
 * Left Wing: Single Photographs | Right Wing: Photo Stories / Series
 * Stack: Cloudflare Workers + Static Assets + D1 (Metadata) + R2 (WebP Media)
 *
 * Hardening (lihat SECURITY-AUDIT-2026-11-21.md):
 * - Password dibandingkan constant-time via digest SHA-256
 * - Kunci HMAC sesi diturunkan (SHA-256 + label domain), BUKAN ADMIN_PASSWORD mentah; TTL sesi 12 jam
 * - Sesi dikirim sebagai cookie HttpOnly; Secure; SameSite=Strict (Bearer tetap didukung untuk API client)
 * - Rate-limit login per IP berbasis D1 (login_guard): 5x gagal / 15 mnt -> kunci 15 mnt (429)
 * - CSRF: cek Origin untuk request bermutasi pada /api/admin/*
 * - Upload: maks 10 MB + validasi magic bytes (WebP/JPEG/PNG) + nama file crypto.randomUUID()
 * - /media/*: hanya key photos/<file> yang ketat, wajib ada di D1, draft (published=0) wajib admin
 * - CORS admin hanya origin olieolay.co.uk; security headers lengkap; error detail hanya di console server
 * - Validasi panjang/tipe semua payload POST/PUT
 */

const ALLOWED_ORIGINS = ["https://olieolay.co.uk", "https://www.olieolay.co.uk"];
const SESSION_TTL_MS = 12 * 60 * 60 * 1000; // 12 jam
const MAX_FILE_BYTES = 10 * 1024 * 1024; // 10 MB
const MAX_AUDIO_BYTES = 12 * 1024 * 1024; // 12 MB untuk backsound
const MAX_PROFILE_BYTES = 5 * 1024 * 1024; // 5 MB untuk foto profil
const LOGIN_MAX_FAILS = 5;

// Efek instan (canvas, non-destruktif) — daftar tunggal untuk profilePublic & PUT
const EFFECTS = ["original", "mosaic", "halftone", "duotone", "grain", "glitch", "sketch",
  "wpap", "cartoon", "popart", "sepia", "bw", "thermal", "silhouette", "neon"];

// Gaya AI generatif (Workers AI img2img) — hasil disimpan terpisah, file asli utuh
const AI_STYLES = {
  caricature: { label: "Karikatur", strength: 0.72, prompt: "exaggerated caricature portrait of the same person, big expressive smile, enlarged nose and facial features, humorous cartoon illustration, bold outlines, vibrant colors, head and shoulders portrait, plain background" },
  wpap: { label: "WPAP", strength: 0.7, prompt: "WPAP style portrait, Wedha's Pop Art Portrait, geometric faceted polygons, bold flat vibrant colors, sharp angular shapes, pop art illustration, same person, same pose, head and shoulders portrait" },
  anime: { label: "Anime", strength: 0.65, prompt: "anime style portrait, Japanese animation illustration, clean cel shading, vibrant colors, expressive detailed eyes, same person, same pose, head and shoulders portrait" },
  watercolor: { label: "Lukisan Cat Air", strength: 0.6, prompt: "watercolor painting portrait, soft watercolor washes, artistic brush strokes, gentle colors, paper texture, same person, same pose, head and shoulders portrait" },
  popart: { label: "Pop Art", strength: 0.65, prompt: "pop art portrait in the style of Andy Warhol, bold screen print, high contrast, bright neon colors, halftone dots, same person, same pose, head and shoulders portrait" },
};
const AI_NEGATIVE = "photograph, realistic, blurry, deformed, distorted face, extra limbs, extra fingers, text, watermark, logo, low quality";
const AI_DAILY_LIMIT = 10;
const LOGIN_WINDOW_MS = 15 * 60 * 1000;
const LOGIN_LOCK_MS = 15 * 60 * 1000;
const SESSION_COOKIE = "admin_session";

const PERMISSIONS_POLICY = "camera=(), microphone=(), geolocation=(), payment=(), usb=(), interest-cohort=()";
const CSP_API = "default-src 'none'; sandbox; frame-ancestors 'none'";
const CSP_MEDIA = "default-src 'none'; sandbox";
const CSP_HTML = "default-src 'self'; script-src 'self' 'unsafe-inline' https://cdn.jsdelivr.net; style-src 'self' 'unsafe-inline' https://fonts.googleapis.com; font-src 'self' https://fonts.gstatic.com data:; img-src 'self' data: blob: https://i.ytimg.com; media-src 'self' blob:; frame-src https://www.youtube-nocookie.com; connect-src 'self'; worker-src 'self' blob:; object-src 'none'; base-uri 'self'; form-action 'self'; frame-ancestors 'none'";
const CSP_ADMIN = "default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline' https://fonts.googleapis.com; font-src 'self' https://fonts.gstatic.com data:; img-src 'self' data: blob: https://i.ytimg.com; media-src 'self' blob:; connect-src 'self'; object-src 'none'; base-uri 'self'; form-action 'self'; frame-ancestors 'none'";

function baseSecurityHeaders(csp) {
  return {
    "Content-Security-Policy": csp,
    "Strict-Transport-Security": "max-age=31536000; includeSubDomains; preload",
    "X-Frame-Options": "DENY",
    "X-Content-Type-Options": "nosniff",
    "Referrer-Policy": "strict-origin-when-cross-origin",
    "Permissions-Policy": PERMISSIONS_POLICY,
  };
}

function corsFor(request, admin) {
  const origin = request.headers.get("Origin") || "";
  const h = {};
  if (admin) {
    if (ALLOWED_ORIGINS.includes(origin)) {
      h["Access-Control-Allow-Origin"] = origin;
      h["Access-Control-Allow-Credentials"] = "true";
      h["Vary"] = "Origin";
    }
    h["Access-Control-Allow-Methods"] = "GET, POST, PUT, DELETE, OPTIONS";
    h["Access-Control-Allow-Headers"] = "Content-Type, Authorization";
  } else {
    h["Access-Control-Allow-Origin"] = "*";
    h["Access-Control-Allow-Methods"] = "GET, HEAD, OPTIONS";
    h["Access-Control-Allow-Headers"] = "Content-Type";
  }
  return h;
}

function json(request, data, status = 200, opts = {}) {
  const admin = !!opts.admin;
  const headers = {
    "Content-Type": "application/json; charset=utf-8",
    ...baseSecurityHeaders(CSP_API),
    ...corsFor(request, admin),
  };
  if (admin) {
    headers["Cache-Control"] = "no-store";
    headers["X-Robots-Tag"] = "noindex, nofollow";
  }
  if (opts.retryAfter) headers["Retry-After"] = String(opts.retryAfter);
  if (opts.setCookie) headers["Set-Cookie"] = opts.setCookie;
  return new Response(JSON.stringify(data), { status, headers });
}

function slugify(str) {
  return String(str || "")
    .toLowerCase()
    .normalize("NFD")
    .replace(/[\u0300-\u036f]/g, "")
    .replace(/[^a-z0-9]+/g, "-")
    .replace(/^-+|-+$/g, "")
    .slice(0, 60) || "item";
}

/* ---------- Validasi input ---------- */
class BadInput extends Error {}
function vStr(value, max, field, { required = false } = {}) {
  const s = value == null ? "" : String(value).trim();
  if (required && !s) throw new BadInput(`Field ${field} wajib diisi.`);
  if (s.length > max) throw new BadInput(`Field ${field} melebihi batas ${max} karakter.`);
  return s;
}
function vYear(value) {
  const s = vStr(value, 4, "year");
  if (s && !/^\d{4}$/.test(s)) throw new BadInput("Field year harus 4 digit angka.");
  return s || String(new Date().getFullYear());
}
function vInt(value, min, max, field) {
  const n = Number(value);
  if (!Number.isFinite(n) || !Number.isInteger(n) || n < min || n > max) throw new BadInput(`Field ${field} tidak valid.`);
  return n;
}

/* ---------- Sesi: HMAC dengan kunci turunan ---------- */
const enc = new TextEncoder();
async function sha256Bytes(text) {
  return new Uint8Array(await crypto.subtle.digest("SHA-256", enc.encode(text)));
}
async function derivedHmacKey(secret) {
  const digest = await crypto.subtle.digest("SHA-256", enc.encode("olieolay-session-hmac-v1\0" + secret));
  return crypto.subtle.importKey("raw", digest, { name: "HMAC", hash: "SHA-256" }, false, ["sign", "verify"]);
}
function constantTimeEqual(a, b) {
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) diff |= a[i] ^ b[i];
  return diff === 0;
}
async function passwordMatches(input, secret) {
  if (typeof input !== "string" || input.length === 0 || input.length > 256) return false;
  const [a, b] = await Promise.all([sha256Bytes(input), sha256Bytes(secret)]);
  return constantTimeEqual(a, b);
}
async function signToken(payloadObj, secret) {
  const payload = btoa(unescape(encodeURIComponent(JSON.stringify(payloadObj))))
    .replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
  const key = await derivedHmacKey(secret);
  const sigBuf = await crypto.subtle.sign("HMAC", key, enc.encode(payload));
  const sig = btoa(String.fromCharCode(...new Uint8Array(sigBuf)))
    .replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
  return `${payload}.${sig}`;
}
async function verifyToken(token, secret) {
  if (!token || !secret || !token.includes(".")) return null;
  try {
    const [payload, sig] = token.split(".");
    const key = await derivedHmacKey(secret);
    const sigBytes = Uint8Array.from(
      atob(sig.replace(/-/g, "+").replace(/_/g, "/") + "===".slice((sig.length + 3) % 4)),
      (c) => c.charCodeAt(0)
    );
    const valid = await crypto.subtle.verify("HMAC", key, sigBytes, enc.encode(payload));
    if (!valid) return null;
    const decoded = JSON.parse(
      decodeURIComponent(escape(atob(payload.replace(/-/g, "+").replace(/_/g, "/"))))
    );
    if (decoded.exp && Date.now() > decoded.exp) return null;
    if (decoded.role !== "admin") return null;
    return decoded;
  } catch {
    return null;
  }
}
function tokenFromRequest(request) {
  const auth = request.headers.get("Authorization") || "";
  if (auth.startsWith("Bearer ")) return { token: auth.slice(7).trim(), via: "bearer" };
  const cookie = request.headers.get("Cookie") || "";
  for (const part of cookie.split(";")) {
    const [k, ...rest] = part.trim().split("=");
    if (k === SESSION_COOKIE) return { token: rest.join("=").trim(), via: "cookie" };
  }
  return { token: "", via: null };
}
function originAllowed(request) {
  const origin = request.headers.get("Origin");
  if (!origin) return true; // klien non-browser (curl/API) tanpa Origin
  return ALLOWED_ORIGINS.includes(origin);
}
async function requireAdmin(request, env) {
  const secret = env.ADMIN_PASSWORD;
  if (!secret) {
    return { ok: false, response: json(request, { error: "ADMIN_PASSWORD belum diset di server." }, 500, { admin: true }) };
  }
  // CSRF: request bermutasi wajib Origin yang diizinkan (bila Origin dikirim browser)
  if (!["GET", "HEAD", "OPTIONS"].includes(request.method) && !originAllowed(request)) {
    return { ok: false, response: json(request, { error: "Origin tidak diizinkan." }, 403, { admin: true }) };
  }
  const { token, via } = tokenFromRequest(request);
  const session = await verifyToken(token, secret);
  if (!session) {
    return { ok: false, response: json(request, { error: "Sesi tidak valid atau telah berakhir. Silakan login ulang." }, 401, { admin: true }) };
  }
  return { ok: true, session, via };
}
function sessionCookie(token) {
  return `${SESSION_COOKIE}=${token}; HttpOnly; Secure; SameSite=Strict; Path=/; Max-Age=${Math.floor(SESSION_TTL_MS / 1000)}`;
}
function clearedCookie() {
  return `${SESSION_COOKIE}=; HttpOnly; Secure; SameSite=Strict; Path=/; Max-Age=0`;
}

/* ---------- Rate limit login (D1: login_guard) ---------- */
function clientIp(request) {
  return (request.headers.get("CF-Connecting-IP") || request.headers.get("X-Forwarded-For") || "unknown").split(",")[0].trim().slice(0, 64);
}
async function loginGuardCheck(env, ip) {
  try {
    await env.DB.prepare(
      "CREATE TABLE IF NOT EXISTS login_guard (ip TEXT PRIMARY KEY, fails INTEGER NOT NULL DEFAULT 0, window_start INTEGER NOT NULL DEFAULT 0, locked_until INTEGER NOT NULL DEFAULT 0)"
    ).run();
    const row = await env.DB.prepare("SELECT fails, window_start, locked_until FROM login_guard WHERE ip = ?").bind(ip).first();
    const now = Date.now();
    if (row && row.locked_until > now) {
      return { locked: true, retryAfter: Math.ceil((row.locked_until - now) / 1000) };
    }
    return { locked: false, row };
  } catch (err) {
    console.error("loginGuardCheck error:", String(err));
    return { locked: false, row: null }; // fail-open agar admin sah tidak terkunci oleh error infra
  }
}
async function loginGuardFail(env, ip, prev) {
  try {
    const now = Date.now();
    let fails = 1;
    let windowStart = now;
    if (prev && now - prev.window_start < LOGIN_WINDOW_MS) {
      fails = (prev.fails || 0) + 1;
      windowStart = prev.window_start;
    }
    const lockedUntil = fails >= LOGIN_MAX_FAILS ? now + LOGIN_LOCK_MS : 0;
    await env.DB.prepare(
      "INSERT INTO login_guard (ip, fails, window_start, locked_until) VALUES (?, ?, ?, ?) ON CONFLICT(ip) DO UPDATE SET fails = excluded.fails, window_start = excluded.window_start, locked_until = excluded.locked_until"
    ).bind(ip, fails, windowStart, lockedUntil).run();
    return lockedUntil > now ? Math.ceil((lockedUntil - now) / 1000) : 0;
  } catch (err) {
    console.error("loginGuardFail error:", String(err));
    return 0;
  }
}
async function loginGuardClear(env, ip) {
  try {
    await env.DB.prepare("DELETE FROM login_guard WHERE ip = ?").bind(ip).run();
  } catch (err) {
    console.error("loginGuardClear error:", String(err));
  }
}

/* ---------- Profil & Landing (D1: site_profile, satu baris id=1) ---------- */
async function ensureProfile(env) {
  await env.DB.prepare(
    `CREATE TABLE IF NOT EXISTS site_profile (
      id INTEGER PRIMARY KEY CHECK (id = 1),
      display_name TEXT NOT NULL DEFAULT 'OLIEOLAY',
      subtitle TEXT NOT NULL DEFAULT 'CULTURAL & EDITORIAL PHOTOGRAPHY',
      bio TEXT NOT NULL DEFAULT 'Fotografi dokumenter, budaya Nusantara, dan editorial visual — merangkai cahaya, manusia, dan tempat menjadi arsip yang hidup.',
      location_tag TEXT NOT NULL DEFAULT 'INDONESIA',
      portrait_key TEXT,
      portrait_position TEXT NOT NULL DEFAULT 'center',
      cta_label TEXT NOT NULL DEFAULT 'ENTER GALLERY',
      portrait_scale REAL NOT NULL DEFAULT 1,
      portrait_dx REAL NOT NULL DEFAULT 0,
      portrait_dy REAL NOT NULL DEFAULT 0,
      portrait_effect TEXT NOT NULL DEFAULT 'original',
      portrait_ai_key TEXT,
      portrait_ai_style TEXT,
      updated_at TEXT NOT NULL DEFAULT ''
    )`
  ).run();
  await env.DB.prepare("CREATE TABLE IF NOT EXISTS ai_generations (day TEXT PRIMARY KEY, count INTEGER NOT NULL DEFAULT 0)").run();
  await env.DB.prepare("INSERT OR IGNORE INTO site_profile (id, updated_at) VALUES (1, '')").run();
}
function profilePublic(row) {
  const r = row || {};
  const updatedAt = r.updated_at || "";
  return {
    display_name: r.display_name || "OLIEOLAY",
    subtitle: r.subtitle || "CULTURAL & EDITORIAL PHOTOGRAPHY",
    bio: r.bio || "",
    location_tag: r.location_tag || "INDONESIA",
    portrait_url: r.portrait_key
      ? `/media/${encodeURIComponent(r.portrait_key)}?v=${encodeURIComponent(updatedAt)}`
      : null,
    portrait_position: ["top", "center", "bottom"].includes(r.portrait_position) ? r.portrait_position : "center",
    portrait_scale: Number.isFinite(Number(r.portrait_scale)) ? Math.min(3, Math.max(1, Number(r.portrait_scale))) : 1,
    portrait_dx: Number.isFinite(Number(r.portrait_dx)) ? Math.min(1, Math.max(-1, Number(r.portrait_dx))) : 0,
    portrait_dy: Number.isFinite(Number(r.portrait_dy)) ? Math.min(1, Math.max(-1, Number(r.portrait_dy))) : 0,
    portrait_effect: EFFECTS.includes(r.portrait_effect) ? r.portrait_effect : "original",
    portrait_ai_url: r.portrait_ai_key
      ? `/media/${encodeURIComponent(r.portrait_ai_key)}?v=${encodeURIComponent(updatedAt)}`
      : null,
    portrait_ai_style: Object.keys(AI_STYLES).includes(r.portrait_ai_style) ? r.portrait_ai_style : null,
    cta_label: r.cta_label || "ENTER GALLERY",
    updated_at: updatedAt,
  };
}

/* ---------- Upload: magic bytes ---------- */
function detectImage(bytes) {
  if (bytes.length >= 12 &&
      bytes[0] === 0x52 && bytes[1] === 0x49 && bytes[2] === 0x46 && bytes[3] === 0x46 &&
      bytes[8] === 0x57 && bytes[9] === 0x45 && bytes[10] === 0x42 && bytes[11] === 0x50) {
    return { ext: "webp", type: "image/webp" };
  }
  if (bytes.length >= 3 && bytes[0] === 0xFF && bytes[1] === 0xD8 && bytes[2] === 0xFF) {
    return { ext: "jpg", type: "image/jpeg" };
  }
  if (bytes.length >= 8 &&
      bytes[0] === 0x89 && bytes[1] === 0x50 && bytes[2] === 0x4E && bytes[3] === 0x47 &&
      bytes[4] === 0x0D && bytes[5] === 0x0A && bytes[6] === 0x1A && bytes[7] === 0x0A) {
    return { ext: "png", type: "image/png" };
  }
  return null;
}
const MEDIA_TYPES = { webp: "image/webp", jpg: "image/jpeg", jpeg: "image/jpeg", png: "image/png" };

/* ---------- Backsound: deteksi audio via magic bytes ---------- */
function detectAudio(bytes) {
  // MP3 dengan tag ID3
  if (bytes.length >= 3 && bytes[0] === 0x49 && bytes[1] === 0x44 && bytes[2] === 0x33) {
    return { ext: "mp3", type: "audio/mpeg" };
  }
  // MP3 frame sync (0xFF 0xFB / 0xF3 / 0xF2)
  if (bytes.length >= 2 && bytes[0] === 0xFF && (bytes[1] === 0xFB || bytes[1] === 0xF3 || bytes[1] === 0xF2)) {
    return { ext: "mp3", type: "audio/mpeg" };
  }
  // OGG container ("OggS")
  if (bytes.length >= 4 && bytes[0] === 0x4F && bytes[1] === 0x67 && bytes[2] === 0x67 && bytes[3] === 0x53) {
    return { ext: "ogg", type: "audio/ogg" };
  }
  // WebM (EBML header)
  if (bytes.length >= 4 && bytes[0] === 0x1A && bytes[1] === 0x45 && bytes[2] === 0xDF && bytes[3] === 0xA3) {
    return { ext: "webm", type: "audio/webm" };
  }
  // M4A/MP4 ("ftyp" di offset 4)
  if (bytes.length >= 8 && bytes[4] === 0x66 && bytes[5] === 0x74 && bytes[6] === 0x79 && bytes[7] === 0x70) {
    return { ext: "m4a", type: "audio/mp4" };
  }
  return null;
}
const AUDIO_TYPES = { mp3: "audio/mpeg", ogg: "audio/ogg", webm: "audio/webm", m4a: "audio/mp4" };
const VIDEO_TYPES = { mp4: "video/mp4", webm: "video/webm", mov: "video/quicktime" };
const VIDEO_MIMES = { "video/mp4": "mp4", "video/webm": "webm", "video/quicktime": "mov" };
const VIDEO_PART_SIZE = 8 * 1024 * 1024; // 8 MB per bagian (R2 multipart: min 5 MB kecuali terakhir)
const VIDEO_MAX_SIZE = 1024 * 1024 * 1024; // 1 GB

export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    const { pathname } = url;
    const isAdminPath = pathname === "/api/admin/login" || pathname.startsWith("/api/admin/");

    if (request.method === "OPTIONS") {
      return new Response(null, { status: 204, headers: { ...baseSecurityHeaders(CSP_API), ...corsFor(request, isAdminPath) } });
    }

    // 1. MEDIA PROXY DARI R2 (/media/<key>) — foto & audio backsound terdaftar di D1
    if (pathname.startsWith("/media/")) {
      let key = "";
      try { key = decodeURIComponent(pathname.slice("/media/".length)); } catch { return new Response("Bad key", { status: 400 }); }

      // 1a. AUDIO BACKSOUND (/media/audio/<file>) — wajib terdaftar di audio_tracks, dukung Range/206
      if (key.startsWith("audio/")) {
        if (!/^audio\/[A-Za-z0-9][A-Za-z0-9._-]*$/.test(key) || key.includes("..")) {
          return new Response("Not found", { status: 404, headers: baseSecurityHeaders(CSP_MEDIA) });
        }
        const aExt = (key.split(".").pop() || "").toLowerCase();
        if (!AUDIO_TYPES[aExt]) return new Response("Not found", { status: 404, headers: baseSecurityHeaders(CSP_MEDIA) });
        let trackRow = null;
        try {
          trackRow = await env.DB.prepare("SELECT id FROM audio_tracks WHERE r2_key = ?").bind(key).first();
        } catch (err) {
          console.error("audio lookup error:", String(err));
          return new Response("Server error", { status: 500, headers: baseSecurityHeaders(CSP_MEDIA) });
        }
        if (!trackRow) return new Response("Audio not found", { status: 404, headers: baseSecurityHeaders(CSP_MEDIA) });
        const head = await env.GALLERY_BUCKET.head(key);
        if (!head) return new Response("Audio not found", { status: 404, headers: baseSecurityHeaders(CSP_MEDIA) });
        const size = head.size;
        const aHeaders = new Headers(baseSecurityHeaders(CSP_MEDIA));
        aHeaders.set("Content-Type", AUDIO_TYPES[aExt]);
        aHeaders.set("Accept-Ranges", "bytes");
        aHeaders.set("etag", head.httpEtag);
        aHeaders.set("Cache-Control", "public, max-age=31536000, immutable");

        const rangeHeader = request.headers.get("Range") || "";
        const m = rangeHeader.match(/^bytes=(\d*)-(\d*)$/);
        if (m && (m[1] !== "" || m[2] !== "")) {
          let start, end;
          if (m[1] === "") { // suffix: -N byte terakhir
            const suffix = Number(m[2]);
            if (!Number.isFinite(suffix) || suffix <= 0) {
              aHeaders.set("Content-Range", `bytes */${size}`);
              return new Response(null, { status: 416, headers: aHeaders });
            }
            start = Math.max(0, size - suffix);
            end = size - 1;
          } else {
            start = Number(m[1]);
            end = m[2] === "" ? size - 1 : Math.min(Number(m[2]), size - 1);
          }
          if (!Number.isFinite(start) || !Number.isFinite(end) || start > end || start >= size) {
            aHeaders.set("Content-Range", `bytes */${size}`);
            return new Response(null, { status: 416, headers: aHeaders });
          }
          const part = await env.GALLERY_BUCKET.get(key, { range: { offset: start, length: end - start + 1 } });
          if (!part) return new Response("Audio not found", { status: 404, headers: baseSecurityHeaders(CSP_MEDIA) });
          aHeaders.set("Content-Range", `bytes ${start}-${end}/${size}`);
          aHeaders.set("Content-Length", String(end - start + 1));
          return new Response(request.method === "HEAD" ? null : part.body, { status: 206, headers: aHeaders });
        }
        aHeaders.set("Content-Length", String(size));
        if (request.method === "HEAD") return new Response(null, { status: 200, headers: aHeaders });
        const obj = await env.GALLERY_BUCKET.get(key);
        if (!obj) return new Response("Audio not found", { status: 404, headers: baseSecurityHeaders(CSP_MEDIA) });
        return new Response(obj.body, { status: 200, headers: aHeaders });
      }

      // 1b. FOTO PROFIL (/media/photos/profile/<file>) — publik, wajib terdaftar di site_profile
      if (key.startsWith("photos/profile/")) {
        if (!/^photos\/profile\/[A-Za-z0-9][A-Za-z0-9._-]*$/.test(key) || key.includes("..")) {
          return new Response("Not found", { status: 404, headers: baseSecurityHeaders(CSP_MEDIA) });
        }
        let prRow = null;
        try {
          prRow = await env.DB.prepare("SELECT id FROM site_profile WHERE portrait_key = ? OR portrait_ai_key = ?").bind(key, key).first();
        } catch (err) {
          console.error("profile media lookup error:", String(err));
          return new Response("Server error", { status: 500, headers: baseSecurityHeaders(CSP_MEDIA) });
        }
        if (!prRow) return new Response("Image not found", { status: 404, headers: baseSecurityHeaders(CSP_MEDIA) });
        const pObj = await env.GALLERY_BUCKET.get(key);
        if (!pObj) return new Response("Image not found", { status: 404, headers: baseSecurityHeaders(CSP_MEDIA) });
        const pExt = (key.split(".").pop() || "").toLowerCase();
        const pHeaders = new Headers(baseSecurityHeaders(CSP_MEDIA));
        pHeaders.set("Content-Type", MEDIA_TYPES[pExt] || "image/webp");
        pHeaders.set("etag", pObj.httpEtag);
        pHeaders.set("Cache-Control", "public, max-age=31536000, immutable");
        return new Response(pObj.body, { headers: pHeaders });
      }

      // 1c. VIDEO MANDIRI & POSTER (/media/videos/<file> atau /media/videos/posters/<file>)
      // Wajib terdaftar di films (r2_key/poster_key); video dukung Range/206 seperti audio
      if (key.startsWith("videos/")) {
        if (!/^videos\/(?:posters\/)?[A-Za-z0-9][A-Za-z0-9._-]*$/.test(key) || key.includes("..")) {
          return new Response("Not found", { status: 404, headers: baseSecurityHeaders(CSP_MEDIA) });
        }
        const vExt = (key.split(".").pop() || "").toLowerCase();
        const isVideo = !!VIDEO_TYPES[vExt];
        const isPoster = !!MEDIA_TYPES[vExt];
        if (!isVideo && !isPoster) return new Response("Not found", { status: 404, headers: baseSecurityHeaders(CSP_MEDIA) });
        let filmRow = null;
        try {
          filmRow = await env.DB.prepare("SELECT published FROM films WHERE r2_key = ? OR poster_key = ?").bind(key, key).first();
        } catch (err) {
          console.error("film media lookup error:", String(err));
          return new Response("Server error", { status: 500, headers: baseSecurityHeaders(CSP_MEDIA) });
        }
        if (!filmRow) return new Response("Video not found", { status: 404, headers: baseSecurityHeaders(CSP_MEDIA) });
        const isDraft = Number(filmRow.published) !== 1;
        if (isDraft) {
          const gate = await requireAdmin(request, env);
          if (!gate.ok) return new Response("Video not found", { status: 404, headers: baseSecurityHeaders(CSP_MEDIA) });
        }
        const vHead = await env.GALLERY_BUCKET.head(key);
        if (!vHead) return new Response("Video not found", { status: 404, headers: baseSecurityHeaders(CSP_MEDIA) });
        const vSize = vHead.size;
        const vHeaders = new Headers(baseSecurityHeaders(CSP_MEDIA));
        vHeaders.set("Content-Type", isVideo ? VIDEO_TYPES[vExt] : (MEDIA_TYPES[vExt] || "image/webp"));
        vHeaders.set("Accept-Ranges", "bytes");
        vHeaders.set("etag", vHead.httpEtag);
        vHeaders.set("Cache-Control", isDraft ? "private, no-store" : "public, max-age=31536000, immutable");
        if (!isVideo) {
          if (request.method === "HEAD") return new Response(null, { status: 200, headers: vHeaders });
          const vPoster = await env.GALLERY_BUCKET.get(key);
          if (!vPoster) return new Response("Video not found", { status: 404, headers: baseSecurityHeaders(CSP_MEDIA) });
          return new Response(vPoster.body, { status: 200, headers: vHeaders });
        }
        const vRange = request.headers.get("Range") || "";
        const vm = vRange.match(/^bytes=(\d*)-(\d*)$/);
        if (vm && (vm[1] !== "" || vm[2] !== "")) {
          let vStart, vEnd;
          if (vm[1] === "") {
            const suffix = Number(vm[2]);
            if (!Number.isFinite(suffix) || suffix <= 0) {
              vHeaders.set("Content-Range", `bytes */${vSize}`);
              return new Response(null, { status: 416, headers: vHeaders });
            }
            vStart = Math.max(0, vSize - suffix);
            vEnd = vSize - 1;
          } else {
            vStart = Number(vm[1]);
            vEnd = vm[2] === "" ? vSize - 1 : Math.min(Number(vm[2]), vSize - 1);
          }
          if (!Number.isFinite(vStart) || !Number.isFinite(vEnd) || vStart > vEnd || vStart >= vSize) {
            vHeaders.set("Content-Range", `bytes */${vSize}`);
            return new Response(null, { status: 416, headers: vHeaders });
          }
          const vPart = await env.GALLERY_BUCKET.get(key, { range: { offset: vStart, length: vEnd - vStart + 1 } });
          if (!vPart) return new Response("Video not found", { status: 404, headers: baseSecurityHeaders(CSP_MEDIA) });
          vHeaders.set("Content-Range", `bytes ${vStart}-${vEnd}/${vSize}`);
          vHeaders.set("Content-Length", String(vEnd - vStart + 1));
          return new Response(request.method === "HEAD" ? null : vPart.body, { status: 206, headers: vHeaders });
        }
        vHeaders.set("Content-Length", String(vSize));
        if (request.method === "HEAD") return new Response(null, { status: 200, headers: vHeaders });
        const vObj = await env.GALLERY_BUCKET.get(key);
        if (!vObj) return new Response("Video not found", { status: 404, headers: baseSecurityHeaders(CSP_MEDIA) });
        return new Response(vObj.body, { status: 200, headers: vHeaders });
      }

      // Validasi key ketat: hanya photos/<nama-file>, tanpa traversal/kontrol/backslash
      if (!/^photos\/[A-Za-z0-9][A-Za-z0-9._-]*$/.test(key) || key.includes("..")) {
        return new Response("Not found", { status: 404, headers: baseSecurityHeaders(CSP_MEDIA) });
      }
      let photoRow = null;
      try {
        photoRow = await env.DB.prepare("SELECT published FROM photos WHERE r2_key = ?").bind(key).first();
      } catch (err) {
        console.error("media lookup error:", String(err));
        return new Response("Server error", { status: 500, headers: baseSecurityHeaders(CSP_MEDIA) });
      }
      if (!photoRow) return new Response("Image not found", { status: 404, headers: baseSecurityHeaders(CSP_MEDIA) });
      const isDraft = Number(photoRow.published) !== 1;
      if (isDraft) {
        const gate = await requireAdmin(request, env);
        if (!gate.ok) return new Response("Image not found", { status: 404, headers: baseSecurityHeaders(CSP_MEDIA) });
      }
      const obj = await env.GALLERY_BUCKET.get(key);
      if (!obj) return new Response("Image not found", { status: 404, headers: baseSecurityHeaders(CSP_MEDIA) });

      const ext = (key.split(".").pop() || "").toLowerCase();
      const headers = new Headers(baseSecurityHeaders(CSP_MEDIA));
      headers.set("Content-Type", MEDIA_TYPES[ext] || "image/webp"); // allowlist — abaikan metadata tersimpan
      headers.set("etag", obj.httpEtag);
      headers.set("Cache-Control", isDraft ? "private, no-store" : "public, max-age=31536000, immutable");
      return new Response(obj.body, { headers });
    }

    // 2. PUBLIC API: GET /api/gallery
    // ---------- Film & Video (YouTube) ----------
    async function ensureFilms(env) {
      await env.DB.prepare(
        `CREATE TABLE IF NOT EXISTS films (
          id INTEGER PRIMARY KEY AUTOINCREMENT,
          code TEXT,
          title TEXT NOT NULL,
          subtitle TEXT,
          description TEXT,
          youtube_id TEXT NOT NULL,
          duration TEXT,
          sort_order INTEGER NOT NULL DEFAULT 0,
          published INTEGER NOT NULL DEFAULT 1,
          created_at TEXT NOT NULL DEFAULT '',
          source TEXT NOT NULL DEFAULT 'youtube',
          r2_key TEXT,
          poster_key TEXT
        )`
      ).run();
      await env.DB.prepare(
        `CREATE TABLE IF NOT EXISTS video_uploads (
          upload_id TEXT PRIMARY KEY,
          r2_key TEXT NOT NULL,
          filename TEXT NOT NULL,
          size INTEGER NOT NULL DEFAULT 0,
          created_at TEXT NOT NULL DEFAULT ''
        )`
      ).run();
    }
    // Terima ID mentah (11 karakter) atau URL watch / youtu.be / shorts / embed / live
    function extractYoutubeId(input) {
      if (!input) return null;
      const s = String(input).trim();
      if (/^[A-Za-z0-9_-]{11}$/.test(s)) return s;
      let m = s.match(/[?&]v=([A-Za-z0-9_-]{11})/);
      if (m) return m[1];
      m = s.match(/(?:youtu\.be\/|youtube\.com\/(?:shorts\/|embed\/|live\/|v\/))([A-Za-z0-9_-]{11})/);
      if (m) return m[1];
      return null;
    }
    const FILM_COLS = "id, code, title, subtitle, description, youtube_id, duration, sort_order, published, source, r2_key, poster_key";
    const filmPublic = (f) => ({
      id: f.id,
      code: f.code || `F${f.id}`,
      title: f.title,
      subtitle: f.subtitle || "",
      description: f.description || "",
      source: f.source || "youtube",
      youtube_id: f.youtube_id || "",
      r2_key: f.r2_key || "",
      poster_key: f.poster_key || "",
      thumb_url: f.poster_key
        ? `/media/${encodeURIComponent(f.poster_key)}`
        : f.youtube_id
        ? `https://i.ytimg.com/vi/${f.youtube_id}/hqdefault.jpg`
        : null,
      duration: f.duration || "",
      sort_order: f.sort_order || 0,
      published: Number(f.published) === 1,
    });

    if (pathname === "/api/gallery" && (request.method === "GET" || request.method === "HEAD")) {
      try {
        const seriesRes = await env.DB.prepare(
          "SELECT id, slug, kind, code, title, subtitle, location, year, description, sort_order FROM series ORDER BY kind ASC, sort_order ASC, id ASC"
        ).all();
        const photosRes = await env.DB.prepare(
          `SELECT id, series_id, title, location, year, story, camera, lens, aperture, shutter, iso,
                  r2_key, width, height, aspect_ratio, print_available, print_price, sort_order, created_at
           FROM photos
           WHERE published = 1
           ORDER BY sort_order ASC, id ASC`
        ).all();

        const photos = (photosRes.results || []).map((p) => ({
          ...p,
          url: `/media/${encodeURIComponent(p.r2_key)}`,
        }));

        let films = [];
        try {
          const fRes = await env.DB.prepare(
            `SELECT ${FILM_COLS} FROM films WHERE published = 1 ORDER BY sort_order ASC, id ASC`
          ).all();
          films = (fRes.results || []).map(filmPublic);
        } catch (err) {
          console.error("films load error:", String(err));
        }

        let activeAudio = null;
        try {
          const a = await env.DB.prepare(
            "SELECT id, title, artist, r2_key FROM audio_tracks WHERE is_active = 1 ORDER BY id DESC LIMIT 1"
          ).first();
          if (a) activeAudio = { id: a.id, title: a.title, artist: a.artist, url: `/media/${encodeURIComponent(a.r2_key)}` };
        } catch (err) {
          console.error("active audio load error:", String(err));
        }

        return json(request, {
          site: {
            title: env.SITE_TITLE || "OLIEOLAY",
            subtitle: env.SITE_SUBTITLE || "Cultural & Editorial Photography",
            whatsapp: env.WHATSAPP_NUMBER || "",
            email: env.CONTACT_EMAIL || "hello@olieolay.co.uk",
            threadsUrl: env.THREADS_URL || "https://www.threads.net/@olieolay",
            instagramUrl: env.INSTAGRAM_URL || "https://instagram.com/olieolay",
          },
          series: seriesRes.results || [],
          photos,
          films,
          activeAudio,
        });
      } catch (err) {
        console.error("gallery load error:", String(err));
        return json(request, { error: "Gagal memuat galeri." }, 500);
      }
    }

    // 2b. PUBLIC API: GET /api/profile — data publik landing cover (read-only)
    if (pathname === "/api/profile" && (request.method === "GET" || request.method === "HEAD")) {
      try {
        await ensureProfile(env);
        const row = await env.DB.prepare("SELECT * FROM site_profile WHERE id = 1").first();
        return json(request, profilePublic(row));
      } catch (err) {
        console.error("profile load error:", String(err));
        return json(request, { error: "Gagal memuat profil." }, 500);
      }
    }

    // 3. ADMIN LOGIN: POST /api/admin/login (rate-limited, constant-time, cookie HttpOnly)
    if (pathname === "/api/admin/login" && request.method === "POST") {
      if (!originAllowed(request)) return json(request, { error: "Origin tidak diizinkan." }, 403, { admin: true });
      const secret = env.ADMIN_PASSWORD;
      if (!secret) return json(request, { error: "ADMIN_PASSWORD belum diatur di server." }, 500, { admin: true });
      const ip = clientIp(request);
      const guard = await loginGuardCheck(env, ip);
      if (guard.locked) {
        return json(request, { error: "Terlalu banyak percobaan login. Coba lagi nanti." }, 429, { admin: true, retryAfter: guard.retryAfter });
      }
      let body = null;
      try { body = await request.json(); } catch { return json(request, { error: "Request login tidak valid." }, 400, { admin: true }); }
      const ok = await passwordMatches(body && body.password, secret);
      if (!ok) {
        const lockSecs = await loginGuardFail(env, ip, guard.row);
        if (lockSecs > 0) {
          return json(request, { error: "Terlalu banyak percobaan login. Coba lagi nanti." }, 429, { admin: true, retryAfter: lockSecs });
        }
        return json(request, { error: "Password salah." }, 401, { admin: true });
      }
      await loginGuardClear(env, ip);
      const token = await signToken(
        { role: "admin", iat: Date.now(), exp: Date.now() + SESSION_TTL_MS },
        secret
      );
      // Token TIDAK dikembalikan di body — hanya via cookie HttpOnly.
      return json(request, { ok: true }, 200, { admin: true, setCookie: sessionCookie(token) });
    }

    // 3b. ADMIN LOGOUT
    if (pathname === "/api/admin/logout" && request.method === "POST") {
      return json(request, { ok: true }, 200, { admin: true, setCookie: clearedCookie() });
    }

    // 4. PROTECTED ADMIN API (/api/admin/*)
    if (pathname.startsWith("/api/admin/")) {
      const gate = await requireAdmin(request, env);
      if (!gate.ok) return gate.response;

      try {
        // GET /api/admin/data
        if (pathname === "/api/admin/data" && request.method === "GET") {
          const seriesRes = await env.DB.prepare(
            "SELECT * FROM series ORDER BY kind ASC, sort_order ASC, id ASC"
          ).all();
          const photosRes = await env.DB.prepare(
            "SELECT * FROM photos ORDER BY series_id ASC, sort_order ASC, id ASC"
          ).all();
          const photos = (photosRes.results || []).map((p) => ({
            ...p,
            url: `/media/${encodeURIComponent(p.r2_key)}`,
          }));
          return json(request, { series: seriesRes.results || [], photos }, 200, { admin: true });
        }

        // POST /api/admin/series
        if (pathname === "/api/admin/series" && request.method === "POST") {
          const body = await request.json();
          const title = vStr(body.title, 160, "title", { required: true });
          const kind = body.kind === "story" ? "story" : "single";
          const slug = slugify(body.slug || `${kind}-${title}`) + "-" + Date.now().toString(36).slice(-3);
          const code = vStr(body.code || (kind === "story" ? "S3" : "03"), 8, "code");
          const subtitle = vStr(body.subtitle, 200, "subtitle");
          const location = vStr(body.location, 160, "location");
          const year = vYear(body.year || String(new Date().getFullYear()));
          const description = vStr(body.description, 5000, "description");
          const sortOrder = vInt(body.sort_order ?? 10, -1000, 100000, "sort_order");

          const res = await env.DB.prepare(
            "INSERT INTO series (slug, kind, code, title, subtitle, location, year, description, sort_order) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)"
          ).bind(slug, kind, code, title.toUpperCase(), subtitle, location, year, description, sortOrder).run();

          return json(request, { ok: true, id: res.meta.last_row_id, slug }, 201, { admin: true });
        }

        // PUT/DELETE /api/admin/series/:id
        const seriesMatch = pathname.match(/^\/api\/admin\/series\/(\d+)$/);
        if (seriesMatch && request.method === "PUT") {
          const id = Number(seriesMatch[1]);
          const body = await request.json();
          const kind = body.kind === "story" ? "story" : "single";
          await env.DB.prepare(
            "UPDATE series SET kind = ?, code = ?, title = ?, subtitle = ?, location = ?, year = ?, description = ?, sort_order = ? WHERE id = ?"
          ).bind(
            kind,
            vStr(body.code || "01", 8, "code"),
            vStr(body.title, 160, "title", { required: true }).toUpperCase(),
            vStr(body.subtitle, 200, "subtitle"),
            vStr(body.location, 160, "location"),
            vYear(body.year || "2026"),
            vStr(body.description, 5000, "description"),
            vInt(body.sort_order ?? 0, -1000, 100000, "sort_order"),
            id
          ).run();
          return json(request, { ok: true }, 200, { admin: true });
        }
        if (seriesMatch && request.method === "DELETE") {
          const id = Number(seriesMatch[1]);
          const oldPhotos = await env.DB.prepare("SELECT r2_key FROM photos WHERE series_id = ?").bind(id).all();
          for (const row of oldPhotos.results || []) {
            if (row.r2_key) await env.GALLERY_BUCKET.delete(row.r2_key);
          }
          await env.DB.prepare("DELETE FROM photos WHERE series_id = ?").bind(id).run();
          await env.DB.prepare("DELETE FROM series WHERE id = ?").bind(id).run();
          return json(request, { ok: true }, 200, { admin: true });
        }

        // POST /api/admin/photos — Upload terverifikasi magic bytes ke R2 + metadata ke D1
        if (pathname === "/api/admin/photos" && request.method === "POST") {
          const form = await request.formData();
          const file = form.get("file");
          if (!file || typeof file === "string") {
            return json(request, { error: "File gambar wajib dilampirkan." }, 400, { admin: true });
          }
          if (typeof file.size === "number" && file.size > MAX_FILE_BYTES) {
            return json(request, { error: "Ukuran file melebihi batas 10 MB." }, 413, { admin: true });
          }
          const title = vStr(form.get("title") || "Untitled Work", 200, "title");
          const seriesId = vInt(form.get("series_id"), 1, 2147483647, "series_id");

          const arrayBuf = await file.arrayBuffer();
          if (arrayBuf.byteLength === 0 || arrayBuf.byteLength > MAX_FILE_BYTES) {
            return json(request, { error: "Ukuran file melebihi batas 10 MB." }, 413, { admin: true });
          }
          const detected = detectImage(new Uint8Array(arrayBuf.slice(0, 16)));
          if (!detected) {
            return json(request, { error: "Format file ditolak. Hanya gambar WebP, JPEG, atau PNG asli yang diizinkan." }, 415, { admin: true });
          }
          const uniqueKey = `photos/${crypto.randomUUID()}.${detected.ext}`;

          await env.GALLERY_BUCKET.put(uniqueKey, arrayBuf, {
            httpMetadata: {
              contentType: detected.type,
              cacheControl: "public, max-age=31536000, immutable",
            },
          });

          const width = vInt(form.get("width") || 1600, 1, 20000, "width");
          const height = vInt(form.get("height") || 1200, 1, 20000, "height");
          const aspectRatio = Number((width / height).toFixed(4));

          const maxRow = await env.DB.prepare(
            "SELECT COALESCE(MAX(sort_order), 0) AS mx FROM photos WHERE series_id = ?"
          ).bind(seriesId).first();
          const nextOrder = form.get("sort_order") != null && form.get("sort_order") !== ""
            ? vInt(form.get("sort_order"), -1000, 100000, "sort_order")
            : (maxRow?.mx || 0) + 1;

          const res = await env.DB.prepare(
            `INSERT INTO photos
             (series_id, title, location, year, story, camera, lens, aperture, shutter, iso,
              r2_key, width, height, aspect_ratio, print_available, print_price, sort_order, published)
             VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
          ).bind(
            seriesId,
            title,
            vStr(form.get("location"), 160, "location"),
            vYear(form.get("year") || String(new Date().getFullYear())),
            vStr(form.get("story"), 5000, "story"),
            vStr(form.get("camera"), 120, "camera"),
            vStr(form.get("lens"), 120, "lens"),
            vStr(form.get("aperture"), 32, "aperture"),
            vStr(form.get("shutter"), 32, "shutter"),
            vStr(form.get("iso"), 32, "iso"),
            uniqueKey,
            width,
            height,
            aspectRatio,
            form.get("print_available") === "0" ? 0 : 1,
            vStr(form.get("print_price") || "Inquiry", 64, "print_price"),
            nextOrder,
            form.get("published") === "0" ? 0 : 1
          ).run();

          return json(request, {
            ok: true,
            id: res.meta.last_row_id,
            r2_key: uniqueKey,
            url: `/media/${encodeURIComponent(uniqueKey)}`,
          }, 201, { admin: true });
        }

        // PUT/DELETE /api/admin/photos/:id
        const photoMatch = pathname.match(/^\/api\/admin\/photos\/(\d+)$/);
        if (photoMatch && request.method === "PUT") {
          const id = Number(photoMatch[1]);
          const b = await request.json();
          await env.DB.prepare(
            `UPDATE photos
             SET series_id = ?, title = ?, location = ?, year = ?, story = ?,
                 camera = ?, lens = ?, aperture = ?, shutter = ?, iso = ?,
                 print_available = ?, print_price = ?, sort_order = ?, published = ?
             WHERE id = ?`
          ).bind(
            vInt(b.series_id, 1, 2147483647, "series_id"),
            vStr(b.title, 200, "title"),
            vStr(b.location, 160, "location"),
            vYear(b.year || "2026"),
            vStr(b.story, 5000, "story"),
            vStr(b.camera, 120, "camera"),
            vStr(b.lens, 120, "lens"),
            vStr(b.aperture, 32, "aperture"),
            vStr(b.shutter, 32, "shutter"),
            vStr(b.iso, 32, "iso"),
            b.print_available ? 1 : 0,
            vStr(b.print_price || "Inquiry", 64, "print_price"),
            vInt(b.sort_order ?? 0, -1000, 100000, "sort_order"),
            b.published ? 1 : 0,
            id
          ).run();
          return json(request, { ok: true }, 200, { admin: true });
        }
        if (photoMatch && request.method === "DELETE") {
          const id = Number(photoMatch[1]);
          const existing = await env.DB.prepare("SELECT r2_key FROM photos WHERE id = ?").bind(id).first();
          if (existing?.r2_key) await env.GALLERY_BUCKET.delete(existing.r2_key);
          await env.DB.prepare("DELETE FROM photos WHERE id = ?").bind(id).run();
          return json(request, { ok: true }, 200, { admin: true });
        }

        // GET /api/admin/audio — daftar semua trek backsound
        if (pathname === "/api/admin/audio" && request.method === "GET") {
          const res = await env.DB.prepare("SELECT * FROM audio_tracks ORDER BY id DESC").all();
          const tracks = (res.results || []).map((tr) => ({ ...tr, url: `/media/${encodeURIComponent(tr.r2_key)}` }));
          return json(request, { tracks }, 200, { admin: true });
        }

        // POST /api/admin/audio/deactivate — matikan backsound global
        if (pathname === "/api/admin/audio/deactivate" && request.method === "POST") {
          await env.DB.prepare("UPDATE audio_tracks SET is_active = 0").run();
          return json(request, { ok: true }, 200, { admin: true });
        }

        // POST /api/admin/audio — upload trek baru (magic bytes + maks 12 MB)
        if (pathname === "/api/admin/audio" && request.method === "POST") {
          const form = await request.formData();
          const file = form.get("file");
          if (!file || typeof file === "string") {
            return json(request, { error: "File audio wajib dilampirkan." }, 400, { admin: true });
          }
          if (typeof file.size === "number" && file.size > MAX_AUDIO_BYTES) {
            return json(request, { error: "Ukuran file audio melebihi batas 12 MB." }, 413, { admin: true });
          }
          const title = vStr(form.get("title"), 200, "title", { required: true });
          const artist = vStr(form.get("artist"), 160, "artist");
          const licenseNote = vStr(form.get("license_note"), 300, "license_note");
          const arrayBuf = await file.arrayBuffer();
          if (arrayBuf.byteLength === 0 || arrayBuf.byteLength > MAX_AUDIO_BYTES) {
            return json(request, { error: "Ukuran file audio melebihi batas 12 MB." }, 413, { admin: true });
          }
          const detected = detectAudio(new Uint8Array(arrayBuf.slice(0, 16)));
          if (!detected) {
            return json(request, { error: "Format audio ditolak. Hanya MP3, OGG, WebM, atau M4A asli yang diizinkan." }, 415, { admin: true });
          }
          const audioKey = `audio/${crypto.randomUUID()}.${detected.ext}`;
          await env.GALLERY_BUCKET.put(audioKey, arrayBuf, {
            httpMetadata: { contentType: detected.type, cacheControl: "public, max-age=31536000, immutable" },
          });
          const ins = await env.DB.prepare(
            "INSERT INTO audio_tracks (title, artist, license_note, r2_key, is_active) VALUES (?, ?, ?, ?, 0)"
          ).bind(title, artist, licenseNote, audioKey).run();
          return json(request, { ok: true, id: ins.meta.last_row_id, r2_key: audioKey, url: `/media/${encodeURIComponent(audioKey)}` }, 201, { admin: true });
        }

        // PUT /api/admin/audio/:id/activate — jadikan satu-satunya trek aktif
        const audioActivateMatch = pathname.match(/^\/api\/admin\/audio\/(\d+)\/activate$/);
        if (audioActivateMatch && request.method === "PUT") {
          const id = Number(audioActivateMatch[1]);
          await env.DB.prepare("UPDATE audio_tracks SET is_active = 0").run();
          await env.DB.prepare("UPDATE audio_tracks SET is_active = 1 WHERE id = ?").bind(id).run();
          return json(request, { ok: true }, 200, { admin: true });
        }

        // DELETE /api/admin/audio/:id — hapus metadata + objek R2
        const audioMatch = pathname.match(/^\/api\/admin\/audio\/(\d+)$/);
        if (audioMatch && request.method === "DELETE") {
          const id = Number(audioMatch[1]);
          const existing = await env.DB.prepare("SELECT r2_key FROM audio_tracks WHERE id = ?").bind(id).first();
          if (existing?.r2_key) await env.GALLERY_BUCKET.delete(existing.r2_key);
          await env.DB.prepare("DELETE FROM audio_tracks WHERE id = ?").bind(id).run();
          return json(request, { ok: true }, 200, { admin: true });
        }

        // GET /api/admin/profile — data profil lengkap untuk form admin
        if (pathname === "/api/admin/profile" && request.method === "GET") {
          await ensureProfile(env);
          const row = await env.DB.prepare("SELECT * FROM site_profile WHERE id = 1").first();
          let aiRemaining = AI_DAILY_LIMIT;
          try {
            const today = new Date().toISOString().slice(0, 10);
            const used = await env.DB.prepare("SELECT count FROM ai_generations WHERE day = ?").bind(today).first();
            aiRemaining = Math.max(0, AI_DAILY_LIMIT - (used ? Number(used.count) || 0 : 0));
          } catch (_) {}
          return json(request, { ...profilePublic(row), ai_remaining: aiRemaining }, 200, { admin: true });
        }

        // PUT /api/admin/profile — simpan teks profil, posisi fokus & framing (zoom/geser)
        if (pathname === "/api/admin/profile" && request.method === "PUT") {
          const b = await request.json();
          const position = ["top", "center", "bottom"].includes(b.portrait_position) ? b.portrait_position : "center";
          const clampNum = (v, min, max, def) => {
            const n = Number(v);
            return Number.isFinite(n) ? Math.min(max, Math.max(min, n)) : def;
          };
          const effect = EFFECTS.includes(b.portrait_effect) ? b.portrait_effect : "original";
          const now = new Date().toISOString();
          await ensureProfile(env);
          await env.DB.prepare(
            `UPDATE site_profile SET display_name = ?, subtitle = ?, bio = ?, location_tag = ?,
             portrait_position = ?, cta_label = ?, portrait_scale = ?, portrait_dx = ?, portrait_dy = ?,
             portrait_effect = ?, updated_at = ? WHERE id = 1`
          ).bind(
            vStr(b.display_name, 60, "display_name", { required: true }),
            vStr(b.subtitle, 120, "subtitle"),
            vStr(b.bio, 1000, "bio"),
            vStr(b.location_tag, 60, "location_tag"),
            position,
            vStr(b.cta_label, 40, "cta_label"),
            clampNum(b.portrait_scale, 1, 3, 1),
            clampNum(b.portrait_dx, -1, 1, 0),
            clampNum(b.portrait_dy, -1, 1, 0),
            effect,
            now
          ).run();
          const row = await env.DB.prepare("SELECT * FROM site_profile WHERE id = 1").first();
          return json(request, profilePublic(row), 200, { admin: true });
        }

        // POST /api/admin/profile/photo — upload/ganti foto profil (magic bytes, maks 5 MB)
        if (pathname === "/api/admin/profile/photo" && request.method === "POST") {
          const form = await request.formData();
          const file = form.get("file");
          if (!file || typeof file === "string") {
            return json(request, { error: "File foto profil wajib dilampirkan." }, 400, { admin: true });
          }
          if (typeof file.size === "number" && file.size > MAX_PROFILE_BYTES) {
            return json(request, { error: "Ukuran foto profil melebihi batas 5 MB." }, 413, { admin: true });
          }
          const arrayBuf = await file.arrayBuffer();
          if (arrayBuf.byteLength === 0 || arrayBuf.byteLength > MAX_PROFILE_BYTES) {
            return json(request, { error: "Ukuran foto profil melebihi batas 5 MB." }, 413, { admin: true });
          }
          const detected = detectImage(new Uint8Array(arrayBuf.slice(0, 16)));
          if (!detected) {
            return json(request, { error: "Format file ditolak. Hanya foto WebP, JPEG, atau PNG asli yang diizinkan." }, 415, { admin: true });
          }
          const newKey = `photos/profile/portrait-${Date.now()}.${detected.ext}`;
          await ensureProfile(env);
          const old = await env.DB.prepare("SELECT portrait_key, portrait_ai_key FROM site_profile WHERE id = 1").first();
          await env.GALLERY_BUCKET.put(newKey, arrayBuf, {
            httpMetadata: { contentType: detected.type, cacheControl: "public, max-age=31536000, immutable" },
          });
          const now = new Date().toISOString();
          await env.DB.prepare("UPDATE site_profile SET portrait_key = ?, portrait_ai_key = NULL, portrait_ai_style = NULL, updated_at = ? WHERE id = 1").bind(newKey, now).run();
          if (old?.portrait_key && old.portrait_key !== newKey) {
            await env.GALLERY_BUCKET.delete(old.portrait_key);
          }
          if (old?.portrait_ai_key) {
            await env.GALLERY_BUCKET.delete(old.portrait_ai_key);
          }
          return json(request, { ok: true, portrait_key: newKey, portrait_url: `/media/${encodeURIComponent(newKey)}?v=${encodeURIComponent(now)}` }, 201, { admin: true });
        }

        // DELETE /api/admin/profile/photo — hapus foto profil dari R2 & D1 (kembali ke monogram)
        if (pathname === "/api/admin/profile/photo" && request.method === "DELETE") {
          await ensureProfile(env);
          const old = await env.DB.prepare("SELECT portrait_key, portrait_ai_key FROM site_profile WHERE id = 1").first();
          if (old?.portrait_key) await env.GALLERY_BUCKET.delete(old.portrait_key);
          if (old?.portrait_ai_key) await env.GALLERY_BUCKET.delete(old.portrait_ai_key);
          const now = new Date().toISOString();
          await env.DB.prepare("UPDATE site_profile SET portrait_key = NULL, portrait_scale = 1, portrait_dx = 0, portrait_dy = 0, portrait_effect = 'original', portrait_ai_key = NULL, portrait_ai_style = NULL, updated_at = ? WHERE id = 1").bind(now).run();
          return json(request, { ok: true }, 200, { admin: true });
        }

        // POST /api/admin/profile/ai-generate — ubah foto profil dengan Workers AI img2img
        if (pathname === "/api/admin/profile/ai-generate" && request.method === "POST") {
          const b = await request.json();
          const style = AI_STYLES[b.style] ? b.style : null;
          if (!style) return json(request, { error: "Gaya AI tidak dikenal." }, 400, { admin: true });
          const imgB64 = typeof b.image_b64 === "string" ? b.image_b64 : "";
          if (!imgB64 || imgB64.length > 2_000_000) {
            return json(request, { error: "Gambar sumber AI tidak valid." }, 400, { admin: true });
          }
          await ensureProfile(env);
          const prof = await env.DB.prepare("SELECT portrait_key, portrait_ai_key FROM site_profile WHERE id = 1").first();
          if (!prof?.portrait_key) {
            return json(request, { error: "Unggah foto profil dulu sebelum memakai AI." }, 400, { admin: true });
          }
          const today = new Date().toISOString().slice(0, 10);
          const used = await env.DB.prepare("SELECT count FROM ai_generations WHERE day = ?").bind(today).first();
          const usedCount = used ? Number(used.count) || 0 : 0;
          if (usedCount >= AI_DAILY_LIMIT) {
            return json(request, { error: `Batas AI hari ini tercapai (${AI_DAILY_LIMIT} generasi). Coba lagi besok.` }, 429, { admin: true });
          }
          if (!env.AI) {
            return json(request, { error: "AI belum aktif di Worker ini." }, 503, { admin: true });
          }
          // Rantai model: FLUX.2 klein (utama) -> FLUX.2 dev -> Dreamshaper (SD).
          // SD1.5 img2img diblokir untuk akun ini (AiError 5018), jadi FLUX yang dipakai.
          const cfg = AI_STYLES[style];
          const srcBytes = Uint8Array.from(atob(imgB64), (c) => c.charCodeAt(0));
          const fluxForm = (steps, guidance) => {
            const form = new FormData();
            form.append("prompt", cfg.prompt);
            form.append("input_image_0", new Blob([srcBytes], { type: "image/jpeg" }), "source.jpg");
            form.append("steps", String(steps));
            form.append("guidance", String(guidance));
            form.append("width", "512");
            form.append("height", "512");
            const req = new Request("http://dummy", { method: "POST", body: form });
            return { body: req.body, contentType: req.headers.get("content-type") || "multipart/form-data" };
          };
          const b64ToBuf = (s) => {
            const clean = s.replace(/^data:image\/\w+;base64,/, "");
            return Uint8Array.from(atob(clean), (c) => c.charCodeAt(0)).buffer;
          };
          const toBuf = async (result) => {
            if (!result) return null;
            if (result instanceof ReadableStream) return await new Response(result).arrayBuffer();
            if (result instanceof ArrayBuffer) return result;
            if (result instanceof Uint8Array) return result.buffer;
            if (typeof result === "string") return b64ToBuf(result);
            if (typeof result === "object") {
              const b64 = result.image || result.result || result.data;
              if (typeof b64 === "string") return b64ToBuf(b64);
              if (result instanceof Response) return await result.arrayBuffer();
            }
            return null;
          };
          const candidates = [
            { id: "@cf/black-forest-labs/flux-2-klein-4b", run: () => { const f = fluxForm(4, 3.5); return env.AI.run("@cf/black-forest-labs/flux-2-klein-4b", { multipart: { body: f.body, contentType: f.contentType } }); } },
            { id: "@cf/black-forest-labs/flux-2-dev", run: () => { const f = fluxForm(25, 3.5); return env.AI.run("@cf/black-forest-labs/flux-2-dev", { multipart: { body: f.body, contentType: f.contentType } }); } },
            { id: "@cf/lykon/dreamshaper-8-lcm", run: () => env.AI.run("@cf/lykon/dreamshaper-8-lcm", { prompt: cfg.prompt, negative_prompt: AI_NEGATIVE, image_b64: imgB64, strength: cfg.strength, guidance: 7.5, num_steps: 20 }) },
          ];
          let outBuf = null;
          let lastErr = null;
          for (const cand of candidates) {
            try {
              outBuf = await toBuf(await cand.run());
              if (outBuf && outBuf.byteLength >= 1024) {
                console.log(`ai-generate ok via ${cand.id} (${outBuf.byteLength} bytes)`);
                break;
              }
              lastErr = new Error(`${cand.id}: empty result`);
              outBuf = null;
            } catch (err) {
              lastErr = err;
              console.error(`ai-generate ${cand.id} failed:`, String(err));
              if (!String(err).includes("5018")) break; // galat non-akses: berhenti, jangan coba model lain
            }
          }
          if (!outBuf || outBuf.byteLength < 1024) {
            console.error("ai-generate error:", String(lastErr || "no output"));
            return json(request, { error: "AI gagal memproses gambar. Coba lagi." }, 502, { admin: true });
          }
          const head3 = new Uint8Array(outBuf.slice(0, 3));
          const isJpeg = head3[0] === 0xFF && head3[1] === 0xD8 && head3[2] === 0xFF;
          const aiKey = `photos/profile/ai-${Date.now()}.${isJpeg ? "jpg" : "png"}`;
          await env.GALLERY_BUCKET.put(aiKey, outBuf, {
            httpMetadata: { contentType: isJpeg ? "image/jpeg" : "image/png", cacheControl: "public, max-age=31536000, immutable" },
          });
          const now = new Date().toISOString();
          await env.DB.prepare("UPDATE site_profile SET portrait_ai_key = ?, portrait_ai_style = ?, updated_at = ? WHERE id = 1").bind(aiKey, style, now).run();
          await env.DB.prepare("INSERT INTO ai_generations (day, count) VALUES (?, 1) ON CONFLICT(day) DO UPDATE SET count = count + 1").bind(today).run();
          if (prof.portrait_ai_key && prof.portrait_ai_key !== aiKey) {
            await env.GALLERY_BUCKET.delete(prof.portrait_ai_key);
          }
          return json(request, {
            ok: true,
            ai_url: `/media/${encodeURIComponent(aiKey)}?v=${encodeURIComponent(now)}`,
            ai_style: style,
            ai_remaining: Math.max(0, AI_DAILY_LIMIT - usedCount - 1),
          }, 200, { admin: true });
        }

        // POST /api/admin/profile/ai-clear — kembali ke foto asli (hapus hasil AI)
        if (pathname === "/api/admin/profile/ai-clear" && request.method === "POST") {
          await ensureProfile(env);
          const old = await env.DB.prepare("SELECT portrait_ai_key FROM site_profile WHERE id = 1").first();
          if (old?.portrait_ai_key) await env.GALLERY_BUCKET.delete(old.portrait_ai_key);
          const now = new Date().toISOString();
          await env.DB.prepare("UPDATE site_profile SET portrait_ai_key = NULL, portrait_ai_style = NULL, updated_at = ? WHERE id = 1").bind(now).run();
          return json(request, { ok: true }, 200, { admin: true });
        }

        // GET /api/admin/films — daftar semua film (termasuk yang diarsipkan)
        if (pathname === "/api/admin/films" && request.method === "GET") {
          await ensureFilms(env);
          const res = await env.DB.prepare(
            `SELECT ${FILM_COLS} FROM films ORDER BY sort_order ASC, id ASC`
          ).all();
          return json(request, { films: (res.results || []).map(filmPublic) }, 200, { admin: true });
        }

        // POST /api/admin/films/upload-init — mulai multipart upload R2 (video mandiri)
        if (pathname === "/api/admin/films/upload-init" && request.method === "POST") {
          const b = await request.json();
          const ext = VIDEO_MIMES[String(b.mime || "").toLowerCase()];
          const size = Number(b.size);
          if (!ext) return json(request, { error: "Format video harus MP4 atau WebM." }, 400, { admin: true });
          if (!Number.isFinite(size) || size <= 0 || size > VIDEO_MAX_SIZE) {
            return json(request, { error: "Ukuran video maksimal 1 GB." }, 413, { admin: true });
          }
          await ensureFilms(env);
          const vKey = `videos/${crypto.randomUUID()}.${ext}`;
          let mp;
          try {
            mp = await env.GALLERY_BUCKET.createMultipartUpload(vKey);
          } catch (err) {
            console.error("multipart init error:", String(err));
            return json(request, { error: "Gagal memulai upload video." }, 500, { admin: true });
          }
          const now = new Date().toISOString();
          await env.DB.prepare(
            "INSERT INTO video_uploads (upload_id, r2_key, filename, size, created_at) VALUES (?, ?, ?, ?, ?)"
          ).bind(mp.uploadId, vKey, vStr(b.filename, 200, "filename"), size, now).run();
          return json(request, { ok: true, uploadId: mp.uploadId, key: vKey, partSize: VIDEO_PART_SIZE }, 200, { admin: true });
        }

        // POST /api/admin/films/upload/:uploadId/part/:n — satu bagian (chunk) video
        if (pathname.startsWith("/api/admin/films/upload/") && pathname.includes("/part/") && request.method === "POST") {
          const pm = pathname.match(/^\/api\/admin\/films\/upload\/([^/]+)\/part\/(\d+)$/);
          if (!pm) return json(request, { error: "URL upload tidak valid." }, 400, { admin: true });
          const partNumber = Number(pm[2]);
          if (!Number.isInteger(partNumber) || partNumber < 1 || partNumber > 10000) {
            return json(request, { error: "Nomor bagian tidak valid." }, 400, { admin: true });
          }
          await ensureFilms(env);
          const upRow = await env.DB.prepare("SELECT r2_key FROM video_uploads WHERE upload_id = ?").bind(pm[1]).first();
          if (!upRow) return json(request, { error: "Sesi upload tidak ditemukan." }, 404, { admin: true });
          const buf = await request.arrayBuffer();
          if (!buf.byteLength || buf.byteLength > 10 * 1024 * 1024) {
            return json(request, { error: "Ukuran bagian maksimal 10 MB." }, 413, { admin: true });
          }
          let mp;
          try {
            mp = await env.GALLERY_BUCKET.resumeMultipartUpload(upRow.r2_key, pm[1]);
          } catch (err) {
            return json(request, { error: "Sesi upload tidak ditemukan." }, 404, { admin: true });
          }
          let part;
          try {
            part = await mp.uploadPart(partNumber, buf);
          } catch (err) {
            console.error("multipart part error:", String(err));
            return json(request, { error: "Gagal mengunggah bagian video." }, 500, { admin: true });
          }
          return json(request, { ok: true, partNumber, etag: part.etag }, 200, { admin: true });
        }

        // POST /api/admin/films/upload/:uploadId/complete — gabungkan semua bagian
        if (pathname.startsWith("/api/admin/films/upload/") && pathname.endsWith("/complete") && request.method === "POST") {
          const cm = pathname.match(/^\/api\/admin\/films\/upload\/([^/]+)\/complete$/);
          if (!cm) return json(request, { error: "URL upload tidak valid." }, 400, { admin: true });
          const b = await request.json();
          const parts = Array.isArray(b.parts) ? b.parts : [];
          const cleanParts = parts
            .map((pp) => ({ partNumber: Number(pp.partNumber), etag: String(pp.etag || "") }))
            .filter((pp) => Number.isInteger(pp.partNumber) && pp.partNumber >= 1 && pp.etag);
          cleanParts.sort((a, z) => a.partNumber - z.partNumber);
          if (!cleanParts.length) return json(request, { error: "Daftar bagian tidak valid." }, 400, { admin: true });
          await ensureFilms(env);
          const upRow = await env.DB.prepare("SELECT r2_key FROM video_uploads WHERE upload_id = ?").bind(cm[1]).first();
          if (!upRow) return json(request, { error: "Sesi upload tidak ditemukan." }, 404, { admin: true });
          let mp;
          try {
            mp = await env.GALLERY_BUCKET.resumeMultipartUpload(upRow.r2_key, cm[1]);
          } catch (err) {
            return json(request, { error: "Sesi upload tidak ditemukan." }, 404, { admin: true });
          }
          let done;
          try {
            done = await mp.complete(cleanParts);
          } catch (err) {
            console.error("multipart complete error:", String(err));
            return json(request, { error: "Gagal menyelesaikan upload video. Coba lagi." }, 500, { admin: true });
          }
          await env.DB.prepare("DELETE FROM video_uploads WHERE upload_id = ?").bind(cm[1]).run();
          return json(request, { ok: true, key: upRow.r2_key, size: done.size }, 200, { admin: true });
        }

        // DELETE /api/admin/films/upload/:uploadId — batalkan upload & bersihkan
        if (pathname.startsWith("/api/admin/films/upload/") && request.method === "DELETE") {
          const upId = pathname.slice("/api/admin/films/upload/".length).split("/")[0];
          if (!upId) return json(request, { error: "ID upload tidak valid." }, 400, { admin: true });
          await ensureFilms(env);
          const upRow = await env.DB.prepare("SELECT r2_key FROM video_uploads WHERE upload_id = ?").bind(upId).first();
          if (upRow) {
            try {
              const mp = await env.GALLERY_BUCKET.resumeMultipartUpload(upRow.r2_key, upId);
              await mp.abort();
            } catch (_) {}
            await env.DB.prepare("DELETE FROM video_uploads WHERE upload_id = ?").bind(upId).run();
          }
          return json(request, { ok: true }, 200, { admin: true });
        }

        // POST /api/admin/films/upload-poster — poster 16:9 (tangkapan frame) untuk video mandiri
        if (pathname === "/api/admin/films/upload-poster" && request.method === "POST") {
          const form = await request.formData();
          const file = form.get("file");
          if (!file || typeof file.arrayBuffer !== "function") {
            return json(request, { error: "File poster tidak ditemukan." }, 400, { admin: true });
          }
          const buf = await file.arrayBuffer();
          if (buf.byteLength > 2 * 1024 * 1024) return json(request, { error: "Poster maksimal 2 MB." }, 413, { admin: true });
          const detected = detectImage(new Uint8Array(buf));
          if (!detected) return json(request, { error: "Poster harus berupa gambar JPG/PNG/WebP." }, 415, { admin: true });
          await ensureFilms(env);
          const posterKey = `videos/posters/${crypto.randomUUID()}.${detected.ext}`;
          await env.GALLERY_BUCKET.put(posterKey, buf, { httpMetadata: { contentType: detected.type } });
          return json(request, { ok: true, poster_key: posterKey }, 200, { admin: true });
        }

        // POST /api/admin/films — tambah film: YouTube (link) atau Upload (file R2)
        if (pathname === "/api/admin/films" && request.method === "POST") {
          const b = await request.json();
          const title = vStr(b.title, 120, "title", { required: true });
          await ensureFilms(env);
          const source = b.source === "upload" ? "upload" : "youtube";
          let youtubeId = "";
          let r2Key = null;
          let posterKey = null;
          if (source === "upload") {
            if (typeof b.r2_key !== "string" || !/^videos\/[A-Za-z0-9][A-Za-z0-9._-]*$/.test(b.r2_key) || b.r2_key.includes("posters/")) {
              return json(request, { error: "File video belum diunggah." }, 400, { admin: true });
            }
            const vHead = await env.GALLERY_BUCKET.head(b.r2_key);
            if (!vHead) return json(request, { error: "File video tidak ditemukan di penyimpanan." }, 400, { admin: true });
            r2Key = b.r2_key;
            if (typeof b.poster_key === "string" && b.poster_key) {
              if (!/^videos\/posters\/[A-Za-z0-9][A-Za-z0-9._-]*$/.test(b.poster_key)) {
                return json(request, { error: "Poster tidak valid." }, 400, { admin: true });
              }
              posterKey = b.poster_key;
            }
          } else {
            youtubeId = extractYoutubeId(b.youtube || b.youtube_id);
            if (!youtubeId) {
              return json(request, { error: "Link atau ID YouTube tidak valid." }, 400, { admin: true });
            }
          }
          const now = new Date().toISOString();
          const ins = await env.DB.prepare(
            `INSERT INTO films (title, subtitle, description, youtube_id, duration, sort_order, published, created_at, source, r2_key, poster_key)
             VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
          ).bind(
            title,
            vStr(b.subtitle, 120, "subtitle"),
            vStr(b.description, 1000, "description"),
            youtubeId,
            vStr(b.duration, 20, "duration"),
            Number.isFinite(Number(b.sort_order)) ? Math.trunc(Number(b.sort_order)) : 0,
            b.published === false || b.published === 0 ? 0 : 1,
            now,
            source,
            r2Key,
            posterKey
          ).run();
          const newId = ins.meta?.last_row_id;
          if (newId) await env.DB.prepare("UPDATE films SET code = ? WHERE id = ?").bind(`F${newId}`, newId).run();
          const row = await env.DB.prepare(`SELECT ${FILM_COLS} FROM films WHERE id = ?`).bind(newId).first();
          return json(request, { ok: true, film: row ? filmPublic(row) : null }, 201, { admin: true });
        }

        // PUT /api/admin/films/:id — ubah film
        if (pathname.startsWith("/api/admin/films/") && request.method === "PUT") {
          const id = Number(pathname.slice("/api/admin/films/".length));
          if (!Number.isInteger(id) || id <= 0) return json(request, { error: "ID film tidak valid." }, 400, { admin: true });
          const b = await request.json();
          await ensureFilms(env);
          const cur = await env.DB.prepare("SELECT * FROM films WHERE id = ?").bind(id).first();
          if (!cur) return json(request, { error: "Film tidak ditemukan." }, 404, { admin: true });
          let youtubeId = cur.youtube_id;
          if (b.youtube !== undefined || b.youtube_id !== undefined) {
            youtubeId = extractYoutubeId(b.youtube ?? b.youtube_id);
            if (!youtubeId) return json(request, { error: "Link atau ID YouTube tidak valid." }, 400, { admin: true });
          }
          let r2Key = cur.r2_key;
          let posterKey = cur.poster_key;
          if (b.r2_key !== undefined && b.r2_key !== cur.r2_key) {
            if ((cur.source || "youtube") !== "upload") {
              return json(request, { error: "Film YouTube tidak bisa diganti file video." }, 400, { admin: true });
            }
            if (typeof b.r2_key !== "string" || !/^videos\/[A-Za-z0-9][A-Za-z0-9._-]*$/.test(b.r2_key) || b.r2_key.includes("posters/")) {
              return json(request, { error: "File video tidak valid." }, 400, { admin: true });
            }
            const vHead = await env.GALLERY_BUCKET.head(b.r2_key);
            if (!vHead) return json(request, { error: "File video tidak ditemukan di penyimpanan." }, 400, { admin: true });
            r2Key = b.r2_key;
          }
          if (b.poster_key !== undefined && b.poster_key !== cur.poster_key) {
            if (b.poster_key === null || b.poster_key === "") {
              posterKey = null;
            } else if (typeof b.poster_key === "string" && /^videos\/posters\/[A-Za-z0-9][A-Za-z0-9._-]*$/.test(b.poster_key)) {
              posterKey = b.poster_key;
            } else {
              return json(request, { error: "Poster tidak valid." }, 400, { admin: true });
            }
          }
          await env.DB.prepare(
            `UPDATE films SET title = ?, subtitle = ?, description = ?, youtube_id = ?, duration = ?, sort_order = ?, published = ?, r2_key = ?, poster_key = ? WHERE id = ?`
          ).bind(
            b.title !== undefined ? vStr(b.title, 120, "title", { required: true }) : cur.title,
            b.subtitle !== undefined ? vStr(b.subtitle, 120, "subtitle") : cur.subtitle,
            b.description !== undefined ? vStr(b.description, 1000, "description") : cur.description,
            youtubeId,
            b.duration !== undefined ? vStr(b.duration, 20, "duration") : cur.duration,
            b.sort_order !== undefined && Number.isFinite(Number(b.sort_order)) ? Math.trunc(Number(b.sort_order)) : cur.sort_order,
            b.published !== undefined ? (b.published === false || b.published === 0 ? 0 : 1) : cur.published,
            r2Key,
            posterKey,
            id
          ).run();
          // Hapus file lama yang sudah diganti (setelah update sukses)
          if (cur.r2_key && r2Key !== cur.r2_key) await env.GALLERY_BUCKET.delete(cur.r2_key).catch(() => {});
          if (cur.poster_key && posterKey !== cur.poster_key) await env.GALLERY_BUCKET.delete(cur.poster_key).catch(() => {});
          const row = await env.DB.prepare(`SELECT ${FILM_COLS} FROM films WHERE id = ?`).bind(id).first();
          return json(request, { ok: true, film: row ? filmPublic(row) : null }, 200, { admin: true });
        }

        // DELETE /api/admin/films/:id — hapus film (film upload: file R2 ikut dihapus; YouTube tetap di YouTube)
        if (pathname.startsWith("/api/admin/films/") && request.method === "DELETE") {
          const id = Number(pathname.slice("/api/admin/films/".length));
          if (!Number.isInteger(id) || id <= 0) return json(request, { error: "ID film tidak valid." }, 400, { admin: true });
          await ensureFilms(env);
          const delRow = await env.DB.prepare("SELECT r2_key, poster_key FROM films WHERE id = ?").bind(id).first();
          await env.DB.prepare("DELETE FROM films WHERE id = ?").bind(id).run();
          if (delRow?.r2_key) await env.GALLERY_BUCKET.delete(delRow.r2_key).catch(() => {});
          if (delRow?.poster_key) await env.GALLERY_BUCKET.delete(delRow.poster_key).catch(() => {});
          return json(request, { ok: true }, 200, { admin: true });
        }

        return json(request, { error: "Endpoint admin tidak ditemukan." }, 404, { admin: true });
      } catch (err) {
        if (err instanceof BadInput) return json(request, { error: err.message }, 400, { admin: true });
        console.error("admin api error:", String(err));
        return json(request, { error: "Terjadi kesalahan di server." }, 500, { admin: true });
      }
    }

    // 5. FALLBACK KE STATIC ASSETS — bungkus dengan security headers
    if (env.ASSETS) {
      const res = await env.ASSETS.fetch(request);
      const isAdminPage = pathname === "/admin" || pathname === "/admin.html" || pathname.startsWith("/admin");
      const headers = new Headers(res.headers);
      for (const [k, v] of Object.entries(baseSecurityHeaders(isAdminPage ? CSP_ADMIN : CSP_HTML))) headers.set(k, v);
      if (isAdminPage) {
        headers.set("Cache-Control", "no-store");
        headers.set("X-Robots-Tag", "noindex, nofollow");
      }
      return new Response(res.body, { status: res.status, statusText: res.statusText, headers });
    }
    return new Response("Not Found", { status: 404, headers: baseSecurityHeaders(CSP_API) });
  },
};
