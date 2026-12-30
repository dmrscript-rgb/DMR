import "jsr:@supabase/functions-js/edge-runtime.d.ts";
import { createClient } from "npm:@supabase/supabase-js@2";

const SUPABASE_URL = Deno.env.get("SUPABASE_URL") ?? "";
const SUPABASE_SERVICE_ROLE_KEY = Deno.env.get("SUPABASE_SERVICE_ROLE_KEY") ?? "";
const BUCKET_NAME = "manuscripts";
const VALID_DUTIES = ["ผู้ปริวรรต", "ผู้ตรวจทาน", "ผู้แก้ไข"];
const ROLE_LEVEL_MAP: Record<string, number> = { guest: 0, editor: 1, reviewer: 2, admin: 3 };

const supabase = createClient(SUPABASE_URL, SUPABASE_SERVICE_ROLE_KEY, {
  auth: { persistSession: false, autoRefreshToken: false }
});

const CORS_HEADERS: Record<string, string> = {
  "Access-Control-Allow-Origin": "*",
  "Access-Control-Allow-Methods": "GET, POST, PUT, PATCH, DELETE, OPTIONS",
  "Access-Control-Allow-Headers":
    "Authorization, X-Auth-Token, X-HTTP-Method-Override, Content-Type, Accept, apikey, x-client-info"
};

function jsonResponse(status: number, payload?: unknown): Response {
  if (status === 204) {
    return new Response(null, { status: 204, headers: CORS_HEADERS });
  }
  return new Response(JSON.stringify(payload ?? null), {
    status,
    headers: { ...CORS_HEADERS, "Content-Type": "application/json; charset=utf-8" }
  });
}

function errResponse(status: number, code: string, message: string, details: unknown[] = []): Response {
  return jsonResponse(status, { error: { code, message, details } });
}

// --- Crypto Helpers (Web Crypto API) ---
function toHex(bytes: Uint8Array): string {
  return Array.from(bytes).map((b) => b.toString(16).padStart(2, "0")).join("");
}

function fromHex(hex: string): Uint8Array {
  const out = new Uint8Array(hex.length / 2);
  for (let i = 0; i < out.length; i++) {
    out[i] = parseInt(hex.slice(i * 2, i * 2 + 2), 16);
  }
  return out;
}

function base64UrlEncode(data: Uint8Array | string): string {
  const bytes = typeof data === "string" ? new TextEncoder().encode(data) : data;
  let binary = "";
  for (let i = 0; i < bytes.length; i++) binary += String.fromCharCode(bytes[i]);
  return btoa(binary).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

function base64UrlDecodeToString(str: string): string {
  const padded = str.replace(/-/g, "+").replace(/_/g, "/") + "=".repeat((4 - (str.length % 4)) % 4);
  const bin = atob(padded);
  const bytes = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) bytes[i] = bin.charCodeAt(i);
  return new TextDecoder().decode(bytes);
}

function timingSafeEqual(a: Uint8Array, b: Uint8Array): boolean {
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) diff |= a[i] ^ b[i];
  return diff === 0;
}

async function hashPassword(password: string): Promise<string> {
  const salt = crypto.getRandomValues(new Uint8Array(16));
  const key = await crypto.subtle.importKey("raw", new TextEncoder().encode(password), "PBKDF2", false, ["deriveBits"]);
  const bits = await crypto.subtle.deriveBits({ name: "PBKDF2", salt, iterations: 100000, hash: "SHA-256" }, key, 256);
  return `pbkdf2:100000:${toHex(salt)}:${toHex(new Uint8Array(bits))}`;
}

async function verifyPassword(password: string, storedHash: string | null): Promise<boolean> {
  if (!storedHash || !storedHash.startsWith("pbkdf2:")) return false;
  const parts = storedHash.split(":");
  if (parts.length !== 4) return false;
  const iterations = Number(parts[1]);
  const salt = fromHex(parts[2]);
  const expected = fromHex(parts[3]);
  const key = await crypto.subtle.importKey("raw", new TextEncoder().encode(password), "PBKDF2", false, ["deriveBits"]);
  const bits = await crypto.subtle.deriveBits({ name: "PBKDF2", salt, iterations, hash: "SHA-256" }, key, expected.length * 8);
  return timingSafeEqual(new Uint8Array(bits), expected);
}

let cachedHmacKey: CryptoKey | null = null;
async function getHmacKey(): Promise<CryptoKey> {
  if (cachedHmacKey) return cachedHmacKey;
  const seed = await crypto.subtle.digest(
    "SHA-256",
    new TextEncoder().encode(`dmr-jwt-v1:${SUPABASE_SERVICE_ROLE_KEY}`)
  );
  cachedHmacKey = await crypto.subtle.importKey("raw", seed, { name: "HMAC", hash: "SHA-256" }, false, [
    "sign",
    "verify"
  ]);
  return cachedHmacKey;
}

async function issueToken(user: { id: string; username: string; role: string }): Promise<string> {
  const header = base64UrlEncode(JSON.stringify({ alg: "HS256", typ: "JWT" }));
  const payload = base64UrlEncode(
    JSON.stringify({
      sub: user.id,
      username: user.username,
      role: user.role,
      level: ROLE_LEVEL_MAP[user.role] ?? 1,
      exp: Math.floor(Date.now() / 1000) + 86400 * 7
    })
  );
  const key = await getHmacKey();
  const sig = await crypto.subtle.sign("HMAC", key, new TextEncoder().encode(`${header}.${payload}`));
  return `${header}.${payload}.${base64UrlEncode(new Uint8Array(sig))}`;
}

async function verifyToken(token: string): Promise<Record<string, unknown> | null> {
  const parts = token.split(".");
  if (parts.length !== 3) return null;
  const [h, p, s] = parts;
  try {
    const key = await getHmacKey();
    const expected = new Uint8Array(await crypto.subtle.sign("HMAC", key, new TextEncoder().encode(`${h}.${p}`)));
    const expectedB64 = base64UrlEncode(expected);
    if (expectedB64.length !== s.length) return null;
    if (!timingSafeEqual(new TextEncoder().encode(expectedB64), new TextEncoder().encode(s))) return null;
    const data = JSON.parse(base64UrlDecodeToString(p));
    if (!data || typeof data !== "object" || Number(data.exp || 0) < Math.floor(Date.now() / 1000)) return null;
    return data;
  } catch {
    return null;
  }
}

// --- Domain Helpers ---
function normalizeDuties(raw: unknown, role: string): string[] {
  if (role === "admin") return [...VALID_DUTIES];
  if (Array.isArray(raw)) {
    const filtered = raw.filter((x) => typeof x === "string" && VALID_DUTIES.includes(x));
    if (filtered.length) return Array.from(new Set(filtered));
  }
  if (role === "reviewer") return ["ผู้ตรวจทาน", "ผู้แก้ไข"];
  return ["ผู้ปริวรรต", "ผู้แก้ไข"];
}

function deriveRoleFromDuties(duties: string[], isAdmin: boolean): string {
  if (isAdmin) return "admin";
  if (duties.includes("ผู้ตรวจทาน")) return "reviewer";
  return "editor";
}

function toPublicUser(u: Record<string, unknown>) {
  const role = String(u.role || "editor");
  const duties = normalizeDuties(u.duties, role);
  return {
    id: String(u.id),
    username: String(u.username),
    full_name: String(u.full_name || u.username),
    email: String(u.email || ""),
    role,
    level: ROLE_LEVEL_MAP[role] ?? 1,
    duties,
    is_admin: role === "admin",
    avatar_url: u.avatar_url ?? null,
    auth_provider: u.google_sub ? "google" : u.password_hash ? "local" : "google",
    is_active: Boolean(u.is_active),
    created_at: u.created_at
  };
}

interface AuthContext {
  id: string | null;
  user: string;
  full_name: string;
  role: string;
  level: number;
  duties: string[];
  rawUser: Record<string, unknown> | null;
}

async function resolveAuth(req: Request): Promise<AuthContext> {
  const guest: AuthContext = {
    id: null,
    user: "guest",
    full_name: "บุคคลทั่วไป",
    role: "guest",
    level: 0,
    duties: [],
    rawUser: null
  };
  let token = (req.headers.get("x-auth-token") || "").trim();
  if (!token) {
    const authHeader = (req.headers.get("authorization") || "").trim();
    if (authHeader.toLowerCase().startsWith("bearer ")) {
      token = authHeader.slice(7).trim();
    }
  }
  if (!token) return guest;
  const claims = await verifyToken(token);
  if (!claims || !claims.sub) return guest;
  const { data: u } = await supabase.from("dmr_users").select("*").eq("id", String(claims.sub)).maybeSingle();
  if (!u || !u.is_active) return guest;
  const role = String(u.role || "editor");
  return {
    id: String(u.id),
    user: String(u.username),
    full_name: String(u.full_name || u.username),
    role,
    level: ROLE_LEVEL_MAP[role] ?? 1,
    duties: normalizeDuties(u.duties, role),
    rawUser: u
  };
}

function requireRoles(auth: AuthContext, roles: string[]): Response | null {
  if (auth.role === "guest") return errResponse(401, "UNAUTHORIZED", "กรุณาเข้าสู่ระบบก่อนดำเนินการ");
  if (!roles.includes(auth.role)) return errResponse(403, "FORBIDDEN", "สิทธิ์ของคุณไม่เพียงพอสำหรับคำสั่งนี้");
  return null;
}

async function addAudit(auth: AuthContext, entityType: string, entityId: string, action: string, summary: string) {
  const id = `aud-${Date.now()}-${Math.random().toString(36).slice(2, 7)}`;
  await supabase.from("dmr_audit_logs").insert({
    id,
    actor: auth.user,
    role: auth.role,
    entity_type: entityType,
    entity_id: String(entityId),
    action,
    summary
  });
}

function sanitizeImageUrl(raw: unknown): string | null {
  const s = String(raw || "").trim();
  if (!s) return null;
  if (/^https?:\/\/[^\s<>"']+$/i.test(s)) return s;
  const clean = s.replace(/\\/g, "/").replace(/^\/+/, "");
  if (clean.startsWith("ms/") && !clean.includes("..")) return clean;
  return null;
}

function sanitizeFolderName(raw: unknown): string | null {
  const s = String(raw || "").trim().replace(/\\/g, "/").replace(/^\/+|\/+$/g, "");
  if (!s || s.includes("..")) return null;
  const stripped = s.startsWith("ms/") ? s.slice(3) : s;
  const safe = stripped.replace(/[^A-Za-z0-9._-]+/g, "-").replace(/^-+|-+$/g, "");
  return safe ? `ms/${safe}` : null;
}

function folderToStoragePrefix(folder: string): string {
  const clean = folder.replace(/\\/g, "/").replace(/^\/+|\/+$/g, "");
  return clean.startsWith("ms/") ? clean.slice(3) : clean;
}

function publicStorageUrl(objectPath: string): string {
  return `${SUPABASE_URL}/storage/v1/object/public/${BUCKET_NAME}/${objectPath.split("/").map(encodeURIComponent).join("/")}`;
}

function sanitizeFootnotes(raw: unknown): Array<Record<string, unknown>> {
  if (!Array.isArray(raw)) return [];
  return raw
    .filter((x) => x && typeof x === "object")
    .map((x: Record<string, unknown>, idx: number) => ({
      number: Number(x.number || idx + 1),
      word: String(x.word || "").trim(),
      note: String(x.note || "").trim(),
      line: x.line !== undefined && x.line !== null ? Number(x.line) : null
    }))
    .filter((x) => x.word || x.note);
}

function formatFootnotesToText(footnotes: Array<Record<string, unknown>>): string | null {
  if (!footnotes.length) return null;
  return footnotes
    .map((f, i) => `${f.number || i + 1}. ${f.word ? `"${f.word}" ` : ""}${f.note}`)
    .join("\n");
}

function sanitizeLineHighlights(raw: unknown): unknown[] {
  return Array.isArray(raw) ? raw : [];
}

function formatDocRow(d: Record<string, unknown>) {
  return {
    ...d,
    id: String(d.id),
    keywords: Array.isArray(d.keywords) ? d.keywords : []
  };
}

function formatPageRow(p: Record<string, unknown>) {
  return {
    ...p,
    id: String(p.id),
    document_id: String(p.document_id),
    footnotes: Array.isArray(p.footnotes) ? p.footnotes : [],
    line_guides: Array.isArray(p.line_guides) ? p.line_guides : [],
    line_highlights: Array.isArray(p.line_highlights) ? p.line_highlights : []
  };
}

function contains(haystack: unknown, needle: string): boolean {
  if (!haystack || !needle) return false;
  return String(haystack).toLowerCase().includes(needle.toLowerCase());
}

function snippet(text: unknown, q: string, radius = 55): string {
  const str = String(text || "");
  const idx = str.toLowerCase().indexOf(q.toLowerCase());
  if (idx === -1) return str.slice(0, 120);
  const start = Math.max(0, idx - radius);
  const end = Math.min(str.length, idx + q.length + radius);
  return `${start > 0 ? "..." : ""}${str.slice(start, end)}${end < str.length ? "..." : ""}`;
}

async function listStorageFolders() {
  const { data: entries, error } = await supabase.storage.from(BUCKET_NAME).list("", { limit: 200, sortBy: { column: "name", order: "asc" } });
  if (error || !entries) return [];
  const folders: Array<{ folder: string; name: string; count: number; files: string[] }> = [];
  for (const entry of entries) {
    if (!entry.name || entry.name.startsWith(".")) continue;
    // Folder entries in Supabase Storage have id === null
    if (entry.id === null) {
      const { data: files } = await supabase.storage
        .from(BUCKET_NAME)
        .list(entry.name, { limit: 500, sortBy: { column: "name", order: "asc" } });
      const imgUrls = (files || [])
        .filter((f) => f.name && /\.(png|jpe?g|webp|gif)$/i.test(f.name))
        .map((f) => publicStorageUrl(`${entry.name}/${f.name}`));
      folders.push({
        folder: `ms/${entry.name}`,
        name: entry.name,
        count: imgUrls.length,
        files: imgUrls
      });
    }
  }
  return folders;
}

async function listStorageImagesInFolder(folder: string): Promise<string[]> {
  const prefix = folderToStoragePrefix(folder);
  if (!prefix) return [];
  const { data: files, error } = await supabase.storage
    .from(BUCKET_NAME)
    .list(prefix, { limit: 500, sortBy: { column: "name", order: "asc" } });
  if (error || !files) return [];
  return files
    .filter((f) => f.name && /\.(png|jpe?g|webp|gif)$/i.test(f.name))
    .map((f) => publicStorageUrl(`${prefix}/${f.name}`));
}

async function getSetting(key: string, fallback: Record<string, unknown>): Promise<Record<string, unknown>> {
  const { data } = await supabase.from("dmr_settings").select("value").eq("key", key).maybeSingle();
  return (data?.value as Record<string, unknown>) || fallback;
}

async function readJsonBody(req: Request): Promise<Record<string, unknown>> {
  try {
    const text = await req.text();
    if (!text) return {};
    const parsed = JSON.parse(text);
    return parsed && typeof parsed === "object" ? parsed : {};
  } catch {
    return {};
  }
}

Deno.serve(async (req: Request) => {
  if (req.method === "OPTIONS") {
    return new Response(null, { status: 204, headers: CORS_HEADERS });
  }

  try {
    const url = new URL(req.url);
    let method = req.method.toUpperCase();
    const override = req.headers.get("x-http-method-override") || url.searchParams.get("_method") || "";
    if (method === "POST" && ["PUT", "PATCH", "DELETE"].includes(override.toUpperCase())) {
      method = override.toUpperCase();
    }

    let route = url.searchParams.get("route") || "";
    if (!route) {
      const m = url.pathname.match(/\/dmr-api(\/.*)?$/);
      route = (m && m[1]) || "/";
    }
    if (!route.startsWith("/")) route = `/${route}`;
    if (route.length > 1 && route.endsWith("/")) route = route.slice(0, -1);

    const auth = await resolveAuth(req);

    // --- Metadata & Integration ---
    if (method === "GET" && route === "/metadata/options") {
      const opts = await getSetting("metadata_options", {
        document_types: ["สมุดไทยดำ", "สมุดไทยขาว", "ใบลาน", "พับสา", "กระดาษข่อย"],
        script_types: ["อักษรไทย", "อักษรขอมไทย", "ขอม", "อักษรธรรมล้านนา", "อักษรธรรมอีสาน", "อักษรไทน้อย"],
        languages: ["ไทย", "ไทยล้านนา", "ไทยอีสาน", "ขอม", "บาลี", "ไทย-บาลี", "ล้านนา-บาลี", "อีสาน-บาลี"],
        fonts: [
          { id: "sarabun-standard", label: "TH Sarabun / ไทยมาตรฐาน (UTF-8)" },
          { id: "pali-thai-serif", label: "ฟอนต์บาลีอักษรไทย (รองรับพินทุ/นิคหิต)" },
          { id: "noto-sans-tai-tham", label: "อักษรธรรมล้านนา (Tai Tham Unicode)" },
          { id: "khom-archival", label: "อักษรขอมโบราณ (Custom Archival Font)" }
        ]
      });
      return jsonResponse(200, { data: opts });
    }

    if (method === "GET" && route === "/integration/status") {
      return jsonResponse(200, {
        data: {
          data_source: "supabase",
          is_scripture_mode: false,
          base_url: SUPABASE_URL,
          auth_type: "supabase_edge"
        }
      });
    }

    if (method === "GET" && route === "/admin/integration") {
      const deny = requireRoles(auth, ["admin"]);
      if (deny) return deny;
      return jsonResponse(200, {
        data: {
          data_source: "local",
          is_scripture_mode: false,
          scripture: {
            base_url: "https://scripture.dhammakaya.network",
            auth_type: "apikey_header",
            auth_header: "ApiKey",
            has_api_key: false,
            username: "",
            has_password: false,
            timeout_seconds: 15,
            verify_ssl: true,
            default_page_size: 30,
            order_by: "IdDesc"
          }
        }
      });
    }

    if (method === "GET" && route === "/auth/config") {
      const g = await getSetting("google_auth", {
        enabled: true,
        client_id: "",
        allow_local_admin_fallback: true
      });
      return jsonResponse(200, {
        data: {
          google_enabled: Boolean(g.enabled ?? true),
          google_client_id: String(g.client_id || ""),
          allow_local_admin_fallback: Boolean(g.allow_local_admin_fallback ?? true),
          valid_duties: VALID_DUTIES
        }
      });
    }

    if ((method === "PUT" || method === "PATCH") && route === "/admin/auth-config") {
      const deny = requireRoles(auth, ["admin"]);
      if (deny) return deny;
      const body = await readJsonBody(req);
      const current = await getSetting("google_auth", { enabled: true, client_id: "", allow_local_admin_fallback: true });
      const next = {
        enabled: "google_enabled" in body ? Boolean(body.google_enabled) : Boolean(current.enabled ?? true),
        client_id: "google_client_id" in body ? String(body.google_client_id || "").trim() : String(current.client_id || ""),
        allow_local_admin_fallback:
          "allow_local_admin_fallback" in body
            ? Boolean(body.allow_local_admin_fallback)
            : Boolean(current.allow_local_admin_fallback ?? true)
      };
      await supabase.from("dmr_settings").upsert({ key: "google_auth", value: next, updated_at: new Date().toISOString() });
      await addAudit(auth, "auth_config", "google", "UPDATE_AUTH_CONFIG", "อัปเดตการตั้งค่า Google Sign-In บน Supabase");
      return jsonResponse(200, {
        data: {
          google_enabled: next.enabled,
          google_client_id: next.client_id,
          allow_local_admin_fallback: next.allow_local_admin_fallback,
          valid_duties: VALID_DUTIES
        }
      });
    }

    // --- Auth ---
    if (method === "POST" && route === "/auth/login") {
      const body = await readJsonBody(req);
      const uname = String(body.username || "").trim().toLowerCase();
      const pwd = String(body.password || "");
      if (!uname || !pwd) return errResponse(422, "VALIDATION_ERROR", "กรุณาระบุชื่อผู้ใช้และรหัสผ่าน");

      const { data: users } = await supabase.from("dmr_users").select("*");
      const u = (users || []).find(
        (x) => String(x.username || "").toLowerCase() === uname || String(x.email || "").toLowerCase() === uname
      );
      if (!u || !(await verifyPassword(pwd, u.password_hash))) {
        return errResponse(401, "INVALID_CREDENTIALS", "ชื่อผู้ใช้หรือรหัสผ่านไม่ถูกต้อง");
      }
      if (!u.is_active) {
        return errResponse(403, "USER_DISABLED", "บัญชีผู้ใช้นี้ถูกระงับการใช้งาน");
      }
      const token = await issueToken({ id: u.id, username: u.username, role: u.role });
      await addAudit(
        { id: u.id, user: u.username, full_name: u.full_name, role: u.role, level: ROLE_LEVEL_MAP[u.role] ?? 1, duties: [], rawUser: u },
        "auth",
        u.id,
        "LOGIN",
        `เข้าสู่ระบบ: ${u.username} (${u.role})`
      );
      return jsonResponse(200, { data: { access_token: token, token_type: "Bearer", user: toPublicUser(u) } });
    }

    if (method === "POST" && route === "/auth/google") {
      const body = await readJsonBody(req);
      const credential = String(body.credential || "").trim();
      if (!credential) return errResponse(422, "VALIDATION_ERROR", "ไม่พบ Google ID Token");

      const gCfg = await getSetting("google_auth", { enabled: true, client_id: "" });
      const clientId = String(gCfg.client_id || "").trim();
      if (!gCfg.enabled || !clientId) {
        return errResponse(400, "GOOGLE_AUTH_DISABLED", "ยังไม่ได้เปิดใช้งานหรือตั้งค่า Google Client ID");
      }

      const verifyRes = await fetch(`https://oauth2.googleapis.com/tokeninfo?id_token=${encodeURIComponent(credential)}`);
      if (!verifyRes.ok) {
        return errResponse(401, "INVALID_GOOGLE_TOKEN", "Google ID Token ไม่ถูกต้องหรือหมดอายุ");
      }
      const info = await verifyRes.json();
      if (info.aud !== clientId) {
        return errResponse(401, "INVALID_AUDIENCE", "Google Token ไม่ตรงกับ Client ID ของระบบ");
      }
      if (info.email_verified !== "true" && info.email_verified !== true) {
        return errResponse(401, "EMAIL_NOT_VERIFIED", "อีเมล Google ยังไม่ได้ยืนยันตัวตน");
      }
      const email = String(info.email || "").trim().toLowerCase();
      const { data: users } = await supabase.from("dmr_users").select("*");
      const u = (users || []).find((x) => String(x.email || "").trim().toLowerCase() === email);
      if (!u) {
        return errResponse(403, "STAFF_NOT_REGISTERED", `อีเมล ${email} ยังไม่ได้รับอนุญาตให้เข้าใช้งานระบบเจ้าหน้าที่`);
      }
      if (!u.is_active) {
        return errResponse(403, "USER_DISABLED", "บัญชีเจ้าหน้าที่นี้ถูกระงับการใช้งาน");
      }

      const patch: Record<string, unknown> = {
        google_sub: info.sub || u.google_sub,
        avatar_url: info.picture || u.avatar_url,
        updated_at: new Date().toISOString()
      };
      if (!u.full_name && info.name) patch.full_name = info.name;
      const { data: updated } = await supabase.from("dmr_users").update(patch).eq("id", u.id).select("*").single();
      const finalUser = updated || { ...u, ...patch };
      const token = await issueToken({ id: finalUser.id, username: finalUser.username, role: finalUser.role });
      await addAudit(
        { id: finalUser.id, user: finalUser.username, full_name: finalUser.full_name, role: finalUser.role, level: ROLE_LEVEL_MAP[finalUser.role] ?? 1, duties: [], rawUser: finalUser },
        "auth",
        finalUser.id,
        "GOOGLE_LOGIN",
        `เข้าสู่ระบบด้วย Google: ${email} (${finalUser.role})`
      );
      return jsonResponse(200, { data: { access_token: token, token_type: "Bearer", user: toPublicUser(finalUser) } });
    }

    if (method === "GET" && route === "/auth/me") {
      if (auth.rawUser) {
        return jsonResponse(200, { data: toPublicUser(auth.rawUser) });
      }
      return jsonResponse(200, {
        data: { id: null, username: "guest", full_name: "บุคคลทั่วไป", role: "guest", level: 0, duties: [], is_admin: false }
      });
    }

    if (method === "POST" && route === "/auth/logout") {
      return jsonResponse(200, { data: { logged_out: true } });
    }

    // --- Admin Users ---
    if (method === "GET" && route === "/admin/users") {
      const deny = requireRoles(auth, ["admin"]);
      if (deny) return deny;
      const { data } = await supabase.from("dmr_users").select("*").order("created_at", { ascending: true });
      return jsonResponse(200, { data: (data || []).map(toPublicUser) });
    }

    if (method === "POST" && route === "/admin/users") {
      const deny = requireRoles(auth, ["admin"]);
      if (deny) return deny;
      const body = await readJsonBody(req);
      const email = String(body.email || "").trim().toLowerCase();
      let username = String(body.username || "").trim();
      if (!username && email.includes("@")) username = email.split("@")[0];
      const fullName = String(body.full_name || username).trim();
      const password = String(body.password || "");
      const isAdmin = Boolean(body.is_admin || body.role === "admin");
      const duties = normalizeDuties(body.duties, isAdmin ? "admin" : String(body.role || "editor"));
      const role = body.role && ["editor", "reviewer", "admin"].includes(String(body.role))
        ? String(body.role)
        : deriveRoleFromDuties(duties, isAdmin);

      if (!username || (!email && password.length < 4)) {
        return errResponse(422, "VALIDATION_ERROR", "กรุณาระบุอีเมลหรือชื่อผู้ใช้และรหัสผ่าน");
      }

      const { data: existing } = await supabase.from("dmr_users").select("id, username, email");
      if ((existing || []).some((u) => String(u.username).toLowerCase() === username.toLowerCase())) {
        return errResponse(409, "DUPLICATE_USERNAME", "ชื่อผู้ใช้นี้มีอยู่ในระบบแล้ว");
      }
      if (email && (existing || []).some((u) => String(u.email || "").toLowerCase() === email)) {
        return errResponse(409, "DUPLICATE_EMAIL", "อีเมลนี้มีอยู่ในระบบแล้ว");
      }

      const id = `u-${Date.now()}`;
      const pwdHash = password.length >= 4 ? await hashPassword(password) : null;
      const { data: inserted, error } = await supabase
        .from("dmr_users")
        .insert({
          id,
          username,
          full_name: fullName,
          email,
          role,
          level: ROLE_LEVEL_MAP[role] ?? 1,
          duties,
          password_hash: pwdHash,
          is_active: true
        })
        .select("*")
        .single();
      if (error) return errResponse(500, "DB_ERROR", error.message);
      await addAudit(auth, "user", id, "CREATE_USER", `สร้างบัญชีเจ้าหน้าที่: ${username} (${role})`);
      return jsonResponse(201, { data: toPublicUser(inserted) });
    }

    const userMatch = route.match(/^\/admin\/users\/([^/]+)$/);
    if (userMatch && (method === "PATCH" || method === "DELETE")) {
      const deny = requireRoles(auth, ["admin"]);
      if (deny) return deny;
      const uid = userMatch[1];
      const { data: u } = await supabase.from("dmr_users").select("*").eq("id", uid).maybeSingle();
      if (!u) return errResponse(404, "USER_NOT_FOUND", "ไม่พบบัญชีผู้ใช้ที่ระบุ");

      if (method === "DELETE") {
        if (uid === auth.id) return errResponse(400, "SELF_DELETE_FORBIDDEN", "ไม่สามารถลบบัญชีของตัวเองได้");
        await supabase.from("dmr_users").delete().eq("id", uid);
        await addAudit(auth, "user", uid, "DELETE_USER", `ลบบัญชีเจ้าหน้าที่: ${u.username}`);
        return jsonResponse(204);
      }

      const body = await readJsonBody(req);
      const patch: Record<string, unknown> = { updated_at: new Date().toISOString() };
      const nextIsAdmin = "is_admin" in body ? Boolean(body.is_admin) : ("role" in body ? body.role === "admin" : u.role === "admin");
      if ("duties" in body || "is_admin" in body || "role" in body) {
        const nextDuties = normalizeDuties("duties" in body ? body.duties : u.duties, nextIsAdmin ? "admin" : String(body.role || u.role));
        const nextRole = "role" in body && ["editor", "reviewer", "admin"].includes(String(body.role))
          ? String(body.role)
          : deriveRoleFromDuties(nextDuties, nextIsAdmin);
        patch.role = nextRole;
        patch.level = ROLE_LEVEL_MAP[nextRole] ?? 1;
        patch.duties = nextRole === "admin" ? [...VALID_DUTIES] : nextDuties;
      }
      if ("is_active" in body) patch.is_active = Boolean(body.is_active);
      if ("full_name" in body && String(body.full_name || "").trim()) patch.full_name = String(body.full_name).trim();
      if ("email" in body) patch.email = String(body.email || "").trim().toLowerCase();
      if (body.password && String(body.password).length >= 4) {
        patch.password_hash = await hashPassword(String(body.password));
      }
      const { data: updated, error } = await supabase.from("dmr_users").update(patch).eq("id", uid).select("*").single();
      if (error) return errResponse(500, "DB_ERROR", error.message);
      await addAudit(auth, "user", uid, "UPDATE_USER", `อัปเดตบัญชีเจ้าหน้าที่: ${updated.username} (${updated.role})`);
      return jsonResponse(200, { data: toPublicUser(updated) });
    }

    // --- Audit Logs ---
    if (method === "GET" && route === "/admin/audit-logs") {
      const deny = requireRoles(auth, ["editor", "reviewer", "admin"]);
      if (deny) return deny;
      let q = supabase.from("dmr_audit_logs").select("*").order("created_at", { ascending: false }).limit(120);
      if (auth.role === "editor") q = q.eq("actor", auth.user);
      const { data } = await q;
      return jsonResponse(200, { data: data || [] });
    }

    // --- Media Folders & Upload (Supabase Storage) ---
    if (method === "GET" && route === "/media/folders") {
      const folders = await listStorageFolders();
      return jsonResponse(200, { data: folders });
    }

    const delFolderMatch = route.match(/^\/media\/folders\/([^/]+)$/);
    if (method === "DELETE" && delFolderMatch) {
      const deny = requireRoles(auth, ["admin"]);
      if (deny) return deny;
      const folderName = decodeURIComponent(delFolderMatch[1]).replace(/[^A-Za-z0-9._-]+/g, "-");
      const { data: files, error: listErr } = await supabase.storage
        .from(BUCKET_NAME)
        .list(folderName, { limit: 1000 });
      if (listErr) return errResponse(500, "STORAGE_ERROR", listErr.message);
      const paths = (files || [])
        .filter((f) => f.name && f.id !== null)
        .map((f) => `${folderName}/${f.name}`);
      let removedCount = 0;
      for (let i = 0; i < paths.length; i += 100) {
        const chunk = paths.slice(i, i + 100);
        const { error: rmErr } = await supabase.storage.from(BUCKET_NAME).remove(chunk);
        if (rmErr) return errResponse(500, "STORAGE_ERROR", rmErr.message);
        removedCount += chunk.length;
      }
      await addAudit(auth, "media", `ms/${folderName}`, "CLEAR_MEDIA_FOLDER", `ลบภาพทั้งหมด ${removedCount} ไฟล์ออกจาก ms/${folderName}`);
      return jsonResponse(200, { data: { folder: `ms/${folderName}`, removed_count: removedCount } });
    }

    if (method === "POST" && route === "/media/upload") {
      const deny = requireRoles(auth, ["editor", "reviewer", "admin"]);
      if (deny) return deny;

      const form = await req.formData();
      const docIdRaw = String(form.get("document_id") || "").trim();
      let folder = sanitizeFolderName(form.get("folder") || form.get("folder_name") || "");

      let docRow: Record<string, unknown> | null = null;
      if (docIdRaw) {
        const { data: d } = await supabase.from("dmr_documents").select("*").eq("id", Number(docIdRaw)).maybeSingle();
        if (!d) return errResponse(404, "NOT_FOUND", "ไม่พบเอกสารที่ระบุ");
        docRow = d;
        if (!folder) {
          folder = sanitizeFolderName(d.image_folder || d.document_code || `doc-${d.id}`);
        }
      }
      if (!folder) folder = `ms/upload-${Date.now()}`;
      const prefix = folderToStoragePrefix(folder);

      const files: File[] = [];
      for (const [k, v] of form.entries()) {
        if ((k === "files" || k === "files[]" || k === "file") && v instanceof File) {
          files.push(v);
        }
      }
      if (!files.length) {
        return errResponse(422, "NO_FILES", "กรุณาเลือกไฟล์ภาพที่ต้องการอัปโหลด");
      }

      const uploadedUrls: string[] = [];
      const skippedFiles: string[] = [];
      const allowedExt = new Set(["jpg", "jpeg", "png", "webp", "gif"]);

      for (const f of files) {
        const ext = (f.name.split(".").pop() || "").toLowerCase();
        if (!allowedExt.has(ext)) {
          skippedFiles.push(f.name);
          continue;
        }
        const safeName = f.name.replace(/[^A-Za-z0-9._-]+/g, "_");
        const objPath = `${prefix}/${safeName}`;
        const bytes = new Uint8Array(await f.arrayBuffer());
        const { error: upErr } = await supabase.storage.from(BUCKET_NAME).upload(objPath, bytes, {
          contentType: f.type || (ext === "png" ? "image/png" : "image/jpeg"),
          upsert: true
        });
        if (upErr) {
          skippedFiles.push(`${f.name} (${upErr.message})`);
          continue;
        }
        uploadedUrls.push(publicStorageUrl(objPath));
      }

      const createdPages: unknown[] = [];
      if (docRow && uploadedUrls.length) {
        const { data: existingPages } = await supabase
          .from("dmr_pages")
          .select("page_order, image_url")
          .eq("document_id", Number(docRow.id))
          .is("deleted_at", null);
        const existingSet = new Set((existingPages || []).map((p) => String(p.image_url || "").toLowerCase()));
        let maxOrder = (existingPages || []).reduce((m, p) => Math.max(m, Number(p.page_order || 0)), 0);

        for (const imgUrl of uploadedUrls) {
          if (existingSet.has(imgUrl.toLowerCase())) continue;
          maxOrder++;
          const fileBase = decodeURIComponent(imgUrl.split("/").pop() || `page-${maxOrder}`).replace(/\.[^.]+$/, "");
          const { data: insertedPage } = await supabase
            .from("dmr_pages")
            .insert({
              document_id: Number(docRow.id),
              page_order: maxOrder,
              original_page_label: fileBase,
              normalized_text: "",
              font_family_hint: "pali-thai-serif",
              image_url: imgUrl,
              status: "not_started",
              transcribed_by: auth.user
            })
            .select("*")
            .single();
          if (insertedPage) createdPages.push(formatPageRow(insertedPage));
        }
        await supabase
          .from("dmr_documents")
          .update({
            image_folder: folder,
            page_count: Math.max(Number(docRow.page_count || 0), maxOrder),
            updated_by: auth.user,
            updated_at: new Date().toISOString()
          })
          .eq("id", Number(docRow.id));
      }

      await addAudit(
        auth,
        "media",
        folder,
        "UPLOAD_IMAGES",
        `อัปโหลดภาพ ${uploadedUrls.length} ไฟล์ลง ${folder} (สร้างหน้าปริวรรตเพิ่ม ${createdPages.length} หน้า)`
      );

      return jsonResponse(201, {
        data: {
          folder,
          uploaded_count: uploadedUrls.length,
          uploaded_files: uploadedUrls,
          skipped_files: skippedFiles,
          synced_pages_count: createdPages.length,
          created_pages: createdPages
        }
      });
    }

    // --- Search ---
    if (method === "GET" && route === "/search") {
      const q = (url.searchParams.get("q") || "").trim();
      const scope = url.searchParams.get("scope") || "all";
      const results: unknown[] = [];
      if (q) {
        let docQ = supabase.from("dmr_documents").select("*").is("deleted_at", null);
        if (auth.role === "guest") docQ = docQ.eq("status", "published");
        const { data: docs } = await docQ;

        let pageQ = supabase.from("dmr_pages").select("*").is("deleted_at", null);
        if (auth.role === "guest") pageQ = pageQ.eq("status", "approved");
        const { data: pages } = await pageQ;

        const pagesByDoc = new Map<string, Array<Record<string, unknown>>>();
        for (const p of pages || []) {
          const k = String(p.document_id);
          if (!pagesByDoc.has(k)) pagesByDoc.set(k, []);
          pagesByDoc.get(k)!.push(p);
        }

        for (const doc of docs || []) {
          if (scope === "all" || scope === "metadata") {
            const kw = Array.isArray(doc.keywords) ? doc.keywords.join(" ") : "";
            if (
              contains(doc.title, q) ||
              contains(doc.subtitle, q) ||
              contains(doc.document_code, q) ||
              contains(doc.abstract, q) ||
              contains(kw, q)
            ) {
              results.push({
                match_type: "metadata",
                document_id: String(doc.id),
                document_code: doc.document_code,
                document_title: doc.title,
                document_status: doc.status,
                page_id: null,
                original_page_label: null,
                snippet: snippet(doc.abstract || doc.title, q)
              });
            }
          }
          if (scope === "all" || scope === "transcription") {
            for (const page of pagesByDoc.get(String(doc.id)) || []) {
              let src: unknown = null;
              if (contains(page.normalized_text, q)) src = page.normalized_text;
              else if (contains(page.diplomatic_text, q)) src = page.diplomatic_text;
              else if (contains(page.translation_notes, q)) src = page.translation_notes;
              if (src) {
                results.push({
                  match_type: "transcription",
                  document_id: String(doc.id),
                  document_code: doc.document_code,
                  document_title: doc.title,
                  document_status: doc.status,
                  page_id: String(page.id),
                  page_order: page.page_order,
                  original_page_label: page.original_page_label,
                  page_status: page.status,
                  snippet: snippet(src, q)
                });
              }
            }
          }
        }
      }
      return jsonResponse(200, { data: results, meta: { query: q, scope, total_items: results.length } });
    }

    // --- Documents List & Create ---
    if (method === "GET" && route === "/documents") {
      const includeDeleted = url.searchParams.get("include_deleted") === "true" && auth.role === "admin";
      let docQ = supabase.from("dmr_documents").select("*").order("id", { ascending: false });
      if (!includeDeleted) docQ = docQ.is("deleted_at", null);
      if (auth.role === "guest") docQ = docQ.eq("status", "published");

      const { data: docs, error } = await docQ;
      if (error) return errResponse(500, "DB_ERROR", error.message);

      const { data: allPages } = await supabase.from("dmr_pages").select("document_id, status").is("deleted_at", null);
      const statsMap = new Map<string, { total: number; approved: number; pending: number }>();
      for (const p of allPages || []) {
        const k = String(p.document_id);
        const cur = statsMap.get(k) || { total: 0, approved: 0, pending: 0 };
        cur.total++;
        if (p.status === "approved") cur.approved++;
        if (p.status === "pending_review") cur.pending++;
        statsMap.set(k, cur);
      }

      const typeF = url.searchParams.get("type") || "";
      const scriptF = url.searchParams.get("script") || "";
      const langF = url.searchParams.get("language") || "";
      const statusF = url.searchParams.get("status") || "";
      const searchF = (url.searchParams.get("search") || "").trim();

      const filtered = (docs || [])
        .filter((doc) => {
          if (typeF && doc.document_type !== typeF) return false;
          if (scriptF && doc.script_type !== scriptF) return false;
          if (langF && doc.language !== langF) return false;
          if (statusF && auth.role !== "guest" && doc.status !== statusF) return false;
          if (searchF) {
            const kw = Array.isArray(doc.keywords) ? doc.keywords.join(" ") : "";
            const hit =
              contains(doc.title, searchF) ||
              contains(doc.subtitle, searchF) ||
              contains(doc.document_code, searchF) ||
              contains(doc.abstract, searchF) ||
              contains(kw, searchF);
            if (!hit) return false;
          }
          return true;
        })
        .map((doc) => {
          const st = statsMap.get(String(doc.id)) || { total: 0, approved: 0, pending: 0 };
          return {
            ...formatDocRow(doc),
            total_pages: st.total,
            approved_page_count: st.approved,
            pending_review_count: st.pending
          };
        });

      return jsonResponse(200, {
        data: filtered,
        meta: { page: 1, limit: 100, total_items: filtered.length, total_pages: 1 }
      });
    }

    if (method === "POST" && route === "/documents") {
      const deny = requireRoles(auth, ["editor", "reviewer", "admin"]);
      if (deny) return deny;
      const body = await readJsonBody(req);
      const reqFields: Array<[string, string]> = [
        ["document_code", "รหัสเอกสาร"],
        ["title", "ชื่อเรื่องหลัก"],
        ["document_type", "ประเภทเอกสาร"],
        ["script_type", "อักษรที่ใช้"],
        ["language", "ภาษา"]
      ];
      const details: Array<{ field: string; message: string }> = [];
      for (const [f, label] of reqFields) {
        if (!String(body[f] || "").trim()) details.push({ field: f, message: `กรุณาระบุ${label}` });
      }
      if (details.length) return errResponse(422, "VALIDATION_ERROR", "ข้อมูล InfoCard ไม่ครบถ้วน", details);

      const code = String(body.document_code).trim();
      const { data: dup } = await supabase
        .from("dmr_documents")
        .select("id")
        .ilike("document_code", code)
        .is("deleted_at", null)
        .maybeSingle();
      if (dup) {
        return errResponse(409, "DUPLICATE_DOCUMENT_CODE", "รหัสเอกสารนี้มีอยู่ในระบบแล้ว", [
          { field: "document_code", message: "รหัสเอกสารซ้ำกับรายการเดิม" }
        ]);
      }

      const kw = Array.isArray(body.keywords)
        ? body.keywords
        : String(body.keywords || "")
            .split(",")
            .map((s) => s.trim())
            .filter(Boolean);
      const imageFolder = sanitizeFolderName(body.image_folder);
      const insertRow = {
        document_code: code,
        title: String(body.title).trim(),
        subtitle: String(body.subtitle || "").trim() || null,
        document_type: String(body.document_type).trim(),
        script_type: String(body.script_type).trim(),
        language: String(body.language).trim(),
        page_count: body.page_count ? Number(body.page_count) : null,
        image_folder: imageFolder,
        provenance: String(body.provenance || "").trim() || null,
        era_or_year: String(body.era_or_year || "").trim() || null,
        physical_condition: String(body.physical_condition || "").trim() || null,
        category: String(body.category || "").trim() || null,
        keywords: kw,
        abstract: String(body.abstract || "").trim() || null,
        notes: String(body.notes || "").trim() || null,
        status: "draft",
        scripture: body.scripture && typeof body.scripture === "object" ? body.scripture : null,
        manuscript_meta: body.manuscript_meta && typeof body.manuscript_meta === "object" ? body.manuscript_meta : null,
        created_by: auth.user,
        updated_by: auth.user
      };
      const { data: created, error } = await supabase.from("dmr_documents").insert(insertRow).select("*").single();
      if (error) return errResponse(500, "DB_ERROR", error.message);
      await addAudit(auth, "document", String(created.id), "CREATE_INFOCARD", `สร้าง InfoCard: ${created.document_code} (${created.title})`);
      return jsonResponse(201, { data: { ...formatDocRow(created), pages: [] } });
    }

    // --- Single Document & Nested Page Routes ---
    const docMatch = route.match(/^\/documents\/([^/]+)(?:\/(status|restore|permanent|pages(?:\/(?:reorder|sync-images))?))?$/);
    if (docMatch) {
      const docId = Number(docMatch[1]);
      const sub = docMatch[2] || "";
      if (Number.isNaN(docId)) return errResponse(404, "NOT_FOUND", "ไม่พบเอกสารที่ระบุ");

      const { data: doc } = await supabase.from("dmr_documents").select("*").eq("id", docId).maybeSingle();
      if (!doc) return errResponse(404, "NOT_FOUND", "ไม่พบเอกสารที่ระบุ");

      if (method === "POST" && sub === "restore") {
        const deny = requireRoles(auth, ["admin"]);
        if (deny) return deny;
        const { data: updated } = await supabase
          .from("dmr_documents")
          .update({ deleted_at: null, updated_by: auth.user, updated_at: new Date().toISOString() })
          .eq("id", docId)
          .select("*")
          .single();
        await addAudit(auth, "document", String(docId), "RESTORE_INFOCARD", `กู้คืนเอกสาร: ${doc.document_code}`);
        return jsonResponse(200, { data: formatDocRow(updated) });
      }

      if (method === "DELETE" && sub === "permanent") {
        const deny = requireRoles(auth, ["admin"]);
        if (deny) return deny;
        await supabase.from("dmr_documents").delete().eq("id", docId);
        await addAudit(auth, "document", String(docId), "HARD_DELETE_INFOCARD", `ลบเอกสารถาวร: ${doc.document_code}`);
        return jsonResponse(204);
      }

      if (doc.deleted_at && auth.role !== "admin") return errResponse(404, "NOT_FOUND", "ไม่พบเอกสารที่ระบุ");

      if (method === "GET" && sub === "") {
        if (auth.role === "guest" && doc.status !== "published") {
          return errResponse(404, "NOT_FOUND", "ไม่พบเอกสารที่เผยแพร่");
        }
        let pQ = supabase.from("dmr_pages").select("*").eq("document_id", docId).is("deleted_at", null).order("page_order", { ascending: true });
        if (auth.role === "guest") pQ = pQ.eq("status", "approved");
        const { data: pages } = await pQ;
        return jsonResponse(200, { data: { ...formatDocRow(doc), pages: (pages || []).map(formatPageRow) } });
      }

      if ((method === "PUT" || method === "PATCH") && sub === "") {
        const deny = requireRoles(auth, ["editor", "reviewer", "admin"]);
        if (deny) return deny;
        const body = await readJsonBody(req);
        const patch: Record<string, unknown> = { updated_by: auth.user, updated_at: new Date().toISOString() };
        const strFields = [
          "document_code",
          "title",
          "subtitle",
          "document_type",
          "script_type",
          "language",
          "provenance",
          "era_or_year",
          "physical_condition",
          "category",
          "abstract",
          "notes"
        ];
        for (const f of strFields) {
          if (f in body) {
            const v = String(body[f] ?? "").trim();
            patch[f] = ["document_code", "title", "document_type", "script_type", "language"].includes(f) ? v : (v || null);
          }
        }
        if ("page_count" in body) patch.page_count = body.page_count ? Number(body.page_count) : null;
        if ("image_folder" in body) patch.image_folder = sanitizeFolderName(body.image_folder);
        if ("keywords" in body) {
          patch.keywords = Array.isArray(body.keywords)
            ? body.keywords
            : String(body.keywords || "").split(",").map((s) => s.trim()).filter(Boolean);
        }
        if ("scripture" in body && typeof body.scripture === "object") patch.scripture = body.scripture;
        if ("manuscript_meta" in body && typeof body.manuscript_meta === "object") patch.manuscript_meta = body.manuscript_meta;

        const { data: updated, error } = await supabase.from("dmr_documents").update(patch).eq("id", docId).select("*").single();
        if (error) return errResponse(500, "DB_ERROR", error.message);
        await addAudit(auth, "document", String(docId), "UPDATE_INFOCARD", `แก้ไข InfoCard: ${updated.document_code}`);
        return jsonResponse(200, { data: formatDocRow(updated) });
      }

      if (method === "PATCH" && sub === "status") {
        const deny = requireRoles(auth, ["reviewer", "admin"]);
        if (deny) return deny;
        const body = await readJsonBody(req);
        const st = String(body.status || "");
        if (!["draft", "published"].includes(st)) {
          return errResponse(422, "INVALID_STATUS", "สถานะเอกสารต้องเป็น draft หรือ published");
        }
        const { data: updated } = await supabase
          .from("dmr_documents")
          .update({ status: st, updated_by: auth.user, updated_at: new Date().toISOString() })
          .eq("id", docId)
          .select("*")
          .single();
        await addAudit(auth, "document", String(docId), "CHANGE_DOC_STATUS", `เปลี่ยนสถานะเอกสาร ${doc.document_code}: ${doc.status} → ${st}`);
        return jsonResponse(200, { data: formatDocRow(updated) });
      }

      if (method === "DELETE" && sub === "") {
        const deny = requireRoles(auth, ["reviewer", "admin"]);
        if (deny) return deny;
        await supabase
          .from("dmr_documents")
          .update({ deleted_at: new Date().toISOString(), updated_by: auth.user, updated_at: new Date().toISOString() })
          .eq("id", docId);
        await addAudit(auth, "document", String(docId), "SOFT_DELETE_INFOCARD", `ลบเอกสารแบบ Soft Delete: ${doc.document_code}`);
        return jsonResponse(204);
      }

      if (method === "DELETE" && sub === "pages") {
        const deny = requireRoles(auth, ["admin"]);
        if (deny) return deny;
        const { data: existingPages } = await supabase
          .from("dmr_pages")
          .select("id")
          .eq("document_id", docId);
        const count = (existingPages || []).length;
        const { error: delErr } = await supabase.from("dmr_pages").delete().eq("document_id", docId);
        if (delErr) return errResponse(500, "DB_ERROR", delErr.message);
        await supabase
          .from("dmr_documents")
          .update({ page_count: 0, updated_by: auth.user, updated_at: new Date().toISOString() })
          .eq("id", docId);
        await addAudit(auth, "document", String(docId), "CLEAR_DOC_PAGES", `ล้างหน้าปริวรรตเดิมทั้งหมด ${count} หน้าของเอกสาร ${doc.document_code}`);
        return jsonResponse(200, { data: { cleared_count: count } });
      }

      if (method === "POST" && sub === "pages") {
        const deny = requireRoles(auth, ["editor", "reviewer", "admin"]);
        if (deny) return deny;
        const body = await readJsonBody(req);
        const label = String(body.original_page_label || "").trim();
        const norm = String(body.normalized_text || "").trim();
        const imageUrl = sanitizeImageUrl(body.image_url);
        const status = ["not_started", "in_progress", "pending_review"].includes(String(body.status || ""))
          ? String(body.status)
          : !norm && imageUrl
          ? "not_started"
          : "in_progress";
        if (!label || (!norm && status !== "not_started")) {
          return errResponse(422, "VALIDATION_ERROR", "กรุณาระบุเลขหน้าต้นฉบับและข้อความปริวรรต");
        }
        const { count } = await supabase
          .from("dmr_pages")
          .select("*", { count: "exact", head: true })
          .eq("document_id", docId)
          .is("deleted_at", null);
        const order = body.page_order && Number(body.page_order) > 0 ? Number(body.page_order) : (count || 0) + 1;
        const footnotes = sanitizeFootnotes(body.footnotes);
        const notesText = String(body.translation_notes || "").trim() || formatFootnotesToText(footnotes);

        const { data: created, error } = await supabase
          .from("dmr_pages")
          .insert({
            document_id: docId,
            page_order: order,
            original_page_label: label,
            diplomatic_text: String(body.diplomatic_text || "").trim() || null,
            normalized_text: norm,
            translation_notes: notesText,
            footnotes,
            font_family_hint: String(body.font_family_hint || "pali-thai-serif"),
            image_url: imageUrl,
            line_guides: Array.isArray(body.line_guides) ? body.line_guides : [],
            line_highlights: sanitizeLineHighlights(body.line_highlights),
            status,
            transcribed_by: auth.user
          })
          .select("*")
          .single();
        if (error) return errResponse(500, "DB_ERROR", error.message);

        await supabase.from("dmr_page_revisions").insert({
          page_id: created.id,
          version: 1,
          diplomatic_text: created.diplomatic_text,
          normalized_text: created.normalized_text,
          changed_by: auth.user
        });
        await addAudit(auth, "page", String(created.id), "CREATE_PAGE", `เพิ่มหน้าปริวรรต '${label}' ในเอกสาร ${doc.document_code}`);
        return jsonResponse(201, { data: formatPageRow(created) });
      }

      if (method === "POST" && sub === "pages/sync-images") {
        const deny = requireRoles(auth, ["editor", "reviewer", "admin"]);
        if (deny) return deny;
        const body = await readJsonBody(req);
        const folder = sanitizeFolderName(body.image_folder || doc.image_folder);
        if (!folder) return errResponse(422, "NO_IMAGE_FOLDER", "เอกสารนี้ยังไม่ได้ระบุโฟลเดอร์ภาพ");

        const files = await listStorageImagesInFolder(folder);
        if (!files.length) return errResponse(404, "NO_IMAGES_FOUND", `ไม่พบไฟล์ภาพในโฟลเดอร์ ${folder}`);

        const { data: existingPages } = await supabase
          .from("dmr_pages")
          .select("page_order, image_url")
          .eq("document_id", docId)
          .is("deleted_at", null);
        const existingSet = new Set((existingPages || []).map((p) => String(p.image_url || "").toLowerCase()));
        let maxOrder = (existingPages || []).reduce((m, p) => Math.max(m, Number(p.page_order || 0)), 0);

        const created: unknown[] = [];
        let skipped = 0;
        for (const fileUrl of files) {
          if (existingSet.has(fileUrl.toLowerCase())) {
            skipped++;
            continue;
          }
          maxOrder++;
          const label = decodeURIComponent(fileUrl.split("/").pop() || `page-${maxOrder}`).replace(/\.[^.]+$/, "");
          const { data: p } = await supabase
            .from("dmr_pages")
            .insert({
              document_id: docId,
              page_order: maxOrder,
              original_page_label: label,
              normalized_text: "",
              font_family_hint: "pali-thai-serif",
              image_url: fileUrl,
              status: "not_started",
              transcribed_by: auth.user
            })
            .select("*")
            .single();
          if (p) created.push(formatPageRow(p));
        }

        await supabase
          .from("dmr_documents")
          .update({
            image_folder: folder,
            page_count: doc.page_count || files.length,
            updated_by: auth.user,
            updated_at: new Date().toISOString()
          })
          .eq("id", docId);

        await addAudit(auth, "document", String(docId), "SYNC_IMAGES", `ซิงก์ภาพจาก ${folder} เข้า ${doc.document_code}: เพิ่มใหม่ ${created.length} หน้า`);
        return jsonResponse(200, {
          data: {
            image_folder: folder,
            total_images_found: files.length,
            created_count: created.length,
            skipped_count: skipped,
            created_pages: created
          }
        });
      }

      if (method === "PUT" && sub === "pages/reorder") {
        const deny = requireRoles(auth, ["editor", "reviewer", "admin"]);
        if (deny) return deny;
        const body = await readJsonBody(req);
        const ids = Array.isArray(body.page_ids) ? body.page_ids : [];
        for (let i = 0; i < ids.length; i++) {
          const pid = Number(ids[i]);
          if (!Number.isNaN(pid)) {
            await supabase
              .from("dmr_pages")
              .update({ page_order: i + 1, updated_at: new Date().toISOString() })
              .eq("id", pid)
              .eq("document_id", docId);
          }
        }
        await addAudit(auth, "document", String(docId), "REORDER_PAGES", `จัดเรียงลำดับหน้าปริวรรตใหม่ใน ${doc.document_code}`);
        return jsonResponse(200, { data: { reordered: true } });
      }
    }

    // --- Single Page Routes ---
    const pageMatch = route.match(/^\/pages\/([^/]+)(?:\/(status|revisions))?$/);
    if (pageMatch) {
      const pageId = Number(pageMatch[1]);
      const sub = pageMatch[2] || "";
      if (Number.isNaN(pageId)) return errResponse(404, "NOT_FOUND", "ไม่พบหน้าปริวรรตที่ระบุ");

      const { data: page } = await supabase.from("dmr_pages").select("*").eq("id", pageId).is("deleted_at", null).maybeSingle();
      if (!page) return errResponse(404, "NOT_FOUND", "ไม่พบหน้าปริวรรตที่ระบุ");

      const { data: doc } = await supabase.from("dmr_documents").select("id, document_code, status").eq("id", page.document_id).maybeSingle();

      if (method === "GET" && sub === "") {
        if (auth.role === "guest" && (doc?.status !== "published" || page.status !== "approved")) {
          return errResponse(404, "NOT_FOUND", "ไม่พบหน้าปริวรรตที่เผยแพร่");
        }
        return jsonResponse(200, { data: formatPageRow(page) });
      }

      if (method === "GET" && sub === "revisions") {
        const deny = requireRoles(auth, ["editor", "reviewer", "admin"]);
        if (deny) return deny;
        const { data: revs } = await supabase
          .from("dmr_page_revisions")
          .select("version, diplomatic_text, normalized_text, changed_by, changed_at")
          .eq("page_id", pageId)
          .order("version", { ascending: true });
        if (revs && revs.length) return jsonResponse(200, { data: revs });
        return jsonResponse(200, {
          data: [
            {
              version: 1,
              diplomatic_text: page.diplomatic_text,
              normalized_text: page.normalized_text,
              changed_by: page.transcribed_by || "system",
              changed_at: page.updated_at || page.created_at
            }
          ]
        });
      }

      if ((method === "PUT" || method === "PATCH") && sub === "") {
        const deny = requireRoles(auth, ["editor", "reviewer", "admin"]);
        if (deny) return deny;
        const body = await readJsonBody(req);
        const patch: Record<string, unknown> = {
          updated_at: new Date().toISOString(),
          transcribed_by: auth.user
        };
        if ("original_page_label" in body) patch.original_page_label = String(body.original_page_label || "").trim();
        if ("diplomatic_text" in body) patch.diplomatic_text = String(body.diplomatic_text || "").trim() || null;
        if ("normalized_text" in body) patch.normalized_text = String(body.normalized_text || "").trim();
        if ("translation_notes" in body) patch.translation_notes = String(body.translation_notes || "").trim() || null;
        if ("font_family_hint" in body) patch.font_family_hint = String(body.font_family_hint || "pali-thai-serif").trim();
        if ("image_url" in body) patch.image_url = sanitizeImageUrl(body.image_url);
        if ("page_order" in body) patch.page_order = Number(body.page_order);
        if ("line_guides" in body && Array.isArray(body.line_guides)) patch.line_guides = body.line_guides;
        if ("line_highlights" in body) patch.line_highlights = sanitizeLineHighlights(body.line_highlights);
        if ("footnotes" in body) {
          const fn = sanitizeFootnotes(body.footnotes);
          patch.footnotes = fn;
          if (!("translation_notes" in body) || !String(body.translation_notes || "").trim()) {
            patch.translation_notes = formatFootnotesToText(fn);
          }
        }
        const nextNorm = "normalized_text" in patch ? String(patch.normalized_text || "") : String(page.normalized_text || "");
        if (page.status === "not_started" && nextNorm.trim()) {
          patch.status = "in_progress";
        }

        const { data: updated, error } = await supabase.from("dmr_pages").update(patch).eq("id", pageId).select("*").single();
        if (error) return errResponse(500, "DB_ERROR", error.message);

        const { count: revCount } = await supabase
          .from("dmr_page_revisions")
          .select("*", { count: "exact", head: true })
          .eq("page_id", pageId);
        await supabase.from("dmr_page_revisions").insert({
          page_id: pageId,
          version: (revCount || 0) + 1,
          diplomatic_text: updated.diplomatic_text,
          normalized_text: updated.normalized_text,
          changed_by: auth.user,
          changed_at: updated.updated_at
        });

        await addAudit(auth, "page", String(pageId), "UPDATE_PAGE", `แก้ไขหน้าปริวรรต '${updated.original_page_label}' (${doc?.document_code || ""})`);
        return jsonResponse(200, { data: formatPageRow(updated) });
      }

      if (method === "PATCH" && sub === "status") {
        const deny = requireRoles(auth, ["editor", "reviewer", "admin"]);
        if (deny) return deny;
        const body = await readJsonBody(req);
        const newStatus = String(body.status || "");
        const comment = String(body.review_comment || "").trim();

        if (!["not_started", "in_progress", "pending_review", "needs_revision", "approved"].includes(newStatus)) {
          return errResponse(422, "INVALID_STATUS", "สถานะหน้าปริวรรตไม่ถูกต้อง");
        }
        if (auth.role === "editor" && !["in_progress", "pending_review"].includes(newStatus)) {
          return errResponse(403, "FORBIDDEN", "Editor สามารถส่งตรวจทานได้เท่านั้น ไม่สามารถอนุมัติหรือปฏิเสธเองได้");
        }
        if (newStatus === "needs_revision" && !comment) {
          return errResponse(422, "COMMENT_REQUIRED", "กรุณาระบุความเห็นผู้ตรวจทานเมื่อส่งกลับแก้ไข");
        }

        const now = new Date().toISOString();
        const patch: Record<string, unknown> = { status: newStatus, updated_at: now };
        if (newStatus === "approved" || newStatus === "needs_revision") {
          patch.reviewed_by = auth.user;
          patch.reviewed_at = now;
          patch.review_comment = comment || page.review_comment;
        }
        const { data: updated, error } = await supabase.from("dmr_pages").update(patch).eq("id", pageId).select("*").single();
        if (error) return errResponse(500, "DB_ERROR", error.message);

        await addAudit(auth, "page", String(pageId), "CHANGE_PAGE_STATUS", `เปลี่ยนสถานะหน้า '${page.original_page_label}': ${page.status} → ${newStatus}`);
        return jsonResponse(200, { data: formatPageRow(updated) });
      }

      if (method === "DELETE" && sub === "") {
        const deny = requireRoles(auth, ["reviewer", "admin"]);
        if (deny) return deny;
        await supabase.from("dmr_pages").update({ deleted_at: new Date().toISOString(), updated_at: new Date().toISOString() }).eq("id", pageId);
        await addAudit(auth, "page", String(pageId), "DELETE_PAGE", `ลบหน้าปริวรรต '${page.original_page_label}'`);
        return jsonResponse(204);
      }
    }

    if (method === "POST" && route === "/demo/reset") {
      const deny = requireRoles(auth, ["admin"]);
      if (deny) return deny;
      return errResponse(400, "DISABLED_IN_SUPABASE", "ปิดการใช้งานปุ่มรีเซ็ตข้อมูลจำลองในโหมด Supabase เพื่อป้องกันข้อมูลจริงสูญหาย");
    }

    return errResponse(404, "ROUTE_NOT_FOUND", `ไม่พบเส้นทาง API: ${method} ${route}`);
  } catch (err) {
    const msg = err instanceof Error ? err.message : String(err);
    return errResponse(500, "INTERNAL_ERROR", msg);
  }
});
