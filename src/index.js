var __defProp = Object.defineProperty;
var __name = (target, value) => __defProp(target, "name", { value, configurable: true });

// src/index.ts
var ALLOWED_BYOK_HOSTS = /* @__PURE__ */ new Set([
  "api.openai.com",
  "api.anthropic.com",
  "generativelanguage.googleapis.com",
  "api.deepseek.com",
  "api.kie.ai",
  "gateway.rayucode.com"
]);
var BYOK_PROVIDERS = {
  khmer_credits: { id: "khmer_credits", label: "Khmer Chess Credits", base_url: "", kind: "khmer_credits", needs_key: true },
  deepseek: { id: "deepseek", label: "DeepSeek (BYOK)", base_url: "https://api.deepseek.com/v1", kind: "openai", needs_key: true },
  kie: { id: "kie", label: "Kie.ai Market (BYOK)", base_url: "https://api.kie.ai", kind: "kie", needs_key: true },
  openai: { id: "openai", label: "OpenAI / Codex (BYOK)", base_url: "https://api.openai.com/v1", kind: "openai", needs_key: true },
  anthropic: { id: "anthropic", label: "Anthropic Claude (BYOK)", base_url: "https://api.anthropic.com/v1", kind: "anthropic", needs_key: true },
  gemini: { id: "gemini", label: "Google Gemini (BYOK)", base_url: "https://generativelanguage.googleapis.com/v1beta/openai", kind: "openai", needs_key: true },
  rayu: { id: "rayu", label: "Rayu Gateway (BYOK)", base_url: "https://gateway.rayucode.com/v1", kind: "openai", needs_key: true }
};
var KIE_MODELS = [
  "deepseek-v4-1-flash",
  "deepseek-v4-pro",
  "gpt-5-2",
  "gpt-6-2-sol",
  "gpt-6-2-astra",
  "claude-sonnet-4-5",
  "claude-haiku-4-5",
  "gemini-4-carbon-openai",
  "gemini-4-hydrogen-openai",
  "gemini-4-neon-openai",
  "gemini-3-pro",
  "gemini-3-1-pro",
  "gemini-3-6-flash-openai",
  "gemini-2.5-pro",
  "gemini-2.5-flash"
];
var DEFAULT_KIE_PRICE_BOOK = {
  "deepseek-v4-1-flash": [0.12, 25e-4, 0.475],
  "kie/deepseek-v4-1-flash": [0.12, 25e-4, 0.475],
  "kie/deepseek-v4-pro": [0.55, 0.14, 2],
  "deepseek/deepseek-v4-flash": [0.12, 3e-3, 0.48],
  "deepseek/deepseek-chat": [0.27, 0.07, 1.1],
  "deepseek/deepseek-v4-pro": [0.55, 0.14, 2],
  "deepseek/deepseek-reasoner": [0.55, 0.14, 2.19]
};
var PROVIDER_KEY_FIELDS = ["kie_api_key", "deepseek_api_key", "openai_api_key", "anthropic_api_key", "gemini_api_key"];
function nowIso() {
  return (/* @__PURE__ */ new Date()).toISOString().replace(/\.\d{3}Z$/, "Z");
}
__name(nowIso, "nowIso");
function nowSec() {
  return Math.floor(Date.now() / 1e3);
}
__name(nowSec, "nowSec");
function jsonResp(data, status = 200) {
  return new Response(JSON.stringify(data), {
    status,
    headers: {
      "Content-Type": "application/json; charset=utf-8",
      "Cache-Control": "no-store"
    }
  });
}
__name(jsonResp, "jsonResp");
function htmlResp(html, status = 200) {
  return new Response(html, {
    status,
    headers: {
      "Content-Type": "text/html; charset=utf-8",
      "Cache-Control": "no-store"
    }
  });
}
__name(htmlResp, "htmlResp");
function clientIp(req) {
  return req.headers.get("CF-Connecting-IP") || (req.headers.get("X-Forwarded-For") || "").split(",")[0].trim() || "unknown";
}
__name(clientIp, "clientIp");
function randomHex(byteLen) {
  const arr = new Uint8Array(byteLen);
  crypto.getRandomValues(arr);
  return Array.from(arr, (b) => b.toString(16).padStart(2, "0")).join("");
}
__name(randomHex, "randomHex");
function toBase64Url(bytes) {
  let bin = "";
  for (const b of bytes) bin += String.fromCharCode(b);
  return btoa(bin).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}
__name(toBase64Url, "toBase64Url");
function randomToken(byteLen) {
  const arr = new Uint8Array(byteLen);
  crypto.getRandomValues(arr);
  return toBase64Url(arr);
}
__name(randomToken, "randomToken");
async function sha256Base64Url(input) {
  const digest = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(input));
  return toBase64Url(new Uint8Array(digest));
}
__name(sha256Base64Url, "sha256Base64Url");
function timingSafeEqualStr(a, b) {
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) diff |= a.charCodeAt(i) ^ b.charCodeAt(i);
  return diff === 0;
}
__name(timingSafeEqualStr, "timingSafeEqualStr");
async function hashPassword(password) {
  const salt = randomHex(16);
  const keyMat = await crypto.subtle.importKey("raw", new TextEncoder().encode(password), "PBKDF2", false, ["deriveBits"]);
  const bits = await crypto.subtle.deriveBits(
    { name: "PBKDF2", salt: new TextEncoder().encode(salt), iterations: 1e5, hash: "SHA-256" },
    keyMat,
    256
  );
  const dk = Array.from(new Uint8Array(bits), (b) => b.toString(16).padStart(2, "0")).join("");
  return `pbkdf2_100k$${salt}$${dk}`;
}
__name(hashPassword, "hashPassword");
async function verifyPassword(password, stored) {
  try {
    const parts = stored.split("$");
    if (parts.length !== 3) return false;
    const [scheme, salt, dk] = parts;
    const iters = scheme === "pbkdf2_100k" ? 1e5 : 12e4;
    if (iters > 1e5) return false;
    const keyMat = await crypto.subtle.importKey("raw", new TextEncoder().encode(password), "PBKDF2", false, ["deriveBits"]);
    const bits = await crypto.subtle.deriveBits(
      { name: "PBKDF2", salt: new TextEncoder().encode(salt), iterations: iters, hash: "SHA-256" },
      keyMat,
      256
    );
    const test = Array.from(new Uint8Array(bits), (b) => b.toString(16).padStart(2, "0")).join("");
    return timingSafeEqualStr(test, dk);
  } catch {
    return false;
  }
}
__name(verifyPassword, "verifyPassword");
function maskKey(val) {
  if (!val) return "";
  return val.length >= 10 ? `${val.slice(0, 4)}\u2026${val.slice(-4)}` : "configured";
}
__name(maskKey, "maskKey");
function adminEmailSet(env) {
  const raw = env.KC_ADMIN_EMAILS || "";
  return new Set(raw.split(",").map((e) => e.trim().toLowerCase()).filter(Boolean));
}
__name(adminEmailSet, "adminEmailSet");
function isSuperAdmin(u, env) {
  if (!u) return false;
  const email = String(u.email || "").trim().toLowerCase();
  return adminEmailSet(env).has(email);
}
__name(isSuperAdmin, "isSuperAdmin");
async function getSettings(db, env) {
  const res = await db.prepare("SELECT key, value FROM system_settings").all();
  const rows = {};
  for (const r of res.results || []) rows[r.key] = r.value;
  const kieKey = (rows.kie_api_key || env.KC_KIE_API_KEY || "").trim();
  const dsKey = (rows.deepseek_api_key || env.KC_DEEPSEEK_API_KEY || "").trim();
  const oaKey = (rows.openai_api_key || env.KC_OPENAI_API_KEY || "").trim();
  const anKey = (rows.anthropic_api_key || env.KC_ANTHROPIC_API_KEY || "").trim();
  const gmKey = (rows.gemini_api_key || env.KC_GEMINI_API_KEY || "").trim();
  const defLockMin = Math.max(1, Math.floor(Number(env.KC_LOCKOUT_SECONDS || "900") / 60));
  return {
    credits_per_usd: Math.max(1, Math.floor(Number(rows.credits_per_usd || env.KC_CREDITS_PER_USD || "10000"))),
    platform_fee_pct: Math.max(0, Number(rows.platform_fee_pct || env.KC_PLATFORM_FEE_PCT || "15.0")),
    starter_credits: Math.max(0, Math.floor(Number(rows.starter_credits || env.KC_STARTER_CREDITS || "0"))),
    max_login_attempts: Math.max(1, Math.floor(Number(rows.max_login_attempts || env.KC_MAX_LOGIN_ATTEMPTS || "5"))),
    lockout_minutes: Math.max(1, Math.floor(Number(rows.lockout_minutes || defLockMin))),
    has_kie_key: Boolean(kieKey),
    kie_key_hint: maskKey(kieKey),
    has_deepseek_key: Boolean(dsKey),
    deepseek_key_hint: maskKey(dsKey),
    has_openai_key: Boolean(oaKey),
    openai_key_hint: maskKey(oaKey),
    has_anthropic_key: Boolean(anKey),
    anthropic_key_hint: maskKey(anKey),
    has_gemini_key: Boolean(gmKey),
    gemini_key_hint: maskKey(gmKey)
  };
}
__name(getSettings, "getSettings");
async function getProviderKey(db, keyName, fallback = "") {
  const row = await db.prepare("SELECT value FROM system_settings WHERE key = ?").bind(keyName).first();
  const val = row?.value ? String(row.value).trim() : "";
  return val || fallback;
}
__name(getProviderKey, "getProviderKey");
async function getUserByTokenOrKey(db, token, kcKey) {
  if (token) {
    const row = await db.prepare("SELECT u.* FROM sessions s JOIN users u ON u.id = s.user_id WHERE s.token = ? AND s.expires_at > ?").bind(token, nowSec()).first();
    if (row) return row;
  }
  if (kcKey) {
    const row = await db.prepare("SELECT * FROM users WHERE api_key = ?").bind(kcKey).first();
    if (row) return row;
  }
  return null;
}
__name(getUserByTokenOrKey, "getUserByTokenOrKey");
async function createSession(db, userId) {
  const tok = randomToken(32);
  const exp = nowSec() + 86400 * 30;
  await db.prepare("INSERT INTO sessions(token, user_id, expires_at) VALUES(?,?,?)").bind(tok, userId, exp).run();
  return tok;
}
__name(createSession, "createSession");
async function checkAdmin(req, db, env) {
  const tok = (req.headers.get("X-Session-Token") || "").trim();
  if (tok) {
    const u = await getUserByTokenOrKey(db, tok, "");
    if (u && (u.auth_provider || "") === "google" && isSuperAdmin(u, env)) return true;
  }
  if ((env.KC_ADMIN_PASSWORD_ENABLED || "0").trim() === "1" && (env.KC_ADMIN_PASSWORD || "").trim()) {
    const pw = (req.headers.get("X-Admin-Password") || "").trim();
    if (pw && timingSafeEqualStr(pw, env.KC_ADMIN_PASSWORD.trim())) return true;
  }
  return false;
}
__name(checkAdmin, "checkAdmin");
async function checkLockout(db, bucket) {
  const row = await db.prepare("SELECT fail_count, locked_until FROM login_attempts WHERE bucket = ?").bind(bucket).first();
  if (!row) return [false, 0];
  const now = nowSec();
  const lu = Number(row.locked_until || 0);
  if (lu > now) return [true, lu - now];
  if (lu > 0 && lu <= now) {
    await db.prepare("DELETE FROM login_attempts WHERE bucket = ?").bind(bucket).run();
  }
  return [false, 0];
}
__name(checkLockout, "checkLockout");
async function recordLoginFailure(db, env, bucket) {
  const st = await getSettings(db, env);
  const maxAtt = st.max_login_attempts;
  const lockSec = st.lockout_minutes * 60;
  const now = nowSec();
  const row = await db.prepare("SELECT fail_count, locked_until FROM login_attempts WHERE bucket = ?").bind(bucket).first();
  let count = 0;
  if (row && !(Number(row.locked_until || 0) > 0 && Number(row.locked_until) <= now)) {
    count = Number(row.fail_count || 0);
  }
  count += 1;
  const locked = count >= maxAtt;
  const lockedUntil = locked ? now + lockSec : 0;
  await db.prepare("INSERT INTO login_attempts(bucket, fail_count, locked_until) VALUES(?,?,?) ON CONFLICT(bucket) DO UPDATE SET fail_count=excluded.fail_count, locked_until=excluded.locked_until").bind(bucket, count, lockedUntil).run();
  return [Math.max(0, maxAtt - count), locked];
}
__name(recordLoginFailure, "recordLoginFailure");
async function clearLoginFailures(db, bucket) {
  await db.prepare("DELETE FROM login_attempts WHERE bucket = ?").bind(bucket).run();
}
__name(clearLoginFailures, "clearLoginFailures");
async function getEnabledModels(db, env) {
  const cntRow = await db.prepare("SELECT COUNT(*) AS cnt FROM price_book").first();
  if ((cntRow?.cnt || 0) > 0) {
    const res = await db.prepare(
      "SELECT model FROM price_book WHERE is_enabled = 1 ORDER BY CASE WHEN model IN ('deepseek-v4-1-flash','kie/deepseek-v4-1-flash') THEN 0 ELSE 1 END, model ASC"
    ).all();
    return (res.results || []).map((r) => r.model).filter(Boolean);
  }
  return (env.KC_ALLOWED_MODELS || "deepseek/deepseek-chat,deepseek/deepseek-v4-flash,deepseek/deepseek-v4-pro,deepseek/deepseek-reasoner").split(",").map((m) => m.trim()).filter(Boolean);
}
__name(getEnabledModels, "getEnabledModels");
function estimatePromptTokens(reqPayload) {
  try {
    const raw = JSON.stringify(reqPayload?.messages || reqPayload?.input || reqPayload || "");
    return Math.max(1, Math.ceil(raw.length / 4));
  } catch {
    return 16;
  }
}
__name(estimatePromptTokens, "estimatePromptTokens");
function extractTokenUsage(parsed, reqPayload) {
  const usage = parsed?.usage;
  if (usage && typeof usage === "object") {
    const pTok = Number(usage.prompt_tokens || usage.input_tokens || 0);
    const cTok = Number(usage.completion_tokens || usage.output_tokens || 0);
    const details = usage.prompt_tokens_details || usage.input_tokens_details || {};
    const cached = Number(details?.cached_tokens || usage.prompt_cache_hit_tokens || 0);
    if (pTok > 0 || cTok > 0) {
      return [pTok, Math.min(cached, pTok), cTok, "usage"];
    }
  }
  const estIn = estimatePromptTokens(reqPayload);
  let replyTxt = "";
  try {
    const msg = parsed?.choices?.[0]?.message;
    replyTxt = String(msg?.content || "") + String(msg?.reasoning_content || "");
  } catch {
  }
  const estOut = replyTxt ? Math.max(1, Math.ceil(replyTxt.length / 4)) : 32;
  return [estIn, 0, estOut, "est"];
}
__name(extractTokenUsage, "extractTokenUsage");
async function calculateCreditCost(db, env, model, promptTokens, cachedTokens, completionTokens) {
  const st = await getSettings(db, env);
  const creditsPerUsd = st.credits_per_usd;
  const row = await db.prepare("SELECT input_per_1m, cached_input_per_1m, output_per_1m, fee_pct FROM price_book WHERE model = ?").bind(model).first();
  const fallback = DEFAULT_KIE_PRICE_BOOK[model] || DEFAULT_KIE_PRICE_BOOK["deepseek/deepseek-v4-pro"];
  const pIn = row ? Number(row.input_per_1m) : fallback[0];
  const pCached = row ? Number(row.cached_input_per_1m) : fallback[1];
  const pOut = row ? Number(row.output_per_1m) : fallback[2];
  const feePct = row ? Number(row.fee_pct) : Number(env.KC_PLATFORM_FEE_PCT || "15.0");
  const uncachedIn = Math.max(0, promptTokens - cachedTokens);
  const baseUsd = (uncachedIn * pIn + cachedTokens * pCached + completionTokens * pOut) / 1e6;
  const feeUsd = baseUsd * (feePct / 100);
  const totalUsd = baseUsd + feeUsd;
  const creditsUsed = Math.max(1, Math.ceil(totalUsd * creditsPerUsd));
  return {
    prompt_tokens: promptTokens,
    cached_tokens: cachedTokens,
    completion_tokens: completionTokens,
    input_per_1m: pIn,
    cached_input_per_1m: pCached,
    output_per_1m: pOut,
    fee_pct: feePct,
    base_cost_usd: Number(baseUsd.toFixed(8)),
    fee_usd: Number(feeUsd.toFixed(8)),
    total_cost_usd: Number(totalUsd.toFixed(8)),
    credits_used: creditsUsed
  };
}
__name(calculateCreditCost, "calculateCreditCost");
function parseUpstreamResponse(rawResp) {
  try {
    return JSON.parse(rawResp);
  } catch {
    if (rawResp.includes("data:")) {
      const parts = [];
      let completedResp = null;
      for (const line of rawResp.split(/\r?\n/)) {
        const s = line.trim();
        if (!s.startsWith("data:")) continue;
        const chunk = s.slice(5).trim();
        if (!chunk || chunk === "[DONE]") continue;
        try {
          const cj = JSON.parse(chunk);
          if (cj?.type === "response.completed" && cj?.response && typeof cj.response === "object") {
            completedResp = cj.response;
          } else if (cj?.type === "response.output_text.delta" && cj?.delta) {
            parts.push(String(cj.delta));
          } else {
            const c = cj?.choices?.[0]?.delta?.content;
            if (c) parts.push(String(c));
          }
        } catch {
        }
      }
      if (completedResp) return completedResp;
      if (parts.length) return { choices: [{ message: { role: "assistant", content: parts.join("") } }] };
    }
    return { raw: rawResp };
  }
}
__name(parseUpstreamResponse, "parseUpstreamResponse");
function extractKieResponse(rawObj) {
  if (rawObj.choices) return rawObj;
  let txt = String(rawObj.output_text || "").trim();
  if (!txt && Array.isArray(rawObj.output)) {
    const parts = [];
    for (const item of rawObj.output) {
      if (!item || typeof item !== "object" || item.type === "reasoning") continue;
      for (const c of item.content || []) {
        if (c && typeof c === "object" && c.type !== "reasoning_text" && c.text) {
          parts.push(String(c.text));
        }
      }
    }
    txt = parts.join("").trim();
  }
  const usage = rawObj.usage && typeof rawObj.usage === "object" ? rawObj.usage : {};
  return {
    choices: [{ message: { role: "assistant", content: txt } }],
    usage: {
      prompt_tokens: Number(usage.input_tokens || usage.prompt_tokens || 0),
      completion_tokens: Number(usage.output_tokens || usage.completion_tokens || 0),
      prompt_tokens_details: usage.input_tokens_details || usage.prompt_tokens_details || {}
    }
  };
}
__name(extractKieResponse, "extractKieResponse");
function isAllowedCorsOrigin(origin) {
  if (!origin) return false;
  try {
    const u = new URL(origin);
    const h = u.hostname.toLowerCase();
    if (u.protocol === "https:") {
      if (h === "reanai.store" || h.endsWith(".reanai.store")) return true;
      if (h === "aistudio.google.com" || h.endsWith(".run.app")) return true;
    }
    if (u.protocol === "http:" && (h === "localhost" || h === "127.0.0.1")) return true;
  } catch {
  }
  return false;
}
__name(isAllowedCorsOrigin, "isAllowedCorsOrigin");
function corsHeadersFor(request) {
  const origin = request.headers.get("Origin") || "";
  if (!isAllowedCorsOrigin(origin)) return {};
  return {
    "Access-Control-Allow-Origin": origin,
    "Access-Control-Allow-Methods": "GET, POST, OPTIONS",
    "Access-Control-Allow-Headers": "Content-Type, Authorization, X-Session-Token, X-Admin-Password, X-KC-Key, X-BYOK-Key, X-BYOK-Base-Url",
    "Access-Control-Max-Age": "86400",
    "Vary": "Origin"
  };
}
__name(corsHeadersFor, "corsHeadersFor");
function withCors(request, resp) {
  const ch = corsHeadersFor(request);
  if (!Object.keys(ch).length) return resp;
  const headers = new Headers(resp.headers);
  for (const [k, v] of Object.entries(ch)) headers.set(k, v);
  return new Response(resp.body, { status: resp.status, statusText: resp.statusText, headers });
}
__name(withCors, "withCors");
function validateProviderBaseUrl(rawUrl) {
  const cleaned = String(rawUrl || "").trim().replace(/\/+$/, "");
  let u;
  try {
    u = new URL(cleaned);
  } catch {
    return { ok: false, error: "Invalid base_url" };
  }
  if (u.protocol !== "https:") return { ok: false, error: "base_url must use https://" };
  const h = u.hostname.toLowerCase();
  if (h === "localhost" || h === "127.0.0.1" || h === "::1" || h.endsWith(".local") || h.endsWith(".internal") || /^(10\.|127\.|169\.254\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.)/.test(h)) {
    return { ok: false, error: "Private/local base_url is not allowed" };
  }
  return { ok: true, url: cleaned };
}
__name(validateProviderBaseUrl, "validateProviderBaseUrl");
function maskApiKey(k) {
  const s = String(k || "").trim();
  if (!s) return "";
  if (s.length <= 10) return s.slice(0, 2) + "***";
  return s.slice(0, 6) + "\u2026" + s.slice(-4);
}
__name(maskApiKey, "maskApiKey");
function formatProviderRow(row) {
  const k = String(row.api_key || "").trim();
  return {
    id: row.id,
    slug: row.slug,
    name: row.name,
    base_url: row.base_url,
    api_format: row.api_format || "openai",
    priority: Number(row.priority ?? 10),
    is_active: Boolean(row.is_active),
    has_key: Boolean(k),
    key_hint: maskApiKey(k),
    notes: row.notes || "",
    created_at: row.created_at,
    updated_at: row.updated_at
  };
}
__name(formatProviderRow, "formatProviderRow");
async function listAiProviders(db) {
  try {
    const res = await db.prepare("SELECT id,slug,name,base_url,api_format,api_key,priority,is_active,notes,created_at,updated_at FROM ai_providers ORDER BY priority ASC, id ASC").all();
    return res.results || [];
  } catch {
    return [];
  }
}
__name(listAiProviders, "listAiProviders");
async function callDynamicProvider(prov, modelSlug, reqPayload) {
  const fmt = String(prov.api_format || "openai").toLowerCase();
  const baseUrl = String(prov.base_url || "").trim().replace(/\/+$/, "");
  const apiKey = String(prov.api_key || "").trim();
  if (!apiKey) throw new Error(`Provider '${prov.name}' has no API key configured.`);
  if (fmt === "kie") {
    const msgs = reqPayload?.messages || [{ role: "user", content: "Reply OK" }];
    const kieBody = { model: modelSlug, input: msgs, stream: false };
    const eff = String(reqPayload?.reasoning_effort || "").trim().toLowerCase();
    if (["none", "minimal", "low", "medium", "high"].includes(eff)) kieBody.reasoning = { effort: eff };
    else if (modelSlug.startsWith("deepseek")) kieBody.reasoning = { effort: "none" };
    if (!modelSlug.startsWith("deepseek")) {
      if (reqPayload?.max_tokens) kieBody.max_output_tokens = Number(reqPayload.max_tokens);
      if ("temperature" in (reqPayload || {})) kieBody.temperature = reqPayload.temperature;
    }
    const resp = await fetch(`${baseUrl}/openai/v1/responses`, {
      method: "POST",
      headers: { "Content-Type": "application/json", Authorization: `Bearer ${apiKey}`, "User-Agent": "KhmerChess3D/1.0" },
      body: JSON.stringify(kieBody)
    });
    const rawResp = await resp.text();
    if (!resp.ok) throw new Error(`HTTP ${resp.status}: ${rawResp.slice(0, 240)}`);
    const parsed = parseUpstreamResponse(rawResp);
    if (parsed?.code && parsed.code !== 200 && !parsed.choices && !parsed.output && !parsed.output_text) {
      throw new Error(String(parsed.msg || parsed.message || `Kie.ai error ${parsed.code}`));
    }
    return [resp.status, extractKieResponse(parsed)];
  }
  if (fmt === "anthropic") {
    const msgs = (reqPayload?.messages || []).filter((m) => m.role !== "system");
    const sysTxt = (reqPayload?.messages || []).filter((m) => m.role === "system").map((m) => String(m.content || "")).join(" ").trim();
    const ab = {
      model: modelSlug,
      max_tokens: Number(reqPayload?.max_tokens || 300),
      messages: msgs.length ? msgs : [{ role: "user", content: "Reply OK" }]
    };
    if (sysTxt) ab.system = sysTxt;
    const resp = await fetch(`${baseUrl}/messages`, {
      method: "POST",
      headers: { "Content-Type": "application/json", "x-api-key": apiKey, "anthropic-version": "2023-06-01", "User-Agent": "KhmerChess3D/1.0" },
      body: JSON.stringify(ab)
    });
    const rawResp = await resp.text();
    if (!resp.ok) throw new Error(`HTTP ${resp.status}: ${rawResp.slice(0, 240)}`);
    const raw = parseUpstreamResponse(rawResp);
    const txt = (raw.content || []).filter((c) => c && typeof c === "object").map((c) => String(c.text || "")).join("");
    const u = raw.usage || {};
    return [resp.status, { choices: [{ message: { role: "assistant", content: txt } }], usage: { prompt_tokens: Number(u.input_tokens || 0), completion_tokens: Number(u.output_tokens || 0) } }];
  }
  const p = { ...reqPayload || {}, model: modelSlug };
  if (baseUrl.includes("gateway.rayucode.com")) {
    const thinkOff = !p.reasoning_effort || p.reasoning_effort === "none";
    if (thinkOff) {
      delete p.reasoning_effort;
      p.thinking = { type: "disabled" };
      const mt = Number(p.max_tokens || 0);
      if (!mt || mt < 1000) p.max_tokens = 1000;
    } else {
      const mt = Number(p.max_tokens || 0);
      if (!mt || mt < 8000) p.max_tokens = 8000;
    }
  }
  const resp = await fetch(`${baseUrl}/chat/completions`, {
    method: "POST",
    headers: { "Content-Type": "application/json", Authorization: `Bearer ${apiKey}`, "User-Agent": "KhmerChess3D/1.0" },
    body: JSON.stringify(p)
  });
  const rawResp = await resp.text();
  if (!resp.ok) throw new Error(`HTTP ${resp.status}: ${rawResp.slice(0, 240)}`);
  const upData = parseUpstreamResponse(rawResp);
  try {
    const msg = upData?.choices?.[0]?.message;
    if (msg && !msg.content && typeof msg.reasoning_content === "string") {
      const found = msg.reasoning_content.match(/\{[^{}]*"move"[^{}]*\}/g);
      if (found && found.length) msg.content = found[found.length - 1];
    }
  } catch {
  }
  return [resp.status, upData];
}
__name(callDynamicProvider, "callDynamicProvider");
async function callUpstreamModel(db, env, model, reqPayload) {
  const pbRow = await db.prepare("SELECT source FROM price_book WHERE model = ?").bind(model).first();
  const pbSource = (pbRow?.source || "").trim().toLowerCase();
  const dynProviders = (await listAiProviders(db)).filter((p) => p.is_active && String(p.api_key || "").trim());
  if (dynProviders.length) {
    const slashIdx = model.indexOf("/");
    const prefix = slashIdx > 0 ? model.slice(0, slashIdx).toLowerCase() : "";
    const slugModel = slashIdx > 0 ? model.slice(slashIdx + 1) : model;
    const directProv = dynProviders.find((p) => p.slug === prefix || (pbSource && (p.slug === pbSource || p.name.toLowerCase() === pbSource)));
    if (directProv) {
      return callDynamicProvider(directProv, slugModel, reqPayload);
    }
  }
  const isKie = model.startsWith("kie/") || !model.includes("/") || pbSource === "kie.ai";
  if (isKie) {
    const kieKey = await getProviderKey(db, "kie_api_key", (env.KC_KIE_API_KEY || "").trim());
    if (!kieKey) throw new Error("Kie.ai API key is not configured \u2014 add it in Admin \u2192 Settings.");
    const slug = model.startsWith("kie/") ? model.slice(4) : model;
    const msgs = reqPayload?.messages || [{ role: "user", content: "Reply OK" }];
    const kieBody = { model: slug, input: msgs, stream: false };
    const eff = String(reqPayload?.reasoning_effort || "").trim().toLowerCase();
    if (["none", "minimal", "low", "medium", "high"].includes(eff)) {
      kieBody.reasoning = { effort: eff };
    } else if (slug.startsWith("deepseek")) {
      kieBody.reasoning = { effort: "none" };
    }
    if (!slug.startsWith("deepseek")) {
      if (reqPayload?.max_tokens) kieBody.max_output_tokens = Number(reqPayload.max_tokens);
      if ("temperature" in (reqPayload || {})) kieBody.temperature = reqPayload.temperature;
    }
    const resp = await fetch("https://api.kie.ai/openai/v1/responses", {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        Authorization: `Bearer ${kieKey}`,
        "User-Agent": "KhmerChess3D/1.0"
      },
      body: JSON.stringify(kieBody)
    });
    const rawResp = await resp.text();
    if (!resp.ok) throw new Error(`HTTP ${resp.status}: ${rawResp.slice(0, 240)}`);
    const parsed = parseUpstreamResponse(rawResp);
    if (parsed?.code && parsed.code !== 200 && !parsed.choices && !parsed.output && !parsed.output_text) {
      throw new Error(String(parsed.msg || parsed.message || `Kie.ai error ${parsed.code}`));
    }
    return [resp.status, extractKieResponse(parsed)];
  }
  const dsKey = await getProviderKey(db, "deepseek_api_key", (env.KC_DEEPSEEK_API_KEY || "").trim());
  const oaKey = await getProviderKey(db, "openai_api_key", (env.KC_OPENAI_API_KEY || "").trim());
  const gmKey = await getProviderKey(db, "gemini_api_key", (env.KC_GEMINI_API_KEY || "").trim());
  const anKey = await getProviderKey(db, "anthropic_api_key", (env.KC_ANTHROPIC_API_KEY || "").trim());
  let directOai = null;
  if (model.startsWith("deepseek/") && dsKey) {
    directOai = ["https://api.deepseek.com/v1/chat/completions", dsKey, model.slice(9)];
  } else if (model.startsWith("openai/") && oaKey) {
    directOai = ["https://api.openai.com/v1/chat/completions", oaKey, model.slice(7)];
  } else if (model.startsWith("gemini/") && gmKey) {
    directOai = ["https://generativelanguage.googleapis.com/v1beta/openai/chat/completions", gmKey, model.slice(7)];
  }
  if (directOai) {
    const [ep, apiK, slug] = directOai;
    const p = { ...reqPayload || {}, model: slug };
    const resp = await fetch(ep, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        Authorization: `Bearer ${apiK}`,
        "User-Agent": "KhmerChess3D/1.0"
      },
      body: JSON.stringify(p)
    });
    const rawResp = await resp.text();
    if (!resp.ok) throw new Error(`HTTP ${resp.status}: ${rawResp.slice(0, 240)}`);
    return [resp.status, parseUpstreamResponse(rawResp)];
  }
  if (model.startsWith("anthropic/") && anKey) {
    const slug = model.slice(10);
    const msgs = (reqPayload?.messages || []).filter((m) => m.role !== "system");
    const sysTxt = (reqPayload?.messages || []).filter((m) => m.role === "system").map((m) => String(m.content || "")).join(" ").trim();
    const ab = {
      model: slug,
      max_tokens: Number(reqPayload?.max_tokens || 300),
      messages: msgs.length ? msgs : [{ role: "user", content: "Reply OK" }]
    };
    if (sysTxt) ab.system = sysTxt;
    const resp = await fetch("https://api.anthropic.com/v1/messages", {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        "x-api-key": anKey,
        "anthropic-version": "2023-06-01",
        "User-Agent": "KhmerChess3D/1.0"
      },
      body: JSON.stringify(ab)
    });
    const rawResp = await resp.text();
    if (!resp.ok) throw new Error(`HTTP ${resp.status}: ${rawResp.slice(0, 240)}`);
    const raw = parseUpstreamResponse(rawResp);
    const txt = (raw.content || []).filter((c) => c && typeof c === "object").map((c) => String(c.text || "")).join("");
    const u = raw.usage || {};
    return [
      resp.status,
      {
        choices: [{ message: { role: "assistant", content: txt } }],
        usage: { prompt_tokens: Number(u.input_tokens || 0), completion_tokens: Number(u.output_tokens || 0) }
      }
    ];
  }
  throw new Error(`No API key configured for model '${model}'. Add your provider key in Admin \u2192 Settings.`);
}
__name(callUpstreamModel, "callUpstreamModel");
async function readJsonBody(req) {
  try {
    const data = await req.json();
    return data && typeof data === "object" && !Array.isArray(data) ? data : {};
  } catch {
    return {};
  }
}
__name(readJsonBody, "readJsonBody");


var OUK_VAL = [0, 100, 190, 190, 240, 380, 550, 1e4];
var OUK_NAME = ["", "Pawn(Trey)", "FlippedPawn(TreyBork)", "Neang(1-step-Queen)", "Koul(1-step-Bishop)", "Knight(Seh-MAJOR)", "Rook(Tuuk-MAJOR)", "King(Sdach)"];
var OUK_CHAR = { P: 1, F: 2, Q: 3, B: 4, N: 5, R: 6, K: 7, p: -1, f: -2, q: -3, b: -4, n: -5, r: -6, k: -7 };
var OUK_FILES = "abcdefgh";
var OUK_KN = [[-2, -1], [-2, 1], [-1, -2], [-1, 2], [1, -2], [1, 2], [2, -1], [2, 1]];
var OUK_KG = [[-1, -1], [0, -1], [1, -1], [-1, 0], [1, 0], [-1, 1], [0, 1], [1, 1]];
var OUK_DG = [[-1, -1], [1, -1], [-1, 1], [1, 1]];
var OUK_RK = [[0, -1], [0, 1], [-1, 0], [1, 0]];
var OUK_Z1 = new Int32Array(15 * 64);
var OUK_Z2 = new Int32Array(15 * 64);
{
  let s1 = -1640531527 | 0, s2 = -2048144789 | 0;
  for (let i = 0; i < OUK_Z1.length; i++) {
    s1 = (Math.imul(s1 ^ (s1 >>> 15), 739982445) + 19088743) | 0;
    s2 = (Math.imul(s2 ^ (s2 >>> 13), 695872825) + 124064545) | 0;
    OUK_Z1[i] = s1;
    OUK_Z2[i] = s2;
  }
}
function oukHashBoard(b, side) {
  let h1 = side === 1 ? 324508639 : 610839776;
  let h2 = side === 1 ? 1437226410 : -1437226411;
  for (let sq = 0; sq < 64; sq++) {
    const p = b[sq];
    if (p !== 0) {
      const idx = (p + 7) * 64 + sq;
      h1 ^= OUK_Z1[idx];
      h2 ^= OUK_Z2[idx];
    }
  }
  return h1 + ":" + h2;
}
function oukParseUci(uci) {
  const s = String(uci || "").trim().toLowerCase().split(":")[0].split("(")[0];
  if (s.length < 4) return null;
  const fc = OUK_FILES.indexOf(s[0]), fr = Number(s[1]) - 1;
  const tc = OUK_FILES.indexOf(s[2]), tr = Number(s[3]) - 1;
  if (fc < 0 || tc < 0 || fr < 0 || fr > 7 || tr < 0 || tr > 7) return null;
  return { from: fr * 8 + fc, to: tr * 8 + tc, uci: s.slice(0, 4) };
}
function oukSqName(sq) { return OUK_FILES[sq & 7] + ((sq >> 3) + 1); }
function oukParseFen(fen) {
  const b = new Int8Array(64);
  const rows = String(fen || "").trim().split("/");
  if (rows.length !== 8) return null;
  for (let i = 0; i < 8; i++) {
    const r = 7 - i;
    let c = 0;
    for (const ch of rows[i]) {
      if (ch >= "1" && ch <= "8") c += Number(ch);
      else if (OUK_CHAR[ch]) { if (c < 8) b[r * 8 + c] = OUK_CHAR[ch]; c++; }
    }
  }
  return b;
}
function oukAttacked(b, sq, bySide) {
  const r = sq >> 3, c = sq & 7, pr = r - bySide;
  if (pr >= 0 && pr < 8) {
    if (c > 0 && b[pr * 8 + c - 1] === bySide) return true;
    if (c < 7 && b[pr * 8 + c + 1] === bySide) return true;
    if (b[pr * 8 + c] === 4 * bySide) return true;
  }
  const kn = 5 * bySide, kg = 7 * bySide, rk = 6 * bySide;
  for (let i = 0; i < 8; i++) {
    let nr = r + OUK_KN[i][1], nc = c + OUK_KN[i][0];
    if (nr >= 0 && nr < 8 && nc >= 0 && nc < 8 && b[nr * 8 + nc] === kn) return true;
    nr = r + OUK_KG[i][1]; nc = c + OUK_KG[i][0];
    if (nr >= 0 && nr < 8 && nc >= 0 && nc < 8 && b[nr * 8 + nc] === kg) return true;
  }
  for (let i = 0; i < 4; i++) {
    const nr = r + OUK_DG[i][1], nc = c + OUK_DG[i][0];
    if (nr >= 0 && nr < 8 && nc >= 0 && nc < 8) {
      const p = b[nr * 8 + nc] * bySide;
      if (p === 2 || p === 3 || p === 4) return true;
    }
    const dc = OUK_RK[i][0], dr = OUK_RK[i][1];
    let rc = c + dc, rr = r + dr;
    while (rc >= 0 && rc < 8 && rr >= 0 && rr < 8) {
      const p = b[rr * 8 + rc];
      if (p !== 0) { if (p === rk) return true; break; }
      rc += dc; rr += dr;
    }
  }
  return false;
}
function oukInCheck(b, side) {
  const kg = 7 * side;
  for (let i = 0; i < 64; i++) if (b[i] === kg) return oukAttacked(b, i, -side);
  return false;
}
function oukMake(b, from, to) {
  const mover = b[from], cap = b[to];
  let placed = mover;
  const tr = to >> 3;
  if (mover === 1 && tr === 5) placed = 2;
  else if (mover === -1 && tr === 2) placed = -2;
  b[from] = 0; b[to] = placed;
  return { mover, cap };
}
function oukUnmake(b, from, to, u) { b[from] = u.mover; b[to] = u.cap; }
function oukGenLegal(b, side, capsOnly) {
  const pseudo = [];
  for (let sq = 0; sq < 64; sq++) {
    const p = b[sq];
    if (p * side <= 0) continue;
    const abs = p * side, r = sq >> 3, c = sq & 7;
    if (abs === 1) {
      const nr = r + side;
      if (nr >= 0 && nr < 8) {
        if (!capsOnly && b[nr * 8 + c] === 0) pseudo.push((sq << 6) | (nr * 8 + c));
        if (c > 0 && b[nr * 8 + c - 1] * side < 0) pseudo.push((sq << 6) | (nr * 8 + c - 1));
        if (c < 7 && b[nr * 8 + c + 1] * side < 0) pseudo.push((sq << 6) | (nr * 8 + c + 1));
      }
    } else if (abs === 2 || abs === 3) {
      for (let i = 0; i < 4; i++) {
        const nr = r + OUK_DG[i][1], nc = c + OUK_DG[i][0];
        if (nr < 0 || nr > 7 || nc < 0 || nc > 7) continue;
        const t = b[nr * 8 + nc];
        if (t * side <= 0 && (!capsOnly || t !== 0)) pseudo.push((sq << 6) | (nr * 8 + nc));
      }
    } else if (abs === 4) {
      for (let i = 0; i < 4; i++) {
        const nr = r + OUK_DG[i][1], nc = c + OUK_DG[i][0];
        if (nr < 0 || nr > 7 || nc < 0 || nc > 7) continue;
        const t = b[nr * 8 + nc];
        if (t * side <= 0 && (!capsOnly || t !== 0)) pseudo.push((sq << 6) | (nr * 8 + nc));
      }
      const nr = r + side;
      if (nr >= 0 && nr < 8) {
        const t = b[nr * 8 + c];
        if (t * side <= 0 && (!capsOnly || t !== 0)) pseudo.push((sq << 6) | (nr * 8 + c));
      }
    } else if (abs === 5) {
      for (let i = 0; i < 8; i++) {
        const nr = r + OUK_KN[i][1], nc = c + OUK_KN[i][0];
        if (nr < 0 || nr > 7 || nc < 0 || nc > 7) continue;
        const t = b[nr * 8 + nc];
        if (t * side <= 0 && (!capsOnly || t !== 0)) pseudo.push((sq << 6) | (nr * 8 + nc));
      }
    } else if (abs === 6) {
      for (let i = 0; i < 4; i++) {
        const dc = OUK_RK[i][0], dr = OUK_RK[i][1];
        let nc = c + dc, nr = r + dr;
        while (nc >= 0 && nc < 8 && nr >= 0 && nr < 8) {
          const t = b[nr * 8 + nc];
          if (t === 0) { if (!capsOnly) pseudo.push((sq << 6) | (nr * 8 + nc)); }
          else { if (t * side < 0) pseudo.push((sq << 6) | (nr * 8 + nc)); break; }
          nc += dc; nr += dr;
        }
      }
    } else if (abs === 7) {
      for (let i = 0; i < 8; i++) {
        const nr = r + OUK_KG[i][1], nc = c + OUK_KG[i][0];
        if (nr < 0 || nr > 7 || nc < 0 || nc > 7) continue;
        const t = b[nr * 8 + nc];
        if (t * side <= 0 && (!capsOnly || t !== 0)) pseudo.push((sq << 6) | (nr * 8 + nc));
      }
    }
  }
  const legal = [];
  for (let i = 0; i < pseudo.length; i++) {
    const mv = pseudo[i], from = mv >> 6, to = mv & 63;
    const u = oukMake(b, from, to);
    if (!oukInCheck(b, side)) legal.push(mv);
    oukUnmake(b, from, to, u);
  }
  return legal;
}
function oukLeastAtt(b, sq, side) {
  const r = sq >> 3, c = sq & 7, pr = r - side;
  if (pr >= 0 && pr < 8) {
    if (c > 0 && b[pr * 8 + c - 1] === side) return { sq: pr * 8 + c - 1, abs: 1 };
    if (c < 7 && b[pr * 8 + c + 1] === side) return { sq: pr * 8 + c + 1, abs: 1 };
  }
  let bestSq = -1, bestAbs = 99;
  for (let i = 0; i < 4; i++) {
    const nr = r + OUK_DG[i][1], nc = c + OUK_DG[i][0];
    if (nr >= 0 && nr < 8 && nc >= 0 && nc < 8) {
      const p = b[nr * 8 + nc] * side;
      if ((p === 2 || p === 3 || p === 4) && p < bestAbs) { bestAbs = p; bestSq = nr * 8 + nc; }
    }
  }
  if (pr >= 0 && pr < 8 && b[pr * 8 + c] === 4 * side && 4 < bestAbs) { bestAbs = 4; bestSq = pr * 8 + c; }
  if (bestSq >= 0) return { sq: bestSq, abs: bestAbs };
  for (let i = 0; i < 8; i++) {
    const nr = r + OUK_KN[i][1], nc = c + OUK_KN[i][0];
    if (nr >= 0 && nr < 8 && nc >= 0 && nc < 8 && b[nr * 8 + nc] === 5 * side) return { sq: nr * 8 + nc, abs: 5 };
  }
  for (let i = 0; i < 4; i++) {
    const dc = OUK_RK[i][0], dr = OUK_RK[i][1];
    let nc = c + dc, nr = r + dr;
    while (nc >= 0 && nc < 8 && nr >= 0 && nr < 8) {
      const p = b[nr * 8 + nc];
      if (p !== 0) { if (p === 6 * side) return { sq: nr * 8 + nc, abs: 6 }; break; }
      nc += dc; nr += dr;
    }
  }
  for (let i = 0; i < 8; i++) {
    const nr = r + OUK_KG[i][1], nc = c + OUK_KG[i][0];
    if (nr >= 0 && nr < 8 && nc >= 0 && nc < 8 && b[nr * 8 + nc] === 7 * side) return { sq: nr * 8 + nc, abs: 7 };
  }
  return null;
}
var _OUK_SEE_BUF = new Int8Array(64);
function oukSee(orig, from, to) {
  const b = _OUK_SEE_BUF;
  b.set(orig);
  const mover = b[from], side = mover > 0 ? 1 : -1, target = b[to];
  let occ = Math.abs(mover);
  const tr = to >> 3;
  const flipBonus = (mover === 1 && tr === 5) || (mover === -1 && tr === 2) ? 90 : 0;
  const gain = [OUK_VAL[Math.abs(target)] + flipBonus];
  if (flipBonus) occ = 2;
  b[from] = 0; b[to] = occ * side;
  let cur = -side;
  while (true) {
    const att = oukLeastAtt(b, to, cur);
    if (!att) break;
    gain.push(OUK_VAL[occ] - gain[gain.length - 1]);
    if (Math.max(-gain[gain.length - 2], gain[gain.length - 1]) < 0) break;
    occ = att.abs;
    b[att.sq] = 0; b[to] = occ * cur;
    cur = -cur;
  }
  for (let d = gain.length - 1; d > 0; d--) gain[d - 1] = -Math.max(-gain[d - 1], gain[d]);
  return gain[0];
}
function oukCountForkTargets(b, sq, side) {
  const p = b[sq];
  if (p * side <= 0) return 0;
  const abs = p * side, r = sq >> 3, c = sq & 7;
  let count = 0;
  const check = (tr, tc) => {
    if (tr < 0 || tr > 7 || tc < 0 || tc > 7) return;
    const t = b[tr * 8 + tc];
    if (t * side < 0) {
      const ta = -t * side;
      if (ta === 7 || OUK_VAL[ta] > OUK_VAL[abs] || (ta >= 2 && !oukAttacked(b, tr * 8 + tc, -side))) count++;
    }
  };
  if (abs === 5) { for (let i = 0; i < 8; i++) check(r + OUK_KN[i][1], c + OUK_KN[i][0]); }
  else if (abs === 6) {
    for (let i = 0; i < 4; i++) {
      const dc = OUK_RK[i][0], dr = OUK_RK[i][1];
      let nc = c + dc, nr = r + dr;
      while (nc >= 0 && nc < 8 && nr >= 0 && nr < 8) {
        if (b[nr * 8 + nc] !== 0) { check(nr, nc); break; }
        nc += dc; nr += dr;
      }
    }
  } else if (abs === 4 || abs === 2 || abs === 3) {
    for (let i = 0; i < 4; i++) check(r + OUK_DG[i][1], c + OUK_DG[i][0]);
    if (abs === 4) check(r + side, c);
  } else if (abs === 1) {
    check(r + side, c - 1); check(r + side, c + 1);
  }
  return count;
}
function oukEval(b, side, style) {
  let myMat = 0, opMat = 0, pos = 0;
  let myK = -1, opK = -1, myPieces = 0, opPieces = 0;
  for (let sq = 0; sq < 64; sq++) {
    const p = b[sq];
    if (p === 0) continue;
    const s = p > 0 ? 1 : -1, abs = p * s;
    if (abs === 7) { if (s === side) myK = sq; else opK = sq; continue; }
    const r = sq >> 3, c = sq & 7;
    const adv = s === 1 ? r : 7 - r;
    const center = (3.5 - Math.abs(c - 3.5)) + (3.5 - Math.abs(r - 3.5));
    const mat = OUK_VAL[abs];
    let bonus = 0;
    if (abs === 1) bonus = adv * 14 + (adv === 4 ? 26 : 0) + (3.5 - Math.abs(c - 3.5)) * 3;
    else if (abs === 2 || abs === 3) bonus = center * 5 + adv * 4;
    else if (abs === 4 || abs === 5) bonus = center * 7 + adv * 3;
    else if (abs === 6) bonus = center * 2 + adv * 4;
    if (s === side) { myMat += mat; myPieces++; pos += bonus; }
    else { opMat += mat; opPieces++; pos -= bonus; }
  }
  let score = (myMat - opMat) + pos;
  const matDiff = myMat - opMat;
  if (opK >= 0 && myK >= 0) {
    const okr = opK >> 3, okc = opK & 7, mkr = myK >> 3, mkc = myK & 7;
    const opEdge = Math.abs(okc - 3.5) + Math.abs(okr - 3.5);
    const myEdge = Math.abs(mkc - 3.5) + Math.abs(mkr - 3.5);
    const kDist = Math.abs(okc - mkc) + Math.abs(okr - mkr);
    if (matDiff >= 250 || (matDiff >= 150 && opPieces <= 3)) {
      score += opEdge * 22 + (14 - kDist) * 12;
      if (opPieces === 0) score += opEdge * 18 + (14 - kDist) * 10;
    } else if (matDiff <= -250 || (matDiff <= -150 && myPieces <= 3)) {
      score -= myEdge * 22 + (14 - kDist) * 12;
    } else {
      const myKAdv = side === 1 ? mkr : 7 - mkr;
      const opKAdv = side === 1 ? 7 - okr : okr;
      if (opPieces >= 5) score -= myKAdv * 10;
      if (myPieces >= 5) score += opKAdv * 10;
      if (style === "attack") score += opEdge * 8;
    }
  }
  return Math.round(score);
}
function oukOrder(b, moves, ttMove, killer) {
  return moves.sort((a, c) => {
    if (a === ttMove) return -1;
    if (c === ttMove) return 1;
    const ta = Math.abs(b[a & 63]), tc = Math.abs(b[c & 63]);
    const fa = Math.abs(b[a >> 6]), fc = Math.abs(b[c >> 6]);
    const sa = ta ? 1e4 + OUK_VAL[ta] * 10 - OUK_VAL[fa] : (a === killer ? 5e3 : 0);
    const sc = tc ? 1e4 + OUK_VAL[tc] * 10 - OUK_VAL[fc] : (c === killer ? 5e3 : 0);
    return sc - sa;
  });
}
function oukAnalyze(fen, sideName, legalUcis, style = "balance", recentMoves = [], escapeCounter = null, maxDepth = 3, maxNodes = 4000) {
  const b = oukParseFen(fen);
  if (!b) return null;
  const side = sideName === "Honey" ? 1 : -1;
  const rootMoves = [];
  for (const raw of legalUcis || []) {
    const parsed = oukParseUci(raw);
    if (parsed && b[parsed.from] * side > 0) rootMoves.push(parsed);
  }
  if (!rootMoves.length) return null;
  let totalPieces = 0, rootMyMat = 0, rootOpMat = 0;
  for (let sq = 0; sq < 64; sq++) {
    const p = b[sq];
    if (p === 0 || Math.abs(p) === 7) continue;
    totalPieces++;
    if (p * side > 0) rootMyMat += OUK_VAL[Math.abs(p)];
    else rootOpMat += OUK_VAL[Math.abs(p)];
  }
  const rootMatDiff = rootMyMat - rootOpMat;
  const effMaxDepth = totalPieces <= 6 ? 4 : maxDepth;
  const killers = new Int32Array(12);
  let nodes = 0, aborted = false;
  function qsearch(stm, alpha, beta, qd) {
    if (++nodes > maxNodes) { aborted = true; return alpha; }
    const stand = oukEval(b, stm, style);
    if (stand >= beta) return beta;
    if (stand > alpha) alpha = stand;
    if (qd <= 0) return alpha;
    const caps = oukOrder(b, oukGenLegal(b, stm, true), 0, 0);
    for (let i = 0; i < caps.length; i++) {
      const mv = caps[i], from = mv >> 6, to = mv & 63;
      if (Math.abs(b[to]) !== 7 && oukSee(b, from, to) < -40) continue;
      const u = oukMake(b, from, to);
      const sc = -qsearch(-stm, -beta, -alpha, qd - 1);
      oukUnmake(b, from, to, u);
      if (aborted) return alpha;
      if (sc >= beta) return beta;
      if (sc > alpha) alpha = sc;
    }
    return alpha;
  }
  function negamax(depth, stm, alpha, beta, ply) {
    if (++nodes > maxNodes) { aborted = true; return alpha; }
    const inChk = oukInCheck(b, stm);
    const ext = inChk && ply < 4 ? 1 : 0;
    if (depth + ext <= 0) return qsearch(stm, alpha, beta, 2);
    const moves = oukOrder(b, oukGenLegal(b, stm, false), 0, killers[ply] || 0);
    if (!moves.length) {
      if (inChk) return -9e4 + ply * 500;
      const curEval = oukEval(b, stm, style);
      return curEval > 150 ? -400 : curEval < -150 ? 400 : 0;
    }
    let best = -999999;
    for (let i = 0; i < moves.length; i++) {
      const mv = moves[i], from = mv >> 6, to = mv & 63;
      const u = oukMake(b, from, to);
      const sc = -negamax(depth + ext - 1, -stm, -beta, -alpha, ply + 1);
      oukUnmake(b, from, to, u);
      if (aborted) return best > -999999 ? best : alpha;
      if (sc > best) best = sc;
      if (sc > alpha) alpha = sc;
      if (alpha >= beta) {
        if (b[to] === 0 && ply < 12) killers[ply] = mv;
        break;
      }
    }
    return best;
  }
  const threatened = [];
  const urgentSquares = new Set();
  for (let sq = 0; sq < 64; sq++) {
    const p = b[sq];
    if (p * side > 0 && Math.abs(p) !== 7 && oukAttacked(b, sq, -side)) {
      const abs = Math.abs(p);
      const defended = oukAttacked(b, sq, side);
      const att = oukLeastAtt(b, sq, -side);
      const urgent = !defended || (att && OUK_VAL[att.abs] < OUK_VAL[abs]);
      if (urgent) urgentSquares.add(sq);
      threatened.push({
        sq, value: OUK_VAL[abs], urgent: urgent ? 1 : 0,
        label: `${OUK_NAME[abs]}(${OUK_VAL[abs]})@${oukSqName(sq)}${!defended ? "[UNDEFENDED!]" : urgent ? "[ATTACKED_BY_LOWER_PIECE!]" : ""}`
      });
    }
  }
  threatened.sort((a, c) => (c.urgent - a.urgent) || (c.value - a.value));
  const results = rootMoves.map((rm) => {
    const moverAbs = Math.abs(b[rm.from]), capAbs = Math.abs(b[rm.to]);
    const isFlip = moverAbs === 1 && ((side === 1 && (rm.to >> 3) === 5) || (side === -1 && (rm.to >> 3) === 2));
    const see = oukSee(b, rm.from, rm.to);
    const u = oukMake(b, rm.from, rm.to);
    const forkCount = see >= 0 ? oukCountForkTargets(b, rm.to, side) : 0;
    const oppAtkTo = oukAttacked(b, rm.to, -side);
    const isEscape = urgentSquares.has(rm.from) && see >= 0 && (!oppAtkTo || oukAttacked(b, rm.to, side));
    let isProtect = false;
    if (!isEscape && urgentSquares.size && see >= 0) {
      for (const usq of urgentSquares) {
        if (b[usq] * side > 0 && oukAttacked(b, usq, side)) { isProtect = true; break; }
      }
    }
    const baseEval = oukEval(b, side, style) + (see < 0 ? see : 0);
    oukUnmake(b, rm.from, rm.to, u);
    const isEqualTrade = capAbs > 0 && OUK_VAL[capAbs] === OUK_VAL[moverAbs] && see === 0 && oppAtkTo;
    return { ...rm, moverAbs, capAbs, isFlip, see, forkCount, isEscape, isProtect, isEqualTrade, score: baseEval, isMate: false, givesCheck: false };
  });
  results.sort((a, c) => c.score - a.score);
  const prevOurMove = recentMoves && recentMoves.length >= 2 ? oukParseUci(recentMoves[recentMoves.length - 2]) : null;
  const prevOurMove2 = recentMoves && recentMoves.length >= 4 ? oukParseUci(recentMoves[recentMoves.length - 4]) : null;
  for (let d = 1; d <= effMaxDepth; d++) {
    const ds = new Array(results.length);
    aborted = false;
    for (let i = 0; i < results.length; i++) {
      const rm = results[i];
      const u = oukMake(b, rm.from, rm.to);
      const oppChk = oukInCheck(b, -side);
      const oppMvs = oukGenLegal(b, -side, false);
      let sc;
      if (!oppMvs.length) {
        if (oppChk) { sc = 99999; rm.isMate = true; }
        else { sc = rootMatDiff > 150 ? -500 : 0; }
      } else {
        sc = -negamax(d - 1, -side, -999999, 999999, 1);
      }
      rm.givesCheck = oppChk;
      oukUnmake(b, rm.from, rm.to, u);
      if (aborted) break;
      if (sc < 5e4 && sc > -5e4) {
        if (rm.isEqualTrade && rootMatDiff < 250) sc -= 18;
        if (rm.forkCount >= 2 && rm.see >= 0) sc += 22;
        if (prevOurMove && rm.from === prevOurMove.to && rm.to === prevOurMove.from) {
          sc -= (rootMatDiff >= 200 || escapeCounter?.limit) ? 65 : 30;
        }
        if (prevOurMove2 && rm.from === prevOurMove2.from && rm.to === prevOurMove2.to) sc -= 20;
      }
      ds[i] = sc;
    }
    if (!aborted) {
      for (let i = 0; i < results.length; i++) results[i].score = ds[i];
      results.sort((a, c) => c.score - a.score);
      if (results[0].isMate) break;
    } else break;
  }
  const bestScore = results[0].score;
  const all = results.map((rm) => {
    const tags = [];
    if (rm.capAbs) tags.push("x" + OUK_NAME[rm.capAbs]);
    if (rm.isFlip) tags.push("=Flip");
    if (rm.isMate) tags.push("#MATE");
    else if (rm.score >= 8e4) tags.push("#FORCED_MATE");
    else if (rm.givesCheck) tags.push("+check");
    if (rm.forkCount >= 2 && rm.see >= 0) tags.push("+FORK_TRAP");
    if (rm.isEscape) tags.push("+ESCAPE");
    else if (rm.isProtect) tags.push("+PROTECT");
    if (rm.see < 0) tags.push(`!BAD_TRADE(${rm.see})`);
    else if (rm.capAbs && rm.see >= 100) tags.push(`+WIN_MAT(+${rm.see})`);
    else if (rm.isEqualTrade && rootMatDiff < 250) tags.push("=AVOID_TRADE");
    else if (rm.score <= bestScore - 140 && !rm.isMate) tags.push("!BLUNDER");
    return {
      uci: rm.uci, mover: OUK_NAME[rm.moverAbs], cap: rm.capAbs ? OUK_NAME[rm.capAbs] : "",
      score: rm.score, see: rm.see, isMate: rm.isMate, forcedMate: rm.score >= 8e4,
      forkTrap: rm.forkCount >= 2 && rm.see >= 0, isEscape: rm.isEscape, isProtect: rm.isProtect,
      givesCheck: rm.givesCheck, isFlip: rm.isFlip,
      tags: tags.join(","),
      summary: `${rm.uci}(${OUK_NAME[rm.moverAbs]}${tags.length ? ":" + tags.join(",") : ""}) [${rm.score >= 0 ? "+" : ""}${rm.score}]`,
      annot: tags.length ? `${rm.uci}:${tags.join("")}` : rm.uci
    };
  });
  return {
    material_eval: oukEval(b, side, style),
    best: all[0],
    top_candidates: all.slice(0, 6).map((m) => m.summary),
    threatened_pieces: threatened.map((t) => t.label),
    avoid_blunders: all.filter((m) => m.see < 0 || m.score <= bestScore - 120).slice(0, 10).map((m) => `${m.uci}(${m.mover}${m.see < 0 ? " BAD_TRADE loses " + Math.abs(m.see) + " pts" : " blunder " + m.score})`),
    annotated_moves: all.map((m) => m.annot),
    byUci: Object.fromEntries(all.map((m) => [m.uci, m])),
    all
  };
}
function enhanceChessRequest(reqPayload) {
  if (!reqPayload || typeof reqPayload !== "object") return null;
  const listKey = Array.isArray(reqPayload.messages) ? "messages" : Array.isArray(reqPayload.input) ? "input" : null;
  if (!listKey) return null;
  const msgs = reqPayload[listKey];
  let userIdx = -1, sysIdx = -1;
  for (let i = msgs.length - 1; i >= 0; i--) {
    if (userIdx < 0 && msgs[i]?.role === "user" && typeof msgs[i].content === "string") userIdx = i;
    if (sysIdx < 0 && msgs[i]?.role === "system" && typeof msgs[i].content === "string") sysIdx = i;
  }
  if (userIdx < 0) return null;
  let state;
  try { state = JSON.parse(msgs[userIdx].content); } catch { return null; }
  if (!state || typeof state.fen !== "string" || !Array.isArray(state.legal_moves) || !state.legal_moves.length) return null;
  const bCheck = oukParseFen(state.fen);
  if (bCheck) {
    const sSign = state.side === "Honey" ? 1 : -1;
    const officialSet = new Set(oukGenLegal(bCheck, sSign, false));
    for (const raw of state.legal_moves) {
      const pm = oukParseUci(raw);
      if (pm && !officialSet.has((pm.from << 6) | pm.to)) return null;
    }
  }
  const sysText = sysIdx >= 0 ? msgs[sysIdx].content : (typeof reqPayload.system === "string" ? reqPayload.system : "");
  const sl = sysText.toLowerCase();
  const isCustomAi = sl.includes('custom opponent "');
  const skill = sl.includes("pro khmer chess master") ? "professional" : sl.includes("beginner level") ? "beginner" : "intermediate";
  const style = sl.includes("style: attacking") ? "attack" : sl.includes("style: defensive") ? "defend" : "balance";
  const analysis = oukAnalyze(state.fen, state.side, state.legal_moves, style, state.memory_last_moves || [], state.escape_counter || null, 3, 600);
  if (!analysis) return null;
  const nextState = {
    ...state,
    material_eval: analysis.material_eval,
    piece_values: { Rook_Tuuk: 550, Knight_Seh_MAJOR: 380, Bishop_Koul_1step: 240, Queen_Neang_1step_WEAK: 190, FlippedPawn_TreyBork: 190, Pawn_Trey: 100 },
    threatened_pieces: analysis.threatened_pieces,
    top_candidates: analysis.top_candidates,
    avoid_blunders: analysis.avoid_blunders,
    legal_moves: analysis.annotated_moves
  };
  const tacticRule = " CRITICAL OUK CHAKTRANG RULES — NOT WESTERN CHESS! True piece values: Rook/Tuuk(550) > Knight/Seh(380, MAJOR jumping weapon!) > Bishop/Koul(240, 1-step only) > Queen/Neang(190, WEAK 1-step diagonal only!) = FlippedPawn(190) > Pawn(100). NEVER trade a Knight(380) for a defended Queen/Neang(190) or defended Bishop/Koul(240) or Pawn(100) — that is a HUGE LOSS! NEVER trade Rook(550) for Knight/Bishop/Neang! NEVER play ANY move tagged !BAD_TRADE or in avoid_blunders. Priority: (1) KILL: Play #MATE / #FORCED_MATE immediately. (2) TRAP: Play safe +FORK_TRAP and free +WIN_MAT captures. (3) PROTECT & ESCAPE: Save threatened_pieces (+ESCAPE / +PROTECT). (4) Pick from the highest-scoring top_candidates.";
  const cloned = { ...reqPayload, [listKey]: msgs.map((m) => ({ ...m })) };
  cloned[listKey][userIdx].content = JSON.stringify(nextState);
  if (sysIdx >= 0) cloned[listKey][sysIdx].content = sysText + tacticRule;
  else if (typeof cloned.system === "string") cloned.system = cloned.system + tacticRule;
  return { payload: cloned, analysis, skill, isCustomAi };
}
function guardChessResponse(upData, ctx) {
  if (!ctx || !ctx.analysis || !upData || typeof upData !== "object") return upData;
  const { analysis, skill, isCustomAi } = ctx;
  const best = analysis.best;
  if (!best) return upData;
  let getText, setText;
  if (upData?.choices?.[0]?.message) {
    getText = () => String(upData.choices[0].message.content || "");
    setText = (t) => { upData.choices[0].message.content = t; };
  } else if (Array.isArray(upData?.content) && upData.content[0] && typeof upData.content[0].text === "string") {
    getText = () => upData.content[0].text;
    setText = (t) => { upData.content[0].text = t; };
  } else if (typeof upData?.output_text === "string") {
    getText = () => upData.output_text;
    setText = (t) => { upData.output_text = t; };
  } else {
    return upData;
  }
  const rawText = getText();
  const match = rawText.match(/\{[\s\S]*\}/);
  let parsed = null;
  try { parsed = JSON.parse(match ? match[0] : rawText); } catch {}
  let uci = String(parsed?.move || "").trim().toLowerCase().split(":")[0].split("(")[0];
  if (!analysis.byUci[uci]) {
    const found = analysis.all.find((m) => rawText.toLowerCase().includes(m.uci));
    if (found) uci = found.uci;
  }
  const chosen = analysis.byUci[uci];
  const maxDrop = isCustomAi ? 130 : (skill === "professional" ? 35 : skill === "beginner" ? 110 : 60);
  const badTrade = chosen && !chosen.isMate && !chosen.forcedMate && chosen.see < 0 && best.see >= 0;
  const mustOverride =
    !chosen ||
    (best.forcedMate && !chosen.forcedMate) ||
    (best.isMate && !chosen.isMate) ||
    badTrade ||
    (chosen.score < best.score - maxDrop);
  if (mustOverride) {
    const reason = best.isMate
      ? `Checkmate with ${best.mover} (${best.uci})!`
      : best.forcedMate
        ? `Forced checkmate sequence starting with ${best.mover} (${best.uci})!`
        : best.forkTrap
          ? `Set a double-attack fork trap with ${best.mover} (${best.uci})!`
          : best.cap && best.see >= 100
            ? `Win ${best.cap} (+${best.see}) safely with ${best.mover} (${best.uci}).`
            : best.isEscape
              ? `Escape with threatened ${best.mover} to safety (${best.uci}).`
              : best.isProtect
                ? `Protect threatened piece & maintain control (${best.uci}).`
                : `Keep pieces safe & build attacking pressure (${best.uci}).`;
    setText(JSON.stringify({
      move: best.uci,
      plan: String(parsed?.plan || "Protect pieces, avoid losing trades, and press for checkmate.").slice(0, 140),
      predict_next: Array.isArray(parsed?.predict_next) ? parsed.predict_next.slice(0, 4) : [],
      reason
    }));
  }
  return upData;
}


var KC_LABEL_CSS_INNER = "<style id=\"kc-piece-labels-css\">a#stage-github{color:inherit;text-decoration:none}#piece-labels-layer{position:absolute;inset:0;pointer-events:none;overflow:hidden;z-index:1}#piece-labels-layer[hidden]{display:none!important}.piece-lbl{position:absolute;left:0;top:0;padding:1px 6px;border-radius:999px;font-family:\"Kantumruy Pro\",system-ui,sans-serif;font-size:10px;font-weight:600;line-height:1.35;white-space:nowrap;pointer-events:none;user-select:none;box-shadow:0 2px 6px rgba(20,12,6,.22);will-change:transform}.piece-lbl.honey{background:rgba(255,248,232,.9);color:#2b1e16;border:1px solid rgba(169,118,37,.58)}.piece-lbl.rosewood{background:rgba(42,24,18,.88);color:#f7e3b5;border:1px solid rgba(212,162,76,.55)}.piece-lbl .en{opacity:.8;font-weight:500;font-size:9.5px}@media(max-width:760px){html,body{height:100%;overscroll-behavior:none}main{height:100dvh!important;min-height:100dvh!important;max-height:100dvh!important;overflow:hidden!important;grid-template-rows:auto minmax(0,1fr) auto!important}header{padding:8px 12px!important;gap:8px!important;flex-wrap:nowrap!important}.brand{min-width:0;gap:8px!important}.brand-emblem{width:28px!important;height:28px!important;flex:0 0 28px!important}h1#app-title{font-size:16px!important;white-space:nowrap;overflow:hidden;text-overflow:ellipsis}.head-meta{flex-shrink:0;gap:6px!important}.prod-tag{display:none!important}.lang-switch button{padding:5px 8px!important;font-size:11px!important;min-height:30px}#stage{min-height:0!important;touch-action:none}#cloud-quick{top:8px!important;left:8px!important;z-index:10!important}.cloud-pill{padding:6px 9px!important;font-size:11px!important;min-height:32px!important;max-width:124px!important;overflow:hidden!important}#cloud-pill-lbl{overflow:hidden!important;text-overflow:ellipsis!important;white-space:nowrap!important;min-width:0!important}.stage-actions{top:8px!important;right:8px!important;z-index:10!important;max-width:none!important;flex-wrap:nowrap!important;gap:4px!important}.stage-actions .stage-btn{width:32px!important;height:32px!important;padding:0!important;justify-content:center!important;border-radius:16px!important}.stage-actions .stage-btn span{display:none!important}#sim-hud{top:50px!important;left:50%!important;transform:translateX(-50%)!important;z-index:6!important;max-width:calc(100% - 16px)!important;padding:4px 10px!important;border-radius:14px!important;background:rgba(251,244,229,.9)!important;border:1px solid rgba(199,180,147,.75)!important;backdrop-filter:blur(6px);box-shadow:0 4px 12px rgba(43,30,22,.1)!important}.vs-row1{font-size:11.5px!important;gap:6px!important}.vs-row2{font-size:10px!important}#viewcube-wrap{display:none!important}.info{left:10px!important;bottom:8px!important;max-width:calc(100% - 92px)!important;padding:4px 8px!important;border-radius:8px!important;background:rgba(251,244,229,.86)!important;z-index:4!important}.info h2{font-size:15px!important;line-height:1.2!important}#detail{font-size:11px!important;margin-top:1px!important}.dev-watermark{right:10px!important;bottom:8px!important;font-size:10px!important;z-index:4!important}footer{padding:6px 8px calc(6px + env(safe-area-inset-bottom))!important;min-height:0!important;flex-shrink:0!important;z-index:8!important;background:#f7f1e3!important}#sim-controls{gap:6px!important;width:100%!important}.sim-bar-simple{display:flex!important;flex-wrap:nowrap!important;width:100%!important;gap:5px!important;justify-content:space-between!important}.sim-bar-simple button{flex:1 1 0%!important;min-width:0!important;min-height:34px!important;padding:5px 4px!important;font-size:11px!important;white-space:nowrap!important;overflow:hidden!important;text-overflow:ellipsis!important;touch-action:manipulation}#sim-reset::before{content:\"\\21BB \"}#sim-reset{border-color:#a97625!important;background:#fff8e6!important;font-weight:700!important}#sim-controls legend{font-size:9.5px!important;margin-bottom:3px!important}.pieces button,.finishes button{min-height:34px!important;padding:5px 9px!important;font-size:11.5px!important;touch-action:manipulation}#cloud-modal,#settings-modal,#gameover-modal{padding:10px!important;z-index:10050!important}#cloud-pop,.set-shell{width:100%!important;max-width:100%!important;max-height:calc(100dvh - 20px)!important;border-radius:14px!important;overscroll-behavior:contain}.set-body,#cloud-pop{-webkit-overflow-scrolling:touch}#cloud-pop input,#cloud-pop select,#settings-modal input,#settings-modal select,#settings-modal textarea{font-size:16px!important;min-height:40px!important}#cloud-pop button,#settings-modal button,.go-btn{min-height:38px!important;touch-action:manipulation}.piece-lbl{font-size:8px;padding:1px 4px}.piece-lbl .en{font-size:7.5px}#stage-viewmode{width:auto!important;padding:0 9px!important;font-weight:700!important;font-size:11px!important}#stage-viewmode span{display:inline!important}}.stage-actions,#cloud-quick{z-index:10!important}#sim-hud{z-index:6!important;top:52px!important}#stage-viewmode{font-weight:700;min-width:42px;justify-content:center}#stage.kc-pad-open #hint{display:none!important}#workspace.kc-split.kc-dir-h #sim-hud{top:52px!important}#workspace.kc-split{display:flex!important;min-height:0!important;flex:1!important;overflow:hidden!important}#workspace.kc-split.kc-dir-h.kc-side-end{flex-direction:row!important}#workspace.kc-split.kc-dir-h.kc-side-start{flex-direction:row-reverse!important}#workspace.kc-split.kc-dir-v.kc-side-end{flex-direction:column!important}#workspace.kc-split.kc-dir-v.kc-side-start{flex-direction:column-reverse!important}#workspace.kc-split #stage{order:1;flex:1 1 0%!important;min-width:0!important;min-height:0!important}#kc-2d-resizer{display:none;order:2;flex:0 0 auto;align-items:center;justify-content:center;background:#e4d6bc;touch-action:none;user-select:none;z-index:9;transition:background .15s}#kc-2d-resizer:hover,#kc-2d-resizer.dragging{background:#cfa968}#kc-2d-resizer::after{content:\"\";display:block;border-radius:999px;background:rgba(90,60,36,.45)}#workspace.kc-split.kc-dir-h #kc-2d-resizer{display:flex;width:10px;cursor:col-resize;border-left:1px solid #c7b493;border-right:1px solid #c7b493}#workspace.kc-split.kc-dir-h #kc-2d-resizer::after{width:3px;height:36px}#workspace.kc-split.kc-dir-v #kc-2d-resizer{display:flex;height:12px;cursor:row-resize;border-top:1px solid #c7b493;border-bottom:1px solid #c7b493}#workspace.kc-split.kc-dir-v #kc-2d-resizer::after{width:36px;height:3px}#kc-2d-wrap[hidden]{display:none!important}#kc-2d-wrap{display:none;flex-direction:column;align-items:center;gap:6px;user-select:none;-webkit-user-select:none;touch-action:manipulation;box-sizing:border-box}#kc-2d-wrap.mode-2d{display:flex;position:absolute;inset:0;z-index:3;justify-content:center;padding:106px 12px 46px;background:radial-gradient(ellipse at 50% 42%,#f7f0e2 0%,#eadec5 65%,#d8c6a6 100%)}#kc-2d-wrap.mode-pad{display:flex;order:3;flex:0 0 auto;position:relative;padding:8px 10px;background:linear-gradient(180deg,#faf3e4 0%,#f1e5cd 100%);min-width:0;min-height:0;overflow:hidden}#workspace.kc-split.kc-dir-h #kc-2d-wrap.mode-pad{width:var(--kc-pad-w,clamp(270px,34vw,420px));height:100%}#workspace.kc-split.kc-dir-v #kc-2d-wrap.mode-pad{width:100%;height:var(--kc-pad-h,46%)}#kc-2d-head{display:flex;align-items:center;justify-content:space-between;width:100%;gap:6px;font-size:11px;font-weight:700;color:#2b1e16;flex-shrink:0}#kc-2d-wrap.mode-2d #kc-2d-head{max-width:520px}#kc-2d-title{white-space:nowrap;overflow:hidden;text-overflow:ellipsis}#kc-2d-hint{font-weight:500;opacity:.7;font-size:10px;white-space:nowrap}#kc-2d-wrap.mode-pad #kc-2d-hint{display:none}#kc-pad-ctrls{display:flex;align-items:center;gap:4px;flex-shrink:0}#kc-2d-wrap.mode-2d #kc-pad-ctrls{display:none}.kc-pad-btn{display:inline-flex;align-items:center;gap:3px;height:26px;padding:0 8px;border-radius:999px;border:1px solid #c7b493;background:rgba(255,250,240,.92);color:#2b1e16;font-size:10.5px;font-weight:600;font-family:\"Kantumruy Pro\",system-ui,sans-serif;cursor:pointer;touch-action:manipulation;white-space:nowrap;min-height:0!important}.kc-pad-btn:hover{border-color:#a97625;background:#fff8ea}#kc-2d-stage{flex:1;min-width:0;min-height:0;width:100%;display:flex;align-items:center;justify-content:center;container-type:size}#kc-2d-board{display:grid;grid-template-columns:repeat(8,1fr);grid-template-rows:repeat(8,1fr);border:2px solid #5a3c24;border-radius:8px;overflow:hidden;box-shadow:0 6px 20px rgba(43,30,22,.18);aspect-ratio:1/1;box-sizing:border-box}#kc-2d-wrap.mode-pad #kc-2d-board{width:min(100cqw,100cqh);height:min(100cqw,100cqh)}#kc-2d-wrap.mode-2d #kc-2d-board{width:min(100cqw,100cqh,520px);height:min(100cqw,100cqh,520px)}#kc-2d-board .sq2d{position:relative;display:flex;flex-direction:column;align-items:center;justify-content:center;border:0;padding:0;margin:0;cursor:pointer;font-family:\"Kantumruy Pro\",system-ui,sans-serif;line-height:1;touch-action:manipulation;min-height:0!important;overflow:hidden}#kc-2d-board .sq2d.light{background:#eedec0}#kc-2d-board .sq2d.dark{background:#bc8e58}#kc-2d-board .sq2d.last{box-shadow:inset 0 0 0 3px rgba(217,155,44,.82)}#kc-2d-board .sq2d.sel{box-shadow:inset 0 0 0 3px #1d7a46;background:#e4f2c8!important}#kc-2d-board .sq2d.cur{outline:2.5px solid #2563eb;outline-offset:-2.5px;z-index:2}#kc-2d-board .sq2d.chk{background:#f2a69c!important}#kc-2d-board .sq2d.legal::after{content:\"\";position:absolute;width:30%;height:30%;border-radius:50%;background:rgba(29,122,70,.68);pointer-events:none}#kc-2d-board .sq2d.cap::after{content:\"\";position:absolute;inset:3px;border-radius:50%;border:3px solid rgba(190,38,38,.82);background:transparent;width:auto;height:auto;pointer-events:none;z-index:2}.p2d-img{width:90%;height:90%;object-fit:contain;pointer-events:none;user-select:none;transition:transform .12s}.p2d-img.lbl-on{width:82%;height:82%;transform:translateY(-4%)}.p2d-img.honey{filter:drop-shadow(0 2px 2.5px rgba(35,18,6,.58))}.p2d-img.rosewood{filter:drop-shadow(0 1.5px 2px rgba(255,244,218,.48)) drop-shadow(0 1px 2px rgba(0,0,0,.55))}.p2d-tag{position:absolute;bottom:1px;left:50%;transform:translateX(-50%);padding:0 4px;border-radius:999px;font-size:clamp(6.5px,min(1.9cqw,1.9cqh),9.5px);font-weight:700;line-height:1.25;white-space:nowrap;pointer-events:none;z-index:1;box-shadow:0 1px 3px rgba(0,0,0,.22)}.p2d-tag.honey{background:rgba(255,248,232,.94);color:#2b1e16;border:1px solid rgba(169,118,37,.58)}.p2d-tag.rosewood{background:rgba(42,24,18,.9);color:#f7e3b5;border:1px solid rgba(212,162,76,.55)}.p2d{display:flex;flex-direction:column;align-items:center;justify-content:center;width:84%;height:84%;border-radius:50%;pointer-events:none;box-shadow:0 2px 4px rgba(0,0,0,.22)}.p2d.honey{background:linear-gradient(145deg,#fffaf0,#ebd29e);color:#2b1e16;border:1.5px solid #a97625}.p2d.rosewood{background:linear-gradient(145deg,#5a3324,#2c160e);color:#fbe5b2;border:1.5px solid #c99642}.p2d .sym{font-size:clamp(11px,min(4.2cqw,4.2cqh),22px);line-height:1}.p2d .km{font-size:clamp(6.5px,min(2.1cqw,2.1cqh),10px);font-weight:700;line-height:1.05;margin-top:1px}.sq2d .crd{position:absolute;left:2px;top:1px;font-size:7.5px;opacity:.55;font-weight:700;color:#2b1e16;pointer-events:none}#kc-aivai-bar{display:flex;align-items:center;justify-content:center;flex-wrap:wrap;gap:6px;width:100%;padding:5px 10px;border-radius:12px;background:#2b1e16;color:#f7e3b5;border:1px solid #c99642;box-shadow:0 4px 14px rgba(20,12,6,.18);font-family:\"Kantumruy Pro\",system-ui,sans-serif;font-size:11.5px;box-sizing:border-box}#sim-controls{flex-direction:column!important;align-items:center!important}#kc-aivai-bar[hidden]{display:none!important}#kc-aivai-status{overflow:hidden;text-overflow:ellipsis;max-width:240px;font-weight:600}.kc-ava-btn{border:1px solid rgba(212,162,76,.65);background:rgba(255,248,232,.14);color:#fff8e8;border-radius:999px;padding:4px 10px;font-size:11px;font-weight:700;cursor:pointer;min-height:26px!important;touch-action:manipulation}.kc-ava-btn.go{background:#1d7a46;border-color:#2ea360;color:#fff}.kc-ava-btn.stop{background:#b91c1c;border-color:#ef4444;color:#fff}.kc-box{padding:11px;border:1px solid #d4c09e;border-radius:10px;background:rgba(43,30,22,.028);display:grid;gap:8px}.kc-box h4{margin:0;font-size:13px;color:#2b1e16}.kc-row{display:flex;flex-wrap:wrap;gap:6px;align-items:center}.kc-ta{width:100%;min-height:84px;resize:vertical;padding:8px 10px;border:1px solid #c7b493;border-radius:8px;background:#fffdf8;color:#2b1e16;font-family:\"Kantumruy Pro\",system-ui,sans-serif;font-size:12px;line-height:1.4;box-sizing:border-box}.kc-sel,.kc-inp{width:100%;padding:6px 9px;border:1px solid #c7b493;border-radius:8px;background:#fffdf8;color:#2b1e16;font-size:12px;box-sizing:border-box}.kc-small{font-size:11px;color:#6b5542;margin:0}.kc-btn{padding:5px 10px;border-radius:8px;border:1px solid #c7b493;background:#fbf6eb;color:#2b1e16;font-size:11.5px;font-weight:600;cursor:pointer;touch-action:manipulation}.kc-btn.primary{background:#2b1e16;color:#f7e3b5;border-color:#2b1e16}.kc-btn.green{background:#1d7a46;color:#fff;border-color:#1d7a46}.kc-btn.red{background:#b91c1c;color:#fff;border-color:#b91c1c}@media(max-width:760px){#kc-2d-wrap.mode-2d{padding:92px 8px 42px}#kc-2d-wrap.mode-pad{padding:5px 8px 6px;gap:4px}#workspace.kc-split.kc-dir-h #kc-2d-wrap.mode-pad{width:var(--kc-pad-w,clamp(170px,46vw,340px))}#workspace.kc-split.kc-dir-v #kc-2d-wrap.mode-pad{height:var(--kc-pad-h,48%)}#stage.kc-pad-open .info,#stage.kc-pad-open .dev-watermark{display:none!important}.kc-pad-btn{height:24px;padding:0 7px;font-size:10px}#kc-aivai-bar{padding:4px 6px;font-size:10.5px;gap:4px}#kc-aivai-bar .kc-ava-btn{padding:3px 8px;font-size:10.5px;min-height:28px!important}#kc-aivai-status{max-width:128px}}.vm-capsule{display:inline-flex;align-items:center;padding:2px;border-radius:999px;background:rgba(251,244,229,.92);border:1px solid #c7b493;box-shadow:0 2px 8px rgba(43,30,22,.1);backdrop-filter:blur(6px);gap:1px;flex-shrink:0}.vm-capsule button{border:0;background:transparent;color:#4a3525;font-family:\"Kantumruy Pro\",system-ui,sans-serif;font-size:11px;font-weight:700;padding:4px 9px;border-radius:999px;cursor:pointer;line-height:1.15;transition:background .15s,color .15s;white-space:nowrap;min-height:26px!important;touch-action:manipulation}.vm-capsule button:hover{color:#2b1e16;background:rgba(169,118,37,.14)}.vm-capsule button[aria-pressed=\"true\"]{background:#2b1e16;color:#f7e3b5;box-shadow:0 1px 4px rgba(20,12,6,.25)}main.ui-clean #stage-vm-capsule{display:none!important}#sim-hud .vs-row2:empty{display:none!important}#kc-aivai-bar{padding:7px 10px!important;gap:6px 8px!important;background:linear-gradient(180deg,#332218,#241710)!important}.kc-ava-match{display:flex;align-items:center;gap:5px;flex-wrap:wrap;justify-content:center}.kc-ava-sel{background:#fff8eb;color:#2b1e16;border:1px solid #c99642;border-radius:999px;padding:3px 8px;font-size:11px;font-weight:700;font-family:\"Kantumruy Pro\",system-ui,sans-serif;max-width:142px;min-height:26px!important;cursor:pointer}.kc-ava-vs{font-size:10.5px;font-weight:800;color:#e4b968;text-transform:uppercase;letter-spacing:.4px}.kc-ava-actions{display:flex;align-items:center;gap:5px;flex-wrap:wrap;justify-content:center}[data-set-pane=\"aiprofiles\"] #custom-ai-box{display:block!important}#kc-guide-modal{position:fixed;inset:0;z-index:10080;background:rgba(24,15,9,.56);backdrop-filter:blur(4px);display:flex;align-items:center;justify-content:center;padding:14px;box-sizing:border-box}#kc-guide-modal[hidden]{display:none!important}.kc-g-shell{width:min(760px,100%);max-height:calc(100dvh - 28px);background:#faf4e6;color:#2b1e16;border:1px solid #c7b493;border-radius:16px;box-shadow:0 20px 56px rgba(20,12,6,.36);display:flex;flex-direction:column;overflow:hidden;font-family:\"Kantumruy Pro\",system-ui,sans-serif}.kc-g-head{display:flex;align-items:center;justify-content:space-between;padding:12px 16px;border-bottom:1px solid #dfd1b8;background:#f4ead4;gap:10px}.kc-g-head h3{margin:0;font-size:16px;font-weight:800}.kc-g-tabs{display:flex;gap:4px;padding:8px 14px;border-bottom:1px solid #dfd1b8;background:#f8f1e1;overflow-x:auto;flex-shrink:0}.kc-g-tab{border:1px solid #c7b493;background:#fffaf0;color:#4a3525;border-radius:999px;padding:5px 12px;font-size:12px;font-weight:700;cursor:pointer;white-space:nowrap;touch-action:manipulation;min-height:30px!important}.kc-g-tab[aria-selected=\"true\"]{background:#2b1e16;color:#f7e3b5;border-color:#2b1e16}.kc-g-body{padding:14px 16px;overflow-y:auto;-webkit-overflow-scrolling:touch;display:grid;gap:12px;font-size:12.5px;line-height:1.5}.kc-g-grid{display:grid;grid-template-columns:repeat(auto-fill,minmax(200px,1fr));gap:10px}.kc-g-card{background:#fffdf8;border:1px solid #dfd1b8;border-radius:12px;padding:10px;display:grid;gap:6px}.kc-g-phead{display:flex;align-items:center;gap:8px}.kc-g-pimgs{display:flex;gap:4px;flex-shrink:0}.kc-g-pimg{width:38px;height:38px;border-radius:8px;display:flex;align-items:center;justify-content:center}.kc-g-pimg.h{background:#bc8e58}.kc-g-pimg.r{background:#eedec0}.kc-g-pimg img{width:34px;height:34px;object-fit:contain}.kc-g-val{display:inline-block;padding:1px 7px;border-radius:999px;background:#f3e4c3;color:#6b4408;font-size:10.5px;font-weight:800}.kc-g-tbl{width:100%;border-collapse:collapse;font-size:12px}.kc-g-tbl th,.kc-g-tbl td{padding:6px 8px;border-bottom:1px solid #e5d8bf;text-align:left}.kc-g-tbl tr.cur-lv{background:#f3e6c8;font-weight:700}.kc-rk-bar{height:8px;border-radius:999px;background:#e4d6bc;overflow:hidden}.kc-rk-bar>i{display:block;height:100%;background:linear-gradient(90deg,#a97625,#d99b2c);border-radius:999px;transition:width .25s}.kc-rk-badge{display:inline-flex;align-items:center;gap:5px;padding:3px 9px;border-radius:999px;background:#2b1e16;color:#f7e3b5;font-size:11.5px;font-weight:700}@media(max-width:760px){#stage>#stage-vm-capsule{position:absolute;top:46px;left:50%;transform:translateX(-50%);z-index:9}#stage>#stage-vm-capsule button{padding:4px 10px;font-size:11px;min-height:26px!important}#sim-hud{top:80px!important;padding:3px 10px!important}#kc-2d-wrap.mode-2d{padding:116px 8px 42px!important}.stage-actions .stage-btn{width:30px!important;height:30px!important;border-radius:15px!important}.kc-ava-sel{max-width:118px;font-size:10.5px;padding:2px 6px}.kc-g-shell{border-radius:14px}.kc-g-grid{grid-template-columns:1fr}}#workspace.kc-split.kc-dir-h .stage-actions .stage-btn{width:32px!important;height:32px!important;padding:0!important;justify-content:center!important;border-radius:16px!important}#workspace.kc-split.kc-dir-h .stage-actions .stage-btn span{display:none!important}#workspace.kc-split.kc-dir-h #cloud-pill-lbl{max-width:96px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap}:root{--kc-sq-light:#f5f3ee;--kc-sq-dark:#e6e2d8;--kc-sq-grid:rgba(120,112,98,.26);--kc-sq-border:#9e9586;--kc-sq-crd:#6b6357}#kc-2d-board{border-color:var(--kc-sq-border,#9e9586)!important}#kc-2d-board .sq2d{box-shadow:inset 0 0 0 .5px var(--kc-sq-grid,rgba(120,112,98,.26))}#kc-2d-board .sq2d.light{background:var(--kc-sq-light,#f5f3ee)!important}#kc-2d-board .sq2d.dark{background:var(--kc-sq-dark,#e6e2d8)!important}#kc-2d-board .sq2d.last{box-shadow:inset 0 0 0 3px rgba(217,155,44,.82)!important}#kc-2d-board .sq2d.sel{box-shadow:inset 0 0 0 3px #1d7a46!important;background:#e4f2c8!important}#kc-2d-board .sq2d .crd{color:var(--kc-sq-crd,#6b6357)}#kc-2d-wrap.mode-2d #kc-pad-ctrls{display:flex!important}#kc-2d-wrap.mode-2d #kc-pad-dir,#kc-2d-wrap.mode-2d #kc-pad-side{display:none!important}#kc-theme-pop{position:absolute;top:36px;right:8px;z-index:20;width:min(286px,calc(100% - 16px));max-height:calc(100% - 46px);overflow-y:auto;padding:10px;border-radius:12px;background:rgba(251,246,236,.98);border:1px solid #c7b493;box-shadow:0 14px 36px rgba(20,12,6,.26);backdrop-filter:blur(8px);display:grid;gap:8px;box-sizing:border-box}#kc-theme-pop[hidden]{display:none!important}#kc-2d-wrap.mode-2d #kc-theme-pop{top:138px;right:50%;transform:translateX(50%)}.kc-th-grid{display:grid;grid-template-columns:repeat(5,1fr);gap:6px}.kc-th-sw{display:flex;flex-direction:column;align-items:center;gap:3px;padding:4px 2px;border-radius:8px;border:1.5px solid transparent;background:rgba(43,30,22,.03);cursor:pointer;font-size:9.5px;font-weight:600;color:#3d2b1f;font-family:\"Kantumruy Pro\",system-ui,sans-serif;min-height:0!important;touch-action:manipulation}.kc-th-sw:hover{background:rgba(169,118,37,.12)}.kc-th-sw[aria-pressed=\"true\"]{border-color:#2b1e16;background:rgba(43,30,22,.09)}.kc-th-mini{width:28px;height:28px;border-radius:5px;display:grid;grid-template-columns:1fr 1fr;grid-template-rows:1fr 1fr;overflow:hidden;border:1.5px solid #999;box-sizing:border-box}.kc-th-custom{display:grid;grid-template-columns:repeat(2,1fr);gap:6px;padding-top:6px;border-top:1px solid #dfd1b8}.kc-th-clr{display:flex;align-items:center;justify-content:space-between;gap:5px;font-size:10.5px;font-weight:600;color:#4a3525;background:#fffdf8;border:1px solid #d4c09e;border-radius:8px;padding:3px 6px}.kc-th-clr input[type=\"color\"]{width:24px;height:22px;border:0;padding:0;background:transparent;cursor:pointer;min-height:0!important}main.sim-fs{grid-template-rows:minmax(0,1fr) auto!important}main.ui-clean{grid-template-rows:minmax(0,1fr)!important}main.sim-fs .stage-actions,main.ui-clean .stage-actions{top:8px!important;right:8px!important;z-index:10!important}main.sim-fs #stage-fs[aria-pressed=\"true\"]{background:#2b1e16!important;color:#f7e3b5!important;border-color:#c99642!important}#workspace.kc-split.kc-dir-v #stage{min-height:140px!important}#kc-visits-pill{position:absolute;right:12px;bottom:28px;z-index:5;display:inline-flex;align-items:center;gap:5px;padding:3px 9px;border-radius:999px;border:1px solid #c7b493;background:rgba(251,244,229,.88);color:#3d2b1f;font-family:\"Kantumruy Pro\",system-ui,sans-serif;font-size:11px;font-weight:700;cursor:pointer;backdrop-filter:blur(6px);box-shadow:0 2px 8px rgba(43,30,22,.1);min-height:24px!important;touch-action:manipulation;transition:background .15s,border-color .15s}#kc-visits-pill:hover{background:#fffaf0;border-color:#a97625}main.ui-clean #kc-visits-pill,main.ui-clean #kc-visits-pop{display:none!important}#stage.kc-pad-open #kc-visits-pill{bottom:8px;right:10px}#kc-visits-pop{position:absolute;right:12px;bottom:58px;z-index:18;width:min(300px,calc(100% - 24px));max-height:min(360px,calc(100% - 80px));overflow-y:auto;padding:11px 12px;border-radius:14px;background:rgba(251,246,236,.98);border:1px solid #c7b493;box-shadow:0 16px 40px rgba(20,12,6,.26);backdrop-filter:blur(8px);font-family:\"Kantumruy Pro\",system-ui,sans-serif;color:#2b1e16;display:grid;gap:8px;box-sizing:border-box}#kc-visits-pop[hidden]{display:none!important}.kc-v-stats{display:grid;grid-template-columns:repeat(3,1fr);gap:6px;text-align:center}.kc-v-stat{background:#fffdf8;border:1px solid #dfd1b8;border-radius:9px;padding:5px 4px}.kc-v-stat b{display:block;font-size:14px;color:#2b1e16}.kc-v-stat span{font-size:9.5px;color:#6b5542}.kc-v-flags{display:grid;grid-template-columns:repeat(2,1fr);gap:5px}.kc-v-flag{display:flex;align-items:center;justify-content:space-between;gap:5px;padding:4px 7px;border-radius:8px;background:#fffdf8;border:1px solid #e5d8bf;font-size:11px}.kc-v-flag .fl{display:inline-flex;align-items:center;gap:4px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap}.kc-v-flag b{font-size:11px;color:#6b4408;flex-shrink:0}@media(max-width:760px){#kc-visits-pill{right:8px;bottom:26px;font-size:10px;padding:2px 7px;min-height:22px!important}#stage.kc-pad-open #kc-visits-pill{display:none!important}#kc-visits-pop{right:8px;bottom:52px}}.kc-ava-side{display:inline-flex;align-items:center;gap:4px;padding:3px 6px;border-radius:10px;background:rgba(255,248,232,.07);border:1px solid rgba(212,162,76,.32);flex-wrap:wrap;max-width:100%}.kc-ava-sel.prov{max-width:116px;background:rgba(201,150,66,.22);border-color:rgba(247,227,181,.48)}.kc-ava-sel.mod{max-width:136px;background:rgba(15,23,42,.42);border-color:rgba(212,162,76,.45);font-size:10.5px}.kc-ava-mod-inp{background:rgba(15,23,42,.52);color:#fff8e8;border:1px solid rgba(212,162,76,.5);border-radius:999px;padding:3px 8px;font-size:10.5px;width:118px;max-width:136px;outline:none;font-family:inherit}.kc-ava-mod-inp::placeholder{color:rgba(247,227,181,.55)}.kc-key-hint{font-size:11px;display:flex;align-items:center;justify-content:space-between;gap:8px;padding:5px 8px;border-radius:8px;background:rgba(43,30,22,.04);border:1px solid rgba(43,30,22,.12)}.kc-key-hint.ok{color:#166534;background:rgba(22,163,74,.08);border-color:rgba(22,163,74,.25)}.kc-key-hint.warn{color:#9a3412;background:rgba(234,88,12,.08);border-color:rgba(234,88,12,.28)}.kc-ava-set-side{display:grid;gap:5px;padding:8px;border-radius:9px;background:rgba(43,30,22,.03);border:1px solid rgba(43,30,22,.12)}@media(max-width:760px){#kc-aivai-bar{padding:6px 8px!important;gap:5px!important}.kc-ava-match{width:100%;justify-content:center;gap:4px}.kc-ava-side{padding:3px 5px;gap:3px}.kc-ava-sel{max-width:104px;font-size:10.5px;padding:2px 6px}.kc-ava-sel.prov{max-width:96px}.kc-ava-sel.mod,.kc-ava-mod-inp{max-width:112px;width:104px}}</style>";
var KC_LABEL_BTN_INNER = "<div id=\"stage-vm-capsule\" class=\"vm-capsule\" role=\"group\" aria-label=\"Board View Mode\"><button type=\"button\" data-vm=\"3d\" aria-pressed=\"true\" title=\"3D Board View (V)\">3D</button><button type=\"button\" data-vm=\"pad\" aria-pressed=\"false\" title=\"3D View + 2D Controller Split\">3D+2D</button><button type=\"button\" data-vm=\"2d\" aria-pressed=\"false\" title=\"Full 2D Board View\">2D</button></div><button type=\"button\" id=\"stage-guide\" class=\"stage-btn\" title=\"Ouk Chaktrang Rules, Pieces &amp; Ranks Guide (?)\" aria-label=\"Rules &amp; Tutorial Guide\"><svg width=\"14\" height=\"14\" viewBox=\"0 0 24 24\" fill=\"none\" stroke=\"currentColor\" stroke-width=\"2\" stroke-linecap=\"round\" stroke-linejoin=\"round\" aria-hidden=\"true\"><circle cx=\"12\" cy=\"12\" r=\"10\"/><path d=\"M9.09 9a3 3 0 0 1 5.83 1c0 2-3 3-3 3\"/><line x1=\"12\" y1=\"17\" x2=\"12.01\" y2=\"17\"/></svg><span id=\"stage-guide-lbl\">Guide</span></button><button type=\"button\" id=\"stage-labels\" class=\"stage-btn\" aria-pressed=\"true\" title=\"Show/hide piece names in Khmer &amp; English (L)\" aria-label=\"Piece labels (Khmer &amp; English)\"><svg width=\"14\" height=\"14\" viewBox=\"0 0 24 24\" fill=\"none\" stroke=\"currentColor\" stroke-width=\"1.8\" stroke-linecap=\"round\" stroke-linejoin=\"round\" aria-hidden=\"true\"><path d=\"M20.59 13.41l-7.17 7.17a2 2 0 0 1-2.83 0L2 12V2h10l8.59 8.59a2 2 0 0 1 0 2.82z\"/><line x1=\"7\" y1=\"7\" x2=\"7.01\" y2=\"7\"/></svg><span id=\"stage-labels-lbl\">Labels</span></button>";
var KC_GITHUB_BTN_INNER = '<a id="stage-github" class="stage-btn stage-icon-btn" href="https://github.com/iengphogit/open-ouk-chaktrang" target="_blank" rel="noopener noreferrer" title="Open Source on GitHub (Open-Ouk-Chaktrang)" aria-label="View source code on GitHub"><svg width="15" height="15" viewBox="0 0 24 24" fill="currentColor" aria-hidden="true"><path d="M12 .5C5.65.5.5 5.65.5 12c0 5.08 3.29 9.39 7.86 10.91.58.11.79-.25.79-.56 0-.28-.01-1.02-.02-2-3.2.7-3.88-1.54-3.88-1.54-.52-1.33-1.28-1.68-1.28-1.68-1.05-.72.08-.71.08-.71 1.16.08 1.77 1.19 1.77 1.19 1.03 1.77 2.7 1.26 3.36.96.1-.75.4-1.26.73-1.55-2.55-.29-5.24-1.28-5.24-5.68 0-1.25.45-2.28 1.18-3.08-.12-.29-.51-1.46.11-3.04 0 0 .97-.31 3.17 1.18a11 11 0 0 1 5.78 0c2.2-1.49 3.17-1.18 3.17-1.18.62 1.58.23 2.75.11 3.04.74.8 1.18 1.83 1.18 3.08 0 4.41-2.69 5.39-5.25 5.67.41.36.78 1.06.78 2.14 0 1.55-.01 2.8-.01 3.18 0 .31.21.67.8.56A11.51 11.51 0 0 0 23.5 12C23.5 5.65 18.35.5 12 .5z"/></svg></a>';
var KC_HOOK_TARGET = 'window.__khmerDrone={start:Pe,stop:()=>j(!0),active:()=>!!H};function Xe(){Qd=0;let f=wh()||q()||Ah(),y=n.update();s.render(e,t),Di(),(y||f||ai)&&Ie()}';
var KC_HOOK_REPLACE = "window.__khmerDrone={start:Pe,stop:()=>j(!0),active:()=>!!H};n.enablePan=!0,n.screenSpacePanning=!1,n.panSpeed=1.05,n.touches={ONE:0,TWO:2};window.__khmerLabelsCtx=()=>({K,camera:t,stage:cc,Ut,D,ne,_e,V,Z,Ie,io,ss,rs,ki,St,Ce,s,e,hr,Ss,Ya,Sn,vn,ut,Ei,v,oe,we,ro,cg,ag,HE,Zd,uc,Rh,ze,Li,nn,fn,to,bh,tf,Cf,Pf,Sc,Ni,Ti,Ri,yc,ei,getTs:()=>Ts,setTs:x=>{Ts=x},getActiveAiId:()=>$,setActiveAiId:id=>{$=id},getCoachSel:()=>Qn,setCoachSel:id=>{Qn=id},getCoachSetup:()=>pn,setCoachSetup:p=>{pn=p},Zs,bn,getVr:()=>vr,getUser:()=>xt,setCloudCfg:p=>{if(p&&typeof p===\"object\")Object.assign(ze,p);},setAiStatus:(se,we2,msg,fe)=>{Se=se;if(we2!==undefined)We=we2;if(msg!==undefined)$e=msg;if(fe!==undefined)Fe=fe;St();},setSimOpts:o=>{if(o.Ee!==undefined)Ee=o.Ee;if(o.et!==undefined)et=o.et;if(o.it!==undefined)it=o.it;if(o.Ae!==undefined)Ae=o.Ae;if(o.bumpAt)at++;},getState:()=>({xeLen:xe.length,ue,Ee,et,it,Ae,ct,De,he,Ne,Se,Mt,T,be}),tapSquare:(c,r)=>{if(!K||Ne||Ut.mode!==\"simulator\")return;if(T&&be.some(m=>m.col===c&&m.row===r)){Rh(T,c,r);return}const p=K[r]?.[c];if(T&&p===T){T=null;be=[];St();Ie();return}if(p&&nf(p)){T=p;be=AM(K,T,Ae,nn);St();Ie();return}if(T){T=null;be=[];St();Ie()}},applyMeta:m=>{if(m.aiSide)Ee=m.aiSide;if(m.level)et=m.level;if(m.style)it=m.style;if(m.escape)ct={...m.escape};if(m.lastMove)De={...m.lastMove};}});function Xe(){Qd=0;let f=wh()||q()||Ah(),y=n.update();n.target.x=Math.max(-3.2,Math.min(3.2,n.target.x)),n.target.z=Math.max(-3.2,Math.min(3.2,n.target.z)),n.target.y=Math.max(0,Math.min(1.8,n.target.y));s.render(e,t),Di(),window.__khmerUpdateLabels&&window.__khmerUpdateLabels(),(y||f||ai)&&Ie()}";
var KC_TOUCH_TARGET = 'if(as){Math.hypot(f.clientX-as.x,f.clientY-as.y)>5&&(as.moved=!0);return}';
var KC_TOUCH_REPLACE = 'if(as){(!f.isPrimary||Math.hypot(f.clientX-as.x,f.clientY-as.y)>(f.pointerType==="touch"?22:6))&&(as.moved=!0);return}';
var KC_LABEL_SCRIPT_INNER = "<script>(()=>{const KEY=\"khmer-chess-piece-labels-v1\",SAVE_KEY=\"khmer-chess-autosave-v1\",VM_KEY=\"khmer-chess-viewmode-v1\",PAD_KEY=\"khmer-chess-pad-layout-v1\",RULE_PROFS_KEY=\"khmer-chess-rule-profiles-v1\",AVA_KEY=\"khmer-chess-aivai-cfg-v1\";const NAMES={King:{km:\"\\u179F\\u17D2\\u178A\\u17C1\\u1785\",en:\"King\"},Rook:{km:\"\\u1791\\u17BC\\u1780\",en:\"Rook\"},Knight:{km:\"\\u179F\\u17C1\\u17C7\",en:\"Knight\"},Bishop:{km:\"\\u1782\\u17C4\\u179B\",en:\"Bishop\"},Queen:{km:\"\\u1793\\u17B6\\u1784\",en:\"Queen\"},Pawn:{km:\"\\u178F\\u17D2\\u179A\\u17B8\",en:\"Pawn\"},FlippedPawn:{km:\"\\u178F\\u17D2\\u179A\\u17B8\\u1794\\u1780\\u17CB\",en:\"Flip\"}};const SYM={King:\"\\u2654\",Rook:\"\\u2656\",Knight:\"\\u2658\",Bishop:\"\\u2657\",Queen:\"\\u2655\",Pawn:\"\\u2659\",FlippedPawn:\"\\u25C8\"};const FLAT_SPEC=[{key:\"King\",form:\"King\",flipped:false,rotY:0.35,elev:0.14,pad:0.54},{key:\"Queen\",form:\"Queen\",flipped:false,rotY:0.35,elev:0.16,pad:0.62},{key:\"Bishop\",form:\"Bishop\",flipped:false,rotY:0.35,elev:0.18,pad:0.66},{key:\"Knight\",form:\"Knight\",flipped:false,rotY:0.12,elev:0.16,pad:0.60},{key:\"Rook\",form:\"Rook\",flipped:false,rotY:0.45,elev:0.24,pad:0.70},{key:\"Pawn\",form:\"Pawn\",flipped:false,rotY:0.35,elev:0.78,pad:0.88},{key:\"FlippedPawn\",form:\"Pawn\",flipped:true,rotY:0.35,elev:0.78,pad:0.84}];const FILES=\"abcdefgh\";let on=true;try{if(localStorage.getItem(KEY)===\"0\")on=false;}catch{}let vm=\"3d\";try{const sv=localStorage.getItem(VM_KEY);if(sv===\"3d\"||sv===\"pad\"||sv===\"2d\")vm=sv;}catch{}let padCfg={pcDir:\"h\",mobDir:\"v\",pcSide:\"end\",mobSide:\"end\",w:0,h:0};try{const raw=localStorage.getItem(PAD_KEY);if(raw){const p=JSON.parse(raw);if(p&&typeof p===\"object\"){if(p.pcDir===\"h\"||p.pcDir===\"v\")padCfg.pcDir=p.pcDir;if(p.mobDir===\"h\"||p.mobDir===\"v\")padCfg.mobDir=p.mobDir;if(p.pcSide===\"start\"||p.pcSide===\"end\")padCfg.pcSide=p.pcSide;if(p.mobSide===\"start\"||p.mobSide===\"end\")padCfg.mobSide=p.mobSide;if(Number(p.w)>0)padCfg.w=Number(p.w);if(Number(p.h)>0)padCfg.h=Number(p.h);}}}catch{}function isMob(){return window.innerWidth<=760;}function effDir(){return isMob()?padCfg.mobDir:padCfg.pcDir;}function effSide(){return isMob()?padCfg.mobSide:padCfg.pcSide;}function savePadCfg(){try{localStorage.setItem(PAD_KEY,JSON.stringify(padCfg));}catch{}}function dlJson(name,obj){const b=new Blob([JSON.stringify(obj,null,2)],{type:\"application/json\"}),a=document.createElement(\"a\");a.href=URL.createObjectURL(b);a.download=(name||\"khmer-chess-profile\").toLowerCase().replace(/[^a-z0-9_-]+/g,\"-\").replace(/^-+|-+$/g,\"\")+\".json\";a.click();setTimeout(()=>URL.revokeObjectURL(a.href),1000);}function toast(msg,kind=\"ok\",ms=3200){if(typeof window._kcToast===\"function\")window._kcToast(msg,kind,ms);}const stage=document.getElementById(\"stage\"),workspace=document.getElementById(\"workspace\")||stage?.parentElement,btn=document.getElementById(\"stage-labels\"),btnLbl=document.getElementById(\"stage-labels-lbl\"),vmBtn=document.getElementById(\"stage-viewmode\"),vmBadge=document.getElementById(\"stage-vm-badge\");if(!stage||!btn)return;const layer=document.createElement(\"div\");layer.id=\"piece-labels-layer\";layer.setAttribute(\"aria-hidden\",\"true\");stage.appendChild(layer);const resizer=document.createElement(\"div\");resizer.id=\"kc-2d-resizer\";resizer.setAttribute(\"role\",\"separator\");resizer.title=\"Drag to resize 3D / 2D split\";const wrap2d=document.createElement(\"div\");wrap2d.id=\"kc-2d-wrap\";wrap2d.innerHTML='<div id=\"kc-2d-head\"><span id=\"kc-2d-title\">2D Pad</span><small id=\"kc-2d-hint\">Tap / Arrows+Enter</small><div id=\"kc-pad-ctrls\"><button type=\"button\" id=\"kc-pad-dir\" class=\"kc-pad-btn\" title=\"Switch Horizontal / Vertical alignment\"></button><button type=\"button\" id=\"kc-pad-side\" class=\"kc-pad-btn\" title=\"Swap 2D side (Left/Right or Top/Bottom)\"></button></div></div><div id=\"kc-2d-stage\"><div id=\"kc-2d-board\" role=\"grid\" aria-label=\"2D Khmer Chess controller\"></div></div>';if(workspace)workspace.appendChild(resizer);stage.appendChild(wrap2d);const board2d=document.getElementById(\"kc-2d-board\"),dirBtn=document.getElementById(\"kc-pad-dir\"),sideBtn=document.getElementById(\"kc-pad-side\"),sqEls=[],pool=[];let tmpVec=null,restored=false,hasRestoredGame=false,lastSig=\"\",last2dSig=\"\",curC=4,curR=2,flatSprites=null,spritesAttempted=false;for(let i=0;i<64;i++){const sq=document.createElement(\"button\");sq.type=\"button\";sq.className=\"sq2d\";sq.addEventListener(\"click\",()=>{const c=Number(sq.dataset.c),r=Number(sq.dataset.r);curC=c;curR=r;const ctx=window.__khmerLabelsCtx&&window.__khmerLabelsCtx();ctx?.tapSquare?.(c,r);render2d(true);});board2d.appendChild(sq);sqEls.push(sq);}function ensureFlatSprites(ctx){if(flatSprites||spritesAttempted||!ctx||!ctx.Ce||!ctx.s||!ctx.e||ctx.Ce.size<6)return;spritesAttempted=true;try{const {Ce,s,e,hr,Ss,Ya,Sn,vn,ut,Ei,D}=ctx;const sz=144,oldSize=s.getSize(new ut),oldPr=s.getPixelRatio();s.setPixelRatio(1);s.setSize(sz,sz,false);s.setClearColor(0,0);const out={Honey:{},Rosewood:{}};const c=document.createElement(\"canvas\");c.width=sz;c.height=sz;const g2=c.getContext(\"2d\");for(const fin of [\"Honey\",\"Rosewood\"]){for(const sp of FLAT_SPEC){const tpl=Ce.get(sp.form+\"|\"+fin);if(!tpl||!tpl.mesh)continue;const sc=new hr;sc.environment=e.environment;sc.environmentIntensity=0.72;const kL=new Ss(0xfff4e0,2.5);kL.position.set(2.4,4.2,3.4);const rL=new Ss(0xffe0b2,1.5);rL.position.set(-2.6,2.2,-2.0);const fL=new Ss(0xffffff,0.9);fL.position.set(0,1.2,4.0);sc.add(new Ya(0xfff2dc,0.95),kL,rL,fL);const mesh=tpl.mesh.clone();mesh.position.set(0,0,0);mesh.rotation.set(sp.flipped?Math.PI:0,sp.rotY,0);const box=new Sn().setFromObject(mesh),size=box.getSize(new D),center=box.getCenter(new D);mesh.position.sub(center);sc.add(mesh);const cam=new vn(18,1,0.01,50);const maxDim=Math.max(size.x,size.y,size.z);const dist=(maxDim*(sp.pad||0.55))/Math.tan(Ei.degToRad(9));cam.position.set(0,Math.sin(sp.elev)*dist,Math.cos(sp.elev)*dist);cam.lookAt(0,0,0);s.render(sc,cam);g2.clearRect(0,0,sz,sz);g2.drawImage(s.domElement,0,0,sz,sz);out[fin][sp.key]=c.toDataURL(\"image/png\");}}s.setPixelRatio(oldPr);s.setSize(oldSize.x,oldSize.y,false);flatSprites=out;ctx.Ie?.();render2d(true);}catch(err){console.warn(\"Flat 3D sprite gen skipped:\",err);}}function isKmLang(){return document.querySelector(\".lang-switch button[data-lang=km]\")?.getAttribute(\"aria-pressed\")===\"true\";}function syncBtn(){btn.setAttribute(\"aria-pressed\",on?\"true\":\"false\");if(btnLbl)btnLbl.textContent=isKmLang()?\"\\u1788\\u17D2\\u1798\\u17C4\\u17C7\":\"Labels\";layer.hidden=!on||vm===\"2d\";render2d(true);}function syncPadCtrls(){const d=effDir(),km=isKmLang();if(dirBtn)dirBtn.textContent=d===\"h\"?(km?\"\\u21D4 \\u1795\\u17D2\\u178A\\u17C1\\u1780\":\"\\u21D4 Horiz\"):(km?\"\\u21D5 \\u1794\\u1789\\u17D2\\u1788\\u179A\":\"\\u21D5 Vert\");if(sideBtn){if(d===\"h\")sideBtn.textContent=effSide()===\"start\"?(km?\"\\u25E7 \\u1786\\u17D2\\u179C\\u17C1\\u1784\":\"\\u25E7 Left\"):(km?\"\\u25E8 \\u179F\\u17D2\\u178F\\u17B6\\u17C6\":\"\\u25E8 Right\");else sideBtn.textContent=effSide()===\"start\"?(km?\"\\u2B12 \\u179B\\u17BE\":\"\\u2B12 Top\"):(km?\"\\u2B13 \\u1780\\u17D2\\u179A\\u17C4\\u1798\":\"\\u2B13 Bottom\");}}function applySplitClasses(){if(!workspace)return;const isSim=!window.__khmerLabelsCtx||window.__khmerLabelsCtx()?.Ut?.mode===\"simulator\";const isPad=vm===\"pad\"&&isSim,d=effDir();wrap2d.hidden=!isSim;workspace.classList.toggle(\"kc-split\",isPad);workspace.classList.toggle(\"kc-dir-h\",isPad&&d===\"h\");workspace.classList.toggle(\"kc-dir-v\",isPad&&d===\"v\");workspace.classList.toggle(\"kc-side-start\",isPad&&effSide()===\"start\");workspace.classList.toggle(\"kc-side-end\",isPad&&effSide()===\"end\");if(isPad){if(wrap2d.parentElement!==workspace)workspace.appendChild(wrap2d);if(padCfg.w>0)wrap2d.style.setProperty(\"--kc-pad-w\",padCfg.w+\"px\");else wrap2d.style.removeProperty(\"--kc-pad-w\");if(padCfg.h>0)wrap2d.style.setProperty(\"--kc-pad-h\",padCfg.h+\"px\");else wrap2d.style.removeProperty(\"--kc-pad-h\");}else{if(wrap2d.parentElement!==stage)stage.appendChild(wrap2d);}syncPadCtrls();requestAnimationFrame(()=>window.__khmerLabelsCtx?.()?.Ie?.());}const RANK_KEY=\"khmer-chess-player-rank-v1\";const RANKS=[{lv:1,km:\"\\u17A2\\u17D2\\u1793\\u1780\\u1785\\u17B6\\u1794\\u17CB\\u1795\\u17D2\\u178F\\u17BE\\u1798\",en:\"Novice (Trey)\",smart:20,aggr:38,mistake:38,minWins:0,desc:\"Basic moves & gentle mistakes for learning.\"},{lv:2,km:\"\\u179F\\u17B7\\u179F\\u17D2\\u179F\\u17A2\\u17BB\\u1780\",en:\"Apprentice (Trey Bork)\",smart:32,aggr:42,mistake:28,minWins:2,desc:\"Captures hanging pieces with light defense.\"},{lv:3,km:\"\\u17A2\\u17D2\\u1793\\u1780\\u179B\\u17C1\\u1784\\u1797\\u17BC\\u1798\\u17B7\",en:\"Village Player (Neang)\",smart:45,aggr:48,mistake:20,minWins:5,desc:\"Protects pieces & develops Pawns and Queen.\"},{lv:4,km:\"\\u17A2\\u17D2\\u1793\\u1780\\u179B\\u17C1\\u1784\\u1780\\u17D2\\u179B\\u17B9\\u1794\",en:\"Club Player (Koul)\",smart:58,aggr:52,mistake:14,minWins:9,desc:\"Controls center with Bishops & safe trades.\"},{lv:5,km:\"\\u17A2\\u17D2\\u1793\\u1780\\u1794\\u17D2\\u179A\\u1799\\u17BB\\u1791\\u17D2\\u1792\\u179F\\u17C1\\u17C7\",en:\"Knight Tactician (Seh)\",smart:70,aggr:58,mistake:9,minWins:14,desc:\"Sets Knight forks & actively defends threats.\"},{lv:6,km:\"\\u1798\\u17C1\\u1791\\u17D0\\u1796\\u1791\\u17BC\\u1780\",en:\"Rook Commander (Tuuk)\",smart:82,aggr:62,mistake:5,minWins:20,desc:\"Dominates Rook files, zero bad trades, sharp traps.\"},{lv:7,km:\"\\u1782\\u17D2\\u179A\\u17BC\\u17A2\\u17BB\\u1780\",en:\"Khmer Master (Kru Ouk)\",smart:92,aggr:65,mistake:2,minWins:28,desc:\"Deep tactical calculation & relentless King attacks.\"},{lv:8,km:\"\\u1798\\u17A0\\u17B6\\u1782\\u17D2\\u179A\\u17BC\\u17A2\\u1784\\u17D2\\u1782\\u179A\",en:\"Angkor Grandmaster (Sdach)\",smart:100,aggr:68,mistake:0,minWins:38,desc:\"Full strength, forced checkmates & endgame mastery.\"}];let rankState={lv:1,wins:0,draws:0,losses:0,streak:0,adaptive:false,practiceLv:0};try{const r=JSON.parse(localStorage.getItem(RANK_KEY)||\"null\");if(r&&typeof r===\"object\")rankState={...rankState,...r};}catch{}function calcRankLv(w){let lv=1;for(const r of RANKS)if(w>=r.minWins)lv=r.lv;return lv;}function getCurRank(){const lv=Math.max(1,Math.min(8,rankState.practiceLv||calcRankLv(rankState.wins)));return RANKS[lv-1];}function saveRank(){rankState.lv=calcRankLv(rankState.wins);try{localStorage.setItem(RANK_KEY,JSON.stringify(rankState));}catch{}}function applyAdaptiveProfile(ctx,announce){if(!ctx||!rankState.adaptive)return;const rk=getCurRank();const id=\"kc-rank-adaptive\";let p=ctx.v.find(x=>x.id===id);const note=\"Adaptive Player Rank Lv \"+rk.lv+\" (\"+rk.en+\"): \"+rk.desc+\" Play strictly at \"+rk.smart+\"% strength and \"+rk.mistake+\"% natural mistake rate.\";if(!p){p={id,name:\"Rank Lv \"+rk.lv+\" \\u00B7 \"+rk.en.split(\" \")[0],smart:rk.smart,aggr:rk.aggr,mistake:rk.mistake,note,engine:\"auto\"};ctx.v.push(p);}else{p.name=\"Rank Lv \"+rk.lv+\" \\u00B7 \"+rk.en.split(\" \")[0];p.smart=rk.smart;p.aggr=rk.aggr;p.mistake=rk.mistake;p.note=note;}ctx.setActiveAiId(id);ctx.we();ctx.ro();ctx.setSimOpts({et:\"custom\"});const hasCloud=Boolean(ctx.ze?.model&&(ctx.ze.provider===\"khmer_credits\"||ctx.ze.url));if(!hasCloud){const st=ctx.getState();localOppSide=st.Ee===\"Honey\"?\"Honey\":\"Rosewood\";ctx.setSimOpts({Ee:\"off\"});}else{localOppSide=null;if(ctx.getState().Ee===\"off\")ctx.setSimOpts({Ee:\"Rosewood\"});}document.querySelectorAll(\"button[data-sim-level]\").forEach(b=>b.setAttribute(\"aria-pressed\",String(b.dataset.simLevel===\"custom\")));ctx.St?.();if(announce)toast(\"Adaptive AI active: Lv \"+rk.lv+\" \"+rk.en+\" (\"+rk.smart+\"%)\",\"ok\",2800);}let lastResultSig=\"\";function trackRankResult(ctx){if(!ctx||avaRunning||ctx.Ut?.mode!==\"simulator\")return;const st=ctx.getState();if(st.Ne||st.xeLen<2)return;const he=String(st.he||\"\"),isMate=he.startsWith(\"Checkmate\"),isDraw=he.startsWith(\"Stalemate\")||he.startsWith(\"Draw\");if(!isMate&&!isDraw)return;const aiSide=localOppSide||(st.Ee!==\"off\"?st.Ee:null);if(!aiSide)return;const sig=he+\"|\"+st.xeLen+\"|\"+aiSide;if(sig===lastResultSig)return;lastResultSig=sig;const prevLv=calcRankLv(rankState.wins);if(isDraw){rankState.draws++;rankState.streak=0;saveRank();refreshRankUi();return;}const humanSide=aiSide===\"Honey\"?\"Rosewood\":\"Honey\";if(he.includes(humanSide)){rankState.wins++;rankState.streak++;const newLv=calcRankLv(rankState.wins);saveRank();refreshRankUi();if(newLv>prevLv){const nr=RANKS[newLv-1];toast(\"\\u{1F389} Level Up! Lv \"+nr.lv+\" \\u00B7 \"+nr.en+\" (\"+nr.km+\") \\u2014 AI is now smarter!\",\"ok\",5500);if(rankState.adaptive)applyAdaptiveProfile(ctx,false);}else{toast(\"\\u{1F3C6} Victory! Wins: \"+rankState.wins+\" (Streak: \"+rankState.streak+\")\",\"ok\",3200);}}else{rankState.losses++;rankState.streak=0;saveRank();refreshRankUi();}}function buildRankHtml(km){const curLv=calcRankLv(rankState.wins),rk=RANKS[curLv-1],nxt=RANKS[curLv]||null;const pct=nxt?Math.min(100,Math.round(((rankState.wins-rk.minWins)/Math.max(1,nxt.minWins-rk.minWins))*100)):100;const nextTxt=nxt?(km?\"\\u178F\\u17D2\\u179A\\u17BC\\u179C\\u1780\\u17B6\\u179A \"+(nxt.minWins-rankState.wins)+\" \\u1788\\u17D2\\u1793\\u17C7\\u1791\\u17C0\\u178F \\u2192 Lv \"+nxt.lv:(nxt.minWins-rankState.wins)+\" more win(s) to Lv \"+nxt.lv+\" \\u00B7 \"+nxt.en):(km?\"\\u1780\\u1798\\u17D2\\u179A\\u17B7\\u178F\\u1781\\u17D2\\u1796\\u179F\\u17CB\\u1794\\u17C6\\u1795\\u17BB\\u178F!\":\"Max Grandmaster Rank reached!\");return '<div class=\"kc-row\" style=\"justify-content:space-between\"><span class=\"kc-rk-badge\">\\u{1F3C6} Lv '+rk.lv+' \\u00B7 '+(km?rk.km:rk.en)+'</span><span style=\"font-size:11.5px;font-weight:700\">W '+rankState.wins+' \\u00B7 D '+rankState.draws+' \\u00B7 L '+rankState.losses+(rankState.streak>=2?' \\u00B7 \\u{1F525}'+rankState.streak:'')+'</span></div><div class=\"kc-rk-bar\"><i style=\"width:'+pct+'%\"></i></div><p class=\"kc-small\">'+nextTxt+'</p>';}function refreshRankUi(){const km=isKmLang();const sBox=document.getElementById(\"kc-rank-summary\");if(sBox)sBox.innerHTML=buildRankHtml(km);const aBtn=document.getElementById(\"kc-rank-adaptive-btn\");if(aBtn){aBtn.setAttribute(\"aria-pressed\",rankState.adaptive?\"true\":\"false\");aBtn.textContent=rankState.adaptive?\"\\u{1F3AF} Adaptive AI: ON (Matches My Level)\":\"\\u{1F3AF} Adaptive AI: OFF (Match My Level)\";aBtn.className=\"kc-btn \"+(rankState.adaptive?\"green\":\"\");}const pSel=document.getElementById(\"kc-rank-practice\");if(pSel)pSel.value=String(rankState.practiceLv||0);if(guideModal&&!guideModal.hidden&&guideTab===\"ranks\")renderGuideBody();}const vmCap=document.getElementById(\"stage-vm-capsule\"),stageActions=document.querySelector(\".stage-actions\");function placeVmCapsule(){if(!vmCap||!stageActions)return;if(isMob()){if(vmCap.parentElement!==stage)stage.appendChild(vmCap);}else{if(vmCap.parentElement!==stageActions)stageActions.prepend(vmCap);}}function syncVmCapsule(){if(!vmCap)return;vmCap.querySelectorAll(\"button[data-vm]\").forEach(b=>b.setAttribute(\"aria-pressed\",String(b.dataset.vm===vm)));placeVmCapsule();}vmCap?.querySelectorAll(\"button[data-vm]\").forEach(b=>b.addEventListener(\"click\",()=>{const nv=b.dataset.vm;if(nv!==\"3d\"&&nv!==\"pad\"&&nv!==\"2d\")return;vm=nv;try{localStorage.setItem(VM_KEY,vm);}catch{}syncVm();syncVmCapsule();window.__khmerLabelsCtx?.()?.Ie?.();}));window.addEventListener(\"resize\",placeVmCapsule);const guideModal=document.createElement(\"div\");guideModal.id=\"kc-guide-modal\";guideModal.hidden=true;guideModal.setAttribute(\"role\",\"dialog\");guideModal.setAttribute(\"aria-modal\",\"true\");guideModal.innerHTML='<div class=\"kc-g-shell\"><div class=\"kc-g-head\"><h3 id=\"kc-g-title\">\\u{1F4D6} Ouk Chaktrang Guide</h3><button type=\"button\" id=\"kc-g-close\" class=\"kc-btn\">\\u2715 Close</button></div><div class=\"kc-g-tabs\" role=\"tablist\"><button type=\"button\" class=\"kc-g-tab\" data-gtab=\"pieces\" aria-selected=\"true\">Pieces</button><button type=\"button\" class=\"kc-g-tab\" data-gtab=\"rules\" aria-selected=\"false\">Rules &amp; Skills</button><button type=\"button\" class=\"kc-g-tab\" data-gtab=\"ranks\" aria-selected=\"false\">8 Player Levels</button><button type=\"button\" class=\"kc-g-tab\" data-gtab=\"tools\" aria-selected=\"false\">Modes &amp; Studio</button></div><div id=\"kc-g-body\" class=\"kc-g-body\"></div></div>';document.body.appendChild(guideModal);let guideTab=\"pieces\";const PIECE_GUIDE=[{key:\"King\",km:\"\\u179F\\u17D2\\u178A\\u17C1\\u1785\",en:\"King (Sdach)\",val:\"Royal\",enDesc:\"1 step any direction. First move: may leap like a Knight (2 files + 1 forward) to an empty square unless checked or aligned with an enemy Rook.\",kmDesc:\"\\u178A\\u17BE\\u179A 1 \\u1780\\u17D2\\u179A\\u17A1\\u17B6\\u1782\\u17D2\\u179A\\u1794\\u17CB\\u1791\\u17B7\\u179F\\u17D4 \\u178A\\u17BE\\u179A\\u178A\\u17C6\\u1794\\u17BC\\u1784\\u17A2\\u17B6\\u1785\\u179B\\u17C4\\u178F\\u178A\\u17BC\\u1785\\u179F\\u17C1\\u17C7\\u1791\\u17C5\\u1780\\u17D2\\u179A\\u17A1\\u17B6\\u1791\\u1791\\u17C1\\u17D4\"},{key:\"Rook\",km:\"\\u1791\\u17BC\\u1780\",en:\"Rook (Tuuk)\",val:\"550 pts (#1)\",enDesc:\"Slides up to 7 squares vertically or horizontally. Strongest piece! Aligning on enemy King permanently cancels King leap.\",kmDesc:\"\\u178A\\u17BE\\u179A\\u178F\\u17D2\\u179A\\u1784\\u17CB\\u1787\\u17BD\\u179A\\u1788\\u179A \\u17AC\\u1795\\u17D2\\u178A\\u17C1\\u1780\\u1794\\u17B6\\u1793\\u178A\\u179B\\u17CB 7 \\u1780\\u17D2\\u179A\\u17A1\\u17B6\\u17D4 \\u1787\\u17B6\\u1780\\u17BC\\u1793\\u1781\\u17D2\\u179B\\u17B6\\u17C6\\u1784\\u1794\\u17C6\\u1795\\u17BB\\u178F\\u17D4\"},{key:\"Knight\",km:\"\\u179F\\u17C1\\u17C7\",en:\"Knight (Seh)\",val:\"380 pts (#2)\",enDesc:\"L-shape jump (2\\u00D71) over pieces. 2nd strongest weapon in Khmer Chess \\u2014 never trade for a defended Queen/Bishop/Pawn!\",kmDesc:\"\\u179B\\u17C4\\u178F\\u179A\\u17B6\\u1784\\u17A2\\u1780\\u17D2\\u179F\\u179A L (2\\u00D71) \\u179A\\u17C6\\u179B\\u1784\\u1780\\u17BC\\u1793\\u1794\\u17B6\\u1793\\u17D4 \\u1787\\u17B6\\u1780\\u17BC\\u1793\\u1781\\u17D2\\u179B\\u17B6\\u17C6\\u1784\\u1791\\u17B8 2!\"},{key:\"Bishop\",km:\"\\u1782\\u17C4\\u179B\",en:\"Bishop (Koul)\",val:\"240 pts\",enDesc:\"Moves & kills 1 square diagonally (4 ways) OR 1 square straight forward (5 directions total).\",kmDesc:\"\\u178A\\u17BE\\u179A \\u1793\\u17B7\\u1784\\u179F\\u17CA\\u17B8 1 \\u1780\\u17D2\\u179A\\u17A1\\u17B6\\u1794\\u1789\\u17D2\\u1786\\u17C0\\u1784 4 \\u1791\\u17B7\\u179F \\u17AC\\u178F\\u17D2\\u179A\\u1784\\u17CB\\u1791\\u17C5\\u1798\\u17BB\\u1781 1 \\u1780\\u17D2\\u179A\\u17A1\\u17B6\\u17D4\"},{key:\"Queen\",km:\"\\u1793\\u17B6\\u1784\",en:\"Queen (Neang)\",val:\"190 pts\",enDesc:\"Moves & kills 1 square diagonally. First move: may leap 2 squares straight forward to an empty square.\",kmDesc:\"\\u178A\\u17BE\\u179A \\u1793\\u17B7\\u1784\\u179F\\u17CA\\u17B8 1 \\u1780\\u17D2\\u179A\\u17A1\\u17B6\\u1794\\u1789\\u17D2\\u1786\\u17C0\\u1784 4 \\u1791\\u17B7\\u179F\\u17D4 \\u178A\\u17BE\\u179A\\u178A\\u17C6\\u1794\\u17BC\\u1784\\u17A2\\u17B6\\u1785\\u179B\\u17C4\\u178F\\u1791\\u17C5\\u1798\\u17BB\\u1781 2 \\u1780\\u17D2\\u179A\\u17A1\\u17B6\\u17D4\"},{key:\"Pawn\",km:\"\\u178F\\u17D2\\u179A\\u17B8\",en:\"Pawn (Trey)\",val:\"100 pts\",enDesc:\"Steps 1 forward, kills 1 diagonally forward. Starts on rank 3/6 and flips upside-down on reaching rank 6 (Honey) / rank 3 (Rosewood).\",kmDesc:\"\\u178A\\u17BE\\u179A\\u1791\\u17C5\\u1798\\u17BB\\u1781 1 \\u1780\\u17D2\\u179A\\u17A1\\u17B6 \\u179F\\u17CA\\u17B8\\u1794\\u1789\\u17D2\\u1786\\u17C0\\u1784\\u1791\\u17C5\\u1798\\u17BB\\u1781\\u17D4 \\u178A\\u179B\\u17CB\\u1787\\u17BD\\u179A 6/3 \\u1793\\u17B9\\u1784\\u1794\\u1780\\u17CB\\u1787\\u17B6\\u178F\\u17D2\\u179A\\u17B8\\u1794\\u1780\\u17CB\\u17D4\"},{key:\"FlippedPawn\",km:\"\\u178F\\u17D2\\u179A\\u17B8\\u1794\\u1780\\u17CB\",en:\"Flipped Pawn\",val:\"190 pts\",enDesc:\"Promoted upside-down Pawn \\u2014 moves & kills 1 square diagonally in all 4 directions (same as Queen).\",kmDesc:\"\\u178F\\u17D2\\u179A\\u17B8\\u1795\\u17D2\\u1780\\u17B6\\u1794\\u17CB\\u17A1\\u17BE\\u1784 \\u2014 \\u178A\\u17BE\\u179A \\u1793\\u17B7\\u1784\\u179F\\u17CA\\u17B8\\u1794\\u1789\\u17D2\\u1786\\u17C0\\u1784 1 \\u1780\\u17D2\\u179A\\u17A1\\u17B6 4 \\u1791\\u17B7\\u179F\\u178A\\u17BC\\u1785\\u1793\\u17B6\\u1784\\u17D4\"}];function renderGuideBody(){const body=document.getElementById(\"kc-g-body\"),km=isKmLang();if(!body)return;const gTitle=document.getElementById(\"kc-g-title\");if(gTitle)gTitle.textContent=km?\"\\u{1F4D6} \\u1780\\u17B6\\u179A\\u178E\\u17C2\\u1793\\u17B6\\u17C6\\u17A2\\u17BB\\u1780\\u1785\\u178F\\u17D2\\u179A\\u1784\\u17D2\\u1782 (Ouk Chaktrang)\":\"\\u{1F4D6} Ouk Chaktrang Rules, Ranks & Guide\";guideModal.querySelectorAll(\".kc-g-tab\").forEach(t=>{t.setAttribute(\"aria-selected\",String(t.dataset.gtab===guideTab));const m={pieces:km?\"\\u1780\\u17BC\\u1793\\u17A2\\u17BB\\u1780\":\"Pieces\",rules:km?\"\\u1785\\u17D2\\u1794\\u17B6\\u1794\\u17CB\":\"Rules & Skills\",ranks:km?\"\\u1780\\u1798\\u17D2\\u179A\\u17B7\\u178F 8\":\"8 Player Levels\",tools:km?\"\\u17A7\\u1794\\u1780\\u179A\\u178E\\u17CD\":\"Modes & Studio\"};t.textContent=m[t.dataset.gtab]||t.dataset.gtab;});if(guideTab===\"pieces\"){body.innerHTML='<p class=\"kc-small\"><strong>True Khmer Piece Values:</strong> Rook (\\u1791\\u17BC\\u1780 550) &gt; Knight (\\u179F\\u17C1\\u17C7 380) &gt; Bishop (\\u1782\\u17C4\\u179B 240) &gt; Queen (\\u1793\\u17B6\\u1784 190) = Flipped Pawn (\\u178F\\u17D2\\u179A\\u17B8\\u1794\\u1780\\u17CB 190) &gt; Pawn (\\u178F\\u17D2\\u179A\\u17B8 100)</p><div class=\"kc-g-grid\">'+PIECE_GUIDE.map(p=>{const hi=flatSprites?.Honey?.[p.key],ri=flatSprites?.Rosewood?.[p.key];const imgs=(hi&&ri)?'<div class=\"kc-g-pimgs\"><span class=\"kc-g-pimg h\"><img src=\"'+hi+'\" alt=\"\"></span><span class=\"kc-g-pimg r\"><img src=\"'+ri+'\" alt=\"\"></span></div>':'';return '<div class=\"kc-g-card\"><div class=\"kc-g-phead\">'+imgs+'<div><div style=\"font-weight:800\">'+p.km+' \\u00B7 '+p.en+'</div><span class=\"kc-g-val\">'+p.val+'</span></div></div><div style=\"font-size:12px\">'+(km?p.kmDesc:p.enDesc)+'</div></div>';}).join(\"\")+'</div>';}else if(guideTab===\"rules\"){body.innerHTML='<div class=\"kc-g-card\"><strong>1. Starting Setup &amp; Turn</strong><div>Honey moves first (Ranks 1 &amp; 3). Rosewood plays second (Ranks 8 &amp; 6). Each King starts to the right of its Queen from its own side.</div></div><div class=\"kc-g-card\"><strong>2. Special First-Move Leaps &amp; Pawn Flip</strong><div>\\u2022 <b>King (\\u179F\\u17D2\\u178A\\u17C1\\u1785):</b> First move horse-leap (2 files + 1 forward onto empty square). Permanently lost if an enemy Rook aligns on your King\\x27s row or column.<br>\\u2022 <b>Queen (\\u1793\\u17B6\\u1784):</b> First move 2-square straight forward leap onto empty square.<br>\\u2022 <b>Pawn (\\u178F\\u17D2\\u179A\\u17B8):</b> Automatically flips upside-down into <b>\\u178F\\u17D2\\u179A\\u17B8\\u1794\\u1780\\u17CB</b> on Rank 6 (Honey) or Rank 3 (Rosewood).</div></div><div class=\"kc-g-card\"><strong>3. Escape Counter (Board &amp; Piece Honor Draw Limits)</strong><table class=\"kc-g-tbl\"><tr><th>Remaining Mating Force</th><th>Max Escape Moves</th></tr><tr><td>2 Rooks (\\u1791\\u17BC\\u1780 2)</td><td><b>8 moves</b></td></tr><tr><td>1 Rook (\\u1791\\u17BC\\u1780 1)</td><td><b>16 moves</b></td></tr><tr><td>2 Bishops (\\u1782\\u17C4\\u179B 2)</td><td><b>22 moves</b></td></tr><tr><td>2 Knights (\\u179F\\u17C1\\u17C7 2)</td><td><b>32 moves</b></td></tr><tr><td>1 Bishop (\\u1782\\u17C4\\u179B 1)</td><td><b>44 moves</b></td></tr><tr><td>1 Knight / 1 Queen / Board Honor</td><td><b>64 moves</b></td></tr></table></div>';}else if(guideTab===\"ranks\"){const curLv=calcRankLv(rankState.wins);body.innerHTML='<div class=\"kc-g-card\">'+buildRankHtml(km)+'<div class=\"kc-row\"><button type=\"button\" id=\"kc-g-toggle-adap\" class=\"kc-btn '+(rankState.adaptive?\"green\":\"primary\")+'\">'+(rankState.adaptive?\"\\u{1F3AF} Adaptive AI: ON (Auto-Matches Your Level)\":\"\\u{1F3AF} Enable Adaptive AI (Match My Level)\")+'</button></div></div><table class=\"kc-g-tbl\"><thead><tr><th>Lv</th><th>Khmer &amp; English Rank</th><th>AI Skill</th><th>Mistake</th><th>Unlock</th></tr></thead><tbody>'+RANKS.map(r=>'<tr class=\"'+(r.lv===curLv?\"cur-lv\":\"\")+'\"><td><b>Lv '+r.lv+'</b></td><td>'+r.km+' \\u00B7 '+r.en+'</td><td>'+r.smart+'%</td><td>'+r.mistake+'%</td><td>'+(r.minWins===0?\"Start\":r.minWins+\" wins\")+'</td></tr>').join(\"\")+'</tbody></table>';document.getElementById(\"kc-g-toggle-adap\")?.addEventListener(\"click\",()=>{rankState.adaptive=!rankState.adaptive;saveRank();const ctx=window.__khmerLabelsCtx&&window.__khmerLabelsCtx();if(rankState.adaptive&&ctx)applyAdaptiveProfile(ctx,true);refreshRankUi();renderGuideBody();});}else{body.innerHTML='<div class=\"kc-g-card\"><strong>Board Capsule Switch: [ 3D | 3D+2D | 2D ]</strong><div>\\u2022 <b>3D:</b> Interactive 3D board (drag to orbit, scroll/pinch to zoom, tap to move).<br>\\u2022 <b>3D+2D Split:</b> PC defaults to Horizontal (Left/Right dock + drag divider); Mobile defaults to Vertical (Top/Bottom). Tap or use <b>Arrow/WASD + Enter/Space</b> on 2D to control 3D!<br>\\u2022 <b>2D:</b> Full flattened 3D-model 2D board. Press <b>L</b> for Khmer/English labels, <b>V</b> to switch views.</div></div><div class=\"kc-g-card\"><strong>AI Profiles, AI vs AI &amp; Creator Studio</strong><div>\\u2022 <b>AI vs AI (\\u{1F916}):</b> Click <b>\\u{1F916} AI vs AI</b> in the bottom footer to pick Honey AI vs Rosewood AI right inline and press <b>\\u25B6 Start / \\u23F9 Stop</b>.<br>\\u2022 <b>Custom AI &amp; Prompts:</b> Settings (\\u2699) \\u2192 <b>\\u{1F916} AI Profiles</b> tab (always visible: create named AIs, write Custom Rules &amp; Prompts, Export/Import JSON).<br>\\u2022 <b>Customize Pieces &amp; Creator Studio:</b> Settings (\\u2699) \\u2192 <b>\\u{1F3AC} Creator Studio</b> (custom 3\\u00D73 piece steps/kills, multi-profiles, Board Editor, Video Recorder, Full Creator Pack Export/Import).</div></div>';}}document.getElementById(\"stage-guide\")?.addEventListener(\"click\",()=>{guideModal.hidden=false;renderGuideBody();});document.getElementById(\"kc-g-close\")?.addEventListener(\"click\",()=>{guideModal.hidden=true;});guideModal.addEventListener(\"click\",e=>{if(e.target===guideModal)guideModal.hidden=true;});guideModal.querySelectorAll(\".kc-g-tab\").forEach(t=>t.addEventListener(\"click\",()=>{guideTab=t.dataset.gtab;renderGuideBody();}));document.addEventListener(\"keydown\",e=>{if(e.key===\"Escape\"&&!guideModal.hidden)guideModal.hidden=true;else if(e.key===\"?\"&&!/^(INPUT|TEXTAREA|SELECT)$/.test((e.target?.tagName||\"\").toUpperCase())){guideModal.hidden=!guideModal.hidden;if(!guideModal.hidden)renderGuideBody();}});function initCleanTabsAndRank(ctx){const gamePane=document.querySelector('[data-set-pane=\"game\"]');const setBody=gamePane?.parentElement;const setTabs=document.querySelector('.set-tabs, [role=\"tablist\"]:has([data-set-tab=\"game\"])');if(gamePane&&!document.getElementById(\"kc-rank-card\")){const rc=document.createElement(\"div\");rc.id=\"kc-rank-card\";rc.className=\"set-group kc-box\";rc.innerHTML='<div class=\"kc-row\" style=\"justify-content:space-between\"><h4>\\u{1F3C6} Player Level &amp; Adaptive AI (8 Ranks)</h4><button type=\"button\" id=\"kc-rank-guide-btn\" class=\"kc-btn\" style=\"padding:3px 8px;font-size:11px\">? Rank Table</button></div><div id=\"kc-rank-summary\"></div><div class=\"kc-row\"><button type=\"button\" id=\"kc-rank-adaptive-btn\" class=\"kc-btn\"></button><select id=\"kc-rank-practice\" class=\"kc-sel\" style=\"width:auto;min-width:150px\" aria-label=\"Practice rank level\"><option value=\"0\">Auto (My Earned Rank)</option>'+RANKS.map(r=>'<option value=\"'+r.lv+'\">Practice Lv '+r.lv+' \\u00B7 '+r.en+' ('+r.smart+'%)</option>').join(\"\")+'</select><button type=\"button\" id=\"kc-rank-reset\" class=\"kc-btn\" style=\"font-size:10.5px\">Reset Stats</button></div>';gamePane.prepend(rc);document.getElementById(\"kc-rank-adaptive-btn\")?.addEventListener(\"click\",()=>{rankState.adaptive=!rankState.adaptive;saveRank();if(rankState.adaptive)applyAdaptiveProfile(ctx,true);else{localOppSide=null;toast(\"Adaptive AI off (manual level active)\",\"ok\",2200);}refreshRankUi();});document.getElementById(\"kc-rank-practice\")?.addEventListener(\"change\",e=>{rankState.practiceLv=Number(e.target.value||0);rankState.adaptive=true;saveRank();applyAdaptiveProfile(ctx,true);refreshRankUi();});document.getElementById(\"kc-rank-guide-btn\")?.addEventListener(\"click\",()=>{const sm=document.getElementById(\"settings-modal\");if(sm)sm.hidden=true;guideTab=\"ranks\";guideModal.hidden=false;renderGuideBody();});document.getElementById(\"kc-rank-reset\")?.addEventListener(\"click\",()=>{rankState={lv:1,wins:0,draws:0,losses:0,streak:0,adaptive:rankState.adaptive,practiceLv:0};saveRank();refreshRankUi();toast(\"Player stats reset to Lv 1\",\"ok\",2200);});document.querySelectorAll(\"button[data-sim-level]\").forEach(b=>b.addEventListener(\"click\",()=>{if(b.dataset.simLevel!==\"custom\"){rankState.adaptive=false;localOppSide=null;saveRank();refreshRankUi();}}));refreshRankUi();if(rankState.adaptive)applyAdaptiveProfile(ctx,false);}if(setTabs&&setBody&&!document.querySelector('[data-set-tab=\"aiprofiles\"]')){const gameTab=setTabs.querySelector('[data-set-tab=\"game\"]');const aiTab=document.createElement(\"button\");aiTab.type=\"button\";aiTab.className=gameTab?.className||\"set-tab\";aiTab.setAttribute(\"role\",\"tab\");aiTab.dataset.setTab=\"aiprofiles\";aiTab.setAttribute(\"aria-selected\",\"false\");aiTab.textContent=\"\\u{1F916} AI Profiles\";if(gameTab)gameTab.insertAdjacentElement(\"afterend\",aiTab);else setTabs.appendChild(aiTab);const aiPane=document.createElement(\"div\");aiPane.className=\"set-pane\";aiPane.dataset.setPane=\"aiprofiles\";aiPane.hidden=true;const caiBox=document.getElementById(\"custom-ai-box\"),avaCard=document.getElementById(\"kc-ava-card\");if(caiBox){caiBox.hidden=false;aiPane.appendChild(caiBox);}if(avaCard){aiPane.appendChild(avaCard);}const openBtn=document.getElementById(\"kc-open-cai\");if(openBtn)openBtn.style.display=\"none\";setBody.appendChild(aiPane);const showSetTab=tabName=>{setTabs.querySelectorAll(\"[data-set-tab]\").forEach(t=>t.setAttribute(\"aria-selected\",String(t.dataset.setTab===tabName)));setBody.querySelectorAll(\"[data-set-pane]\").forEach(p=>{p.hidden=p.dataset.setPane!==tabName;});if(tabName===\"aiprofiles\"){const cb=document.getElementById(\"custom-ai-box\");if(cb)cb.hidden=false;populateAvaSelects(ctx);}};aiTab.addEventListener(\"click\",()=>showSetTab(\"aiprofiles\"));setTabs.querySelectorAll('[data-set-tab]:not([data-set-tab=\"aiprofiles\"])').forEach(t=>t.addEventListener(\"click\",()=>{aiTab.setAttribute(\"aria-selected\",\"false\");aiPane.hidden=true;}));document.querySelector('button[data-sim-level=\"custom\"]')?.addEventListener(\"click\",()=>setTimeout(()=>showSetTab(\"aiprofiles\"),0));window.__kcOpenAiProfilesTab=()=>{const sm=document.getElementById(\"settings-modal\");if(sm)sm.hidden=false;showSetTab(\"aiprofiles\");};}}const THEME_KEY=\"khmer-chess-2d-theme-v1\";const BOARD_THEMES=[{id:\"mono-light\",name:\"Mono\",full:\"Light Monochrome\",l:\"#f5f3ee\",d:\"#e6e2d8\",g:\"#8c8578\",b:\"#9e9586\",c:\"#6b6357\",ga:0.28},{id:\"pure-paper\",name:\"Paper\",full:\"Pure Paper\",l:\"#fafafa\",d:\"#ebebeb\",g:\"#9ca3af\",b:\"#94a3b8\",c:\"#64748b\",ga:0.32},{id:\"parchment\",name:\"Cream\",full:\"Warm Parchment\",l:\"#f7f0e2\",d:\"#eadec6\",g:\"#a69271\",b:\"#b09a76\",c:\"#6d583c\",ga:0.28},{id:\"sandstone\",name:\"Sand\",full:\"Angkor Sandstone\",l:\"#efe6d8\",d:\"#d9cab3\",g:\"#8d7a62\",b:\"#8d7a62\",c:\"#5b4b38\",ga:0.28},{id:\"teak-wood\",name:\"Teak\",full:\"Classic Teak Wood\",l:\"#eedec0\",d:\"#bc8e58\",g:\"#5a3c24\",b:\"#5a3c24\",c:\"#2b1e16\",ga:0.20},{id:\"bamboo\",name:\"Bamboo\",full:\"Bamboo Mist\",l:\"#eef2e6\",d:\"#d4dec4\",g:\"#6c7f57\",b:\"#6c7f57\",c:\"#455336\",ga:0.28},{id:\"slate\",name:\"Slate\",full:\"Mekong Slate\",l:\"#edf1f5\",d:\"#d1dbe6\",g:\"#64748b\",b:\"#64748b\",c:\"#3f4d5e\",ga:0.28},{id:\"lotus\",name:\"Lotus\",full:\"Lotus Blush\",l:\"#f7efef\",d:\"#e6d5d6\",g:\"#9c797c\",b:\"#9c797c\",c:\"#664a4d\",ga:0.26},{id:\"royal-gold\",name:\"Gold\",full:\"Royal Gold\",l:\"#f7f1de\",d:\"#dfc992\",g:\"#8c6a24\",b:\"#8c6a24\",c:\"#5c4312\",ga:0.25},{id:\"charcoal\",name:\"Dark\",full:\"Dark Charcoal\",l:\"#4e4b46\",d:\"#35322e\",g:\"#9e978b\",b:\"#23201d\",c:\"#d8d0c2\",ga:0.25}];let curTheme={id:\"mono-light\",l:\"#f5f3ee\",d:\"#e6e2d8\",g:\"#8c8578\",b:\"#9e9586\",c:\"#6b6357\",gridOn:true};try{const s=JSON.parse(localStorage.getItem(THEME_KEY)||\"null\");if(s&&typeof s===\"object\"&&s.l&&s.d)curTheme={...curTheme,...s};}catch{}function hexToRgba(hex,a){const m=String(hex||\"\").replace(\"#\",\"\");if(m.length!==6)return \"rgba(120,112,98,\"+a+\")\";const n=parseInt(m,16);return \"rgba(\"+((n>>16)&255)+\",\"+((n>>8)&255)+\",\"+(n&255)+\",\"+a+\")\";}function autoCoordColor(hex){const m=String(hex||\"\").replace(\"#\",\"\");if(m.length!==6)return \"#6b6357\";const n=parseInt(m,16),lum=(0.299*((n>>16)&255)+0.587*((n>>8)&255)+0.114*(n&255));return lum<115?\"#d8d0c2\":\"#5e5549\";}function saveTheme(){try{localStorage.setItem(THEME_KEY,JSON.stringify(curTheme));}catch{}}function applyBoardTheme(){const r=document.documentElement.style;r.setProperty(\"--kc-sq-light\",curTheme.l);r.setProperty(\"--kc-sq-dark\",curTheme.d);r.setProperty(\"--kc-sq-border\",curTheme.b);r.setProperty(\"--kc-sq-crd\",curTheme.c||autoCoordColor(curTheme.l));r.setProperty(\"--kc-sq-grid\",curTheme.gridOn===false?\"transparent\":hexToRgba(curTheme.g,curTheme.ga||0.28));document.querySelectorAll(\".kc-th-sw\").forEach(el=>el.setAttribute(\"aria-pressed\",String(el.dataset.thId===curTheme.id)));document.querySelectorAll(\".kc-th-l\").forEach(el=>{if(el.value!==curTheme.l)el.value=curTheme.l;});document.querySelectorAll(\".kc-th-d\").forEach(el=>{if(el.value!==curTheme.d)el.value=curTheme.d;});document.querySelectorAll(\".kc-th-g\").forEach(el=>{if(el.value!==curTheme.g)el.value=curTheme.g;});document.querySelectorAll(\".kc-th-b\").forEach(el=>{if(el.value!==curTheme.b)el.value=curTheme.b;});document.querySelectorAll(\".kc-th-gon\").forEach(el=>{el.checked=curTheme.gridOn!==false;});}function buildThemePickerHtml(){return '<div class=\"kc-row\" style=\"justify-content:space-between\"><strong style=\"font-size:11.5px\">\\u{1F3A8} 2D Board Themes (10 Presets)</strong><button type=\"button\" class=\"kc-btn kc-th-reset\" style=\"padding:2px 7px;font-size:10px\">Reset Mono</button></div><div class=\"kc-th-grid\">'+BOARD_THEMES.map(t=>'<button type=\"button\" class=\"kc-th-sw\" data-th-id=\"'+t.id+'\" aria-pressed=\"'+String(curTheme.id===t.id)+'\" title=\"'+t.full+'\"><span class=\"kc-th-mini\" style=\"border-color:'+t.b+'\"><i style=\"background:'+t.l+'\"></i><i style=\"background:'+t.d+'\"></i><i style=\"background:'+t.d+'\"></i><i style=\"background:'+t.l+'\"></i></span><span>'+t.name+'</span></button>').join(\"\")+'</div><div class=\"kc-th-custom\"><label class=\"kc-th-clr\"><span>Light</span><input type=\"color\" class=\"kc-th-l\" value=\"'+curTheme.l+'\"></label><label class=\"kc-th-clr\"><span>Dark</span><input type=\"color\" class=\"kc-th-d\" value=\"'+curTheme.d+'\"></label><label class=\"kc-th-clr\"><span>Grid</span><input type=\"color\" class=\"kc-th-g\" value=\"'+curTheme.g+'\"></label><label class=\"kc-th-clr\"><span>Frame</span><input type=\"color\" class=\"kc-th-b\" value=\"'+curTheme.b+'\"></label></div><label class=\"kc-row\" style=\"font-size:11px;color:#4a3525;cursor:pointer\"><input type=\"checkbox\" class=\"kc-th-gon\" '+(curTheme.gridOn!==false?\"checked\":\"\")+'><span>Show subtle grid lines</span></label>';}function wireThemeContainer(el){if(!el)return;el.querySelectorAll(\".kc-th-sw\").forEach(b=>b.addEventListener(\"click\",()=>{const t=BOARD_THEMES.find(x=>x.id===b.dataset.thId);if(!t)return;curTheme={id:t.id,l:t.l,d:t.d,g:t.g,b:t.b,c:t.c,ga:t.ga,gridOn:curTheme.gridOn!==false};saveTheme();applyBoardTheme();}));const onCustom=()=>{const l=el.querySelector(\".kc-th-l\")?.value||curTheme.l;const d=el.querySelector(\".kc-th-d\")?.value||curTheme.d;const g=el.querySelector(\".kc-th-g\")?.value||curTheme.g;const b=el.querySelector(\".kc-th-b\")?.value||curTheme.b;const gon=el.querySelector(\".kc-th-gon\")?.checked!==false;curTheme={id:\"custom\",l,d,g,b,c:autoCoordColor(l),ga:0.35,gridOn:gon};saveTheme();applyBoardTheme();};el.querySelectorAll(\".kc-th-l,.kc-th-d,.kc-th-g,.kc-th-b,.kc-th-gon\").forEach(inp=>inp.addEventListener(\"input\",onCustom));el.querySelector(\".kc-th-reset\")?.addEventListener(\"click\",()=>{const t=BOARD_THEMES[0];curTheme={id:t.id,l:t.l,d:t.d,g:t.g,b:t.b,c:t.c,ga:t.ga,gridOn:true};saveTheme();applyBoardTheme();});}function initBoardThemes(){const ctrls=document.getElementById(\"kc-pad-ctrls\");if(ctrls&&!document.getElementById(\"kc-theme-btn\")){const tb=document.createElement(\"button\");tb.type=\"button\";tb.id=\"kc-theme-btn\";tb.className=\"kc-pad-btn\";tb.textContent=\"\\u{1F3A8}\";tb.title=\"2D Board Theme & Custom Colors\";tb.setAttribute(\"aria-label\",\"2D Board Theme\");ctrls.prepend(tb);const pop=document.createElement(\"div\");pop.id=\"kc-theme-pop\";pop.hidden=true;pop.innerHTML=buildThemePickerHtml();wrap2d.appendChild(pop);wireThemeContainer(pop);tb.addEventListener(\"click\",e=>{e.stopPropagation();pop.hidden=!pop.hidden;});document.addEventListener(\"click\",e=>{if(!pop.hidden&&!pop.contains(e.target)&&e.target!==tb)pop.hidden=true;});}const dispPane=document.querySelector('[data-set-pane=\"display\"]');if(dispPane&&!document.getElementById(\"kc-set-theme-box\")){const box=document.createElement(\"div\");box.id=\"kc-set-theme-box\";box.className=\"set-group kc-box\";box.innerHTML=buildThemePickerHtml();dispPane.appendChild(box);wireThemeContainer(box);}applyBoardTheme();}window.__khmerPickLocalGuest=()=>{const ctx=window.__khmerLabelsCtx&&window.__khmerLabelsCtx();if(!ctx||!ctx.K||!ctx.getState)return null;const st=ctx.getState(),side=st.ue,rules=st.Ae===\"custom\"?ctx.nn:ctx.to;const legal=ctx.Zd(ctx.K,side,st.Ae,rules);if(!legal.length)return null;let smart=55,aggr=50,mistake=14,lbl=\"Intermediate\";if(st.et===\"custom\"){const cur=ctx.oe();if(cur){smart=Number(cur.smart??60);aggr=Number(cur.aggr??50);mistake=Number(cur.mistake??12);lbl=cur.name||\"Custom AI\";}}else if(st.et===\"beginner\"){smart=26;aggr=40;mistake=32;lbl=\"Beginner\";}else if(st.et===\"professional\"){smart=95;aggr=62;mistake=0;lbl=\"Pro\";}else{smart=60;aggr=50;mistake=12;lbl=\"Intermediate\";}const lvl=smart<40?\"beginner\":smart<76?\"intermediate\":\"professional\";const sty=st.et===\"custom\"?(aggr<35?\"defend\":aggr>65?\"attack\":\"balance\"):(st.it||\"balance\");if(mistake>0&&Math.random()*100<mistake&&legal.length>1){const info=ctx.ag(ctx.K,side,st.Ae,lvl,sty,legal);const cands=(info?.top_candidates||[]).slice(0,3);if(cands.length>1){const pick=cands[Math.min(cands.length-1,1+Math.floor(Math.random()*(cands.length-1)))];const uci=typeof pick===\"string\"?pick.split(\":\")[0]:pick?.move;const found=legal.find(m=>(ctx.Li(m.fromCol,m.fromRow)+ctx.Li(m.toCol,m.toRow))===uci);if(found)return {mv:found,lbl};}}const mv=ctx.HE(ctx.K,side,st.Ae,ctx.nn,sty,lvl);return mv?{mv,lbl}:null;};const CN_NAMES={KH:\"Cambodia\",US:\"USA\",FR:\"France\",TH:\"Thailand\",VN:\"Vietnam\",SG:\"Singapore\",AU:\"Australia\",GB:\"UK\",CA:\"Canada\",DE:\"Germany\",JP:\"Japan\",KR:\"South Korea\",CN:\"China\",MY:\"Malaysia\",ID:\"Indonesia\",PH:\"Philippines\",LA:\"Laos\",IN:\"India\",NZ:\"New Zealand\",NL:\"Netherlands\",SE:\"Sweden\",CH:\"Switzerland\",TW:\"Taiwan\",HK:\"Hong Kong\",XX:\"Global\"};function ccToFlag(cc){const c=String(cc||\"\").toUpperCase();if(!/^[A-Z]{2}$/.test(c)||c===\"XX\")return \"\\u{1F30D}\";return String.fromCodePoint(0x1F1E6+c.charCodeAt(0)-65,0x1F1E6+c.charCodeAt(1)-65);}function fmtNum(n){const x=Number(n||0);return x>=1e6?(x/1e6).toFixed(1)+\"M\":x>=1e4?(x/1e3).toFixed(1)+\"k\":x.toLocaleString();}let visitData=null;function initVisitCounter(){if(document.getElementById(\"kc-visits-pill\"))return;const pill=document.createElement(\"button\");pill.type=\"button\";pill.id=\"kc-visits-pill\";pill.title=\"Live Visitors by Country (Cloudflare + D1)\";pill.innerHTML='\\u{1F30D} <span id=\"kc-visits-num\">\\u2026</span>';const pop=document.createElement(\"div\");pop.id=\"kc-visits-pop\";pop.hidden=true;stage.appendChild(pill);stage.appendChild(pop);const renderVisits=d=>{if(!d||!d.ok)return;visitData=d;const num=document.getElementById(\"kc-visits-num\");if(num)num.textContent=fmtNum(d.total);const list=Array.isArray(d.countries)?d.countries:[];pop.innerHTML='<div class=\"kc-row\" style=\"justify-content:space-between\"><strong style=\"font-size:12px\">\\u{1F30D} Live Visitors by Country</strong><button type=\"button\" id=\"kc-v-close\" class=\"kc-btn\" style=\"padding:2px 7px;font-size:10.5px\">\\u2715</button></div><div class=\"kc-v-stats\"><div class=\"kc-v-stat\"><b>'+fmtNum(d.total)+'</b><span>Total Visits</span></div><div class=\"kc-v-stat\"><b>'+fmtNum(d.today)+'</b><span>Today</span></div><div class=\"kc-v-stat\"><b>'+list.length+'</b><span>Countries</span></div></div><div class=\"kc-v-flags\">'+(list.length?list.slice(0,16).map(r=>'<div class=\"kc-v-flag\"><span class=\"fl\"><span>'+ccToFlag(r.country)+'</span><span>'+(CN_NAMES[r.country]||r.country)+'</span></span><b>'+fmtNum(r.visits)+'</b></div>').join(\"\"):'<p class=\"kc-small\" style=\"grid-column:1/-1\">Counting first visits\\u2026</p>')+'</div><p class=\"kc-small\">Native Cloudflare Edge + D1 counter (privacy-friendly, zero 3rd-party trackers).</p>';document.getElementById(\"kc-v-close\")?.addEventListener(\"click\",()=>{pop.hidden=true;});};pill.addEventListener(\"click\",e=>{e.stopPropagation();pop.hidden=!pop.hidden;if(!pop.hidden&&!visitData)fetch(\"/api/visits\").then(r=>r.json()).then(renderVisits).catch(()=>{});});document.addEventListener(\"click\",e=>{if(!pop.hidden&&!pop.contains(e.target)&&e.target!==pill)pop.hidden=true;});let counted=false;try{counted=sessionStorage.getItem(\"kc-visit-counted-v1\")===\"1\";}catch{}if(!counted){try{sessionStorage.setItem(\"kc-visit-counted-v1\",\"1\");}catch{}fetch(\"/api/visits/hit\",{method:\"POST\",headers:{\"Content-Type\":\"application/json\"},body:\"{}\"}).then(r=>r.json()).then(renderVisits).catch(()=>{});}else{fetch(\"/api/visits\").then(r=>r.json()).then(renderVisits).catch(()=>{});}}function syncVm(){wrap2d.className=vm===\"2d\"?\"mode-2d\":vm===\"pad\"?\"mode-pad\":\"\";stage.classList.toggle(\"kc-pad-open\",vm===\"pad\");if(vmBadge)vmBadge.textContent=vm===\"3d\"?\"3D\":vm===\"pad\"?\"3D+2D\":\"2D\";if(vmBtn)vmBtn.setAttribute(\"aria-pressed\",vm!==\"3d\"?\"true\":\"false\");layer.hidden=!on||vm===\"2d\";applySplitClasses();syncVmCapsule();render2d(true);}dirBtn?.addEventListener(\"click\",()=>{const nxt=effDir()===\"h\"?\"v\":\"h\";if(isMob())padCfg.mobDir=nxt;else padCfg.pcDir=nxt;savePadCfg();applySplitClasses();});sideBtn?.addEventListener(\"click\",()=>{const nxt=effSide()===\"end\"?\"start\":\"end\";if(isMob())padCfg.mobSide=nxt;else padCfg.pcSide=nxt;savePadCfg();applySplitClasses();});let dragState=null;resizer.addEventListener(\"pointerdown\",e=>{if(vm!==\"pad\"||!workspace)return;e.preventDefault();dragState={dir:effDir(),side:effSide(),rect:workspace.getBoundingClientRect()};resizer.classList.add(\"dragging\");try{resizer.setPointerCapture(e.pointerId);}catch{}});resizer.addEventListener(\"pointermove\",e=>{if(!dragState)return;const r=dragState.rect;if(dragState.dir===\"h\"){const raw=dragState.side===\"end\"?(r.right-e.clientX):(e.clientX-r.left);const minW=window.innerWidth<=760?150:220,maxW=Math.max(minW,Math.round(r.width*0.62));padCfg.w=Math.round(Math.max(minW,Math.min(maxW,raw)));wrap2d.style.setProperty(\"--kc-pad-w\",padCfg.w+\"px\");}else{const raw=dragState.side===\"end\"?(r.bottom-e.clientY):(e.clientY-r.top);const minH=180,maxH=Math.max(minH,Math.round(r.height*0.66));padCfg.h=Math.round(Math.max(minH,Math.min(maxH,raw)));wrap2d.style.setProperty(\"--kc-pad-h\",padCfg.h+\"px\");}});function endDrag(e){if(!dragState)return;dragState=null;resizer.classList.remove(\"dragging\");try{resizer.releasePointerCapture(e.pointerId);}catch{}savePadCfg();window.__khmerLabelsCtx?.()?.Ie?.();}resizer.addEventListener(\"pointerup\",endDrag);resizer.addEventListener(\"pointercancel\",endDrag);window.addEventListener(\"resize\",()=>{if(vm===\"pad\")applySplitClasses();});function clearSave(){hasRestoredGame=false;lastSig=\"\";try{localStorage.removeItem(SAVE_KEY);}catch{}}function saveNow(ctx){try{if(!ctx||!ctx.io||!ctx.getState||ctx.Ut?.mode!==\"simulator\")return;const st=ctx.getState();if(st.Ne)return;if(st.xeLen===0&&!hasRestoredGame)return;const board=ctx.io();if(!board||!Array.isArray(board.pieces)||board.pieces.length<2)return;const lm=st.De?st.De.fromCol+\",\"+st.De.fromRow+\"-\"+st.De.toCol+\",\"+st.De.toRow:\"\";const sig=board.turn+\"|\"+st.xeLen+\"|\"+board.pieces.length+\"|\"+lm+\"|\"+st.Ee+\"|\"+st.et+\"|\"+st.it;if(sig===lastSig)return;lastSig=sig;localStorage.setItem(SAVE_KEY,JSON.stringify({board,aiSide:st.Ee,level:st.et,style:st.it,escape:st.ct,lastMove:st.De,savedAt:Date.now()}));const rb=document.getElementById(\"sim-reset\");if(rb)rb.disabled=false;}catch{}}function tryRestore(){if(restored)return;const ctx=window.__khmerLabelsCtx&&window.__khmerLabelsCtx();if(!ctx||!ctx.K||!ctx.ss||document.body.dataset.ready!==\"true\")return;restored=true;try{const raw=localStorage.getItem(SAVE_KEY);if(!raw)return;const saved=JSON.parse(raw);if(!saved?.board?.pieces||saved.board.pieces.length<2)return;if(saved.savedAt&&Date.now()-saved.savedAt>30*864e5){clearSave();return;}ctx.applyMeta?.(saved);ctx.ss(saved.board);ctx.applyMeta?.(saved);ctx.St?.();ctx.Ie?.();hasRestoredGame=true;const rb=document.getElementById(\"sim-reset\");if(rb)rb.disabled=false;document.querySelectorAll(\"button[data-sim-ai]\").forEach(b=>b.setAttribute(\"aria-pressed\",String(b.dataset.simAi===saved.aiSide)));document.querySelectorAll(\"button[data-sim-level]\").forEach(b=>b.setAttribute(\"aria-pressed\",String(b.dataset.simLevel===saved.level)));document.querySelectorAll(\"button[data-sim-style]\").forEach(b=>b.setAttribute(\"aria-pressed\",String(b.dataset.simStyle===saved.style)));toast(\"Resumed your saved game\",\"ok\",3000);const st=ctx.getState?.();if(st&&st.Ee!==\"off\"&&st.ue===st.Ee)setTimeout(()=>ctx.ki?.(),350);}catch{}}function render2d(force){if(vm===\"3d\")return;const ctx=window.__khmerLabelsCtx&&window.__khmerLabelsCtx();if(!ctx||!ctx.K||!ctx.getState)return;ensureFlatSprites(ctx);const st=ctx.getState(),K=ctx.K,flip=!!st.Mt;const sel=st.T?st.T.col+\",\"+st.T.row:\"\";const legMap=new Map();for(const m of st.be||[])legMap.set(m.col+\",\"+m.row,!!m.capture);const lm=st.De?st.De.fromCol+\",\"+st.De.fromRow+\"-\"+st.De.toCol+\",\"+st.De.toRow:\"\";let sig=vm+\"|\"+flip+\"|\"+sel+\"|\"+lm+\"|\"+curC+\",\"+curR+\"|\"+st.ue+\"|\"+st.he+\"|\"+legMap.size+\"|\"+(on?1:0)+\"|\"+(flatSprites?1:0)+\"|\";for(let r=0;r<8;r++)for(let c=0;c<8;c++){const p=K[r]?.[c];sig+=p?(p.finish[0]+p.form[0]+(p.flipped?1:0)):\".\";}if(!force&&sig===last2dSig)return;last2dSig=sig;const km=isKmLang();const tEl=document.getElementById(\"kc-2d-title\");if(tEl)tEl.textContent=vm===\"pad\"?(km?\"\\u1780\\u17D2\\u178F\\u17B6\\u179A 2D \\u2192 3D\":\"2D Pad \\u2192 3D\"):(km?\"\\u17A2\\u17BB\\u1780\\u1785\\u178F\\u17D2\\u179A\\u1784\\u17D2\\u1782 2D\":\"Ouk Chaktrang 2D\");const inChk=String(st.he||\"\").includes(\"Check\");let idx=0;for(let dr=0;dr<8;dr++){for(let dc=0;dc<8;dc++){const r=flip?dr:7-dr,c=flip?7-dc:dc,el=sqEls[idx++];el.dataset.c=String(c);el.dataset.r=String(r);const p=K[r]?.[c],key=c+\",\"+r;let cls=\"sq2d \"+((r+c)%2===0?\"dark\":\"light\");if(st.De&&((st.De.fromCol===c&&st.De.fromRow===r)||(st.De.toCol===c&&st.De.toRow===r)))cls+=\" last\";if(sel===key)cls+=\" sel\";if(curC===c&&curR===r)cls+=\" cur\";if(legMap.has(key))cls+=legMap.get(key)?\" cap\":\" legal\";if(inChk&&p&&p.form===\"King\"&&p.finish===st.ue)cls+=\" chk\";if(el.className!==cls)el.className=cls;const crd=(dc===0?String(r+1):\"\")+(dr===7?FILES[c]:\"\");let html=crd?'<span class=\"crd\">'+crd+'</span>':\"\";if(p){const pk=p.form===\"Pawn\"&&p.flipped?\"FlippedPawn\":p.form,nm=NAMES[pk]||{km:pk,en:pk},finCls=p.finish===\"Rosewood\"?\"rosewood\":\"honey\";const spUrl=flatSprites?.[p.finish]?.[pk];if(spUrl){html+='<img class=\"p2d-img '+finCls+(on?' lbl-on':'')+'\" src=\"'+spUrl+'\" alt=\"'+nm.en+'\" draggable=\"false\">';if(on)html+='<span class=\"p2d-tag '+finCls+'\">'+nm.km+'</span>';}else{html+='<span class=\"p2d '+finCls+'\"><span class=\"sym\">'+(SYM[pk]||\"\\u25CF\")+'</span><span class=\"km\">'+nm.km+'</span></span>';}}if(el.innerHTML!==html)el.innerHTML=html;}}}function updateLabels(){const ctx=window.__khmerLabelsCtx&&window.__khmerLabelsCtx();if(ctx){if(!restored&&document.body.dataset.ready===\"true\")tryRestore();if(!flatSprites&&!spritesAttempted&&document.body.dataset.ready===\"true\")ensureFlatSprites(ctx);saveNow(ctx);render2d(false);checkLocalOppTurn(ctx);trackRankResult(ctx);}if(!on||vm===\"2d\"){if(!layer.hidden)layer.hidden=true;return;}if(!ctx||!ctx.K||!ctx.camera||ctx.Ut?.mode!==\"simulator\"){layer.hidden=true;return;}layer.hidden=false;const w=ctx.stage.clientWidth,h=ctx.stage.clientHeight;if(!w||!h)return;if(!tmpVec)tmpVec=new ctx.D();const {K,camera,ne,_e,V,Z}=ctx;let idx=0;for(let r=0;r<8;r++){const row=K[r];if(!row)continue;for(let c=0;c<8;c++){const p=row[c];if(!p||!p.mesh)continue;const wx=_e+(p.mesh.position.x+(p.shadowOx||0))*ne,wz=Z+(p.mesh.position.z+(p.shadowOz||0))*ne,topOff=p.flipped?(p.height||0.03)*0.18:(p.height||0.05)*1.12,wy=V+(p.mesh.position.y+topOff)*ne;tmpVec.set(wx,wy,wz).project(camera);if(tmpVec.z<-1||tmpVec.z>1)continue;const sx=(tmpVec.x*0.5+0.5)*w,sy=(-tmpVec.y*0.5+0.5)*h;if(sx<-40||sx>w+40||sy<-20||sy>h+20)continue;let el=pool[idx];if(!el){el=document.createElement(\"span\");el.className=\"piece-lbl\";layer.appendChild(el);pool.push(el);}const key=p.form===\"Pawn\"&&p.flipped?\"FlippedPawn\":p.form,nm=NAMES[key]||{km:key,en:key},cls=\"piece-lbl \"+(p.finish===\"Rosewood\"?\"rosewood\":\"honey\");if(el.className!==cls)el.className=cls;if(el.dataset.k!==key){el.dataset.k=key;el.innerHTML=nm.km+' <span class=\"en\">\\u00B7 '+nm.en+'</span>';}el.style.display=\"\";el.style.zIndex=String(Math.max(1,Math.min(999,Math.round((1-tmpVec.z)*500))));el.style.transform=\"translate3d(\"+sx.toFixed(1)+\"px,\"+sy.toFixed(1)+\"px,0) translate(-50%,-100%)\";idx++;}}for(let i=idx;i<pool.length;i++)pool[i].style.display=\"none\";}window.__khmerUpdateLabels=updateLabels;let studioInit=false,avaRunning=false,avaRunId=0,avaTimer=null,localOppSide=null,localOppBusy=false;const KC_PROV_LIST=[  {id:\"auto\",label:\"Auto (Profile)\",short:\"Auto\"},  {id:\"local\",label:\"\\u2699 Local (Free)\",short:\"Local\"},  {id:\"khmer_credits\",label:\"\\u{1FA99} Khmer Credits\",short:\"Credits\"},  {id:\"openai\",label:\"OpenAI\",short:\"OpenAI\"},  {id:\"anthropic\",label:\"Anthropic (Claude)\",short:\"Claude\"},  {id:\"gemini\",label:\"Google Gemini\",short:\"Gemini\"},  {id:\"deepseek\",label:\"DeepSeek\",short:\"DeepSeek\"},  {id:\"kie\",label:\"Kie.ai Market\",short:\"Kie.ai\"},  {id:\"ollama\",label:\"Ollama (Local)\",short:\"Ollama\"},  {id:\"custom\",label:\"Custom URL\",short:\"Custom\"}];const KC_PROV_SHORT=Object.fromEntries(KC_PROV_LIST.map(p=>[p.id,p.short]));const KC_FALLBACK_MODELS={  khmer_credits:[\"deepseek-v4-1-flash\",\"deepseek/deepseek-chat\",\"deepseek/deepseek-v4-pro\"],  openai:[\"gpt-4o-mini\",\"gpt-4o\",\"gpt-4.1-mini\",\"gpt-4.1\",\"o3-mini\"],  anthropic:[\"claude-3-5-haiku-latest\",\"claude-3-5-sonnet-latest\",\"claude-sonnet-4-5\",\"claude-haiku-4-5\"],  gemini:[\"gemini-2.5-flash\",\"gemini-2.5-pro\",\"gemini-2.0-flash\"],  deepseek:[\"deepseek-chat\",\"deepseek-reasoner\"],  kie:[\"deepseek-v4-1-flash\",\"gpt-5-2\",\"claude-sonnet-4-5\",\"gemini-2.5-flash\"],  ollama:[\"qwen2.5:7b\",\"llama3.1:8b\",\"deepseek-r1:8b\"],  custom:[]};const kcModelCache=new Map();function provOptionsHtml(includeAuto){  return KC_PROV_LIST.filter(p=>includeAuto||p.id!==\"auto\").map(p=>'<option value=\"'+p.id+'\">'+p.label+'</option>').join(\"\");}async function fetchModelsForProvider(ctx,prov){  if(!prov||prov===\"auto\"||prov===\"local\")return [];  const key=(ctx?.bn&&ctx.bn[prov])||\"\";  const cacheKey=prov+\":\"+(key?key.slice(0,8):\"0\");  if(kcModelCache.has(cacheKey))return kcModelCache.get(cacheKey);  const fb=KC_FALLBACK_MODELS[prov]||[];  if(prov===\"ollama\"||prov===\"custom\"){kcModelCache.set(cacheKey,fb);return fb;}  if(prov!==\"khmer_credits\"&&prov!==\"kie\"&&!key){kcModelCache.set(cacheKey,fb);return fb;}  try{    const hdrs={};    if(key)hdrs[\"X-BYOK-Key\"]=key;    const r=await fetch(\"/ai/providers/models?provider=\"+encodeURIComponent(prov),{headers:hdrs});    const d=await r.json().catch(()=>null);    const list=Array.isArray(d?.models)?d.models.map(m=>typeof m===\"string\"?m:String(m?.id||\"\")).filter(Boolean):[];    const merged=list.length?list:fb;    kcModelCache.set(cacheKey,merged);    return merged;  }catch{return fb;}}function openCloudKeysModal(prov){  const sm=document.getElementById(\"settings-modal\");  if(sm&&!sm.hidden)sm.hidden=true;  const cm=document.getElementById(\"cloud-modal\");  if(cm&&cm.hidden)document.getElementById(\"cloud-pop-toggle\")?.click();  if(prov&&prov!==\"auto\"&&prov!==\"local\"){    setTimeout(()=>{      const sel=document.getElementById(\"cloud-provider\");      if(sel&&[...sel.options].some(o=>o.value===prov)){        sel.value=prov;        sel.dispatchEvent(new Event(\"change\",{bubbles:true}));      }    },60);  }}function getProvKeyState(ctx,prov){  if(!prov||prov===\"auto\")return {ok:true,msg:\"Uses profile or active Cloud AI (falls back to free Local Engine)\"};  if(prov===\"local\")return {ok:true,msg:\"\\u2699 Free Built-in Local Ouk Engine (no API key needed)\"};  if(prov===\"ollama\")return {ok:true,msg:\"\\u{1F5A5} Local Ollama endpoint (http://127.0.0.1:11434/v1)\"};  if(prov===\"custom\")return {ok:true,msg:\"\\u{1F517} Custom OpenAI-compatible URL (optional key in Cloud AI)\"};  if(prov===\"khmer_credits\"){    const ready=Boolean(ctx?.getUser?.()||ctx?.bn?.khmer_credits);    return ready?{ok:true,msg:\"\\u{1FA99} Khmer Credits ready\"}:{ok:false,msg:\"\\u26A0 Sign in to Khmer Credits first (or switch to Local)\"};  }  const hasKey=Boolean(ctx?.bn&&ctx.bn[prov]);  const nm=KC_PROV_SHORT[prov]||prov;  return hasKey?{ok:true,msg:\"\\u{1F511} \"+nm+\" API key saved\"}:{ok:false,msg:\"\\u26A0 No \"+nm+\" API key saved yet \\u2014 click Keys to add\"};}let avaCfg={honey:\"builtin:intermediate\",rosewood:\"custom\",delay:900,hProv:\"auto\",hModel:\"\",rProv:\"auto\",rModel:\"\"};try{  const r=JSON.parse(localStorage.getItem(AVA_KEY)||\"null\");  if(r&&typeof r===\"object\"){    if(r.honey)avaCfg.honey=r.honey;    if(r.rosewood)avaCfg.rosewood=r.rosewood;    if(Number(r.delay)>=200)avaCfg.delay=Number(r.delay);    if(typeof r.hProv===\"string\")avaCfg.hProv=r.hProv;    if(typeof r.hModel===\"string\")avaCfg.hModel=r.hModel;    if(typeof r.rProv===\"string\")avaCfg.rProv=r.rProv;    if(typeof r.rModel===\"string\")avaCfg.rModel=r.rModel;  }}catch{}function saveAvaCfg(){try{localStorage.setItem(AVA_KEY,JSON.stringify(avaCfg));}catch{}}function loadRuleProfiles(){try{const a=JSON.parse(localStorage.getItem(RULE_PROFS_KEY)||\"[]\");if(Array.isArray(a))return a;}catch{}return [];}function saveRuleProfiles(arr){try{localStorage.setItem(RULE_PROFS_KEY,JSON.stringify(arr));}catch{}}function resolveSpecProfile(ctx,spec){  if(spec===\"custom\")return ctx.oe();  if(spec&&spec.startsWith(\"ai:\")){const id=spec.slice(3);return ctx.v.find(x=>x.id===id)||ctx.oe();}  return null;}function resolveEffectiveProvider(ctx,spec,override){  const profile=resolveSpecProfile(ctx,spec);  const ovP=override?.provider||\"auto\";  const ovM=(override?.model||\"\").trim();  let prov=\"local\",model=\"\",baseUrl=\"\",explicitCloud=false;  if(ovP&&ovP!==\"auto\"){    prov=ovP;    if(prov!==\"local\"){      explicitCloud=true;      model=ovM||(profile?.provider===prov?profile?.model:\"\")||ctx.Zs?.[prov]?.model||(KC_FALLBACK_MODELS[prov]?.[0]||\"\");      baseUrl=(profile?.provider===prov&&profile?.baseUrl)||ctx.Zs?.[prov]?.url||\"\";    }  }else if(profile?.provider&&profile.provider!==\"auto\"){    prov=profile.provider;    if(prov!==\"local\"){      explicitCloud=true;      model=(profile.model||\"\").trim()||ctx.Zs?.[prov]?.model||(KC_FALLBACK_MODELS[prov]?.[0]||\"\");      baseUrl=(profile.baseUrl||\"\").trim()||ctx.Zs?.[prov]?.url||\"\";    }  }else if(profile?.engine===\"local\"){    prov=\"local\";  }else{    const hasGlobal=Boolean(ctx.ze?.model&&(ctx.ze.provider===\"khmer_credits\"||ctx.ze.url));    if(hasGlobal&&(profile?.engine!==\"local\")){      prov=ctx.ze.provider;      model=ctx.ze.model;      baseUrl=ctx.ze.url||\"\";    }else{      prov=\"local\";    }  }  return {prov,model,baseUrl,explicitCloud,profile};}async function pickMoveForSpec(ctx,spec,side,override){  const st=ctx.getState();  const rules=st.Ae===\"custom\"?ctx.nn:ctx.to;  const eff=resolveEffectiveProvider(ctx,spec,override);  const profile=eff.profile;  let level=\"intermediate\",style=st.it||\"balance\",label=\"AI\";  if(spec&&spec.startsWith(\"builtin:\")){    level=spec.slice(8)||\"intermediate\";    label=\"Built-in \"+level[0].toUpperCase()+level.slice(1);  }  if(profile){    label=profile.name||\"Custom AI\";    level=profile.smart<40?\"beginner\":profile.smart<76?\"intermediate\":\"professional\";    style=profile.aggr<35?\"defend\":profile.aggr>65?\"attack\":\"balance\";  }  if(eff.prov!==\"local\"){    let model=eff.model;    if(!model){      const list=await fetchModelsForProvider(ctx,eff.prov);      model=list[0]||ctx.Zs?.[eff.prov]?.model||\"\";    }    const pShort=KC_PROV_SHORT[eff.prov]||eff.prov;    if(eff.prov===\"khmer_credits\"&&!ctx.getUser?.()&&!ctx.bn?.khmer_credits){      if(eff.explicitCloud)return {error:side+\" (\"+pShort+\"): Sign in to Khmer Credits first or switch to Local\"};    }else if([\"openai\",\"anthropic\",\"gemini\",\"deepseek\",\"kie\"].includes(eff.prov)&&!(ctx.bn&&ctx.bn[eff.prov])){      if(eff.explicitCloud)return {error:side+\" (\"+pShort+\"): Add your \"+pShort+\" API key via \\u{1F511} Keys (or switch to Local)\"};    }else if(!model){      if(eff.explicitCloud)return {error:side+\" (\"+pShort+\"): Select or enter a model name first\"};    }else{      const effUrl=eff.prov===\"khmer_credits\"?\"\":(eff.baseUrl||ctx.Zs?.[eff.prov]?.url||\"\");      if(eff.prov===\"custom\"&&!effUrl){        if(eff.explicitCloud)return {error:side+\" (Custom URL): Set a Base URL in AI Profiles or Cloud AI\"};      }else{        const prevId=ctx.getActiveAiId();        const prevZe={provider:ctx.ze.provider,url:ctx.ze.url,model:ctx.ze.model};        if(profile)ctx.setActiveAiId(profile.id);        ctx.setCloudCfg({provider:eff.prov,url:effUrl,model});        try{          const mv=await ctx.cg(ctx.K,side,st.Ae,profile?\"custom\":level,style);          if(mv)return {mv,label,src:\"cloud\",provider:eff.prov,model};          const vrErr=ctx.getVr?.()?.message;          if(eff.explicitCloud)return {error:side+\" (\"+pShort+\" \\u00B7 \"+model+\"): \"+(vrErr||\"Cloud request failed\")};        }catch(e){          if(eff.explicitCloud)return {error:side+\" (\"+pShort+\" \\u00B7 \"+model+\"): \"+(e?.message||e)};        }finally{          ctx.setCloudCfg(prevZe);          if(profile)ctx.setActiveAiId(prevId);        }      }    }  }  const legal=ctx.Zd(ctx.K,side,st.Ae,rules);  if(!legal.length)return null;  if(profile&&profile.mistake>0&&Math.random()*100<profile.mistake&&legal.length>1){    const info=ctx.ag(ctx.K,side,st.Ae,level,style,legal);    const cands=(info?.top_candidates||[]).slice(0,3);    if(cands.length>1){      const pick=cands[Math.min(cands.length-1,1+Math.floor(Math.random()*(cands.length-1)))];      const uci=typeof pick===\"string\"?pick.split(\":\")[0]:pick?.move;      const found=legal.find(m=>(ctx.Li(m.fromCol,m.fromRow)+ctx.Li(m.toCol,m.toRow))===uci);      if(found)return {mv:found,label,src:\"local\",provider:\"local\",model:\"\"};    }  }  const mv=ctx.HE(ctx.K,side,st.Ae,ctx.nn,style,level);  return mv?{mv,label,src:\"local\",provider:\"local\",model:\"\"}:null;}function getSpecLabel(ctx,spec,override){  let base=spec;  if(spec===\"custom\")base=ctx.oe()?.name||\"Custom AI\";  else if(spec&&spec.startsWith(\"ai:\")){const f=ctx.v.find(x=>x.id===spec.slice(3));base=f?f.name:\"Custom AI\";}  else if(spec&&spec.startsWith(\"builtin:\"))base=\"Built-in \"+spec.slice(8);  const eff=ctx?resolveEffectiveProvider(ctx,spec,override):null;  if(eff&&eff.prov&&eff.prov!==\"local\"){    const ps=KC_PROV_SHORT[eff.prov]||eff.prov;    const ms=eff.model?eff.model.split(\"/\").pop():\"\";    return base+\" [\"+ps+(ms?\" \\u00B7 \"+ms:\"\")+\"]\";  }  return base;}const avaBar=document.createElement(\"div\");avaBar.id=\"kc-aivai-bar\";avaBar.hidden=true;avaBar.innerHTML='<div class=\"kc-ava-match\">'+  '<div class=\"kc-ava-side\" title=\"Honey AI (First)\"><span>\\u{1F7E1}</span><select id=\"kc-foot-honey\" class=\"kc-ava-sel\" aria-label=\"Honey AI Profile\"></select><select id=\"kc-foot-hprov\" class=\"kc-ava-sel prov\" aria-label=\"Honey Provider\">'+provOptionsHtml(true)+'</select><select id=\"kc-foot-hmod\" class=\"kc-ava-sel mod\" aria-label=\"Honey Model\" hidden></select><input id=\"kc-foot-hmod-inp\" class=\"kc-ava-mod-inp\" placeholder=\"model id\" aria-label=\"Honey Custom Model\" hidden></div>'+  '<span class=\"kc-ava-vs\">vs</span>'+  '<div class=\"kc-ava-side\" title=\"Rosewood AI (Second)\"><span>\\u{1F534}</span><select id=\"kc-foot-rose\" class=\"kc-ava-sel\" aria-label=\"Rosewood AI Profile\"></select><select id=\"kc-foot-rprov\" class=\"kc-ava-sel prov\" aria-label=\"Rosewood Provider\">'+provOptionsHtml(true)+'</select><select id=\"kc-foot-rmod\" class=\"kc-ava-sel mod\" aria-label=\"Rosewood Model\" hidden></select><input id=\"kc-foot-rmod-inp\" class=\"kc-ava-mod-inp\" placeholder=\"model id\" aria-label=\"Rosewood Custom Model\" hidden></div>'+'</div><div class=\"kc-ava-actions\">'+  '<button type=\"button\" id=\"kc-ava-toggle\" class=\"kc-ava-btn go\">\\u25B6 Start</button>'+  '<select id=\"kc-foot-delay\" class=\"kc-ava-sel\" style=\"max-width:74px\" aria-label=\"Move speed\"><option value=\"400\">0.4s</option><option value=\"900\">0.9s</option><option value=\"1800\">1.8s</option></select>'+  '<button type=\"button\" id=\"kc-ava-keys\" class=\"kc-ava-btn\" title=\"Configure API Keys & Sign in\">\\u{1F511} Keys</button>'+  '<button type=\"button\" id=\"kc-ava-new\" class=\"kc-ava-btn\" title=\"New game\">\\u21BB</button>'+  '<button type=\"button\" id=\"kc-ava-setup\" class=\"kc-ava-btn\" title=\"Create or Edit AI Profiles\">+ AI</button>'+  '<button type=\"button\" id=\"kc-ava-exit\" class=\"kc-ava-btn\" title=\"Close AI vs AI\">\\u2715</button>'+'</div><span id=\"kc-aivai-status\" hidden></span>';const simCtrls=document.getElementById(\"sim-controls\");if(simCtrls)simCtrls.prepend(avaBar);else stage.appendChild(avaBar);const simSimple=document.querySelector(\".sim-bar-simple\");if(simSimple&&!document.getElementById(\"kc-foot-ava\")){  const fb=document.createElement(\"button\");  fb.type=\"button\";fb.id=\"kc-foot-ava\";fb.textContent=\"\\u{1F916} AI vs AI\";  fb.title=\"Open AI vs AI Start/Stop & Provider bar in footer\";  fb.addEventListener(\"click\",()=>{    avaBar.hidden=!avaBar.hidden;    if(!avaBar.hidden){      const c=window.__khmerLabelsCtx&&window.__khmerLabelsCtx();      if(c)populateAvaSelects(c);      syncAvaUi();    }  });  simSimple.appendChild(fb);}const avaStatusEl=document.getElementById(\"kc-aivai-status\"),avaToggleBtn=document.getElementById(\"kc-ava-toggle\"),avaNewBtn=document.getElementById(\"kc-ava-new\"),avaExitBtn=document.getElementById(\"kc-ava-exit\");async function syncSideModelPicker(ctx,sideKey){  const isH=sideKey===\"h\";  const prov=isH?avaCfg.hProv:avaCfg.rProv;  const curModel=isH?avaCfg.hModel:avaCfg.rModel;  const fModSel=document.getElementById(isH?\"kc-foot-hmod\":\"kc-foot-rmod\");  const fModInp=document.getElementById(isH?\"kc-foot-hmod-inp\":\"kc-foot-rmod-inp\");  const sModSel=document.getElementById(isH?\"kc-ava-hmod\":\"kc-ava-rmod\");  const sModInp=document.getElementById(isH?\"kc-ava-hmod-inp\":\"kc-ava-rmod-inp\");  const sWrap=document.getElementById(isH?\"kc-ava-hmod-wrap\":\"kc-ava-rmod-wrap\");  const isCloud=Boolean(prov&&prov!==\"auto\"&&prov!==\"local\");  const isFreeText=prov===\"custom\"||prov===\"ollama\";  if(!isCloud){    if(fModSel)fModSel.hidden=true;    if(fModInp)fModInp.hidden=true;    if(sWrap)sWrap.hidden=true;    return;  }  if(sWrap)sWrap.hidden=false;  if(isFreeText){    if(fModSel)fModSel.hidden=true;    if(fModInp){fModInp.hidden=false;fModInp.value=curModel||(prov===\"ollama\"?\"qwen2.5:7b\":\"\");}    if(sModSel)sModSel.hidden=true;    if(sModInp){sModInp.hidden=false;sModInp.value=curModel||(prov===\"ollama\"?\"qwen2.5:7b\":\"\");}    return;  }  if(fModInp)fModInp.hidden=true;  if(sModInp)sModInp.hidden=true;  if(fModSel)fModSel.hidden=false;  if(sModSel)sModSel.hidden=false;  const list=await fetchModelsForProvider(ctx,prov);  const items=[...list];  if(curModel&&!items.includes(curModel))items.unshift(curModel);  const chosen=curModel&&items.includes(curModel)?curModel:(items[0]||\"\");  if(isH&&avaCfg.hModel!==chosen){avaCfg.hModel=chosen;saveAvaCfg();}  if(!isH&&avaCfg.rModel!==chosen){avaCfg.rModel=chosen;saveAvaCfg();}  const optHtml=items.map(m=>'<option value=\"'+m.replace(/\"/g,\"&quot;\")+'\">'+m.replace(/</g,\"&lt;\")+'</option>').join(\"\");  if(fModSel){fModSel.innerHTML=optHtml;fModSel.value=chosen;}  if(sModSel){sModSel.innerHTML=optHtml;sModSel.value=chosen;}}function syncAvaUi(){  const ctx=window.__khmerLabelsCtx&&window.__khmerLabelsCtx();  const hName=ctx?getSpecLabel(ctx,avaCfg.honey,{provider:avaCfg.hProv,model:avaCfg.hModel}):\"Honey AI\";  const rName=ctx?getSpecLabel(ctx,avaCfg.rosewood,{provider:avaCfg.rProv,model:avaCfg.rModel}):\"Rosewood AI\";  if(avaStatusEl)avaStatusEl.textContent=(avaRunning?\"\\u25CF \":\"\\u23F8 \")+hName+\" vs \"+rName;  if(avaToggleBtn){avaToggleBtn.textContent=avaRunning?\"\\u23F9 Stop\":\"\\u25B6 Start\";avaToggleBtn.className=\"kc-ava-btn \"+(avaRunning?\"stop\":\"go\");}  const sStart=document.getElementById(\"kc-set-ava-start\"),sStop=document.getElementById(\"kc-set-ava-stop\");  if(sStart)sStart.disabled=avaRunning;if(sStop)sStop.disabled=!avaRunning;  const setVal=(id,val)=>{const el=document.getElementById(id);if(el&&el.value!==val)el.value=val;};  setVal(\"kc-foot-hprov\",avaCfg.hProv||\"auto\");  setVal(\"kc-foot-rprov\",avaCfg.rProv||\"auto\");  setVal(\"kc-ava-hprov\",avaCfg.hProv||\"auto\");  setVal(\"kc-ava-rprov\",avaCfg.rProv||\"auto\");  if(ctx){syncSideModelPicker(ctx,\"h\");syncSideModelPicker(ctx,\"r\");}}function stopAiVsAi(hideBar=false){  avaRunning=false;avaRunId++;  if(avaTimer){clearTimeout(avaTimer);avaTimer=null;}  const ctx=window.__khmerLabelsCtx&&window.__khmerLabelsCtx();  if(ctx)ctx.setAiStatus(false,\"\");  if(hideBar)avaBar.hidden=true;  syncAvaUi();}async function runAvaStep(runId){  if(!avaRunning||runId!==avaRunId)return;  const ctx=window.__khmerLabelsCtx&&window.__khmerLabelsCtx();  if(!ctx||ctx.Ut?.mode!==\"simulator\"||ctx.getState().Ne){stopAiVsAi(false);return;}  if(ctx.uc()){    const st=ctx.getState();stopAiVsAi(false);    if(avaStatusEl)avaStatusEl.textContent=st.he||\"Game Over\";    toast(\"AI vs AI finished: \"+(st.he||\"Game Over\"),\"ok\",4000);return;  }  const side=ctx.getState().ue;  const spec=side===\"Honey\"?avaCfg.honey:avaCfg.rosewood;  const ov=side===\"Honey\"?{provider:avaCfg.hProv,model:avaCfg.hModel}:{provider:avaCfg.rProv,model:avaCfg.rModel};  const name=getSpecLabel(ctx,spec,ov);  ctx.setAiStatus(true,\"thinking\",name+\" thinking\\u2026\",{kind:\"local\",text:name+\"\\u2026\"});  try{    await new Promise(r=>requestAnimationFrame(()=>requestAnimationFrame(r)));    if(!avaRunning||runId!==avaRunId)return;    const res=await pickMoveForSpec(ctx,spec,side,ov);    if(!avaRunning||runId!==avaRunId)return;    if(!res||res.error||!res.mv){      stopAiVsAi(false);      if(res?.error)toast(res.error,\"err\",5500);      return;    }    const piece=ctx.K[res.mv.fromRow]?.[res.mv.fromCol];    const pShort=res.src===\"cloud\"?(KC_PROV_SHORT[res.provider]||res.provider):\"Local\";    const mShort=res.model?res.model.split(\"/\").pop():\"\";    const tag=res.src===\"cloud\"?(pShort+(mShort?\" \\u00B7 \"+mShort:\"\")):\"Local\";    ctx.setAiStatus(false,\"\",res.label+\" (\"+tag+\")\",{kind:res.src===\"cloud\"?\"cloud\":\"local\",text:(res.src===\"cloud\"?\"\\u2601 \":\"\\u2699 \")+res.label+\" \\u00B7 \"+tag});    if(piece&&piece.finish===side){ctx.Rh(piece,res.mv.toCol,res.mv.toRow);render2d(true);}    else{stopAiVsAi(false);return;}    if(ctx.uc()){      const st=ctx.getState();stopAiVsAi(false);      if(avaStatusEl)avaStatusEl.textContent=st.he||\"Game Over\";      toast(\"AI vs AI finished: \"+(st.he||\"Game Over\"),\"ok\",4000);return;    }    avaTimer=setTimeout(()=>runAvaStep(runId),Math.max(250,Number(avaCfg.delay||900)));  }catch(err){    stopAiVsAi(false);    toast(\"AI vs AI stopped: \"+(err?.message||err),\"err\",4500);  }}function startAiVsAi(){  const ctx=window.__khmerLabelsCtx&&window.__khmerLabelsCtx();  if(!ctx)return;  localOppSide=null;  if(ctx.Ut.mode!==\"simulator\"){ctx.Ut.mode=\"simulator\";ctx.Ni();}  if(ctx.uc())ctx.rs();  ctx.setSimOpts({Ee:\"off\",bumpAt:true});  document.querySelectorAll(\"button[data-sim-ai]\").forEach(b=>b.setAttribute(\"aria-pressed\",String(b.dataset.simAi===\"off\")));  avaBar.hidden=false;avaRunning=true;const runId=++avaRunId;syncAvaUi();  const sm=document.getElementById(\"settings-modal\");if(sm&&!sm.hidden)sm.hidden=true;  runAvaStep(runId);}avaToggleBtn?.addEventListener(\"click\",()=>{if(avaRunning)stopAiVsAi(false);else startAiVsAi();});avaNewBtn?.addEventListener(\"click\",()=>{const was=avaRunning;stopAiVsAi(false);clearSave();const ctx=window.__khmerLabelsCtx&&window.__khmerLabelsCtx();ctx?.rs?.();ctx?.Ie?.();render2d(true);if(was)setTimeout(startAiVsAi,250);});avaExitBtn?.addEventListener(\"click\",()=>stopAiVsAi(true));document.getElementById(\"kc-ava-keys\")?.addEventListener(\"click\",()=>{  const pickProv=(avaCfg.hProv&&avaCfg.hProv!==\"auto\"&&avaCfg.hProv!==\"local\")?avaCfg.hProv:((avaCfg.rProv&&avaCfg.rProv!==\"auto\"&&avaCfg.rProv!==\"local\")?avaCfg.rProv:\"\");  openCloudKeysModal(pickProv);});document.getElementById(\"kc-ava-setup\")?.addEventListener(\"click\",()=>{if(window.__kcOpenAiProfilesTab)window.__kcOpenAiProfilesTab();else{const sm=document.getElementById(\"settings-modal\");if(sm)sm.hidden=false;}});document.getElementById(\"kc-foot-honey\")?.addEventListener(\"change\",e=>{avaCfg.honey=e.target.value;saveAvaCfg();const s=document.getElementById(\"kc-ava-honey\");if(s)s.value=avaCfg.honey;syncAvaUi();});document.getElementById(\"kc-foot-rose\")?.addEventListener(\"change\",e=>{avaCfg.rosewood=e.target.value;saveAvaCfg();const s=document.getElementById(\"kc-ava-rosewood\");if(s)s.value=avaCfg.rosewood;syncAvaUi();});document.getElementById(\"kc-foot-hprov\")?.addEventListener(\"change\",e=>{avaCfg.hProv=e.target.value;avaCfg.hModel=\"\";saveAvaCfg();syncAvaUi();});document.getElementById(\"kc-foot-rprov\")?.addEventListener(\"change\",e=>{avaCfg.rProv=e.target.value;avaCfg.rModel=\"\";saveAvaCfg();syncAvaUi();});document.getElementById(\"kc-foot-hmod\")?.addEventListener(\"change\",e=>{avaCfg.hModel=e.target.value;saveAvaCfg();const s=document.getElementById(\"kc-ava-hmod\");if(s)s.value=avaCfg.hModel;syncAvaUi();});document.getElementById(\"kc-foot-rmod\")?.addEventListener(\"change\",e=>{avaCfg.rModel=e.target.value;saveAvaCfg();const s=document.getElementById(\"kc-ava-rmod\");if(s)s.value=avaCfg.rModel;syncAvaUi();});document.getElementById(\"kc-foot-hmod-inp\")?.addEventListener(\"input\",e=>{avaCfg.hModel=e.target.value.trim();saveAvaCfg();const s=document.getElementById(\"kc-ava-hmod-inp\");if(s)s.value=avaCfg.hModel;});document.getElementById(\"kc-foot-rmod-inp\")?.addEventListener(\"input\",e=>{avaCfg.rModel=e.target.value.trim();saveAvaCfg();const s=document.getElementById(\"kc-ava-rmod-inp\");if(s)s.value=avaCfg.rModel;});document.getElementById(\"kc-foot-delay\")?.addEventListener(\"change\",e=>{avaCfg.delay=Number(e.target.value||900);saveAvaCfg();const s=document.getElementById(\"kc-ava-delay\");if(s)s.value=String(avaCfg.delay);});function checkLocalOppTurn(ctx){  if(!localOppSide||avaRunning||localOppBusy)return;  const st=ctx.getState();  if(st.Ne||st.Se||ctx.Ut?.mode!==\"simulator\"||st.ue!==localOppSide||ctx.uc())return;  localOppBusy=true;  setTimeout(async()=>{    try{      if(!localOppSide||avaRunning||ctx.getState().ue!==localOppSide||ctx.uc()){localOppBusy=false;return;}      const res=await pickMoveForSpec(ctx,\"custom\",localOppSide);      if(res&&res.mv&&localOppSide&&ctx.getState().ue===localOppSide){        const p=ctx.K[res.mv.fromRow]?.[res.mv.fromCol];        const tag=res.src===\"cloud\"?(KC_PROV_SHORT[res.provider]||res.provider):\"Local\";        ctx.setAiStatus(false,\"\",res.label+\" (\"+tag+\")\",{kind:res.src===\"cloud\"?\"cloud\":\"local\",text:(res.src===\"cloud\"?\"\\u2601 \":\"\\u2699 \")+res.label});        if(p&&p.finish===localOppSide){ctx.Rh(p,res.mv.toCol,res.mv.toRow);render2d(true);}      }else if(res?.error){toast(res.error,\"err\",4500);}    }finally{localOppBusy=false;}  },320);}function populateAvaSelects(ctx){  const hSels=[document.getElementById(\"kc-ava-honey\"),document.getElementById(\"kc-foot-honey\")].filter(Boolean);  const rSels=[document.getElementById(\"kc-ava-rosewood\"),document.getElementById(\"kc-foot-rose\")].filter(Boolean);  if((!hSels.length&&!rSels.length)||!ctx)return;  const opts=[    {v:\"builtin:beginner\",t:\"Built-in \\u00B7 Beginner\"},    {v:\"builtin:intermediate\",t:\"Built-in \\u00B7 Intermediate\"},    {v:\"builtin:professional\",t:\"Built-in \\u00B7 Pro\"},    ...ctx.v.map(a=>{      const pTag=a.provider&&a.provider!==\"auto\"?\" \\u00B7 \"+(KC_PROV_SHORT[a.provider]||a.provider):\"\";      return {v:\"ai:\"+a.id,t:\"\\u2728 \"+a.name+\" (\"+a.smart+\"%\"+pTag+\")\"};    })  ];  const html=opts.map(o=>'<option value=\"'+o.v.replace(/\"/g,\"&quot;\")+'\">'+o.t.replace(/</g,\"&lt;\")+'</option>').join(\"\");  const hasH=opts.some(o=>o.v===avaCfg.honey),hasR=opts.some(o=>o.v===avaCfg.rosewood);  const hv=hasH?avaCfg.honey:opts[1].v,rv=hasR?avaCfg.rosewood:(opts[3]?opts[3].v:opts[2].v);  avaCfg.honey=hv;avaCfg.rosewood=rv;  hSels.forEach(s=>{s.innerHTML=html;s.value=hv;});  rSels.forEach(s=>{s.innerHTML=html;s.value=rv;});  const fd=document.getElementById(\"kc-foot-delay\");if(fd)fd.value=String(avaCfg.delay||900);  syncAvaUi();}function initProfileStudios(){if(studioInit)return;const ctx=window.__khmerLabelsCtx&&window.__khmerLabelsCtx();if(!ctx)return;studioInit=true;const caiBox=document.getElementById(\"custom-ai-box\");const caiNote=document.getElementById(\"cai-note\");const caiSel=document.getElementById(\"cai-select\");const caiSave=document.getElementById(\"cai-save\");const caiNew=document.getElementById(\"cai-new\");const caiDel=document.getElementById(\"cai-del\");if(caiBox&&caiNote&&!document.getElementById(\"kc-ai-prompt\")){  caiNote.style.display=\"none\";  const wrap=document.createElement(\"div\");  wrap.style.cssText=\"display:grid;gap:7px\";  wrap.innerHTML=    '<div style=\"display:grid;grid-template-columns:1fr 1fr;gap:7px\">'+      '<label style=\"display:grid;gap:3px;font-size:11.5px;color:var(--muted)\"><span>AI Provider</span><select id=\"kc-ai-provider\" class=\"kc-sel\">'+provOptionsHtml(true)+'</select></label>'+      '<label style=\"display:grid;gap:3px;font-size:11.5px;color:var(--muted)\"><span>Model</span><select id=\"kc-ai-model-sel\" class=\"kc-sel\" hidden></select><input id=\"kc-ai-model\" class=\"kc-inp\" placeholder=\"Auto / model slug\"></label>'+    '</div>'+    '<label id=\"kc-ai-baseurl-wrap\" style=\"display:grid;gap:3px;font-size:11.5px;color:var(--muted)\" hidden><span>Custom Base URL</span><input id=\"kc-ai-baseurl\" class=\"kc-inp\" placeholder=\"https://api.example.com/v1\"></label>'+    '<div id=\"kc-ai-key-hint\" class=\"kc-key-hint\"><span id=\"kc-ai-key-txt\"></span><button type=\"button\" id=\"kc-ai-key-btn\" class=\"kc-btn\" style=\"padding:3px 9px;font-size:10.5px\">\\u{1F511} Keys</button></div>'+    '<label style=\"display:grid;gap:3px;font-size:11.5px;color:var(--muted)\"><span>Custom Rules &amp; Strategy Prompt (saved locally)</span><textarea id=\"kc-ai-prompt\" class=\"kc-ta\" maxlength=\"4000\" placeholder=\"Write your own Khmer Chess rules, openings, traps, piece priorities, or style instructions...\"></textarea></label>'+    '<div class=\"kc-row\"><button type=\"button\" id=\"kc-ai-clone\" class=\"kc-btn\">Clone</button><button type=\"button\" id=\"kc-ai-exp1\" class=\"kc-btn\">Export Profile</button><button type=\"button\" id=\"kc-ai-expall\" class=\"kc-btn\">Export All</button><button type=\"button\" id=\"kc-ai-imp\" class=\"kc-btn\">Import JSON</button><input type=\"file\" id=\"kc-ai-imp-file\" accept=\".json,application/json\" hidden></div>';  caiNote.insertAdjacentElement(\"afterend\",wrap);  const prTa=document.getElementById(\"kc-ai-prompt\"),    provSel=document.getElementById(\"kc-ai-provider\"),    modSel=document.getElementById(\"kc-ai-model-sel\"),    modInp=document.getElementById(\"kc-ai-model\"),    baseWrap=document.getElementById(\"kc-ai-baseurl-wrap\"),    baseInp=document.getElementById(\"kc-ai-baseurl\"),    keyHint=document.getElementById(\"kc-ai-key-hint\"),    keyTxt=document.getElementById(\"kc-ai-key-txt\"),    keyBtn=document.getElementById(\"kc-ai-key-btn\");  const syncProviderFields=async(cur)=>{    const p=provSel?.value||cur?.provider||\"auto\";    const ks=getProvKeyState(ctx,p);    if(keyTxt)keyTxt.textContent=ks.msg;    if(keyHint)keyHint.className=\"kc-key-hint \"+(ks.ok?\"ok\":\"warn\");    if(baseWrap)baseWrap.hidden=!(p===\"custom\"||p===\"ollama\");    if(p===\"auto\"||p===\"local\"){      if(modSel)modSel.hidden=true;      if(modInp){modInp.hidden=false;modInp.disabled=true;modInp.value=\"\";modInp.placeholder=p===\"local\"?\"Built-in Local Ouk Engine\":\"Uses active Cloud AI / Local\";}      return;    }    if(p===\"custom\"||p===\"ollama\"){      if(modSel)modSel.hidden=true;      if(modInp){modInp.hidden=false;modInp.disabled=false;modInp.placeholder=p===\"ollama\"?\"e.g. qwen2.5:7b\":\"e.g. my-model-id\";}      return;    }    const list=await fetchModelsForProvider(ctx,p);    const curM=(modInp?.value||cur?.model||\"\").trim();    const items=[...list];    if(curM&&!items.includes(curM))items.unshift(curM);    const chosen=curM&&items.includes(curM)?curM:(items[0]||\"\");    if(modSel){      modSel.hidden=false;      modSel.innerHTML=items.map(m=>'<option value=\"'+m.replace(/\"/g,\"&quot;\")+'\">'+m.replace(/</g,\"&lt;\")+'</option>').join(\"\");      modSel.value=chosen;    }    if(modInp){modInp.hidden=true;modInp.disabled=false;modInp.value=chosen;}  };  const syncCustomPrompt=()=>{    const cur=ctx.oe();    if(prTa)prTa.value=cur?.note||\"\";    const savedProv=cur?.provider||(cur?.engine===\"local\"?\"local\":\"auto\");    if(provSel)provSel.value=savedProv;    if(modInp)modInp.value=cur?.model||\"\";    if(baseInp)baseInp.value=cur?.baseUrl||\"\";    syncProviderFields(cur);    populateAvaSelects(ctx);  };  provSel?.addEventListener(\"change\",()=>{if(modInp)modInp.value=\"\";syncProviderFields(ctx.oe());});  modSel?.addEventListener(\"change\",()=>{if(modInp)modInp.value=modSel.value;});  keyBtn?.addEventListener(\"click\",()=>openCloudKeysModal(provSel?.value||\"\"));  prTa?.addEventListener(\"input\",()=>{caiNote.value=prTa.value.slice(0,160);});  caiSel?.addEventListener(\"change\",()=>setTimeout(syncCustomPrompt,0));  caiNew?.addEventListener(\"click\",()=>setTimeout(syncCustomPrompt,0));  caiDel?.addEventListener(\"click\",()=>setTimeout(syncCustomPrompt,0));  const applyExtraToCur=(cur)=>{    if(!cur)return;    cur.note=(prTa?.value||\"\").trim();    cur.provider=provSel?.value||\"auto\";    cur.engine=cur.provider===\"local\"?\"local\":(cur.provider===\"auto\"?\"auto\":\"cloud\");    cur.model=(modSel&&!modSel.hidden?modSel.value:modInp?.value||\"\").trim();    cur.baseUrl=(cur.provider===\"custom\"||cur.provider===\"ollama\")?(baseInp?.value||\"\").trim():\"\";  };  caiSave?.addEventListener(\"click\",()=>{    setTimeout(()=>{      const cur=ctx.oe();      if(cur){        applyExtraToCur(cur);        ctx.we();        if(cur.provider===\"local\"){          const st=ctx.getState();          localOppSide=st.Ee===\"Honey\"?\"Honey\":\"Rosewood\";          ctx.setSimOpts({Ee:\"off\"});          toast(\"Active Local AI: \"+cur.name,\"ok\",2800);        }else{localOppSide=null;}        populateAvaSelects(ctx);      }    },0);  });  document.getElementById(\"kc-ai-clone\")?.addEventListener(\"click\",()=>{    const cur=ctx.oe();if(!cur)return;    const nid=\"ai-\"+Date.now().toString(36)+Math.random().toString(36).slice(2,5);    ctx.v.push({...cur,id:nid,name:(cur.name||\"AI\")+\" Copy\"});    ctx.setActiveAiId(nid);ctx.we();ctx.ro();syncCustomPrompt();    toast(\"Cloned AI profile\",\"ok\",2200);  });  const sanitizeProfile=p=>({id:p.id,name:p.name,smart:p.smart,aggr:p.aggr,mistake:p.mistake,note:p.note||\"\",engine:p.engine||\"auto\",provider:p.provider||\"auto\",model:p.model||\"\",baseUrl:p.baseUrl||\"\"});  document.getElementById(\"kc-ai-exp1\")?.addEventListener(\"click\",()=>{    const cur=ctx.oe();if(!cur)return;    applyExtraToCur(cur);ctx.we();    dlJson(\"ai-\"+cur.name,{kind:\"khmer-chess-ai-profile\",version:2,profile:sanitizeProfile(cur)});    toast(\"Exported \"+cur.name+\".json (API keys excluded)\",\"ok\",2500);  });  document.getElementById(\"kc-ai-expall\")?.addEventListener(\"click\",()=>{    const cur=ctx.oe();if(cur){applyExtraToCur(cur);ctx.we();}    dlJson(\"khmer-chess-ai-profiles\",{kind:\"khmer-chess-ai-pack\",version:2,profiles:ctx.v.map(sanitizeProfile)});    toast(\"Exported \"+ctx.v.length+\" AI profiles\",\"ok\",2500);  });  const impFile=document.getElementById(\"kc-ai-imp-file\");  document.getElementById(\"kc-ai-imp\")?.addEventListener(\"click\",()=>impFile?.click());  impFile?.addEventListener(\"change\",async ev=>{    const f=ev.target.files?.[0];if(!f)return;    try{      const data=JSON.parse(await f.text());      const list=Array.isArray(data?.profiles)?data.profiles:data?.profile?[data.profile]:Array.isArray(data)?data:data?.name?[data]:[];      let added=0;      const validProvs=KC_PROV_LIST.map(p=>p.id);      for(const item of list){        if(!item||typeof item!==\"object\")continue;        const nid=\"ai-\"+Date.now().toString(36)+Math.random().toString(36).slice(2,6);        const impProv=validProvs.includes(item.provider)?item.provider:(item.engine===\"local\"?\"local\":\"auto\");        ctx.v.push({          id:nid,name:String(item.name||\"Imported AI\").slice(0,32),          smart:Math.max(1,Math.min(100,Number(item.smart||60))),          aggr:Math.max(0,Math.min(100,Number(item.aggr||50))),          mistake:Math.max(0,Math.min(50,Number(item.mistake||10))),          note:String(item.note||item.prompt||\"\").slice(0,4000),          engine:impProv===\"local\"?\"local\":(impProv===\"auto\"?\"auto\":\"cloud\"),          provider:impProv,          model:String(item.model||\"\").slice(0,120),          baseUrl:String(item.baseUrl||\"\").slice(0,220)        });        ctx.setActiveAiId(nid);added++;      }      if(added){ctx.we();ctx.ro();syncCustomPrompt();toast(\"Imported \"+added+\" AI profile(s)\",\"ok\",3000);}      else toast(\"No valid AI profiles found in JSON\",\"err\",3500);    }catch{toast(\"Invalid AI profile JSON\",\"err\",3500);}    ev.target.value=\"\";  });  syncCustomPrompt();}const gamePane=document.querySelector('[data-set-pane=\"game\"]');if(gamePane&&!document.getElementById(\"kc-ava-card\")){  const card=document.createElement(\"div\");  card.id=\"kc-ava-card\";card.className=\"set-group kc-box\";  card.innerHTML=    '<h4>\\u{1F916} AI vs AI Arena (Multi-Provider)</h4>'+    '<p class=\"kc-small\">Pit any two AI profiles or different providers/models against each other live (e.g. Gemini vs OpenAI, Claude vs DeepSeek, or Cloud vs Free Local).</p>'+    '<div style=\"display:grid;grid-template-columns:repeat(auto-fit,minmax(210px,1fr));gap:8px\">'+      '<div class=\"kc-ava-set-side\">'+        '<strong style=\"font-size:11.5px;color:#2b1e16\">\\u{1F7E1} Honey AI (First)</strong>'+        '<label style=\"display:grid;gap:2px;font-size:11px;color:var(--muted)\"><span>Profile / Level</span><select id=\"kc-ava-honey\" class=\"kc-sel\"></select></label>'+        '<label style=\"display:grid;gap:2px;font-size:11px;color:var(--muted)\"><span>Provider</span><select id=\"kc-ava-hprov\" class=\"kc-sel\">'+provOptionsHtml(true)+'</select></label>'+        '<label id=\"kc-ava-hmod-wrap\" style=\"display:grid;gap:2px;font-size:11px;color:var(--muted)\" hidden><span>Model</span><select id=\"kc-ava-hmod\" class=\"kc-sel\"></select><input id=\"kc-ava-hmod-inp\" class=\"kc-inp\" placeholder=\"model id\" hidden></label>'+      '</div>'+      '<div class=\"kc-ava-set-side\">'+        '<strong style=\"font-size:11.5px;color:#2b1e16\">\\u{1F534} Rosewood AI (Second)</strong>'+        '<label style=\"display:grid;gap:2px;font-size:11px;color:var(--muted)\"><span>Profile / Level</span><select id=\"kc-ava-rosewood\" class=\"kc-sel\"></select></label>'+        '<label style=\"display:grid;gap:2px;font-size:11px;color:var(--muted)\"><span>Provider</span><select id=\"kc-ava-rprov\" class=\"kc-sel\">'+provOptionsHtml(true)+'</select></label>'+        '<label id=\"kc-ava-rmod-wrap\" style=\"display:grid;gap:2px;font-size:11px;color:var(--muted)\" hidden><span>Model</span><select id=\"kc-ava-rmod\" class=\"kc-sel\"></select><input id=\"kc-ava-rmod-inp\" class=\"kc-inp\" placeholder=\"model id\" hidden></label>'+      '</div>'+    '</div>'+    '<div class=\"kc-row\">'+      '<label style=\"display:inline-flex;align-items:center;gap:6px;font-size:11.5px;color:var(--muted)\"><span>Pace</span><select id=\"kc-ava-delay\" class=\"kc-sel\" style=\"width:auto\"><option value=\"400\">Fast (0.4s)</option><option value=\"900\">Normal (0.9s)</option><option value=\"1800\">Slow (1.8s)</option></select></label>'+      '<button type=\"button\" id=\"kc-set-ava-keys\" class=\"kc-btn\">\\u{1F511} API Keys</button>'+      '<button type=\"button\" id=\"kc-set-ava-start\" class=\"kc-btn green\">\\u25B6 Start AI vs AI</button>'+      '<button type=\"button\" id=\"kc-set-ava-stop\" class=\"kc-btn red\" disabled>\\u23F9 Stop</button>'+    '</div>';  gamePane.appendChild(card);  populateAvaSelects(ctx);  const dSel=document.getElementById(\"kc-ava-delay\");if(dSel)dSel.value=String(avaCfg.delay||900);  document.getElementById(\"kc-ava-honey\")?.addEventListener(\"change\",e=>{avaCfg.honey=e.target.value;saveAvaCfg();const f=document.getElementById(\"kc-foot-honey\");if(f)f.value=avaCfg.honey;syncAvaUi();});  document.getElementById(\"kc-ava-rosewood\")?.addEventListener(\"change\",e=>{avaCfg.rosewood=e.target.value;saveAvaCfg();const f=document.getElementById(\"kc-foot-rose\");if(f)f.value=avaCfg.rosewood;syncAvaUi();});  document.getElementById(\"kc-ava-hprov\")?.addEventListener(\"change\",e=>{avaCfg.hProv=e.target.value;avaCfg.hModel=\"\";saveAvaCfg();syncAvaUi();});  document.getElementById(\"kc-ava-rprov\")?.addEventListener(\"change\",e=>{avaCfg.rProv=e.target.value;avaCfg.rModel=\"\";saveAvaCfg();syncAvaUi();});  document.getElementById(\"kc-ava-hmod\")?.addEventListener(\"change\",e=>{avaCfg.hModel=e.target.value;saveAvaCfg();const f=document.getElementById(\"kc-foot-hmod\");if(f)f.value=avaCfg.hModel;syncAvaUi();});  document.getElementById(\"kc-ava-rmod\")?.addEventListener(\"change\",e=>{avaCfg.rModel=e.target.value;saveAvaCfg();const f=document.getElementById(\"kc-foot-rmod\");if(f)f.value=avaCfg.rModel;syncAvaUi();});  document.getElementById(\"kc-ava-hmod-inp\")?.addEventListener(\"input\",e=>{avaCfg.hModel=e.target.value.trim();saveAvaCfg();const f=document.getElementById(\"kc-foot-hmod-inp\");if(f)f.value=avaCfg.hModel;});  document.getElementById(\"kc-ava-rmod-inp\")?.addEventListener(\"input\",e=>{avaCfg.rModel=e.target.value.trim();saveAvaCfg();const f=document.getElementById(\"kc-foot-rmod-inp\");if(f)f.value=avaCfg.rModel;});  dSel?.addEventListener(\"change\",e=>{avaCfg.delay=Number(e.target.value||900);saveAvaCfg();const f=document.getElementById(\"kc-foot-delay\");if(f)f.value=String(avaCfg.delay);});  document.getElementById(\"kc-set-ava-keys\")?.addEventListener(\"click\",()=>openCloudKeysModal(\"\"));  document.getElementById(\"kc-set-ava-start\")?.addEventListener(\"click\",startAiVsAi);  document.getElementById(\"kc-set-ava-stop\")?.addEventListener(\"click\",()=>stopAiVsAi(false));const openCaiBtn=document.createElement(\"button\");openCaiBtn.type=\"button\";openCaiBtn.id=\"kc-open-cai\";openCaiBtn.className=\"kc-btn primary\";openCaiBtn.textContent=\"\\u2728 Create / Edit Custom AI & Prompts\";openCaiBtn.addEventListener(\"click\",()=>{document.querySelector('button[data-sim-level=\"custom\"]')?.click();const box=document.getElementById(\"custom-ai-box\");if(box){box.hidden=false;box.scrollIntoView({behavior:\"smooth\",block:\"center\"});}});card.querySelector(\".kc-row\")?.appendChild(openCaiBtn);const rulePickGrp=document.createElement(\"div\");rulePickGrp.id=\"kc-game-rule-grp\";rulePickGrp.className=\"set-group kc-box\";rulePickGrp.innerHTML='<h4>\\u265F Piece Rule Profile</h4><div class=\"kc-row\"><select id=\"kc-game-rule-sel\" class=\"kc-sel\" style=\"flex:1;min-width:160px\"></select><button type=\"button\" id=\"kc-game-edit-rules\" class=\"kc-btn\">Customize Pieces</button></div><p class=\"kc-small\">Play with Official Ouk Chaktrang or any custom Piece Rule Profile you saved.</p>';gamePane.insertBefore(rulePickGrp,card);const refreshGameRuleSel=()=>{const sel=document.getElementById(\"kc-game-rule-sel\");if(!sel)return;const list=loadRuleProfiles();sel.innerHTML='<option value=\"default\">Official Ouk Chaktrang</option>'+list.map(p=>'<option value=\"'+p.id+'\">'+p.name.replace(/</g,\"&lt;\")+'</option>').join(\"\");};refreshGameRuleSel();document.getElementById(\"kc-game-rule-sel\")?.addEventListener(\"change\",e=>{const val=e.target.value;if(val===\"default\"){ctx.Cf({name:\"Official Ouk Chaktrang\",pieceRules:ctx.tf(ctx.to),endgame:{...ctx.bh}});ctx.Pf();ctx.setSimOpts({Ae:\"khmer\"});toast(\"Active rules: Official Ouk Chaktrang\",\"ok\",2200);}else{const p=loadRuleProfiles().find(x=>x.id===val);if(p&&ctx.Cf(p)){ctx.Pf();ctx.setSimOpts({Ae:\"custom\"});toast(\"Active custom rules: \"+p.name,\"ok\",2500);}}});document.getElementById(\"kc-game-edit-rules\")?.addEventListener(\"click\",()=>{stopAiVsAi(true);const sm=document.getElementById(\"settings-modal\");if(sm)sm.hidden=true;ctx.Ut.mode=\"rules\";ctx.Ni();syncVm();});document.getElementById(\"settings-toggle\")?.addEventListener(\"click\",()=>{refreshGameRuleSel();populateAvaSelects(ctx);});const stTab=document.querySelector('[data-set-tab=\"studio\"]');if(stTab)stTab.textContent=\"\\u{1F3AC} Creator Studio\";const coachBtn=document.getElementById(\"coach-toggle\");if(coachBtn)coachBtn.textContent=\"\\u{1F3AC} Open Content Creator Studio (Board, Profiles & Video)\";syncAvaUi();}const studioPane=document.querySelector('[data-set-pane=\"studio\"]');if(studioPane&&!document.getElementById(\"kc-open-rules\")){const grp=document.createElement(\"div\");grp.className=\"set-group\";grp.innerHTML='<h4>Customize Pieces &amp; Rules</h4><div class=\"pieces\"><button type=\"button\" id=\"kc-open-rules\">\\u265F Customize Pieces (Rule Builder)</button></div><p class=\"set-desc\">Customize how each Khmer piece moves/captures, create named Piece Rule Profiles, and export/import JSON.</p>';studioPane.appendChild(grp);document.getElementById(\"kc-open-rules\")?.addEventListener(\"click\",()=>{stopAiVsAi(true);const sm=document.getElementById(\"settings-modal\");if(sm)sm.hidden=true;ctx.Ut.mode=\"rules\";ctx.Ni();syncVm();});}const ruleTop=document.querySelector(\"#rule-studio .rule-top, #rule-studio .rule-head\");const ruleTest=document.getElementById(\"rule-test\");if(ruleTest&&!document.getElementById(\"kc-rule-back\")){const bk=document.createElement(\"button\");bk.type=\"button\";bk.id=\"kc-rule-back\";bk.className=\"rule-btn\";bk.textContent=\"\\u2190 Back to Game\";bk.addEventListener(\"click\",()=>{ctx.Ut.mode=\"simulator\";ctx.Ni();syncVm();});ruleTest.insertAdjacentElement(\"beforebegin\",bk);ruleTest.addEventListener(\"click\",()=>setTimeout(syncVm,50));}const profPanel=document.getElementById(\"rule-panel-profile\");if(profPanel&&!document.getElementById(\"kc-rule-prof-box\")){const box=document.createElement(\"div\");box.id=\"kc-rule-prof-box\";box.className=\"profile-card\";box.style.marginBottom=\"12px\";box.innerHTML='<h3>Saved Piece Rule Profiles (Multi-Profile)</h3><select id=\"kc-rp-select\" class=\"kc-sel\" aria-label=\"Saved piece rule profiles\"></select><input id=\"kc-rp-name\" class=\"kc-inp\" type=\"text\" placeholder=\"New rule profile name (e.g. Super Knight Variant)...\"><div class=\"kc-row\"><button type=\"button\" id=\"kc-rp-new\" class=\"kc-btn primary\">+ Save New Profile</button><button type=\"button\" id=\"kc-rp-upd\" class=\"kc-btn\" disabled>Update</button><button type=\"button\" id=\"kc-rp-del\" class=\"kc-btn red\" disabled>Delete</button><button type=\"button\" id=\"kc-rp-exp\" class=\"kc-btn\">Export Pack</button><button type=\"button\" id=\"kc-rp-imp\" class=\"kc-btn\">Import</button><input type=\"file\" id=\"kc-rp-file\" accept=\".json,application/json\" hidden></div><p id=\"kc-rp-msg\" class=\"kc-small\">Create multiple custom piece rule sets without overwriting Official Ouk Chaktrang.</p>';profPanel.prepend(box);const rpSel=document.getElementById(\"kc-rp-select\"),rpName=document.getElementById(\"kc-rp-name\"),rpUpd=document.getElementById(\"kc-rp-upd\"),rpDel=document.getElementById(\"kc-rp-del\"),rpMsg=document.getElementById(\"kc-rp-msg\");let activeRp=\"default\";const refreshRp=()=>{const list=loadRuleProfiles();rpSel.innerHTML='<option value=\"default\">Default \\u00B7 Official Ouk Chaktrang</option>'+list.map(p=>'<option value=\"'+p.id+'\">'+p.name.replace(/</g,\"&lt;\")+'</option>').join(\"\");rpSel.value=list.some(p=>p.id===activeRp)?activeRp:\"default\";activeRp=rpSel.value;const cur=list.find(p=>p.id===activeRp);if(rpName)rpName.value=cur?cur.name:\"\";if(rpUpd)rpUpd.disabled=!cur;if(rpDel)rpDel.disabled=!cur;};rpSel?.addEventListener(\"change\",()=>{activeRp=rpSel.value;if(activeRp===\"default\"){ctx.Cf({name:\"Official Ouk Chaktrang\",pieceRules:ctx.tf(ctx.to),endgame:{...ctx.bh}});ctx.Pf();ctx.setSimOpts({Ae:\"khmer\"});if(rpMsg)rpMsg.textContent=\"Loaded Official Ouk Chaktrang rules.\";}else{const p=loadRuleProfiles().find(x=>x.id===activeRp);if(p&&ctx.Cf(p)){ctx.Pf();ctx.setSimOpts({Ae:\"custom\"});if(rpMsg)rpMsg.textContent='Loaded \"'+p.name+'\" (Custom rules active).';}}refreshRp();});document.getElementById(\"kc-rp-new\")?.addEventListener(\"click\",()=>{ctx.Sc();const nm=(rpName?.value||\"\").trim()||ctx.getTs()||(\"Custom Rules \"+(loadRuleProfiles().length+1));const list=loadRuleProfiles();const id=\"rp_\"+Date.now().toString(36)+\"_\"+Math.random().toString(36).slice(2,5);list.push({id,name:nm,updatedAt:Date.now(),pieceRules:ctx.tf(ctx.nn),endgame:{...ctx.fn}});saveRuleProfiles(list);activeRp=id;ctx.setTs(nm);ctx.Pf();ctx.setSimOpts({Ae:\"custom\"});refreshRp();if(rpMsg)rpMsg.textContent='Saved new rule profile \"'+nm+'\".';});rpUpd?.addEventListener(\"click\",()=>{if(activeRp===\"default\")return;ctx.Sc();const list=loadRuleProfiles(),p=list.find(x=>x.id===activeRp);if(!p)return;const nm=(rpName?.value||\"\").trim();if(nm)p.name=nm;p.pieceRules=ctx.tf(ctx.nn);p.endgame={...ctx.fn};p.updatedAt=Date.now();saveRuleProfiles(list);ctx.setTs(p.name);ctx.Pf();refreshRp();if(rpMsg)rpMsg.textContent='Updated \"'+p.name+'\".';});rpDel?.addEventListener(\"click\",()=>{if(activeRp===\"default\")return;const list=loadRuleProfiles().filter(x=>x.id!==activeRp);saveRuleProfiles(list);activeRp=\"default\";refreshRp();if(rpMsg)rpMsg.textContent=\"Deleted rule profile.\";});document.getElementById(\"kc-rp-exp\")?.addEventListener(\"click\",()=>{const list=loadRuleProfiles();dlJson(\"khmer-chess-rule-profiles\",{kind:\"khmer-chess-rule-pack\",version:1,profiles:list});if(rpMsg)rpMsg.textContent=\"Exported \"+list.length+\" rule profile(s).\";});const rpFile=document.getElementById(\"kc-rp-file\");document.getElementById(\"kc-rp-imp\")?.addEventListener(\"click\",()=>rpFile?.click());rpFile?.addEventListener(\"change\",async ev=>{const f=ev.target.files?.[0];if(!f)return;try{const d=JSON.parse(await f.text());const items=Array.isArray(d?.profiles)?d.profiles:(d?.pieceRules?[d]:[]);const list=loadRuleProfiles();let n=0;for(const it of items){if(!it?.pieceRules)continue;const id=\"rp_\"+Date.now().toString(36)+\"_\"+Math.random().toString(36).slice(2,6);list.push({id,name:String(it.name||\"Imported Rules\").slice(0,40),updatedAt:Date.now(),pieceRules:it.pieceRules,endgame:it.endgame||{...ctx.bh}});activeRp=id;ctx.Cf(list[list.length-1]);n++;}if(n){saveRuleProfiles(list);ctx.Pf();ctx.setSimOpts({Ae:\"custom\"});refreshRp();if(rpMsg)rpMsg.textContent=\"Imported \"+n+\" rule profile(s).\";}else if(rpMsg)rpMsg.textContent=\"No valid rule profiles in file.\";}catch{if(rpMsg)rpMsg.textContent=\"Invalid JSON file.\";}ev.target.value=\"\";});refreshRp();}const coachPanel=document.getElementById(\"coach-panel\");if(coachPanel&&!document.getElementById(\"kc-creator-pack\")){const cCard=document.createElement(\"div\");cCard.id=\"kc-creator-pack\";cCard.className=\"coach-card\";cCard.innerHTML='<h4>\\u2728 Full Creator Pack (All-in-One)</h4><p class=\"coach-note\">Bundle &amp; share your Board Setup + Piece Rules + Custom AI Profiles in one portable JSON file.</p><div class=\"coach-row\"><button type=\"button\" id=\"kc-pack-exp\" class=\"c-btn primary\">Export Creator Pack</button><button type=\"button\" id=\"kc-pack-imp\" class=\"c-btn\">Import Creator Pack</button><input type=\"file\" id=\"kc-pack-file\" accept=\".json,application/json\" hidden></div>';coachPanel.appendChild(cCard);document.getElementById(\"kc-pack-exp\")?.addEventListener(\"click\",()=>{const packName=(document.getElementById(\"coach-prof-name\")?.value||\"\").trim()||\"khmer-chess-creator-pack\";dlJson(packName,{kind:\"khmer-chess-creator-pack\",version:1,name:packName,exportedAt:new Date().toISOString(),boardSetup:ctx.io(),lessonProfiles:ctx.Ri,activeRuleProfile:{name:ctx.getTs(),pieceRules:ctx.tf(ctx.nn),endgame:{...ctx.fn}},ruleProfiles:loadRuleProfiles(),aiProfiles:ctx.v});toast(\"Exported Full Creator Pack!\",\"ok\",3000);});const pf=document.getElementById(\"kc-pack-file\");document.getElementById(\"kc-pack-imp\")?.addEventListener(\"click\",()=>pf?.click());pf?.addEventListener(\"change\",async ev=>{const f=ev.target.files?.[0];if(!f)return;try{const d=JSON.parse(await f.text());let parts=[];if(d?.boardSetup?.pieces?.length){ctx.setCoachSetup(JSON.parse(JSON.stringify(d.boardSetup)));ctx.ss(d.boardSetup);parts.push(\"board\");}if(Array.isArray(d?.lessonProfiles)&&d.lessonProfiles.length){for(const lp of d.lessonProfiles){if(lp?.setup?.pieces?.length&&!ctx.Ri.some(x=>x.id===lp.id))ctx.Ri.push(lp);}ctx.yc();ctx.ei();parts.push(\"lessons\");}if(d?.activeRuleProfile?.pieceRules){ctx.Cf(d.activeRuleProfile);ctx.Pf();parts.push(\"rules\");}if(Array.isArray(d?.ruleProfiles)&&d.ruleProfiles.length){const curR=loadRuleProfiles();for(const rp of d.ruleProfiles){if(rp?.pieceRules&&!curR.some(x=>x.id===rp.id))curR.push(rp);}saveRuleProfiles(curR);}if(Array.isArray(d?.aiProfiles)&&d.aiProfiles.length){for(const ap of d.aiProfiles){if(ap?.name&&!ctx.v.some(x=>x.id===ap.id))ctx.v.push(ap);}ctx.we();ctx.ro();populateAvaSelects(ctx);parts.push(\"AIs\");}ctx.St();ctx.Ie();render2d(true);toast(parts.length?\"Imported Creator Pack (\"+parts.join(\", \")+\")\":\"No valid Creator Pack data found\",parts.length?\"ok\":\"err\",3800);}catch{toast(\"Invalid Creator Pack JSON\",\"err\",3500);}ev.target.value=\"\";});}}function toggle(){on=!on;try{localStorage.setItem(KEY,on?\"1\":\"0\");}catch{}syncBtn();if(on){updateLabels();window.__khmerLabelsCtx?.()?.Ie?.();}}function cycleVm(){vm=vm===\"3d\"?\"pad\":vm===\"pad\"?\"2d\":\"3d\";try{localStorage.setItem(VM_KEY,vm);}catch{}syncVm();window.__khmerLabelsCtx?.()?.Ie?.();}btn.addEventListener(\"click\",toggle);vmBtn?.addEventListener(\"click\",cycleVm);document.getElementById(\"sim-reset\")?.addEventListener(\"click\",()=>{stopAiVsAi(false);clearSave();},true);document.getElementById(\"go-new\")?.addEventListener(\"click\",()=>{stopAiVsAi(false);clearSave();},true);document.querySelectorAll(\"button[data-sim-ai]\").forEach(b=>b.addEventListener(\"click\",()=>{stopAiVsAi(true);localOppSide=null;}));window.addEventListener(\"beforeunload\",()=>{const ctx=window.__khmerLabelsCtx&&window.__khmerLabelsCtx();saveNow(ctx);});document.addEventListener(\"visibilitychange\",()=>{if(document.hidden){const ctx=window.__khmerLabelsCtx&&window.__khmerLabelsCtx();saveNow(ctx);}});document.querySelectorAll(\".lang-switch button[data-lang]\").forEach(b=>b.addEventListener(\"click\",()=>setTimeout(()=>{syncBtn();syncPadCtrls();render2d(true);},0)));document.addEventListener(\"keydown\",e=>{if(e.metaKey||e.ctrlKey||e.altKey)return;const tag=(e.target?.tagName||\"\").toUpperCase();if(tag===\"INPUT\"||tag===\"TEXTAREA\"||tag===\"SELECT\")return;if(e.key===\"l\"||e.key===\"L\"){toggle();return;}if(e.key===\"v\"||e.key===\"V\"){cycleVm();return;}if(vm===\"3d\")return;const ctx=window.__khmerLabelsCtx&&window.__khmerLabelsCtx();const flip=!!ctx?.getState?.()?.Mt,dir=flip?-1:1;let moved=false;if(e.key===\"ArrowUp\"||e.key===\"w\"||e.key===\"W\"){curR=Math.max(0,Math.min(7,curR+dir));moved=true;}else if(e.key===\"ArrowDown\"||e.key===\"s\"||e.key===\"S\"){curR=Math.max(0,Math.min(7,curR-dir));moved=true;}else if(e.key===\"ArrowRight\"||e.key===\"d\"||e.key===\"D\"){curC=Math.max(0,Math.min(7,curC+dir));moved=true;}else if(e.key===\"ArrowLeft\"||e.key===\"a\"||e.key===\"A\"){curC=Math.max(0,Math.min(7,curC-dir));moved=true;}else if(e.key===\"Enter\"||e.key===\" \"){e.preventDefault();ctx?.tapSquare?.(curC,curR);render2d(true);return;}if(moved){e.preventDefault();render2d(true);}});applyBoardTheme();syncBtn();syncVm();syncVmCapsule();const boot=setInterval(()=>{if(document.body.dataset.ready===\"true\"){const ctx=window.__khmerLabelsCtx&&window.__khmerLabelsCtx();tryRestore();ensureFlatSprites(ctx);initProfileStudios();initCleanTabsAndRank(ctx);initBoardThemes();initVisitCounter();populateAvaSelects(ctx);syncVmCapsule();updateLabels();render2d(true);clearInterval(boot);}},200);setTimeout(()=>clearInterval(boot),15000);})();</script>";
async function getSiteVisitStats(db) {
  const today = nowIso().slice(0, 10);
  try {
    const [totRow, dayRow, cRes, dRes] = await Promise.all([
      db.prepare("SELECT COALESCE(SUM(visits), 0) AS total FROM site_visits_country").first(),
      db.prepare("SELECT COALESCE(visits, 0) AS today FROM site_visits_daily WHERE day = ?").bind(today).first(),
      db.prepare("SELECT country, visits FROM site_visits_country ORDER BY visits DESC LIMIT 24").all(),
      db.prepare("SELECT day, visits FROM site_visits_daily ORDER BY day DESC LIMIT 14").all()
    ]);
    return {
      total: Number(totRow?.total || 0),
      today: Number(dayRow?.today || 0),
      countries: (cRes.results || []).map((r) => ({ country: String(r.country || "XX"), visits: Number(r.visits || 0) })),
      recent_days: (dRes.results || []).map((r) => ({ day: String(r.day || ""), visits: Number(r.visits || 0) }))
    };
  } catch {
    return { total: 0, today: 0, countries: [], recent_days: [] };
  }
}
__name(getSiteVisitStats, "getSiteVisitStats");
var KC_GUEST1_TARGET = 'if(ze.provider==="khmer_credits"&&!xt){Se=!1,$e="Sign in required",Fe={kind:"err",text:"Sign in / Connect Cloud AI"};let G=w("cloud-modal");G&&G.hidden&&w("cloud-pop-toggle")?.click(),St();return}';
var KC_GUEST1_REPLACE = 'if((ze.provider==="khmer_credits"&&!xt)||(et==="custom"&&oe()?.engine==="local")){let lf2=window.__khmerPickLocalGuest&&window.__khmerPickLocalGuest();if(lf2&&lf2.mv&&f===at&&!Ne&&Ut.mode==="simulator"&&ue===Ee&&!uc()){let J2=K[lf2.mv.fromRow]?.[lf2.mv.fromCol];$e="Free Local AI ("+lf2.lbl+")";Fe={kind:"local",text:"\\u2699 "+lf2.lbl};Se=!1;J2&&J2.finish===ue?Rh(J2,lf2.mv.toCol,lf2.mv.toRow):St();return}Se=!1,St();return}';
var KC_GUEST2_TARGET = '}else{Se=!1,$e="Cloud AI required",Fe={kind:"err",text:"Sign in / Connect Cloud AI"};let ce=w("cloud-modal");ce&&ce.hidden&&w("cloud-pop-toggle")?.click(),St();return}';
var KC_GUEST2_REPLACE = '}else{let lf2=window.__khmerPickLocalGuest&&window.__khmerPickLocalGuest();if(lf2&&lf2.mv){b=lf2.mv;$e="Free Local AI ("+lf2.lbl+")";Fe={kind:"local",text:"\\u2699 "+lf2.lbl};}else{Se=!1,St();return}}';
function patchIndexHtmlResponse(res) {
  let buf = "", patchedHook = false, patchedTouch = false, patchedG1 = false, patchedG2 = false;
  const maxKeep = Math.max(KC_HOOK_TARGET.length, KC_TOUCH_TARGET.length, KC_GUEST1_TARGET.length, KC_GUEST2_TARGET.length) + 16;
  const rw = new HTMLRewriter()
    .on("head", { element(el) { el.append(KC_LABEL_CSS_INNER, { html: true }); } })
    .on("div.stage-actions", { element(el) { el.prepend(KC_LABEL_BTN_INNER, { html: true }); el.append(KC_GITHUB_BTN_INNER, { html: true }); } })
    .on("script:not([type])", {
      text(chunk) {
        if (patchedHook && patchedTouch && patchedG1 && patchedG2) return;
        buf += chunk.text;
        if (!patchedHook) {
          const idx = buf.indexOf(KC_HOOK_TARGET);
          if (idx !== -1) {
            buf = buf.slice(0, idx) + KC_HOOK_REPLACE + buf.slice(idx + KC_HOOK_TARGET.length);
            patchedHook = true;
          }
        }
        if (!patchedTouch) {
          const idx2 = buf.indexOf(KC_TOUCH_TARGET);
          if (idx2 !== -1) {
            buf = buf.slice(0, idx2) + KC_TOUCH_REPLACE + buf.slice(idx2 + KC_TOUCH_TARGET.length);
            patchedTouch = true;
          }
        }
        if (!patchedG1) {
          const idx3 = buf.indexOf(KC_GUEST1_TARGET);
          if (idx3 !== -1) {
            buf = buf.slice(0, idx3) + KC_GUEST1_REPLACE + buf.slice(idx3 + KC_GUEST1_TARGET.length);
            patchedG1 = true;
          }
        }
        if (!patchedG2) {
          const idx4 = buf.indexOf(KC_GUEST2_TARGET);
          if (idx4 !== -1) {
            buf = buf.slice(0, idx4) + KC_GUEST2_REPLACE + buf.slice(idx4 + KC_GUEST2_TARGET.length);
            patchedG2 = true;
          }
        }
        if (patchedHook && patchedTouch && patchedG1 && patchedG2) {
          chunk.replace(buf, { html: true });
          buf = "";
        } else if (chunk.lastInTextNode) {
          chunk.replace(buf, { html: true });
          buf = "";
        } else if (buf.length > maxKeep) {
          const cut = buf.length - maxKeep;
          chunk.replace(buf.slice(0, cut), { html: true });
          buf = buf.slice(cut);
        } else {
          chunk.remove();
        }
      }
    })
    .on("body", { element(el) { el.append(KC_LABEL_SCRIPT_INNER, { html: true }); } });
  const out = rw.transform(res);
  const headers = new Headers(out.headers);
  headers.set("Cache-Control", "no-store");
  headers.delete("Content-Length");
  headers.delete("ETag");
  return new Response(out.body, { status: out.status, headers });
}

var index_default = {
  async fetch(request, env) {
    const url = new URL(request.url);
    const path = url.pathname;
    const method = request.method.toUpperCase();
    const isApi = path.startsWith("/api/") || path.startsWith("/ai/");
    if (method === "OPTIONS" && isApi) {
      return new Response(null, { status: 204, headers: corsHeadersFor(request) });
    }
    const resp = await handleWorkerRequest(request, env, url, path, method);
    return isApi ? withCors(request, resp) : resp;
  }
};
async function handleWorkerRequest(request, env, url, path, method) {
    const db = env.DB;
    if (method === "GET") {
      if (path === "/api/auth/google") {
        const cid = (env.KC_GOOGLE_CLIENT_ID || "").trim();
        const csec = (env.KC_GOOGLE_CLIENT_SECRET || "").trim();
        if (!cid || !csec) {
          return jsonResp({ ok: false, error: "Google Sign-In is not configured." }, 503);
        }
        const verifier = randomToken(48);
        const challenge = await sha256Base64Url(verifier);
        const state = "kc_g_" + randomToken(20);
        const exp = nowSec() + 900;
        await db.prepare("DELETE FROM oauth_states WHERE expires_at <= ?").bind(nowSec()).run();
        await db.prepare("INSERT INTO oauth_states(state, verifier, expires_at) VALUES(?,?,?)").bind(state, verifier, exp).run();
        const redirectUri = (env.KC_GOOGLE_REDIRECT_URI || `${url.origin}/`).trim();
        const authParams = new URLSearchParams({
          client_id: cid,
          redirect_uri: redirectUri,
          response_type: "code",
          scope: "openid email profile",
          code_challenge: challenge,
          code_challenge_method: "S256",
          state,
          prompt: "select_account"
        });
        return Response.redirect(`https://accounts.google.com/o/oauth2/v2/auth?${authParams.toString()}`, 302);
      }
      if ((path === "/" || path === "/index.html" || path === "/api/auth/google/callback") && url.searchParams.get("code") && (url.searchParams.get("state") || "").startsWith("kc_g_")) {
        const code = (url.searchParams.get("code") || "").trim();
        const state = (url.searchParams.get("state") || "").trim();
        const pending = await db.prepare("SELECT verifier, expires_at FROM oauth_states WHERE state = ?").bind(state).first();
        if (pending) await db.prepare("DELETE FROM oauth_states WHERE state = ?").bind(state).run();
        let errMsg = "";
        let tok = "";
        let uname = "";
        if (!pending || pending.expires_at <= nowSec()) {
          errMsg = "Google sign-in session expired \u2014 please try again.";
        } else {
          try {
            const cid = (env.KC_GOOGLE_CLIENT_ID || "").trim();
            const csec = (env.KC_GOOGLE_CLIENT_SECRET || "").trim();
            const redirectUri = (env.KC_GOOGLE_REDIRECT_URI || `${url.origin}/`).trim();
            const form = new URLSearchParams({
              code,
              client_id: cid,
              client_secret: csec,
              redirect_uri: redirectUri,
              grant_type: "authorization_code",
              code_verifier: pending.verifier
            });
            const tresp = await fetch("https://oauth2.googleapis.com/token", {
              method: "POST",
              headers: { "Content-Type": "application/x-www-form-urlencoded", Accept: "application/json" },
              body: form.toString()
            });
            const tdata = await tresp.json();
            const accessTok = String(tdata.access_token || "").trim();
            if (!accessTok) throw new Error("Missing Google access_token");
            const uresp = await fetch("https://www.googleapis.com/oauth2/v3/userinfo", {
              headers: { Authorization: `Bearer ${accessTok}` }
            });
            const uinfo = await uresp.json();
            const email = String(uinfo.email || "").trim().toLowerCase();
            if (!email) throw new Error("Google account did not return an email");
            const gSub = String(uinfo.sub || "").trim();
            const gName = String(uinfo.name || "").trim();
            const gPic = String(uinfo.picture || "").trim();
            const baseName = (gName || email.split("@")[0]).trim().toLowerCase();
            const cleanName = baseName.replace(/[^a-z0-9._-]/g, "").slice(0, 22) || "player";
            const row = await db.prepare("SELECT * FROM users WHERE (google_sub != '' AND google_sub = ?) OR email = ?").bind(gSub, email).first();
            const now = nowIso();
            const isAdm = adminEmailSet(env).has(email);
            const roleVal = isAdm ? "admin" : "user";
            let uid;
            if (row) {
              if (!isAdm && !row.is_active) throw new Error("Account is suspended.");
              uid = Number(row.id);
              uname = String(row.username);
              await db.prepare(
                "UPDATE users SET auth_provider='google', google_sub=?, display_name=?, avatar_url=?, role=?, is_active=CASE WHEN ?=1 THEN 1 ELSE is_active END, last_seen_at=? WHERE id=?"
              ).bind(gSub, gName || row.display_name || "", gPic || row.avatar_url || "", roleVal, isAdm ? 1 : 0, now, uid).run();
            } else {
              let cand = cleanName;
              const exists = await db.prepare("SELECT 1 FROM users WHERE username = ?").bind(cand).first();
              if (exists) cand = `${cleanName}_${randomHex(2)}`;
              const apiKey = "kc_live_" + randomHex(16);
              const starter = (await getSettings(db, env)).starter_credits;
              const pwHash = await hashPassword(randomToken(24));
              const ins = await db.prepare(
                "INSERT INTO users(username,email,password_hash,api_key,credits,role,is_active,auth_provider,google_sub,display_name,avatar_url,created_at,last_seen_at) VALUES(?,?,?,?,?,?,1,'google',?,?,?,?,?)"
              ).bind(cand, email, pwHash, apiKey, starter, roleVal, gSub, gName, gPic, now, now).run();
              uid = Number(ins.meta.last_row_id);
              uname = cand;
            }
            tok = await createSession(db, uid);
          } catch (e) {
            errMsg = e?.message || String(e);
          }
        }
        if (tok) {
          const safeTok = JSON.stringify(tok);
          return htmlResp(`<!doctype html><html><head><meta charset="utf-8"><title>Signed in \xB7 Khmer Chess 3D</title></head>
<body style="font-family:system-ui,sans-serif;background:#f5eee0;color:#2b1e16;display:grid;place-items:center;min-height:100vh;margin:0">
<p>Signed in as <strong>@${uname}</strong> \u2014 redirecting\u2026</p>
<script>
try{localStorage.setItem('khmer-chess-session-v1',${safeTok});}catch(_){}
if(window.opener){try{window.opener.postMessage({type:'kc-google-auth',ok:true,token:${safeTok}},window.location.origin);}catch(_){}window.close();}
else{window.location.replace('/');}
<\/script></body></html>`);
        }
        return htmlResp(`<!doctype html><html><head><meta charset="utf-8"><title>Sign-In Error</title></head>
<body style="font-family:system-ui,sans-serif;background:#f5eee0;color:#9b1c1c;display:grid;place-items:center;min-height:100vh;margin:0">
<div style="text-align:center"><h3>Google Sign-In Failed</h3><p>${errMsg}</p><a href="/" style="color:#2b1e16">\u2190 Back to Khmer Chess</a></div></body></html>`);
      }
      if (path === "/" || path === "/index.html") {
        const res = await env.ASSETS.fetch(new Request(new URL("/index.html", url.origin), request));
        return res.ok ? patchIndexHtmlResponse(res) : res;
      }
      if (path === "/admin") {
        const res = await env.ASSETS.fetch(new Request(new URL("/admin.html", url.origin), request));
        const headers = new Headers(res.headers);
        headers.set("Cache-Control", "no-store");
        return new Response(res.body, { status: res.status, headers });
      }
      if (path === "/api/health") {
        const models = await getEnabledModels(db, env);
        return jsonResp({ ok: true, mode: "cloudflare", router_models: models.length });
      }
      if (path === "/api/visits") {
        const stats = await getSiteVisitStats(db);
        return jsonResp({ ok: true, ...stats });
      }
      if (path === "/api/auth/me") {
        const tok = (request.headers.get("X-Session-Token") || "").trim();
        const kcKey = (request.headers.get("X-KC-Key") || "").trim();
        const u = await getUserByTokenOrKey(db, tok, kcKey);
        if (!u) return jsonResp({ ok: false, user: null });
        const isAdm = isSuperAdmin(u, env);
        const agg = await db.prepare("SELECT COALESCE(SUM(prompt_tokens),0) AS in_tok, COALESCE(SUM(completion_tokens),0) AS out_tok FROM usage_logs WHERE user_id = ?").bind(u.id).first();
        const recent = await db.prepare("SELECT model, prompt_tokens, completion_tokens, credits_used, latency_ms, created_at FROM usage_logs WHERE user_id = ? ORDER BY id DESC LIMIT 5").bind(u.id).all();
        return jsonResp({
          ok: true,
          user: {
            id: u.id,
            username: u.username,
            email: u.email,
            display_name: u.display_name || u.username,
            avatar_url: u.avatar_url || "",
            auth_provider: u.auth_provider || "local",
            role: isAdm ? "admin" : u.role || "user",
            unlimited: isAdm,
            api_key: u.api_key,
            credits: u.credits,
            total_moves: u.total_moves,
            total_in_tokens: Number(agg?.in_tok || 0),
            total_out_tokens: Number(agg?.out_tok || 0),
            recent_logs: recent.results || [],
            is_active: isAdm ? true : Boolean(u.is_active)
          }
        });
      }
      if (path === "/ai/providers") {
        return jsonResp({
          ok: true,
          mode: "production",
          google_oauth: Boolean((env.KC_GOOGLE_CLIENT_ID || "").trim() && (env.KC_GOOGLE_CLIENT_SECRET || "").trim()),
          active_provider: "khmer_credits",
          connected_providers: ["khmer_credits"],
          providers: BYOK_PROVIDERS
        });
      }
      if (path === "/ai/providers/models") {
        const pid = (url.searchParams.get("provider") || "khmer_credits").trim().toLowerCase();
        if (pid === "khmer_credits") {
          const models = await getEnabledModels(db, env);
          return jsonResp({ ok: true, provider: pid, connected: true, models });
        }
        if (pid === "kie") {
          return jsonResp({ ok: true, provider: pid, connected: true, models: KIE_MODELS });
        }
        const byokKey = (request.headers.get("X-BYOK-Key") || "").trim();
        const isRayuKey = byokKey.startsWith("rayu_sk_");
        let meta = isRayuKey ? BYOK_PROVIDERS.rayu : BYOK_PROVIDERS[pid];
        if (!meta && pid === "custom") {
          const customBase = (url.searchParams.get("base_url") || request.headers.get("X-BYOK-Base-Url") || "").trim().replace(/\/+$/, "");
          try {
            const parsedCustom = new URL(customBase);
            if (ALLOWED_BYOK_HOSTS.has(parsedCustom.hostname.toLowerCase())) {
              meta = { id: "custom", base_url: customBase, kind: "openai" };
            }
          } catch {
          }
        }
        if (!meta || !byokKey) {
          return jsonResp({ ok: true, provider: pid, connected: false, models: [], message: "Enter your API key to load models" });
        }
        const hdrs = { "User-Agent": "KhmerChess3D/1.0", Accept: "application/json" };
        if (meta.kind === "anthropic") {
          hdrs["x-api-key"] = byokKey;
          hdrs["anthropic-version"] = "2023-06-01";
        } else {
          hdrs["Authorization"] = `Bearer ${byokKey}`;
        }
        try {
          const resp = await fetch(`${meta.base_url}/models`, { headers: hdrs });
          if (!resp.ok) {
            const errTxt = (await resp.text()).slice(0, 200);
            return jsonResp({ ok: false, provider: pid, connected: false, models: [], error: errTxt || `HTTP ${resp.status}` });
          }
          const raw = await resp.json();
          const items = Array.isArray(raw?.data) ? raw.data : [];
          const models = [];
          for (const m of items) {
            let mid = String(typeof m === "object" && m ? m.id || "" : m).trim();
            if (mid.startsWith("models/")) mid = mid.slice(7);
            if (!mid) continue;
            if (pid === "openai" && !isRayuKey && ["embedding", "whisper", "tts", "dall-e", "moderation"].some((b) => mid.includes(b))) continue;
            if (!models.includes(mid)) models.push(mid);
          }
          models.sort().reverse();
          return jsonResp({ ok: true, provider: pid, connected: true, models: models.slice(0, 150) });
        } catch (e) {
          return jsonResp({ ok: false, provider: pid, models: [], error: e?.message || String(e) });
        }
      }
      if (path === "/api/admin/users") {
        const bucket = `admin:${clientIp(request)}`;
        const [locked, waitS] = await checkLockout(db, bucket);
        if (locked) {
          return jsonResp({ ok: false, error: `Too many failed admin attempts. Try again in ${Math.max(1, Math.ceil(waitS / 60))} min.` }, 429);
        }
        if (!await checkAdmin(request, db, env)) {
          const [rem, nowLocked] = await recordLoginFailure(db, env, bucket);
          const lockMin = Math.max(1, Math.floor(Number(env.KC_LOCKOUT_SECONDS || "900") / 60));
          const msg = nowLocked ? `Too many failed attempts \u2014 locked for ${lockMin} min.` : `Unauthorized (${rem} attempts left)`;
          return jsonResp({ ok: false, error: msg }, nowLocked ? 429 : 401);
        }
        await clearLoginFailures(db, bucket);
        const usersRes = await db.prepare("SELECT id,username,email,display_name,avatar_url,auth_provider,google_sub,api_key,credits,role,is_active,total_moves,created_at,last_seen_at FROM users ORDER BY id DESC").all();
        const users = (usersRes.results || []).map((d) => {
          const isAdm = isSuperAdmin(d, env);
          return {
            ...d,
            role: isAdm ? "admin" : d.role,
            is_active: isAdm ? 1 : d.is_active,
            unlimited: isAdm
          };
        });
        const logsRes = await db.prepare("SELECT l.id,u.username,l.model,l.prompt_tokens,l.cached_tokens,l.completion_tokens,l.base_cost_usd,l.fee_usd,l.total_cost_usd,l.token_source,l.credits_used,l.latency_ms,l.created_at FROM usage_logs l JOIN users u ON u.id=l.user_id ORDER BY l.id DESC LIMIT 60").all();
        const pricesRes = await db.prepare("SELECT model,input_per_1m,cached_input_per_1m,output_per_1m,fee_pct,source,is_enabled,updated_at FROM price_book ORDER BY model ASC").all();
        const settings = await getSettings(db, env);
        const agg = await db.prepare("SELECT COUNT(*) AS calls, COALESCE(SUM(prompt_tokens),0) AS in_tok, COALESCE(SUM(completion_tokens),0) AS out_tok, COALESCE(SUM(base_cost_usd),0) AS base_usd, COALESCE(SUM(fee_usd),0) AS fee_usd, COALESCE(SUM(total_cost_usd),0) AS total_usd, COALESCE(SUM(credits_used),0) AS credits_spent FROM usage_logs").first();
        const byDayRes = await db.prepare("SELECT substr(created_at,1,10) AS day, COUNT(*) AS calls, COALESCE(SUM(prompt_tokens),0) AS in_tokens, COALESCE(SUM(completion_tokens),0) AS out_tokens, ROUND(COALESCE(SUM(base_cost_usd),0),6) AS base_usd, ROUND(COALESCE(SUM(fee_usd),0),6) AS fee_usd, ROUND(COALESCE(SUM(total_cost_usd),0),6) AS total_usd, COALESCE(SUM(credits_used),0) AS credits, CAST(COALESCE(AVG(latency_ms),0) AS INTEGER) AS avg_ms FROM usage_logs GROUP BY substr(created_at,1,10) ORDER BY day DESC LIMIT 14").all();
        const byDay = [...byDayRes.results || []].reverse();
        const byModelRes = await db.prepare("SELECT model, COUNT(*) AS calls, COALESCE(SUM(prompt_tokens),0) AS in_tokens, COALESCE(SUM(completion_tokens),0) AS out_tokens, ROUND(COALESCE(SUM(base_cost_usd),0),6) AS base_usd, ROUND(COALESCE(SUM(fee_usd),0),6) AS fee_usd, ROUND(COALESCE(SUM(total_cost_usd),0),6) AS total_usd, COALESCE(SUM(credits_used),0) AS credits, CAST(COALESCE(AVG(latency_ms),0) AS INTEGER) AS avg_ms FROM usage_logs GROUP BY model ORDER BY calls DESC").all();
        const lockoutsRes = await db.prepare("SELECT bucket, fail_count, locked_until FROM login_attempts ORDER BY locked_until DESC, fail_count DESC").all();
        const stIn = await db.prepare("SELECT COALESCE(SUM(usd_amount),0) AS usd, COALESCE(SUM(provider_credits),0) AS pcr, COALESCE(SUM(app_credits),0) AS acr FROM stock_ledger WHERE kind='in'").first();
        const stOut = await db.prepare("SELECT COALESCE(SUM(usd_amount),0) AS usd, COALESCE(SUM(provider_credits),0) AS pcr, COALESCE(SUM(app_credits),0) AS acr FROM stock_ledger WHERE kind='out'").first();
        const stockRowsRes = await db.prepare("SELECT id,kind,provider,usd_amount,provider_credits,app_credits,note,created_at FROM stock_ledger ORDER BY id DESC LIMIT 40").all();
        const allocRow = await db.prepare("SELECT COALESCE(SUM(credits),0) AS acr FROM users WHERE role != 'admin'").first();
        const walletRes = await db.prepare("SELECT w.id,w.user_id,u.username,w.kind,w.amount,w.balance_before,w.balance_after,w.note,w.created_at FROM wallet_transactions w JOIN users u ON u.id=w.user_id ORDER BY w.id DESC LIMIT 60").all();
        const inUsd = Number(stIn?.usd || 0);
        const outUsd = Number(stOut?.usd || 0);
        const burnedBaseUsd = Number(agg?.base_usd || 0);
        const remUsd = Number((inUsd - outUsd - burnedBaseUsd).toFixed(6));
        const inPcr = Number(stIn?.pcr || 0);
        const outPcr = Number(stOut?.pcr || 0);
        const burnedPcr = burnedBaseUsd / 5e-3;
        const remPcr = Number((inPcr - outPcr - burnedPcr).toFixed(2));
        return jsonResp({
          ok: true,
          users,
          logs: logsRes.results || [],
          price_book: pricesRes.results || [],
          settings,
          stats: {
            total_users: users.length,
            active_users: users.filter((x) => x.is_active).length,
            total_calls: Number(agg?.calls || 0),
            total_in_tokens: Number(agg?.in_tok || 0),
            total_out_tokens: Number(agg?.out_tok || 0),
            base_cost_usd: Number(Number(agg?.base_usd || 0).toFixed(6)),
            fee_profit_usd: Number(Number(agg?.fee_usd || 0).toFixed(6)),
            total_billed_usd: Number(Number(agg?.total_usd || 0).toFixed(6)),
            credits_spent: Number(agg?.credits_spent || 0)
          },
          stock: {
            stock_in_usd: Number(inUsd.toFixed(4)),
            stock_in_provider_cr: Number(inPcr.toFixed(2)),
            stock_out_usd: Number(outUsd.toFixed(4)),
            burned_base_usd: Number(burnedBaseUsd.toFixed(6)),
            burned_provider_cr: Number(burnedPcr.toFixed(2)),
            remaining_usd: remUsd,
            remaining_provider_cr: remPcr,
            allocated_user_credits: Number(allocRow?.acr || 0),
            ledger: stockRowsRes.results || []
          },
          wallet_logs: walletRes.results || [],
          analytics: { by_day: byDay, by_model: byModelRes.results || [] },
          lockouts: lockoutsRes.results || [],
          site_visits: await getSiteVisitStats(db),
          credits_per_usd: settings.credits_per_usd,
          default_fee_pct: settings.platform_fee_pct
        });
      }
      if (path === "/api/admin/router_models") {
        if (!await checkAdmin(request, db, env)) return jsonResp({ ok: false, error: "Unauthorized" }, 401);
        const models = await getEnabledModels(db, env);
        return jsonResp({ ok: true, models });
      }
      if (path === "/api/admin/providers") {
        if (!await checkAdmin(request, db, env)) return jsonResp({ ok: false, error: "Unauthorized" }, 401);
        const rows = await listAiProviders(db);
        return jsonResp({ ok: true, providers: rows.map(formatProviderRow) });
      }
      if (path.startsWith("/ai/") || path.startsWith("/deploy/") || path.startsWith("/viewer-source/")) {
        return jsonResp({ ok: false, error: "Forbidden" }, 403);
      }
      return env.ASSETS.fetch(request);
    }
    if (method === "POST") {
      const body = await readJsonBody(request);
      if (path === "/api/visits/hit") {
        const rawCc = String(request.cf?.country || request.headers.get("CF-IPCountry") || "XX").trim().toUpperCase();
        const cc = /^[A-Z]{2}$/.test(rawCc) ? rawCc : "XX";
        const today = nowIso().slice(0, 10);
        const ts = nowIso();
        try {
          await Promise.all([
            db.prepare("INSERT INTO site_visits_country(country, visits, updated_at) VALUES(?, 1, ?) ON CONFLICT(country) DO UPDATE SET visits = visits + 1, updated_at = excluded.updated_at").bind(cc, ts).run(),
            db.prepare("INSERT INTO site_visits_daily(day, visits, updated_at) VALUES(?, 1, ?) ON CONFLICT(day) DO UPDATE SET visits = visits + 1, updated_at = excluded.updated_at").bind(today, ts).run()
          ]);
        } catch {}
        const stats = await getSiteVisitStats(db);
        return jsonResp({ ok: true, country: cc, ...stats });
      }
      if (path === "/api/auth/register") {
        return jsonResp({ ok: false, error: "Please sign up with Google, or contact Admin (facebook.com/ieng.pho) for an account." }, 403);
      }
      if (path === "/api/auth/login") {
        const ident = String(body.username || body.email || "").trim().toLowerCase();
        const password = String(body.password || "");
        const ipBucket = `ip:${clientIp(request)}`;
        const userBucket = `user:${ident}`;
        for (const b of [ipBucket, userBucket]) {
          const [locked, waitS] = await checkLockout(db, b);
          if (locked) {
            return jsonResp({ ok: false, error: `Max 5 login attempts reached. Locked for ${Math.max(1, Math.ceil(waitS / 60))} min.` }, 429);
          }
        }
        const u = await db.prepare("SELECT * FROM users WHERE username = ? OR email = ?").bind(ident, ident).first();
        if (!u || !await verifyPassword(password, String(u.password_hash || ""))) {
          const [remIp, lockedIp] = await recordLoginFailure(db, env, ipBucket);
          const [remU, lockedU] = await recordLoginFailure(db, env, userBucket);
          if (lockedU && u && (u.auth_provider || "local") === "local") {
            await db.prepare("UPDATE users SET is_active = 0 WHERE id = ?").bind(u.id).run();
          }
          const rem = Math.min(remIp, remU);
          const nowLocked = lockedIp || lockedU;
          const msg = nowLocked ? "Max 5 attempts exceeded \u2014 account locked. Contact Admin." : `Invalid username/email or password (${rem} attempts left).`;
          return jsonResp({ ok: false, error: msg }, nowLocked ? 429 : 401);
        }
        if (!u.is_active) {
          return jsonResp({ ok: false, error: "Account is inactive \u2014 contact Admin (facebook.com/ieng.pho) to activate." }, 403);
        }
        await clearLoginFailures(db, ipBucket);
        await clearLoginFailures(db, userBucket);
        const tok = await createSession(db, Number(u.id));
        await db.prepare("UPDATE users SET last_seen_at = ? WHERE id = ?").bind(nowIso(), u.id).run();
        return jsonResp({
          ok: true,
          token: tok,
          user: {
            id: u.id,
            username: u.username,
            email: u.email,
            api_key: u.api_key,
            credits: u.credits,
            total_moves: u.total_moves
          }
        });
      }
      if (path === "/api/auth/logout") {
        const tok = (request.headers.get("X-Session-Token") || "").trim();
        if (tok) await db.prepare("DELETE FROM sessions WHERE token = ?").bind(tok).run();
        return jsonResp({ ok: true });
      }
      if (path === "/api/admin/topup") {
        if (!await checkAdmin(request, db, env)) return jsonResp({ ok: false, error: "Unauthorized" }, 401);
        const uid = Number(body.user_id || 0);
        let kind;
        let amt;
        let delta;
        if ("kind" in body && "amount" in body) {
          kind = String(body.kind || "credit").trim().toLowerCase();
          amt = Math.max(0, Math.floor(Number(body.amount || 0)));
          delta = kind === "debit" ? -amt : amt;
        } else {
          delta = Math.floor(Number(body.delta || 0));
          kind = delta < 0 ? "debit" : "credit";
          amt = Math.abs(delta);
        }
        const note = String(body.note || "").trim().slice(0, 120);
        if (amt <= 0) return jsonResp({ ok: false, error: "Amount must be > 0" }, 400);
        const curRow = await db.prepare("SELECT id,username,credits,is_active FROM users WHERE id = ?").bind(uid).first();
        if (!curRow) return jsonResp({ ok: false, error: "User not found" }, 404);
        const balBefore = Number(curRow.credits || 0);
        const balAfter = Math.max(0, balBefore + delta);
        await db.prepare("UPDATE users SET credits = ? WHERE id = ?").bind(balAfter, uid).run();
        await db.prepare("INSERT INTO wallet_transactions(user_id,kind,amount,balance_before,balance_after,note,created_at) VALUES(?,?,?,?,?,?,?)").bind(uid, kind, amt, balBefore, balAfter, note, nowIso()).run();
        const row = await db.prepare("SELECT id,username,credits,is_active FROM users WHERE id = ?").bind(uid).first();
        return jsonResp({ ok: true, user: row || null, kind, amount: amt, balance_before: balBefore, balance_after: balAfter });
      }
      if (path === "/api/admin/toggle_user") {
        if (!await checkAdmin(request, db, env)) return jsonResp({ ok: false, error: "Unauthorized" }, 401);
        const uid = Number(body.user_id || 0);
        const active = body.is_active ? 1 : 0;
        const targetRow = await db.prepare("SELECT username, email FROM users WHERE id = ?").bind(uid).first();
        if (targetRow && isSuperAdmin(targetRow, env) && !active) {
          await db.prepare("UPDATE users SET is_active = 1, role = 'admin' WHERE id = ?").bind(uid).run();
          return jsonResp({ ok: false, error: "Hardcoded Admin cannot be suspended." }, 403);
        }
        await db.prepare("UPDATE users SET is_active = ? WHERE id = ?").bind(active, uid).run();
        if (active && targetRow) {
          await db.prepare("DELETE FROM login_attempts WHERE bucket IN (?, ?)").bind(`user:${targetRow.username}`, `user:${targetRow.email}`).run();
        }
        return jsonResp({ ok: true });
      }
      if (path === "/api/admin/create_user") {
        if (!await checkAdmin(request, db, env)) return jsonResp({ ok: false, error: "Unauthorized" }, 401);
        const username = String(body.username || "").trim().toLowerCase();
        const email = String(body.email || `${username}@khmer-chess.user`).trim().toLowerCase();
        const password = String(body.password || randomToken(10));
        const credits = Math.floor(Number(body.credits ?? 100));
        const apiKey = "kc_live_" + randomHex(16);
        const now = nowIso();
        const pwHash = await hashPassword(password);
        try {
          await db.prepare("INSERT INTO users(username,email,password_hash,api_key,credits,role,is_active,auth_provider,created_at,last_seen_at) VALUES(?,?,?,?,?,'user',0,'local',?,?)").bind(username, email, pwHash, apiKey, credits, now, now).run();
        } catch {
          return jsonResp({ ok: false, error: "User already exists" }, 409);
        }
        return jsonResp({ ok: true, username, api_key: apiKey, credits, is_active: false });
      }
      if (path === "/api/admin/settings") {
        if (!await checkAdmin(request, db, env)) return jsonResp({ ok: false, error: "Unauthorized" }, 401);
        const now = nowIso();
        const updates = {
          credits_per_usd: String(Math.max(1, Math.floor(Number(body.credits_per_usd ?? 1e4)))),
          platform_fee_pct: String(Math.max(0, Math.min(500, Number(body.platform_fee_pct ?? 15)))),
          starter_credits: String(Math.max(0, Math.floor(Number(body.starter_credits ?? 0)))),
          max_login_attempts: String(Math.max(1, Math.min(20, Math.floor(Number(body.max_login_attempts ?? 5))))),
          lockout_minutes: String(Math.max(1, Math.min(1440, Math.floor(Number(body.lockout_minutes ?? 15)))))
        };
        for (const [k, v] of Object.entries(updates)) {
          if (Number.isNaN(Number(v))) return jsonResp({ ok: false, error: "Invalid setting values" }, 400);
          await db.prepare("INSERT INTO system_settings(key,value,updated_at) VALUES(?,?,?) ON CONFLICT(key) DO UPDATE SET value=excluded.value, updated_at=excluded.updated_at").bind(k, v, now).run();
        }
        for (const kf of PROVIDER_KEY_FIELDS) {
          if (kf in body && String(body[kf] || "").trim()) {
            await db.prepare("INSERT INTO system_settings(key,value,updated_at) VALUES(?,?,?) ON CONFLICT(key) DO UPDATE SET value=excluded.value, updated_at=excluded.updated_at").bind(kf, String(body[kf]).trim(), now).run();
          }
        }
        if (body.apply_fee_all) {
          await db.prepare("UPDATE price_book SET fee_pct = ?, updated_at = ?").bind(Number(updates.platform_fee_pct), now).run();
        }
        const st = await getSettings(db, env);
        return jsonResp({ ok: true, settings: st });
      }
      if (path === "/api/admin/price_book") {
        if (!await checkAdmin(request, db, env)) return jsonResp({ ok: false, error: "Unauthorized" }, 401);
        const model = String(body.model || "").trim();
        if (!model) return jsonResp({ ok: false, error: "Model is required" }, 400);
        const pIn = Math.max(0, Number(body.input_per_1m ?? 0));
        const pCached = Math.max(0, Number(body.cached_input_per_1m ?? 0));
        const pOut = Math.max(0, Number(body.output_per_1m ?? 0));
        const feePct = Math.max(0, Math.min(500, Number(body.fee_pct ?? 15)));
        if ([pIn, pCached, pOut, feePct].some((x) => Number.isNaN(x))) {
          return jsonResp({ ok: false, error: "Invalid numeric pricing values" }, 400);
        }
        const isEnabled = body.is_enabled === void 0 ? 1 : body.is_enabled ? 1 : 0;
        const source = String(body.source || "kie.ai").trim().slice(0, 32);
        await db.prepare(
          "INSERT INTO price_book(model,input_per_1m,cached_input_per_1m,output_per_1m,fee_pct,source,is_enabled,updated_at) VALUES(?,?,?,?,?,?,?,?) ON CONFLICT(model) DO UPDATE SET input_per_1m=excluded.input_per_1m, cached_input_per_1m=excluded.cached_input_per_1m, output_per_1m=excluded.output_per_1m, fee_pct=excluded.fee_pct, source=excluded.source, is_enabled=excluded.is_enabled, updated_at=excluded.updated_at"
        ).bind(model, pIn, pCached, pOut, feePct, source, isEnabled, nowIso()).run();
        return jsonResp({ ok: true, model, input_per_1m: pIn, cached_input_per_1m: pCached, output_per_1m: pOut, fee_pct: feePct, is_enabled: Boolean(isEnabled) });
      }
      if (path === "/api/admin/price_book/delete") {
        if (!await checkAdmin(request, db, env)) return jsonResp({ ok: false, error: "Unauthorized" }, 401);
        const model = String(body.model || "").trim();
        await db.prepare("DELETE FROM price_book WHERE model = ?").bind(model).run();
        return jsonResp({ ok: true });
      }
      if (path === "/api/admin/price_book/toggle") {
        if (!await checkAdmin(request, db, env)) return jsonResp({ ok: false, error: "Unauthorized" }, 401);
        const model = String(body.model || "").trim();
        const isEnabled = body.is_enabled ? 1 : 0;
        await db.prepare("UPDATE price_book SET is_enabled = ?, updated_at = ? WHERE model = ?").bind(isEnabled, nowIso(), model).run();
        return jsonResp({ ok: true, model, is_enabled: Boolean(isEnabled) });
      }
      if (path === "/api/admin/test_model") {
        if (!await checkAdmin(request, db, env)) return jsonResp({ ok: false, error: "Unauthorized" }, 401);
        const model = String(body.model || "").trim();
        if (!model) return jsonResp({ ok: false, error: "Model is required" }, 400);
        const t0 = Date.now();
        try {
          const [statusCode, parsed] = await callUpstreamModel(db, env, model, {
            model,
            messages: [{ role: "user", content: "Reply OK" }],
            max_tokens: 6,
            temperature: 0
          });
          const latMs = Date.now() - t0;
          const reply = String(parsed?.choices?.[0]?.message?.content || "").trim().slice(0, 40);
          return jsonResp({ ok: true, status: statusCode, latency_ms: latMs, reply: reply || "OK" });
        } catch (e) {
          return jsonResp({ ok: false, status: 0, latency_ms: Date.now() - t0, error: e?.message || String(e) });
        }
      }
      if (path === "/api/admin/unlock_bucket") {
        if (!await checkAdmin(request, db, env)) return jsonResp({ ok: false, error: "Unauthorized" }, 401);
        const bucket = String(body.bucket || "").trim();
        if (bucket === "__all__") {
          await db.prepare("DELETE FROM login_attempts").run();
        } else {
          await db.prepare("DELETE FROM login_attempts WHERE bucket = ?").bind(bucket).run();
        }
        return jsonResp({ ok: true });
      }
      if (path === "/api/admin/providers") {
        if (!await checkAdmin(request, db, env)) return jsonResp({ ok: false, error: "Unauthorized" }, 401);
        const now = nowIso();
        if (Array.isArray(body.priorities)) {
          for (const item of body.priorities) {
            const pr = Math.max(1, Math.min(999, Math.round(Number(item?.priority || 10))));
            if (item?.id != null) {
              await db.prepare("UPDATE ai_providers SET priority = ?, updated_at = ? WHERE id = ?").bind(pr, now, Number(item.id)).run();
            } else if (item?.slug) {
              await db.prepare("UPDATE ai_providers SET priority = ?, updated_at = ? WHERE slug = ?").bind(pr, now, String(item.slug).trim().toLowerCase()).run();
            }
          }
          const rows = await listAiProviders(db);
          return jsonResp({ ok: true, providers: rows.map(formatProviderRow) });
        }
        const rawSlug = String(body.slug || body.name || "").trim().toLowerCase().replace(/[^a-z0-9_-]+/g, "-").replace(/^-+|-+$/g, "").slice(0, 32);
        const name = String(body.name || rawSlug || "").trim().slice(0, 64);
        if (!rawSlug || rawSlug.length < 2) return jsonResp({ ok: false, error: "Valid provider slug is required (min 2 chars)" }, 400);
        const urlCheck = validateProviderBaseUrl(body.base_url);
        if (!urlCheck.ok) return jsonResp({ ok: false, error: urlCheck.error }, 400);
        const fmt = String(body.api_format || "openai").trim().toLowerCase();
        if (!["openai", "anthropic", "gemini", "kie"].includes(fmt)) return jsonResp({ ok: false, error: "Invalid api_format" }, 400);
        const priority = Math.max(1, Math.min(999, Math.round(Number(body.priority ?? 10))));
        const isActive = body.is_active === false || body.is_active === 0 ? 0 : 1;
        const notes = String(body.notes || "").trim().slice(0, 240);
        const hasNewKey = typeof body.api_key === "string" && body.api_key.trim().length > 0;
        const clearKey = Boolean(body.clear_key);
        const existing = body.id != null
          ? await db.prepare("SELECT * FROM ai_providers WHERE id = ?").bind(Number(body.id)).first()
          : await db.prepare("SELECT * FROM ai_providers WHERE slug = ?").bind(rawSlug).first();
        if (existing) {
          const nextKey = clearKey ? "" : hasNewKey ? body.api_key.trim() : String(existing.api_key || "");
          await db.prepare(
            "UPDATE ai_providers SET slug = ?, name = ?, base_url = ?, api_format = ?, api_key = ?, priority = ?, is_active = ?, notes = ?, updated_at = ? WHERE id = ?"
          ).bind(rawSlug, name, urlCheck.url, fmt, nextKey, priority, isActive, notes, now, existing.id).run();
        } else {
          await db.prepare(
            "INSERT INTO ai_providers(slug,name,base_url,api_format,api_key,priority,is_active,notes,created_at,updated_at) VALUES(?,?,?,?,?,?,?,?,?,?)"
          ).bind(rawSlug, name, urlCheck.url, fmt, hasNewKey ? body.api_key.trim() : "", priority, isActive, notes, now, now).run();
        }
        const saved = await db.prepare("SELECT * FROM ai_providers WHERE slug = ?").bind(rawSlug).first();
        const rows = await listAiProviders(db);
        return jsonResp({ ok: true, provider: saved ? formatProviderRow(saved) : null, providers: rows.map(formatProviderRow) });
      }
      if (path === "/api/admin/providers/toggle") {
        if (!await checkAdmin(request, db, env)) return jsonResp({ ok: false, error: "Unauthorized" }, 401);
        const isActive = body.is_active ? 1 : 0;
        if (body.id != null) {
          await db.prepare("UPDATE ai_providers SET is_active = ?, updated_at = ? WHERE id = ?").bind(isActive, nowIso(), Number(body.id)).run();
        } else if (body.slug) {
          await db.prepare("UPDATE ai_providers SET is_active = ?, updated_at = ? WHERE slug = ?").bind(isActive, nowIso(), String(body.slug).trim().toLowerCase()).run();
        } else {
          return jsonResp({ ok: false, error: "id or slug required" }, 400);
        }
        const rows = await listAiProviders(db);
        return jsonResp({ ok: true, is_active: Boolean(isActive), providers: rows.map(formatProviderRow) });
      }
      if (path === "/api/admin/providers/delete") {
        if (!await checkAdmin(request, db, env)) return jsonResp({ ok: false, error: "Unauthorized" }, 401);
        if (body.id != null) {
          await db.prepare("DELETE FROM ai_providers WHERE id = ?").bind(Number(body.id)).run();
        } else if (body.slug) {
          await db.prepare("DELETE FROM ai_providers WHERE slug = ?").bind(String(body.slug).trim().toLowerCase()).run();
        } else {
          return jsonResp({ ok: false, error: "id or slug required" }, 400);
        }
        const rows = await listAiProviders(db);
        return jsonResp({ ok: true, providers: rows.map(formatProviderRow) });
      }
      if (path === "/api/admin/providers/fetch_models") {
        if (!await checkAdmin(request, db, env)) return jsonResp({ ok: false, error: "Unauthorized" }, 401);
        const t0 = Date.now();
        let prov = null;
        if (body.id != null) prov = await db.prepare("SELECT * FROM ai_providers WHERE id = ?").bind(Number(body.id)).first();
        else if (body.slug) prov = await db.prepare("SELECT * FROM ai_providers WHERE slug = ?").bind(String(body.slug).trim().toLowerCase()).first();
        const rawUrl = String(body.base_url || prov?.base_url || "").trim();
        const apiFormat = String(body.api_format || prov?.api_format || "openai").trim().toLowerCase();
        const apiKey = String(body.api_key || prov?.api_key || "").trim();
        if (apiFormat === "kie") {
          return jsonResp({ ok: true, models: KIE_MODELS, count: KIE_MODELS.length, latency_ms: Date.now() - t0 });
        }
        const urlCheck = validateProviderBaseUrl(rawUrl);
        if (!urlCheck.ok) return jsonResp({ ok: false, error: urlCheck.error }, 400);
        if (!apiKey) return jsonResp({ ok: false, error: "API key is required to fetch models" }, 400);
        const hdrs = { "User-Agent": "KhmerChess3D/1.0", Accept: "application/json" };
        if (apiFormat === "anthropic") {
          hdrs["x-api-key"] = apiKey;
          hdrs["anthropic-version"] = "2023-06-01";
        } else {
          hdrs["Authorization"] = `Bearer ${apiKey}`;
        }
        try {
          const resp = await fetch(`${urlCheck.url}/models`, { headers: hdrs });
          const lat = Date.now() - t0;
          if (!resp.ok) {
            const errTxt = (await resp.text()).slice(0, 240);
            return jsonResp({ ok: false, status: resp.status, latency_ms: lat, error: errTxt || `HTTP ${resp.status}` });
          }
          const data = await resp.json();
          const items = Array.isArray(data?.data) ? data.data : Array.isArray(data?.models) ? data.models : [];
          const models = [];
          for (const m of items) {
            let mid = String(typeof m === "object" && m ? m.id || m.name || "" : m).trim();
            if (mid.startsWith("models/")) mid = mid.slice(7);
            if (mid && !models.includes(mid)) models.push(mid);
          }
          models.sort();
          return jsonResp({ ok: true, status: resp.status, latency_ms: lat, count: models.length, models: models.slice(0, 200) });
        } catch (e) {
          return jsonResp({ ok: false, status: 0, latency_ms: Date.now() - t0, error: e?.message || String(e) });
        }
      }
      if (path === "/api/admin/stock") {
        if (!await checkAdmin(request, db, env)) return jsonResp({ ok: false, error: "Unauthorized" }, 401);
        const kind = String(body.kind || "in").trim().toLowerCase();
        if (kind !== "in" && kind !== "out") return jsonResp({ ok: false, error: "kind must be 'in' or 'out'" }, 400);
        const provider = String(body.provider || "kie.ai").trim().slice(0, 32);
        const usd = Math.max(0, Number(body.usd_amount || 0));
        const pcr = Math.max(0, Number(body.provider_credits || 0));
        if (Number.isNaN(usd) || Number.isNaN(pcr)) return jsonResp({ ok: false, error: "Invalid numeric values" }, 400);
        const note = String(body.note || "").trim().slice(0, 120);
        const crRate = (await getSettings(db, env)).credits_per_usd;
        const appCr = Math.round(usd * crRate);
        await db.prepare("INSERT INTO stock_ledger(kind,provider,usd_amount,provider_credits,app_credits,note,created_at) VALUES(?,?,?,?,?,?,?)").bind(kind, provider, usd, pcr, appCr, note, nowIso()).run();
        return jsonResp({ ok: true, kind, usd_amount: usd, provider_credits: pcr, app_credits: appCr });
      }
      if (path === "/ai/cloud_proxy") {
        const providerId = String(body.provider || "").trim().toLowerCase();
        const targetUrl = String(body.url || "").trim();
        const reqMethod = String(body.method || "POST").toUpperCase();
        const reqHeaders = body.headers || {};
        const rawReqPayload = body.payload || {};
        const chessCtx = body.ping ? null : enhanceChessRequest(rawReqPayload);
        const reqPayload = chessCtx ? chessCtx.payload : rawReqPayload;
        const t0 = Date.now();
        if (providerId === "khmer_credits") {
          const isPing = Boolean(body.ping);
          const tok = (request.headers.get("X-Session-Token") || "").trim();
          const kcKey = (request.headers.get("X-KC-Key") || "").trim();
          const u = await getUserByTokenOrKey(db, tok, kcKey);
          if (!u) return jsonResp({ ok: false, status: 401, error: "Please sign in or enter your kc_live_ key." });
          const isAdm = isSuperAdmin(u, env);
          if (!isAdm && !u.is_active) return jsonResp({ ok: false, status: 403, error: "Account suspended." });
          const reqModel = String(reqPayload?.model || "").trim();
          const enabledModels = await getEnabledModels(db, env);
          if (enabledModels.length && !enabledModels.includes(reqModel)) {
            return jsonResp({ ok: false, status: 403, error: `Model '${reqModel}' is not enabled in the Admin Price Book.` });
          }
          if (isPing) {
            try {
              const [statusCode] = await callUpstreamModel(db, env, reqModel, {
                model: reqModel,
                messages: [{ role: "user", content: "Reply OK" }],
                max_tokens: 4,
                temperature: 0
              });
              return jsonResp({ ok: true, status: statusCode, latency_ms: Date.now() - t0, ping: true });
            } catch (e) {
              return jsonResp({ ok: false, status: 0, error: e?.message || String(e), ping: true });
            }
          }
          if (!isAdm) {
            const estIn = estimatePromptTokens(reqPayload);
            const estMin = (await calculateCreditCost(db, env, reqModel, estIn, 0, 64)).credits_used;
            if (Number(u.credits || 0) < estMin) {
              return jsonResp({ ok: false, status: 402, error: `Out of credits (need at least ~${estMin} credits for ${reqModel}) \u2014 please top up or use your own API key.` });
            }
          }
          try {
            const [statusCode, parsed] = await callUpstreamModel(db, env, reqModel, reqPayload);
            guardChessResponse(parsed, chessCtx);
            const latMs = Date.now() - t0;
            const modelName = String(reqPayload?.model || "cloud-ai");
            const [pTok, cachedTok, cTok, tokSrc] = extractTokenUsage(parsed, reqPayload);
            const calc = await calculateCreditCost(db, env, modelName, pTok, cachedTok, cTok);
            const chargedCredits = isAdm ? 0 : calc.credits_used;
            if (isAdm) {
              await db.prepare("UPDATE users SET total_moves = total_moves + 1, last_seen_at = ? WHERE id = ?").bind(nowIso(), u.id).run();
            } else {
              await db.prepare("UPDATE users SET credits = MAX(0, credits - ?), total_moves = total_moves + 1, last_seen_at = ? WHERE id = ?").bind(chargedCredits, nowIso(), u.id).run();
            }
            await db.prepare(
              "INSERT INTO usage_logs(user_id,model,credits_used,latency_ms,created_at,prompt_tokens,cached_tokens,completion_tokens,base_cost_usd,fee_usd,total_cost_usd,token_source) VALUES(?,?,?,?,?,?,?,?,?,?,?,?)"
            ).bind(u.id, modelName, chargedCredits, latMs, nowIso(), pTok, cachedTok, cTok, calc.base_cost_usd, calc.fee_usd, calc.total_cost_usd, tokSrc).run();
            const leftRow = isAdm ? null : await db.prepare("SELECT credits FROM users WHERE id = ?").bind(u.id).first();
            return jsonResp({
              ok: true,
              status: statusCode,
              data: parsed,
              credits_left: leftRow ? leftRow.credits : null,
              credits_used: chargedCredits,
              unlimited: isAdm,
              billing: {
                prompt_tokens: pTok,
                cached_tokens: cachedTok,
                completion_tokens: cTok,
                token_source: tokSrc,
                base_cost_usd: calc.base_cost_usd,
                fee_pct: calc.fee_pct,
                total_cost_usd: calc.total_cost_usd
              }
            });
          } catch (e) {
            return jsonResp({ ok: false, status: 0, error: e?.message || String(e) });
          }
        }
        const byokKey = (request.headers.get("X-BYOK-Key") || "").trim();
        const isRayuKey = byokKey.startsWith("rayu_sk_");
        let effectiveUrl = targetUrl;
        if (isRayuKey) {
          effectiveUrl = "https://gateway.rayucode.com/v1/chat/completions";
        }
        let host = "";
        try {
          host = new URL(effectiveUrl).hostname.toLowerCase();
        } catch {
        }
        if (!ALLOWED_BYOK_HOSTS.has(host)) {
          return jsonResp({ ok: false, error: `Blocked proxy host: ${host}` }, 400);
        }
        const hdrs = { "User-Agent": "KhmerChess3D/1.0" };
        for (const [k, v] of Object.entries(reqHeaders)) {
          if (typeof k === "string" && typeof v === "string") hdrs[k] = v;
        }
        if (byokKey && !Object.keys(hdrs).some((k) => ["authorization", "x-api-key"].includes(k.toLowerCase()))) {
          if (host === "api.anthropic.com") {
            hdrs["x-api-key"] = byokKey;
            if (!Object.keys(hdrs).some((k) => k.toLowerCase() === "anthropic-version")) {
              hdrs["anthropic-version"] = "2023-06-01";
            }
          } else {
            hdrs["Authorization"] = `Bearer ${byokKey}`;
          }
        }
        let outPayload = reqPayload;
        if (host === "gateway.rayucode.com" && reqPayload && typeof reqPayload === "object" && Array.isArray(reqPayload.messages)) {
          outPayload = { ...reqPayload };
          const thinkOff = !outPayload.reasoning_effort || outPayload.reasoning_effort === "none";
          if (thinkOff) {
            delete outPayload.reasoning_effort;
            outPayload.thinking = { type: "disabled" };
            const mt = Number(outPayload.max_tokens || 0);
            if (!mt || mt < 1000) outPayload.max_tokens = 1000;
          } else {
            const mt = Number(outPayload.max_tokens || 0);
            if (!mt || mt < 8000) outPayload.max_tokens = 8000;
          }
        }
        try {
          const resp = await fetch(effectiveUrl, {
            method: reqMethod,
            headers: hdrs,
            body: outPayload !== void 0 && reqMethod !== "GET" ? JSON.stringify(outPayload) : void 0
          });
          const rawResp = await resp.text();
          if (!resp.ok) {
            return jsonResp({ ok: false, status: resp.status, error: rawResp.slice(0, 400) || `HTTP ${resp.status}` });
          }
          const upData = parseUpstreamResponse(rawResp);
          try {
            const msg = upData?.choices?.[0]?.message;
            if (msg && !msg.content && typeof msg.reasoning_content === "string") {
              const found = msg.reasoning_content.match(/\{[^{}]*"move"[^{}]*\}/g);
              if (found && found.length) msg.content = found[found.length - 1];
            }
          } catch {
          }
          guardChessResponse(upData, chessCtx);
          return jsonResp({ ok: true, status: resp.status, data: upData });
        } catch (e) {
          return jsonResp({ ok: false, status: 0, error: e?.message || String(e) });
        }
      }
      return jsonResp({ ok: false, error: "Unknown endpoint" }, 404);
    }
    return env.ASSETS.fetch(request);
}
export {
  index_default as default
};
