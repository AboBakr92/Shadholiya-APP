// shadholiya push worker - single-file bundle for the Cloudflare dashboard.
// Paste this whole file into Workers & Pages -> your Worker -> Edit code.
// It is generated from src/ by scripts/build-bundle.mjs; do not edit it here.
// src/util.js
var AppError = class extends Error {
  constructor(message, { status = 500, code = "error" } = {}) {
    super(message);
    this.name = "AppError";
    this.status = status;
    this.code = code;
  }
};
var encoder = new TextEncoder();
var decoder = new TextDecoder();
function utf8(value) {
  return encoder.encode(String(value));
}
function base64UrlEncode(bytes) {
  const view = bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes);
  let binary = "";
  for (let i = 0; i < view.length; i += 1) binary += String.fromCharCode(view[i]);
  return btoa(binary).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}
function base64UrlEncodeJson(value) {
  return base64UrlEncode(utf8(JSON.stringify(value)));
}
function base64UrlDecode(segment) {
  if (typeof segment !== "string" || segment.length === 0) {
    throw new AppError("empty base64url segment", { status: 400, code: "bad_token" });
  }
  if (!/^[A-Za-z0-9_-]+$/.test(segment)) {
    throw new AppError("base64url segment has invalid characters", { status: 400, code: "bad_token" });
  }
  const base64 = segment.replace(/-/g, "+").replace(/_/g, "/");
  const padded = base64 + "=".repeat((4 - base64.length % 4) % 4);
  let binary;
  try {
    binary = atob(padded);
  } catch {
    throw new AppError("base64url segment could not be decoded", { status: 400, code: "bad_token" });
  }
  const out = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i += 1) out[i] = binary.charCodeAt(i);
  return out;
}
function base64UrlDecodeJson(segment) {
  const bytes = base64UrlDecode(segment);
  try {
    const parsed = JSON.parse(decoder.decode(bytes));
    if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) throw new Error("not an object");
    return parsed;
  } catch {
    throw new AppError("token segment is not a JSON object", { status: 400, code: "bad_token" });
  }
}
function jsonResponse(status, body, extraHeaders = {}) {
  return new Response(JSON.stringify(body), {
    status,
    headers: {
      "content-type": "application/json; charset=utf-8",
      "cache-control": "no-store",
      ...extraHeaders
    }
  });
}
function redact(text, secrets = []) {
  let out = String(text ?? "");
  for (const secret of secrets) {
    if (typeof secret === "string" && secret.length >= 8) {
      out = out.split(secret).join("[redacted]");
    }
  }
  return out;
}

// src/firebase-auth.js
var FIREBASE_JWKS_URL = "https://www.googleapis.com/service_accounts/v1/jwk/securetoken@system.gserviceaccount.com";
var DEFAULT_CACHE_SECONDS = 3600;
var FORCED_REFRESH_MIN_INTERVAL_MS = 6e4;
var CLOCK_LEEWAY_SECONDS = 60;
var MAX_UID_LENGTH = 128;
var ALGORITHM = { name: "RSASSA-PKCS1-v1_5", hash: "SHA-256" };
var cache = { keys: /* @__PURE__ */ new Map(), expiresAt: 0, lastFetchAt: 0 };
var inflight = null;
function invalidToken(message, code = "invalid_token") {
  return new AppError(message, { status: 401, code });
}
function decodeTokenSegment(segment, what) {
  try {
    return base64UrlDecodeJson(segment);
  } catch {
    throw invalidToken(`token ${what} is not valid base64url JSON`, "bad_token");
  }
}
function parseMaxAgeSeconds(cacheControl) {
  if (typeof cacheControl !== "string") return null;
  const match = /(?:^|,)\s*max-age\s*=\s*(\d+)/i.exec(cacheControl);
  if (!match) return null;
  const seconds = Number(match[1]);
  return Number.isFinite(seconds) && seconds > 0 ? seconds : null;
}
async function downloadKeys(fetchImpl, nowMs) {
  let response;
  try {
    response = await fetchImpl(FIREBASE_JWKS_URL, { headers: { accept: "application/json" } });
  } catch {
    throw new AppError("could not reach Google public keys", { status: 503, code: "jwks_unreachable" });
  }
  if (!response.ok) {
    throw new AppError(`could not load Google public keys (HTTP ${response.status})`, {
      status: 503,
      code: "jwks_unavailable"
    });
  }
  let body;
  try {
    body = await response.json();
  } catch {
    throw new AppError("Google public keys were not JSON", { status: 503, code: "jwks_unavailable" });
  }
  const keys = /* @__PURE__ */ new Map();
  for (const jwk of Array.isArray(body?.keys) ? body.keys : []) {
    if (!jwk || typeof jwk.kid !== "string" || jwk.kid.length === 0) continue;
    if (jwk.kty !== "RSA") continue;
    if (jwk.alg && jwk.alg !== "RS256") continue;
    if (jwk.use && jwk.use !== "sig") continue;
    keys.set(jwk.kid, jwk);
  }
  if (keys.size === 0) {
    throw new AppError("Google returned no usable public keys", { status: 503, code: "jwks_empty" });
  }
  const maxAge = parseMaxAgeSeconds(response.headers?.get?.("cache-control")) ?? DEFAULT_CACHE_SECONDS;
  cache = { keys, expiresAt: nowMs + maxAge * 1e3, lastFetchAt: nowMs };
  return cache;
}
async function getKeys({ fetchImpl, nowMs }) {
  if (cache.keys.size > 0 && nowMs < cache.expiresAt) return cache;
  if (!inflight) {
    inflight = downloadKeys(fetchImpl, nowMs).finally(() => {
      inflight = null;
    });
  }
  return inflight;
}
async function findKey(kid, deps) {
  const current = await getKeys(deps);
  if (current.keys.has(kid)) return current.keys.get(kid);
  if (deps.nowMs - current.lastFetchAt < FORCED_REFRESH_MIN_INTERVAL_MS) {
    throw invalidToken("token is signed with an unknown key", "unknown_kid");
  }
  const refreshed = await downloadKeys(deps.fetchImpl, deps.nowMs);
  const jwk = refreshed.keys.get(kid);
  if (!jwk) throw invalidToken("token is signed with an unknown key", "unknown_kid");
  return jwk;
}
async function importPublicKey(jwk) {
  try {
    return await crypto.subtle.importKey(
      "jwk",
      { kty: jwk.kty, n: jwk.n, e: jwk.e, alg: "RS256", ext: true },
      ALGORITHM,
      false,
      ["verify"]
    );
  } catch {
    throw new AppError("Google public key could not be imported", { status: 503, code: "jwks_unusable" });
  }
}
async function verifyFirebaseIdToken(token, options = {}) {
  const {
    projectId,
    fetchImpl = globalThis.fetch,
    now = () => Date.now(),
    leewaySeconds = CLOCK_LEEWAY_SECONDS
  } = options;
  if (typeof projectId !== "string" || projectId.length === 0) {
    throw new AppError("Firebase project id is not configured", { status: 500, code: "config_error" });
  }
  if (typeof fetchImpl !== "function") {
    throw new AppError("no fetch implementation available", { status: 500, code: "config_error" });
  }
  if (typeof token !== "string" || token.length === 0) {
    throw invalidToken("missing ID token", "missing_token");
  }
  const parts = token.split(".");
  if (parts.length !== 3) throw invalidToken("malformed ID token", "malformed_token");
  const [headerB64, payloadB64, signatureB64] = parts;
  const header = decodeTokenSegment(headerB64, "header");
  if (header.alg !== "RS256") throw invalidToken("unsupported token algorithm", "bad_algorithm");
  if (typeof header.kid !== "string" || header.kid.length === 0) {
    throw invalidToken("token has no key id", "bad_kid");
  }
  let signature;
  try {
    signature = base64UrlDecode(signatureB64);
  } catch {
    throw invalidToken("token signature is not valid base64url", "bad_signature");
  }
  const nowMs = now();
  const jwk = await findKey(header.kid, { fetchImpl, nowMs });
  const key = await importPublicKey(jwk);
  let verified = false;
  try {
    verified = await crypto.subtle.verify(ALGORITHM, key, signature, utf8(`${headerB64}.${payloadB64}`));
  } catch {
    verified = false;
  }
  if (!verified) throw invalidToken("token signature is not valid", "bad_signature");
  const claims = decodeTokenSegment(payloadB64, "payload");
  const nowSeconds = Math.floor(nowMs / 1e3);
  if (typeof claims.exp !== "number" || !Number.isFinite(claims.exp)) {
    throw invalidToken("token has no expiry", "bad_exp");
  }
  if (nowSeconds >= claims.exp + leewaySeconds) throw invalidToken("token has expired", "expired_token");
  if (typeof claims.iat !== "number" || !Number.isFinite(claims.iat)) {
    throw invalidToken("token has no issue time", "bad_iat");
  }
  if (claims.iat > nowSeconds + leewaySeconds) throw invalidToken("token was issued in the future", "bad_iat");
  if (claims.aud !== projectId) throw invalidToken("token audience is not this project", "bad_audience");
  if (claims.iss !== `https://securetoken.google.com/${projectId}`) {
    throw invalidToken("token issuer is not this project", "bad_issuer");
  }
  if (typeof claims.sub !== "string" || claims.sub.length === 0) {
    throw invalidToken("token has no subject", "bad_subject");
  }
  if (claims.sub.length > MAX_UID_LENGTH) throw invalidToken("token subject is not a Firebase uid", "bad_subject");
  return { uid: claims.sub, claims };
}

// src/google-auth.js
var GOOGLE_TOKEN_URL = "https://oauth2.googleapis.com/token";
var FCM_SCOPE = "https://www.googleapis.com/auth/firebase.messaging";
var JWT_BEARER_GRANT = "urn:ietf:params:oauth:grant-type:jwt-bearer";
var ASSERTION_LIFETIME_SECONDS = 3600;
var REFRESH_MARGIN_MS = 5 * 60 * 1e3;
var DEFAULT_TOKEN_LIFETIME_SECONDS = 3600;
var ALGORITHM2 = { name: "RSASSA-PKCS1-v1_5", hash: "SHA-256" };
var tokenCache = null;
var keyCache = /* @__PURE__ */ new Map();
function configError(message) {
  return new AppError(message, { status: 500, code: "config_error" });
}
function normalizePem(pem) {
  return String(pem).replace(/\\n/g, "\n").trim();
}
function pemToBytes(pem) {
  const body = pem.replace(/-----BEGIN [^-]+-----/g, "").replace(/-----END [^-]+-----/g, "").replace(/\s+/g, "");
  if (!body || !/^[A-Za-z0-9+/=]+$/.test(body)) {
    throw configError("SERVICE_ACCOUNT_JSON private_key is not a valid PEM block");
  }
  let binary;
  try {
    binary = atob(body);
  } catch {
    throw configError("SERVICE_ACCOUNT_JSON private_key could not be decoded");
  }
  const bytes = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i += 1) bytes[i] = binary.charCodeAt(i);
  return bytes;
}
function parseServiceAccount(raw) {
  if (raw === void 0 || raw === null || raw === "") {
    throw configError("the SERVICE_ACCOUNT_JSON secret is not set");
  }
  let parsed = raw;
  if (typeof raw === "string") {
    try {
      parsed = JSON.parse(raw);
    } catch {
      throw configError("the SERVICE_ACCOUNT_JSON secret is not valid JSON");
    }
  }
  if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
    throw configError("the SERVICE_ACCOUNT_JSON secret is not a JSON object");
  }
  if (parsed.type && parsed.type !== "service_account") {
    throw configError("SERVICE_ACCOUNT_JSON is not a service account key");
  }
  const clientEmail = typeof parsed.client_email === "string" ? parsed.client_email.trim() : "";
  if (!clientEmail || !clientEmail.includes("@")) {
    throw configError("SERVICE_ACCOUNT_JSON has no usable client_email");
  }
  const privateKey = typeof parsed.private_key === "string" ? normalizePem(parsed.private_key) : "";
  if (!privateKey.includes("-----BEGIN PRIVATE KEY-----")) {
    throw configError("SERVICE_ACCOUNT_JSON has no usable private_key (PKCS#8 PEM expected)");
  }
  return {
    clientEmail,
    privateKey,
    privateKeyId: typeof parsed.private_key_id === "string" ? parsed.private_key_id : void 0,
    projectId: typeof parsed.project_id === "string" ? parsed.project_id : void 0
  };
}
async function importPrivateKey(serviceAccount) {
  const cached = keyCache.get(serviceAccount.clientEmail);
  if (cached) return cached;
  let key;
  try {
    key = await crypto.subtle.importKey(
      "pkcs8",
      pemToBytes(serviceAccount.privateKey),
      ALGORITHM2,
      false,
      ["sign"]
    );
  } catch (error) {
    if (error instanceof AppError) throw error;
    throw configError("SERVICE_ACCOUNT_JSON private_key could not be imported as an RSA key");
  }
  keyCache.set(serviceAccount.clientEmail, key);
  return key;
}
async function buildAssertion(serviceAccount, options = {}) {
  const {
    now = () => Date.now(),
    scope = FCM_SCOPE,
    tokenUrl = GOOGLE_TOKEN_URL,
    lifetimeSeconds = ASSERTION_LIFETIME_SECONDS
  } = options;
  const issuedAt = Math.floor(now() / 1e3);
  const header = { alg: "RS256", typ: "JWT" };
  if (serviceAccount.privateKeyId) header.kid = serviceAccount.privateKeyId;
  const claims = {
    iss: serviceAccount.clientEmail,
    scope,
    aud: tokenUrl,
    iat: issuedAt,
    exp: issuedAt + lifetimeSeconds
  };
  const signingInput = `${base64UrlEncodeJson(header)}.${base64UrlEncodeJson(claims)}`;
  const key = await importPrivateKey(serviceAccount);
  const signature = await crypto.subtle.sign(ALGORITHM2, key, utf8(signingInput));
  return {
    assertion: `${signingInput}.${base64UrlEncode(new Uint8Array(signature))}`,
    header,
    claims
  };
}
async function getAccessToken(serviceAccount, options = {}) {
  const {
    fetchImpl = globalThis.fetch,
    now = () => Date.now(),
    scope = FCM_SCOPE,
    tokenUrl = GOOGLE_TOKEN_URL
  } = options;
  const nowMs = now();
  if (tokenCache && tokenCache.clientEmail === serviceAccount.clientEmail && tokenCache.scope === scope && nowMs < tokenCache.expiresAtMs) {
    return tokenCache.accessToken;
  }
  const { assertion } = await buildAssertion(serviceAccount, { now, scope, tokenUrl });
  const form = new URLSearchParams();
  form.set("grant_type", JWT_BEARER_GRANT);
  form.set("assertion", assertion);
  let response;
  try {
    response = await fetchImpl(tokenUrl, {
      method: "POST",
      headers: {
        "content-type": "application/x-www-form-urlencoded",
        accept: "application/json"
      },
      body: form.toString()
    });
  } catch {
    throw new AppError("could not reach the Google token endpoint", {
      status: 502,
      code: "token_endpoint_unreachable"
    });
  }
  let payload = null;
  try {
    payload = await response.json();
  } catch {
    payload = null;
  }
  if (!response.ok) {
    const reason = payload?.error_description || payload?.error || `HTTP ${response.status}`;
    const safeReason = redact(String(reason).slice(0, 200), [assertion, serviceAccount.privateKey]);
    throw new AppError(`Google refused the service account assertion: ${safeReason}`, {
      status: 502,
      code: "token_request_failed"
    });
  }
  const accessToken = payload?.access_token;
  if (typeof accessToken !== "string" || accessToken.length === 0) {
    throw new AppError("the Google token response had no access token", {
      status: 502,
      code: "token_response_invalid"
    });
  }
  const expiresIn = Number(payload?.expires_in);
  const lifetimeSeconds = Number.isFinite(expiresIn) && expiresIn > 0 ? expiresIn : DEFAULT_TOKEN_LIFETIME_SECONDS;
  tokenCache = {
    clientEmail: serviceAccount.clientEmail,
    scope,
    accessToken,
    // Keep the token until 5 minutes before Google expires it.
    expiresAtMs: nowMs + Math.max(0, lifetimeSeconds * 1e3 - REFRESH_MARGIN_MS)
  };
  return accessToken;
}

// src/fcm.js
var MAX_TITLE_LENGTH = 200;
var MAX_BODY_LENGTH = 1e3;
var MAX_DATA_BYTES = 3500;
var MAX_TTL_SECONDS = 2419200;
var RESERVED_DATA_PREFIXES = ["google.", "gcm."];
var RESERVED_DATA_KEYS = ["from"];
function fcmSendUrl(projectId) {
  return `https://fcm.googleapis.com/v1/projects/${encodeURIComponent(projectId)}/messages:send`;
}
function badRequest(message, code = "bad_request") {
  return new AppError(message, { status: 400, code });
}
function normalizePayload(input) {
  if (!input || typeof input !== "object" || Array.isArray(input)) {
    throw badRequest("the request body must be a JSON object");
  }
  const title = typeof input.title === "string" ? input.title.trim() : "";
  if (title.length === 0) throw badRequest('"title" is required and must be a non-empty string', "bad_title");
  if (title.length > MAX_TITLE_LENGTH) {
    throw badRequest(`"title" is longer than ${MAX_TITLE_LENGTH} characters`, "bad_title");
  }
  const body = typeof input.body === "string" ? input.body.trim() : "";
  if (body.length === 0) throw badRequest('"body" is required and must be a non-empty string', "bad_body");
  if (body.length > MAX_BODY_LENGTH) {
    throw badRequest(`"body" is longer than ${MAX_BODY_LENGTH} characters`, "bad_body");
  }
  const data = {};
  if (input.data !== void 0 && input.data !== null) {
    if (typeof input.data !== "object" || Array.isArray(input.data)) {
      throw badRequest('"data" must be an object', "bad_data");
    }
    for (const [key, value] of Object.entries(input.data)) {
      if (key.length === 0) throw badRequest('"data" has an empty key', "bad_data");
      if (RESERVED_DATA_PREFIXES.some((prefix) => key.startsWith(prefix)) || RESERVED_DATA_KEYS.includes(key)) {
        throw badRequest(`"data" key "${key}" is reserved by FCM`, "bad_data");
      }
      if (typeof value === "string") {
        data[key] = value;
      } else if (typeof value === "number" || typeof value === "boolean") {
        data[key] = String(value);
      } else {
        throw badRequest(`"data.${key}" must be a string, number or boolean`, "bad_data");
      }
    }
    if (Object.keys(data).length > 0) {
      const bytes = new TextEncoder().encode(JSON.stringify(data)).length;
      if (bytes > MAX_DATA_BYTES) {
        throw badRequest(`"data" is ${bytes} bytes, over FCM's ${MAX_DATA_BYTES} byte limit`, "bad_data");
      }
    }
  }
  return { title, body, data };
}
function newTag(nowMs = Date.now()) {
  const random = crypto.getRandomValues(new Uint8Array(4));
  const hex = Array.from(random, (byte) => byte.toString(16).padStart(2, "0")).join("");
  return `azkar-${nowMs.toString(36)}-${hex}`;
}
function buildMessage({
  title,
  body,
  data = {},
  topic = "azkar",
  ttlSeconds = 3600,
  channelId = "",
  now = () => Date.now()
}) {
  const ttl = Math.min(Math.max(0, Math.floor(Number(ttlSeconds) || 0)), MAX_TTL_SECONDS);
  const notification = {
    title,
    body,
    tag: newTag(now())
  };
  const channel = typeof channelId === "string" ? channelId.trim() : "";
  if (channel) notification.channel_id = channel;
  const message = {
    topic,
    notification: { title, body },
    android: {
      priority: "HIGH",
      ttl: `${ttl}s`,
      notification
    }
  };
  if (Object.keys(data).length > 0) message.data = data;
  return message;
}
async function sendToTopic({
  accessToken,
  projectId,
  message,
  fetchImpl = globalThis.fetch,
  secrets = []
}) {
  const redactionList = [accessToken, ...secrets].filter((value) => typeof value === "string" && value.length >= 8);
  let response;
  try {
    response = await fetchImpl(fcmSendUrl(projectId), {
      method: "POST",
      headers: {
        authorization: `Bearer ${accessToken}`,
        "content-type": "application/json",
        accept: "application/json"
      },
      body: JSON.stringify({ message })
    });
  } catch {
    throw new AppError("could not reach FCM", { status: 502, code: "fcm_unreachable" });
  }
  let text = "";
  try {
    text = await response.text();
  } catch {
    text = "";
  }
  let payload = null;
  if (text) {
    try {
      payload = JSON.parse(text);
    } catch {
      payload = null;
    }
  }
  if (!response.ok) {
    const error = payload?.error ?? {};
    const detail = redact(String(error.message || text || `HTTP ${response.status}`).slice(0, 400), redactionList);
    const fcmStatus = typeof error.status === "string" ? error.status : "UNKNOWN";
    const status = response.status === 400 || response.status === 404 ? 400 : 502;
    throw new AppError(`FCM rejected the message (HTTP ${response.status} ${fcmStatus}): ${detail}`, {
      status,
      code: "fcm_rejected"
    });
  }
  const name = payload?.name;
  if (typeof name !== "string" || name.length === 0) {
    throw new AppError("FCM accepted the message but returned no message name", {
      status: 502,
      code: "fcm_response_invalid"
    });
  }
  return { name };
}

// src/admin.js
function parseAdminUids(raw) {
  if (typeof raw !== "string" || raw.trim().length === 0) return /* @__PURE__ */ new Set();
  const value = raw.trim();
  if (value.startsWith("[")) {
    try {
      const parsed = JSON.parse(value);
      if (Array.isArray(parsed)) {
        return new Set(
          parsed.filter((item) => typeof item === "string" && item.trim()).map((item) => item.trim())
        );
      }
    } catch {
    }
  }
  return new Set(
    value.split(/[\s,]+/).map((item) => item.trim()).filter(Boolean)
  );
}

// src/admins.js
var ADMIN_CACHE_TTL_MS = 6e4;
var MAX_CACHE_ENTRIES = 500;
var FULL_ROLE = "full";
var cache2 = /* @__PURE__ */ new Map();
function adminDocumentUrl(projectId, uid) {
  return `https://firestore.googleapis.com/v1/projects/${encodeURIComponent(projectId)}/databases/(default)/documents/admins/${encodeURIComponent(uid)}`;
}
function parseAdminPermissions(document) {
  const fields = document && typeof document === "object" ? document.fields : null;
  const rawRole = fields && fields.role && typeof fields.role.stringValue === "string" ? fields.role.stringValue : "";
  const role = rawRole.trim() ? rawRole.trim() : FULL_ROLE;
  const canAnnounce = Boolean(fields && fields.canAnnounce && fields.canAnnounce.booleanValue === true);
  const name = fields && fields.name && typeof fields.name.stringValue === "string" ? fields.name.stringValue : "";
  const chatWhenClosed = Boolean(fields && fields.chatWhenClosed && fields.chatWhenClosed.booleanValue === true);
  return { role, canAnnounce, name, chatWhenClosed };
}
function decideAdminAccess({ role, canAnnounce }) {
  if (role === FULL_ROLE) return { allowed: true, reason: "full_role" };
  if (canAnnounce) return { allowed: true, reason: "can_announce" };
  return { allowed: false, reason: "no_announce_permission" };
}
async function readAdminDocument({
  uid,
  projectId,
  accessToken,
  fetchImpl = globalThis.fetch,
  secrets = []
}) {
  let response;
  try {
    response = await fetchImpl(adminDocumentUrl(projectId, uid), {
      headers: { authorization: `Bearer ${accessToken}`, accept: "application/json" }
    });
  } catch {
    return { status: "error", detail: "could not reach Firestore" };
  }
  if (response.status === 200) {
    let document;
    try {
      document = await response.json();
    } catch {
      return { status: "error", detail: "the admin document could not be read" };
    }
    return { status: "found", permissions: parseAdminPermissions(document) };
  }
  if (response.status === 404) {
    try {
      await response.text();
    } catch {
    }
    return { status: "not_found" };
  }
  let detail = `HTTP ${response.status}`;
  try {
    const body = await response.json();
    const reason = body?.error?.status || body?.error?.message;
    if (reason) detail += ` ${String(reason).slice(0, 80)}`;
  } catch {
  }
  return { status: "error", detail: redact(detail, [accessToken, ...secrets]) };
}
async function checkAdminAccess({
  uid,
  env,
  projectId,
  accessToken,
  fetchImpl = globalThis.fetch,
  now = () => Date.now()
}) {
  const nowMs = now();
  const cached = cache2.get(uid);
  if (cached && nowMs < cached.expiresAt) {
    return {
      allowed: cached.allowed,
      source: "cache",
      reason: cached.reason,
      role: cached.role,
      canAnnounce: cached.canAnnounce,
      chatWhenClosed: cached.chatWhenClosed
    };
  }
  const result = await readAdminDocument({
    uid,
    projectId,
    accessToken,
    fetchImpl,
    secrets: [env?.SERVICE_ACCOUNT_JSON]
  });
  if (result.status === "found") {
    const decision = decideAdminAccess(result.permissions);
    if (cache2.size >= MAX_CACHE_ENTRIES) cache2.clear();
    cache2.set(uid, {
      allowed: decision.allowed,
      reason: decision.reason,
      role: result.permissions.role,
      canAnnounce: result.permissions.canAnnounce,
      chatWhenClosed: result.permissions.chatWhenClosed === true,
      expiresAt: nowMs + ADMIN_CACHE_TTL_MS
    });
    return {
      allowed: decision.allowed,
      source: "firestore",
      reason: decision.reason,
      role: result.permissions.role,
      canAnnounce: result.permissions.canAnnounce,
      chatWhenClosed: result.permissions.chatWhenClosed === true
    };
  }
  if (result.status === "not_found") {
    if (cache2.size >= MAX_CACHE_ENTRIES) cache2.clear();
    cache2.set(uid, { allowed: false, reason: "not_admin", role: null, canAnnounce: false, chatWhenClosed: false, expiresAt: nowMs + ADMIN_CACHE_TTL_MS });
    return { allowed: false, source: "firestore", reason: "not_admin", role: null, canAnnounce: false, chatWhenClosed: false };
  }
  const listed = parseAdminUids(env?.ADMIN_UIDS).has(uid);
  return {
    allowed: listed,
    source: "fallback_admin_uids",
    reason: listed ? "fallback_listed" : "not_admin",
    chatWhenClosed: false,
    firestoreError: result.detail
  };
}

// src/admins-api.js
var MAX_PAGES = 5;
var PAGE_SIZE = 200;
var LOOKUP_CHUNK = 100;
var MAX_NAME_LENGTH = 60;
function documentsBase(projectId) {
  return `https://firestore.googleapis.com/v1/projects/${encodeURIComponent(projectId)}/databases/(default)/documents`;
}
function identityBase(projectId) {
  return `https://identitytoolkit.googleapis.com/v1/projects/${encodeURIComponent(projectId)}`;
}
function documentId(document) {
  const name = document && typeof document.name === "string" ? document.name : "";
  return name.slice(name.lastIndexOf("/") + 1);
}
function isEmail(value) {
  return typeof value === "string" && /^[^\s@]+@[^\s@]+\.[^\s@]{2,}$/.test(value.trim());
}
function isUid(value) {
  return typeof value === "string" && /^[A-Za-z0-9_-]{6,128}$/.test(value.trim());
}
function cleanName(value) {
  if (typeof value !== "string") return "";
  return value.replace(/\s+/g, " ").trim().slice(0, MAX_NAME_LENGTH);
}
async function firestore({ method, url, accessToken, body, fetchImpl = globalThis.fetch, secrets = [] }) {
  let response;
  try {
    response = await fetchImpl(url, {
      method,
      headers: {
        authorization: `Bearer ${accessToken}`,
        accept: "application/json",
        ...body ? { "content-type": "application/json" } : {}
      },
      ...body ? { body: JSON.stringify(body) } : {}
    });
  } catch {
    throw new AppError("could not reach Firestore", { status: 502, code: "firestore_unreachable" });
  }
  const text = await response.text().catch(() => "");
  let json = null;
  try {
    json = text ? JSON.parse(text) : null;
  } catch {
    json = null;
  }
  if (response.status >= 400 && response.status !== 404 && response.status !== 409) {
    const reason = json?.error?.status || json?.error?.message || `HTTP ${response.status}`;
    throw new AppError(redact(String(reason).slice(0, 120), secrets), {
      status: 502,
      code: "firestore_error"
    });
  }
  return { status: response.status, json };
}
async function identity({ url, accessToken, body, fetchImpl = globalThis.fetch, secrets = [] }) {
  let response;
  try {
    response = await fetchImpl(url, {
      method: "POST",
      headers: { authorization: `Bearer ${accessToken}`, "content-type": "application/json" },
      body: JSON.stringify(body)
    });
  } catch {
    throw new AppError("could not reach Identity Toolkit", { status: 502, code: "identity_unreachable" });
  }
  const text = await response.text().catch(() => "");
  let json = null;
  try {
    json = text ? JSON.parse(text) : null;
  } catch {
    json = null;
  }
  if (response.status >= 400) {
    const reason = json?.error?.message || `HTTP ${response.status}`;
    throw new AppError(redact(String(reason).slice(0, 120), secrets), {
      status: 502,
      code: "identity_error"
    });
  }
  return json;
}
async function listAdminDocuments({ projectId, accessToken, fetchImpl = globalThis.fetch, secrets = [] }) {
  const out = [];
  let pageToken = "";
  for (let page = 0; page < MAX_PAGES; page += 1) {
    const url = `${documentsBase(projectId)}/admins?pageSize=${PAGE_SIZE}` + (pageToken ? `&pageToken=${encodeURIComponent(pageToken)}` : "");
    const { json } = await firestore({ method: "GET", url, accessToken, fetchImpl, secrets });
    const documents = Array.isArray(json?.documents) ? json.documents : [];
    for (const document of documents) {
      const uid = documentId(document);
      if (!uid) continue;
      const permissions = parseAdminPermissions(document);
      out.push({ uid, role: permissions.role, canAnnounce: permissions.canAnnounce, name: permissions.name });
    }
    pageToken = typeof json?.nextPageToken === "string" ? json.nextPageToken : "";
    if (!pageToken) break;
  }
  return out;
}
async function lookupUsers({ projectId, accessToken, localIds, fetchImpl = globalThis.fetch, secrets = [] }) {
  const users = /* @__PURE__ */ new Map();
  const ids = Array.isArray(localIds) ? localIds.filter(Boolean) : [];
  for (let i = 0; i < ids.length; i += LOOKUP_CHUNK) {
    const chunk = ids.slice(i, i + LOOKUP_CHUNK);
    const json = await identity({
      url: `${identityBase(projectId)}/accounts:lookup`,
      accessToken,
      body: { localId: chunk },
      fetchImpl,
      secrets
    });
    for (const user of Array.isArray(json?.users) ? json.users : []) {
      if (!user || typeof user.localId !== "string") continue;
      users.set(user.localId, {
        email: typeof user.email === "string" ? user.email : "",
        name: typeof user.displayName === "string" ? user.displayName : ""
      });
    }
  }
  return users;
}
async function findUidByEmail({ projectId, accessToken, email, fetchImpl = globalThis.fetch, secrets = [] }) {
  const json = await identity({
    url: `${identityBase(projectId)}/accounts:lookup`,
    accessToken,
    body: { email: [email] },
    fetchImpl,
    secrets
  });
  const user = Array.isArray(json?.users) ? json.users[0] : null;
  return user && typeof user.localId === "string" ? user.localId : null;
}
async function requireFullAdmin({ uid, env, projectId, accessToken, fetchImpl = globalThis.fetch }) {
  const admin = await checkAdminAccess({ uid, env, projectId, accessToken, fetchImpl });
  if (admin.source !== "firestore" && admin.source !== "cache") {
    throw new AppError("the admin list could not be read right now", {
      status: 503,
      code: "admin_check_unavailable"
    });
  }
  if (!admin.allowed) {
    throw new AppError("this account is not an admin", { status: 403, code: "forbidden" });
  }
  if (admin.role !== FULL_ROLE) {
    throw new AppError("only a full admin can manage admins", {
      status: 403,
      code: "forbidden_full_only"
    });
  }
  return admin;
}
async function readAdminDoc({ projectId, accessToken, uid, fetchImpl, secrets }) {
  const { status, json } = await firestore({
    method: "GET",
    url: `${documentsBase(projectId)}/admins/${encodeURIComponent(uid)}`,
    accessToken,
    fetchImpl,
    secrets
  });
  if (status === 404) return null;
  return parseAdminPermissions(json);
}
async function writeAdminDoc({ projectId, accessToken, uid, role, canAnnounce, name, fetchImpl, secrets }) {
  const fields = {};
  if (typeof role === "string" && role) fields.role = { stringValue: role };
  if (typeof canAnnounce === "boolean") fields.canAnnounce = { booleanValue: canAnnounce };
  if (typeof name === "string") fields.name = { stringValue: name };
  const mask = Object.keys(fields).map((key) => `updateMask.fieldPaths=${encodeURIComponent(key)}`).join("&");
  await firestore({
    method: "PATCH",
    url: `${documentsBase(projectId)}/admins/${encodeURIComponent(uid)}?${mask}`,
    accessToken,
    body: { fields },
    fetchImpl,
    secrets
  });
}
async function deleteAdminDoc({ projectId, accessToken, uid, fetchImpl, secrets }) {
  await firestore({
    method: "DELETE",
    url: `${documentsBase(projectId)}/admins/${encodeURIComponent(uid)}`,
    accessToken,
    fetchImpl,
    secrets
  });
}
function row(entry, users) {
  const user = users.get(entry.uid) || { email: "", name: "" };
  const name = (entry.name || "").trim() || user.name || "";
  return { uid: entry.uid, email: user.email, name, role: entry.role, canAnnounce: entry.canAnnounce };
}
async function handleAdminsList({ uid, env, projectId, accessToken, fetchImpl = globalThis.fetch }) {
  await requireFullAdmin({ uid, env, projectId, accessToken, fetchImpl });
  const secrets = [env?.SERVICE_ACCOUNT_JSON];
  const entries = await listAdminDocuments({ projectId, accessToken, fetchImpl, secrets });
  const users = await lookupUsers({
    projectId,
    accessToken,
    localIds: entries.map((entry) => entry.uid),
    fetchImpl,
    secrets
  });
  const admins = entries.map((entry) => row(entry, users));
  admins.sort((a, b) => {
    const left = (a.name || a.email || a.uid).toLowerCase();
    const right = (b.name || b.email || b.uid).toLowerCase();
    return left.localeCompare(right);
  });
  return { ok: true, admins };
}
async function handleAdminsAdd({ uid, env, projectId, accessToken, body, fetchImpl = globalThis.fetch }) {
  await requireFullAdmin({ uid, env, projectId, accessToken, fetchImpl });
  const secrets = [env?.SERVICE_ACCOUNT_JSON];
  const email = typeof body?.email === "string" ? body.email.trim() : "";
  if (!isEmail(email)) {
    throw new AppError("a valid email address is required", { status: 400, code: "bad_email" });
  }
  const role = body?.role === "limited" ? "limited" : FULL_ROLE;
  const name = cleanName(body?.name);
  const targetUid = await findUidByEmail({ projectId, accessToken, email, fetchImpl, secrets });
  if (!targetUid) {
    throw new AppError("no account uses this email yet", { status: 404, code: "user_not_found" });
  }
  const existing = await readAdminDoc({ projectId, accessToken, uid: targetUid, fetchImpl, secrets });
  if (existing) {
    throw new AppError("this account is already an admin", { status: 409, code: "already_admin" });
  }
  await writeAdminDoc({
    projectId,
    accessToken,
    uid: targetUid,
    role,
    canAnnounce: false,
    ...name ? { name } : {},
    fetchImpl,
    secrets
  });
  const users = await lookupUsers({ projectId, accessToken, localIds: [targetUid], fetchImpl, secrets });
  return { ok: true, admin: row({ uid: targetUid, role, canAnnounce: false, name }, users) };
}
async function handleAdminsSet({ uid, env, projectId, accessToken, body, fetchImpl = globalThis.fetch }) {
  await requireFullAdmin({ uid, env, projectId, accessToken, fetchImpl });
  const secrets = [env?.SERVICE_ACCOUNT_JSON];
  const target = typeof body?.uid === "string" ? body.uid.trim() : "";
  if (!isUid(target)) {
    throw new AppError("a valid uid is required", { status: 400, code: "bad_uid" });
  }
  if (typeof body?.canAnnounce !== "boolean") {
    throw new AppError("canAnnounce must be true or false", { status: 400, code: "bad_can_announce" });
  }
  const existing = await readAdminDoc({ projectId, accessToken, uid: target, fetchImpl, secrets });
  if (!existing) {
    throw new AppError("this account is not an admin any more", { status: 404, code: "not_admin" });
  }
  await writeAdminDoc({
    projectId,
    accessToken,
    uid: target,
    canAnnounce: body.canAnnounce,
    fetchImpl,
    secrets
  });
  const users = await lookupUsers({ projectId, accessToken, localIds: [target], fetchImpl, secrets });
  return {
    ok: true,
    admin: row({ uid: target, role: existing.role, canAnnounce: body.canAnnounce }, users)
  };
}
async function handleAdminsName({ uid, env, projectId, accessToken, body, fetchImpl = globalThis.fetch }) {
  await requireFullAdmin({ uid, env, projectId, accessToken, fetchImpl });
  const secrets = [env?.SERVICE_ACCOUNT_JSON];
  const target = typeof body?.uid === "string" ? body.uid.trim() : "";
  if (!isUid(target)) {
    throw new AppError("a valid uid is required", { status: 400, code: "bad_uid" });
  }
  const name = cleanName(body?.name);
  const existing = await readAdminDoc({ projectId, accessToken, uid: target, fetchImpl, secrets });
  if (!existing) {
    throw new AppError("this account is not an admin any more", { status: 404, code: "not_admin" });
  }
  await writeAdminDoc({ projectId, accessToken, uid: target, name, fetchImpl, secrets });
  const users = await lookupUsers({ projectId, accessToken, localIds: [target], fetchImpl, secrets });
  return {
    ok: true,
    admin: row({ uid: target, role: existing.role, canAnnounce: existing.canAnnounce, name }, users)
  };
}
async function handleAdminsRemove({ uid, env, projectId, accessToken, body, fetchImpl = globalThis.fetch }) {
  await requireFullAdmin({ uid, env, projectId, accessToken, fetchImpl });
  const secrets = [env?.SERVICE_ACCOUNT_JSON];
  const target = typeof body?.uid === "string" ? body.uid.trim() : "";
  if (!isUid(target)) {
    throw new AppError("a valid uid is required", { status: 400, code: "bad_uid" });
  }
  if (target === uid) {
    throw new AppError("you cannot remove your own admin account", {
      status: 400,
      code: "cannot_remove_self"
    });
  }
  const existing = await readAdminDoc({ projectId, accessToken, uid: target, fetchImpl, secrets });
  if (!existing) {
    throw new AppError("this account is not an admin any more", { status: 404, code: "not_admin" });
  }
  if (existing.role === FULL_ROLE) {
    const entries = await listAdminDocuments({ projectId, accessToken, fetchImpl, secrets });
    const fullCount = entries.filter((entry) => entry.role === FULL_ROLE).length;
    if (fullCount <= 1) {
      throw new AppError("the last full admin cannot be removed", {
        status: 409,
        code: "last_full_admin"
      });
    }
  }
  await deleteAdminDoc({ projectId, accessToken, uid: target, fetchImpl, secrets });
  return { ok: true, removed: target };
}

// src/config.js
var PROJECT_ID = "shadholiya";
var TOPIC = "azkar";
var ADMIN_TOPIC = "azkar_admins";
var DATASTORE_SCOPE = "https://www.googleapis.com/auth/datastore";
var WORKER_SCOPE = `${FCM_SCOPE} ${DATASTORE_SCOPE}`;
var IDENTITY_SCOPE = "https://www.googleapis.com/auth/identitytoolkit";
var ADMIN_SCOPE = `${WORKER_SCOPE} ${IDENTITY_SCOPE}`;
var DEFAULT_TTL_SECONDS = 3600;
var TEST_TITLE = "\u0627\u062E\u062A\u0628\u0627\u0631";
var TEST_BODY = "\u0644\u0648 \u0648\u0635\u0644\u0643 \u0627\u0644\u0625\u0634\u0639\u0627\u0631 \u062F\u0647\u060C \u0627\u0644\u0625\u0631\u0633\u0627\u0644 \u0634\u063A\u0627\u0644.";
function parseTtl(raw) {
  const value = Number.parseInt(String(raw ?? ""), 10);
  if (!Number.isFinite(value) || value <= 0) return DEFAULT_TTL_SECONDS;
  return value;
}

// src/app-data.js
var FEEDBACK_COLLECTION = "feedback";
var DEVICES_COLLECTION = "devices";
var LIMITS_COLLECTION = "feedback_limits";
var MAX_TEXT = 500;
var NO_NAME = "\u0628\u062F\u0648\u0646 \u0627\u0633\u0645";
var MAX_NAME = 40;
var MAX_APP = 40;
var MAX_UID = 128;
var MAX_BODY_BYTES = 2048;
var DAILY_FEEDBACK_PER_DEVICE = 5;
var PAGE_SIZE2 = 300;
var MAX_PAGES2 = 3;
var DEVICE_ID = /^[A-Za-z0-9_-]{8,64}$/;
var CAIRO_TIME_ZONE = "Africa/Cairo";
function documentsBase2(projectId) {
  return `https://firestore.googleapis.com/v1/projects/${encodeURIComponent(projectId)}/databases/(default)/documents`;
}
async function firestore2({ method, url, accessToken, body, fetchImpl = globalThis.fetch, secrets = [] }) {
  let response;
  try {
    response = await fetchImpl(url, {
      method,
      headers: {
        authorization: `Bearer ${accessToken}`,
        accept: "application/json",
        ...body ? { "content-type": "application/json" } : {}
      },
      ...body ? { body: JSON.stringify(body) } : {}
    });
  } catch {
    throw new AppError("could not reach Firestore", { status: 502, code: "firestore_unreachable" });
  }
  const text = await response.text().catch(() => "");
  let json = null;
  try {
    json = text ? JSON.parse(text) : null;
  } catch {
    json = null;
  }
  if (response.status >= 400 && response.status !== 404 && response.status !== 409) {
    const reason = json?.error?.status || json?.error?.message || `HTTP ${response.status}`;
    throw new AppError(redact(String(reason).slice(0, 120), secrets), {
      status: 502,
      code: "firestore_error"
    });
  }
  return { status: response.status, json };
}
function cleanLine(value, max) {
  if (typeof value !== "string") return "";
  return value.replace(/\s+/g, " ").trim().slice(0, max);
}
function cleanText(value) {
  if (typeof value !== "string") return "";
  return value.replace(/\r\n/g, "\n").trim().slice(0, MAX_TEXT);
}
function cleanDeviceId(value) {
  const id = typeof value === "string" ? value.trim() : "";
  return DEVICE_ID.test(id) ? id : "";
}
function int(value) {
  const number = Number.parseInt(String(value ?? ""), 10);
  return Number.isFinite(number) && number >= 0 ? number : 0;
}
function cairoDay(nowMs) {
  const parts = new Intl.DateTimeFormat("en-CA", {
    timeZone: CAIRO_TIME_ZONE,
    year: "numeric",
    month: "2-digit",
    day: "2-digit"
  }).formatToParts(new Date(nowMs));
  const pick = (type) => parts.find((part) => part.type === type)?.value ?? "";
  return `${pick("year")}-${pick("month")}-${pick("day")}`;
}
function stringField(value) {
  return { stringValue: String(value ?? "") };
}
function intField(value) {
  return { integerValue: String(Math.floor(Number(value) || 0)) };
}
function assertSmallBody(body) {
  if (body == null || typeof body !== "object" || Array.isArray(body)) {
    throw new AppError("the request body must be a JSON object", { status: 400, code: "bad_request" });
  }
  const size = JSON.stringify(body).length;
  if (size > MAX_BODY_BYTES) {
    throw new AppError("the request body is too large", { status: 413, code: "body_too_large" });
  }
}
async function handleFeedback({ env, projectId, accessToken, body, nowMs = Date.now(), fetchImpl = globalThis.fetch }) {
  assertSmallBody(body);
  const text = cleanText(body.text);
  if (text.length === 0) {
    throw new AppError("the opinion is empty", { status: 400, code: "empty_text" });
  }
  const device = cleanDeviceId(body.device);
  if (!device) {
    throw new AppError("a valid device id is required", { status: 400, code: "bad_device" });
  }
  const secrets = [env?.SERVICE_ACCOUNT_JSON];
  const base = documentsBase2(projectId);
  const day = cairoDay(nowMs);
  const limitUrl = `${base}/${LIMITS_COLLECTION}/${encodeURIComponent(device)}`;
  const limit = await firestore2({ method: "GET", url: limitUrl, accessToken, fetchImpl, secrets });
  const fields = limit.json?.fields ?? {};
  const usedToday = fields.day?.stringValue === day ? int(fields.count?.integerValue) : 0;
  if (usedToday >= DAILY_FEEDBACK_PER_DEVICE) {
    throw new AppError("too many opinions from this device today", { status: 429, code: "too_many" });
  }
  const deviceDoc = await firestore2({
    method: "GET",
    url: `${base}/${DEVICES_COLLECTION}/${encodeURIComponent(device)}`,
    accessToken,
    fetchImpl,
    secrets
  });
  const deviceName = cleanLine(deviceDoc.json?.fields?.name?.stringValue, MAX_NAME);
  const name = cleanLine(body.name, MAX_NAME) || deviceName || NO_NAME;
  const doc = {
    fields: {
      text: stringField(text),
      name: stringField(name),
      created: intField(nowMs),
      app: stringField(cleanLine(body.app, MAX_APP)),
      code: intField(int(body.code)),
      device: stringField(device),
      status: stringField("new")
    }
  };
  await firestore2({ method: "POST", url: `${base}/${FEEDBACK_COLLECTION}`, accessToken, body: doc, fetchImpl, secrets });
  const mask = "updateMask.fieldPaths=day&updateMask.fieldPaths=count";
  await firestore2({
    method: "PATCH",
    url: `${limitUrl}?${mask}`,
    accessToken,
    body: { fields: { day: stringField(day), count: intField(usedToday + 1) } },
    fetchImpl,
    secrets
  });
  try {
    const message = buildMessage({
      title: "\u0631\u0623\u064A \u062C\u062F\u064A\u062F",
      body: `${name}: ${text}`,
      // التطبيق بيقرا open ويفتح شاشة الآراء على طول
      data: { open: "feedback" },
      topic: ADMIN_TOPIC,
      ttlSeconds: parseTtl(env?.MESSAGE_TTL_SECONDS),
      channelId: typeof env?.ANDROID_CHANNEL_ID === "string" ? env.ANDROID_CHANNEL_ID : ""
    });
    const sent = await sendToTopic({ accessToken, projectId, message, fetchImpl, secrets });
    console.log(JSON.stringify({ event: "feedback_notified", name: sent.name }));
  } catch (error) {
    console.error(
      JSON.stringify({
        event: "feedback_notify_failed",
        detail: redact(error && error.message, secrets)
      })
    );
  }
  const remaining = Math.max(0, DAILY_FEEDBACK_PER_DEVICE - (usedToday + 1));
  return { ok: true, name, remaining };
}
async function handleFeedbackLimits({ env, projectId, accessToken, device, nowMs = Date.now(), fetchImpl = globalThis.fetch }) {
  const id = cleanDeviceId(device);
  if (!id) {
    throw new AppError("a valid device id is required", { status: 400, code: "bad_device" });
  }
  const day = cairoDay(nowMs);
  const result = await firestore2({
    method: "GET",
    url: `${documentsBase2(projectId)}/${LIMITS_COLLECTION}/${encodeURIComponent(id)}`,
    accessToken,
    fetchImpl,
    secrets: [env?.SERVICE_ACCOUNT_JSON]
  });
  const fields = result.json?.fields ?? {};
  const used = fields.day?.stringValue === day ? int(fields.count?.integerValue) : 0;
  return {
    ok: true,
    used,
    limit: DAILY_FEEDBACK_PER_DEVICE,
    remaining: Math.max(0, DAILY_FEEDBACK_PER_DEVICE - used)
  };
}
async function readDeviceName({ projectId, accessToken, device, fetchImpl = globalThis.fetch, secrets = [] }) {
  const id = cleanDeviceId(device);
  if (!id) return "";
  const result = await firestore2({
    method: "GET",
    url: `${documentsBase2(projectId)}/${DEVICES_COLLECTION}/${encodeURIComponent(id)}`,
    accessToken,
    fetchImpl,
    secrets
  });
  return cleanLine(result.json?.fields?.name?.stringValue, MAX_NAME);
}
async function handleDevice({ env, projectId, accessToken, body, nowMs = Date.now(), fetchImpl = globalThis.fetch }) {
  assertSmallBody(body);
  const id = cleanDeviceId(body.id);
  if (!id) {
    throw new AppError("a valid device id is required", { status: 400, code: "bad_device" });
  }
  const secrets = [env?.SERVICE_ACCOUNT_JSON];
  const base = documentsBase2(projectId);
  const url = `${base}/${DEVICES_COLLECTION}/${encodeURIComponent(id)}`;
  const existing = await firestore2({ method: "GET", url, accessToken, fetchImpl, secrets });
  const known = existing.status === 200;
  const previous = known ? existing.json?.fields ?? {} : {};
  const fields = {
    lastSeen: intField(nowMs),
    versionCode: intField(int(body.versionCode)),
    uid: stringField(cleanLine(body.uid, MAX_UID)),
    name: stringField(cleanLine(body.name, MAX_NAME))
  };
  const paths = ["lastSeen", "versionCode", "uid", "name"];
  if (!known) {
    fields.firstSeen = intField(nowMs);
    paths.push("firstSeen");
  }
  const mask = paths.map((path) => `updateMask.fieldPaths=${path}`).join("&");
  await firestore2({ method: "PATCH", url: `${url}?${mask}`, accessToken, body: { fields }, fetchImpl, secrets });
  return {
    ok: true,
    known,
    firstSeen: known ? int(previous.firstSeen?.integerValue) : nowMs
  };
}
async function listDevices({ projectId, accessToken, fetchImpl = globalThis.fetch, secrets = [] }) {
  const base = documentsBase2(projectId);
  const out = [];
  let token = "";
  for (let page = 0; page < MAX_PAGES2; page += 1) {
    const mask = "mask.fieldPaths=name&mask.fieldPaths=firstSeen&mask.fieldPaths=lastSeen";
    const url = `${base}/${DEVICES_COLLECTION}?pageSize=${PAGE_SIZE2}&${mask}` + (token ? `&pageToken=${encodeURIComponent(token)}` : "");
    const result = await firestore2({ method: "GET", url, accessToken, fetchImpl, secrets });
    const documents = Array.isArray(result.json?.documents) ? result.json.documents : [];
    for (const document of documents) {
      const fields = document.fields ?? {};
      out.push({
        name: cleanLine(fields.name?.stringValue, MAX_NAME),
        firstSeen: int(fields.firstSeen?.integerValue),
        lastSeen: int(fields.lastSeen?.integerValue)
      });
    }
    token = typeof result.json?.nextPageToken === "string" ? result.json.nextPageToken : "";
    if (!token) break;
  }
  return out;
}
async function listFeedback({ projectId, accessToken, fetchImpl = globalThis.fetch, secrets = [], limit = 100, closed = false }) {
  const base = documentsBase2(projectId);
  const mask = [
    "mask.fieldPaths=text",
    "mask.fieldPaths=name",
    "mask.fieldPaths=created",
    "mask.fieldPaths=app",
    "mask.fieldPaths=code",
    "mask.fieldPaths=closed"
  ].join("&");
  const url = `${base}/${FEEDBACK_COLLECTION}?pageSize=${limit}&orderBy=${encodeURIComponent("created desc")}&${mask}`;
  const result = await firestore2({ method: "GET", url, accessToken, fetchImpl, secrets });
  const documents = Array.isArray(result.json?.documents) ? result.json.documents : [];
  const items = documents.map((document) => {
    const fields = document.fields ?? {};
    const name = typeof document.name === "string" ? document.name : "";
    return {
      id: name.slice(name.lastIndexOf("/") + 1),
      text: cleanText(fields.text?.stringValue),
      name: cleanLine(fields.name?.stringValue, MAX_NAME),
      created: int(fields.created?.integerValue),
      app: cleanLine(fields.app?.stringValue, MAX_APP),
      code: int(fields.code?.integerValue),
      closed: fields.closed?.booleanValue === true
    };
  });
  return items.filter((item) => item.closed === closed);
}
async function handleFeedbackClose({ projectId, accessToken, body, nowMs = Date.now(), fetchImpl = globalThis.fetch, secrets = [] }) {
  assertSmallBody(body);
  const id = typeof body.id === "string" ? body.id.trim() : "";
  if (!/^[A-Za-z0-9]{6,64}$/.test(id)) {
    throw new AppError("a valid opinion id is required", { status: 400, code: "bad_id" });
  }
  const closed = body.closed !== false;
  const fields = { closed: { booleanValue: closed } };
  const paths = ["closed"];
  if (closed) {
    fields.closedAt = intField(nowMs);
    paths.push("closedAt");
  }
  const mask = paths.map((path) => `updateMask.fieldPaths=${path}`).join("&");
  await firestore2({
    method: "PATCH",
    url: `${documentsBase2(projectId)}/${FEEDBACK_COLLECTION}/${encodeURIComponent(id)}?${mask}`,
    accessToken,
    body: { fields },
    fetchImpl,
    secrets
  });
  return { ok: true, id, closed };
}
async function handleFeedbackDelete({ projectId, accessToken, body, nowMs = Date.now(), fetchImpl = globalThis.fetch, secrets = [] }) {
  assertSmallBody(body);
  const base = documentsBase2(projectId);
  const id = typeof body.id === "string" ? body.id.trim() : "";
  const day = typeof body.day === "string" ? body.day.trim() : "";
  if (id) {
    if (!/^[A-Za-z0-9]{6,64}$/.test(id)) {
      throw new AppError("a valid opinion id is required", { status: 400, code: "bad_id" });
    }
    await firestore2({
      method: "DELETE",
      url: `${base}/${FEEDBACK_COLLECTION}/${encodeURIComponent(id)}`,
      accessToken,
      fetchImpl,
      secrets
    });
    return { ok: true, deleted: 1, id };
  }
  if (!/^\d{4}-\d{2}-\d{2}$/.test(day)) {
    throw new AppError("a valid opinion id or day is required", { status: 400, code: "bad_id" });
  }
  const from = cairoDayStart(day);
  const to = from + 864e5;
  if (!Number.isFinite(from)) {
    throw new AppError("that day is not valid", { status: 400, code: "bad_id" });
  }
  const mask = "mask.fieldPaths=created";
  const targets = [];
  let token = "";
  for (let page = 0; page < 3; page += 1) {
    const url = `${base}/${FEEDBACK_COLLECTION}?pageSize=300&${mask}` + (token ? `&pageToken=${encodeURIComponent(token)}` : "");
    const result = await firestore2({ method: "GET", url, accessToken, fetchImpl, secrets });
    const documents = Array.isArray(result.json?.documents) ? result.json.documents : [];
    for (const document of documents) {
      const created = int(document.fields?.created?.integerValue);
      const name = typeof document.name === "string" ? document.name : "";
      const docId = name.slice(name.lastIndexOf("/") + 1);
      if (docId && created >= from && created < to) {
        targets.push(docId);
      }
    }
    token = typeof result.json?.nextPageToken === "string" ? result.json.nextPageToken : "";
    if (!token) break;
  }
  for (const docId of targets) {
    await firestore2({
      method: "DELETE",
      url: `${base}/${FEEDBACK_COLLECTION}/${encodeURIComponent(docId)}`,
      accessToken,
      fetchImpl,
      secrets
    });
  }
  return { ok: true, deleted: targets.length, day };
}
function cairoDayStart(day) {
  if (!/^\d{4}-\d{2}-\d{2}$/.test(String(day || ""))) return NaN;
  const noonUtc = Date.parse(`${day}T12:00:00Z`);
  if (!Number.isFinite(noonUtc)) return NaN;
  const parts = new Intl.DateTimeFormat("en-US", {
    timeZone: CAIRO_TIME_ZONE,
    timeZoneName: "longOffset"
  }).formatToParts(new Date(noonUtc));
  const raw = parts.find((part) => part.type === "timeZoneName")?.value || "";
  const match = /GMT([+-])(\d{1,2})(?::(\d{2}))?/.exec(raw);
  const offset = match ? (match[1] === "-" ? -1 : 1) * ((Number(match[2]) * 60 + Number(match[3] || "0")) * 6e4) : 2 * 36e5;
  return Date.parse(`${day}T00:00:00Z`) - offset;
}

// src/stats.js
var DEVICES_COLLECTION2 = "devices";
var CAIRO_TIME_ZONE2 = "Africa/Cairo";
var DAY_MS = 864e5;
var WEEK_MS = 7 * DAY_MS;
var CAIRO_FALLBACK_OFFSET_MS = 2 * 36e5;
function cairoOffsetMs(nowMs) {
  try {
    const parts = new Intl.DateTimeFormat("en-US", {
      timeZone: CAIRO_TIME_ZONE2,
      timeZoneName: "longOffset"
    }).formatToParts(new Date(nowMs));
    const raw = parts.find((part) => part.type === "timeZoneName")?.value || "";
    const match = /GMT([+-])(\d{1,2})(?::(\d{2}))?/.exec(raw);
    if (!match) return CAIRO_FALLBACK_OFFSET_MS;
    const sign = match[1] === "-" ? -1 : 1;
    return sign * ((Number(match[2]) * 60 + Number(match[3] || "0")) * 6e4);
  } catch {
    return CAIRO_FALLBACK_OFFSET_MS;
  }
}
function startOfDayMs(nowMs, offsetMs = cairoOffsetMs(nowMs)) {
  return Math.floor((nowMs + offsetMs) / DAY_MS) * DAY_MS - offsetMs;
}
function countRequest({ sinceMs = 0 } = {}) {
  const structuredQuery = { from: [{ collectionId: DEVICES_COLLECTION2 }] };
  if (sinceMs > 0) {
    structuredQuery.where = {
      fieldFilter: {
        field: { fieldPath: "lastSeen" },
        op: "GREATER_THAN_OR_EQUAL",
        value: { integerValue: String(Math.floor(sinceMs)) }
      }
    };
  }
  return {
    structuredAggregationQuery: {
      structuredQuery,
      aggregations: [{ alias: "count", count: {} }]
    }
  };
}
function aggregationUrl(projectId) {
  return `https://firestore.googleapis.com/v1/projects/${encodeURIComponent(projectId)}/databases/(default)/documents:runAggregationQuery`;
}
async function countDevices({ projectId, accessToken, sinceMs = 0, fetchImpl = globalThis.fetch, secrets = [] }) {
  let response;
  try {
    response = await fetchImpl(aggregationUrl(projectId), {
      method: "POST",
      headers: {
        authorization: `Bearer ${accessToken}`,
        "content-type": "application/json",
        accept: "application/json"
      },
      body: JSON.stringify(countRequest({ sinceMs }))
    });
  } catch {
    throw new AppError("could not reach Firestore", { status: 502, code: "firestore_unreachable" });
  }
  const text = await response.text().catch(() => "");
  let json = null;
  try {
    json = text ? JSON.parse(text) : null;
  } catch {
    json = null;
  }
  if (response.status >= 400) {
    const reason = json?.error?.status || json?.error?.message || `HTTP ${response.status}`;
    throw new AppError(redact(String(reason).slice(0, 120), secrets), {
      status: 502,
      code: "firestore_error"
    });
  }
  const first = Array.isArray(json) ? json[0] : null;
  const raw = first?.result?.aggregateFields?.count?.integerValue;
  const value = Number.parseInt(String(raw ?? ""), 10);
  if (raw == null || !Number.isFinite(value) || value < 0) {
    throw new AppError("the count could not be read", { status: 502, code: "bad_count" });
  }
  return value;
}
async function handleStats({ uid, env, projectId, accessToken, fetchImpl = globalThis.fetch, nowMs = Date.now() }) {
  await requireFullAdmin({ uid, env, projectId, accessToken, fetchImpl });
  const secrets = [env?.SERVICE_ACCOUNT_JSON];
  const todayFrom = startOfDayMs(nowMs);
  const weekFrom = nowMs - WEEK_MS;
  const [total, today, week, devices] = await Promise.all([
    countDevices({ projectId, accessToken, fetchImpl, secrets }),
    countDevices({ projectId, accessToken, sinceMs: todayFrom, fetchImpl, secrets }),
    countDevices({ projectId, accessToken, sinceMs: weekFrom, fetchImpl, secrets }),
    listDevices({ projectId, accessToken, fetchImpl, secrets }).catch(() => null)
  ]);
  return {
    ok: true,
    stats: {
      total,
      today,
      week,
      todayFrom,
      weekFrom,
      at: nowMs,
      devices: devices ?? [],
      devicesError: devices === null
    }
  };
}

// src/announce.js
var MAX_TITLE = 120;
var MAX_BODY = 400;
var VERSION_DOC = (projectId) => `https://firestore.googleapis.com/v1/projects/${encodeURIComponent(projectId)}/databases/(default)/documents/content/version`;
async function readVersion({ projectId, accessToken, fetchImpl = globalThis.fetch }) {
  try {
    const response = await fetchImpl(VERSION_DOC(projectId), {
      headers: { authorization: `Bearer ${accessToken}`, accept: "application/json" }
    });
    if (!response.ok) return null;
    const json = await response.json();
    const fields = json?.fields ?? {};
    return {
      latestCode: Number.parseInt(String(fields.latestCode?.integerValue ?? ""), 10) || 0,
      latestName: typeof fields.latestName?.stringValue === "string" ? fields.latestName.stringValue : ""
    };
  } catch {
    return null;
  }
}
function cleanText2(value, max) {
  if (typeof value !== "string") return "";
  return value.replace(/\s+/g, " ").trim().slice(0, max);
}
function suggestion(version) {
  const name = version && version.latestName ? version.latestName : "";
  return {
    title: "\u0646\u0633\u062E\u0629 \u062C\u062F\u064A\u062F\u0629",
    body: name ? `\u0646\u0632\u0644\u062A \u0627\u0644\u0646\u0633\u062E\u0629 ${name} \u0645\u0646 \u0627\u0644\u062A\u0637\u0628\u064A\u0642. \u062D\u062F\u0651\u062B \u0639\u0634\u0627\u0646 \u062A\u0648\u0635\u0644\u0643 \u0627\u0644\u0625\u0636\u0627\u0641\u0627\u062A \u0627\u0644\u062C\u062F\u064A\u062F\u0629.` : "\u0646\u0632\u0644\u062A \u0646\u0633\u062E\u0629 \u062C\u062F\u064A\u062F\u0629 \u0645\u0646 \u0627\u0644\u062A\u0637\u0628\u064A\u0642. \u062D\u062F\u0651\u062B \u0639\u0634\u0627\u0646 \u062A\u0648\u0635\u0644\u0643 \u0627\u0644\u0625\u0636\u0627\u0641\u0627\u062A \u0627\u0644\u062C\u062F\u064A\u062F\u0629."
  };
}
async function handleUpdateAnnouncePreview({ projectId, accessToken, fetchImpl = globalThis.fetch }) {
  const [devices, version] = await Promise.all([
    listDevices({ projectId, accessToken, fetchImpl }).catch(() => []),
    readVersion({ projectId, accessToken, fetchImpl })
  ]);
  const text = suggestion(version);
  return {
    ok: true,
    devices: devices.length,
    latestName: version?.latestName ?? "",
    title: text.title,
    body: text.body
  };
}
async function handleUpdateAnnounceSend({ env, projectId, accessToken, body, fetchImpl = globalThis.fetch, secrets = [] }) {
  const title = cleanText2(body?.title, MAX_TITLE);
  const text = cleanText2(body?.body, MAX_BODY);
  if (!title) throw new AppError("the title is empty", { status: 400, code: "empty_title" });
  if (!text) throw new AppError("the text is empty", { status: 400, code: "empty_body" });
  const devices = await listDevices({ projectId, accessToken, fetchImpl }).catch(() => []);
  const message = buildMessage({
    title,
    body: text,
    data: {},
    topic: TOPIC,
    ttlSeconds: parseTtl(env?.MESSAGE_TTL_SECONDS),
    channelId: typeof env?.ANDROID_CHANNEL_ID === "string" ? env.ANDROID_CHANNEL_ID : ""
  });
  let sent;
  try {
    sent = await sendToTopic({ accessToken, projectId, message, fetchImpl, secrets });
  } catch (error) {
    throw new AppError(redact(error && error.message, secrets), { status: 502, code: "send_failed" });
  }
  return { ok: true, name: sent.name, devices: devices.length, title, body: text };
}

// src/chat.js
var ROOM = "halqa";
var CHAT_TOPIC = "azkar_suhba";
var MAX_TEXT2 = 300;
var MAX_NAME2 = 40;
var DAILY_LIMIT = 20;
var MIN_GAP_MS = 5e3;
var NOTIFY_GAP_MS = 12e4;
var PAGE_DEFAULT = 50;
var PAGE_MAX = 100;
var NO_NAME2 = "\u0628\u062F\u0648\u0646 \u0627\u0633\u0645";
var DELETED_TEXT = "\u0631\u0633\u0627\u0644\u0629 \u0627\u062A\u062D\u0630\u0641\u062A";
var DEVICE_ID2 = /^[A-Za-z0-9_-]{8,64}$/;
var schemaReady = false;
function chatDb(env) {
  const d1 = env && env.CHAT_DB;
  if (!d1 || typeof d1.prepare !== "function") {
    throw new AppError(
      "the chat database is not connected (add a D1 binding named CHAT_DB to this Worker)",
      { status: 503, code: "chat_not_configured" }
    );
  }
  return d1;
}
async function ensureSchema(d1) {
  if (schemaReady) return;
  await d1.batch([
    d1.prepare(`CREATE TABLE IF NOT EXISTS messages (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      room TEXT NOT NULL,
      author_device TEXT NOT NULL,
      author_uid TEXT NOT NULL DEFAULT '',
      author_name TEXT NOT NULL DEFAULT '',
      text TEXT NOT NULL,
      created INTEGER NOT NULL,
      deleted INTEGER NOT NULL DEFAULT 0,
      edited INTEGER NOT NULL DEFAULT 0
    )`),
    d1.prepare("CREATE INDEX IF NOT EXISTS idx_messages_room_id ON messages (room, id)"),
    d1.prepare("CREATE INDEX IF NOT EXISTS idx_messages_device ON messages (author_device)"),
    d1.prepare("CREATE TABLE IF NOT EXISTS settings (key TEXT PRIMARY KEY, value TEXT NOT NULL)"),
    d1.prepare("CREATE TABLE IF NOT EXISTS bans (device TEXT PRIMARY KEY, at INTEGER NOT NULL, by_uid TEXT)"),
    d1.prepare("CREATE TABLE IF NOT EXISTS limits (device TEXT PRIMARY KEY, day TEXT NOT NULL, count INTEGER NOT NULL)")
  ]);
  try {
    await d1.prepare("ALTER TABLE messages ADD COLUMN edited INTEGER NOT NULL DEFAULT 0").run();
  } catch {
  }
  schemaReady = true;
}
function cleanLine2(value, max) {
  if (typeof value !== "string") return "";
  return value.replace(/\s+/g, " ").trim().slice(0, max);
}
function cleanText3(value) {
  if (typeof value !== "string") return "";
  return value.replace(/\r\n/g, "\n").trim().slice(0, MAX_TEXT2);
}
function cleanDeviceId2(value) {
  const id = typeof value === "string" ? value.trim() : "";
  return DEVICE_ID2.test(id) ? id : "";
}
function hasLink(text) {
  const value = String(text || "");
  return /:\/\//.test(value) || /\bwww\./i.test(value) || /\b[a-z0-9-]{2,}\.(com|net|org|io|me|app|link|ly|co)\b/i.test(value);
}
function cairoDay2(nowMs) {
  const parts = new Intl.DateTimeFormat("en-CA", {
    timeZone: "Africa/Cairo",
    year: "numeric",
    month: "2-digit",
    day: "2-digit"
  }).formatToParts(new Date(nowMs));
  const pick = (type) => parts.find((part) => part.type === type)?.value ?? "";
  return `${pick("year")}-${pick("month")}-${pick("day")}`;
}
async function readSettings(d1) {
  const rows = await d1.prepare("SELECT key, value FROM settings").all();
  const map = {};
  for (const row2 of rows?.results ?? []) map[row2.key] = row2.value;
  return {
    visible: map.chat_visible !== "0",
    open: map.chat_open !== "0",
    lastNotified: Number.parseInt(map.last_notified || "0", 10) || 0
  };
}
async function writeSetting(d1, key, value) {
  await d1.prepare("INSERT INTO settings (key, value) VALUES (?, ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value").bind(key, String(value)).run();
}
async function handleChatState({ env }) {
  const d1 = chatDb(env);
  await ensureSchema(d1);
  const settings = await readSettings(d1);
  return { ok: true, configured: true, visible: settings.visible, open: settings.open };
}
async function handleChatList({ env, after = 0, limit = PAGE_DEFAULT, device = "" }) {
  const d1 = chatDb(env);
  await ensureSchema(d1);
  const settings = await readSettings(d1);
  if (!settings.visible) {
    return { ok: true, visible: false, open: settings.open, items: [] };
  }
  const size = Math.min(Math.max(Number.parseInt(String(limit), 10) || PAGE_DEFAULT, 1), PAGE_MAX);
  const since = Number.parseInt(String(after), 10) || 0;
  const rows = since > 0 ? await d1.prepare("SELECT id, author_device, author_name, text, created, deleted, edited FROM messages WHERE room = ? AND id > ? ORDER BY id ASC LIMIT ?").bind(ROOM, since, size).all() : await d1.prepare("SELECT id, author_device, author_name, text, created, deleted, edited FROM messages WHERE room = ? ORDER BY id DESC LIMIT ?").bind(ROOM, size).all();
  const mineId = cleanDeviceId2(device);
  const list = (rows?.results ?? []).map((row2) => ({
    id: row2.id,
    name: cleanLine2(row2.author_name, MAX_NAME2) || NO_NAME2,
    text: row2.deleted ? DELETED_TEXT : row2.text,
    created: row2.created,
    deleted: row2.deleted === 1,
    edited: row2.edited === 1,
    mine: mineId !== "" && row2.author_device === mineId
  }));
  if (since <= 0) list.reverse();
  return { ok: true, visible: true, open: settings.open, items: list };
}
async function handleChatSend({ env, projectId, accessToken, body, name = "", allowClosed = false, nowMs = Date.now(), fetchImpl = globalThis.fetch, secrets = [] }) {
  const d1 = chatDb(env);
  await ensureSchema(d1);
  const settings = await readSettings(d1);
  if (!settings.visible) {
    throw new AppError("the chat is hidden right now", { status: 403, code: "chat_hidden" });
  }
  if (!settings.open && !allowClosed) {
    throw new AppError("the chat is read-only right now", { status: 403, code: "chat_closed" });
  }
  const device = cleanDeviceId2(body?.device);
  if (!device) {
    throw new AppError("a valid device id is required", { status: 400, code: "bad_device" });
  }
  const text = cleanText3(body?.text);
  if (!text) {
    throw new AppError("the message is empty", { status: 400, code: "empty_text" });
  }
  if (hasLink(text)) {
    throw new AppError("links are not allowed in the chat", { status: 400, code: "link_not_allowed" });
  }
  const banned = await d1.prepare("SELECT 1 AS banned FROM bans WHERE device = ?").bind(device).first();
  if (banned) {
    throw new AppError("this device cannot write in the chat", { status: 403, code: "banned" });
  }
  const last = await d1.prepare("SELECT created FROM messages WHERE author_device = ? ORDER BY id DESC LIMIT 1").bind(device).first();
  if (last && nowMs - last.created < MIN_GAP_MS) {
    throw new AppError("too fast, wait a moment", { status: 429, code: "too_fast" });
  }
  const day = cairoDay2(nowMs);
  const limit = await d1.prepare("SELECT day, count FROM limits WHERE device = ?").bind(device).first();
  const used = limit && limit.day === day ? limit.count : 0;
  if (used >= DAILY_LIMIT) {
    throw new AppError("daily limit reached for this device", { status: 429, code: "too_many" });
  }
  const authorName = cleanLine2(name, MAX_NAME2) || NO_NAME2;
  const result = await d1.prepare(
    "INSERT INTO messages (room, author_device, author_uid, author_name, text, created, deleted) VALUES (?, ?, ?, ?, ?, ?, 0)"
  ).bind(ROOM, device, cleanLine2(body?.uid, 128), authorName, text, nowMs).run();
  const id = result?.meta?.last_row_id ?? null;
  await d1.prepare("INSERT INTO limits (device, day, count) VALUES (?, ?, ?) ON CONFLICT(device) DO UPDATE SET day = excluded.day, count = excluded.count").bind(device, day, used + 1).run();
  if (nowMs - settings.lastNotified >= NOTIFY_GAP_MS) {
    try {
      const message = buildMessage({
        title: "\u0627\u0644\u0635\u064F\u0651\u062D\u0628\u0629",
        body: `${authorName}: ${text}`.slice(0, 160),
        // التطبيق بيقرا open ويفتح شاشة الصُّحبة على طول
        data: { open: "chat" },
        topic: CHAT_TOPIC,
        ttlSeconds: parseTtl(env?.MESSAGE_TTL_SECONDS),
        channelId: typeof env?.ANDROID_CHANNEL_ID === "string" ? env.ANDROID_CHANNEL_ID : ""
      });
      const sent = await sendToTopic({ accessToken, projectId, message, fetchImpl, secrets });
      await writeSetting(d1, "last_notified", nowMs);
      console.log(JSON.stringify({ event: "chat_notified", name: sent.name }));
    } catch (error) {
      console.error(JSON.stringify({ event: "chat_notify_failed", detail: redact(error && error.message, secrets) }));
    }
  }
  return { ok: true, id, name: authorName };
}
async function handleChatDelete({ env, body }) {
  const d1 = chatDb(env);
  await ensureSchema(d1);
  const id = Number.parseInt(String(body?.id ?? ""), 10);
  if (!Number.isFinite(id) || id <= 0) {
    throw new AppError("a valid message id is required", { status: 400, code: "bad_id" });
  }
  const result = await d1.prepare("UPDATE messages SET deleted = 1, text = ? WHERE id = ? AND room = ?").bind("", id, ROOM).run();
  const changed = result?.meta?.changes ?? 0;
  if (changed === 0) {
    throw new AppError("that message is not there", { status: 404, code: "not_found" });
  }
  return { ok: true, id };
}
var EDIT_WINDOW_MS = 10 * 60 * 1e3;
async function handleChatSettings({ env, body }) {
  const d1 = chatDb(env);
  await ensureSchema(d1);
  if (typeof body?.visible === "boolean") {
    await writeSetting(d1, "chat_visible", body.visible ? "1" : "0");
  }
  if (typeof body?.open === "boolean") {
    await writeSetting(d1, "chat_open", body.open ? "1" : "0");
  }
  const settings = await readSettings(d1);
  return { ok: true, visible: settings.visible, open: settings.open };
}
async function handleChatBan({ env, uid, body, nowMs = Date.now() }) {
  const d1 = chatDb(env);
  await ensureSchema(d1);
  const device = cleanDeviceId2(body?.device);
  if (!device) {
    throw new AppError("a valid device id is required", { status: 400, code: "bad_device" });
  }
  const banned = body?.banned !== false;
  if (banned) {
    await d1.prepare("INSERT INTO bans (device, at, by_uid) VALUES (?, ?, ?) ON CONFLICT(device) DO UPDATE SET at = excluded.at, by_uid = excluded.by_uid").bind(device, nowMs, cleanLine2(uid, 128)).run();
  } else {
    await d1.prepare("DELETE FROM bans WHERE device = ?").bind(device).run();
  }
  return { ok: true, device, banned };
}

// src/tabs.js
var TAB_KEYS = ["home", "wards", "mutoon", "reminders", "studio", "settings", "suhba"];
var DEFAULT_TABS = {
  home: "\u0627\u0644\u0631\u0626\u064A\u0633\u064A\u0629",
  wards: "\u0627\u0644\u0623\u0648\u0631\u0627\u062F",
  mutoon: "\u0627\u0644\u0645\u0643\u062A\u0628\u0629",
  reminders: "\u062A\u0646\u0628\u064A\u0647\u0627\u062A\u064A",
  studio: "\u0627\u0644\u0627\u0633\u062A\u0648\u062F\u064A\u0648",
  settings: "\u0627\u0644\u0625\u0639\u062F\u0627\u062F\u0627\u062A",
  suhba: "\u0627\u0644\u0635\u064F\u0651\u062D\u0628\u0629"
};
var MAX_TAB_NAME = 14;
var DEFAULT_ORDER = ["home", "wards", "mutoon", "reminders", "studio", "suhba", "settings"];
var ORDER_KEY = "_order";
function normalizeOrder(input) {
  const seen = [];
  if (Array.isArray(input)) {
    for (const key of input) {
      if (TAB_KEYS.includes(key) && !seen.includes(key)) seen.push(key);
    }
  }
  for (const key of DEFAULT_ORDER) {
    if (!seen.includes(key)) seen.push(key);
  }
  return seen;
}
function cleanTabName(value) {
  if (typeof value !== "string") return "";
  return value.replace(/\s+/g, " ").trim().slice(0, MAX_TAB_NAME);
}
async function ensureTabsTable(d1) {
  await ensureSchema(d1);
  await d1.prepare("CREATE TABLE IF NOT EXISTS tabs (key TEXT PRIMARY KEY, value TEXT NOT NULL)").run();
}
async function handleTabsGet({ env }) {
  const d1 = chatDb(env);
  await ensureTabsTable(d1);
  const rows = await d1.prepare("SELECT key, value FROM tabs").all();
  const names = { ...DEFAULT_TABS };
  let order = [...DEFAULT_ORDER];
  for (const row2 of rows?.results ?? []) {
    if (row2.key === ORDER_KEY) {
      order = normalizeOrder(String(row2.value || "").split(","));
      continue;
    }
    if (TAB_KEYS.includes(row2.key) && typeof row2.value === "string" && row2.value.trim()) {
      names[row2.key] = cleanTabName(row2.value) || DEFAULT_TABS[row2.key];
    }
  }
  return { ok: true, names, order };
}
async function handleTabsSet({ env, body }) {
  const d1 = chatDb(env);
  await ensureTabsTable(d1);
  if (body && body.reset === true) {
    await d1.prepare("DELETE FROM tabs").run();
    return { ok: true, names: { ...DEFAULT_TABS }, order: [...DEFAULT_ORDER] };
  }
  if (body && body.order !== void 0) {
    const order2 = normalizeOrder(body.order);
    await d1.prepare("INSERT INTO tabs (key, value) VALUES (?, ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value").bind(ORDER_KEY, order2.join(",")).run();
  }
  const input = body && typeof body.names === "object" && body.names ? body.names : null;
  if (!input) {
    throw new AppError("names is required", { status: 400, code: "bad_names" });
  }
  for (const [key, value] of Object.entries(input)) {
    if (!TAB_KEYS.includes(key)) {
      throw new AppError(`unknown tab "${key}"`, { status: 400, code: "bad_names" });
    }
    const name = cleanTabName(value);
    if (!name) {
      await d1.prepare("DELETE FROM tabs WHERE key = ?").bind(key).run();
      continue;
    }
    await d1.prepare("INSERT INTO tabs (key, value) VALUES (?, ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value").bind(key, name).run();
  }
  const rows = await d1.prepare("SELECT key, value FROM tabs").all();
  const names = { ...DEFAULT_TABS };
  let order = [...DEFAULT_ORDER];
  for (const row2 of rows?.results ?? []) {
    if (row2.key === ORDER_KEY) {
      order = normalizeOrder(String(row2.value || "").split(","));
      continue;
    }
    if (TAB_KEYS.includes(row2.key)) names[row2.key] = cleanTabName(row2.value) || DEFAULT_TABS[row2.key];
  }
  return { ok: true, names, order };
}

// src/texts.js
var MAX_TEXT3 = 400;
var KEY_RE = /^[a-z][a-z0-9_]{0,63}$/;
function cleanText4(value) {
  if (typeof value !== "string") return "";
  return value.replace(/\r\n?/g, "\n").trim().slice(0, MAX_TEXT3);
}
async function ensureTextsTable(d1) {
  await ensureSchema(d1);
  await d1.prepare("CREATE TABLE IF NOT EXISTS texts (key TEXT PRIMARY KEY, value TEXT NOT NULL)").run();
}
async function handleTextsGet({ env }) {
  const d1 = chatDb(env);
  await ensureTextsTable(d1);
  const rows = await d1.prepare("SELECT key, value FROM texts").all();
  const texts = {};
  for (const row2 of rows?.results ?? []) {
    if (!KEY_RE.test(row2.key) || typeof row2.value !== "string") continue;
    const value = cleanText4(row2.value);
    if (value) texts[row2.key] = value;
  }
  return { ok: true, texts };
}
async function handleTextsSet({ env, body }) {
  const d1 = chatDb(env);
  await ensureTextsTable(d1);
  if (body && body.reset === true) {
    await d1.prepare("DELETE FROM texts").run();
    return { ok: true, texts: {} };
  }
  const input = body && typeof body.texts === "object" && body.texts ? body.texts : null;
  if (!input) throw new AppError("texts is required", { status: 400, code: "bad_texts" });
  for (const [key, value] of Object.entries(input)) {
    if (!KEY_RE.test(key)) throw new AppError(`unknown text "${key}"`, { status: 400, code: "bad_texts" });
    const text = cleanText4(value);
    if (!text) {
      await d1.prepare("DELETE FROM texts WHERE key = ?").bind(key).run();
      continue;
    }
    await d1.prepare("INSERT INTO texts (key, value) VALUES (?, ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value").bind(key, text).run();
  }
  return await handleTextsGet({ env });
}

// src/scheduled.js
var CAIRO_TZ = "Africa/Cairo";
var SCHEDULE_WINDOW_MS = 5 * 60 * 1e3;
var PUSHLOG_MAX = 400;
var EVENTS_DOC = `projects/${PROJECT_ID}/databases/(default)/documents/content/events`;
var PUSHLOG_DOC = `projects/${PROJECT_ID}/databases/(default)/documents/content/pushlog`;
var REQUESTS = `projects/${PROJECT_ID}/databases/(default)/documents/update_requests`;
function cairoOffsetMinutes(ts) {
  const parts = new Intl.DateTimeFormat("en-US", {
    timeZone: CAIRO_TZ,
    hour12: false,
    year: "numeric",
    month: "2-digit",
    day: "2-digit",
    hour: "2-digit",
    minute: "2-digit",
    second: "2-digit"
  }).formatToParts(new Date(ts));
  const get = (t) => Number((parts.find((p) => p.type === t) || {}).value || 0);
  const asUTC = Date.UTC(get("year"), get("month") - 1, get("day"), get("hour") % 24, get("minute"), get("second"));
  return Math.round((asUTC - ts) / 6e4);
}
function cairoEpoch(dateStr, timeStr) {
  const dm = /^(\d{4})-(\d{2})-(\d{2})$/.exec(String(dateStr || "").trim());
  const tm = /^(\d{1,2}):(\d{2})$/.exec(String(timeStr || "").trim());
  if (!dm || !tm) return 0;
  const guess = Date.UTC(Number(dm[1]), Number(dm[2]) - 1, Number(dm[3]), Number(tm[1]), Number(tm[2]));
  let ts = guess - cairoOffsetMinutes(guess) * 6e4;
  ts = guess - cairoOffsetMinutes(ts) * 6e4;
  return ts;
}
function arabicDigits(value) {
  return String(value).replace(/[0-9]/g, (d) => "\u0660\u0661\u0662\u0663\u0664\u0665\u0666\u0667\u0668\u0669"[Number(d)]);
}
function fsString(field) {
  return field && typeof field.stringValue === "string" ? field.stringValue : "";
}
function fsBool(field, fallback) {
  return field && typeof field.booleanValue === "boolean" ? field.booleanValue : fallback;
}
function fsInts(field) {
  const values = field && field.arrayValue && field.arrayValue.values || [];
  return values.map((v) => Number(v.integerValue || v.doubleValue || 0)).filter((n) => Number.isFinite(n));
}
function reminderText(minutes, timeText) {
  const when = timeText ? " (" + timeText + ")" : "";
  if (minutes >= 1440) {
    const days = Math.round(minutes / 1440);
    return days === 1 ? "\u0641\u0627\u0636\u0644 \u064A\u0648\u0645 \u0639\u0644\u0649 \u0627\u0644\u0645\u0648\u0639\u062F" + when : "\u0641\u0627\u0636\u0644 " + arabicDigits(days) + " \u0623\u064A\u0627\u0645 \u0639\u0644\u0649 \u0627\u0644\u0645\u0648\u0639\u062F" + when;
  }
  if (minutes >= 60) {
    const hours = Math.round(minutes / 60);
    return hours === 1 ? "\u0641\u0627\u0636\u0644 \u0633\u0627\u0639\u0629 \u0639\u0644\u0649 \u0627\u0644\u0645\u0648\u0639\u062F" + when : "\u0641\u0627\u0636\u0644 " + arabicDigits(hours) + " \u0633\u0627\u0639\u0627\u062A \u0639\u0644\u0649 \u0627\u0644\u0645\u0648\u0639\u062F" + when;
  }
  return "\u0641\u0627\u0636\u0644 " + arabicDigits(minutes) + " \u062F\u0642\u064A\u0642\u0629 \u0639\u0644\u0649 \u0627\u0644\u0645\u0648\u0639\u062F" + when;
}
function clockText(timeStr) {
  const tm = /^(\d{1,2}):(\d{2})$/.exec(String(timeStr || "").trim());
  if (!tm) return "";
  let h = Number(tm[1]);
  const m = tm[2];
  const suffix = h < 12 ? "\u0635" : "\u0645";
  h = h % 12;
  if (h === 0) h = 12;
  return arabicDigits(h) + ":" + arabicDigits(m) + " " + suffix;
}
async function firestoreGet(path, accessToken) {
  const response = await fetch("https://firestore.googleapis.com/v1/" + path, {
    headers: { authorization: `Bearer ${accessToken}`, accept: "application/json" }
  });
  if (response.status === 404) return null;
  if (!response.ok) {
    throw new AppError("firestore read failed (HTTP " + response.status + ")", { status: 502, code: "firestore_read" });
  }
  return response.json();
}
async function firestoreSetSent(path, keys, accessToken) {
  const body = {
    fields: {
      sent: { arrayValue: { values: keys.map((k) => ({ stringValue: k })) } }
    }
  };
  const response = await fetch("https://firestore.googleapis.com/v1/" + path + "?updateMask.fieldPaths=sent", {
    method: "PATCH",
    headers: {
      authorization: `Bearer ${accessToken}`,
      "content-type": "application/json",
      accept: "application/json"
    },
    body: JSON.stringify(body)
  });
  if (!response.ok) {
    throw new AppError("firestore write failed (HTTP " + response.status + ")", { status: 502, code: "firestore_write" });
  }
}
async function firestoreListDocs(path, accessToken) {
  const response = await fetch("https://firestore.googleapis.com/v1/" + path + "?pageSize=50", {
    headers: { authorization: `Bearer ${accessToken}`, accept: "application/json" }
  });
  if (response.status === 404) return [];
  if (!response.ok) {
    throw new AppError("firestore list failed (HTTP " + response.status + ")", { status: 502, code: "firestore_list" });
  }
  const body = await response.json();
  return body && body.documents || [];
}
async function firestoreMarkNotified(path, accessToken) {
  const body = { fields: { notified: { booleanValue: true } } };
  const response = await fetch("https://firestore.googleapis.com/v1/" + path + "?updateMask.fieldPaths=notified", {
    method: "PATCH",
    headers: {
      authorization: `Bearer ${accessToken}`,
      "content-type": "application/json",
      accept: "application/json"
    },
    body: JSON.stringify(body)
  });
  if (!response.ok) {
    throw new AppError("firestore patch failed (HTTP " + response.status + ")", { status: 502, code: "firestore_write" });
  }
}
function fsNumber(field) {
  if (!field) return 0;
  const raw = field.integerValue !== void 0 ? field.integerValue : field.doubleValue;
  const value = Number(raw);
  return Number.isFinite(value) ? value : 0;
}
var WEEKDAYS = ["\u0627\u0644\u0623\u062D\u062F", "\u0627\u0644\u0627\u062B\u0646\u064A\u0646", "\u0627\u0644\u062B\u0644\u0627\u062B\u0627\u0621", "\u0627\u0644\u0623\u0631\u0628\u0639\u0627\u0621", "\u0627\u0644\u062E\u0645\u064A\u0633", "\u0627\u0644\u062C\u0645\u0639\u0629", "\u0627\u0644\u0633\u0628\u062A"];
function weekdayName(dateStr) {
  const dm = /^(\d{4})-(\d{2})-(\d{2})$/.exec(String(dateStr || "").trim());
  if (!dm) return "";
  const day = new Date(Date.UTC(Number(dm[1]), Number(dm[2]) - 1, Number(dm[3]))).getUTCDay();
  return WEEKDAYS[day] || "";
}
async function sendScheduledNotifications(env) {
  const serviceAccount = parseServiceAccount(env.SERVICE_ACCOUNT_JSON);
  const accessToken = await getAccessToken(serviceAccount, { scope: WORKER_SCOPE });
  const eventsDoc = await firestoreGet(EVENTS_DOC, accessToken);
  const items = eventsDoc && eventsDoc.fields && eventsDoc.fields.items && eventsDoc.fields.items.arrayValue && eventsDoc.fields.items.arrayValue.values || [];
  const now = Date.now();
  const logDoc = await firestoreGet(PUSHLOG_DOC, accessToken);
  const sentValues = logDoc && logDoc.fields && logDoc.fields.sent && logDoc.fields.sent.arrayValue && logDoc.fields.sent.arrayValue.values || [];
  const sent = sentValues.map((v) => v.stringValue || "");
  const channelId = typeof env.ANDROID_CHANNEL_ID === "string" ? env.ANDROID_CHANNEL_ID : "";
  const added = [];
  const NEW_WINDOW_MS = 14 * 24 * 60 * 60 * 1e3;
  for (const item of items) {
    const f = item && item.mapValue && item.mapValue.fields || {};
    const id = fsString(f.id);
    const title = fsString(f.title);
    if (!id || !title) continue;
    if (!fsBool(f.notifyNew, true)) continue;
    const created = fsNumber(f.createdAt);
    if (!created || created < now - NEW_WINDOW_MS) continue;
    const start = cairoEpoch(fsString(f.date), fsString(f.time));
    if (start && start < now) continue;
    const key = "announce|" + id;
    if (sent.indexOf(key) >= 0) continue;
    const day = weekdayName(fsString(f.date));
    const clock = clockText(fsString(f.time));
    const place = fsString(f.place);
    const when = [day, clock].filter((x) => x).join(" ");
    const body = [title, place].filter((x) => x).join(" \xB7 ") + (when ? " \u2014 " + when : "");
    const message = buildMessage({
      title: "\u0645\u0648\u0639\u062F \u062C\u062F\u064A\u062F",
      body,
      data: {},
      topic: TOPIC,
      ttlSeconds: parseTtl(env.MESSAGE_TTL_SECONDS),
      channelId
    });
    try {
      const result = await sendToTopic({
        accessToken,
        projectId: PROJECT_ID,
        message,
        secrets: [env.SERVICE_ACCOUNT_JSON]
      });
      added.push(key);
      console.log(JSON.stringify({ event: "new_event_announced", key, name: result.name }));
    } catch (error) {
      console.error(JSON.stringify({ event: "new_event_announce_failed", key, detail: redact(error && error.message, [env.SERVICE_ACCOUNT_JSON]) }));
    }
  }
  const due = [];
  for (const item of items) {
    const f = item && item.mapValue && item.mapValue.fields || {};
    const id = fsString(f.id);
    const title = fsString(f.title);
    if (!id || !title) continue;
    if (!fsBool(f.notifyAll, true)) continue;
    const start = cairoEpoch(fsString(f.date), fsString(f.time));
    if (!start) continue;
    const timeText = clockText(fsString(f.time));
    const points = [{ key: id + "|" + start, at: start, minutes: 0 }];
    for (const minutes of fsInts(f.reminders)) {
      if (minutes > 0) {
        const at = start - minutes * 6e4;
        points.push({ key: id + "|" + at, at, minutes });
      }
    }
    for (const point of points) {
      if (point.at <= now && point.at > now - SCHEDULE_WINDOW_MS) {
        due.push({
          key: point.key,
          minutes: point.minutes,
          title,
          type: fsString(f.type),
          place: fsString(f.place),
          timeText
        });
      }
    }
  }
  for (const p of due) {
    if (sent.indexOf(p.key) >= 0 || added.indexOf(p.key) >= 0) continue;
    const body = p.minutes > 0 ? reminderText(p.minutes, p.timeText) : [p.type, p.place].filter((x) => x).join(" \xB7 ") || "\u0627\u0644\u0645\u0648\u0639\u062F \u062F\u0644\u0648\u0642\u062A\u064A";
    const message = buildMessage({
      title: p.title,
      body,
      data: {},
      topic: TOPIC,
      ttlSeconds: parseTtl(env.MESSAGE_TTL_SECONDS),
      channelId
    });
    try {
      const result = await sendToTopic({
        accessToken,
        projectId: PROJECT_ID,
        message,
        secrets: [env.SERVICE_ACCOUNT_JSON]
      });
      added.push(p.key);
      console.log(JSON.stringify({ event: "scheduled_notification_sent", key: p.key, name: result.name }));
    } catch (error) {
      console.error(JSON.stringify({ event: "scheduled_notification_failed", key: p.key, detail: redact(error && error.message, [env.SERVICE_ACCOUNT_JSON]) }));
    }
  }
  try {
    const requests = await firestoreListDocs(REQUESTS, accessToken);
    for (const doc of requests) {
      const f = doc && doc.fields || {};
      if (fsBool(f.notified, false)) continue;
      const at = fsNumber(f.at);
      if (!at) continue;
      const key = "req|" + (doc.name || "") + "|" + at;
      if (sent.indexOf(key) >= 0) continue;
      const name = fsString(f.name);
      const code = fsNumber(f.code);
      const label = name || arabicDigits(code);
      const message = buildMessage({
        title: "\u0637\u0644\u0628 \u062A\u062D\u062F\u064A\u062B",
        body: "\u062C\u0647\u0627\u0632 \u0639\u0644\u0649 \u0627\u0644\u0646\u0633\u062E\u0629 " + label + " \u0628\u064A\u0637\u0644\u0628 \u0627\u0644\u0646\u0633\u062E\u0629 \u0627\u0644\u062C\u062F\u064A\u062F\u0629.",
        data: {},
        topic: ADMIN_TOPIC,
        ttlSeconds: parseTtl(env.MESSAGE_TTL_SECONDS),
        channelId
      });
      try {
        const result = await sendToTopic({
          accessToken,
          projectId: PROJECT_ID,
          message,
          secrets: [env.SERVICE_ACCOUNT_JSON]
        });
        await firestoreMarkNotified(doc.name, accessToken);
        added.push(key);
        console.log(JSON.stringify({ event: "update_request_sent", key, name: result.name }));
      } catch (error) {
        console.error(JSON.stringify({ event: "update_request_failed", key, detail: redact(error && error.message, [env.SERVICE_ACCOUNT_JSON]) }));
      }
    }
  } catch (error) {
    console.error(JSON.stringify({ event: "update_requests_read_failed", detail: redact(error && error.message, [env.SERVICE_ACCOUNT_JSON]) }));
  }
  if (added.length > 0) {
    const keep = sent.concat(added).filter((k) => k).slice(-PUSHLOG_MAX);
    await firestoreSetSent(PUSHLOG_DOC, keep, accessToken);
  }
}

// src/index.js
function bearerToken(request) {
  const header = request.headers.get("authorization") || "";
  const match = /^Bearer\s+(.+)$/i.exec(header.trim());
  return match ? match[1].trim() : "";
}
function testEndpointEnabled(env) {
  return String(env?.ENABLE_TEST_ENDPOINT ?? "").trim().toLowerCase() === "true";
}
async function readJsonBody(request) {
  let text = "";
  try {
    text = await request.text();
  } catch {
    throw new AppError("the request body could not be read", { status: 400, code: "bad_request" });
  }
  if (text.trim().length === 0) return null;
  try {
    return JSON.parse(text);
  } catch {
    throw new AppError("the request body is not valid JSON", { status: 400, code: "invalid_json" });
  }
}
async function sendNotification(env, input, context) {
  const message = buildMessage({
    title: input.title,
    body: input.body,
    data: input.data,
    topic: TOPIC,
    ttlSeconds: parseTtl(env.MESSAGE_TTL_SECONDS),
    channelId: typeof env.ANDROID_CHANNEL_ID === "string" ? env.ANDROID_CHANNEL_ID : ""
  });
  const serviceAccount = context.serviceAccount ?? parseServiceAccount(env.SERVICE_ACCOUNT_JSON);
  const accessToken = context.accessToken ?? await getAccessToken(serviceAccount, { scope: WORKER_SCOPE });
  const result = await sendToTopic({
    accessToken,
    projectId: PROJECT_ID,
    message,
    secrets: [env.SERVICE_ACCOUNT_JSON]
  });
  console.log(
    JSON.stringify({
      event: "notification_sent",
      source: context.source,
      uid: context.uid,
      name: result.name,
      tag: message.android.notification.tag
    })
  );
  return jsonResponse(200, { ok: true, name: result.name, tag: message.android.notification.tag });
}
async function handleSend(request, env) {
  const token = bearerToken(request);
  if (!token) {
    return jsonResponse(
      401,
      { ok: false, error: "missing_token", detail: 'send "Authorization: Bearer <Firebase ID token>"' },
      { "www-authenticate": "Bearer" }
    );
  }
  const { uid } = await verifyFirebaseIdToken(token, { projectId: PROJECT_ID });
  const input = normalizePayload(await readJsonBody(request));
  const serviceAccount = parseServiceAccount(env.SERVICE_ACCOUNT_JSON);
  const accessToken = await getAccessToken(serviceAccount, { scope: WORKER_SCOPE });
  const admin = await checkAdminAccess({ uid, env, projectId: PROJECT_ID, accessToken });
  if (!admin.allowed) {
    let detail;
    if (admin.source === "fallback_admin_uids") {
      detail = `this account is not an admin (the Firestore admin list could not be read: ${admin.firestoreError})`;
    } else if (admin.reason === "no_announce_permission") {
      detail = 'this account is an admin but is not allowed to send announcements (role "limited" and canAnnounce is not true)';
    } else {
      detail = "this account is not an admin";
    }
    console.warn(
      JSON.stringify({
        event: "send_denied",
        uid,
        source: admin.source,
        reason: admin.reason,
        role: admin.role ?? null,
        firestoreError: admin.firestoreError ?? null
      })
    );
    return jsonResponse(403, { ok: false, error: "forbidden", detail });
  }
  console.log(
    JSON.stringify({ event: "admin_check", uid, allowed: true, source: admin.source, reason: admin.reason, role: admin.role ?? null })
  );
  return sendNotification(env, input, { source: "send", uid, serviceAccount, accessToken });
}
async function handleTest(request, env) {
  const payload = await readJsonBody(request);
  const hasContent = payload && typeof payload === "object" && !Array.isArray(payload) && (payload.title || payload.body);
  const input = normalizePayload(hasContent ? payload : { title: TEST_TITLE, body: TEST_BODY });
  return sendNotification(env, input, { source: "test", uid: null });
}
function testPage() {
  const html = `<!doctype html>
<html lang="ar" dir="rtl">
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>\u0627\u062E\u062A\u0628\u0627\u0631 \u0627\u0644\u0625\u0634\u0639\u0627\u0631</title>
<style>
  body { font-family: system-ui, -apple-system, "Segoe UI", sans-serif; background: #f6f5f2; color: #1d1d1f;
         display: flex; min-height: 100vh; margin: 0; align-items: center; justify-content: center; padding: 24px; }
  main { background: #fff; border-radius: 16px; padding: 28px; max-width: 420px; width: 100%; box-shadow: 0 2px 16px rgba(0,0,0,.08); }
  h1 { font-size: 20px; margin: 0 0 8px; }
  p { line-height: 1.7; color: #4a4a4f; margin: 0 0 20px; }
  button { width: 100%; font: inherit; font-size: 17px; padding: 14px; border: 0; border-radius: 12px;
           background: #1d7a4f; color: #fff; cursor: pointer; }
  button:disabled { background: #9aa8a0; }
  #result { margin-top: 16px; font-size: 14px; white-space: pre-wrap; word-break: break-word; }
</style>
<main>
  <h1>\u0627\u062E\u062A\u0628\u0627\u0631 \u0627\u0644\u0625\u0634\u0639\u0627\u0631 \u0627\u0644\u062C\u0645\u0627\u0639\u064A</h1>
  <p>\u062F\u0648\u0633 \u0627\u0644\u0632\u0631\u0627\u0631. \u0644\u0648 \u0627\u0644\u0625\u0634\u0639\u0627\u0631 \u0648\u0635\u0644 \u0639\u0644\u0649 \u0627\u0644\u0623\u062C\u0647\u0632\u0629\u060C \u064A\u0628\u0642\u0649 \u0643\u0644 \u062D\u0627\u062C\u0629 \u0645\u062A\u0638\u0628\u0637\u0629.</p>
  <button id="go" type="button">\u0627\u0628\u0639\u062A \u0625\u0634\u0639\u0627\u0631 \u062A\u062C\u0631\u0628\u0629</button>
  <div id="result"></div>
</main>
<script>
  const button = document.getElementById('go');
  const result = document.getElementById('result');
  button.addEventListener('click', async () => {
    button.disabled = true;
    result.textContent = '\u0628\u064A\u062A\u0628\u0639\u062A...';
    try {
      const response = await fetch('/test', { method: 'POST' });
      const data = await response.json().catch(() => ({}));
      result.textContent = response.ok
        ? '\u062A\u0645 \u0627\u0644\u0625\u0631\u0633\u0627\u0644. \u0631\u0642\u0645 \u0627\u0644\u0631\u0633\u0627\u0644\u0629: ' + (data.name || '-')
        : '\u0641\u0634\u0644: ' + (data.detail || data.error || response.status);
    } catch (error) {
      result.textContent = '\u0641\u0634\u0644 \u0627\u0644\u0627\u062A\u0635\u0627\u0644 \u0628\u0627\u0644\u0633\u064A\u0631\u0641\u0631.';
    } finally {
      button.disabled = false;
    }
  });
<\/script>
</html>`;
  return new Response(html, {
    status: 200,
    headers: { "content-type": "text/html; charset=utf-8", "cache-control": "no-store" }
  });
}
async function requireUid(request) {
  const token = bearerToken(request);
  if (!token) {
    throw new AppError("missing token", { status: 401, code: "missing_token" });
  }
  const { uid } = await verifyFirebaseIdToken(token, { projectId: PROJECT_ID });
  return uid;
}
async function adminContext(env, request) {
  const uid = await requireUid(request);
  const serviceAccount = parseServiceAccount(env.SERVICE_ACCOUNT_JSON);
  const accessToken = await getAccessToken(serviceAccount, { scope: ADMIN_SCOPE });
  return { uid, serviceAccount, accessToken };
}
async function handleAdminsRoute(request, env, route) {
  if (route === "list") {
    if (request.method !== "GET") {
      return jsonResponse(405, { ok: false, error: "method_not_allowed" }, { allow: "GET" });
    }
  } else if (request.method !== "POST") {
    return jsonResponse(405, { ok: false, error: "method_not_allowed" }, { allow: "POST" });
  }
  const context = await adminContext(env, request);
  const shared = {
    uid: context.uid,
    env,
    projectId: PROJECT_ID,
    accessToken: context.accessToken
  };
  if (route === "list") {
    const result2 = await handleAdminsList(shared);
    console.log(JSON.stringify({ event: "admins_listed", uid: context.uid, count: result2.admins.length }));
    return jsonResponse(200, result2);
  }
  const body = await readJsonBody(request);
  if (route === "add") {
    const result2 = await handleAdminsAdd({ ...shared, body });
    console.log(JSON.stringify({ event: "admin_added", uid: context.uid, target: result2.admin.uid }));
    return jsonResponse(200, result2);
  }
  if (route === "set") {
    const result2 = await handleAdminsSet({ ...shared, body });
    console.log(JSON.stringify({
      event: "admin_updated",
      uid: context.uid,
      target: result2.admin.uid,
      canAnnounce: result2.admin.canAnnounce
    }));
    return jsonResponse(200, result2);
  }
  if (route === "name") {
    const result2 = await handleAdminsName({ ...shared, body });
    console.log(JSON.stringify({ event: "admin_renamed", uid: context.uid, target: result2.admin.uid }));
    return jsonResponse(200, result2);
  }
  const result = await handleAdminsRemove({ ...shared, body });
  console.log(JSON.stringify({ event: "admin_removed", uid: context.uid, target: result.removed }));
  return jsonResponse(200, result);
}
async function handleFeedbackLimitsRoute(request, env) {
  if (request.method !== "GET") {
    return jsonResponse(405, { ok: false, error: "method_not_allowed" }, { allow: "GET" });
  }
  const device = new URL(request.url).searchParams.get("device") || "";
  const serviceAccount = parseServiceAccount(env.SERVICE_ACCOUNT_JSON);
  const accessToken = await getAccessToken(serviceAccount, { scope: WORKER_SCOPE });
  const result = await handleFeedbackLimits({ env, projectId: PROJECT_ID, accessToken, device });
  return jsonResponse(200, result);
}
async function handleFeedbackRoute(request, env) {
  if (request.method === "GET") {
    const context = await adminContext(env, request);
    await requireFullAdmin({
      uid: context.uid,
      env,
      projectId: PROJECT_ID,
      accessToken: context.accessToken
    });
    const closed = new URL(request.url).searchParams.get("closed") === "1";
    const items = await listFeedback({
      projectId: PROJECT_ID,
      accessToken: context.accessToken,
      secrets: [env.SERVICE_ACCOUNT_JSON],
      closed
    });
    console.log(JSON.stringify({ event: "feedback_listed", uid: context.uid, count: items.length, closed }));
    return jsonResponse(200, { ok: true, items });
  }
  if (request.method !== "POST") {
    return jsonResponse(405, { ok: false, error: "method_not_allowed" }, { allow: "GET, POST" });
  }
  const body = await readJsonBody(request);
  const serviceAccount = parseServiceAccount(env.SERVICE_ACCOUNT_JSON);
  const accessToken = await getAccessToken(serviceAccount, { scope: WORKER_SCOPE });
  const result = await handleFeedback({ env, projectId: PROJECT_ID, accessToken, body });
  console.log(JSON.stringify({ event: "feedback_saved", ok: true }));
  return jsonResponse(200, result);
}
async function handleAppWrite(request, env, kind) {
  if (request.method !== "POST") {
    return jsonResponse(405, { ok: false, error: "method_not_allowed" }, { allow: "POST" });
  }
  const body = await readJsonBody(request);
  const serviceAccount = parseServiceAccount(env.SERVICE_ACCOUNT_JSON);
  const accessToken = await getAccessToken(serviceAccount, { scope: WORKER_SCOPE });
  const shared = { env, projectId: PROJECT_ID, accessToken, body };
  const result = kind === "feedback" ? await handleFeedback(shared) : await handleDevice(shared);
  console.log(JSON.stringify({ event: kind === "feedback" ? "feedback_saved" : "device_saved", ok: true }));
  return jsonResponse(200, result);
}
async function handleFeedbackCloseRoute(request, env) {
  if (request.method !== "POST") {
    return jsonResponse(405, { ok: false, error: "method_not_allowed" }, { allow: "POST" });
  }
  const context = await adminContext(env, request);
  await requireFullAdmin({
    uid: context.uid,
    env,
    projectId: PROJECT_ID,
    accessToken: context.accessToken
  });
  const body = await readJsonBody(request);
  const result = await handleFeedbackClose({
    projectId: PROJECT_ID,
    accessToken: context.accessToken,
    body,
    secrets: [env.SERVICE_ACCOUNT_JSON]
  });
  console.log(JSON.stringify({ event: "feedback_closed", uid: context.uid, id: result.id, closed: result.closed }));
  return jsonResponse(200, result);
}
async function handleUpdateAnnounceRoute(request, env) {
  if (request.method !== "GET" && request.method !== "POST") {
    return jsonResponse(405, { ok: false, error: "method_not_allowed" }, { allow: "GET, POST" });
  }
  const context = await adminContext(env, request);
  await requireFullAdmin({
    uid: context.uid,
    env,
    projectId: PROJECT_ID,
    accessToken: context.accessToken
  });
  if (request.method === "GET") {
    const result2 = await handleUpdateAnnouncePreview({
      projectId: PROJECT_ID,
      accessToken: context.accessToken
    });
    console.log(JSON.stringify({ event: "update_announce_preview", uid: context.uid, devices: result2.devices }));
    return jsonResponse(200, result2);
  }
  const body = await readJsonBody(request);
  const result = await handleUpdateAnnounceSend({
    env,
    projectId: PROJECT_ID,
    accessToken: context.accessToken,
    body,
    secrets: [env.SERVICE_ACCOUNT_JSON]
  });
  console.log(JSON.stringify({ event: "update_announced", uid: context.uid, name: result.name, devices: result.devices }));
  return jsonResponse(200, result);
}
async function handleFeedbackDeleteRoute(request, env) {
  if (request.method !== "POST") {
    return jsonResponse(405, { ok: false, error: "method_not_allowed" }, { allow: "POST" });
  }
  const context = await adminContext(env, request);
  await requireFullAdmin({
    uid: context.uid,
    env,
    projectId: PROJECT_ID,
    accessToken: context.accessToken
  });
  const body = await readJsonBody(request);
  const result = await handleFeedbackDelete({
    projectId: PROJECT_ID,
    accessToken: context.accessToken,
    body,
    secrets: [env.SERVICE_ACCOUNT_JSON]
  });
  console.log(JSON.stringify({ event: "feedback_deleted", uid: context.uid, deleted: result.deleted }));
  return jsonResponse(200, result);
}
async function handleChatRoute(request, env, action) {
  const url = new URL(request.url);
  if (action === "send" && request.method !== "POST") {
    return jsonResponse(405, { ok: false, error: "method_not_allowed" }, { allow: "POST" });
  }
  if ((action === "delete" || action === "settings" || action === "ban" || action === "edit") && request.method !== "POST") {
    return jsonResponse(405, { ok: false, error: "method_not_allowed" }, { allow: "POST" });
  }
  if (action === "state" || action === "list") {
    if (request.method !== "GET") {
      return jsonResponse(405, { ok: false, error: "method_not_allowed" }, { allow: "GET" });
    }
    if (action === "state") {
      return jsonResponse(200, await handleChatState({ env }));
    }
    return jsonResponse(200, await handleChatList({
      env,
      after: url.searchParams.get("after") || 0,
      limit: url.searchParams.get("limit") || 50,
      device: url.searchParams.get("device") || ""
    }));
  }
  if (action === "send") {
    const body2 = await readJsonBody(request);
    const serviceAccount = parseServiceAccount(env.SERVICE_ACCOUNT_JSON);
    const accessToken = await getAccessToken(serviceAccount, { scope: WORKER_SCOPE });
    let allowClosed = false;
    const idToken = body2 && typeof body2.idToken === "string" ? body2.idToken.trim() : "";
    if (idToken) {
      try {
        const { uid } = await verifyFirebaseIdToken(idToken, { projectId: PROJECT_ID });
        const admin = await readAdminDocument({
          uid,
          projectId: PROJECT_ID,
          accessToken,
          secrets: [env.SERVICE_ACCOUNT_JSON]
        });
        allowClosed = admin.status === "found" && admin.permissions?.chatWhenClosed === true;
      } catch {
        allowClosed = false;
      }
    }
    const name = await readDeviceName({
      projectId: PROJECT_ID,
      accessToken,
      device: body2 && body2.device,
      secrets: [env.SERVICE_ACCOUNT_JSON]
    }).catch(() => "");
    const result2 = await handleChatSend({
      env,
      projectId: PROJECT_ID,
      accessToken,
      body: body2,
      name,
      allowClosed,
      secrets: [env.SERVICE_ACCOUNT_JSON]
    });
    console.log(JSON.stringify({ event: "chat_sent", id: result2.id, closed_exempt: allowClosed }));
    return jsonResponse(200, result2);
  }
  if (action === "edit") {
    const editBody = await readJsonBody(request);
    const result2 = await handleChatEdit({ env, body: editBody });
    console.log(JSON.stringify({ event: "chat_edited", id: result2.id }));
    return jsonResponse(200, result2);
  }
  const context = await adminContext(env, request);
  await requireFullAdmin({
    uid: context.uid,
    env,
    projectId: PROJECT_ID,
    accessToken: context.accessToken
  });
  const body = await readJsonBody(request);
  if (action === "delete") {
    const result2 = await handleChatDelete({ env, body });
    console.log(JSON.stringify({ event: "chat_deleted", uid: context.uid, id: result2.id }));
    return jsonResponse(200, result2);
  }
  if (action === "settings") {
    const result2 = await handleChatSettings({ env, body });
    console.log(JSON.stringify({ event: "chat_settings", uid: context.uid, visible: result2.visible, open: result2.open }));
    return jsonResponse(200, result2);
  }
  const result = await handleChatBan({ env, uid: context.uid, body });
  console.log(JSON.stringify({ event: "chat_ban", uid: context.uid, banned: result.banned }));
  return jsonResponse(200, result);
}
async function handleTabsRoute(request, env) {
  if (request.method === "GET") {
    return jsonResponse(200, await handleTabsGet({ env }));
  }
  if (request.method !== "POST") {
    return jsonResponse(405, { ok: false, error: "method_not_allowed" }, { allow: "GET, POST" });
  }
  const context = await adminContext(env, request);
  await requireFullAdmin({
    uid: context.uid,
    env,
    projectId: PROJECT_ID,
    accessToken: context.accessToken
  });
  const body = await readJsonBody(request);
  const result = await handleTabsSet({ env, body });
  console.log(JSON.stringify({ event: "tabs_saved", uid: context.uid }));
  return jsonResponse(200, result);
}
async function handleTextsRoute(request, env) {
  if (request.method === "GET") {
    return jsonResponse(200, await handleTextsGet({ env }));
  }
  if (request.method !== "POST") {
    return jsonResponse(405, { ok: false, error: "method_not_allowed" }, { allow: "GET, POST" });
  }
  const context = await adminContext(env, request);
  await requireFullAdmin({
    uid: context.uid,
    env,
    projectId: PROJECT_ID,
    accessToken: context.accessToken
  });
  const body = await readJsonBody(request);
  const result = await handleTextsSet({ env, body });
  console.log(JSON.stringify({ event: "texts_saved", uid: context.uid }));
  return jsonResponse(200, result);
}
async function handleStatsRoute(request, env) {
  if (request.method !== "GET") {
    return jsonResponse(405, { ok: false, error: "method_not_allowed" }, { allow: "GET" });
  }
  const context = await adminContext(env, request);
  const result = await handleStats({
    uid: context.uid,
    env,
    projectId: PROJECT_ID,
    accessToken: context.accessToken
  });
  console.log(JSON.stringify({ event: "stats_read", uid: context.uid, ...result.stats }));
  return jsonResponse(200, result);
}
function errorResponse(error, env) {
  const known = error instanceof AppError;
  const status = known ? error.status : 500;
  const code = known ? error.code : "internal_error";
  const detail = redact(known ? error.message : "internal error", [env?.SERVICE_ACCOUNT_JSON]);
  const line = JSON.stringify({ event: "request_failed", status, code, detail });
  if (status >= 500) console.error(line);
  else console.warn(line);
  return jsonResponse(status, { ok: false, error: code, detail });
}
var worker = {
  async fetch(request, env) {
    const url = new URL(request.url);
    try {
      if (url.pathname === "/send") {
        if (request.method !== "POST") {
          return jsonResponse(405, { ok: false, error: "method_not_allowed" }, { allow: "POST" });
        }
        return await handleSend(request, env);
      }
      if (url.pathname === "/admins") {
        return await handleAdminsRoute(request, env, "list");
      }
      if (url.pathname === "/admins/add") {
        return await handleAdminsRoute(request, env, "add");
      }
      if (url.pathname === "/admins/set") {
        return await handleAdminsRoute(request, env, "set");
      }
      if (url.pathname === "/admins/name") {
        return await handleAdminsRoute(request, env, "name");
      }
      if (url.pathname === "/admins/remove") {
        return await handleAdminsRoute(request, env, "remove");
      }
      if (url.pathname === "/feedback/delete") {
        return await handleFeedbackDeleteRoute(request, env);
      }
      if (url.pathname === "/feedback/close") {
        return await handleFeedbackCloseRoute(request, env);
      }
      if (url.pathname === "/feedback/limits") {
        return await handleFeedbackLimitsRoute(request, env);
      }
      if (url.pathname === "/feedback") {
        return await handleFeedbackRoute(request, env);
      }
      if (url.pathname === "/device") {
        return await handleAppWrite(request, env, "device");
      }
      if (url.pathname === "/tabs") {
        return await handleTabsRoute(request, env);
      }
      if (url.pathname === "/texts") {
        return await handleTextsRoute(request, env);
      }
      if (url.pathname === "/chat/state") {
        return await handleChatRoute(request, env, "state");
      }
      if (url.pathname === "/chat") {
        return await handleChatRoute(request, env, "list");
      }
      if (url.pathname === "/chat/send") {
        return await handleChatRoute(request, env, "send");
      }
      if (url.pathname === "/chat/edit") {
        return await handleChatRoute(request, env, "edit");
      }
      if (url.pathname === "/chat/delete") {
        return await handleChatRoute(request, env, "delete");
      }
      if (url.pathname === "/chat/settings") {
        return await handleChatRoute(request, env, "settings");
      }
      if (url.pathname === "/chat/ban") {
        return await handleChatRoute(request, env, "ban");
      }
      if (url.pathname === "/announce-update") {
        return await handleUpdateAnnounceRoute(request, env);
      }
      if (url.pathname === "/stats") {
        return await handleStatsRoute(request, env);
      }
      if (url.pathname === "/test") {
        if (!testEndpointEnabled(env)) return jsonResponse(404, { ok: false, error: "not_found" });
        if (request.method === "GET") return testPage();
        if (request.method !== "POST") {
          return jsonResponse(405, { ok: false, error: "method_not_allowed" }, { allow: "GET, POST" });
        }
        return await handleTest(request, env);
      }
      return jsonResponse(404, { ok: false, error: "not_found" });
    } catch (error) {
      return errorResponse(error, env);
    }
  },
  // Cron Trigger (every minute): new-event announcements plus the event-time and
  // reminder pushes. Kept last so a failure there can never affect /send.
  async scheduled(controller, env, ctx) {
    try {
      await sendScheduledNotifications(env);
    } catch (error) {
      console.error(
        JSON.stringify({
          event: "scheduled_failed",
          detail: redact(error && error.message, [env && env.SERVICE_ACCOUNT_JSON])
        })
      );
    }
  }
};
export default worker;
