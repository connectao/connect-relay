export const DEFAULT_POE_PROCESS_ID = "u_Sg9FMNNiwQjwjsW2Dkw1KSzbguJb_ta8FPrdpxkZM";
export const DEFAULT_OWNER_LEDGER_VAULT = "D-91oPt3Yt2Ife8s_vzOF39_sQSg2t8QQRzDPfnG6Ao";
export const DEFAULT_MIN_NODE_FEE_WINSTON = "1000000000000"; // 1 AR (Arweave L1, 1e12 winston)
export const DEFAULT_AKASH_SPKI_PIN = "";
export const DEFAULT_POE_READ_NODES = ["https://au.connectao.xyz:32178"];

function parseCsvEnv(value, fallbackList) {
  if (!value || typeof value !== "string") return [...fallbackList];
  const parsed = value
    .split(",")
    .map((s) => s.trim().replace(/\/+$/, ""))
    .filter(Boolean);
  return parsed.length > 0 ? parsed : [...fallbackList];
}

function parseIntEnv(value, fallback, minValue = 1) {
  const n = Number.parseInt(String(value ?? ""), 10);
  return Number.isFinite(n) && n >= minValue ? n : fallback;
}

function parseBoolEnv(value, fallback) {
  if (value === undefined || value === null || value === "") return fallback;
  const s = String(value).trim().toLowerCase();
  if (s === "true" || s === "1" || s === "yes") return true;
  if (s === "false" || s === "0" || s === "no") return false;
  return fallback;
}

export function loadConfig(env = process.env) {
  return {
    port: parseIntEnv(env.PORT, 8080),
    host: env.HOST?.trim() || "0.0.0.0",
    nodeId: env.NODE_ID?.trim() || "connect-relay-node",
    region: env.REGION?.trim() || "GLOBAL",
    publicUrl: env.PUBLIC_URL?.trim() || "",
    bannerTitle: env.BANNER_TITLE?.trim() || "",
    bannerImageUrl: env.BANNER_IMAGE_URL?.trim() || "",
    bannerClickUrl: env.BANNER_CLICK_URL?.trim() || "",
    poeProcessId: env.POE_PROCESS_ID?.trim() || DEFAULT_POE_PROCESS_ID,
    ownerLedgerVault: env.OWNER_LEDGER_VAULT?.trim() || DEFAULT_OWNER_LEDGER_VAULT,
    minNodeFeeWinston: env.MIN_NODE_FEE_WINSTON?.trim() || env.MIN_NODE_FEE_WINC?.trim() || DEFAULT_MIN_NODE_FEE_WINSTON,
    poeReadNodes: parseCsvEnv(env.POE_READ_NODES, DEFAULT_POE_READ_NODES),
    poeSpkiPins: parseCsvEnv(env.POE_SPKI_PINS, DEFAULT_AKASH_SPKI_PIN ? [DEFAULT_AKASH_SPKI_PIN] : []),
    poeReadTimeoutMs: parseIntEnv(env.POE_READ_TIMEOUT_MS, 4500, 500),
    poeNodeCooldownMs: parseIntEnv(env.POE_NODE_COOLDOWN_MS, 30 * 1000, 0),
    poeCacheTtlMs: parseIntEnv(env.POE_CACHE_TTL_MS, 24 * 60 * 60 * 1000, 1000),
    poeNegCacheTtlMs: parseIntEnv(env.POE_NEG_CACHE_TTL_MS, 30 * 1000, 0),
    maxPoeDbCache: parseIntEnv(env.MAX_POE_DB_CACHE, 1_000_000, 100),
    sqlitePath: env.SQLITE_PATH?.trim() || "./data/relay.db",
    messageTtlMs: parseIntEnv(env.MESSAGE_TTL_MS, 14 * 24 * 60 * 60 * 1000),
    maxInboxPerUser: parseIntEnv(env.MAX_INBOX_PER_USER, 500),
    maxPayloadBytes: parseIntEnv(env.MAX_PAYLOAD_BYTES, 8192),
    authMaxSkewMs: parseIntEnv(env.AUTH_MAX_SKEW_MS, 5 * 60 * 1000),
    rateLimitPerMin: parseIntEnv(env.RATE_LIMIT_PER_MIN, 120),
    maxWsPerKey: parseIntEnv(env.MAX_WS_PER_KEY, 8),
    maxWsClients: parseIntEnv(env.MAX_WS_CLIENTS, 5000),
    wsMaxBufferedBytes: parseIntEnv(env.WS_MAX_BUFFERED_BYTES, 512 * 1024, 16 * 1024),
    trustProxy: parseBoolEnv(env.TRUST_PROXY, true)
  };
}
