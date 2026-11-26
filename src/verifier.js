import { createSpkiHttpClient } from "./httpClient.js";
import {
  buildAuthPayload,
  canonicalMatchKey,
  cleanHex,
  verifySecp256k1Signature
} from "./crypto.js";

const MAX_POS_CACHE_ENTRIES = 50_000;
const MAX_NEG_CACHE_ENTRIES = 10_000;

function optStringCI(obj, keys) {
  if (!obj || typeof obj !== "object") return "";
  for (const key of keys) {
    if (obj[key] !== undefined && obj[key] !== null) return String(obj[key]);
  }
  const lowerMap = new Map(Object.entries(obj).map(([k, v]) => [k.toLowerCase(), v]));
  for (const key of keys) {
    const val = lowerMap.get(key.toLowerCase());
    if (val !== undefined && val !== null) return String(val);
  }
  return "";
}

function unwrapBodyObject(json) {
  if (!json || typeof json !== "object") return null;
  if (typeof json.body === "string") {
    try {
      const parsed = JSON.parse(json.body);
      return parsed && typeof parsed === "object" ? parsed : null;
    } catch {
      return null;
    }
  }
  if (json.body && typeof json.body === "object") {
    return json.body;
  }
  return json;
}

export function isVerifiedEncounterPayload(json) {
  const target = unwrapBodyObject(json);
  if (!target) return false;
  const status = optStringCI(target, ["status"]).toUpperCase();
  if (status === "ARWEAVE_VERIFIED" || status === "VERIFIED") return true;
  const txId = optStringCI(target, ["txId", "txid"]);
  const verifiedAt = optStringCI(target, ["verifiedAt", "verifiedat"]);
  const leafHash = optStringCI(target, ["leafHash", "leafhash"]);
  const matchKey = optStringCI(target, ["matchKey", "matchkey"]);
  const myPk = optStringCI(target, ["myPublicKey", "mypublickey"]);
  const peerPk = optStringCI(target, ["peerPublicKey", "peerpublickey"]);
  if (verifiedAt && (leafHash || myPk || peerPk || txId || matchKey)) return true;
  return Boolean(matchKey && txId);
}

/**
 * Pure HyperBEAM Proof-of-Encounter verifier (Single Source of Truth = poe_process.lua).
 * 3-tier lookup:
 *   L1: Bounded RAM LRU cache (< 0.01 ms)
 *   L2: Persistent SQLite verified_poe cache (< 0.3 ms, survives restarts & HB blips)
 *   L3: Pooled Keep-Alive HTTP/HTTPS reads across POE_READ_NODES with 30s failure cooldown.
 */
export class PoeVerifier {
  constructor(config, deps = {}) {
    this.poeProcessId = config.poeProcessId;
    this.poeReadNodes = Array.isArray(config.poeReadNodes)
      ? config.poeReadNodes.map((u) => String(u).trim().replace(/\/+$/, "")).filter(Boolean)
      : [];
    this.poeSpkiPins = Array.isArray(config.poeSpkiPins) ? [...config.poeSpkiPins] : [];
    this.readTimeoutMs = config.poeReadTimeoutMs ?? 4500;
    this.nodeCooldownMs = config.poeNodeCooldownMs ?? 30 * 1000;
    this.cacheTtlMs = config.poeCacheTtlMs ?? 24 * 60 * 60 * 1000;
    this.negCacheTtlMs = config.poeNegCacheTtlMs ?? 30 * 1000;
    this.authMaxSkewMs = config.authMaxSkewMs ?? 5 * 60 * 1000;
    this.now = deps.now || (() => Date.now());
    this.store = deps.store || null;

    if (deps.httpGetJson) {
      this._httpClient = null;
      this.httpGetJson = deps.httpGetJson;
    } else {
      this._httpClient = createSpkiHttpClient();
      this.httpGetJson = (url) => this._httpClient.getJson(url, this.poeSpkiPins, this.readTimeoutMs);
    }

    this.poeCache = new Map(); // matchKey -> expiresAtMs
    this.poeNegCache = new Map(); // matchKey -> expiresAtMs
    this.inFlight = new Map(); // matchKey -> Promise
    this.nodeHealth = new Map();
    for (const base of this.poeReadNodes) {
      this.nodeHealth.set(base, {
        unhealthyUntil: 0,
        consecutiveErrors: 0,
        lastErrorAt: 0,
        lastSuccessAt: 0
      });
    }

    this.stats = {
      hbVerified: 0,
      hbErrors: 0,
      dbCacheHits: 0
    };
  }

  isFreshTimestamp(timestampMs) {
    const ts = Number(timestampMs);
    if (!Number.isFinite(ts) || ts <= 0) return false;
    return Math.abs(this.now() - ts) <= this.authMaxSkewMs;
  }

  verifyWsChallengeAuth(pubKey, nonce, timestampMs, signatureHex) {
    if (!nonce || !this.isFreshTimestamp(timestampMs)) return false;
    const payload = buildAuthPayload("RelayWsAuth", [cleanHex(pubKey), nonce], timestampMs);
    return verifySecp256k1Signature(pubKey, payload, signatureHex);
  }

  verifyHttpSendAuth(senderPk, recipientPk, messageId, timestampMs, signatureHex) {
    if (!messageId || !this.isFreshTimestamp(timestampMs)) return false;
    const payload = buildAuthPayload(
      "RelaySend",
      [cleanHex(senderPk), cleanHex(recipientPk), messageId],
      timestampMs
    );
    return verifySecp256k1Signature(senderPk, payload, signatureHex);
  }

  verifyHttpAckAuth(recipientPk, ids, timestampMs, signatureHex) {
    if (!Array.isArray(ids) || ids.length === 0 || !this.isFreshTimestamp(timestampMs)) {
      return false;
    }
    const cleanIds = ids.map((id) => String(id).trim()).filter(Boolean);
    if (cleanIds.length === 0) return false;
    const payload = buildAuthPayload(
      "RelayAck",
      [cleanHex(recipientPk), cleanIds.join(",")],
      timestampMs
    );
    return verifySecp256k1Signature(recipientPk, payload, signatureHex);
  }

  _cachePositive(matchKey, nowMs) {
    this.poeNegCache.delete(matchKey);
    if (this.poeCache.size >= MAX_POS_CACHE_ENTRIES) {
      const oldestKey = this.poeCache.keys().next().value;
      if (oldestKey !== undefined) this.poeCache.delete(oldestKey);
    }
    this.poeCache.set(matchKey, nowMs + this.cacheTtlMs);
  }

  _cacheNegative(matchKey, nowMs) {
    if (this.negCacheTtlMs <= 0) return;
    if (this.poeNegCache.size >= MAX_NEG_CACHE_ENTRIES) {
      const oldestKey = this.poeNegCache.keys().next().value;
      if (oldestKey !== undefined) this.poeNegCache.delete(oldestKey);
    }
    this.poeNegCache.set(matchKey, nowMs + this.negCacheTtlMs);
  }

  _markNodeHealthy(base, nowMs) {
    const st = this.nodeHealth.get(base);
    if (!st) return;
    st.consecutiveErrors = 0;
    st.unhealthyUntil = 0;
    st.lastSuccessAt = nowMs;
  }

  _markNodeUnhealthy(base, nowMs) {
    const st = this.nodeHealth.get(base);
    if (!st) return;
    st.consecutiveErrors++;
    st.lastErrorAt = nowMs;
    if (this.nodeCooldownMs > 0) {
      st.unhealthyUntil = nowMs + this.nodeCooldownMs;
    }
  }

  async _queryHyperbeam(matchKey) {
    if (this.poeReadNodes.length === 0) {
      this.stats.hbErrors++;
      return { ok: false, reason: "poe_nodes_unreachable", matchKey };
    }

    const encodedKey = encodeURIComponent(matchKey);
    const nowMs = this.now();
    const healthyNodes = [];
    const coolingNodes = [];
    for (const base of this.poeReadNodes) {
      const st = this.nodeHealth.get(base);
      if (st && st.unhealthyUntil > nowMs) {
        coolingNodes.push(base);
      } else {
        healthyNodes.push(base);
      }
    }

    let anyNodeReachable = false;

    const probeList = async (nodes) => {
      for (const base of nodes) {
        const url = `${base}/${this.poeProcessId}~process@1.0/now/connect_state/verifiedencounters/${encodedKey}/serialize~json@1.0`;
        try {
          const res = await this.httpGetJson(url);
          if (res.status === 200) {
            this._markNodeHealthy(base, this.now());
            anyNodeReachable = true;
            if (isVerifiedEncounterPayload(res.json)) {
              const verifiedTs = this.now();
              this.stats.hbVerified++;
              this._cachePositive(matchKey, verifiedTs);
              if (this.store && typeof this.store.saveVerifiedPoe === "function") {
                this.store.saveVerifiedPoe(this.poeProcessId, matchKey, verifiedTs);
              }
              return { ok: true, matchKey, cached: false, source: "hyperbeam" };
            }
            // Try next healthy HyperBEAM node in case this replica is behind
            continue;
          }
          if (res.status === 404) {
            this._markNodeHealthy(base, this.now());
            anyNodeReachable = true;
            continue;
          }
          // 5xx or unexpected status: enter short cooldown and fail over
          this.stats.hbErrors++;
          this._markNodeUnhealthy(base, this.now());
        } catch {
          this.stats.hbErrors++;
          this._markNodeUnhealthy(base, this.now());
        }
      }
      return null;
    };

    const primaryRes = await probeList(healthyNodes);
    if (primaryRes) return primaryRes;

    // Only probe cooling nodes if no healthy node was reachable at all
    if (!anyNodeReachable && coolingNodes.length > 0) {
      const fallbackRes = await probeList(coolingNodes);
      if (fallbackRes) return fallbackRes;
    }

    if (anyNodeReachable) {
      this._cacheNegative(matchKey, this.now());
      return { ok: false, reason: "poe_not_found", matchKey };
    }
    return { ok: false, reason: "poe_nodes_unreachable", matchKey };
  }

  async hasVerifiedEncounter(pkA, pkB) {
    const matchKey = canonicalMatchKey(pkA, pkB);
    if (!matchKey) return { ok: false, reason: "invalid_keys" };

    const nowMs = this.now();

    // L1: RAM positive cache
    const cachedExpiry = this.poeCache.get(matchKey);
    if (cachedExpiry && cachedExpiry > nowMs) {
      return { ok: true, matchKey, cached: true, source: "ram" };
    }

    // L2: Persistent SQLite verified_poe cache (survives restarts & HyperBEAM blips)
    if (this.store && typeof this.store.hasVerifiedPoe === "function") {
      if (this.store.hasVerifiedPoe(this.poeProcessId, matchKey)) {
        this.stats.dbCacheHits++;
        this._cachePositive(matchKey, nowMs);
        return { ok: true, matchKey, cached: true, source: "db" };
      }
    }

    // L1: RAM negative cache (short 30s TTL)
    const negExpiry = this.poeNegCache.get(matchKey);
    if (negExpiry && negExpiry > nowMs) {
      return { ok: false, reason: "poe_not_found", matchKey, cached: true };
    }

    // In-flight deduplication across concurrent requests for the same pair
    const existingFlight = this.inFlight.get(matchKey);
    if (existingFlight) return existingFlight;

    const promise = this._queryHyperbeam(matchKey).finally(() => {
      this.inFlight.delete(matchKey);
    });
    this.inFlight.set(matchKey, promise);
    return promise;
  }

  getStats() {
    const nowMs = this.now();
    const hbNodes = this.poeReadNodes.map((base) => {
      const st = this.nodeHealth.get(base);
      let safeOrigin = base;
      try {
        safeOrigin = new URL(base).origin;
      } catch {}
      const inCooldown = Boolean(st && st.unhealthyUntil > nowMs);
      return {
        node: safeOrigin,
        status: inCooldown ? "cooldown" : "healthy",
        consecutiveErrors: st?.consecutiveErrors ?? 0
      };
    });

    return {
      poeCacheSize: this.poeCache.size,
      poeDbCacheHits: this.stats.dbCacheHits,
      hbVerifiedCount: this.stats.hbVerified,
      hbErrorCount: this.stats.hbErrors,
      configuredReadNodes: this.poeReadNodes.length,
      hbNodes
    };
  }

  close() {
    if (this._httpClient) {
      this._httpClient.close();
    }
  }
}
