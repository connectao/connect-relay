import crypto from "node:crypto";
import http from "node:http";
import { pathToFileURL } from "node:url";
import { WebSocket, WebSocketServer } from "ws";
import { loadConfig } from "./config.js";
import { cleanHex, isValidSecp256k1PubKeyHex } from "./crypto.js";
import { RelayStore } from "./store.js";
import { PoeVerifier } from "./verifier.js";

const AUTH_TIMEOUT_MS = 10_000;
const PRUNE_INTERVAL_MS = 10 * 60 * 1000;
const HEARTBEAT_INTERVAL_MS = 30_000;
const BACKLOG_BATCH_SIZE = 200;
const MAX_RATE_BUCKETS = 100_000;

class SlidingWindowRateLimiter {
  constructor(limitPerMin, nowFn = () => Date.now()) {
    this.limit = limitPerMin;
    this.now = nowFn;
    this.buckets = new Map();
  }

  allow(key) {
    const now = this.now();
    const cutoff = now - 60_000;
    let stamps = this.buckets.get(key);
    if (!stamps) {
      if (this.buckets.size >= MAX_RATE_BUCKETS) {
        this.prune();
        if (this.buckets.size >= MAX_RATE_BUCKETS) {
          const oldestKey = this.buckets.keys().next().value;
          if (oldestKey !== undefined) this.buckets.delete(oldestKey);
        }
      }
      stamps = [];
      this.buckets.set(key, stamps);
    }
    while (stamps.length > 0 && stamps[0] <= cutoff) {
      stamps.shift();
    }
    if (stamps.length >= this.limit) {
      return false;
    }
    stamps.push(now);
    return true;
  }

  prune() {
    const cutoff = this.now() - 60_000;
    for (const [k, stamps] of this.buckets.entries()) {
      while (stamps.length > 0 && stamps[0] <= cutoff) {
        stamps.shift();
      }
      if (stamps.length === 0) this.buckets.delete(k);
    }
  }
}

function sendJson(res, statusCode, body) {
  const payload = JSON.stringify(body);
  res.writeHead(statusCode, {
    "Content-Type": "application/json; charset=utf-8",
    "Access-Control-Allow-Origin": "*",
    "Access-Control-Allow-Headers": "Content-Type",
    "Access-Control-Allow-Methods": "GET, POST, OPTIONS",
    "Cache-Control": "no-store"
  });
  res.end(payload);
}

function readJsonBody(req, maxBytes) {
  return new Promise((resolve, reject) => {
    const chunks = [];
    let size = 0;
    let settled = false;
    const fail = (err) => {
      if (settled) return;
      settled = true;
      reject(err);
    };
    req.on("data", (chunk) => {
      if (settled) return;
      size += chunk.length;
      if (size > maxBytes) {
        fail(Object.assign(new Error("Payload too large"), { statusCode: 413 }));
        req.destroy();
        return;
      }
      chunks.push(chunk);
    });
    req.on("end", () => {
      if (settled) return;
      settled = true;
      try {
        const raw = Buffer.concat(chunks).toString("utf8");
        const parsed = raw ? JSON.parse(raw) : {};
        if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
          reject(Object.assign(new Error("JSON body must be an object"), { statusCode: 400 }));
          return;
        }
        resolve(parsed);
      } catch {
        reject(Object.assign(new Error("Invalid JSON body"), { statusCode: 400 }));
      }
    });
    req.on("error", (err) => fail(Object.assign(err, { statusCode: 400 })));
  });
}

function safeWsSend(ws, obj, maxBufferedBytes = 512 * 1024) {
  if (ws.readyState !== WebSocket.OPEN) return false;
  if (maxBufferedBytes > 0 && ws.bufferedAmount > maxBufferedBytes) {
    ws.close(4008, "Send buffer overflow");
    return false;
  }
  ws.send(JSON.stringify(obj));
  return true;
}

function resolveClientIp(req, trustProxy) {
  if (trustProxy) {
    const cfIp = req.headers["cf-connecting-ip"]?.toString().trim();
    if (cfIp) return cfIp;
    const xff = req.headers["x-forwarded-for"]?.toString().split(",")[0].trim();
    if (xff) return xff;
  }
  return req.socket?.remoteAddress || "unknown";
}

export function createRelayServer(customConfig = {}, deps = {}) {
  const config = { ...loadConfig(), ...customConfig };
  const store = deps.store || new RelayStore(config);
  const verifier = deps.verifier || new PoeVerifier(config, { ...deps, store });
  const now = deps.now || (() => Date.now());
  const rateLimiter = new SlidingWindowRateLimiter(config.rateLimitPerMin, now);
  const startedAt = now();
  const sendWs = (ws, obj) => safeWsSend(ws, obj, config.wsMaxBufferedBytes);

  // cleanHex(pubKey) -> Set<WebSocket>
  const onlineSockets = new Map();

  function addOnlineSocket(pubKey, ws) {
    let set = onlineSockets.get(pubKey);
    if (!set) {
      set = new Set();
      onlineSockets.set(pubKey, set);
    }
    if (set.has(ws)) return;
    // Enforce per-key WS cap by closing the oldest socket cleanly
    while (set.size >= config.maxWsPerKey) {
      const oldest = set.values().next().value;
      if (!oldest) break;
      set.delete(oldest);
      if (oldest.readyState === WebSocket.OPEN || oldest.readyState === WebSocket.CONNECTING) {
        oldest.close(4004, "Connection limit per key");
      }
    }
    set.add(ws);
  }

  function removeOnlineSocket(pubKey, ws) {
    if (!pubKey) return;
    const set = onlineSockets.get(pubKey);
    if (!set) return;
    set.delete(ws);
    if (set.size === 0) onlineSockets.delete(pubKey);
  }

  function pushLiveToRecipient(recipientPk, envelope) {
    const sockets = onlineSockets.get(recipientPk);
    if (!sockets || sockets.size === 0) return false;
    let pushed = false;
    for (const ws of sockets) {
      if (sendWs(ws, { type: "message", message: envelope })) {
        pushed = true;
      }
    }
    return pushed;
  }

  async function processRelaySend({ senderPk, recipientPk, id, payload, createdAt }) {
    const cleanSender = cleanHex(senderPk);
    const cleanRecipient = cleanHex(recipientPk);
    const cleanId = typeof id === "string" ? id.trim() : "";

    if (!isValidSecp256k1PubKeyHex(cleanSender) || !isValidSecp256k1PubKeyHex(cleanRecipient)) {
      return { statusCode: 400, body: { error: "Invalid senderPk or recipientPk" } };
    }
    if (cleanSender === cleanRecipient) {
      return { statusCode: 400, body: { error: "senderPk and recipientPk cannot be identical" } };
    }
    if (!cleanId || cleanId.length > 96) {
      return { statusCode: 400, body: { error: "Invalid message id" } };
    }
    if (!payload || typeof payload !== "object" || Array.isArray(payload)) {
      return { statusCode: 400, body: { error: "Missing encrypted payload object" } };
    }

    const payloadJson = JSON.stringify(payload);
    if (Buffer.byteLength(payloadJson, "utf8") > config.maxPayloadBytes) {
      return { statusCode: 413, body: { error: `Payload exceeds ${config.maxPayloadBytes} bytes` } };
    }

    if (!rateLimiter.allow(`pk:${cleanSender}`)) {
      return { statusCode: 429, body: { error: "Rate limit exceeded" } };
    }

    const poeCheck = await verifier.hasVerifiedEncounter(cleanSender, cleanRecipient);
    if (!poeCheck.ok) {
      const code = poeCheck.reason === "poe_nodes_unreachable" ? 503 : 403;
      return {
        statusCode: code,
        body: { error: "Verified Proof of Encounter required", reason: poeCheck.reason }
      };
    }

    const msgTs = Number.isFinite(Number(createdAt)) && Number(createdAt) > 0 ? Number(createdAt) : now();
    const storeRes = store.enqueue({
      id: cleanId,
      senderPk: cleanSender,
      recipientPk: cleanRecipient,
      payloadJson,
      createdAt: msgTs
    });

    const envelope = {
      id: cleanId,
      senderPk: cleanSender,
      recipientPk: cleanRecipient,
      payload,
      createdAt: msgTs
    };

    const deliveredOnline = storeRes.inserted ? pushLiveToRecipient(cleanRecipient, envelope) : false;
    return {
      statusCode: 200,
      body: {
        status: "ACCEPTED",
        id: cleanId,
        duplicate: storeRes.duplicate,
        deliveredOnline
      }
    };
  }

  const maxHttpBodyBytes = config.maxPayloadBytes + 4096;

  const server = http.createServer(async (req, res) => {
    if (req.method === "OPTIONS") {
      res.writeHead(204, {
        "Access-Control-Allow-Origin": "*",
        "Access-Control-Allow-Headers": "Content-Type",
        "Access-Control-Allow-Methods": "GET, POST, OPTIONS"
      });
      res.end();
      return;
    }

    const clientIp = resolveClientIp(req, config.trustProxy);
    const pathname = new URL(req.url || "/", "http://localhost").pathname;

    try {
      if (req.method === "GET" && pathname === "/health") {
        const stats = store.getStats();
        const vStats = typeof verifier.getStats === "function" ? verifier.getStats() : {};
        return sendJson(res, 200, {
          status: "ok",
          nodeId: config.nodeId,
          region: config.region,
          processId: config.poeProcessId,
          onlineClients: onlineSockets.size,
          wsConnections: wss.clients.size,
          queuedMessages: stats.queuedMessages,
          poeDbCacheSize: stats.poeDbCacheSize ?? 0,
          memoryRssMb: Math.round(process.memoryUsage().rss / (1024 * 1024)),
          ...vStats,
          uptimeSec: Math.floor(Math.max(0, now() - startedAt) / 1000)
        });
      }

      if (req.method === "GET" && pathname === "/info") {
        return sendJson(res, 200, {
          nodeId: config.nodeId,
          region: config.region,
          url: config.publicUrl,
          bannerTitle: config.bannerTitle,
          bannerImageUrl: config.bannerImageUrl,
          bannerClickUrl: config.bannerClickUrl,
          processId: config.poeProcessId,
          paymentAsset: "AR (Arweave L1)",
          ownerLedgerVault: config.ownerLedgerVault,
          minNodeFeeWinston: config.minNodeFeeWinston,
          maxPayloadBytes: config.maxPayloadBytes,
          maxInboxPerUser: config.maxInboxPerUser,
          messageTtlMs: config.messageTtlMs
        });
      }

      if (!rateLimiter.allow(`ip:${clientIp}`)) {
        return sendJson(res, 429, { error: "Too many requests" });
      }

      if (req.method === "POST" && pathname === "/send") {
        const body = await readJsonBody(req, maxHttpBodyBytes);
        const senderPk = cleanHex(body.senderPk);
        const recipientPk = cleanHex(body.recipientPk);
        const id = typeof body.id === "string" ? body.id.trim() : "";

        if (!verifier.verifyHttpSendAuth(senderPk, recipientPk, id, body.authTimestamp, body.authSignature)) {
          return sendJson(res, 401, { error: "Invalid sender authentication signature" });
        }

        const result = await processRelaySend({
          senderPk,
          recipientPk,
          id,
          payload: body.payload,
          createdAt: body.createdAt
        });
        return sendJson(res, result.statusCode, result.body);
      }

      if (req.method === "POST" && pathname === "/ack") {
        const body = await readJsonBody(req, maxHttpBodyBytes);
        const recipientPk = cleanHex(body.recipientPk);
        const ids = Array.isArray(body.ids) ? body.ids.slice(0, 500) : [];
        if (!isValidSecp256k1PubKeyHex(recipientPk)) {
          return sendJson(res, 400, { error: "Invalid recipientPk" });
        }
        if (!verifier.verifyHttpAckAuth(recipientPk, ids, body.authTimestamp, body.authSignature)) {
          return sendJson(res, 401, { error: "Invalid recipient ACK signature" });
        }
        const deleted = store.ackMessages(recipientPk, ids);
        return sendJson(res, 200, { status: "OK", deleted });
      }

      return sendJson(res, 404, { error: "Not found" });
    } catch (err) {
      return sendJson(res, err.statusCode || 500, { error: err.message || "Internal error" });
    }
  });

  server.keepAliveTimeout = 65_000;
  server.headersTimeout = 66_000;
  server.requestTimeout = 15_000;

  const wss = new WebSocketServer({
    server,
    path: "/ws",
    maxPayload: maxHttpBodyBytes,
    perMessageDeflate: false
  });

  wss.on("connection", (ws) => {
    ws.on("error", () => {
      // Prevent abrupt TCP resets from crashing the relay process
    });

    if (wss.clients.size > config.maxWsClients) {
      ws.close(1013, "Server busy");
      return;
    }

    const nonce = crypto.randomBytes(16).toString("hex");
    ws._connectNonce = nonce;
    ws._connectPubKey = null;
    ws._isAlive = true;
    ws._hasMoreBacklog = false;

    const authTimer = setTimeout(() => {
      if (!ws._connectPubKey && ws.readyState === WebSocket.OPEN) {
        ws.close(4001, "Authentication timeout");
      }
    }, AUTH_TIMEOUT_MS);
    authTimer.unref();

    sendWs(ws, { type: "challenge", nonce, serverTime: now() });

    ws.on("pong", () => {
      ws._isAlive = true;
    });

    ws.on("message", async (rawData) => {
      let msg;
      try {
        msg = JSON.parse(rawData.toString("utf8"));
      } catch {
        sendWs(ws, { type: "error", error: "Invalid JSON frame" });
        return;
      }
      if (!msg || typeof msg !== "object" || Array.isArray(msg)) return;

      if (msg.type === "auth") {
        const cleanPk = cleanHex(msg.pubKey);
        if (!isValidSecp256k1PubKeyHex(cleanPk)) {
          sendWs(ws, { type: "error", error: "Invalid secp256k1 public key" });
          ws.close(4002, "Invalid public key");
          return;
        }
        if (!verifier.verifyWsChallengeAuth(cleanPk, ws._connectNonce, msg.timestamp, msg.signature)) {
          sendWs(ws, { type: "error", error: "Invalid challenge signature" });
          ws.close(4003, "Invalid auth signature");
          return;
        }
        clearTimeout(authTimer);
        if (ws._connectPubKey && ws._connectPubKey !== cleanPk) {
          removeOnlineSocket(ws._connectPubKey, ws);
        }
        ws._connectPubKey = cleanPk;
        addOnlineSocket(cleanPk, ws);

        const pending = store.getPendingForRecipient(cleanPk, now(), BACKLOG_BATCH_SIZE);
        ws._hasMoreBacklog = pending.length === BACKLOG_BATCH_SIZE;
        sendWs(ws, {
          type: "authenticated",
          pubKey: cleanPk,
          pendingCount: pending.length
        });
        if (pending.length > 0) {
          sendWs(ws, { type: "backlog", messages: pending });
        }
        return;
      }

      if (!ws._connectPubKey) {
        sendWs(ws, { type: "error", error: "Authenticate before sending frames" });
        return;
      }

      if (msg.type === "ping") {
        sendWs(ws, { type: "pong", ts: now() });
        return;
      }

      if (msg.type === "ack") {
        const ids = Array.isArray(msg.ids) ? msg.ids.slice(0, 500) : [];
        const deleted = store.ackMessages(ws._connectPubKey, ids);
        sendWs(ws, { type: "ack_ok", deleted });

        // Drain next offline backlog page cleanly when >200 messages were queued
        if (ws._hasMoreBacklog && deleted > 0) {
          const nextBatch = store.getPendingForRecipient(ws._connectPubKey, now(), BACKLOG_BATCH_SIZE);
          ws._hasMoreBacklog = nextBatch.length === BACKLOG_BATCH_SIZE;
          if (nextBatch.length > 0) {
            sendWs(ws, { type: "backlog", messages: nextBatch });
          }
        }
        return;
      }

      if (msg.type === "send") {
        const result = await processRelaySend({
          senderPk: ws._connectPubKey,
          recipientPk: msg.recipientPk,
          id: msg.id,
          payload: msg.payload,
          createdAt: msg.createdAt
        });
        if (result.statusCode === 200) {
          sendWs(ws, { type: "send_ok", ...result.body });
        } else {
          sendWs(ws, {
            type: "send_error",
            id: msg.id || "",
            statusCode: result.statusCode,
            error: result.body.error,
            reason: result.body.reason
          });
        }
        return;
      }

      sendWs(ws, { type: "error", error: `Unsupported frame type: ${msg.type}` });
    });

    ws.on("close", () => {
      clearTimeout(authTimer);
      removeOnlineSocket(ws._connectPubKey, ws);
    });
  });

  const pruneTimer = setInterval(() => {
    store.pruneExpired(now());
    if (typeof store.checkpointWal === "function") {
      store.checkpointWal();
    }
    rateLimiter.prune();
  }, PRUNE_INTERVAL_MS);
  pruneTimer.unref();

  const heartbeatTimer = setInterval(() => {
    for (const ws of wss.clients) {
      if (ws._isAlive === false) {
        ws.terminate();
        continue;
      }
      ws._isAlive = false;
      ws.ping();
    }
  }, HEARTBEAT_INTERVAL_MS);
  heartbeatTimer.unref();

  async function close() {
    clearInterval(pruneTimer);
    clearInterval(heartbeatTimer);
    for (const ws of wss.clients) {
      ws.terminate();
    }
    await new Promise((resolve) => wss.close(resolve));
    await new Promise((resolve) => server.close(resolve));
    if (typeof verifier.close === "function") {
      verifier.close();
    }
    if (!deps.store) {
      store.close();
    }
  }

  return { server, wss, store, verifier, config, close };
}

const isEntrypoint =
  process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href;

if (isEntrypoint) {
  const relay = createRelayServer();
  const { config, server } = relay;
  server.listen(config.port, config.host, () => {
    console.log(
      `[connect-relay] listening on http://${config.host}:${config.port} ` +
        `(nodeId=${config.nodeId}, region=${config.region}, process=${config.poeProcessId}, hbNodes=${config.poeReadNodes.length})`
    );
  });

  let shuttingDown = false;
  const shutdown = async () => {
    if (shuttingDown) return;
    shuttingDown = true;
    console.log("[connect-relay] shutting down...");
    const forceExit = setTimeout(() => process.exit(0), 5000);
    forceExit.unref();
    await relay.close();
    process.exit(0);
  };
  process.on("SIGINT", shutdown);
  process.on("SIGTERM", shutdown);
}
