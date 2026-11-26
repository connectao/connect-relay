import assert from "node:assert/strict";
import crypto from "node:crypto";
import fs from "node:fs";
import http from "node:http";
import os from "node:os";
import path from "node:path";
import test from "node:test";
import { WebSocket } from "ws";
import { buildAuthPayload, canonicalMatchKey } from "../src/crypto.js";
import { createSpkiHttpClient, spkiGetJson } from "../src/httpClient.js";
import { createRelayServer } from "../src/server.js";

function generateIdentity() {
  const { privateKey, publicKey } = crypto.generateKeyPairSync("ec", { namedCurve: "secp256k1" });
  const spki = publicKey.export({ type: "spki", format: "der" });
  const uncompressed = spki.subarray(-65);
  const compressed = crypto.ECDH.convertKey(uncompressed, "secp256k1", undefined, undefined, "compressed");
  return {
    privateKey,
    pubHex: compressed.toString("hex")
  };
}

function signConnectAuth(identity, action, fields, ts = Date.now()) {
  const body = buildAuthPayload(action, fields, ts);
  const signer = crypto.createSign("SHA256");
  signer.update(Buffer.from(body, "utf8"));
  const sigHex = signer.sign({ key: identity.privateKey, dsaEncoding: "ieee-p1363" }).toString("hex");
  return { ts, sigHex };
}

async function startTestRelay({
  verifiedPairs = new Map(),
  maxInboxPerUser = 500,
  messageTtlMs = 60_000,
  maxWsPerKey = 8,
  poeReadNodes = ["http://mock-hb.local:8734"],
  httpGetJson = null
} = {}) {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "connect-relay-test-"));
  const sqlitePath = path.join(tmpDir, "relay.db");
  const queriedUrls = [];

  const relay = createRelayServer(
    {
      nodeId: "test-au-1",
      region: "AU",
      publicUrl: "https://relay.test.local",
      bannerTitle: "Connect Official AU",
      bannerImageUrl: "https://relay.test.local/banner.png",
      bannerClickUrl: "https://connect.test.local",
      poeReadNodes,
      sqlitePath,
      maxInboxPerUser,
      messageTtlMs,
      maxWsPerKey
    },
    {
      httpGetJson:
        httpGetJson ||
        (async (url) => {
          queriedUrls.push(url);
          for (const [pairKey, payload] of verifiedPairs.entries()) {
            if (url.includes(encodeURIComponent(pairKey))) {
              return { status: 200, json: payload, raw: JSON.stringify(payload) };
            }
          }
          return { status: 404, json: null, raw: "Not found" };
        })
    }
  );

  await new Promise((resolve) => relay.server.listen(0, "127.0.0.1", resolve));
  const { port } = relay.server.address();
  const baseUrl = `http://127.0.0.1:${port}`;
  const wsUrl = `ws://127.0.0.1:${port}/ws`;

  return {
    relay,
    baseUrl,
    wsUrl,
    queriedUrls,
    cleanup: async () => {
      await relay.close();
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  };
}

function openAuthenticatedWs(wsUrl, identity) {
  return new Promise((resolve, reject) => {
    const ws = new WebSocket(wsUrl);
    const receivedFrames = [];
    let settled = false;

    ws.on("message", (raw) => {
      const frame = JSON.parse(raw.toString("utf8"));
      receivedFrames.push(frame);
      if (frame.type === "challenge") {
        const { ts, sigHex } = signConnectAuth(identity, "RelayWsAuth", [identity.pubHex, frame.nonce]);
        ws.send(
          JSON.stringify({
            type: "auth",
            pubKey: identity.pubHex,
            timestamp: ts,
            signature: sigHex
          })
        );
      } else if (frame.type === "authenticated" && !settled) {
        settled = true;
        resolve({ ws, receivedFrames });
      }
    });

    ws.on("close", (code, reason) => {
      if (!settled) {
        settled = true;
        reject(new Error(`WS closed before auth (${code}: ${reason.toString()})`));
      }
    });
    ws.on("error", (err) => {
      if (!settled) {
        settled = true;
        reject(err);
      }
    });
  });
}

function waitForFrame(receivedFrames, predicate, ws, timeoutMs = 3000) {
  const existing = receivedFrames.find(predicate);
  if (existing) return Promise.resolve(existing);
  return new Promise((resolve, reject) => {
    const timer = setTimeout(() => reject(new Error("Timed out waiting for WS frame")), timeoutMs);
    const handler = (raw) => {
      const frame = JSON.parse(raw.toString("utf8"));
      if (predicate(frame)) {
        clearTimeout(timer);
        ws.off("message", handler);
        resolve(frame);
      }
    };
    ws.on("message", handler);
  });
}

test("GET /health and /info expose HyperBEAM node telemetry and 1 AR L1 vault policy", async () => {
  const ctx = await startTestRelay();
  try {
    const healthRes = await fetch(`${ctx.baseUrl}/health`);
    assert.equal(healthRes.status, 200);
    const health = await healthRes.json();
    assert.equal(health.status, "ok");
    assert.equal(health.nodeId, "test-au-1");
    assert.equal(health.region, "AU");
    assert.equal(health.queuedMessages, 0);
    assert.equal(health.onlineClients, 0);
    assert.equal(health.wsConnections, 0);
    assert.equal(health.poeCacheSize, 0);
    assert.equal(health.poeDbCacheSize, 0);
    assert.equal(typeof health.memoryRssMb, "number");
    assert.ok(Array.isArray(health.hbNodes) && health.hbNodes.length === 1);
    assert.equal(health.hbNodes[0].status, "healthy");
    assert.equal(health.hbVerifiedCount, 0);
    assert.equal(health.hbErrorCount, 0);
    assert.equal(health.configuredReadNodes, 1);
    assert.equal("poeReadMode" in health, false);
    assert.equal("l1FallbackEnabled" in health, false);

    const infoRes = await fetch(`${ctx.baseUrl}/info`);
    assert.equal(infoRes.status, 200);
    const info = await infoRes.json();
    assert.equal(info.bannerTitle, "Connect Official AU");
    assert.equal(info.bannerImageUrl, "https://relay.test.local/banner.png");
    assert.equal(info.bannerClickUrl, "https://connect.test.local");
    assert.equal(info.paymentAsset, "AR (Arweave L1)");
    assert.equal(info.ownerLedgerVault, "D-91oPt3Yt2Ife8s_vzOF39_sQSg2t8QQRzDPfnG6Ao");
    assert.equal(info.minNodeFeeWinston, "1000000000000");
  } finally {
    await ctx.cleanup();
  }
});

test("POST /send enforces Secp256k1 auth, payload validation, HyperBEAM PoE caching, and inFlight dedup", async () => {
  const alice = generateIdentity();
  const bob = generateIdentity();
  const charlie = generateIdentity();
  const dave = generateIdentity();

  const aliceBobKey = canonicalMatchKey(alice.pubHex, bob.pubHex);
  const daveBobKey = canonicalMatchKey(dave.pubHex, bob.pubHex);
  let daveHbQueries = 0;

  const ctx = await startTestRelay({
    httpGetJson: async (url) => {
      if (url.includes(encodeURIComponent(aliceBobKey))) {
        // Test HyperBEAM wrapped body JSON format
        return {
          status: 200,
          json: {
            body: JSON.stringify({
              status: "ARWEAVE_VERIFIED",
              leafhash: "023a4fbc755798fe527e0a69d6495ddf1743b5f93cb8dcc5285c5e9869eb12a6",
              mypublickey: alice.pubHex,
              peerpublickey: bob.pubHex,
              verifiedat: 1795301518161
            })
          }
        };
      }
      if (url.includes(encodeURIComponent(daveBobKey))) {
        daveHbQueries++;
        await new Promise((r) => setTimeout(r, 40));
        return {
          status: 200,
          json: { status: "ARWEAVE_VERIFIED", verifiedat: 1795301518999 }
        };
      }
      ctx.queriedUrls.push(url);
      return { status: 404, json: null, raw: "Not found" };
    }
  });

  try {
    const payload = { encryptedText: "enc-hello", iv: "iv-123", timestamp: Date.now() };

    // 1. Array JSON body -> 400
    const arrBodyRes = await fetch(`${ctx.baseUrl}/send`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(["not-an-object"])
    });
    assert.equal(arrBodyRes.status, 400);

    // 2. Bad signature -> 401
    const badRes = await fetch(`${ctx.baseUrl}/send`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        senderPk: alice.pubHex,
        recipientPk: bob.pubHex,
        id: "msg-1",
        payload,
        authTimestamp: Date.now(),
        authSignature: "00".repeat(64)
      })
    });
    assert.equal(badRes.status, 401);

    // 3. Array payload with valid signature -> 400
    const badPayloadAuth = signConnectAuth(alice, "RelaySend", [alice.pubHex, bob.pubHex, "msg-bad-payload"]);
    const badPayloadRes = await fetch(`${ctx.baseUrl}/send`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        senderPk: alice.pubHex,
        recipientPk: bob.pubHex,
        id: "msg-bad-payload",
        payload: ["array-not-allowed"],
        authTimestamp: badPayloadAuth.ts,
        authSignature: badPayloadAuth.sigHex
      })
    });
    assert.equal(badPayloadRes.status, 400);

    // 4. Valid signature, NO PoE (alice -> charlie) -> 403 + 30s negative cache
    const noPoeAuth1 = signConnectAuth(alice, "RelaySend", [alice.pubHex, charlie.pubHex, "msg-no-poe-1"]);
    const noPoeRes1 = await fetch(`${ctx.baseUrl}/send`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        senderPk: alice.pubHex,
        recipientPk: charlie.pubHex,
        id: "msg-no-poe-1",
        payload,
        authTimestamp: noPoeAuth1.ts,
        authSignature: noPoeAuth1.sigHex
      })
    });
    assert.equal(noPoeRes1.status, 403);
    assert.equal((await noPoeRes1.json()).reason, "poe_not_found");
    assert.equal(ctx.queriedUrls.length, 1);

    // Immediate retry hits negative cache (no second HyperBEAM request)
    const noPoeAuth2 = signConnectAuth(alice, "RelaySend", [alice.pubHex, charlie.pubHex, "msg-no-poe-2"]);
    const noPoeRes2 = await fetch(`${ctx.baseUrl}/send`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        senderPk: alice.pubHex,
        recipientPk: charlie.pubHex,
        id: "msg-no-poe-2",
        payload,
        authTimestamp: noPoeAuth2.ts,
        authSignature: noPoeAuth2.sigHex
      })
    });
    assert.equal(noPoeRes2.status, 403);
    assert.equal(ctx.queriedUrls.length, 1);

    // 5. Valid signature + PoE verified -> 200 stored + deduplicated retry + 24h positive cache
    const okAuth = signConnectAuth(alice, "RelaySend", [alice.pubHex, bob.pubHex, "msg-1"]);
    const okRes = await fetch(`${ctx.baseUrl}/send`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        senderPk: alice.pubHex,
        recipientPk: bob.pubHex,
        id: "msg-1",
        payload,
        authTimestamp: okAuth.ts,
        authSignature: okAuth.sigHex
      })
    });
    assert.equal(okRes.status, 200);
    const okBody = await okRes.json();
    assert.equal(okBody.status, "ACCEPTED");
    assert.equal(okBody.deliveredOnline, false);
    assert.equal(okBody.duplicate, false);

    const dupRes = await fetch(`${ctx.baseUrl}/send`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        senderPk: alice.pubHex,
        recipientPk: bob.pubHex,
        id: "msg-1",
        payload,
        authTimestamp: okAuth.ts,
        authSignature: okAuth.sigHex
      })
    });
    assert.equal(dupRes.status, 200);
    assert.equal((await dupRes.json()).duplicate, true);

    // 6. Concurrent requests for same uncached pair coalesce into 1 HyperBEAM HTTP call
    const authD1 = signConnectAuth(dave, "RelaySend", [dave.pubHex, bob.pubHex, "dave-1"]);
    const authD2 = signConnectAuth(dave, "RelaySend", [dave.pubHex, bob.pubHex, "dave-2"]);
    const [r1, r2] = await Promise.all([
      fetch(`${ctx.baseUrl}/send`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          senderPk: dave.pubHex,
          recipientPk: bob.pubHex,
          id: "dave-1",
          payload,
          authTimestamp: authD1.ts,
          authSignature: authD1.sigHex
        })
      }),
      fetch(`${ctx.baseUrl}/send`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          senderPk: dave.pubHex,
          recipientPk: bob.pubHex,
          id: "dave-2",
          payload,
          authTimestamp: authD2.ts,
          authSignature: authD2.sigHex
        })
      })
    ]);
    assert.equal(r1.status, 200);
    assert.equal(r2.status, 200);
    assert.equal(daveHbQueries, 1);
  } finally {
    await ctx.cleanup();
  }
});

test("Multi-node HyperBEAM failover succeeds on secondary node and returns 503 when all nodes fail", async () => {
  const alice = generateIdentity();
  const bob = generateIdentity();
  const charlie = generateIdentity();
  const aliceBobKey = canonicalMatchKey(alice.pubHex, bob.pubHex);
  const aliceCharlieKey = canonicalMatchKey(alice.pubHex, charlie.pubHex);
  let hb2AvailableForCharlie = false;

  const ctx = await startTestRelay({
    poeReadNodes: ["http://hb-primary.local:8734", "http://hb-backup.local:8734"],
    httpGetJson: async (url) => {
      if (url.startsWith("http://hb-primary.local:8734")) {
        throw new Error("ECONNREFUSED primary HyperBEAM offline");
      }
      if (url.startsWith("http://hb-backup.local:8734")) {
        if (url.includes(encodeURIComponent(aliceBobKey))) {
          return { status: 200, json: { status: "ARWEAVE_VERIFIED", verifiedat: 1795301518161 } };
        }
        if (url.includes(encodeURIComponent(aliceCharlieKey))) {
          if (!hb2AvailableForCharlie) {
            return { status: 502, json: null, raw: "Bad Gateway" };
          }
          return { status: 200, json: { status: "VERIFIED", verifiedat: 1795301518222 } };
        }
      }
      return { status: 404, json: null, raw: "Not found" };
    }
  });

  try {
    // 1. Primary throws, backup verifies -> 200
    const auth1 = signConnectAuth(alice, "RelaySend", [alice.pubHex, bob.pubHex, "failover-1"]);
    const res1 = await fetch(`${ctx.baseUrl}/send`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        senderPk: alice.pubHex,
        recipientPk: bob.pubHex,
        id: "failover-1",
        payload: { encryptedText: "ok", iv: "iv" },
        authTimestamp: auth1.ts,
        authSignature: auth1.sigHex
      })
    });
    assert.equal(res1.status, 200);

    const health = await (await fetch(`${ctx.baseUrl}/health`)).json();
    assert.equal(health.configuredReadNodes, 2);
    assert.equal(health.hbErrorCount, 1);
    assert.equal(health.hbVerifiedCount, 1);

    // 2. Both primary (error) and backup (502) fail -> 503 and NOT negative-cached
    const auth2 = signConnectAuth(alice, "RelaySend", [alice.pubHex, charlie.pubHex, "outage-1"]);
    const res2 = await fetch(`${ctx.baseUrl}/send`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        senderPk: alice.pubHex,
        recipientPk: charlie.pubHex,
        id: "outage-1",
        payload: { encryptedText: "wait", iv: "iv" },
        authTimestamp: auth2.ts,
        authSignature: auth2.sigHex
      })
    });
    assert.equal(res2.status, 503);
    assert.equal((await res2.json()).reason, "poe_nodes_unreachable");

    // 3. Backup recovers immediately -> succeeds without waiting for negative cache TTL
    hb2AvailableForCharlie = true;
    const auth3 = signConnectAuth(alice, "RelaySend", [alice.pubHex, charlie.pubHex, "outage-retry-1"]);
    const res3 = await fetch(`${ctx.baseUrl}/send`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        senderPk: alice.pubHex,
        recipientPk: charlie.pubHex,
        id: "outage-retry-1",
        payload: { encryptedText: "recovered", iv: "iv" },
        authTimestamp: auth3.ts,
        authSignature: auth3.sigHex
      })
    });
    assert.equal(res3.status, 200);
  } finally {
    await ctx.cleanup();
  }
});

test("WS /ws challenge auth delivers offline backlog, ACK deletes it, and online push works", async () => {
  const alice = generateIdentity();
  const bob = generateIdentity();
  const matchKey = canonicalMatchKey(alice.pubHex, bob.pubHex);
  const ctx = await startTestRelay({
    verifiedPairs: new Map([[matchKey, { matchkey: matchKey, verifiedat: 1795000000000 }]])
  });

  let bobConn = null;
  let aliceConn = null;
  try {
    // Send offline message while Bob is disconnected
    const sendAuth = signConnectAuth(alice, "RelaySend", [alice.pubHex, bob.pubHex, "offline-1"]);
    const offlineSend = await fetch(`${ctx.baseUrl}/send`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        senderPk: alice.pubHex,
        recipientPk: bob.pubHex,
        id: "offline-1",
        payload: { encryptedText: "cipher-1", iv: "iv-1" },
        authTimestamp: sendAuth.ts,
        authSignature: sendAuth.sigHex
      })
    });
    assert.equal(offlineSend.status, 200);

    // Reject bad WS auth signature (4003)
    await assert.rejects(async () => {
      const ws = new WebSocket(ctx.wsUrl);
      await new Promise((resolve, reject) => {
        ws.on("message", (raw) => {
          const frame = JSON.parse(raw.toString("utf8"));
          if (frame.type === "challenge") {
            ws.send(
              JSON.stringify({
                type: "auth",
                pubKey: bob.pubHex,
                timestamp: Date.now(),
                signature: "11".repeat(64)
              })
            );
          }
        });
        ws.on("close", (code) => reject(new Error(`closed:${code}`)));
        ws.on("error", reject);
      });
    }, /closed:4003/);

    // Connect Bob with valid Challenge-Response signature -> receives offline-1 in backlog
    bobConn = await openAuthenticatedWs(ctx.wsUrl, bob);
    const backlog = await waitForFrame(bobConn.receivedFrames, (f) => f.type === "backlog", bobConn.ws);
    assert.equal(backlog.messages.length, 1);
    assert.equal(backlog.messages[0].id, "offline-1");
    assert.equal(backlog.messages[0].payload.encryptedText, "cipher-1");

    // Bob ACKs via WS -> deletes from SQLite
    bobConn.ws.send(JSON.stringify({ type: "ack", ids: ["offline-1"] }));
    const ackOk = await waitForFrame(bobConn.receivedFrames, (f) => f.type === "ack_ok", bobConn.ws);
    assert.equal(ackOk.deleted, 1);
    assert.equal(ctx.relay.store.getStats().queuedMessages, 0);

    // Alice connects via WS and sends live message directly over WS -> Bob gets instant push
    aliceConn = await openAuthenticatedWs(ctx.wsUrl, alice);
    aliceConn.ws.send(
      JSON.stringify({
        type: "send",
        recipientPk: bob.pubHex,
        id: "ws-live-2",
        payload: { encryptedText: "cipher-2", iv: "iv-2" }
      })
    );

    const sendOk = await waitForFrame(aliceConn.receivedFrames, (f) => f.type === "send_ok", aliceConn.ws);
    assert.equal(sendOk.deliveredOnline, true);

    const livePush = await waitForFrame(
      bobConn.receivedFrames,
      (f) => f.type === "message" && f.message?.id === "ws-live-2",
      bobConn.ws
    );
    assert.equal(livePush.message.senderPk, alice.pubHex);
    assert.equal(livePush.message.payload.encryptedText, "cipher-2");

    // Bob ACKs via HTTP /ack
    const ackAuth = signConnectAuth(bob, "RelayAck", [bob.pubHex, "ws-live-2"]);
    const httpAckRes = await fetch(`${ctx.baseUrl}/ack`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        recipientPk: bob.pubHex,
        ids: ["ws-live-2"],
        authTimestamp: ackAuth.ts,
        authSignature: ackAuth.sigHex
      })
    });
    const httpAck = await httpAckRes.json();
    assert.equal(httpAckRes.status, 200);
    assert.equal(httpAck.deleted, 1);
    assert.equal(ctx.relay.store.getStats().queuedMessages, 0);
  } finally {
    aliceConn?.ws.close();
    bobConn?.ws.close();
    await ctx.cleanup();
  }
});

test("WS /ws drains >200 offline messages across paginated backlog batches on ACK", async () => {
  const alice = generateIdentity();
  const bob = generateIdentity();
  const ctx = await startTestRelay({ maxInboxPerUser: 500 });

  let bobConn = null;
  try {
    const baseTs = Date.now();
    for (let i = 0; i < 215; i++) {
      ctx.relay.store.enqueue({
        id: `batch-msg-${i}`,
        senderPk: alice.pubHex,
        recipientPk: bob.pubHex,
        payloadJson: JSON.stringify({ encryptedText: `c-${i}`, iv: "iv" }),
        createdAt: baseTs + i
      });
    }
    assert.equal(ctx.relay.store.getStats().queuedMessages, 215);

    bobConn = await openAuthenticatedWs(ctx.wsUrl, bob);
    const firstBacklog = await waitForFrame(bobConn.receivedFrames, (f) => f.type === "backlog", bobConn.ws);
    assert.equal(firstBacklog.messages.length, 200);
    assert.equal(firstBacklog.messages[0].id, "batch-msg-0");
    assert.equal(firstBacklog.messages[199].id, "batch-msg-199");

    // ACK the first 200 -> server immediately streams the remaining 15
    const secondBacklogPromise = new Promise((resolve, reject) => {
      const timer = setTimeout(() => reject(new Error("Timed out waiting for second backlog")), 3000);
      const handler = (raw) => {
        const frame = JSON.parse(raw.toString("utf8"));
        if (frame.type === "backlog") {
          clearTimeout(timer);
          bobConn.ws.off("message", handler);
          resolve(frame);
        }
      };
      bobConn.ws.on("message", handler);
    });

    bobConn.ws.send(JSON.stringify({ type: "ack", ids: firstBacklog.messages.map((m) => m.id) }));
    const secondBacklog = await secondBacklogPromise;
    assert.equal(secondBacklog.messages.length, 15);
    assert.equal(secondBacklog.messages[0].id, "batch-msg-200");
    assert.equal(secondBacklog.messages[14].id, "batch-msg-214");

    // ACK remaining 15
    const finalAckPromise = new Promise((resolve, reject) => {
      const timer = setTimeout(() => reject(new Error("Timed out waiting for final ack_ok")), 3000);
      const handler = (raw) => {
        const frame = JSON.parse(raw.toString("utf8"));
        if (frame.type === "ack_ok" && frame.deleted === 15) {
          clearTimeout(timer);
          bobConn.ws.off("message", handler);
          resolve(frame);
        }
      };
      bobConn.ws.on("message", handler);
    });
    bobConn.ws.send(JSON.stringify({ type: "ack", ids: secondBacklog.messages.map((m) => m.id) }));
    await finalAckPromise;
    assert.equal(ctx.relay.store.getStats().queuedMessages, 0);
  } finally {
    bobConn?.ws.close();
    await ctx.cleanup();
  }
});

test("WS /ws enforces maxWsPerKey by evicting oldest socket with close code 4004", async () => {
  const alice = generateIdentity();
  const ctx = await startTestRelay({ maxWsPerKey: 2 });

  let c1 = null;
  let c2 = null;
  let c3 = null;
  try {
    c1 = await openAuthenticatedWs(ctx.wsUrl, alice);
    c2 = await openAuthenticatedWs(ctx.wsUrl, alice);

    const evictedPromise = new Promise((resolve) => {
      c1.ws.on("close", (code, reason) => resolve({ code, reason: reason.toString("utf8") }));
    });

    c3 = await openAuthenticatedWs(ctx.wsUrl, alice);
    const evicted = await evictedPromise;
    assert.equal(evicted.code, 4004);
    assert.equal(c2.ws.readyState, WebSocket.OPEN);
    assert.equal(c3.ws.readyState, WebSocket.OPEN);
  } finally {
    c1?.ws.close();
    c2?.ws.close();
    c3?.ws.close();
    await ctx.cleanup();
  }
});

test("RelayStore enforces maxInboxPerUser and TTL expiration", async () => {
  const alice = generateIdentity();
  const bob = generateIdentity();
  const matchKey = canonicalMatchKey(alice.pubHex, bob.pubHex);
  const ctx = await startTestRelay({
    verifiedPairs: new Map([[matchKey, { status: "VERIFIED" }]]),
    maxInboxPerUser: 2,
    messageTtlMs: 100
  });

  try {
    const store = ctx.relay.store;
    store.enqueue({ id: "m1", senderPk: alice.pubHex, recipientPk: bob.pubHex, payloadJson: '{"v":1}', createdAt: 1000 });
    store.enqueue({ id: "m2", senderPk: alice.pubHex, recipientPk: bob.pubHex, payloadJson: '{"v":2}', createdAt: 1010 });
    store.enqueue({ id: "m3", senderPk: alice.pubHex, recipientPk: bob.pubHex, payloadJson: '{"v":3}', createdAt: 1020 });

    const pending = store.getPendingForRecipient(bob.pubHex, 1050);
    assert.deepEqual(
      pending.map((m) => m.id),
      ["m2", "m3"]
    );

    const pruned = store.pruneExpired(2000);
    assert.equal(pruned, 2);
    assert.equal(store.getStats().queuedMessages, 0);
  } finally {
    await ctx.cleanup();
  }
});

test("spkiGetJson follows HTTP 302 redirects cleanly", async () => {
  const srv = http.createServer((req, res) => {
    if (req.method === "GET" && req.url === "/tx123") {
      res.writeHead(302, { Location: "/cdn/tx123" });
      res.end();
      return;
    }
    if (req.method === "GET" && req.url === "/cdn/tx123") {
      res.writeHead(200, { "Content-Type": "application/json" });
      res.end(JSON.stringify({ ok: true, hopped: 1 }));
      return;
    }
    res.writeHead(404);
    res.end();
  });
  await new Promise((r) => srv.listen(0, "127.0.0.1", r));
  const { port } = srv.address();
  try {
    const outGet = await spkiGetJson(`http://127.0.0.1:${port}/tx123`);
    assert.equal(outGet.status, 200);
    assert.deepEqual(outGet.json, { ok: true, hopped: 1 });
  } finally {
    await new Promise((r) => srv.close(r));
  }
});

test("Persistent SQLite PoE cache survives restart and HyperBEAM outage, and isolates by processId", async () => {
  const alice = generateIdentity();
  const bob = generateIdentity();
  const matchKey = canonicalMatchKey(alice.pubHex, bob.pubHex);
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "connect-relay-poedb-"));
  const sqlitePath = path.join(tmpDir, "relay.db");

  let relay1 = null;
  let relay2 = null;
  let relay3 = null;
  try {
    // 1. First boot verifies pair on HyperBEAM and persists it to SQLite verified_poe
    relay1 = createRelayServer(
      { sqlitePath, poeProcessId: "PROC_A", poeReadNodes: ["http://hb.local:8734"] },
      {
        httpGetJson: async (url) => {
          if (url.includes(encodeURIComponent(matchKey))) {
            return { status: 200, json: { status: "ARWEAVE_VERIFIED", verifiedat: 1795301518161 } };
          }
          return { status: 404, json: null };
        }
      }
    );
    await new Promise((r) => relay1.server.listen(0, "127.0.0.1", r));
    const port1 = relay1.server.address().port;
    const auth1 = signConnectAuth(alice, "RelaySend", [alice.pubHex, bob.pubHex, "persist-1"]);
    const res1 = await fetch(`http://127.0.0.1:${port1}/send`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        senderPk: alice.pubHex,
        recipientPk: bob.pubHex,
        id: "persist-1",
        payload: { encryptedText: "m1", iv: "iv" },
        authTimestamp: auth1.ts,
        authSignature: auth1.sigHex
      })
    });
    assert.equal(res1.status, 200);
    const h1 = await (await fetch(`http://127.0.0.1:${port1}/health`)).json();
    assert.equal(h1.poeDbCacheSize, 1);
    await relay1.close();
    relay1 = null;

    // 2. Second boot on same SQLite DB with HyperBEAM completely offline -> served from L2 DB cache!
    let hbCalledOnBoot2 = 0;
    relay2 = createRelayServer(
      { sqlitePath, poeProcessId: "PROC_A", poeReadNodes: ["http://hb.local:8734"] },
      {
        httpGetJson: async () => {
          hbCalledOnBoot2++;
          throw new Error("HyperBEAM offline");
        }
      }
    );
    await new Promise((r) => relay2.server.listen(0, "127.0.0.1", r));
    const port2 = relay2.server.address().port;
    const auth2 = signConnectAuth(alice, "RelaySend", [alice.pubHex, bob.pubHex, "persist-2"]);
    const res2 = await fetch(`http://127.0.0.1:${port2}/send`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        senderPk: alice.pubHex,
        recipientPk: bob.pubHex,
        id: "persist-2",
        payload: { encryptedText: "m2", iv: "iv" },
        authTimestamp: auth2.ts,
        authSignature: auth2.sigHex
      })
    });
    assert.equal(res2.status, 200);
    assert.equal(hbCalledOnBoot2, 0);
    const h2 = await (await fetch(`http://127.0.0.1:${port2}/health`)).json();
    assert.equal(h2.poeDbCacheSize, 1);
    assert.equal(h2.poeDbCacheHits, 1);
    await relay2.close();
    relay2 = null;

    // 3. Different poeProcessId on same DB MUST NOT match cached pair from PROC_A
    relay3 = createRelayServer(
      { sqlitePath, poeProcessId: "PROC_B", poeReadNodes: ["http://hb.local:8734"] },
      {
        httpGetJson: async () => {
          throw new Error("HyperBEAM offline");
        }
      }
    );
    await new Promise((r) => relay3.server.listen(0, "127.0.0.1", r));
    const port3 = relay3.server.address().port;
    const auth3 = signConnectAuth(alice, "RelaySend", [alice.pubHex, bob.pubHex, "persist-3"]);
    const res3 = await fetch(`http://127.0.0.1:${port3}/send`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        senderPk: alice.pubHex,
        recipientPk: bob.pubHex,
        id: "persist-3",
        payload: { encryptedText: "m3", iv: "iv" },
        authTimestamp: auth3.ts,
        authSignature: auth3.sigHex
      })
    });
    assert.equal(res3.status, 503);
  } finally {
    if (relay1) await relay1.close();
    if (relay2) await relay2.close();
    if (relay3) await relay3.close();
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test("Smart HyperBEAM 30s cooldown skips dead primary and auto-recovers after expiry", async () => {
  const alice = generateIdentity();
  const bob = generateIdentity();
  const charlie = generateIdentity();
  const dave = generateIdentity();
  let fakeNow = Date.now();
  let hb1Alive = false;
  let hb1Calls = 0;
  let hb2Calls = 0;

  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "connect-relay-cool-"));
  const relay = createRelayServer(
    {
      sqlitePath: path.join(tmpDir, "relay.db"),
      poeReadNodes: ["http://hb1.local:8734", "http://hb2.local:8734"],
      poeNodeCooldownMs: 30_000
    },
    {
      now: () => fakeNow,
      httpGetJson: async (url) => {
        if (url.startsWith("http://hb1.local:8734")) {
          hb1Calls++;
          if (!hb1Alive) throw new Error("HB1 down");
          return { status: 200, json: { status: "ARWEAVE_VERIFIED", verifiedat: fakeNow } };
        }
        hb2Calls++;
        return { status: 200, json: { status: "ARWEAVE_VERIFIED", verifiedat: fakeNow } };
      }
    }
  );
  await new Promise((r) => relay.server.listen(0, "127.0.0.1", r));
  const port = relay.server.address().port;

  try {
    // 1. Pair 1: HB1 fails -> enters 30s cooldown, HB2 verifies
    const a1 = signConnectAuth(alice, "RelaySend", [alice.pubHex, bob.pubHex, "c-1"], fakeNow);
    const r1 = await fetch(`http://127.0.0.1:${port}/send`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        senderPk: alice.pubHex,
        recipientPk: bob.pubHex,
        id: "c-1",
        payload: { encryptedText: "x" },
        authTimestamp: a1.ts,
        authSignature: a1.sigHex
      })
    });
    assert.equal(r1.status, 200);
    assert.equal(hb1Calls, 1);
    assert.equal(hb2Calls, 1);

    const healthMid = await (await fetch(`http://127.0.0.1:${port}/health`)).json();
    assert.equal(healthMid.hbNodes[0].status, "cooldown");
    assert.equal(healthMid.hbNodes[1].status, "healthy");

    // 2. Pair 2 (5s later): HB1 is skipped completely (0 extra calls), HB2 answers directly
    fakeNow += 5_000;
    const a2 = signConnectAuth(alice, "RelaySend", [alice.pubHex, charlie.pubHex, "c-2"], fakeNow);
    const r2 = await fetch(`http://127.0.0.1:${port}/send`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        senderPk: alice.pubHex,
        recipientPk: charlie.pubHex,
        id: "c-2",
        payload: { encryptedText: "y" },
        authTimestamp: a2.ts,
        authSignature: a2.sigHex
      })
    });
    assert.equal(r2.status, 200);
    assert.equal(hb1Calls, 1); // HB1 skipped during cooldown!
    assert.equal(hb2Calls, 2);

    // 3. Pair 3 (31s later): cooldown expired, HB1 recovers and serves directly
    fakeNow += 31_000;
    hb1Alive = true;
    const a3 = signConnectAuth(alice, "RelaySend", [alice.pubHex, dave.pubHex, "c-3"], fakeNow);
    const r3 = await fetch(`http://127.0.0.1:${port}/send`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        senderPk: alice.pubHex,
        recipientPk: dave.pubHex,
        id: "c-3",
        payload: { encryptedText: "z" },
        authTimestamp: a3.ts,
        authSignature: a3.sigHex
      })
    });
    assert.equal(r3.status, 200);
    assert.equal(hb1Calls, 2);
    assert.equal(hb2Calls, 2);
    const healthEnd = await (await fetch(`http://127.0.0.1:${port}/health`)).json();
    assert.equal(healthEnd.hbNodes[0].status, "healthy");
  } finally {
    await relay.close();
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test("createSpkiHttpClient reuses Keep-Alive TCP connections across requests", async () => {
  let tcpConnections = 0;
  const srv = http.createServer((req, res) => {
    res.writeHead(200, { "Content-Type": "application/json", Connection: "keep-alive" });
    res.end(JSON.stringify({ url: req.url }));
  });
  srv.on("connection", () => {
    tcpConnections++;
  });
  await new Promise((r) => srv.listen(0, "127.0.0.1", r));
  const { port } = srv.address();
  const client = createSpkiHttpClient();
  try {
    const r1 = await client.getJson(`http://127.0.0.1:${port}/one`);
    const r2 = await client.getJson(`http://127.0.0.1:${port}/two`);
    const r3 = await client.getJson(`http://127.0.0.1:${port}/three`);
    assert.equal(r1.status, 200);
    assert.equal(r2.json.url, "/two");
    assert.equal(r3.json.url, "/three");
    assert.equal(tcpConnections, 1);
  } finally {
    client.close();
    await new Promise((r) => srv.close(r));
  }
});
