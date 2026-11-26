#!/usr/bin/env node
import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import { loadConfig } from "./config.js";
import { spkiGetJson, spkiRequest } from "./httpClient.js";

function parseArgs(argv) {
  const args = {};
  for (let i = 0; i < argv.length; i++) {
    const token = argv[i];
    if (!token.startsWith("--")) continue;
    const eq = token.indexOf("=");
    if (eq !== -1) {
      args[token.slice(2, eq)] = token.slice(eq + 1);
    } else {
      const next = argv[i + 1];
      if (next && !next.startsWith("--")) {
        args[token.slice(2)] = next;
        i++;
      } else {
        args[token.slice(2)] = "true";
      }
    }
  }
  return args;
}

function usage() {
  console.log(`Connect Relay Node CLI
Usage:
  node src/register-node.js --wallet <jwk-path> [options]

Modes:
  --balance                              Check wallet native AR balance on Arweave L1
  --deploy-lua <path>                    Push Action=Eval with Lua contract to HyperBEAM Process
  --pay-vault                            Send 1 AR (1000000000000 winston) on Arweave L1 to Vault with signed Connect-* tags
  --register                             (Owner only) Push Action=RegisterRelayNode directly to HyperBEAM Process
  --update-status --node-id <id> --active true|false

Options:
  --node-id <id>          Lowercase node ID (3-48 chars, [a-z0-9_-])
  --url <https://...>     Public HTTPS/WSS URL of the relay node
  --region <code >        Region tag (e.g. AU, EU, US, GLOBAL)
  --owner-ar <addr>       Operator 43-char Arweave address (defaults to wallet address)
  --owner-pk <hex>        Optional secp256k1 compressed pubKey hex
  --banner-title <text>   Banner title (max 60 chars)
  --banner-image <url>    Optional HTTPS banner image URL
  --banner-click <url>    Optional HTTPS banner click target URL
  --payment-tx <txId>     Confirmed Arweave L1 1 AR TX ID sent to Owner Ledger Vault
  --claim-url <https://>  Optional Registrar URL to trigger immediate POST /claim-node
  --bootstrap-official    Process-owner bootstrap without banner (paid 1 AR required for public/banner listing)
  --hb-url <url>          HyperBEAM node URL (default first POE_READ_NODES)
`);
}

async function loadAoModules() {
  try {
    const arbundles = await import("@dha-team/arbundles");
    const arweaveMod = await import("arweave");
    const Arweave = arweaveMod.default?.default || arweaveMod.default || arweaveMod;
    return { arbundles, Arweave };
  } catch (err) {
    throw new Error(
      `register-node requires '@dha-team/arbundles' and 'arweave' installed in parent Connect directory (npm install). Details: ${err.message}`
    );
  }
}

async function pushToHyperbeam(hbBaseUrl, processId, arbundles, wallet, tags, dataStr, spkiPins) {
  const arSigner = new arbundles.ArweaveSigner(wallet);
  const di = arbundles.createData(dataStr, arSigner, {
    tags: [
      { name: "Data-Protocol", value: "ao" },
      { name: "Variant", value: "ao.N.1" },
      { name: "Type", value: "Message" },
      { name: "Protocol", value: "Connect-PoE" },
      ...tags
    ],
    target: processId
  });
  await di.sign(arSigner);
  const signed = { id: di.id, raw: di.getRaw() };

  const base = hbBaseUrl.replace(/\/+$/, "");
  const pushUrl = `${base}/${processId}~process@1.0/push`;
  const pushRes = await spkiRequest(pushUrl, {
    method: "POST",
    headers: {
      "Content-Type": "application/ans104",
      "codec-device": "ans104@1.0",
      "Accept": "application/json, text/plain, */*"
    },
    body: Buffer.from(signed.raw),
    allowedPins: spkiPins,
    timeoutMs: 25000
  });

  if (pushRes.status < 200 || pushRes.status >= 300) {
    throw new Error(`HyperBEAM push failed HTTP ${pushRes.status}: ${pushRes.raw}`);
  }

  const slotHeader = pushRes.headers?.["slot"] ? Number.parseInt(String(pushRes.headers["slot"]).trim(), 10) : null;
  const slotBodyMatch = typeof pushRes.raw === "string" ? pushRes.raw.match(/^slot:\s*(\d+)/im) : null;
  const slot =
    (Number.isFinite(slotHeader) ? slotHeader : null) ??
    pushRes.json?.slot ??
    pushRes.json?.body?.slot ??
    (slotBodyMatch ? Number.parseInt(slotBodyMatch[1], 10) : null);

  let resultsData = null;
  let outboxData = null;
  if (slot !== null && slot !== undefined) {
    const resUrl = `${base}/${processId}~process@1.0/compute=${slot}/results/serialize~json@1.0`;
    const resInfo = await spkiGetJson(resUrl, spkiPins, 15000).catch(() => null);
    resultsData = resInfo?.json ?? resInfo?.raw ?? null;

    const outUrl = `${base}/${processId}~process@1.0/compute=${slot}/results/outbox/1/data`;
    const outRes = await spkiGetJson(outUrl, spkiPins, 10000).catch(() => null);
    outboxData = outRes?.json ?? outRes?.raw ?? null;
  }

  return { messageId: signed.id, slot, pushResponse: pushRes.json ?? pushRes.raw, resultsData, outboxData };
}

async function main() {
  const args = parseArgs(process.argv.slice(2));
  if (args.help || !args.wallet) {
    usage();
    process.exit(args.help ? 0 : 1);
  }

  const cfg = loadConfig();
  const hbUrl = args["hb-url"] || cfg.poeReadNodes[0];
  const wallet = JSON.parse(readFileSync(resolve(args.wallet), "utf8"));
  const { arbundles, Arweave } = await loadAoModules();
  const arweave = Arweave.init({ host: "arweave.net", port: 443, protocol: "https" });
  const walletAddr = await arweave.wallets.jwkToAddress(wallet);

  console.log(`Wallet Address : ${walletAddr}`);
  console.log(`PoE Process    : ${cfg.poeProcessId}`);
  console.log(`Ledger Vault   : ${cfg.ownerLedgerVault}`);
  console.log(`Node Fee (L1)  : ${cfg.minNodeFeeWinston} winston (1 AR)`);

  if (args["deploy-lua"]) {
    const luaPath = resolve(args["deploy-lua"]);
    const luaSource = readFileSync(luaPath, "utf8");
    console.log(`Deploying Lua (${luaSource.length} chars) from ${luaPath} to ${cfg.poeProcessId}...`);
    const res = await pushToHyperbeam(
      hbUrl,
      cfg.poeProcessId,
      arbundles,
      wallet,
      [
        { name: "Action", value: "Eval" },
        { name: "Content-Type", value: "text/plain" }
      ],
      luaSource,
      cfg.poeSpkiPins
    );
    console.log("Eval deploy result:", JSON.stringify(res, null, 2));
    return;
  }

  if (args.balance) {
    const winston = await arweave.wallets.getBalance(walletAddr);
    const ar = arweave.ar.winstonToAr(winston);
    console.log(`AR Balance     : ${ar} AR (${winston} winston)`);
    return;
  }

  let paymentTxId = args["payment-tx"] || "";

  if (args["pay-vault"]) {
    if (!args["node-id"] || !args.url) {
      throw new Error("--pay-vault requires --node-id and --url so they are signed inside the 1 AR L1 transaction tags");
    }
    const cleanNodeId = args["node-id"].trim().toLowerCase();
    const cleanUrl = args.url.trim();
    if (!/^[a-z0-9][a-z0-9_-]{2,47}$/.test(cleanNodeId)) {
      throw new Error("Invalid --node-id (must be 3-48 lowercase [a-z0-9_-] starting with letter or digit)");
    }
    if (!/^https?:\/\/|^wss:\/\//i.test(cleanUrl) || cleanUrl.toLowerCase().startsWith("http://")) {
      throw new Error("Invalid --url (must start with https:// or wss://)");
    }

    if (args["skip-preflight"] !== "true") {
      // 1. Live /health check so operators never burn 1 AR on an unreachable relay
      const healthBase = cleanUrl.replace(/^wss:\/\//i, "https://").replace(/\/+$/, "");
      const healthUrl = `${healthBase}/health`;
      console.log(`Pre-flight check 1/2: probing ${healthUrl} ...`);
      const hRes = await fetch(healthUrl, { signal: AbortSignal.timeout(8000) }).catch((e) => ({ ok: false, status: 0, err: e.message }));
      if (!hRes.ok) {
        throw new Error(`Pre-flight FAILED: ${healthUrl} is not reachable (HTTP ${hRes.status}${hRes.err ? ` - ${hRes.err}` : ""}). Start your HTTPS relay first or pass --skip-preflight.`);
      }

      // 2. Zero-slot check on HyperBEAM that nodeId isn't already owned by another address
      const nodeLookupUrl = `${hbUrl.replace(/\/+$/, "")}/${cfg.poeProcessId}~process@1.0/now/connect_state/relaynodes/${encodeURIComponent(cleanNodeId)}/serialize~json@1.0`;
      console.log(`Pre-flight check 2/2: verifying nodeId '${cleanNodeId}' availability on AO ...`);
      const nRes = await spkiGetJson(nodeLookupUrl, cfg.poeSpkiPins, 8000).catch(() => null);
      const existingOwner = String(nRes?.json?.owneraraddress || nRes?.json?.ownerArAddress || "").trim();
      if (existingOwner && existingOwner !== walletAddr) {
        throw new Error(`Pre-flight FAILED: nodeId '${cleanNodeId}' is already owned by ${existingOwner}. Choose another --node-id.`);
      }
      console.log("Pre-flight checks PASSED.");
    }

    console.log(`Sending ${cfg.minNodeFeeWinston} winston (1 AR) on Arweave L1 to Vault ${cfg.ownerLedgerVault}...`);
    const tx = await arweave.createTransaction(
      { target: cfg.ownerLedgerVault, quantity: cfg.minNodeFeeWinston },
      wallet
    );
    tx.addTag("App-Name", "Connect-Relay-Registry");
    tx.addTag("Connect-Action", "RegisterRelayNode");
    tx.addTag("Connect-Node-Id", cleanNodeId);
    tx.addTag("Connect-Node-Url", cleanUrl);
    tx.addTag("Connect-Region", (args.region || "GLOBAL").trim());
    if (args["owner-pk"]) tx.addTag("Connect-Owner-Pk", args["owner-pk"].trim());
    if (args["banner-title"]) tx.addTag("Connect-Banner-Title", args["banner-title"].trim());
    if (args["banner-image"]) tx.addTag("Connect-Banner-Image", args["banner-image"].trim());
    if (args["banner-click"]) tx.addTag("Connect-Banner-Click", args["banner-click"].trim());

    await arweave.transactions.sign(tx, wallet);
    const postRes = await arweave.transactions.post(tx);
    if (postRes.status < 200 || postRes.status >= 300) {
      throw new Error(`Arweave L1 post failed HTTP ${postRes.status}: ${JSON.stringify(postRes.data || postRes.statusText)}`);
    }
    paymentTxId = tx.id;
    console.log(`Arweave L1 TX ID: ${paymentTxId}`);
    console.log("Once confirmed (>= 2 blocks on Arweave L1), Connect Registrar will automatically register your node.");

    if (args["claim-url"]) {
      const claimEndpoint = `${args["claim-url"].replace(/\/+$/, "")}/claim-node`;
      const claimRes = await fetch(claimEndpoint, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ paymentTxId })
      });
      console.log(`Registrar response (HTTP ${claimRes.status}):`, await claimRes.text());
    }
  }

  if (args.register) {
    const isBootstrap = args["bootstrap-official"] === "true";
    if (!args["node-id"] || !args.url || (!paymentTxId && !isBootstrap)) {
      throw new Error("--register requires --node-id, --url, and --payment-tx (or --pay-vault / --bootstrap-official)");
    }
    const payload = {
      nodeId: args["node-id"],
      ownerArAddress: args["owner-ar"] || walletAddr,
      ownerPk: args["owner-pk"] || "",
      url: args.url,
      region: args.region || "GLOBAL",
      bannerTitle: args["banner-title"] || "",
      bannerImageUrl: args["banner-image"] || "",
      bannerClickUrl: args["banner-click"] || "",
      paymentTxId,
      ...(isBootstrap ? { bootstrapOfficial: true } : {})
    };
    console.log("Pushing RegisterRelayNode to HyperBEAM:", payload);
    const res = await pushToHyperbeam(
      hbUrl,
      cfg.poeProcessId,
      arbundles,
      wallet,
      [{ name: "Action", value: "RegisterRelayNode" }],
      JSON.stringify(payload),
      cfg.poeSpkiPins
    );
    console.log("RegisterRelayNode result:", JSON.stringify(res, null, 2));
    return;
  }

  if (args["update-status"]) {
    if (!args["node-id"] || args.active === undefined) {
      throw new Error("--update-status requires --node-id and --active true|false");
    }
    const payload = {
      nodeId: args["node-id"],
      active: args.active === "true"
    };
    const res = await pushToHyperbeam(
      hbUrl,
      cfg.poeProcessId,
      arbundles,
      wallet,
      [{ name: "Action", value: "UpdateRelayNode" }],
      JSON.stringify(payload),
      cfg.poeSpkiPins
    );
    console.log("UpdateRelayNode result:", JSON.stringify(res, null, 2));
  }
}

main().catch((err) => {
  console.error("[register-node] ERROR:", err.message || err);
  process.exit(1);
});
