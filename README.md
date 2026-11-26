# Connect Relay Node (`ghcr.io/connectao/connect-relay`)

Production multi-arch (`linux/amd64`, `linux/arm64`) Node.js 24 WebSocket + REST chat relay for **Connect** (`u_Sg9FMNNiwQjwjsW2Dkw1KSzbguJb_ta8FPrdpxkZM`).

## Architecture & Security Model

- **Single Source of Truth on HyperBEAM:** Every incoming message requires both a valid Secp256k1 sender signature (`ConnectAuth:RelaySend:...`) and a verified bilateral **Proof of Encounter** read directly from `poe_process.lua` on HyperBEAM:
  `GET /<PID>~process@1.0/now/connect_state/verifiedencounters/<matchKey>/serialize~json@1.0`
- **Multi-Node HyperBEAM Failover & Keep-Alive:** `POE_READ_NODES` accepts a comma-separated list of HyperBEAM read nodes queried over pooled Keep-Alive HTTP/HTTPS connections. If a node times out or returns `5xx`, it enters a 30s cooldown so subsequent lookups immediately route to the next healthy node.
- **3-Tier PoE Caching & Deduplication:** Verified pairs are resolved through L1 RAM LRU cache (50k pairs, `< 0.01ms`) and L2 persistent SQLite `verified_poe` cache on `/data/relay.db` (up to `1,000,000` verified pairs across restarts and HyperBEAM blips), with a 30s negative RAM cache and `inFlight` request deduplication.
- **Zero Private Keys / Zero Message Visibility:** Relay nodes hold no private keys and never decrypt messages. E2EE ciphertexts are held transiently in WAL-mode SQLite (`/data/relay.db`, bounded 64 MB WAL with periodic truncation checkpoints) and deleted immediately upon signed client `ACK`.
- **Hardened Runtime:** Runs as non-root `node` via `su-exec` (preparing persistent `/data` volumes automatically), with `perMessageDeflate: false`, WebSocket `bufferedAmount` overflow protection (`4008`), per-IP rate limiting, per-key WS caps (`4004`), paginated offline backlog draining, and graceful `SIGTERM` shutdown. Recommended Akash profile: `1 CPU / 1Gi RAM / 2Gi persistent storage` (`NODE_OPTIONS=--max-old-space-size=768`).

---

## Option 1: Deploy on a VPS (Docker + Caddy HTTPS)

```bash
mkdir connect-relay && cd connect-relay
# Place docker-compose.yml and .env.example in this directory
cp .env.example .env
# Edit NODE_ID, REGION, PUBLIC_URL (and optional BANNER_IMAGE_URL / BANNER_CLICK_URL)
docker compose pull && docker compose up -d
```

Place Caddy (`Caddyfile.example`) in front of `127.0.0.1:8080` for automatic Let's Encrypt HTTPS + WebSocket upgrades:

```caddyfile
relay.example.com {
    reverse_proxy 127.0.0.1:8080
}
```

Verify health over HTTPS:

```bash
curl https://relay.example.com/health
```

---

## Option 2: Deploy on Akash Network

Deploy `relay-akash.yaml` in Akash Console (`image: ghcr.io/connectao/connect-relay:latest`, `linux/amd64` & `linux/arm64`). Set `NODE_ID`, `REGION`, `PUBLIC_URL`, and optional `BANNER_IMAGE_URL` / `BANNER_CLICK_URL`.

> **HTTPS/WSS requirement:** Connect Android clients reject plain `http://` relay URLs and validate system CA certificates for community nodes. Point a valid HTTPS/WSS domain (direct Let's Encrypt TLS via Caddy reverse proxy or Akash custom-domain TLS ingress) to your Akash deployment before registering.

---

## Option 3: Register Your Public Node (`1 AR` Native Arweave L1)

Once `GET /health` responds `200 OK` over HTTPS, register your node into `RelayNodes` via either:

- The **Register Relay Node** form on the Connect website (Wander / ArConnect wallet), OR
- The CLI tool:

```bash
node src/register-node.js --wallet /path/to/wallet.json --balance
node src/register-node.js --wallet /path/to/wallet.json --pay-vault \
  --node-id connect-eu-1 --url https://relay.example.com --region EU \
  --banner-image https://gateway.irys.xyz/<txId> --banner-click https://example.com
```

Once the `1 AR` native Arweave L1 transfer reaches `>= 2` confirmations, the autonomous Connect Registrar automatically publishes your node into `RelayNodes` on HyperBEAM.

---

## HTTP & WebSocket Endpoints

| Endpoint | Purpose |
|---|---|
| `GET /health` | Liveness & latency probe (`{"status":"ok", ...}`) |
| `GET /info` | Node identity, region, banner metadata, and operational limits |
| `POST /send` | Signed E2EE message delivery (`401` bad sig, `403` unverified PoE, `503` HyperBEAM unreachable) |
| `POST /ack` | Signed deletion of acknowledged messages from SQLite inbox |
| `WSS /ws` | Challenge-response authenticated push channel with paginated backlog drain and WS `ack` |

---

## Run Unit Tests

```bash
node --test test/relay.test.js
```
