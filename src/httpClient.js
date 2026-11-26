import http from "node:http";
import https from "node:https";
import { URL } from "node:url";
import { computeSpkiPinFromDer } from "./crypto.js";

const MAX_RESPONSE_BYTES = 1024 * 1024; // 1 MiB safety cap on upstream responses

export function normalizeSpkiPin(pin) {
  return String(pin || "")
    .trim()
    .replace(/^sha256\//i, "");
}

function verifyTlsSocketTrust(socket, pinSet, hostLabel) {
  if (socket.authorized) return null;
  const cert = typeof socket.getPeerCertificate === "function" ? socket.getPeerCertificate(false) : null;
  if (cert?.raw) {
    const actualPin = computeSpkiPinFromDer(cert.raw);
    if (pinSet.has(actualPin)) return null;
  }
  return new Error(`TLS certificate untrusted and SPKI pin mismatch for ${hostLabel}`);
}

function spkiRequestOnce(
  urlString,
  {
    method = "GET",
    headers = {},
    body = null,
    allowedPins = [],
    timeoutMs = 4500,
    httpAgent = false,
    httpsAgent = false
  } = {}
) {
  return new Promise((resolve, reject) => {
    const parsed = new URL(urlString);
    const isHttps = parsed.protocol === "https:";
    const pinSet = new Set(allowedPins.map(normalizeSpkiPin).filter(Boolean));

    const reqHeaders = { ...headers };
    if (body !== null && body !== undefined && reqHeaders["Content-Length"] === undefined) {
      const len = Buffer.isBuffer(body) ? body.length : Buffer.byteLength(String(body), "utf8");
      reqHeaders["Content-Length"] = String(len);
    }

    const options = {
      protocol: parsed.protocol,
      hostname: parsed.hostname,
      port: parsed.port || (isHttps ? 443 : 80),
      path: `${parsed.pathname}${parsed.search}`,
      method,
      headers: reqHeaders,
      timeout: timeoutMs,
      agent: isHttps ? httpsAgent : httpAgent
    };

    if (isHttps) {
      // System CA certs always pass (socket.authorized === true); self-signed HyperBEAM certs require explicit SPKI pin
      options.rejectUnauthorized = false;
    }

    const transport = isHttps ? https : http;
    const req = transport.request(options, (res) => {
      const chunks = [];
      let totalBytes = 0;
      res.on("data", (c) => {
        totalBytes += c.length;
        if (totalBytes > MAX_RESPONSE_BYTES) {
          req.destroy(new Error(`Upstream response exceeded ${MAX_RESPONSE_BYTES} bytes from ${parsed.host}`));
          return;
        }
        chunks.push(c);
      });
      res.on("end", () => {
        const raw = Buffer.concat(chunks).toString("utf8");
        let json = null;
        try {
          json = raw ? JSON.parse(raw) : null;
        } catch {
          json = null;
        }
        resolve({ status: res.statusCode ?? 0, headers: res.headers, json, raw });
      });
    });

    if (isHttps) {
      req.on("socket", (socket) => {
        const enforceTrust = () => {
          const err = verifyTlsSocketTrust(socket, pinSet, parsed.host);
          if (err) {
            socket.destroy(err);
            req.destroy(err);
          }
        };

        // Reused keep-alive TLS sockets do not fire secureConnect again; verify immediately
        if (req.reusedSocket || (!socket.connecting && typeof socket.getPeerCertificate === "function" && socket.getPeerCertificate(false)?.raw)) {
          enforceTrust();
        } else {
          socket.once("secureConnect", enforceTrust);
        }
      });
    }

    req.on("timeout", () => {
      req.destroy(new Error(`Request timeout (${timeoutMs}ms) to ${parsed.host}`));
    });
    req.on("error", reject);

    if (body !== null && body !== undefined) {
      req.write(body);
    }
    req.end();
  });
}

export async function spkiRequest(
  urlString,
  {
    method = "GET",
    headers = {},
    body = null,
    allowedPins = [],
    timeoutMs = 4500,
    maxRedirects = 3,
    httpAgent = false,
    httpsAgent = false
  } = {}
) {
  let currentUrl = urlString;
  const isReadMethod = method === "GET" || method === "HEAD";

  for (let hop = 0; hop <= maxRedirects; hop++) {
    const res = await spkiRequestOnce(currentUrl, {
      method,
      headers,
      body,
      allowedPins,
      timeoutMs,
      httpAgent,
      httpsAgent
    });
    const location = res.headers?.location;
    const canFollow =
      Boolean(location) &&
      hop < maxRedirects &&
      (isReadMethod
        ? [301, 302, 303, 307, 308].includes(res.status)
        : [307, 308].includes(res.status));
    if (canFollow) {
      currentUrl = new URL(location, currentUrl).href;
      continue;
    }
    return res;
  }

  return spkiRequestOnce(currentUrl, {
    method,
    headers,
    body,
    allowedPins,
    timeoutMs,
    httpAgent,
    httpsAgent
  });
}

export function spkiGetJson(urlString, allowedPins = [], timeoutMs = 4500) {
  return spkiRequest(urlString, {
    method: "GET",
    headers: { Accept: "application/json" },
    allowedPins,
    timeoutMs
  });
}

/**
 * Pooled HTTP/HTTPS client with Keep-Alive reuse and per-request SPKI/CA enforcement.
 * Eliminates repeated TCP+TLS handshakes on HyperBEAM PoE reads.
 */
export function createSpkiHttpClient({
  maxSockets = 32,
  maxFreeSockets = 16,
  keepAliveMsecs = 30_000
} = {}) {
  const httpAgent = new http.Agent({
    keepAlive: true,
    maxSockets,
    maxFreeSockets,
    keepAliveMsecs,
    scheduling: "lifo"
  });
  const httpsAgent = new https.Agent({
    keepAlive: true,
    maxSockets,
    maxFreeSockets,
    keepAliveMsecs,
    scheduling: "lifo",
    rejectUnauthorized: false
  });

  return {
    getJson(urlString, allowedPins = [], timeoutMs = 4500) {
      return spkiRequest(urlString, {
        method: "GET",
        headers: { Accept: "application/json" },
        allowedPins,
        timeoutMs,
        httpAgent,
        httpsAgent
      });
    },
    close() {
      httpAgent.destroy();
      httpsAgent.destroy();
    }
  };
}
