/*
 * connect_crypto.c — Native C cryptographic & time-window module for ConnectAO v3.5 (AOS WASM64)
 *
 * Exposes `require("connect_crypto")` to Lua 5.3 inside HyperBEAM `wasm-64@1.0`:
 *   - sha256(msg)                                       -> 64-char lowercase hex
 *   - verify_secp256k1_digest(pubkey_hex, dig_hex, sig) -> boolean
 *   - verify_secp256k1(pubkey_hex, msg, sig_hex)        -> boolean
 *   - check_time_window(ts_a, ts_b, max_drift_ms)       -> boolean, agreed_ts
 *   - version()                                         -> string
 *
 * Uses official bitcoin-core/secp256k1 (static verify-only context, zero heap allocs per call)
 * and FIPS 180-4 SHA-256.
 *
 * Copyright (c) 2026 Bojan Mijajlovic. All rights reserved.
 */

#include <stdint.h>
#include <stddef.h>
#include <string.h>
#include <math.h>

#include "lua.h"
#include "lauxlib.h"
#include "secp256k1.h"

/* =========================================================================
 * FIPS 180-4 SHA-256 (self-contained, constant-size stack, zero malloc)
 * ========================================================================= */
static const uint32_t SHA256_K[64] = {
  0x428a2f98u, 0x71374491u, 0xb5c0fbcfu, 0xe9b5dba5u, 0x3956c25bu, 0x59f111f1u, 0x923f82a4u, 0xab1c5ed5u,
  0xd807aa98u, 0x12835b01u, 0x243185beu, 0x550c7dc3u, 0x72be5d74u, 0x80deb1feu, 0x9bdc06a7u, 0xc19bf174u,
  0xe49b69c1u, 0xefbe4786u, 0x0fc19dc6u, 0x240ca1ccu, 0x2de92c6fu, 0x4a7484aau, 0x5cb0a9dcu, 0x76f988dau,
  0x983e5152u, 0xa831c66du, 0xb00327c8u, 0xbf597fc7u, 0xc6e00bf3u, 0xd5a79147u, 0x06ca6351u, 0x14292967u,
  0x27b70a85u, 0x2e1b2138u, 0x4d2c6dfcu, 0x53380d13u, 0x650a7354u, 0x766a0abbu, 0x81c2c92eu, 0x92722c85u,
  0xa2bfe8a1u, 0xa81a664bu, 0xc24b8b70u, 0xc76c51a3u, 0xd192e819u, 0xd6990624u, 0xf40e3585u, 0x106aa070u,
  0x19a4c116u, 0x1e376c08u, 0x2748774cu, 0x34b0bcb5u, 0x391c0cb3u, 0x4ed8aa4au, 0x5b9cca4fu, 0x682e6ff3u,
  0x748f82eeu, 0x78a5636fu, 0x84c87814u, 0x8cc70208u, 0x90befffau, 0xa4506cebu, 0xbef9a3f7u, 0xc67178f2u
};

static inline uint32_t rotr32(uint32_t x, unsigned int n) {
  return (x >> n) | (x << (32u - n));
}

static void sha256_transform(uint32_t state[8], const uint8_t block[64]) {
  uint32_t w[64];
  for (int i = 0; i < 16; i++) {
    w[i] = ((uint32_t)block[i * 4] << 24)
         | ((uint32_t)block[i * 4 + 1] << 16)
         | ((uint32_t)block[i * 4 + 2] << 8)
         | ((uint32_t)block[i * 4 + 3]);
  }
  for (int i = 16; i < 64; i++) {
    uint32_t s0 = rotr32(w[i - 15], 7) ^ rotr32(w[i - 15], 18) ^ (w[i - 15] >> 3);
    uint32_t s1 = rotr32(w[i - 2], 17) ^ rotr32(w[i - 2], 19) ^ (w[i - 2] >> 10);
    w[i] = w[i - 16] + s0 + w[i - 7] + s1;
  }

  uint32_t a = state[0], b = state[1], c = state[2], d = state[3];
  uint32_t e = state[4], f = state[5], g = state[6], h = state[7];

  for (int i = 0; i < 64; i++) {
    uint32_t S1 = rotr32(e, 6) ^ rotr32(e, 11) ^ rotr32(e, 25);
    uint32_t ch = (e & f) ^ ((~e) & g);
    uint32_t temp1 = h + S1 + ch + SHA256_K[i] + w[i];
    uint32_t S0 = rotr32(a, 2) ^ rotr32(a, 13) ^ rotr32(a, 22);
    uint32_t maj = (a & b) ^ (a & c) ^ (b & c);
    uint32_t temp2 = S0 + maj;

    h = g; g = f; f = e; e = d + temp1;
    d = c; c = b; b = a; a = temp1 + temp2;
  }

  state[0] += a; state[1] += b; state[2] += c; state[3] += d;
  state[4] += e; state[5] += f; state[6] += g; state[7] += h;
}

static void connect_sha256_bytes(const uint8_t *data, size_t len, uint8_t out[32]) {
  uint32_t state[8] = {
    0x6a09e667u, 0xbb67ae85u, 0x3c6ef372u, 0xa54ff53au,
    0x510e527fu, 0x9b05688cu, 0x1f83d9abu, 0x5be0cd19u
  };
  uint8_t buf[64];
  size_t off = 0;
  while (len - off >= 64) {
    sha256_transform(state, data + off);
    off += 64;
  }

  size_t rem = len - off;
  memset(buf, 0, sizeof(buf));
  if (rem > 0) {
    memcpy(buf, data + off, rem);
  }
  buf[rem] = 0x80u;
  if (rem >= 56) {
    sha256_transform(state, buf);
    memset(buf, 0, sizeof(buf));
  }

  uint64_t bit_len = (uint64_t)len * 8ULL;
  for (int i = 0; i < 8; i++) {
    buf[56 + i] = (uint8_t)((bit_len >> (56 - i * 8)) & 0xFFu);
  }
  sha256_transform(state, buf);

  for (int i = 0; i < 8; i++) {
    out[i * 4]     = (uint8_t)((state[i] >> 24) & 0xFFu);
    out[i * 4 + 1] = (uint8_t)((state[i] >> 16) & 0xFFu);
    out[i * 4 + 2] = (uint8_t)((state[i] >> 8)  & 0xFFu);
    out[i * 4 + 3] = (uint8_t)(state[i] & 0xFFu);
  }
}

/* =========================================================================
 * Hex utilities
 * ========================================================================= */
static int hex_nibble(char c) {
  if (c >= '0' && c <= '9') return c - '0';
  if (c >= 'a' && c <= 'f') return c - 'a' + 10;
  if (c >= 'A' && c <= 'F') return c - 'A' + 10;
  return -1;
}

static size_t strip_hex_prefix(const char **p, size_t len) {
  const char *s = *p;
  while (len > 0 && (*s == ' ' || *s == '\t' || *s == '\r' || *s == '\n')) {
    s++; len--;
  }
  while (len > 0 && (s[len - 1] == ' ' || s[len - 1] == '\t' || s[len - 1] == '\r' || s[len - 1] == '\n')) {
    len--;
  }
  if (len >= 2 && s[0] == '0' && (s[1] == 'x' || s[1] == 'X')) {
    s += 2;
    len -= 2;
  }
  *p = s;
  return len;
}

static int decode_hex(const char *hex, size_t hex_len, uint8_t *out, size_t max_out, size_t *out_len) {
  hex_len = strip_hex_prefix(&hex, hex_len);
  if (hex_len == 0 || (hex_len & 1u) != 0) return 0;
  size_t n = hex_len / 2;
  if (n > max_out) return 0;
  for (size_t i = 0; i < n; i++) {
    int hi = hex_nibble(hex[i * 2]);
    int lo = hex_nibble(hex[i * 2 + 1]);
    if (hi < 0 || lo < 0) return 0;
    out[i] = (uint8_t)((hi << 4) | lo);
  }
  *out_len = n;
  return 1;
}

static void encode_hex_lower(const uint8_t *in, size_t len, char *out) {
  static const char HEX[] = "0123456789abcdef";
  for (size_t i = 0; i < len; i++) {
    out[i * 2]     = HEX[(in[i] >> 4) & 0x0Fu];
    out[i * 2 + 1] = HEX[in[i] & 0x0Fu];
  }
  out[len * 2] = '\0';
}

/* =========================================================================
 * Core Secp256k1 verification (bitcoin-core/secp256k1 static context)
 * Accepts 33B compressed or 65B uncompressed pubkey, 32B digest,
 * and 64B (r||s) or 65B (r||s||v) compact signature (normalizes high-S).
 * ========================================================================= */
static int verify_secp256k1_raw(
    const char *pk_hex, size_t pk_hex_len,
    const uint8_t digest32[32],
    const char *sig_hex, size_t sig_hex_len)
{
  uint8_t pk_bytes[65];
  size_t pk_len = 0;
  if (!decode_hex(pk_hex, pk_hex_len, pk_bytes, sizeof(pk_bytes), &pk_len)) {
    return 0;
  }
  if (pk_len == 33) {
    if (pk_bytes[0] != 0x02 && pk_bytes[0] != 0x03) return 0;
  } else if (pk_len == 65) {
    if (pk_bytes[0] != 0x04) return 0;
  } else {
    return 0;
  }

  uint8_t sig_bytes[65];
  size_t sig_len = 0;
  if (!decode_hex(sig_hex, sig_hex_len, sig_bytes, sizeof(sig_bytes), &sig_len)) {
    return 0;
  }
  if (sig_len == 65) {
    uint8_t v = sig_bytes[64];
    if (v != 0 && v != 1 && v != 27 && v != 28) return 0;
  } else if (sig_len != 64) {
    return 0;
  }

  const secp256k1_context *ctx = secp256k1_context_static;

  secp256k1_pubkey pubkey;
  if (!secp256k1_ec_pubkey_parse(ctx, &pubkey, pk_bytes, pk_len)) {
    return 0;
  }

  secp256k1_ecdsa_signature sig;
  if (!secp256k1_ecdsa_signature_parse_compact(ctx, &sig, sig_bytes)) {
    return 0;
  }

  /* Normalize high-S signatures to low-S so Android BouncyCastle & standard ECDSA both pass cleanly */
  secp256k1_ecdsa_signature norm_sig;
  secp256k1_ecdsa_signature_normalize(ctx, &norm_sig, &sig);

  return secp256k1_ecdsa_verify(ctx, &norm_sig, digest32, &pubkey) == 1 ? 1 : 0;
}

/* =========================================================================
 * Lua 5.3 Bindings
 * ========================================================================= */
_Static_assert(sizeof(lua_Integer) == 8, "64-bit lua_Integer required");

static int l_sha256(lua_State *L) {
  if (lua_type(L, 1) != LUA_TSTRING) {
    return luaL_argerror(L, 1, "string expected");
  }
  size_t len = 0;
  const char *msg = lua_tolstring(L, 1, &len);
  uint8_t digest[32];
  char hex[65];
  connect_sha256_bytes((const uint8_t *)msg, len, digest);
  encode_hex_lower(digest, 32, hex);
  lua_pushlstring(L, hex, 64);
  return 1;
}

static int l_verify_secp256k1_digest(lua_State *L) {
  if (lua_type(L, 1) != LUA_TSTRING || lua_type(L, 2) != LUA_TSTRING || lua_type(L, 3) != LUA_TSTRING) {
    lua_pushboolean(L, 0);
    return 1;
  }
  size_t pk_len = 0, dig_len = 0, sig_len = 0;
  const char *pk_hex  = lua_tolstring(L, 1, &pk_len);
  const char *dig_hex = lua_tolstring(L, 2, &dig_len);
  const char *sig_hex = lua_tolstring(L, 3, &sig_len);

  uint8_t digest[32];
  size_t decoded_dig_len = 0;
  if (!decode_hex(dig_hex, dig_len, digest, sizeof(digest), &decoded_dig_len) || decoded_dig_len != 32) {
    lua_pushboolean(L, 0);
    return 1;
  }

  int ok = verify_secp256k1_raw(pk_hex, pk_len, digest, sig_hex, sig_len);
  lua_pushboolean(L, ok);
  return 1;
}

static int l_verify_secp256k1(lua_State *L) {
  if (lua_type(L, 1) != LUA_TSTRING || lua_type(L, 2) != LUA_TSTRING || lua_type(L, 3) != LUA_TSTRING) {
    lua_pushboolean(L, 0);
    return 1;
  }
  size_t pk_len = 0, msg_len = 0, sig_len = 0;
  const char *pk_hex  = lua_tolstring(L, 1, &pk_len);
  const char *msg     = lua_tolstring(L, 2, &msg_len);
  const char *sig_hex = lua_tolstring(L, 3, &sig_len);

  uint8_t digest[32];
  connect_sha256_bytes((const uint8_t *)msg, msg_len, digest);

  int ok = verify_secp256k1_raw(pk_hex, pk_len, digest, sig_hex, sig_len);
  lua_pushboolean(L, ok);
  return 1;
}

static int parse_int64_arg(lua_State *L, int idx, int64_t *out) {
  if (lua_isinteger(L, idx)) {
    *out = (int64_t)lua_tointeger(L, idx);
    return 1;
  }
  if (lua_type(L, idx) == LUA_TNUMBER) {
    double d = (double)lua_tonumber(L, idx);
    if (!isfinite(d) || d < 0.0 || d > 9.0e15) return 0;
    *out = (int64_t)floor(d);
    return 1;
  }
  return 0;
}

/*
 * check_time_window(ts_a, ts_b, max_drift_ms) -> (ok_bool, agreed_ts_int)
 * Deterministic 64-bit integer drift check: both timestamps must lie in
 * [2024-01-01T00:00:00Z, 2100-01-01T00:00:00Z] and |ts_a - ts_b| <= max_drift_ms.
 */
static int l_check_time_window(lua_State *L) {
  int64_t ts_a = 0, ts_b = 0, max_drift = 2000;
  if (!parse_int64_arg(L, 1, &ts_a) || !parse_int64_arg(L, 2, &ts_b)) {
    lua_pushboolean(L, 0);
    lua_pushinteger(L, 0);
    return 2;
  }
  if (lua_gettop(L) >= 3 && !lua_isnil(L, 3)) {
    if (!parse_int64_arg(L, 3, &max_drift) || max_drift < 0) {
      lua_pushboolean(L, 0);
      lua_pushinteger(L, 0);
      return 2;
    }
  }

  /* Valid epoch-ms range: [2024-01-01, 2100-01-01] */
  const int64_t MIN_VALID_EPOCH_MS = 1704067200000LL;
  const int64_t MAX_VALID_EPOCH_MS = 4102444800000LL;
  if (ts_a < MIN_VALID_EPOCH_MS || ts_b < MIN_VALID_EPOCH_MS ||
      ts_a > MAX_VALID_EPOCH_MS || ts_b > MAX_VALID_EPOCH_MS) {
    lua_pushboolean(L, 0);
    lua_pushinteger(L, 0);
    return 2;
  }

  int64_t delta = (ts_a >= ts_b) ? (ts_a - ts_b) : (ts_b - ts_a);
  int64_t agreed = (ts_a <= ts_b) ? ts_a : ts_b;
  if (delta > max_drift) {
    lua_pushboolean(L, 0);
    lua_pushinteger(L, (lua_Integer)agreed);
    return 2;
  }

  lua_pushboolean(L, 1);
  lua_pushinteger(L, (lua_Integer)agreed);
  return 2;
}

static int l_version(lua_State *L) {
  lua_pushliteral(L, "ConnectAO v3.5");
  return 1;
}

static const luaL_Reg connect_crypto_funcs[] = {
  { "sha256",                  l_sha256 },
  { "verify_secp256k1_digest", l_verify_secp256k1_digest },
  { "verify_secp256k1",        l_verify_secp256k1 },
  { "check_time_window",       l_check_time_window },
  { "version",                 l_version },
  { NULL, NULL }
};

int luaopen_connect_crypto(lua_State *L) {
  luaL_newlib(L, connect_crypto_funcs);
  return 1;
}
