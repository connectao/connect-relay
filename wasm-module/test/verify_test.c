/*
 * verify_test.c — Exhaustive native C + Lua unit tests for connect_crypto.c + bitcoin-core/secp256k1
 * Runs inside GitHub Actions CI before building the WASM64 AOS binary.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>

#include "lua.h"
#include "lualib.h"
#include "lauxlib.h"
#include "secp256k1.h"

extern int luaopen_connect_crypto(lua_State *L);

#define CHECK(cond) do { \
  if (!(cond)) { \
    fprintf(stderr, "CHECK FAILED at %s:%d: %s\n", __FILE__, __LINE__, #cond); \
    exit(1); \
  } \
} while (0)

static void to_hex(const uint8_t *in, size_t n, char *out) {
  static const char H[] = "0123456789abcdef";
  for (size_t i = 0; i < n; i++) {
    out[i * 2] = H[in[i] >> 4];
    out[i * 2 + 1] = H[in[i] & 0x0f];
  }
  out[n * 2] = '\0';
}

/* Compute high-S = secp256k1_n - low_S (big-endian 32 bytes) to verify low-S normalization */
static void negate_s_mod_n(const uint8_t s_in[32], uint8_t s_out[32]) {
  static const uint8_t N[32] = {
    0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,
    0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFE,
    0xBA,0xAE,0xDC,0xE6,0xAF,0x48,0xA0,0x3B,
    0xBF,0xD2,0x5E,0x8C,0xD0,0x36,0x41,0x41
  };
  int borrow = 0;
  for (int i = 31; i >= 0; i--) {
    int diff = (int)N[i] - (int)s_in[i] - borrow;
    if (diff < 0) {
      diff += 256;
      borrow = 1;
    } else {
      borrow = 0;
    }
    s_out[i] = (uint8_t)diff;
  }
}

int main(void) {
  lua_State *L = luaL_newstate();
  CHECK(L != NULL);
  luaL_openlibs(L);
  luaL_requiref(L, "connect_crypto", luaopen_connect_crypto, 1);
  lua_pop(L, 1);

  /* 1. Verify FIPS 180-4 SHA-256 test vectors (0, 3, 55, 56, 63, 64 byte padding boundaries) */
  int rc1 = luaL_dostring(L,
    "local cc = require('connect_crypto')\n"
    "assert(cc.version() == 'ConnectAO v3.5')\n"
    "assert(cc.sha256('') == 'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855')\n"
    "assert(cc.sha256('abc') == 'ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad')\n"
    "assert(cc.sha256(string.rep('a', 55)) == '9f4390f8d30c2dd92ec9f095b65e2b9ae9b0a925a5258e241c9f1e910f734318')\n"
    "assert(cc.sha256('abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq') == '248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1')\n"
    "assert(cc.sha256(string.rep('a', 63)) == '78844c549257825a2705158c3737126e15e1c2b2f59326829524089e3c6b273c')\n"
    "assert(cc.sha256(string.rep('a', 64)) == 'ffe054fe7ae0cb6dc65c3af9b61d5209f439851db43d0ba5997337df154668eb')\n"
  );
  if (rc1 != LUA_OK) {
    fprintf(stderr, "SHA-256 Lua test error: %s\n", lua_tostring(L, -1));
    return 1;
  }

  /* 2. Generate deterministic test keypair + real PoE signature via secp256k1 */
  secp256k1_context *ctx = secp256k1_context_create(SECP256K1_CONTEXT_SIGN | SECP256K1_CONTEXT_VERIFY);
  CHECK(ctx != NULL);
  uint8_t seckey[32];
  for (int i = 0; i < 32; i++) seckey[i] = (uint8_t)(i + 1);

  secp256k1_pubkey pubkey;
  CHECK(secp256k1_ec_pubkey_create(ctx, &pubkey, seckey) == 1);

  uint8_t pk_comp[33], pk_uncomp[65], pk_hybrid[65];
  size_t comp_len = 33, uncomp_len = 65;
  CHECK(secp256k1_ec_pubkey_serialize(ctx, pk_comp, &comp_len, &pubkey, SECP256K1_EC_COMPRESSED) == 1);
  CHECK(secp256k1_ec_pubkey_serialize(ctx, pk_uncomp, &uncomp_len, &pubkey, SECP256K1_EC_UNCOMPRESSED) == 1);
  memcpy(pk_hybrid, pk_uncomp, 65);
  pk_hybrid[0] = (pk_uncomp[64] & 1) ? 0x07 : 0x06;

  char pk_comp_hex[67], pk_uncomp_hex[131], pk_hybrid_hex[131];
  to_hex(pk_comp, 33, pk_comp_hex);
  to_hex(pk_uncomp, 65, pk_uncomp_hex);
  to_hex(pk_hybrid, 65, pk_hybrid_hex);

  const char *poe_msg = "023a82b23c6c31175dc2268942a9dc010898c26f249f580b13cefd05dc6e767f26:02cb66aaed9a67a3916e424380bb8b576a1c604d42d4f5db0530bc485042b2ae9a:1797081722459";

  lua_getglobal(L, "require");
  lua_pushstring(L, "connect_crypto");
  lua_call(L, 1, 1);
  lua_getfield(L, -1, "sha256");
  lua_pushstring(L, poe_msg);
  lua_call(L, 1, 1);
  const char *dig_hex = lua_tostring(L, -1);
  CHECK(dig_hex != NULL && strlen(dig_hex) == 64);
  char dig_hex_copy[65];
  memcpy(dig_hex_copy, dig_hex, 65);
  uint8_t digest[32];
  for (int i = 0; i < 32; i++) {
    unsigned int b = 0;
    CHECK(sscanf(dig_hex_copy + i * 2, "%2x", &b) == 1);
    digest[i] = (uint8_t)b;
  }
  lua_pop(L, 2);

  secp256k1_ecdsa_signature sig;
  CHECK(secp256k1_ecdsa_sign(ctx, &sig, digest, seckey, NULL, NULL) == 1);
  uint8_t sig64[64], sig64_highs[64];
  CHECK(secp256k1_ecdsa_signature_serialize_compact(ctx, sig64, &sig) == 1);
  memcpy(sig64_highs, sig64, 32);
  negate_s_mod_n(sig64 + 32, sig64_highs + 32);

  char sig64_hex[129], sig65_hex[131], sig65_badv_hex[131], highs_hex[129], bad_sig_hex[129];
  to_hex(sig64, 64, sig64_hex);
  to_hex(sig64_highs, 64, highs_hex);
  memcpy(sig65_hex, sig64_hex, 128);
  sig65_hex[128] = '1'; sig65_hex[129] = 'b'; sig65_hex[130] = '\0'; /* v = 27 */
  memcpy(sig65_badv_hex, sig64_hex, 128);
  sig65_badv_hex[128] = '9'; sig65_badv_hex[129] = '9'; sig65_badv_hex[130] = '\0'; /* invalid v */
  memcpy(bad_sig_hex, sig64_hex, 129);
  bad_sig_hex[0] = (bad_sig_hex[0] == 'a') ? 'b' : 'a';

  lua_pushstring(L, pk_comp_hex);    lua_setglobal(L, "PK_COMP");
  lua_pushstring(L, pk_uncomp_hex);  lua_setglobal(L, "PK_UNCOMP");
  lua_pushstring(L, pk_hybrid_hex);  lua_setglobal(L, "PK_HYBRID");
  lua_pushstring(L, poe_msg);        lua_setglobal(L, "POE_MSG");
  lua_pushstring(L, dig_hex_copy);   lua_setglobal(L, "POE_DIG");
  lua_pushstring(L, sig64_hex);      lua_setglobal(L, "SIG64");
  lua_pushstring(L, sig65_hex);      lua_setglobal(L, "SIG65");
  lua_pushstring(L, sig65_badv_hex); lua_setglobal(L, "SIG65_BADV");
  lua_pushstring(L, highs_hex);      lua_setglobal(L, "SIG64_HIGHS");
  lua_pushstring(L, bad_sig_hex);    lua_setglobal(L, "BAD_SIG");

  int rc2 = luaL_dostring(L,
    "local cc = require('connect_crypto')\n"
    "-- Valid compressed, uncompressed, 64B, 65B, high-S, and pre-hashed digest\n"
    "assert(cc.verify_secp256k1(PK_COMP, POE_MSG, SIG64) == true)\n"
    "assert(cc.verify_secp256k1(PK_COMP, POE_MSG, SIG65) == true)\n"
    "assert(cc.verify_secp256k1(PK_UNCOMP, POE_MSG, SIG65) == true)\n"
    "assert(cc.verify_secp256k1(PK_COMP, POE_MSG, SIG64_HIGHS) == true)\n"
    "assert(cc.verify_secp256k1('0x' .. PK_COMP, POE_MSG, '0x' .. SIG65) == true)\n"
    "assert(cc.verify_secp256k1_digest(PK_COMP, POE_DIG, SIG64) == true)\n"
    "assert(cc.verify_secp256k1_digest(PK_COMP, POE_DIG, SIG64_HIGHS) == true)\n"
    "-- Hybrid pubkey, invalid recovery byte v, tampered msg/sig/digest, non-strings MUST fail\n"
    "assert(cc.verify_secp256k1(PK_HYBRID, POE_MSG, SIG64) == false)\n"
    "assert(cc.verify_secp256k1(PK_COMP, POE_MSG, SIG65_BADV) == false)\n"
    "assert(cc.verify_secp256k1(PK_COMP, POE_MSG .. 'x', SIG65) == false)\n"
    "assert(cc.verify_secp256k1(PK_COMP, POE_MSG, BAD_SIG) == false)\n"
    "assert(cc.verify_secp256k1_digest(PK_COMP, string.rep('0', 64), SIG64) == false)\n"
    "assert(cc.verify_secp256k1('020000000000000000000000000000000000000000000000000000000000000001', POE_MSG, SIG65) == false)\n"
    "assert(cc.verify_secp256k1('zz' .. PK_COMP:sub(3), POE_MSG, SIG64) == false)\n"
    "assert(cc.verify_secp256k1(12345, POE_MSG, SIG64) == false)\n"
    "-- Time window checks (+-2000ms exact integer, reversed order, upper/lower bounds, NaN/Inf)\n"
    "local ok1, ag1 = cc.check_time_window(1797081722459, 1797081724459, 2000)\n"
    "assert(ok1 == true and ag1 == 1797081722459)\n"
    "local ok1r, ag1r = cc.check_time_window(1797081724459, 1797081722459, 2000)\n"
    "assert(ok1r == true and ag1r == 1797081722459)\n"
    "local ok2, ag2 = cc.check_time_window(1797081722459, 1797081724460, 2000)\n"
    "assert(ok2 == false and ag2 == 1797081722459)\n"
    "local ok3, _ = cc.check_time_window(1000, 1000, 2000)\n"
    "assert(ok3 == false)\n"
    "local ok4, _ = cc.check_time_window(4102444800001, 4102444800001, 2000)\n"
    "assert(ok4 == false)\n"
    "local ok5, _ = cc.check_time_window(1797081722459, 1797081722459, -1)\n"
    "assert(ok5 == false)\n"
    "local ok6, _ = cc.check_time_window(0/0, 1797081722459, 2000)\n"
    "assert(ok6 == false)\n"
    "local ok7, _ = cc.check_time_window(math.huge, 1797081722459, 2000)\n"
    "assert(ok7 == false)\n"
  );
  if (rc2 != LUA_OK) {
    fprintf(stderr, "Secp256k1/Time Lua test error: %s\n", lua_tostring(L, -1));
    return 1;
  }

  secp256k1_context_destroy(ctx);
  lua_close(L);
  printf("ALL connect_crypto C + Lua tests PASSED!\n");
  return 0;
}
