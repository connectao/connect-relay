/*
 * verify_test.c — Native C unit test for connect_crypto.c + bitcoin-core/secp256k1
 * Runs inside GitHub Actions CI before building the WASM64 AOS binary.
 */
#include <assert.h>
#include <stdio.h>
#include <string.h>
#include <stdint.h>

#include "lua.h"
#include "lualib.h"
#include "lauxlib.h"
#include "secp256k1.h"

extern int luaopen_connect_crypto(lua_State *L);

static void to_hex(const uint8_t *in, size_t n, char *out) {
  static const char H[] = "0123456789abcdef";
  for (size_t i = 0; i < n; i++) {
    out[i * 2] = H[in[i] >> 4];
    out[i * 2 + 1] = H[in[i] & 0x0f];
  }
  out[n * 2] = '\0';
}

int main(void) {
  lua_State *L = luaL_newstate();
  luaL_openlibs(L);
  luaL_requiref(L, "connect_crypto", luaopen_connect_crypto, 1);
  lua_pop(L, 1);

  /* 1. Verify FIPS 180-4 SHA-256 test vector ("abc") */
  assert(luaL_dostring(L,
    "local cc = require('connect_crypto')\n"
    "assert(cc.version() == 'ConnectAO v3.5')\n"
    "assert(cc.sha256('abc') == 'ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad')\n"
    "assert(cc.sha256('') == 'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855')\n"
  ) == LUA_OK);

  /* 2. Generate deterministic test keypair + real PoE signature via secp256k1 */
  secp256k1_context *ctx = secp256k1_context_create(SECP256K1_CONTEXT_SIGN | SECP256K1_CONTEXT_VERIFY);
  uint8_t seckey[32];
  for (int i = 0; i < 32; i++) seckey[i] = (uint8_t)(i + 1);

  secp256k1_pubkey pubkey;
  assert(secp256k1_ec_pubkey_create(ctx, &pubkey, seckey) == 1);

  uint8_t pk_comp[33], pk_uncomp[65];
  size_t comp_len = 33, uncomp_len = 65;
  assert(secp256k1_ec_pubkey_serialize(ctx, pk_comp, &comp_len, &pubkey, SECP256K1_EC_COMPRESSED) == 1);
  assert(secp256k1_ec_pubkey_serialize(ctx, pk_uncomp, &uncomp_len, &pubkey, SECP256K1_EC_UNCOMPRESSED) == 1);

  char pk_comp_hex[67], pk_uncomp_hex[131];
  to_hex(pk_comp, 33, pk_comp_hex);
  to_hex(pk_uncomp, 65, pk_uncomp_hex);

  const char *poe_msg = "023a82b23c6c31175dc2268942a9dc010898c26f249f580b13cefd05dc6e767f26:02cb66aaed9a67a3916e424380bb8b576a1c604d42d4f5db0530bc485042b2ae9a:1797081722459";

  /* Compute SHA-256 via our Lua module */
  lua_getglobal(L, "require");
  lua_pushstring(L, "connect_crypto");
  lua_call(L, 1, 1);
  lua_getfield(L, -1, "sha256");
  lua_pushstring(L, poe_msg);
  lua_call(L, 1, 1);
  const char *dig_hex = lua_tostring(L, -1);
  uint8_t digest[32];
  for (int i = 0; i < 32; i++) {
    unsigned int b = 0;
    sscanf(dig_hex + i * 2, "%2x", &b);
    digest[i] = (uint8_t)b;
  }
  lua_pop(L, 2);

  secp256k1_ecdsa_signature sig;
  assert(secp256k1_ecdsa_sign(ctx, &sig, digest, seckey, NULL, NULL) == 1);
  uint8_t sig64[64];
  assert(secp256k1_ecdsa_signature_serialize_compact(ctx, sig64, &sig) == 1);

  char sig64_hex[129], sig65_hex[131], bad_sig_hex[129];
  to_hex(sig64, 64, sig64_hex);
  memcpy(sig65_hex, sig64_hex, 128);
  sig65_hex[128] = '1'; sig65_hex[129] = 'b'; sig65_hex[130] = '\0';
  memcpy(bad_sig_hex, sig64_hex, 129);
  bad_sig_hex[0] = (bad_sig_hex[0] == 'a') ? 'b' : 'a';

  /* Push test strings into Lua globals and verify every case */
  lua_pushstring(L, pk_comp_hex);   lua_setglobal(L, "PK_COMP");
  lua_pushstring(L, pk_uncomp_hex); lua_setglobal(L, "PK_UNCOMP");
  lua_pushstring(L, poe_msg);       lua_setglobal(L, "POE_MSG");
  lua_pushstring(L, sig64_hex);     lua_setglobal(L, "SIG64");
  lua_pushstring(L, sig65_hex);     lua_setglobal(L, "SIG65");
  lua_pushstring(L, bad_sig_hex);   lua_setglobal(L, "BAD_SIG");

  assert(luaL_dostring(L,
    "local cc = require('connect_crypto')\n"
    "-- Valid compressed + 64B and 65B signatures\n"
    "assert(cc.verify_secp256k1(PK_COMP, POE_MSG, SIG64) == true)\n"
    "assert(cc.verify_secp256k1(PK_COMP, POE_MSG, SIG65) == true)\n"
    "assert(cc.verify_secp256k1(PK_UNCOMP, POE_MSG, SIG65) == true)\n"
    "assert(cc.verify_secp256k1('0x' .. PK_COMP, POE_MSG, '0x' .. SIG65) == true)\n"
    "-- Tampered message or tampered signature MUST fail\n"
    "assert(cc.verify_secp256k1(PK_COMP, POE_MSG .. 'x', SIG65) == false)\n"
    "assert(cc.verify_secp256k1(PK_COMP, POE_MSG, BAD_SIG) == false)\n"
    "assert(cc.verify_secp256k1('020000000000000000000000000000000000000000000000000000000000000001', POE_MSG, SIG65) == false)\n"
    "-- Time window checks (+-2000ms exact integer)\n"
    "local ok1, agreed1 = cc.check_time_window(1797081722459, 1797081724459, 2000)\n"
    "assert(ok1 == true and agreed1 == 1797081722459)\n"
    "local ok2, agreed2 = cc.check_time_window(1797081722459, 1797081724460, 2000)\n"
    "assert(ok2 == false and agreed2 == 1797081722459)\n"
    "local ok3, _ = cc.check_time_window(1000, 1000, 2000)\n"
    "assert(ok3 == false)\n"
  ) == LUA_OK);

  secp256k1_context_destroy(ctx);
  lua_close(L);
  printf("ALL connect_crypto C + Lua tests PASSED!\n");
  return 0;
}
