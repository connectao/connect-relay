-- poe_process.lua — Connect PoE Verification & Decentralized Relay Registry Process on AO Computer (v3.3)
-- Copyright (c) 2026 Bojan Mijajlovic. All rights reserved.

local okJson, json = pcall(require, "json")
if not okJson or type(json) ~= "table" then
  json = require(".json")
end
local okCrypto, crypto = pcall(require, ".crypto")

-- =========================================================================
-- PERSISTENT STATE AUTOMATICALLY STORED ON ARWEAVE L1
-- =========================================================================
PendingEncounters   = PendingEncounters   or {} -- matchKey -> { myPublicKey, peerPublicKey, myName, peerName, timestamp, signature, pfpHash, createdAt }
VerifiedEncounters  = VerifiedEncounters  or {} -- matchKey -> { encounter record }
UserPendingList     = UserPendingList     or {} -- pubKey -> list of matchKeys (for FIFO tracking)
UserEncounterIndex  = UserEncounterIndex  or {} -- pubKey -> list of matchKeys (for O(1) GetEncounters)
RelayNodes          = RelayNodes          or {} -- nodeId -> { nodeId, ownerArAddress, ownerPk, wsUrl, region, bannerTitle, bannerImageUrl, bannerClickUrl, paymentTxId, active, updatedAt }
UserRelay           = UserRelay           or {} -- cleanPubKey -> { primaryNodeId, backupNodeId, customUrl, updatedAt, lastManualSwitchAt, lastFailoverAt }
SpentPaymentTxs     = SpentPaymentTxs     or {} -- paymentTxId -> nodeId (replay guard)
-- Transitional legacy mailbox tables (removed once Relay cutover completes)
UserMailbox         = UserMailbox         or {} -- recipientPubKey -> list of encrypted chat messages
LastAckTimestamp    = LastAckTimestamp    or {} -- pubKey -> monotonic authTimestamp anti-replay guard
MessageCounter      = MessageCounter      or 0  -- Monotonic message ID counter
EncounterCount      = EncounterCount      or 0  -- Monotonic verified encounter counter

local MAX_PENDING_PER_USER = 500
local PENDING_TTL_MS = 48 * 3600 * 1000 -- 48 hours TTL in ms
local RELAY_SWITCH_COOLDOWN_MS = 24 * 3600 * 1000 -- 1 day (24h) cooldown on manual SetMyRelay
local RELAY_FAILOVER_COOLDOWN_MS = 1 * 3600 * 1000 -- 1 hour anti-spam floor on automatic failover SetMyRelay
local OWNER_LEDGER_VAULT = "D-91oPt3Yt2Ife8s_vzOF39_sQSg2t8QQRzDPfnG6Ao" -- Protocol Fee Treasury Vault (Arweave L1)
local REGISTRAR_ADDRESS = "OBauVw_GmWgQV83sbWR2zOHThASCdYaEG6i5UpUZfT0" -- Scoped payment verifier (RegisterRelayNode only, no Eval)
local MIN_NODE_FEE_WINSTON = 1000000000000 -- 1 AR (10^12 winston on Arweave L1)

local function getMsgAction(msg)
  if not msg then return nil end
  if type(msg.Tags) == "table" and (msg.Tags.Action or msg.Tags.action) then
    return msg.Tags.Action or msg.Tags.action
  end
  if msg.Action or msg.action then
    return msg.Action or msg.action
  end
  if type(msg.body) == "table" and (msg.body.action or msg.body.Action) then
    return msg.body.action or msg.body.Action
  end
  return nil
end

local function matchAction(expected)
  return function(msg)
    return getMsgAction(msg) == expected
  end
end

local function getMsgFrom(msg)
  if not msg then return "" end
  if type(msg.From) == "string" and msg.From ~= "" then return msg.From end
  if type(msg.from) == "string" and msg.from ~= "" then return msg.from end
  local b = type(msg.body) == "table" and msg.body or msg
  if type(b["from-process"]) == "string" and b["from-process"] ~= "" then
    return b["from-process"]
  end
  if type(b.commitments) == "table" then
    for _, c in pairs(b.commitments) do
      if type(c) == "table" and type(c.committer) == "string" and c.committer ~= "" then
        return c.committer
      end
    end
  end
  return ""
end

local function parseMsgData(msg)
  local raw = msg and (msg.Data or msg.data or (type(msg.body) == "table" and (msg.body.data or msg.body.Data)))
  if type(raw) == "table" then
    return true, raw
  end
  if type(raw) == "string" and #raw > 0 then
    local ok, decoded = pcall(json.decode, raw)
    if ok and type(decoded) == "table" then
      return true, decoded
    end
  end
  return false, nil
end

local function toInt(v)
  local n = tonumber(v)
  if not n then return nil end
  return math.floor(n)
end

local function intStr(v)
  if type(v) == "string" and v:match("^%-?%d+$") then
    return v
  end
  local n = tonumber(v)
  if not n then return tostring(v or "") end
  return string.format("%d", math.floor(n))
end

local function getMsgTimestampMs(msg)
  local raw = tonumber(msg and (msg.Timestamp or msg.timestamp or msg["block-timestamp"]))
    or tonumber(msg and type(msg.Tags) == "table" and (msg.Tags.Timestamp or msg.Tags.timestamp))
    or tonumber(msg and type(msg.body) == "table" and (msg.body.timestamp or msg.body.Timestamp))
    or 0
  if raw > 0 and raw < 100000000000 then
    return math.floor(raw * 1000)
  end
  return math.floor(raw)
end

local function replyTarget(msg)
  local f = tostring(getMsgFrom(msg) or "")
  if #f == 43 and f:match("^[A-Za-z0-9_%-]+$") then
    return f
  end
  if type(Owner) == "string" and #Owner == 43 then
    return Owner
  end
  return "0000000000000000000000000000000000000000000"
end

local function aoSend(outMsg)
  outMsg.Target = nil
  outMsg.target = nil
  if outMsg.Data ~= nil then
    if outMsg.data == nil then outMsg.data = outMsg.Data end
    outMsg.Data = nil
  end
  if outMsg.Action ~= nil then
    if outMsg.action == nil then outMsg.action = outMsg.Action end
    outMsg.Action = nil
  end
  return ao.send(outMsg)
end

local function getTagValue(msg, key)
  if not msg then return nil end
  if type(msg.Tags) == "table" and msg.Tags[key] ~= nil then return msg.Tags[key] end
  if msg[key] ~= nil then return msg[key] end
  if type(msg.body) == "table" and msg.body[key] ~= nil then return msg.body[key] end
  local lower = string.lower(key)
  if type(msg.Tags) == "table" and msg.Tags[lower] ~= nil then return msg.Tags[lower] end
  if msg[lower] ~= nil then return msg[lower] end
  if type(msg.body) == "table" and msg.body[lower] ~= nil then return msg.body[lower] end
  return nil
end

local function isMessageSignedBy(msg, targetAddr, allowSelfProcess)
  if type(targetAddr) ~= "string" or targetAddr == "" then
    return false
  end
  local sender = getMsgFrom(msg)
  if sender == targetAddr or (allowSelfProcess and sender == (ao and ao.id)) then
    return true
  end
  local commits = (type(msg.body) == "table" and type(msg.body.commitments) == "table") and msg.body.commitments or msg.commitments
  if type(commits) == "table" then
    for _, c in pairs(commits) do
      if type(c) == "table" and c.committer == targetAddr then
        return true
      end
    end
  end
  return false
end

local function isProcessOwner(msg)
  local authorizedOwner = (type(Owner) == "string" and Owner ~= "") and Owner
    or (ao and ao.env and ao.env.Process and (ao.env.Process.Owner or ao.env.Process["process-owner"]))
  return isMessageSignedBy(msg, authorizedOwner, true)
end

local function isAuthorizedRegistrar(msg)
  return isMessageSignedBy(msg, REGISTRAR_ADDRESS, false)
end

-- =========================================================================
-- SECURITY GUARD 0: BLOCK UNAUTHORIZED EVAL (RCE PREVENTION)
-- Only the process Owner wallet (or ao.id self-call) may execute Action=Eval.
-- =========================================================================
pcall(function() Handlers.remove("GuardUnauthorizedEval") end)
Handlers.prepend("GuardUnauthorizedEval",
  function(msg)
    local action = getMsgAction(msg)
    if action ~= "Eval" then
      return false
    end
    if isProcessOwner(msg) then
      return false -- Allow legitimate admin Owner through to built-in _eval
    end
    return true -- Match and intercept unauthorized Eval!
  end,
  function(msg)
    aoSend({
      Target = replyTarget(msg),
      Data   = json.encode({ status = "ERROR", message = "Unauthorized Eval blocked by Connect v3.3 security guard." })
    })
  end
)

-- =========================================================================
-- PURE-LUA SHA-256 & SECP256K1 ECDSA VERIFICATION ENGINE
-- Zero external C dependencies; portable across all AOS Lua 5.3 WASM builds.
-- =========================================================================

local SHA256_K = {
  0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
  0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
  0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
  0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
  0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
  0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
  0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
  0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2
}

local function pureSha256Hex(msg)
  local H0, H1, H2, H3 = 0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a
  local H4, H5, H6, H7 = 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19

  local len = #msg
  local bitLen = len * 8
  local padZeroes = (56 - ((len + 1) % 64)) % 64
  local lenBytes = string.char(
    (bitLen >> 56) & 0xFF, (bitLen >> 48) & 0xFF, (bitLen >> 40) & 0xFF, (bitLen >> 32) & 0xFF,
    (bitLen >> 24) & 0xFF, (bitLen >> 16) & 0xFF, (bitLen >> 8) & 0xFF, bitLen & 0xFF
  )
  local padded = msg .. string.char(0x80) .. string.rep("\0", padZeroes) .. lenBytes

  local w = {}
  for chunk = 1, #padded, 64 do
    for i = 0, 15 do
      local pos = chunk + i * 4
      local b1, b2, b3, b4 = string.byte(padded, pos, pos + 3)
      w[i] = ((b1 << 24) | (b2 << 16) | (b3 << 8) | b4) & 0xFFFFFFFF
    end
    for i = 16, 63 do
      local w15 = w[i - 15]
      local s0 = ((w15 >> 7) | ((w15 << 25) & 0xFFFFFFFF))
               ~ ((w15 >> 18) | ((w15 << 14) & 0xFFFFFFFF))
               ~ (w15 >> 3)
      local w2 = w[i - 2]
      local s1 = ((w2 >> 17) | ((w2 << 15) & 0xFFFFFFFF))
               ~ ((w2 >> 19) | ((w2 << 13) & 0xFFFFFFFF))
               ~ (w2 >> 10)
      w[i] = (w[i - 16] + s0 + w[i - 7] + s1) & 0xFFFFFFFF
    end

    local a, b, c, d, e, f, g, h = H0, H1, H2, H3, H4, H5, H6, H7
    for i = 0, 63 do
      local S1 = ((e >> 6) | ((e << 26) & 0xFFFFFFFF))
               ~ ((e >> 11) | ((e << 21) & 0xFFFFFFFF))
               ~ ((e >> 25) | ((e << 7) & 0xFFFFFFFF))
      local ch = (e & f) ~ ((~e & 0xFFFFFFFF) & g)
      local temp1 = (h + S1 + ch + SHA256_K[i + 1] + w[i]) & 0xFFFFFFFF
      local S0 = ((a >> 2) | ((a << 30) & 0xFFFFFFFF))
               ~ ((a >> 13) | ((a << 19) & 0xFFFFFFFF))
               ~ ((a >> 22) | ((a << 10) & 0xFFFFFFFF))
      local maj = (a & b) ~ (a & c) ~ (b & c)
      local temp2 = (S0 + maj) & 0xFFFFFFFF

      h = g
      g = f
      f = e
      e = (d + temp1) & 0xFFFFFFFF
      d = c
      c = b
      b = a
      a = (temp1 + temp2) & 0xFFFFFFFF
    end

    H0 = (H0 + a) & 0xFFFFFFFF
    H1 = (H1 + b) & 0xFFFFFFFF
    H2 = (H2 + c) & 0xFFFFFFFF
    H3 = (H3 + d) & 0xFFFFFFFF
    H4 = (H4 + e) & 0xFFFFFFFF
    H5 = (H5 + f) & 0xFFFFFFFF
    H6 = (H6 + g) & 0xFFFFFFFF
    H7 = (H7 + h) & 0xFFFFFFFF
  end

  return string.format("%08x%08x%08x%08x%08x%08x%08x%08x", H0, H1, H2, H3, H4, H5, H6, H7)
end

local function sha256Hex(message)
  local ok, res = pcall(pureSha256Hex, message)
  if ok and type(res) == "string" and #res == 64 then
    return res
  end
  if okCrypto and crypto and crypto.digest then
    local okStream, streamMod = pcall(require, ".crypto.util.stream")
    if okStream and streamMod and crypto.digest.sha2_256 then
      local okH, h = pcall(function() return crypto.digest.sha2_256(streamMod.fromString(message)).asHex() end)
      if okH and type(h) == "string" and #h == 64 then return string.lower(h) end
    end
  end
  error("SHA-256 computation unavailable")
end

-- 16-limb (16-bit little-endian, 1-indexed) 256-bit Secp256k1 arithmetic
local function hexToLimbs(h)
  local pad = string.rep("0", math.max(0, 64 - #h)) .. h
  local res = {}
  for i = 1, 16 do
    local pos = 65 - i * 4
    res[i] = tonumber(pad:sub(pos, pos + 3), 16) or 0
  end
  return res
end

local P_L    = hexToLimbs("fffffffffffffffffffffffffffffffffffffffffffffffffffffffefffffc2f")
local N_L    = hexToLimbs("fffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141")
local NC_L   = hexToLimbs("000000000000000000000000000000014551231950b75fc4402da1732fc9bebf")
local GX_L   = hexToLimbs("79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798")
local GY_L   = hexToLimbs("483ada7726a3c4655da4fbfc0e1108a8fd17b448a68554199c47d08ffb10d4b8")
local SQRT_L = hexToLimbs("3fffffffffffffffffffffffffffffffffffffffffffffffffffffffbfffff0c")
local PM2_L  = hexToLimbs("fffffffffffffffffffffffffffffffffffffffffffffffffffffffefffffc2d")
local NM2_L  = hexToLimbs("fffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd036413f")
local ONE_L  = { 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0 }
local SEVEN_L= { 7, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0 }

local function cmp256(a, b)
  for i = 16, 1, -1 do
    if a[i] ~= b[i] then
      return (a[i] < b[i]) and -1 or 1
    end
  end
  return 0
end

local function isZero256(a)
  for i = 1, 16 do
    if a[i] ~= 0 then return false end
  end
  return true
end

local function subRaw256(a, b)
  local res = {}
  local borrow = 0
  for i = 1, 16 do
    local d = a[i] - b[i] - borrow
    if d < 0 then
      res[i] = d + 65536
      borrow = 1
    else
      res[i] = d
      borrow = 0
    end
  end
  return res, borrow
end

local function addMod(a, b, modL)
  local res = {}
  local carry = 0
  for i = 1, 16 do
    local s = a[i] + b[i] + carry
    res[i] = s & 0xFFFF
    carry = s >> 16
  end
  if carry > 0 or cmp256(res, modL) >= 0 then
    res = subRaw256(res, modL)
  end
  return res
end

local function subMod(a, b, modL)
  local res, borrow = subRaw256(a, b)
  if borrow > 0 then
    local carry = 0
    for i = 1, 16 do
      local s = res[i] + modL[i] + carry
      res[i] = s & 0xFFFF
      carry = s >> 16
    end
  end
  return res
end

local function mulModP(a, b)
  local c = { 0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0 }
  for i = 1, 16 do
    local ai = a[i]
    if ai ~= 0 then
      local base = i - 1
      for j = 1, 16 do
        local idx = base + j
        c[idx] = c[idx] + ai * b[j]
      end
    end
  end

  for _ = 1, 2 do
    local carry = 0
    for i = 1, 32 do
      local s = c[i] + carry
      c[i] = s & 0xFFFF
      carry = s >> 16
    end
    c[33] = c[33] + carry
    for i = 33, 17, -1 do
      local v = c[i]
      if v ~= 0 then
        c[i] = 0
        c[i - 16] = c[i - 16] + v * 977
        c[i - 14] = c[i - 14] + v
      end
    end
  end

  local res = {}
  local carry = 0
  for i = 1, 16 do
    local s = c[i] + carry
    res[i] = s & 0xFFFF
    carry = s >> 16
  end

  while carry > 0 do
    local s1 = res[1] + carry * 977
    res[1] = s1 & 0xFFFF
    local c2 = s1 >> 16
    local s2 = res[2] + c2
    res[2] = s2 & 0xFFFF
    c2 = (s2 >> 16) + carry
    for i = 3, 16 do
      if c2 == 0 then break end
      local si = res[i] + c2
      res[i] = si & 0xFFFF
      c2 = si >> 16
    end
    carry = c2
  end

  while cmp256(res, P_L) >= 0 do
    res = subRaw256(res, P_L)
  end
  return res
end

local function mulModN(a, b)
  local c = { 0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0 }
  for i = 1, 16 do
    local ai = a[i]
    if ai ~= 0 then
      local base = i - 1
      for j = 1, 16 do
        local idx = base + j
        c[idx] = c[idx] + ai * b[j]
      end
    end
  end

  for _ = 1, 3 do
    local carry = 0
    for i = 1, 33 do
      local s = c[i] + carry
      c[i] = s & 0xFFFF
      carry = s >> 16
    end
    c[34] = c[34] + carry
    for i = 34, 17, -1 do
      local v = c[i]
      if v ~= 0 then
        c[i] = 0
        local base = i - 17
        for k = 1, 9 do
          c[base + k] = c[base + k] + v * NC_L[k]
        end
      end
    end
  end

  local res = {}
  local carry = 0
  for i = 1, 16 do
    local s = c[i] + carry
    res[i] = s & 0xFFFF
    carry = s >> 16
  end

  while carry > 0 do
    local acc = 0
    for k = 1, 9 do
      local s = res[k] + carry * NC_L[k] + acc
      res[k] = s & 0xFFFF
      acc = s >> 16
    end
    for k = 10, 16 do
      if acc == 0 then break end
      local s = res[k] + acc
      res[k] = s & 0xFFFF
      acc = s >> 16
    end
    carry = acc
  end

  while cmp256(res, N_L) >= 0 do
    res = subRaw256(res, N_L)
  end
  return res
end

local function powMod(base, expL, mulFn)
  local res = { 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0 }
  for i = 16, 1, -1 do
    local w = expL[i]
    for bit = 15, 0, -1 do
      res = mulFn(res, res)
      if ((w >> bit) & 1) == 1 then
        res = mulFn(res, base)
      end
    end
  end
  return res
end

local function getBit256(a, bitIdx)
  local limb = (bitIdx >> 4) + 1
  local shift = bitIdx & 15
  return (a[limb] >> shift) & 1
end

local INF_PT = { ONE_L, ONE_L, ONE_L, true }

local function pointDouble(pt)
  if pt[4] or isZero256(pt[2]) then return INF_PT end
  local X1, Y1, Z1 = pt[1], pt[2], pt[3]
  local Y1sq = mulModP(Y1, Y1)
  local S = mulModP(X1, Y1sq)
  S = addMod(S, S, P_L)
  S = addMod(S, S, P_L)
  local X1sq = mulModP(X1, X1)
  local M = addMod(addMod(X1sq, X1sq, P_L), X1sq, P_L)
  local X3 = subMod(mulModP(M, M), addMod(S, S, P_L), P_L)
  local Y1_4 = mulModP(Y1sq, Y1sq)
  local Y1_4_2 = addMod(Y1_4, Y1_4, P_L)
  local Y1_4_4 = addMod(Y1_4_2, Y1_4_2, P_L)
  local Y1_4_8 = addMod(Y1_4_4, Y1_4_4, P_L)
  local Y3 = subMod(mulModP(M, subMod(S, X3, P_L)), Y1_4_8, P_L)
  local YZ = mulModP(Y1, Z1)
  local Z3 = addMod(YZ, YZ, P_L)
  return { X3, Y3, Z3, false }
end

local function pointAdd(p1, p2)
  if p1[4] then return p2 end
  if p2[4] then return p1 end
  local X1, Y1, Z1 = p1[1], p1[2], p1[3]
  local X2, Y2, Z2 = p2[1], p2[2], p2[3]
  local Z1sq = mulModP(Z1, Z1)
  local Z2sq = mulModP(Z2, Z2)
  local U1 = mulModP(X1, Z2sq)
  local U2 = mulModP(X2, Z1sq)
  local S1 = mulModP(Y1, mulModP(Z2, Z2sq))
  local S2 = mulModP(Y2, mulModP(Z1, Z1sq))
  if cmp256(U1, U2) == 0 then
    if cmp256(S1, S2) == 0 then
      return pointDouble(p1)
    else
      return INF_PT
    end
  end
  local H = subMod(U2, U1, P_L)
  local R = subMod(S2, S1, P_L)
  local H2 = mulModP(H, H)
  local H3 = mulModP(H, H2)
  local U1H2 = mulModP(U1, H2)
  local X3 = subMod(subMod(mulModP(R, R), H3, P_L), addMod(U1H2, U1H2, P_L), P_L)
  local Y3 = subMod(mulModP(R, subMod(U1H2, X3, P_L)), mulModP(S1, H3), P_L)
  local Z3 = mulModP(H, mulModP(Z1, Z2))
  return { X3, Y3, Z3, false }
end

local function cleanHexLua(s)
  if type(s) ~= "string" then return "" end
  local t = string.lower((s:gsub("^%s+", ""):gsub("%s+$", "")))
  if t:sub(1, 2) == "0x" then
    t = t:sub(3)
  end
  return t
end

local function isValidSignatureFormat(sig)
  local c = cleanHexLua(sig)
  return (#c == 128 or #c == 130) and c:match("^[0-9a-f]+$") ~= nil
end

local function decodeSecp256k1PublicKey(pubHex)
  local h = cleanHexLua(pubHex)
  if #h == 66 and (h:sub(1, 2) == "02" or h:sub(1, 2) == "03") and h:match("^[0-9a-f]+$") then
    local x = hexToLimbs(h:sub(3, 66))
    if cmp256(x, P_L) >= 0 then return nil end
    local rhs = addMod(mulModP(mulModP(x, x), x), SEVEN_L, P_L)
    local y = powMod(rhs, SQRT_L, mulModP)
    if cmp256(mulModP(y, y), rhs) ~= 0 then return nil end
    local wantOdd = (h:sub(1, 2) == "03") and 1 or 0
    if (y[1] & 1) ~= wantOdd then
      y = subMod(P_L, y, P_L)
    end
    return { x, y, ONE_L, false }
  elseif #h == 130 and h:sub(1, 2) == "04" and h:match("^[0-9a-f]+$") then
    local x = hexToLimbs(h:sub(3, 66))
    local y = hexToLimbs(h:sub(67, 130))
    if cmp256(x, P_L) >= 0 or cmp256(y, P_L) >= 0 then return nil end
    local rhs = addMod(mulModP(mulModP(x, x), x), SEVEN_L, P_L)
    if cmp256(mulModP(y, y), rhs) ~= 0 then return nil end
    return { x, y, ONE_L, false }
  end
  return nil
end

-- Genuine cryptographic Secp256k1 SHA256withECDSA verification
local function verifyPoESignature(expectedPublicKey, expectedMessage, signature)
  if not expectedPublicKey or not expectedMessage or not isValidSignatureFormat(signature) then
    return false
  end

  local ok, verified = pcall(function()
    local cleanSig = cleanHexLua(signature)
    local r = hexToLimbs(cleanSig:sub(1, 64))
    local s = hexToLimbs(cleanSig:sub(65, 128))
    if isZero256(r) or isZero256(s) or cmp256(r, N_L) >= 0 or cmp256(s, N_L) >= 0 then
      return false
    end

    local Q = decodeSecp256k1PublicKey(expectedPublicKey)
    if not Q then return false end

    local eHex = sha256Hex(expectedMessage)
    local e = hexToLimbs(eHex)
    if cmp256(e, N_L) >= 0 then
      e = subRaw256(e, N_L)
    end

    local w  = powMod(s, NM2_L, mulModN)
    local u1 = mulModN(e, w)
    local u2 = mulModN(r, w)

    local G  = { GX_L, GY_L, ONE_L, false }
    local GQ = pointAdd(G, Q)
    local acc = INF_PT

    for bit = 255, 0, -1 do
      acc = pointDouble(acc)
      local b1 = getBit256(u1, bit)
      local b2 = getBit256(u2, bit)
      if b1 == 1 and b2 == 1 then
        acc = pointAdd(acc, GQ)
      elseif b1 == 1 then
        acc = pointAdd(acc, G)
      elseif b2 == 1 then
        acc = pointAdd(acc, Q)
      end
    end

    if acc[4] or isZero256(acc[3]) then return false end
    local zInv  = powMod(acc[3], PM2_L, mulModP)
    local zInv2 = mulModP(zInv, zInv)
    local rx    = mulModP(acc[1], zInv2)
    if cmp256(rx, N_L) >= 0 then
      rx = subRaw256(rx, N_L)
    end
    return cmp256(rx, r) == 0
  end)

  return ok and verified == true
end

-- Verifies inner Secp256k1 caller authentication proof ("ConnectAuth:<Action>:<fields>:<authTimestamp>")
local function verifyCallerAuth(msg, actionName, expectedPubKey, authTimestamp, authSignature, fields)
  local cleanExpected = cleanHexLua(expectedPubKey)
  if cleanExpected == "" then return false end

  if authSignature and authSignature ~= "" and authTimestamp then
    local parts = { "ConnectAuth", actionName }
    for _, f in ipairs(fields or {}) do
      table.insert(parts, tostring(f))
    end
    table.insert(parts, intStr(authTimestamp))
    local authPayload = table.concat(parts, ":")
    return verifyPoESignature(cleanExpected, authPayload, authSignature)
  end

  -- Fallback only when transport msg.From directly matches caller public key (e.g. unit dry-run harness)
  return cleanHexLua(getMsgFrom(msg) or "") == cleanExpected
end

-- =========================================================================
-- PENDING BUFFER MANAGEMENT HELPERS
-- =========================================================================
local function removeUserPendingKey(pubKey, matchKey)
  local list = UserPendingList[pubKey]
  if not list then return end
  for i = #list, 1, -1 do
    if list[i] == matchKey then
      table.remove(list, i)
      break
    end
  end
end

local function cleanupPendingEncounter(matchKey)
  local pending = PendingEncounters[matchKey]
  if pending then
    removeUserPendingKey(pending.myPublicKey, matchKey)
    if pending.peerPublicKey and pending.peerPublicKey ~= "" then
      removeUserPendingKey(pending.peerPublicKey, matchKey)
    end
    PendingEncounters[matchKey] = nil
  end
end

local function setPendingEncounter(matchKey, myPk, peerPk, timestamp, signature, myName, peerName, pfpHash, msgTimestamp, sigVerified, senderAddr)
  UserPendingList[myPk] = UserPendingList[myPk] or {}
  local list = UserPendingList[myPk]

  local existingIndex = nil
  for i, key in ipairs(list) do
    if key == matchKey then
      existingIndex = i
      break
    end
  end

  if existingIndex then
    table.remove(list, existingIndex)
    table.insert(list, matchKey)
    PendingEncounters[matchKey] = {
      myPublicKey   = myPk,
      peerPublicKey = peerPk,
      timestamp     = timestamp,
      signature     = signature,
      myName        = myName,
      peerName      = peerName,
      pfpHash       = pfpHash,
      createdAt     = msgTimestamp,
      sigVerified   = sigVerified == true,
      senderAddress = senderAddr
    }
    return "Record refreshed and position updated"
  end

  if #list >= MAX_PENDING_PER_USER then
    local oldestMatchKey = table.remove(list, 1)
    if oldestMatchKey then
      cleanupPendingEncounter(oldestMatchKey)
    end
  end

  table.insert(list, matchKey)

  if peerPk and peerPk ~= "" and peerPk ~= myPk then
    UserPendingList[peerPk] = UserPendingList[peerPk] or {}
    local peerList = UserPendingList[peerPk]
    local alreadyInPeerList = false
    for _, key in ipairs(peerList) do
      if key == matchKey then
        alreadyInPeerList = true
        break
      end
    end
    if not alreadyInPeerList then
      table.insert(peerList, matchKey)
    end
  end

  PendingEncounters[matchKey] = {
    myPublicKey   = myPk,
    peerPublicKey = peerPk,
    timestamp     = timestamp,
    signature     = signature,
    myName        = myName,
    peerName      = peerName,
    pfpHash       = pfpHash,
    createdAt     = msgTimestamp,
    sigVerified   = sigVerified == true,
    senderAddress = senderAddr
  }
  return "First part recorded. Waiting for peer."
end

local function buildCanonicalPoeString(pkA, pkB, ts)
  local sorted = { cleanHexLua(pkA), cleanHexLua(pkB) }
  table.sort(sorted)
  return sorted[1] .. ":" .. sorted[2] .. ":" .. intStr(ts)
end

local function trimLimitedStr(v, maxLen)
  if type(v) ~= "string" then return "" end
  local s = v:gsub("^%s+", ""):gsub("%s+$", "")
  if #s > maxLen then
    s = s:sub(1, maxLen)
  end
  return s
end

local function isValidNodeId(id)
  return type(id) == "string" and #id >= 3 and #id <= 48 and id:match("^[a-z0-9][a-z0-9_%-]*$") ~= nil
end

local function isValidSafeUrl(url, allowWss)
  if type(url) ~= "string" or #url == 0 or #url > 256 then return false end
  if url:find("[%s%c]") then return false end
  if url:match("^https://") then return true end
  if allowWss and url:match("^wss://") then return true end
  return false
end

local function applyUserRelayUpdate(myPk, primaryNodeId, backupNodeId, customUrl, tsMs, switchMode, serverNowMs)
  local pId = trimLimitedStr(primaryNodeId or "", 48):lower()
  local bId = trimLimitedStr(backupNodeId or "", 48):lower()
  local cUrl = trimLimitedStr(customUrl or "", 256)

  if pId == "" and cUrl == "" then
    return false, "Missing primaryNodeId or customUrl"
  end
  if pId ~= "" and not isValidNodeId(pId) then
    return false, "Invalid primaryNodeId"
  end
  if bId ~= "" and not isValidNodeId(bId) then
    return false, "Invalid backupNodeId"
  end
  if pId ~= "" then
    local node = RelayNodes[pId]
    if not node or node.active == false then
      return false, "Primary relay node is not active in RelayNodes"
    end
  end
  if cUrl ~= "" and not isValidSafeUrl(cUrl, true) then
    return false, "Invalid customUrl (must be https:// or wss://)"
  end

  local prev = UserRelay[myPk]
  if prev and prev.primaryNodeId == pId and (prev.backupNodeId or "") == bId and (prev.customUrl or "") == cUrl then
    return true, nil
  end

  local effectiveTs = tonumber(tsMs) or 0
  if prev and prev.updatedAt and effectiveTs > 0 and effectiveTs <= (tonumber(prev.updatedAt) - 60000) then
    return false, "Stale SetMyRelay timestamp rejected"
  end

  local consensusNow = (tonumber(serverNowMs) and tonumber(serverNowMs) > 0) and tonumber(serverNowMs) or effectiveTs
  local prevManualAt = prev and (tonumber(prev.lastManualSwitchAt) or 0) or 0
  local prevFailoverAt = prev and (tonumber(prev.lastFailoverAt) or 0) or 0
  local isInitialSetup = (prev == nil)
  local mode = (switchMode == "failover" or switchMode == "passive") and switchMode or "manual"
  if not isInitialSetup and mode == "passive" then
    mode = "manual"
  end

  if not isInitialSetup then
    local oldPrimaryId = prev.primaryNodeId or ""
    local oldNodeInactive = (oldPrimaryId ~= "" and (not RelayNodes[oldPrimaryId] or RelayNodes[oldPrimaryId].active == false))
    if not oldNodeInactive and consensusNow > 0 then
      if mode == "manual" and prevManualAt > 0 and (consensusNow - prevManualAt) < RELAY_SWITCH_COOLDOWN_MS then
        return false, "Relay switch cooldown active (manual change allowed once per 24h)."
      elseif mode == "failover" and prevFailoverAt > 0 and (consensusNow - prevFailoverAt) < RELAY_FAILOVER_COOLDOWN_MS then
        return false, "Relay failover cooldown active (wait 1h or wait for node health oracle)."
      end
    end
  end

  UserRelay[myPk] = {
    primaryNodeId      = pId,
    backupNodeId       = bId,
    customUrl          = cUrl,
    updatedAt          = math.max(effectiveTs, (prev and tonumber(prev.updatedAt) or 0)),
    lastManualSwitchAt = (mode == "manual" and not isInitialSetup) and consensusNow or prevManualAt,
    lastFailoverAt     = (mode == "failover" and not isInitialSetup) and consensusNow or prevFailoverAt
  }
  return true, nil
end

local function upsertRelayNodeValidated(nodeIdRaw, ownerArAddr, ownerPkRaw, urlRaw, regionRaw, bannerTitleRaw, bannerImageUrlRaw, bannerClickUrlRaw, paymentTxId, nowMs, bypassOnePerAddr)
  local nodeId = trimLimitedStr(nodeIdRaw or "", 48):lower()
  if not isValidNodeId(nodeId) then
    return false, "Invalid nodeId (3-48 chars lowercase alphanumeric/-/_)"
  end
  local url = trimLimitedStr(urlRaw or "", 256)
  if not isValidSafeUrl(url, true) then
    return false, "Invalid node url (must be https:// or wss://)"
  end
  if type(ownerArAddr) ~= "string" or #ownerArAddr ~= 43 then
    return false, "Invalid ownerArAddress (expected 43-char Arweave address)"
  end
  local existing = RelayNodes[nodeId]
  if existing and existing.ownerArAddress ~= ownerArAddr then
    return false, "nodeId already owned by another Arweave address"
  end
  if not existing and not bypassOnePerAddr then
    for k, node in pairs(RelayNodes) do
      if k ~= nodeId and node.ownerArAddress == ownerArAddr then
        return false, "One Arweave address can own at most one public node in RelayNodes"
      end
    end
  end

  local bannerImg = trimLimitedStr(bannerImageUrlRaw or "", 256)
  if bannerImg ~= "" and not isValidSafeUrl(bannerImg, false) then
    return false, "Invalid bannerImageUrl (must be https://)"
  end
  local bannerClick = trimLimitedStr(bannerClickUrlRaw or "", 256)
  if bannerClick ~= "" and not isValidSafeUrl(bannerClick, false) then
    return false, "Invalid bannerClickUrl (must be https://)"
  end

  RelayNodes[nodeId] = {
    nodeId         = nodeId,
    ownerArAddress = ownerArAddr,
    ownerPk        = cleanHexLua(ownerPkRaw or ""),
    url            = url,
    region         = trimLimitedStr(regionRaw or "GLOBAL", 24),
    bannerTitle    = trimLimitedStr(bannerTitleRaw or "", 60),
    bannerImageUrl = bannerImg,
    bannerClickUrl = bannerClick,
    paymentTxId    = trimLimitedStr(paymentTxId or (existing and existing.paymentTxId or ""), 64),
    active         = true,
    updatedAt      = nowMs
  }
  return true, RelayNodes[nodeId]
end

local function registerHandler(name, patternFn, handleFn)
  pcall(function() Handlers.remove(name) end)
  Handlers.add(name, patternFn, handleFn)
end

-- =========================================================================
-- Handler 1: SubmitEncounter (Submit and Pair Physical BLE Proof of Encounter)
-- =========================================================================
registerHandler("SubmitEncounter",
  matchAction("SubmitEncounter"),
  function(msg)
    local ok, data = parseMsgData(msg)
    if not ok or type(data) ~= "table" then
      aoSend({ Target = replyTarget(msg), Data = json.encode({ status = "ERROR", message = "Invalid JSON payload" }) })
      return
    end

    local myPk      = cleanHexLua(data.myPublicKey or getMsgFrom(msg))
    local peerPk    = cleanHexLua(data.peerPublicKey or "")
    local timestamp = toInt(data.timestamp)
    local signature = cleanHexLua(data.signature or data.peerSignature or "")
    local myName    = data.myName or ""
    local peerName  = data.peerName or ""
    local pfpHash   = data.myIpfsPfpHash or ""

    if myPk == "" or peerPk == "" or not timestamp then
      aoSend({ Target = replyTarget(msg), Data = json.encode({ status = "ERROR", message = "Missing public keys or timestamp" }) })
      return
    end

    if myPk == peerPk then
      aoSend({ Target = replyTarget(msg), Data = json.encode({ status = "ERROR", message = "Invalid encounter: sender and peer cannot be the same identity." }) })
      return
    end

    if not isValidSignatureFormat(signature) then
      aoSend({ Target = replyTarget(msg), Data = json.encode({ status = "ERROR", message = "Invalid signature format. Expected 128 or 130 hex characters." }) })
      return
    end

    -- Verify caller owns myPk
    if not verifyCallerAuth(msg, "SubmitEncounter", myPk, data.authTimestamp, data.authSignature, { myPk, peerPk, intStr(timestamp) }) then
      aoSend({ Target = replyTarget(msg), Data = json.encode({ status = "ERROR", message = "Caller authentication signature invalid for myPublicKey." }) })
      return
    end

    local nowMs = getMsgTimestampMs(msg)

    local keys = { myPk, peerPk }
    table.sort(keys)
    local matchKey = keys[1] .. "<=>" .. keys[2]

    if VerifiedEncounters[matchKey] then
      local existing = VerifiedEncounters[matchKey]
      if existing.myPublicKey == myPk then
        if myName ~= "" then existing.myName = myName end
        if pfpHash ~= "" then existing.myIpfsPfpHash = pfpHash end
      elseif existing.peerPublicKey == myPk then
        if myName ~= "" then existing.peerName = myName end
        if pfpHash ~= "" then existing.peerIpfsPfpHash = pfpHash end
      end
      aoSend({ Target = replyTarget(msg), Data = json.encode({
        status    = "SUCCESS_MATCH",
        message   = "Encounter already verified",
        encounter = existing
      })})
      return
    end

    local callerCanonical = buildCanonicalPoeString(myPk, peerPk, timestamp)
    local pending = PendingEncounters[matchKey]
    if pending and nowMs > 0 and (tonumber(pending.createdAt) or 0) > 0 and ((nowMs - tonumber(pending.createdAt)) > PENDING_TTL_MS) then
      cleanupPendingEncounter(matchKey)
      pending = nil
    end

    if pending then
      if pending.myPublicKey == myPk then
        if not verifyPoESignature(peerPk, callerCanonical, signature) then
          aoSend({ Target = replyTarget(msg), Data = json.encode({ status = "ERROR", message = "Invalid peer BLE PoE signature." }) })
          return
        end
        local msgText = setPendingEncounter(matchKey, myPk, peerPk, timestamp, signature, myName, peerName, pfpHash, nowMs, true, replyTarget(msg))
        aoSend({ Target = replyTarget(msg), Data = json.encode({ status = "PENDING_MATCH", message = msgText }) })
        return
      end

      -- Time drift validation (|dT| <= 2000ms)
      local delta = math.abs(pending.timestamp - timestamp)
      if delta > 2000 then
        if not verifyPoESignature(peerPk, callerCanonical, signature) then
          aoSend({ Target = replyTarget(msg), Data = json.encode({ status = "ERROR", message = "Invalid peer BLE PoE signature." }) })
          return
        end
        cleanupPendingEncounter(matchKey)
        local msgText = setPendingEncounter(matchKey, myPk, peerPk, timestamp, signature, myName, peerName, pfpHash, nowMs, true, replyTarget(msg))
        aoSend({ Target = replyTarget(msg), Data = json.encode({ status = "PENDING_MATCH", message = "Old record replaced due to time drift (>2s)" }) })
        return
      end

      -- Explicitly cross-verify BOTH BLE PoE signatures (what A sent and what B sent) right before merging
      local agreedTimestamp  = math.floor(math.min(pending.timestamp, timestamp))
      local canonicalAgreed  = buildCanonicalPoeString(pending.myPublicKey, myPk, agreedTimestamp)
      local canonicalPending = buildCanonicalPoeString(pending.myPublicKey, myPk, pending.timestamp)

      local isSigAValid = verifyPoESignature(pending.myPublicKey, callerCanonical, signature)
                       or (callerCanonical ~= canonicalAgreed and verifyPoESignature(pending.myPublicKey, canonicalAgreed, signature))
      local isSigBValid = verifyPoESignature(myPk, canonicalPending, pending.signature)
                       or (canonicalPending ~= canonicalAgreed and verifyPoESignature(myPk, canonicalAgreed, pending.signature))

      if not isSigAValid or not isSigBValid then
        cleanupPendingEncounter(matchKey)
        aoSend({ Target = replyTarget(msg), Data = json.encode({
          status  = "ERROR",
          message = "Cryptographic verification failed! Bilateral Secp256k1 PoE signatures invalid."
        }) })
        return
      end

      -- Unified SHA-256 leafHash matching Android Secp256k1Helper.computeCanonicalLeafHash
      EncounterCount = EncounterCount + 1
      local leafHash = sha256Hex(canonicalAgreed)

      local encounter = {
        id              = EncounterCount,
        myPublicKey     = pending.myPublicKey,
        peerPublicKey   = myPk,
        mySignature     = pending.signature,
        peerSignature   = signature,
        myName          = pending.myName or "",
        peerName        = myName,
        myIpfsPfpHash   = pending.pfpHash or "",
        peerIpfsPfpHash = pfpHash,
        timestamp       = agreedTimestamp,
        leafHash        = leafHash,
        status          = "ARWEAVE_VERIFIED",
        verifiedAt      = nowMs,
        aoProcessId     = ao.id
      }

      VerifiedEncounters[matchKey] = encounter
      cleanupPendingEncounter(matchKey)

      UserEncounterIndex[pending.myPublicKey] = UserEncounterIndex[pending.myPublicKey] or {}
      local alreadyIndexedA = false
      for _, k in ipairs(UserEncounterIndex[pending.myPublicKey]) do
        if k == matchKey then alreadyIndexedA = true; break end
      end
      if not alreadyIndexedA then
        table.insert(UserEncounterIndex[pending.myPublicKey], matchKey)
      end

      UserEncounterIndex[myPk] = UserEncounterIndex[myPk] or {}
      local alreadyIndexedB = false
      for _, k in ipairs(UserEncounterIndex[myPk]) do
        if k == matchKey then alreadyIndexedB = true; break end
      end
      if not alreadyIndexedB then
        table.insert(UserEncounterIndex[myPk], matchKey)
      end

      local responsePayload = json.encode({
        status    = "SUCCESS_MATCH",
        message   = "Encounter securely verified and permanently stored on Arweave L1",
        encounter = encounter
      })

      aoSend({
        Target   = replyTarget(msg),
        Action   = "EncounterVerified",
        MatchKey = matchKey,
        PartyA   = pending.myPublicKey,
        PartyB   = myPk,
        Status   = "SUCCESS_MATCH",
        Data     = responsePayload
      })
      if pending.senderAddress and pending.senderAddress ~= "" and pending.senderAddress ~= replyTarget(msg) then
        aoSend({
          Target   = pending.senderAddress,
          Action   = "EncounterVerified",
          MatchKey = matchKey,
          PartyA   = pending.myPublicKey,
          PartyB   = myPk,
          Status   = "SUCCESS_MATCH",
          Data     = responsePayload
        })
      end
    else
      if not verifyPoESignature(peerPk, callerCanonical, signature) then
        aoSend({ Target = replyTarget(msg), Data = json.encode({ status = "ERROR", message = "Invalid peer BLE PoE signature." }) })
        return
      end
      local msgText = setPendingEncounter(matchKey, myPk, peerPk, timestamp, signature, myName, peerName, pfpHash, nowMs, true, replyTarget(msg))
      aoSend({ Target = replyTarget(msg), Data = json.encode({
        status  = "PENDING_MATCH",
        message = msgText
      })})
    end
  end
)

-- =========================================================================
-- Handler 2: GetEncounters (Recover All Verified Encounters for Account)
-- =========================================================================
registerHandler("GetEncounters",
  matchAction("GetEncounters"),
  function(msg)
    local ok, parsed = parseMsgData(msg)
    local data = (ok and type(parsed) == "table") and parsed or {}

    local caller = cleanHexLua(data.myPublicKey or getMsgFrom(msg) or "")
    if data.authSignature and not verifyCallerAuth(msg, "GetEncounters", caller, data.authTimestamp, data.authSignature, { caller }) then
      aoSend({ Target = replyTarget(msg), Data = json.encode({ status = "ERROR", message = "Unauthorized GetEncounters request" }) })
      return
    end

    local keys = UserEncounterIndex[caller] or {}
    local resultList = {}
    for _, key in ipairs(keys) do
      local enc = VerifiedEncounters[key]
      if enc then
        table.insert(resultList, enc)
      end
    end

    aoSend({ Target = replyTarget(msg), Data = json.encode({
      status     = "SUCCESS",
      count      = #resultList,
      encounters = resultList
    })})
  end
)

-- =========================================================================
-- Handler 3: CheckEncounter (Check if Encounter Exists Between Two Users)
-- =========================================================================
registerHandler("CheckEncounter",
  matchAction("CheckEncounter"),
  function(msg)
    local ok, parsed = parseMsgData(msg)
    local data = (ok and type(parsed) == "table") and parsed or {}

    local caller = cleanHexLua(data.myPublicKey or getMsgFrom(msg) or "")
    local peerPk = cleanHexLua(data.peerPublicKey or "")

    if peerPk == "" then
      aoSend({ Target = replyTarget(msg), Data = json.encode({ status = "ERROR", message = "Missing peerPublicKey" }) })
      return
    end

    local keys = { caller, peerPk }
    table.sort(keys)
    local matchKey = keys[1] .. "<=>" .. keys[2]

    local enc = VerifiedEncounters[matchKey]
    if enc then
      aoSend({ Target = replyTarget(msg), Data = json.encode({
        status    = "SUCCESS",
        exists    = true,
        encounter = enc
      })})
    else
      aoSend({ Target = replyTarget(msg), Data = json.encode({
        status   = "SUCCESS",
        exists   = false,
        matchKey = matchKey
      })})
    end
  end
)

-- =========================================================================
-- Handler 4: SendCloudMessage (Decentralized Chat with PoE Anti-Bot Gatekeeper)
-- =========================================================================
registerHandler("SendCloudMessage",
  matchAction("SendCloudMessage"),
  function(msg)
    local ok, data = parseMsgData(msg)
    if not ok or type(data) ~= "table" or not data.recipientPublicKey or not data.encryptedText then
      aoSend({ Target = replyTarget(msg), Data = json.encode({ status = "ERROR", message = "Invalid JSON or missing fields" }) })
      return
    end

    local senderPk    = cleanHexLua(data.senderPublicKey or getMsgFrom(msg))
    local recipientPk = cleanHexLua(data.recipientPublicKey)
    local iv          = tostring(data.iv or "")
    local msgTs       = toInt(data.timestamp) or getMsgTimestampMs(msg)

    -- Verify sender owns senderPk
    if not verifyCallerAuth(msg, "SendCloudMessage", senderPk, data.authTimestamp, data.authSignature, { senderPk, recipientPk, intStr(msgTs), iv }) then
      aoSend({ Target = replyTarget(msg), Data = json.encode({
        status  = "ERROR",
        message = "Sender authentication failed! Invalid Secp256k1 authSignature."
      }) })
      return
    end

    -- PROOF OF ENCOUNTER GATEKEEPER: Ensure physical encounter was verified on Arweave L1
    local keys = { senderPk, recipientPk }
    table.sort(keys)
    local matchKey = keys[1] .. "<=>" .. keys[2]

    if not VerifiedEncounters[matchKey] then
      aoSend({ Target = replyTarget(msg), Data = json.encode({
        status  = "ERROR",
        message = "Unauthorized! You can only chat with users verified via Proof of Encounter."
      }) })
      return
    end

    MessageCounter = MessageCounter + 1
    local messageRecord = {
      id                 = tostring(MessageCounter),
      senderPublicKey    = senderPk,
      recipientPublicKey = recipientPk,
      encryptedText      = data.encryptedText,
      iv                 = iv,
      timestamp          = msgTs,
      createdAt          = getMsgTimestampMs(msg)
    }

    UserMailbox[recipientPk] = UserMailbox[recipientPk] or {}
    table.insert(UserMailbox[recipientPk], messageRecord)

    if #UserMailbox[recipientPk] > 500 then
      table.remove(UserMailbox[recipientPk], 1)
    end

    aoSend({ Target = replyTarget(msg), Data = json.encode({
      status    = "SUCCESS",
      messageId = messageRecord.id,
      message   = "Message queued in decentralized mailbox"
    })})
  end
)

-- =========================================================================
-- Handler 5: FetchCloudMessages (Free CU Dry-Run Authenticated Inbox Read)
-- =========================================================================
registerHandler("FetchCloudMessages",
  matchAction("FetchCloudMessages"),
  function(msg)
    local ok, parsed = parseMsgData(msg)
    local data = (ok and type(parsed) == "table") and parsed or {}

    local caller = cleanHexLua(data.myPublicKey or getMsgFrom(msg) or "")
    if not verifyCallerAuth(msg, "FetchCloudMessages", caller, data.authTimestamp, data.authSignature, { caller }) then
      aoSend({ Target = replyTarget(msg), Data = json.encode({ status = "ERROR", message = "Unauthorized inbox read request" }) })
      return
    end

    local messages = UserMailbox[caller] or {}
    aoSend({ Target = replyTarget(msg), Data = json.encode({
      status   = "SUCCESS",
      count    = #messages,
      messages = messages
    })})
  end
)

-- =========================================================================
-- Handler 6: AcknowledgeMessage (Authenticated & Replay-Protected Delete)
-- =========================================================================
registerHandler("AcknowledgeMessage",
  matchAction("AcknowledgeMessage"),
  function(msg)
    local ok, data = parseMsgData(msg)
    if not ok or type(data) ~= "table" then
      aoSend({ Target = replyTarget(msg), Data = json.encode({ status = "ERROR", message = "Invalid JSON payload" }) })
      return
    end

    local caller = cleanHexLua(data.myPublicKey or getMsgFrom(msg) or "")
    local authTs = toInt(data.authTimestamp) or 0
    local messageIds = data.messageIds or {}
    local idListStr = {}
    for _, id in ipairs(messageIds) do
      table.insert(idListStr, tostring(id))
    end
    local idsCsv = table.concat(idListStr, ",")

    local authOk = verifyCallerAuth(msg, "AcknowledgeMessage", caller, data.authTimestamp, data.authSignature, { caller, idsCsv })
      or verifyCallerAuth(msg, "AcknowledgeMessage", caller, data.authTimestamp, data.authSignature, { caller })

    if not authOk then
      aoSend({ Target = replyTarget(msg), Data = json.encode({ status = "ERROR", message = "Unauthorized AcknowledgeMessage signature" }) })
      return
    end

    -- Anti-replay monotonic guard with 60s NTP clock-calibration tolerance
    local prevTs = LastAckTimestamp[caller] or 0
    if authTs > 0 and prevTs > 0 and authTs <= (prevTs - 60000) then
      aoSend({ Target = replyTarget(msg), Data = json.encode({ status = "ERROR", message = "Replayed AcknowledgeMessage rejected" }) })
      return
    end
    if authTs > prevTs then
      LastAckTimestamp[caller] = authTs
    end

    local mailbox = UserMailbox[caller]
    if not mailbox then
      aoSend({ Target = replyTarget(msg), Data = json.encode({ status = "SUCCESS_DELETED", count = 0 }) })
      return
    end

    local idSet = {}
    for _, id in ipairs(messageIds) do
      idSet[tostring(id)] = true
    end

    local deletedCount = 0
    for i = #mailbox, 1, -1 do
      if idSet[tostring(mailbox[i].id)] then
        table.remove(mailbox, i)
        deletedCount = deletedCount + 1
      end
    end

    aoSend({ Target = replyTarget(msg), Data = json.encode({
      status = "SUCCESS_DELETED",
      count  = deletedCount
    })})
  end
)

-- Single canonical node registration path: RegisterRelayNode (verified via REGISTRAR_ADDRESS or Process Owner)
pcall(function() Handlers.remove("NodeRegistrationCreditNotice") end)

-- =========================================================================
-- Handler 7: RegisterRelayNode (Single Canonical Vault 1 AR L1 Registration)
-- Verified via scoped REGISTRAR_ADDRESS or Process Owner; enforces paymentTxId.
-- =========================================================================
registerHandler("RegisterRelayNode",
  matchAction("RegisterRelayNode"),
  function(msg)
    local isOwner = isProcessOwner(msg)
    local isRegistrar = isAuthorizedRegistrar(msg)
    if not isOwner and not isRegistrar then
      aoSend({ Target = replyTarget(msg), Data = json.encode({
        status = "ERROR",
        message = "Direct registration requires 1 AR L1 transfer to Owner Ledger Vault or process owner verification."
      }) })
      return
    end

    local ok, data = parseMsgData(msg)
    if not ok or type(data) ~= "table" then
      aoSend({ Target = replyTarget(msg), Data = json.encode({ status = "ERROR", message = "Invalid JSON payload" }) })
      return
    end

    local hasBanner = (trimLimitedStr(data.bannerTitle or "", 60) ~= "")
      or (trimLimitedStr(data.bannerImageUrl or "", 256) ~= "")
      or (trimLimitedStr(data.bannerClickUrl or "", 256) ~= "")
    local targetNodeId = trimLimitedStr(data.nodeId or "", 48):lower()
    local existingNode = RelayNodes[targetNodeId]
    local existingHasBanner = existingNode and (existingNode.bannerTitle ~= "" or existingNode.bannerImageUrl ~= "" or existingNode.bannerClickUrl ~= "")
    -- Only cold process Owner may perform no-banner official bootstrap; REGISTRAR strictly requires paymentTxId
    local isOfficialNoBannerBootstrap = isOwner and (data.bootstrapOfficial == true) and (not hasBanner) and (not existingHasBanner)
    local paymentTxId = trimLimitedStr(data.paymentTxId or "", 64)

    if not isOfficialNoBannerBootstrap and paymentTxId == "" then
      aoSend({ Target = replyTarget(msg), Data = json.encode({
        status = "ERROR",
        message = hasBanner and "Setting a node banner strictly requires 1 AR L1 paymentTxId." or "Missing verified 1 AR L1 paymentTxId"
      }) })
      return
    end
    if paymentTxId ~= "" and SpentPaymentTxs[paymentTxId] then
      aoSend({ Target = replyTarget(msg), Data = json.encode({ status = "ERROR", message = "paymentTxId already redeemed" }) })
      return
    end

    local ownerAr = trimLimitedStr(data.ownerArAddress or "", 43)
    local nowMs = getMsgTimestampMs(msg)
    local upsertOk, nodeOrErr = upsertRelayNodeValidated(
      data.nodeId,
      ownerAr,
      data.ownerPk,
      data.url,
      data.region,
      data.bannerTitle,
      data.bannerImageUrl,
      data.bannerClickUrl,
      isOfficialNoBannerBootstrap and "official-bootstrap" or paymentTxId,
      nowMs,
      isOwner
    )
    if not upsertOk then
      aoSend({ Target = replyTarget(msg), Data = json.encode({ status = "ERROR", message = nodeOrErr }) })
      return
    end

    if paymentTxId ~= "" then
      SpentPaymentTxs[paymentTxId] = nodeOrErr.nodeId
    end
    aoSend({ Target = replyTarget(msg), Data = json.encode({
      status = "SUCCESS",
      message = "Relay node registered in RelayNodes.",
      node = nodeOrErr
    })})
  end
)

-- =========================================================================
-- Handler 9: UpdateRelayNode (Owner/Operator activates/deactivates existing node)
-- =========================================================================
registerHandler("UpdateRelayNode",
  matchAction("UpdateRelayNode"),
  function(msg)
    local ok, data = parseMsgData(msg)
    if not ok or type(data) ~= "table" then
      aoSend({ Target = replyTarget(msg), Data = json.encode({ status = "ERROR", message = "Invalid JSON payload" }) })
      return
    end

    local nodeId = trimLimitedStr(data.nodeId or "", 48):lower()
    local existing = RelayNodes[nodeId]
    if not existing then
      aoSend({ Target = replyTarget(msg), Data = json.encode({ status = "ERROR", message = "Relay node not found" }) })
      return
    end

    local callerAddr = getMsgFrom(msg)
    local ownerAuthorized = isProcessOwner(msg)
      or (existing.ownerArAddress ~= "" and callerAddr == existing.ownerArAddress)
    if not ownerAuthorized and existing.ownerPk ~= "" then
      local authTs = tonumber(data.authTimestamp) or 0
      if authTs > (tonumber(existing.lastAuthTs) or 0)
        and verifyCallerAuth(msg, "UpdateRelayNode", existing.ownerPk, data.authTimestamp, data.authSignature, { nodeId, data.active == nil and "" or tostring(data.active) }) then
        existing.lastAuthTs = authTs
        ownerAuthorized = true
      end
    end

    if not ownerAuthorized then
      aoSend({ Target = replyTarget(msg), Data = json.encode({ status = "ERROR", message = "Unauthorized node update" }) })
      return
    end

    if data.active ~= nil then
      existing.active = (data.active == true or data.active == "true")
    end
    existing.updatedAt = getMsgTimestampMs(msg)
    aoSend({ Target = replyTarget(msg), Data = json.encode({
      status = "SUCCESS",
      node = existing
    })})
  end
)

-- =========================================================================
-- Handler 10: SetMyRelay (User sets/updates their primary & backup chat node)
-- =========================================================================
registerHandler("SetMyRelay",
  matchAction("SetMyRelay"),
  function(msg)
    local ok, data = parseMsgData(msg)
    if not ok or type(data) ~= "table" then
      aoSend({ Target = replyTarget(msg), Data = json.encode({ status = "ERROR", message = "Invalid JSON payload" }) })
      return
    end

    local myPk = cleanHexLua(data.myPublicKey or getMsgFrom(msg))
    local pId = trimLimitedStr(data.primaryNodeId or "", 48):lower()
    local bId = trimLimitedStr(data.backupNodeId or "", 48):lower()
    local cUrl = trimLimitedStr(data.customUrl or "", 256)

    if not verifyCallerAuth(msg, "SetMyRelay", myPk, data.authTimestamp, data.authSignature, { myPk, pId, bId, cUrl }) then
      aoSend({ Target = replyTarget(msg), Data = json.encode({ status = "ERROR", message = "Invalid SetMyRelay signature" }) })
      return
    end

    local tsMs = toInt(data.authTimestamp) or getMsgTimestampMs(msg)
    local serverNowMs = getMsgTimestampMs(msg)
    local mode = (data.mode == "failover" or data.mode == "passive") and data.mode or "manual"
    local okUpd, errMsg = applyUserRelayUpdate(myPk, pId, bId, cUrl, tsMs, mode, serverNowMs)
    if not okUpd then
      aoSend({ Target = replyTarget(msg), Data = json.encode({ status = "ERROR", message = errMsg }) })
      return
    end

    aoSend({ Target = replyTarget(msg), Data = json.encode({
      status = "SUCCESS",
      userRelay = UserRelay[myPk]
    })})
  end
)

-- =========================================================================
-- HYPERBEAM BASE SNAPSHOT PERSISTENCE HOOK
-- Ensures all Connect tables survive Luerl VM cache eviction & slot pruning
-- by storing and restoring state directly inside `base.connect_state`.
-- =========================================================================
if type(compute) == "function" then
  _G._connectOrigCompute = _G._connectOrigCompute or compute
  local _origCompute = _G._connectOrigCompute
  _G._connectComputeWrapped = true
  compute = function(base, req, opts)
    base = type(base) == "table" and base or {}
    local procOwnerTag = (type(base.process) == "table" and (base.process["process-owner"] or base.process.owner)) or nil
    local savedOwner = (type(Owner) == "string" and Owner ~= "") and Owner or procOwnerTag
    if (type(Owner) ~= "string" or Owner == "") and savedOwner then
      Owner = savedOwner
    end
    if type(base.connect_state) == "table" then
      local cs = base.connect_state
      PendingEncounters  = cs.PendingEncounters  or PendingEncounters  or {}
      VerifiedEncounters = cs.VerifiedEncounters or VerifiedEncounters or {}
      UserPendingList    = cs.UserPendingList    or UserPendingList    or {}
      UserEncounterIndex = cs.UserEncounterIndex or UserEncounterIndex or {}
      RelayNodes         = cs.RelayNodes         or RelayNodes         or {}
      UserRelay          = cs.UserRelay          or UserRelay          or {}
      SpentPaymentTxs    = cs.SpentPaymentTxs    or SpentPaymentTxs    or {}
      UserMailbox        = cs.UserMailbox        or UserMailbox        or {}
      LastAckTimestamp   = cs.LastAckTimestamp   or LastAckTimestamp   or {}
      MessageCounter     = tonumber(cs.MessageCounter) or MessageCounter or 0
      EncounterCount     = tonumber(cs.EncounterCount) or EncounterCount or 0
      if type(cs.Owner) == "string" and cs.Owner ~= "" then
        savedOwner = cs.Owner
        Owner = cs.Owner
      end
    end

    local updatedBase = _origCompute(base, req, opts)
    if (type(Owner) ~= "string" or Owner == "") and savedOwner then
      Owner = savedOwner
    end
    updatedBase = type(updatedBase) == "table" and updatedBase or base
    updatedBase.connect_state = {
      PendingEncounters  = PendingEncounters,
      VerifiedEncounters = VerifiedEncounters,
      UserPendingList    = UserPendingList,
      UserEncounterIndex = UserEncounterIndex,
      RelayNodes         = RelayNodes,
      UserRelay          = UserRelay,
      SpentPaymentTxs    = SpentPaymentTxs,
      UserMailbox        = UserMailbox,
      LastAckTimestamp   = LastAckTimestamp,
      MessageCounter     = MessageCounter,
      EncounterCount     = EncounterCount,
      Owner              = Owner
    }
    return updatedBase
  end
end
