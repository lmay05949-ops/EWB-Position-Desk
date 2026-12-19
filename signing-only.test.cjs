/* Tests for signing-only.js. Run with: node --test signing-only.test.cjs
 * A fake provider is used only to prove that no broadcast method is called and
 * that a signature result is never reported as executed or live-ready.
 */
"use strict";
const test = require("node:test");
const assert = require("node:assert/strict");
const mod = require("./signing-only.js");

const OWNER = mod.ADDR.OWNER;
const MINT = "0x2E4C26B33Ae96823e1C37cDbCB28dF0169A2738D";
const DELTA = "0x173ee583c3263fBe41ac08B25484E9798102C12D";
const OTHER = "0x1111111111111111111111111111111111111111";
const USDC = mod.ADDR.USDC;
const POOL = mod.ADDR.POOL;
const DEBT_USDC = mod.ADDR.DEBT_USDC;
const NOW = Date.parse("2026-12-19T13:00:00Z");

function freshCtx(overrides) {
  return Object.assign({
    chainId: 1,
    code: { pool: true, usdc: true, debtUsdc: true, aEthWeth: true },
    decimals: { usdc: 6, weth: 18 },
    allowedAccounts: [OWNER, MINT, DELTA],
    accountReads: Object.fromEntries([OWNER, MINT, DELTA].map(a => [a.toLowerCase(), true])),
    pin: { block: 26664491, readAt: "2026-12-19T12:30:00Z" },
    caller: OWNER,
    borrower: OWNER,
    delegator: OWNER,
    now: NOW
  }, overrides || {});
}
function borrowReq(overrides) {
  return mod.buildBorrowRequest(Object.assign({ caller: OWNER, onBehalfOf: OWNER }, overrides || {}));
}
function fakeProvider(result, error) {
  const calls = [];
  return {
    calls: calls,
    request: async function (payload) {
      calls.push({ method: payload.method, params: payload.params });
      if (payload.method === "eth_signTransaction") {
        if (error) throw error;
        return result;
      }
      return "0x1";
    }
  };
}

// ---- isolated secp256k1/RLP fixture helpers (no wallet, no network) ----
const SECP_P = 0xfffffffffffffffffffffffffffffffffffffffffffffffffffffffefffffc2fn;
const SECP_N = 0xfffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141n;
const SECP_G = {
  x: 0x79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798n,
  y: 0x483ada7726a3c4655da4fbfc0e1108a8fd17b448a68554199c47d08ffb10d4b8n
};
const TEST_KEY = 1n;
function modn(a, m) { a = a % m; return a < 0n ? a + m : a; }
function modPow(b, e, m) { let r = 1n; b = modn(b, m); while (e > 0n) { if (e & 1n) r = (r * b) % m; b = (b * b) % m; e >>= 1n; } return r; }
function modInv(a, m) { return modPow(a, m - 2n, m); }
function pointAdd(p1, p2) {
  if (!p1) return p2;
  if (!p2) return p1;
  if (p1.x === p2.x && modn(p1.y + p2.y, SECP_P) === 0n) return null;
  const l = p1.x === p2.x && p1.y === p2.y
    ? modn(3n * p1.x * p1.x * modInv(2n * p1.y, SECP_P), SECP_P)
    : modn((p2.y - p1.y) * modInv(p2.x - p1.x, SECP_P), SECP_P);
  const x3 = modn(l * l - p1.x - p2.x, SECP_P);
  const y3 = modn(l * (p1.x - x3) - p1.y, SECP_P);
  return { x: x3, y: y3 };
}
function pointMul(k, p) {
  let r = null, a = p;
  k = modn(k, SECP_N);
  while (k > 0n) { if (k & 1n) r = pointAdd(r, a); a = pointAdd(a, a); k >>= 1n; }
  return r;
}
function intToBytes(n) {
  if (n === 0n) return [];
  let h = n.toString(16);
  if (h.length % 2) h = "0" + h;
  return h.match(/../g).map(x => parseInt(x, 16));
}
function hexToBytes(h) {
  const s = String(h).replace(/^0x/, "");
  if (s.length % 2) throw new Error("odd hex");
  return s.match(/../g) ? s.match(/../g).map(x => parseInt(x, 16)) : [];
}
function bytesToHex(arr) { return "0x" + arr.map(x => Number(x).toString(16).padStart(2, "0")).join(""); }
function rlpBytes(bytes) {
  if (bytes.length === 1 && bytes[0] < 0x80) return bytes.slice();
  const len = intToBytes(BigInt(bytes.length));
  const prefix = bytes.length < 56 ? [0x80 + bytes.length] : [0xb7 + len.length].concat(len);
  return prefix.concat(bytes);
}
function rlpList(items) {
  const body = items.reduce((a, b) => a.concat(b), []);
  const len = intToBytes(BigInt(body.length));
  const prefix = body.length < 56 ? [0xc0 + body.length] : [0xf7 + len.length].concat(len);
  return prefix.concat(body);
}
function uint256Bytes(n) {
  return hexToBytes(n.toString(16).padStart(64, "0"));
}
const TEST_PUB = pointMul(TEST_KEY, SECP_G);
const TEST_ADDR = "0x" + mod.keccak256Bytes(uint256Bytes(TEST_PUB.x).concat(uint256Bytes(TEST_PUB.y))).slice(24);
function signDigest(digestHex, d, opts) {
  opts = opts || {};
  const z = BigInt("0x" + digestHex);
  const k = opts.k !== undefined ? opts.k : 0x424242n;
  const R = pointMul(k, SECP_G);
  const r = R.x % SECP_N;
  let s = (modInv(k, SECP_N) * (z + r * d)) % SECP_N;
  let parity = Number(R.y & 1n);
  if (opts.highS) {
    if (s <= SECP_N / 2n) s = SECP_N - s;
  } else if (s > SECP_N / 2n) {
    s = SECP_N - s;
    parity ^= 1;
  }
  if (opts.parityOverride !== undefined) parity = opts.parityOverride;
  return { r: r, s: s, parity: parity };
}
function testTx(overrides) {
  return Object.assign({}, mod.buildType2Tx(PREP), { from: TEST_ADDR, accessList: [] }, overrides || {});
}
function buildSignedRaw(tx, privKey, opts) {
  opts = opts || {};
  const enc = [
    rlpBytes(intToBytes(BigInt(tx.chainId))),
    rlpBytes(intToBytes(BigInt(tx.nonce))),
    rlpBytes(intToBytes(BigInt(tx.maxPriorityFeePerGas))),
    rlpBytes(intToBytes(BigInt(tx.maxFeePerGas))),
    rlpBytes(intToBytes(BigInt(tx.gas))),
    rlpBytes(hexToBytes(tx.to)),
    rlpBytes(intToBytes(BigInt(tx.value))),
    rlpBytes(hexToBytes(tx.data))
  ];
  const unsigned = rlpList(enc.concat([rlpList([])]));
  const digest = mod.keccak256Bytes([0x02].concat(unsigned));
  const sig = signDigest(digest, privKey, opts);
  const items = enc.concat([
    rlpList([]),
    rlpBytes(intToBytes(BigInt(sig.parity))),
    rlpBytes(intToBytes(sig.r)),
    rlpBytes(intToBytes(sig.s))
  ]);
  if (opts.override) opts.override(items, sig);
  return bytesToHex([0x02].concat(rlpList(items)));
}

test("1. delegation target is the USDC variable debt token, not the Pool", () => {
  const enc = mod.encodeApproveDelegation({ delegatee: MINT, amount: "5000000000" });
  assert.equal(enc.to, DEBT_USDC);
  assert.notEqual(enc.to, POOL);
  assert.equal(enc.selector, "0xc04a8a10");
  const dec = mod.decodeApproveDelegation(enc.data);
  assert.equal(dec.ok, true);
  assert.equal(dec.delegatee.toLowerCase(), MINT.toLowerCase());
  assert.equal(dec.amount, "5000000000");
});

test("2. delegator and delegatee are distinct fields", () => {
  const req = mod.buildDelegationRequest({ delegator: OWNER, delegatee: MINT, delegateeConfirmed: true });
  assert.equal(req.from.toLowerCase(), OWNER.toLowerCase());
  assert.equal(req.delegator.toLowerCase(), OWNER.toLowerCase());
  assert.equal(req.delegatee.toLowerCase(), MINT.toLowerCase());
  assert.equal(req.to, DEBT_USDC);
  const dec = mod.decodeApproveDelegation(req.data);
  assert.equal(dec.ok, true);
  assert.equal(dec.delegatee.toLowerCase(), MINT.toLowerCase());
  assert.equal(mod.delegationRequired({ delegator: OWNER, delegatee: OWNER, delegateeConfirmed: true }), false);
  assert.equal(mod.delegationRequired({ delegator: OWNER, delegatee: "", delegateeConfirmed: true }), false);
  assert.equal(mod.delegationRequired({ delegator: OWNER, delegatee: MINT, delegateeConfirmed: false }), false);
  assert.equal(mod.delegationRequired({ delegator: OWNER, delegatee: MINT, delegateeConfirmed: true }), true);
});

test("3. borrow target is the Aave Pool", () => {
  const req = borrowReq();
  assert.equal(req.to, POOL);
  assert.equal(mod.encodeBorrow({ asset: USDC, amount: "5000000000", interestRateMode: 2, referralCode: 0, onBehalfOf: OWNER }).to, POOL);
});

test("4. borrow selector and all five arguments decode to expected values", () => {
  const req = borrowReq();
  assert.equal(req.selector, "0xa415bcad");
  assert.equal(req.data.slice(0, 10), "0xa415bcad");
  const dec = mod.decodeBorrow(req.data);
  assert.equal(dec.ok, true);
  assert.equal(dec.asset.toLowerCase(), USDC.toLowerCase());
  assert.equal(dec.amount, "5000000000");
  assert.equal(dec.interestRateMode, "2");
  assert.equal(dec.referralCode, "0");
  assert.equal(dec.onBehalfOf.toLowerCase(), OWNER.toLowerCase());
});

test("5. wrong chain, token, Pool, sender or borrower blocks signing", () => {
  const ctx = freshCtx();
  assert.equal(mod.validateBorrowRequest(borrowReq(), ctx).ok, true);

  const wrongChain = mod.validateBorrowRequest(borrowReq({ chainId: 5 }), ctx);
  assert.equal(wrongChain.ok, false);
  const wrongChainCtx = mod.validateBorrowRequest(borrowReq(), freshCtx({ chainId: 5 }));
  assert.equal(wrongChainCtx.ok, false);

  const weth = "0xC02aaA39b223FE8D0A0e5C4F27eAD9083C756Cc2";
  const wrongToken = mod.validateBorrowRequest(borrowReq({ asset: weth }), ctx);
  assert.equal(wrongToken.ok, false);

  const wrongPool = mod.validateBorrowRequest(Object.assign({}, borrowReq(), { to: OTHER }), ctx);
  assert.equal(wrongPool.ok, false);

  const wrongSender = mod.validateBorrowRequest(Object.assign({}, borrowReq(), { from: OTHER }), ctx);
  assert.equal(wrongSender.ok, false);

  const wrongBorrower = mod.validateBorrowRequest(Object.assign({}, borrowReq(), { onBehalfOf: OTHER }), ctx);
  assert.equal(wrongBorrower.ok, false);

  const wrongDelegationTarget = mod.validateDelegationRequest(
    Object.assign({}, mod.buildDelegationRequest({ delegator: OWNER, delegatee: MINT, delegateeConfirmed: true }), { to: POOL }),
    freshCtx()
  );
  assert.equal(wrongDelegationTarget.ok, false);
  assert.ok(wrongDelegationTarget.errors.some(e => /must not be the Aave Pool|not the USDC variable debt token/.test(e)));
});

test("6. missing or stale reads block signing", () => {
  const req = borrowReq();
  assert.equal(mod.validateBorrowRequest(req, freshCtx()).ok, true);
  const noPin = mod.validateBorrowRequest(req, freshCtx({ pin: null }));
  assert.equal(noPin.ok, false);
  const noTime = mod.validateBorrowRequest(req, freshCtx({ pin: { block: 26664491, readAt: null } }));
  assert.equal(noTime.ok, false);
  const stale = mod.validateBorrowRequest(req, freshCtx({ pin: { block: 26664491, readAt: "2026-12-19T08:00:00Z" } }));
  assert.equal(stale.ok, false);
  assert.ok(stale.errors.some(e => /stale/i.test(e)));
  const missingCode = mod.validateBorrowRequest(req, freshCtx({ code: { pool: true, usdc: true, debtUsdc: false, aEthWeth: true } }));
  assert.equal(missingCode.ok, false);
  const missingDecimals = mod.validateBorrowRequest(req, freshCtx({ decimals: { usdc: 6, weth: null } }));
  assert.equal(missingDecimals.ok, false);
  const missingAccount = mod.validateBorrowRequest(req, freshCtx({ accountReads: {} }));
  assert.equal(missingAccount.ok, false);
});

test("7. a wallet signature result never triggers a broadcast call", async () => {
  const tx = testTx();
  const raw = buildSignedRaw(tx, TEST_KEY);
  const provider = fakeProvider(raw);
  const res = await mod.signTransactionOnly(provider, tx, { expectedSigner: TEST_ADDR });
  assert.equal(res.ok, true);
  assert.equal(res.status, mod.STATUS.SIGNED_NO_BROADCAST);
  assert.equal(res.raw, raw);
  assert.deepEqual(provider.calls.map(c => c.method), ["eth_signTransaction"]);
  for (const send of mod.SEND_METHODS) {
    assert.equal(provider.calls.some(c => c.method === send), false);
    assert.equal(mod.WALLET_METHODS_USED.includes(send), false);
  }
});

test("8. no transaction hash or successful borrow is displayed from a signature", async () => {
  const tx = testTx();
  const provider = fakeProvider(buildSignedRaw(tx, TEST_KEY));
  const res = await mod.signTransactionOnly(provider, tx, { expectedSigner: TEST_ADDR });
  assert.equal(res.transactionHash, null);
  assert.equal(res.broadcast, false);
  assert.equal(res.status, mod.STATUS.SIGNED_NO_BROADCAST);
  assert.equal(Object.prototype.hasOwnProperty.call(mod.STATUS, "EXECUTED"), false);
  assert.equal(Object.prototype.hasOwnProperty.call(res, "borrowed"), false);
});

test("9. Gate 3, Gate 5, Gate 7 and F-12 to F-14 remain unchanged", async () => {
  assert.deepEqual(mod.KNOWN_BLOCKERS.gates, { 3: "FAIL", 5: "FAIL", 7: "OPEN" });
  assert.deepEqual(Object.keys(mod.KNOWN_BLOCKERS.defects).sort(), ["F-12", "F-13", "F-14"]);
  const before = JSON.stringify(mod.KNOWN_BLOCKERS);
  const tx = testTx();
  await mod.signTransactionOnly(fakeProvider(buildSignedRaw(tx, TEST_KEY)), tx, { expectedSigner: TEST_ADDR });
  mod.validateBorrowRequest(borrowReq(), freshCtx());
  mod.validateDelegationRequest(
    mod.buildDelegationRequest({ delegator: OWNER, delegatee: MINT, delegateeConfirmed: true }),
    freshCtx()
  );
  assert.equal(JSON.stringify(mod.KNOWN_BLOCKERS), before);
  assert.equal(Object.isFrozen(mod.KNOWN_BLOCKERS), true);
  assert.equal(Object.isFrozen(mod.KNOWN_BLOCKERS.gates), true);
  assert.equal(Object.isFrozen(mod.KNOWN_BLOCKERS.defects), true);
});

test("10. no mocked signature claims live readiness; unsupported wallet is NOT SIGNABLE", async () => {
  const tx = testTx();
  const provider = fakeProvider(buildSignedRaw(tx, TEST_KEY));
  const res = await mod.signTransactionOnly(provider, tx, { expectedSigner: TEST_ADDR });
  assert.equal(res.ok, true);
  assert.equal(res.status, "SIGNED — NOT BROADCAST");
  assert.equal(Object.prototype.hasOwnProperty.call(mod.STATUS, "EXECUTED"), false);
  assert.equal(mod.KNOWN_BLOCKERS.gates[3], "FAIL");
  assert.equal(mod.KNOWN_BLOCKERS.gates[5], "FAIL");
  assert.equal(mod.KNOWN_BLOCKERS.gates[7], "OPEN");

  const unsupported = fakeProvider(null, { code: 4200, message: "Method eth_signTransaction is not supported" });
  const unsupportedRes = await mod.signTransactionOnly(unsupported, tx, { expectedSigner: TEST_ADDR });
  assert.equal(unsupportedRes.ok, false);
  assert.equal(unsupportedRes.status, mod.STATUS.NOT_SIGNABLE);
  assert.equal(unsupportedRes.raw, null);
  assert.deepEqual(unsupported.calls.map(c => c.method), ["eth_signTransaction"]);
  assert.equal(unsupported.calls.some(c => mod.SEND_METHODS.includes(c.method)), false);

  const rejected = fakeProvider(null, { code: 4001, message: "User rejected the request" });
  const rejectedRes = await mod.signTransactionOnly(rejected, tx, { expectedSigner: TEST_ADDR });
  assert.equal(rejectedRes.ok, false);
  assert.equal(rejectedRes.status, mod.STATUS.PREPARED);
  assert.equal(rejectedRes.raw, null);
});

const PREP = Object.freeze({
  chainId: 1,
  from: OWNER,
  to: POOL,
  value: "0x0",
  data: mod.expectedBorrowData(),
  nonce: "12",
  gasLimit: "210000",
  baseFeePerGas: "1000000000",
  maxPriorityFeePerGas: "1000000000",
  maxFeePerGas: "3000000000",
  blockNumber: 26664491,
  blockHash: "0x" + "ab".repeat(32),
  blockTime: "2026-12-19T13:00:00.000Z",
  blockGasLimit: "30000000",
  gasSource: "eth_estimateGas",
  feeSource: "eth_maxPriorityFeePerGas",
  rpc: "https://ethereum-rpc.publicnode.com",
  preparedAt: "2026-12-19T13:00:01.000Z"
});

test("11. complete transaction preparation includes validated nonce, gas and fee fields", () => {
  assert.equal(mod.validatePreparedFields(PREP).ok, true);
  const tx = mod.buildType2Tx(PREP);
  assert.equal(tx.type, "0x2");
  assert.equal(tx.chainId, "0x1");
  assert.equal(tx.from.toLowerCase(), OWNER.toLowerCase());
  assert.equal(tx.to, POOL);
  assert.equal(tx.value, "0x0");
  assert.equal(tx.data, mod.expectedBorrowData());
  assert.equal(tx.nonce, "0xc");
  assert.equal(tx.gas, "0x33450");
  assert.equal(tx.maxFeePerGas, "0xb2d05e00");
  assert.equal(tx.maxPriorityFeePerGas, "0x3b9aca00");
  assert.deepEqual(tx.accessList, []);
  for (const key of ["nonce", "gasLimit", "baseFeePerGas", "maxPriorityFeePerGas", "maxFeePerGas", "blockNumber", "blockHash"]) {
    const p = Object.assign({}, PREP);
    delete p[key];
    assert.equal(mod.validatePreparedFields(p).ok, false, "missing " + key);
    assert.throws(() => mod.buildType2Tx(p));
  }
});

test("12. wrong account and wrong chain block the transaction and wallet connection", () => {
  const wrongAccount = mod.validatePreparedFields(Object.assign({}, PREP, { from: OTHER }));
  assert.equal(wrongAccount.ok, false);
  assert.ok(wrongAccount.errors.some(e => /Owner wallet/.test(e)));
  const wrongChain = mod.validatePreparedFields(Object.assign({}, PREP, { chainId: 5 }));
  assert.equal(wrongChain.ok, false);
  assert.ok(wrongChain.errors.some(e => /chain 1/.test(e)));
  const wrongCalldata = mod.validatePreparedFields(Object.assign({}, PREP, { data: "0x1234" }));
  assert.equal(wrongCalldata.ok, false);
  const walletWrongAccount = mod.validateWalletConnection({ account: OTHER, chainId: 1 });
  assert.equal(walletWrongAccount.ok, false);
  const walletWrongChain = mod.validateWalletConnection({ account: OWNER, chainId: 5 });
  assert.equal(walletWrongChain.ok, false);
  assert.ok(walletWrongChain.errors.some(e => /chain 1/.test(e)));
  assert.equal(mod.validateWalletConnection({ account: OWNER, chainId: 1 }).ok, true);
});

test("13. incomplete transaction fields block signing and are never invented", async () => {
  const full = mod.buildType2Tx(PREP);
  for (const key of ["nonce", "gas", "maxFeePerGas", "maxPriorityFeePerGas"]) {
    const p = Object.assign({}, PREP);
    delete p[key === "gas" ? "gasLimit" : key];
    assert.throws(() => mod.buildType2Tx(p));
    const tx = Object.assign({}, full);
    delete tx[key];
    const provider = fakeProvider("0x02f86b0101");
    const res = await mod.signTransactionOnly(provider, tx);
    assert.equal(res.ok, false);
    assert.equal(res.status, mod.STATUS.NOT_SIGNABLE);
    assert.equal(res.kind, "invalid");
    assert.equal(provider.calls.length, 0);
  }
});

test("14. user rejection and unsupported eth_signTransaction never call a broadcast method", async () => {
  const tx = testTx();
  const rejected = fakeProvider(null, { code: 4001, message: "User rejected the request" });
  const a = await mod.signTransactionOnly(rejected, tx, { expectedSigner: TEST_ADDR });
  assert.equal(a.status, mod.STATUS.PREPARED);
  assert.equal(a.ok, false);
  assert.deepEqual(rejected.calls.map(c => c.method), ["eth_signTransaction"]);
  assert.equal(rejected.calls.some(c => mod.SEND_METHODS.includes(c.method)), false);

  const unsupported = fakeProvider(null, { code: 4200, message: "Method eth_signTransaction is not supported" });
  const b = await mod.signTransactionOnly(unsupported, tx, { expectedSigner: TEST_ADDR });
  assert.equal(b.status, mod.STATUS.NOT_SIGNABLE);
  assert.deepEqual(unsupported.calls.map(c => c.method), ["eth_signTransaction"]);
  assert.equal(unsupported.calls.some(c => mod.SEND_METHODS.includes(c.method)), false);
  for (const method of mod.WALLET_METHODS_USED) assert.equal(mod.SEND_METHODS.includes(method), false);
});

test("15. invalid signed evidence is not accepted as SIGNED and raw bytes are not returned", () => {
  const bad = mod.validateWalletSignatureEvidence("0x02deadbeef", PREP);
  assert.equal(bad.ok, false);
  assert.ok(bad.errors.length > 0);
  assert.equal(Object.prototype.hasOwnProperty.call(bad, "raw"), false);
  const notType2 = mod.validateWalletSignatureEvidence("0x01", PREP);
  assert.equal(notType2.ok, false);
  assert.equal(Object.prototype.hasOwnProperty.call(notType2, "raw"), false);
});


test("16. strict type-2 validation rejects missing type, bad ranges and unsafe numbers", () => {
  const tx = testTx();
  assert.equal(mod.validateType2TxFields(tx, TEST_ADDR).ok, true);
  assert.equal(mod.validateType2TxFields(tx).ok, false);
  const missingType = Object.assign({}, tx);
  delete missingType.type;
  assert.equal(mod.validateType2TxFields(missingType, TEST_ADDR).ok, false);
  assert.equal(mod.validateType2TxFields(Object.assign({}, tx, { type: "0x3" }), TEST_ADDR).ok, false);
  assert.equal(mod.validateType2TxFields(Object.assign({}, tx, { nonce: "0x10000000000000000" }), TEST_ADDR).ok, false);
  assert.equal(mod.validateType2TxFields(Object.assign({}, tx, { gas: "0x0" }), TEST_ADDR).ok, false);
  assert.equal(mod.validateType2TxFields(Object.assign({}, tx, { gas: "0x10000000000000000" }), TEST_ADDR).ok, false);
  assert.equal(mod.validateType2TxFields(Object.assign({}, tx, { maxFeePerGas: "0x" + "1" + "0".repeat(65) }), TEST_ADDR).ok, false);
  assert.equal(mod.validateType2TxFields(Object.assign({}, tx, { maxFeePerGas: "0x1", maxPriorityFeePerGas: "0x2" }), TEST_ADDR).ok, false);
  assert.equal(mod.validateType2TxFields(Object.assign({}, tx, { accessList: [1] }), TEST_ADDR).ok, false);
  const unsafe = mod.validateType2TxFields(Object.assign({}, tx, { nonce: 9007199254740993 }), TEST_ADDR);
  assert.equal(unsafe.ok, false);
  assert.ok(unsafe.errors.some(e => /unsafe JavaScript number/.test(e)));
});

test("17. returned signed transaction verification rejects altered fields and wrong signer", async () => {
  const tx = testTx();
  const raw = buildSignedRaw(tx, TEST_KEY);
  const good = mod.validateWalletSignatureEvidence(raw, tx, TEST_ADDR);
  assert.equal(good.ok, true);
  assert.equal(good.from.toLowerCase(), TEST_ADDR.toLowerCase());

  const wrongSigner = mod.validateWalletSignatureEvidence(buildSignedRaw(tx, 2n), tx, TEST_ADDR);
  assert.equal(wrongSigner.ok, false);
  assert.ok(wrongSigner.errors.some(e => /signer/.test(e)));

  const altered = Object.assign({}, tx, { data: tx.data.slice(0, -1) + (tx.data.endsWith("f") ? "e" : "f") });
  const alteredEv = mod.validateWalletSignatureEvidence(buildSignedRaw(altered, TEST_KEY), tx, TEST_ADDR);
  assert.equal(alteredEv.ok, false);
  assert.ok(alteredEv.errors.some(e => /calldata/.test(e)));

  for (const [key, value, pattern] of [
    ["nonce", "0xd", /nonce/],
    ["gas", "0x33451", /gas limit/],
    ["maxFeePerGas", "0xb2d05e01", /max fee/],
    ["maxPriorityFeePerGas", "0x3b9aca01", /priority fee/]
  ]) {
    const modified = Object.assign({}, tx, { [key]: value });
    const ev = mod.validateWalletSignatureEvidence(buildSignedRaw(modified, TEST_KEY), tx, TEST_ADDR);
    assert.equal(ev.ok, false, key);
    assert.ok(ev.errors.some(e => pattern.test(e)), key);
  }

  const badRes = await mod.signTransactionOnly(fakeProvider(buildSignedRaw(tx, 2n)), tx, { expectedSigner: TEST_ADDR });
  assert.equal(badRes.ok, false);
  assert.equal(badRes.status, mod.STATUS.NOT_SIGNABLE);
  assert.equal(badRes.kind, "invalid");
  assert.equal(badRes.raw, null);
  assert.equal(badRes.broadcast, false);
});

test("18. signature and RLP strictness rejects high-S, bad parity and non-canonical encodings", () => {
  const tx = testTx();
  const highS = mod.validateWalletSignatureEvidence(buildSignedRaw(tx, TEST_KEY, { highS: true }), tx, TEST_ADDR);
  assert.equal(highS.ok, false);
  assert.ok(highS.errors.some(e => /low-S/.test(e)));

  const badParity = mod.validateWalletSignatureEvidence(buildSignedRaw(tx, TEST_KEY, { parityOverride: 2 }), tx, TEST_ADDR);
  assert.equal(badParity.ok, false);
  assert.ok(badParity.errors.some(e => /parity/.test(e)));

  const nonCanonicalSingle = mod.validateWalletSignatureEvidence(
    buildSignedRaw(tx, TEST_KEY, { override: items => { items[0] = [0x81, 0x01]; } }), tx, TEST_ADDR);
  assert.equal(nonCanonicalSingle.ok, false);
  assert.ok(nonCanonicalSingle.errors.some(e => /non-canonical/i.test(e)));

  const nonCanonicalLong = mod.validateWalletSignatureEvidence(
    buildSignedRaw(tx, TEST_KEY, { override: items => { items[1] = [0xb8, 0x01, 0x0c]; } }), tx, TEST_ADDR);
  assert.equal(nonCanonicalLong.ok, false);
  assert.ok(nonCanonicalLong.errors.some(e => /non-canonical/i.test(e)));

  const leadingZero = mod.validateWalletSignatureEvidence(
    buildSignedRaw(tx, TEST_KEY, { override: items => { items[1] = rlpBytes([0x00, 0x0c]); } }), tx, TEST_ADDR);
  assert.equal(leadingZero.ok, false);
  assert.ok(leadingZero.errors.some(e => /leading zero/.test(e)));

  const trailing = mod.validateWalletSignatureEvidence(buildSignedRaw(tx, TEST_KEY) + "00", tx, TEST_ADDR);
  assert.equal(trailing.ok, false);
  assert.ok(trailing.errors.some(e => /trailing/.test(e)));
});

test("19. unsafe JavaScript numbers and chain-ID precision loss are rejected", () => {
  assert.equal(mod.normalizeChainId(1), 1);
  assert.equal(mod.normalizeChainId("0x1"), 1);
  assert.equal(mod.normalizeChainId("1"), 1);
  assert.equal(mod.normalizeChainId(9007199254740993), null);
  assert.equal(mod.normalizeChainId("0x20000000000000"), null);
  assert.equal(mod.normalizeChainId(9007199254740993n), null);
  assert.equal(mod.normalizeChainId(9007199254740991n), 9007199254740991);
  const unsafe = mod.validatePreparedFields(Object.assign({}, PREP, { nonce: 9007199254740993 }));
  assert.equal(unsafe.ok, false);
  assert.ok(unsafe.errors.some(e => /unsafe JavaScript number/.test(e)));
  const unsafeGas = mod.validatePreparedFields(Object.assign({}, PREP, { gasLimit: 9007199254740993 }));
  assert.equal(unsafeGas.ok, false);
});

test("20. signed transaction structure rejects bad target, value, chain and fees", () => {
  const tx = testTx();
  for (const [changes, pattern] of [
    [{ to: OTHER }, /target/],
    [{ value: "0x1" }, /value/],
    [{ chainId: "0x5" }, /chain/],
    [{ maxFeePerGas: "0xb2d05e01" }, /max fee/],
    [{ maxPriorityFeePerGas: "0x3b9aca01" }, /priority fee/]
  ]) {
    const signedTx = Object.assign({}, tx, changes);
    const ev = mod.validateWalletSignatureEvidence(buildSignedRaw(signedTx, TEST_KEY), tx, TEST_ADDR);
    assert.equal(ev.ok, false, JSON.stringify(changes));
    assert.ok(ev.errors.some(e => pattern.test(e)), JSON.stringify(changes));
  }
});

test("21. signTransactionOnly verifies returned raw before assigning SIGNED", async () => {
  const tx = testTx();
  const raw = buildSignedRaw(tx, TEST_KEY);
  const provider = fakeProvider(raw);
  const ok = await mod.signTransactionOnly(provider, tx, { expectedSigner: TEST_ADDR });
  assert.equal(ok.ok, true);
  assert.equal(ok.status, mod.STATUS.SIGNED_NO_BROADCAST);
  assert.equal(ok.raw, raw);
  assert.deepEqual(provider.calls.map(c => c.method), ["eth_signTransaction"]);

  const badProvider = fakeProvider(buildSignedRaw(tx, TEST_KEY, { highS: true }));
  const bad = await mod.signTransactionOnly(badProvider, tx, { expectedSigner: TEST_ADDR });
  assert.equal(bad.ok, false);
  assert.equal(bad.status, mod.STATUS.NOT_SIGNABLE);
  assert.equal(bad.kind, "invalid");
  assert.equal(bad.raw, null);
  assert.match(bad.error, /did not verify/);
  assert.deepEqual(badProvider.calls.map(c => c.method), ["eth_signTransaction"]);
  assert.equal(badProvider.calls.some(c => mod.SEND_METHODS.includes(c.method)), false);
});

test("23. unsigned raw hex (stop-send) is 0x02 || RLP and its hash is keccak256 of it", () => {
  const un = mod.unsignedType2Raw(PREP);
  assert.ok(un.rawHex.startsWith("0x02"));
  assert.equal(hexToBytes(un.rawHex)[0], 0x02);
  assert.equal(un.bytes, hexToBytes(un.rawHex).length);
  assert.equal(un.hash, "0x" + mod.keccak256Bytes(hexToBytes(un.rawHex)));
  assert.equal(un.fields.chainId, 1);
  assert.equal(un.fields.nonce, "0xc");
  assert.equal(un.fields.gasLimit, "0x33450");
  assert.equal(un.fields.maxPriorityFeePerGas, "0x3b9aca00");
  assert.equal(un.fields.maxFeePerGas, "0xb2d05e00");
  assert.equal(un.fields.to.toLowerCase(), POOL.toLowerCase());
  assert.equal(un.fields.value, "0x0");
  assert.equal(un.fields.data.toLowerCase(), mod.expectedBorrowData().toLowerCase());
  assert.equal(un.fields.dataLength, (mod.expectedBorrowData().length - 2) / 2);
  assert.equal(un.fields.accessList, 0);
  assert.throws(() => mod.unsignedType2Raw(Object.assign({}, PREP, { gasLimit: undefined })));
});

test("22. STATUS has no EXECUTED value and valid evidence reports verified fields", () => {
  assert.deepEqual(Object.keys(mod.STATUS).sort(), ["NOT_SIGNABLE", "PREPARED", "SIGNED_NO_BROADCAST"]);
  assert.equal(Object.prototype.hasOwnProperty.call(mod.STATUS, "EXECUTED"), false);
  const tx = testTx();
  const raw = buildSignedRaw(tx, TEST_KEY);
  const ev = mod.validateWalletSignatureEvidence(raw, tx, TEST_ADDR);
  assert.equal(ev.ok, true);
  assert.equal(ev.from.toLowerCase(), TEST_ADDR.toLowerCase());
  assert.equal(ev.fields.chainId, 1);
  assert.equal(ev.fields.to.toLowerCase(), POOL.toLowerCase());
  assert.equal(ev.fields.value, "0");
  assert.equal(ev.fields.dataLength, (mod.expectedBorrowData().length - 2) / 2);
  assert.ok(ev.signature.parity === "0" || ev.signature.parity === "1");
  assert.ok(ev.signature.rBytes >= 1 && ev.signature.rBytes <= 32);
  assert.ok(ev.signature.sBytes >= 1 && ev.signature.sBytes <= 32);
});
