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
  const provider = fakeProvider("0x02f86b0101");
  const req = borrowReq();
  const res = await mod.signTransactionOnly(provider, req);
  assert.equal(res.ok, true);
  assert.equal(res.status, mod.STATUS.SIGNED_NO_BROADCAST);
  assert.equal(res.raw, "0x02f86b0101");
  assert.deepEqual(provider.calls.map(c => c.method), ["eth_signTransaction"]);
  for (const send of mod.SEND_METHODS) {
    assert.equal(provider.calls.some(c => c.method === send), false);
    assert.equal(mod.WALLET_METHODS_USED.includes(send), false);
  }
});

test("8. no transaction hash or successful borrow is displayed from a signature", async () => {
  const provider = fakeProvider("0x02f86b0101");
  const res = await mod.signTransactionOnly(provider, borrowReq());
  assert.equal(res.transactionHash, null);
  assert.equal(res.broadcast, false);
  assert.equal(res.status, mod.STATUS.SIGNED_NO_BROADCAST);
  assert.notEqual(res.status, mod.STATUS.EXECUTED);
  assert.equal(Object.prototype.hasOwnProperty.call(res, "borrowed"), false);
});

test("9. Gate 3, Gate 5, Gate 7 and F-12 to F-14 remain unchanged", async () => {
  assert.deepEqual(mod.KNOWN_BLOCKERS.gates, { 3: "FAIL", 5: "FAIL", 7: "OPEN" });
  assert.deepEqual(Object.keys(mod.KNOWN_BLOCKERS.defects).sort(), ["F-12", "F-13", "F-14"]);
  const before = JSON.stringify(mod.KNOWN_BLOCKERS);
  await mod.signTransactionOnly(fakeProvider("0x02f86b0101"), borrowReq());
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
  const provider = fakeProvider("0x02f86b0101");
  const res = await mod.signTransactionOnly(provider, borrowReq());
  assert.equal(res.ok, true);
  assert.equal(res.status, "SIGNED — NOT BROADCAST");
  assert.notEqual(res.status, "EXECUTED");
  assert.equal(mod.KNOWN_BLOCKERS.gates[3], "FAIL");
  assert.equal(mod.KNOWN_BLOCKERS.gates[5], "FAIL");
  assert.equal(mod.KNOWN_BLOCKERS.gates[7], "OPEN");

  const unsupported = fakeProvider(null, { code: 4200, message: "Method eth_signTransaction is not supported" });
  const unsupportedRes = await mod.signTransactionOnly(unsupported, borrowReq());
  assert.equal(unsupportedRes.ok, false);
  assert.equal(unsupportedRes.status, mod.STATUS.NOT_SIGNABLE);
  assert.equal(unsupportedRes.raw, null);
  assert.deepEqual(unsupported.calls.map(c => c.method), ["eth_signTransaction"]);
  assert.equal(unsupported.calls.some(c => mod.SEND_METHODS.includes(c.method)), false);

  const rejected = fakeProvider(null, { code: 4001, message: "User rejected the request" });
  const rejectedRes = await mod.signTransactionOnly(rejected, borrowReq());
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
  const rejected = fakeProvider(null, { code: 4001, message: "User rejected the request" });
  const a = await mod.signTransactionOnly(rejected, PREP);
  assert.equal(a.status, mod.STATUS.PREPARED);
  assert.equal(a.ok, false);
  assert.deepEqual(rejected.calls.map(c => c.method), ["eth_signTransaction"]);
  assert.equal(rejected.calls.some(c => mod.SEND_METHODS.includes(c.method)), false);

  const unsupported = fakeProvider(null, { code: 4200, message: "Method eth_signTransaction is not supported" });
  const b = await mod.signTransactionOnly(unsupported, PREP);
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
