"use strict";
/* Readiness core tests. Run from the repository root:
 *   node --test system-readiness/readiness.test.cjs
 * All RPC and storage inputs are isolated fixtures; no wallet, no live RPC and no transaction.
 */
const test = require("node:test");
const assert = require("node:assert/strict");
const fs = require("node:fs");
const path = require("node:path");
const core = require("./readiness-core.js");

const PAGE = fs.readFileSync(path.join(__dirname, "index.html"), "utf8");
const CORE_SRC = fs.readFileSync(path.join(__dirname, "readiness-core.js"), "utf8");
const OWNER = "0xc82a59594560a3010f336ebe2e9cc4794dcd46cf";
const OTHER = "0x1111111111111111111111111111111111111111";
const NOW = Date.parse("2026-12-19T12:00:00Z");

function fakeResponse(body, status, badJson) {
  return {
    ok: (status || 200) >= 200 && (status || 200) < 300,
    status: status || 200,
    json: async function () { if (badJson) throw new Error("bad json"); return body; }
  };
}
function fakeAbortController() {
  const listeners = [];
  const signal = { aborted: false, addEventListener: function (ev, fn) { if (ev === "abort") listeners.push(fn); } };
  return { signal: signal, abort: function () { signal.aborted = true; listeners.forEach(function (fn) { fn(); }); } };
}
function fakeStorage(initial) {
  const data = Object.assign({}, initial || {});
  return {
    getItem: function (k) { return Object.prototype.hasOwnProperty.call(data, k) ? data[k] : null; },
    setItem: function (k, v) { data[k] = String(v); },
    removeItem: function (k) { delete data[k]; }
  };
}

function gate(id, status, evidence) {
  return { id: id, name: "Gate " + id, status: status, evidence: evidence, need: "need " + id,
    block: 100, readAt: "2026-12-19T13:00:00Z", reason: null, remediation: null };
}
function validReport(overrides) {
  const base = {
    schema: "ewb-readiness-report/v1",
    targetCommit: null,
    generatedAt: "2026-12-19T13:00:00Z",
    chain: { id: 1, expectedId: 1, name: "Ethereum Mainnet", pinnedBlock: 100 },
    chainId: 1,
    foundry: { build: "not run", test: "not run", ringfence: "not run", verifyV3: "not run", evidence: null, note: "not read" },
    defects: ["F-1"],
    defectsNote: "recorded",
    determinism: { variableFields: ["generatedAt"], stableFields: ["values"] },
    pinnedBlock: 100,
    blockTimestamp: "2026-12-19T12:59:00Z",
    rpc: "https://cloudflare-eth.com",
    rpcIsPublic: true,
    rpcFallback: "https://ethereum-rpc.publicnode.com",
    rpcTimeoutMs: 15000,
    rpcEndpointsUsed: ["https://cloudflare-eth.com"],
    rpcEndpointSuccesses: { "https://cloudflare-eth.com": 1 },
    rpcEndpointFailures: {},
    rpcFallbackUsed: false,
    rpcFallbackAttempted: false,
    readAt: "2026-12-19T13:00:00Z",
    readsAnswered: 1,
    readsUnavailable: 0,
    targetUsdc: "5000",
    operator: { name: null, confirmed: false, confirmedAt: null, delegatee: null, delegateeName: null,
      amountUsdc: "5000", deadline: null, source: "local operator record", statement: null, errors: [] },
    claimedBasis: "No 5,000 USDC drawdown is authorised by this report.",
    verdict: "NOT READY — 0 gate(s) failed, 1 open",
    gates: [gate(1, "PASS", "ok")],
    reads: [{ section: "Chain", label: "eth_chainId", contract: "RPC", call: "eth_chainId", args: "",
      block: null, blockScope: "latest", readAt: "2026-12-19T13:00:00Z", status: "read", detail: null,
      endpoint: "https://cloudflare-eth.com", attempts: [{ endpoint: "https://cloudflare-eth.com", ok: true }],
      hasValue: true, value: "0x1" }],
    values: { "results.example": { status: "read", value: "1" } },
    comparison: { previousGeneratedAt: null, previousPinnedBlock: null, changed: { gates: [], values: [] } },
    knownUnavailable: [],
    authorisation: { drawdownAuthorised: false, signedBy: null, walletAction: "none" }
  };
  return Object.assign(base, overrides || {});
}
function clone(v) { return JSON.parse(JSON.stringify(v)); }
function operatorRecord(overrides) {
  return Object.assign({
    schema: "ewb-operator-confirmation/v1",
    name: "Operator",
    delegateeName: "Owner wallet",
    delegatee: OWNER,
    amountUsdc: "5000",
    deadline: "2026-12-19T13:00:00Z",
    confirmed: true,
    confirmedAt: "2026-12-19T12:00:00Z",
    statement: "explicit"
  }, overrides || {});
}

test("1. RPC timeout aborts primary and falls back", async () => {
  const fetchImpl = function (url, opts) {
    if (url === "https://primary") {
      return new Promise(function (_, reject) {
        if (opts.signal) opts.signal.addEventListener("abort", function () { reject(new Error("aborted")); });
      });
    }
    return Promise.resolve(fakeResponse({ jsonrpc: "2.0", id: 1, result: "0x1" }));
  };
  const client = core.createRpcClient({ choices: ["https://primary", "https://fallback"], timeoutMs: 10,
    fetchImpl: fetchImpl, AbortControllerImpl: fakeAbortController });
  const r = await client.rpc("eth_chainId", []);
  assert.equal(r.ok, true);
  assert.equal(r.endpoint, "https://fallback");
  assert.equal(r.attempts.length, 2);
  assert.match(r.attempts[0].error, /timeout/);
  assert.equal(client.stats().used["https://fallback"], 1);
  assert.equal(client.stats().failed["https://primary"], 1);
});

test("2. RPC primary failure falls back", async () => {
  const fetchImpl = function (url) {
    if (url === "https://primary") return Promise.reject(new Error("network down"));
    return Promise.resolve(fakeResponse({ result: "0x1" }));
  };
  const client = core.createRpcClient({ choices: ["https://primary", "https://fallback"], fetchImpl: fetchImpl });
  const r = await client.rpc("eth_chainId", []);
  assert.equal(r.ok, true);
  assert.equal(r.endpoint, "https://fallback");
  assert.deepEqual(client.stats(), { used: { "https://fallback": 1 }, failed: { "https://primary": 1 } });
});

test("3. HTTP errors trigger fallback", async () => {
  const fetchImpl = function (url) {
    if (url === "https://primary") return Promise.resolve(fakeResponse({}, 429));
    return Promise.resolve(fakeResponse({ result: "0x2" }));
  };
  const client = core.createRpcClient({ choices: ["https://primary", "https://fallback"], fetchImpl: fetchImpl });
  const r = await client.rpc("eth_chainId", []);
  assert.equal(r.ok, true);
  assert.equal(r.endpoint, "https://fallback");
  assert.match(r.attempts[0].error, /HTTP 429/);
});

test("4. Malformed JSON triggers fallback", async () => {
  const fetchImpl = function (url) {
    if (url === "https://primary") return Promise.resolve(fakeResponse({}, 200, true));
    return Promise.resolve(fakeResponse({ result: "0x3" }));
  };
  const client = core.createRpcClient({ choices: ["https://primary", "https://fallback"], fetchImpl: fetchImpl });
  const r = await client.rpc("eth_chainId", []);
  assert.equal(r.ok, true);
  assert.equal(r.endpoint, "https://fallback");
  assert.match(r.attempts[0].error, /JSON/);
});

test("5. Rate-limit errors trigger fallback", async () => {
  const fetchImpl = function (url) {
    if (url === "https://primary") return Promise.resolve(fakeResponse({ error: { message: "rate limit exceeded" } }));
    return Promise.resolve(fakeResponse({ result: "0x4" }));
  };
  const client = core.createRpcClient({ choices: ["https://primary", "https://fallback"], fetchImpl: fetchImpl });
  const r = await client.rpc("eth_chainId", []);
  assert.equal(r.ok, true);
  assert.equal(r.endpoint, "https://fallback");
  assert.match(r.attempts[0].error, /rate limit/);
});

test("6. Malformed block numbers are rejected", () => {
  assert.equal(core.parseBlockNumber("0x10"), 16);
  assert.equal(core.parseBlockNumber("0xzz"), null);
  assert.equal(core.parseBlockNumber("0x0"), null);
  assert.equal(core.parseBlockNumber(null), null);
});

test("7. Malformed timestamps are rejected", () => {
  assert.equal(core.parseHexTimestamp("0xzz"), null);
  assert.equal(core.parseHexTimestamp("0x0"), null);
  assert.equal(core.parseHexTimestamp("0x" + Math.floor(Date.parse("2026-12-19T00:00:00Z") / 1000).toString(16)), "2026-12-19T00:00:00.000Z");
});

test("8. Endpoint provenance is per read", async () => {
  const fetchImpl = function (url) {
    if (url === "https://primary") return Promise.resolve(fakeResponse({ error: { message: "execution reverted" } }));
    return Promise.resolve(fakeResponse({ result: "0x1" }));
  };
  const client = core.createRpcClient({ choices: ["https://primary", "https://fallback"], fetchImpl: fetchImpl });
  const r = await client.rpc("eth_call", []);
  assert.equal(r.ok, false);
  assert.equal(r.endpoint, "https://primary");
  assert.equal(r.attempts[0].ok, false);
  assert.equal(client.stats().used["https://primary"], undefined);
  assert.equal(client.stats().failed["https://primary"], 1);
});

test("9. Endpoint success and failure counts are separate", async () => {
  let n = 0;
  const fetchImpl = function (url) {
    n++;
    if (url === "https://primary" && n === 1) return Promise.resolve(fakeResponse({}, 500));
    return Promise.resolve(fakeResponse({ result: "0x1" }));
  };
  const client = core.createRpcClient({ choices: ["https://primary", "https://fallback"], fetchImpl: fetchImpl });
  await client.rpc("eth_chainId", []);
  await client.rpc("eth_chainId", []);
  const s = client.stats();
  assert.equal(s.failed["https://primary"], 1);
  assert.equal(s.used["https://primary"], 1);
  assert.equal(s.used["https://fallback"], 1);
});

test("10. Pinned and latest estimate labels are distinct", () => {
  const values = core.collectValues({}, { amount: "5000", baseUnits: "5000000000", ob: "Owner wallet",
    caller: "Owner wallet", block: 100, estimateBlockTag: "latest",
    estimate: { ok: false, error: "execution reverted", endpoint: "https://cloudflare-eth.com", attempts: [] },
    hf: { ok: true, value: 0n } });
  assert.equal(values["simulation.estimateBlockTag"].value, "latest");
  assert.equal(values["simulation.block"].value, 100);
  const report = validReport({ gates: [Object.assign(gate(7, "OPEN", "estimate at node head (latest)"), { estimateBlockTag: "latest" })] });
  assert.equal(core.validateReport(report).ok, true);
});

test("11. Stale state is cleared before a new read", () => {
  assert.match(PAGE, /S\.block = null;[\s\S]*S\.blockTime = null;[\s\S]*S\.at = null;/);
  assert.match(PAGE, /function clearReadUI\(\)/);
  assert.match(PAGE, /clearReadUI\(\);/);
  assert.match(PAGE, /<script src="\/system-readiness\/readiness-core\.js"><\/script>/);
});

test("12. Gate 2 requires an explicit saved operator record", () => {
  assert.equal(core.validateOperatorRecord(null, OWNER, NOW).ok, false);
  assert.equal(core.validateOperatorRecord(operatorRecord({ name: "" }), OWNER, NOW).ok, false);
  assert.equal(core.validateOperatorRecord(operatorRecord({ delegatee: OTHER }), OWNER, NOW).ok, false);
  assert.equal(core.validateOperatorRecord(operatorRecord({ amountUsdc: "4999" }), OWNER, NOW).ok, false);
  assert.equal(core.validateOperatorRecord(operatorRecord({ deadline: "2026-12-19T11:59:00Z" }), OWNER, NOW).ok, false);
  assert.equal(core.validateOperatorRecord(operatorRecord({ deadline: "not-a-date" }), OWNER, NOW).ok, false);
  assert.equal(core.validateOperatorRecord(operatorRecord({ confirmed: false }), OWNER, NOW).ok, false);
  assert.equal(core.validateOperatorRecord(operatorRecord(), OWNER, NOW).ok, true);
  assert.equal(core.validateOperatorRecord(operatorRecord(), OTHER, NOW).ok, false);
  assert.match(PAGE, /ewb-system-readiness-operator\/v1/);
});

test("13. Gate 6 keeps missing evidence open", () => {
  const okCfg = { ok: true, value: { ltv: 8100, threshold: 8400, active: true, frozen: false } };
  const acct = { ok: true, value: { health: 1n << 250n } };
  assert.equal(core.evaluateGate6({ account: acct, sim: null, wethCfg: okCfg, usdcCfg: okCfg }).state, "open");
  assert.equal(core.evaluateGate6({ account: { ok: false, error: "reverted" }, sim: null, wethCfg: okCfg, usdcCfg: okCfg }).state, "open");
  assert.equal(core.evaluateGate6({ account: acct, sim: { hf: { ok: false, error: "missing" } }, wethCfg: okCfg, usdcCfg: okCfg }).state, "open");
});

test("14. Gate 6 health-factor boundary", () => {
  const okCfg = { ok: true, value: { ltv: 8100, threshold: 8400, active: true, frozen: false } };
  const acct = { ok: true, value: { health: 1n << 250n } };
  const atFloor = { hf: { ok: true, value: 1500000000000000000n }, amount: "5000" };
  const below = { hf: { ok: true, value: 1499999999999999999n }, amount: "5000" };
  assert.equal(core.evaluateGate6({ account: acct, sim: atFloor, wethCfg: okCfg, usdcCfg: okCfg }).state, "pass");
  assert.equal(core.evaluateGate6({ account: acct, sim: below, wethCfg: okCfg, usdcCfg: okCfg }).state, "fail");
  assert.equal(core.evaluateGate6({ account: { ok: true, value: { health: 1499999999999999999n } }, sim: null,
    wethCfg: okCfg, usdcCfg: okCfg }).state, "fail");
});

test("15. WETH and USDC reserve failures fail Gate 6", () => {
  const okCfg = { ok: true, value: { ltv: 8100, threshold: 8400, active: true, frozen: false } };
  const acct = { ok: true, value: { health: 1n << 250n } };
  const sim = { hf: { ok: true, value: 2000000000000000000n }, amount: "5000" };
  assert.equal(core.evaluateGate6({ account: acct, sim: sim,
    wethCfg: { ok: true, value: { ltv: 8100, threshold: 8400, active: false, frozen: false } }, usdcCfg: okCfg }).state, "fail");
  assert.equal(core.evaluateGate6({ account: acct, sim: sim, wethCfg: okCfg,
    usdcCfg: { ok: true, value: { ltv: 0, threshold: 7800, active: true, frozen: true } } }).state, "fail");
});

test("16. creditBridge reverting read stays unavailable, never zero", () => {
  const values = core.collectValues({ wiring: { mintVaultBridge: { ok: false, error: "execution reverted" } } }, null);
  assert.deepEqual(values["results.wiring.mintVaultBridge"], { status: "unavailable", value: null, error: "execution reverted" });
  assert.match(PAGE, /knownUnavailable/);
  assert.match(PAGE, /no gate consumes it/);
});

test("17. Report schema validation", () => {
  assert.equal(core.validateReport(validReport()).ok, true);
  assert.equal(core.validateReport(validReport({ schema: "v0" })).ok, false);
  const missing = clone(validReport()); delete missing.pinnedBlock;
  assert.equal(core.validateReport(missing).ok, false);
  assert.equal(core.validateReport(validReport({ readAt: "bad-date" })).ok, false);
  assert.equal(core.validateReport(validReport({ authorisation: { drawdownAuthorised: true, signedBy: null, walletAction: "none" } })).ok, false);
  assert.equal(core.validateReport(validReport({ reads: [] })).ok, false);
  assert.equal(core.validateReport(validReport({ values: { x: { status: "unavailable", value: 0 } } })).ok, false);
});

test("18. Comparison engine covers gates, evidence and values", () => {
  const prev = validReport({ pinnedBlock: 99, values: { a: { status: "read", value: "1" } }, gates: [gate(1, "PASS", "old"), gate(2, "OPEN", "old2")] });
  assert.equal(core.compareReports(validReport(), null).changed.gates.length, 0);
  assert.equal(core.compareReports(validReport(), prev).previousPinnedBlock, 99);
  const same = core.compareReports(prev, clone(prev));
  assert.equal(same.changed.gates.length, 0);
  assert.equal(same.changed.values.length, 0);
  const status = core.compareReports(validReport({ gates: [gate(1, "FAIL", "old")] }), prev);
  assert.equal(status.changed.gates[0].statusChanged, true);
  const evidence = core.compareReports(validReport({ gates: [gate(1, "PASS", "new")] }), prev);
  assert.equal(evidence.changed.gates[0].statusChanged, false);
  assert.equal(evidence.changed.gates[0].evidenceChanged, true);
  const added = core.compareReports(validReport({ gates: [gate(1, "PASS", "old"), gate(3, "OPEN", "new")] }), prev);
  assert.ok(added.changed.gates.some(function (g) { return g.id === 3 && g.added; }));
  const removed = core.compareReports(validReport({ gates: [gate(1, "PASS", "old")] }), prev);
  assert.ok(removed.changed.gates.some(function (g) { return g.id === 2 && g.removed; }));
  const val = core.compareReports(validReport({ values: { a: { status: "read", value: "2" }, b: { status: "read", value: "3" } } }), prev);
  assert.ok(val.changed.values.some(function (v) { return v.key === "a" && v.valueChanged; }));
  assert.ok(val.changed.values.some(function (v) { return v.key === "b" && v.added; }));
  const unavailToAvail = core.compareReports(validReport({ values: { a: { status: "read", value: "1" } } }),
    validReport({ values: { a: { status: "unavailable", value: null, error: "x" } } }));
  assert.equal(unavailToAvail.changed.values[0].statusChanged, true);
  const sameUnavail = core.compareReports(validReport({ values: { a: { status: "unavailable", value: null, error: "x" } } }),
    validReport({ values: { a: { status: "unavailable", value: null, error: "x" } } }));
  assert.equal(sameUnavail.changed.values.length, 0);
  const orderA = core.compareReports(validReport({ values: { a: { status: "read", value: "1" }, b: { status: "read", value: "2" } } }), prev);
  const orderB = core.compareReports(validReport({ values: { b: { status: "read", value: "2" }, a: { status: "read", value: "1" } } }), prev);
  assert.equal(core.stable(orderA.changed), core.stable(orderB.changed));
});

test("19. Local storage failures and retention", () => {
  const key = "test-store";
  const storage = fakeStorage();
  assert.equal(core.saveReportStore(storage, key, [validReport()]).ok, true);
  const loaded = core.loadReportStore(storage, key);
  assert.equal(loaded.ok, true);
  assert.equal(loaded.history.length, 1);
  assert.equal(core.loadReportStore(fakeStorage({ [key]: "{bad" }), key).ok, false);
  assert.equal(core.loadReportStore(fakeStorage({ [key]: JSON.stringify({ schema: "wrong", history: [] }) }), key).ok, false);
  assert.equal(core.loadReportStore(fakeStorage({ [key]: JSON.stringify({ schema: core.REPORT_STORE_SCHEMA,
    history: [validReport({ schema: "old" })] }) }), key).ok, false);
  assert.equal(core.saveReportStore({ setItem: function () { throw new Error("quota"); } }, key, []).ok, false);
  assert.equal(core.loadReportStore({ getItem: function () { throw new Error("blocked"); } }, key).ok, false);
  let history = [];
  for (let i = 0; i < 13; i++) history = core.storeReportEntry(history, validReport({ pinnedBlock: i + 1 }), 12).history;
  assert.equal(history.length, 12);
  assert.equal(history[0].pinnedBlock, 13);
  const same = core.storeReportEntry([validReport({ pinnedBlock: 100 })], validReport({ pinnedBlock: 100 }), 12);
  assert.equal(same.replacedSame, true);
  assert.equal(same.history.length, 1);
});

test("20. Authorisation invariants stay locked", () => {
  assert.deepEqual(core.authorisation(), { drawdownAuthorised: false, signedBy: null, walletAction: "none" });
  assert.equal(core.validateAuthorisation(validReport()).ok, true);
  assert.equal(core.validateAuthorisation(validReport({ authorisation: { drawdownAuthorised: true, signedBy: null, walletAction: "none" } })).ok, false);
  assert.equal(core.validateAuthorisation(validReport({ authorisation: { drawdownAuthorised: false, signedBy: OWNER, walletAction: "none" } })).ok, false);
  assert.equal(core.validateAuthorisation(validReport({ authorisation: { drawdownAuthorised: false, signedBy: null, walletAction: "sign" } })).ok, false);
  assert.equal(/drawdownAuthorised\s*:\s*true/.test(PAGE), false);
  assert.match(PAGE, /authorisation:\s*CORE\.authorisation\(\)/);
});

test("21. Security escaping and no unintended submission", () => {
  assert.equal(core.escapeHtml('<img src=x onerror="alert(1)">'), "&lt;img src=x onerror=&quot;alert(1)&quot;&gt;");
  assert.equal(PAGE.includes("CORE.escapeHtml"), true);
  for (const src of [PAGE, CORE_SRC]) {
    assert.equal(/\beval\s*\(/.test(src), false);
    assert.equal(/new\s+Function\s*\(/.test(src), false);
    assert.equal(/document\.cookie/.test(src), false);
    assert.equal(/sendBeacon/.test(src), false);
    assert.equal(/XMLHttpRequest/.test(src), false);
    assert.equal(/window\.ethereum/.test(src), false);
    assert.equal(/eth_sendTransaction/.test(src), false);
    assert.equal(/eth_sendRawTransaction/.test(src), false);
    assert.equal(/eth_requestAccounts/.test(src), false);
  }
  assert.doesNotMatch(PAGE, /override with \?rpc=/);
  assert.match(PAGE, /Allnodes PublicNode/);
  const report = validReport({ operator: { name: '<script>alert(1)</script>', confirmed: false, confirmedAt: null,
    delegatee: null, delegateeName: null, amountUsdc: "5000", deadline: null, source: "local", statement: null, errors: [] } });
  assert.equal(core.validateReport(report).ok, true);
});
