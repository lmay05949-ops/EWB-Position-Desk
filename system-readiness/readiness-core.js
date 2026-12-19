/* Read-only readiness core: RPC failover, gate rules, report schema and storage.
 * UMD so the page can load it with a script tag and Node tests can require it.
 * It never connects a wallet, signs, broadcasts or authorises a drawdown.
 */
(function (root, factory) {
  if (typeof module === "object" && module.exports) module.exports = factory();
  else root.EWBReadinessCore = factory();
})(typeof globalThis !== "undefined" ? globalThis : this, function () {
  "use strict";

  var REPORT_SCHEMA = "ewb-readiness-report/v1";
  var REPORT_STORE_SCHEMA = "ewb-system-readiness-report-store/v1";
  var OP_SCHEMA = "ewb-operator-confirmation/v1";
  var TARGET_USDC = 5000n * 1000000n;
  var HF_FLOOR = 1500000000000000000n;
  var MAX_HF = 1n << 200n;
  var DEFECT_IDS = ["F-1", "F-2", "F-3", "F-4", "F-5", "F-6", "F-7", "F-8", "F-9", "F-10", "F-11", "F-12", "F-13", "F-14"];

  function isHexQuantity(value) { return typeof value === "string" && /^0x[0-9a-fA-F]+$/.test(value); }
  function parseHexQuantity(value) {
    if (!isHexQuantity(value)) return null;
    var n = parseInt(value, 16);
    return isFinite(n) ? n : null;
  }
  function parseBlockNumber(value) {
    var n = parseHexQuantity(value);
    return n !== null && n > 0 ? n : null;
  }
  function parseHexTimestamp(value) {
    var n = parseHexQuantity(value);
    if (n === null || n <= 0) return null;
    try { return new Date(n * 1000).toISOString(); } catch (e) { return null; }
  }
  function usdcBase(text) {
    var s = String(text == null ? "" : text).trim();
    if (!/^\d+(\.\d{0,6})?$/.test(s)) return null;
    var p = s.split(".");
    var v = BigInt(p[0] + (p[1] || "").padEnd(6, "0"));
    return v > 0n ? v : null;
  }
  function units(v, d) {
    var s = (typeof v === "bigint" ? v : BigInt(v)).toString();
    var neg = s.charAt(0) === "-";
    if (neg) s = s.slice(1);
    s = s.padStart(d + 1, "0");
    var whole = s.slice(0, s.length - d), frac = d ? s.slice(s.length - d).replace(/0+$/, "") : "";
    return (neg ? "-" : "") + whole + (frac ? "." + frac : "");
  }
  function escapeHtml(s) {
    return String(s == null ? "" : s).replace(/[&<>"']/g, function (c) {
      return { "&": "&amp;", "<": "&lt;", ">": "&gt;", "\"": "&quot;", "'": "&#39;" }[c];
    });
  }
  function norm(v) {
    if (typeof v === "bigint") return v.toString();
    if (Array.isArray(v)) return v.map(norm);
    if (v && typeof v === "object") {
      var o = {};
      Object.keys(v).sort().forEach(function (k) { if (v[k] !== undefined) o[k] = norm(v[k]); });
      return o;
    }
    return (typeof v === "number" && !isFinite(v)) ? null : v;
  }
  function stable(v) { return JSON.stringify(norm(v)); }
  function isAddress(value) { return typeof value === "string" && /^0x[0-9a-fA-F]{40}$/.test(value); }
  function isTimestamp(value) { return typeof value === "string" && isFinite(Date.parse(value)); }

  function authorisation() {
    return { drawdownAuthorised: false, signedBy: null, walletAction: "none" };
  }
  function validateAuthorisation(report) {
    var errors = [];
    var a = report && report.authorisation;
    if (!a || typeof a !== "object") return { ok: false, errors: ["authorisation is missing"] };
    if (a.drawdownAuthorised !== false) errors.push("drawdownAuthorised must be false");
    if (a.signedBy !== null) errors.push("signedBy must be null");
    if (a.walletAction !== "none") errors.push("walletAction must be \"none\"");
    return { ok: errors.length === 0, errors: errors };
  }

  function createRpcClient(opts) {
    opts = opts || {};
    var choices = (opts.choices || []).slice();
    var timeoutMs = opts.timeoutMs || 15000;
    var fetchImpl = opts.fetchImpl || (typeof fetch === "function" ? fetch.bind(globalThis) : null);
    var AbortImpl = opts.AbortControllerImpl || (typeof AbortController === "function" ? AbortController : null);
    var setT = opts.setTimeoutImpl || setTimeout;
    var clearT = opts.clearTimeoutImpl || clearTimeout;
    var used = {}, failed = {}, id = 0;

    async function rpc(method, params) {
      var attempts = [];
      var last = { ok: false, error: "RPC unreachable", endpoint: null, attempts: attempts };
      function recordFailure(endpoint, error) {
        failed[endpoint] = (failed[endpoint] || 0) + 1;
        attempts.push({ endpoint: endpoint, ok: false, error: error });
        last = { ok: false, error: error, endpoint: null, attempts: attempts };
      }
      for (var i = 0; i < choices.length; i++) {
        var endpoint = choices[i];
        var controller = AbortImpl ? new AbortImpl() : null;
        var timedOut = false;
        var timer = controller ? setT(function () { timedOut = true; controller.abort(); }, timeoutMs) : null;
        try {
          var request = { method: "POST", cache: "no-store", headers: { "content-type": "application/json" },
            body: JSON.stringify({ jsonrpc: "2.0", id: ++id, method: method, params: params || [] }) };
          if (controller) request.signal = controller.signal;
          var res = await fetchImpl(endpoint, request);
          if (!res || !res.ok) { recordFailure(endpoint, "RPC HTTP " + (res ? res.status : "no response")); continue; }
          var data;
          try { data = await res.json(); } catch (e) { recordFailure(endpoint, "RPC did not answer JSON"); continue; }
          if (data && data.error) {
            var msg = data.error.message || "RPC error";
            recordFailure(endpoint, msg);
            if (i + 1 < choices.length && /rate|limit|too many|busy|capacity|timeout/i.test(msg)) continue;
            last.endpoint = endpoint;
            return last;
          }
          used[endpoint] = (used[endpoint] || 0) + 1;
          attempts.push({ endpoint: endpoint, ok: true });
          return { ok: true, result: data.result, endpoint: endpoint, attempts: attempts };
        } catch (e) {
          var err = (timedOut || (controller && controller.signal && controller.signal.aborted))
            ? "RPC timeout after " + Math.round(timeoutMs / 1000) + " s"
            : "RPC unreachable (" + (e && e.message ? e.message : "fetch failed") + ")";
          recordFailure(endpoint, err);
          continue;
        } finally {
          if (timer) clearT(timer);
        }
      }
      return last;
    }
    return {
      choices: choices.slice(),
      timeoutMs: timeoutMs,
      rpc: rpc,
      reset: function () { used = {}; failed = {}; },
      stats: function () { return { used: Object.assign({}, used), failed: Object.assign({}, failed) }; }
    };
  }

  function validateOperatorRecord(record, expectedDelegatee, now) {
    var errors = [];
    var nowMs = typeof now === "number" ? now : Date.now();
    if (!record || typeof record !== "object") return { ok: false, errors: ["no operator confirmation record saved"], record: record || null };
    if (record.schema !== OP_SCHEMA) errors.push("record schema is not " + OP_SCHEMA);
    if (record.confirmed !== true) errors.push("explicit confirmation is not recorded");
    if (!record.name || !String(record.name).trim()) errors.push("operator name is missing");
    if (!record.confirmedAt || !isTimestamp(record.confirmedAt)) errors.push("confirmation timestamp is missing or invalid");
    if (!expectedDelegatee) errors.push("selected onBehalfOf is not a known account");
    if (!record.delegatee || !isAddress(record.delegatee)) errors.push("confirmed delegatee address is missing or invalid");
    else if (expectedDelegatee && String(record.delegatee).toLowerCase() !== String(expectedDelegatee).toLowerCase()) {
      errors.push("confirmed delegatee does not match the selected onBehalfOf account");
    }
    var amount = usdcBase(record.amountUsdc);
    if (amount === null) errors.push("confirmed amount is missing or not a USDC amount");
    else if (amount !== TARGET_USDC) errors.push("confirmed amount is not exactly 5,000 USDC");
    if (!record.deadline || !isTimestamp(record.deadline)) errors.push("deadline is missing or not a valid date");
    else if (Date.parse(record.deadline) <= nowMs) errors.push("deadline is not in the future");
    return { ok: errors.length === 0, errors: errors, record: record };
  }

  function evaluateGate6(input) {
    input = input || {};
    var account = input.account, sim = input.sim, wethCfg = input.wethCfg, usdcCfg = input.usdcCfg;
    var failures = [], unavailable = [], parts = [];
    var state = "open";

    if (account && account.ok && account.value) {
      var hfNow = BigInt(account.value.health);
      var noDebt = hfNow > MAX_HF;
      var hfNowText = noDebt ? "∞ (no debt)" : units(hfNow, 18);
      var failed = !noDebt && hfNow < HF_FLOOR;
      if (failed) failures.push("current health factor below 1.5e18");
      parts.push({ text: "current health factor " + hfNowText, unavailable: false, failed: failed });
    } else {
      unavailable.push("current health factor");
      parts.push({ text: "current health factor Unavailable", unavailable: true, failed: false });
    }

    if (sim && sim.hf && sim.hf.ok) {
      var hfProj = BigInt(sim.hf.value);
      var failedProj = hfProj < HF_FLOOR;
      if (failedProj) failures.push("projected health factor below 1.5e18");
      parts.push({ text: "projected health factor " + units(hfProj, 18) + " after " + sim.amount + " USDC draw", unavailable: false, failed: failedProj });
    } else if (sim && sim.hf) {
      unavailable.push("projected health factor");
      parts.push({ text: "projected health factor Unavailable", unavailable: true, failed: false });
    } else {
      unavailable.push("projected health factor");
      parts.push({ text: "projected health factor not simulated", unavailable: true, failed: false });
    }

    function reserve(cfg, symbol) {
      if (!cfg || !cfg.ok || !cfg.value) {
        unavailable.push(symbol + " reserve");
        parts.push({ text: symbol + " reserve Unavailable", unavailable: true, failed: false });
        return;
      }
      var bad = !cfg.value.active || cfg.value.frozen;
      if (bad) failures.push(symbol + " reserve inactive or frozen");
      parts.push({ text: symbol + " reserve LTV " + cfg.value.ltv + " bps, threshold " + cfg.value.threshold +
        " bps, active " + cfg.value.active + ", frozen " + cfg.value.frozen + (bad ? " — failed condition" : ""),
        unavailable: false, failed: bad });
    }
    reserve(wethCfg, "WETH");
    reserve(usdcCfg, "USDC");

    state = failures.length ? "fail" : (unavailable.length ? "open" : "pass");
    return { state: state, failures: failures, unavailable: unavailable, parts: parts };
  }

  function isCallResult(node) {
    if (!node || typeof node !== "object" || Array.isArray(node)) return false;
    var keys = Object.keys(node);
    if (keys.indexOf("ok") === -1 || typeof node.ok !== "boolean") return false;
    return keys.every(function (k) { return k === "ok" || k === "value" || k === "error"; });
  }
  function collectValues(results, sim) {
    var out = {};
    function walk(node, path) {
      if (!node || typeof node !== "object") return;
      if (isCallResult(node)) {
        if (node.ok && node.value && typeof node.value === "object" && !Array.isArray(node.value)) {
          Object.keys(node.value).forEach(function (k) {
            out[(path ? path + "." : "") + k] = { status: "read", value: norm(node.value[k]) };
          });
        } else if (node.ok) {
          out[path || "result"] = { status: "read", value: norm(node.value) };
        } else {
          out[path || "result"] = { status: "unavailable", value: null, error: node.error || "unavailable" };
        }
        return;
      }
      if (Array.isArray(node)) {
        node.forEach(function (item, i) {
          var name = item && typeof item === "object" && item.symbol ? item.symbol : String(i);
          walk(item, path + "[" + name + "]");
        });
        return;
      }
      Object.keys(node).forEach(function (k) { walk(node[k], path ? path + "." + k : k); });
    }
    walk(results || {}, "results");
    if (sim) {
      out["simulation.amount"] = { status: "read", value: sim.amount };
      out["simulation.baseUnits"] = { status: "read", value: sim.baseUnits };
      out["simulation.onBehalfOf"] = { status: "read", value: sim.ob };
      out["simulation.caller"] = { status: "read", value: sim.caller };
      out["simulation.block"] = { status: "read", value: sim.block };
      out["simulation.estimateBlockTag"] = { status: "read", value: sim.estimateBlockTag || "latest" };
      out["simulation.estimateEndpoint"] = sim.estimate && sim.estimate.endpoint
        ? { status: "read", value: sim.estimate.endpoint }
        : { status: "unavailable", value: null, error: "no endpoint recorded" };
      out["simulation.estimate"] = sim.estimate && sim.estimate.ok
        ? { status: "read", value: BigInt(sim.estimate.value).toString() }
        : { status: "unavailable", value: null, error: sim.estimate && sim.estimate.error ? sim.estimate.error : "unavailable" };
      out["simulation.healthFactor"] = sim.hf && sim.hf.ok
        ? { status: "read", value: BigInt(sim.hf.value).toString() }
        : { status: "unavailable", value: null, error: sim.hf && sim.hf.error ? sim.hf.error : "unavailable" };
    } else {
      out["simulation.estimate"] = { status: "unavailable", value: null, error: "not simulated" };
      out["simulation.healthFactor"] = { status: "unavailable", value: null, error: "not simulated" };
    }
    return out;
  }

  function compareReports(current, previous) {
    var out = {
      previousGeneratedAt: previous && previous.generatedAt ? previous.generatedAt : null,
      previousPinnedBlock: previous && previous.pinnedBlock !== undefined && previous.pinnedBlock !== null ? previous.pinnedBlock : null,
      changed: { gates: [], values: [] }
    };
    if (!previous) return out;
    var prevGates = {}, curGates = {};
    (previous.gates || []).forEach(function (g) { if (g && g.id !== undefined) prevGates[g.id] = g; });
    (current.gates || []).forEach(function (g) { if (g && g.id !== undefined) curGates[g.id] = g; });
    var gateIds = Object.keys(prevGates).concat(Object.keys(curGates)).filter(function (id, i, a) { return a.indexOf(id) === i; });
    gateIds.sort(function (a, b) { return Number(a) - Number(b); });
    gateIds.forEach(function (id) {
      var p = prevGates[id] || null, c = curGates[id] || null;
      var statusChanged = !p || !c || p.status !== c.status;
      var evidenceChanged = !p || !c || stable(p.evidence) !== stable(c.evidence) || stable(p.need) !== stable(c.need);
      if (statusChanged || evidenceChanged) {
        out.changed.gates.push({
          id: Number(id), name: c ? c.name : (p ? p.name : ""),
          previous: p ? p.status : null, current: c ? c.status : null,
          previousStatus: p ? p.status : null, currentStatus: c ? c.status : null,
          previousEvidence: p ? (p.evidence || "") : null, currentEvidence: c ? (c.evidence || "") : null,
          statusChanged: statusChanged, evidenceChanged: evidenceChanged,
          added: !p, removed: !c
        });
      }
    });
    var pv = previous.values || {}, cv = current.values || {};
    var keys = Object.keys(cv);
    Object.keys(pv).forEach(function (k) { if (keys.indexOf(k) === -1) keys.push(k); });
    keys.sort().forEach(function (k) {
      var a = pv[k], b = cv[k];
      if (stable(a) !== stable(b)) {
        out.changed.values.push({
          key: k, previous: a || null, current: b || null,
          added: !a, removed: !b,
          statusChanged: !!(a && b && a.status !== b.status),
          valueChanged: !!(a && b && stable(a.value) !== stable(b.value))
        });
      }
    });
    return out;
  }

  function validateReport(report) {
    var errors = [];
    function bad(msg) { errors.push(msg); }
    function requireString(v, name, nullable) {
      if (v === null && nullable) return;
      if (typeof v !== "string") bad(name + " must be a string" + (nullable ? " or null" : ""));
    }
    function requireTimestamp(v, name, nullable) {
      if (v === null && nullable) return;
      if (!isTimestamp(v)) bad(name + " must be a valid timestamp" + (nullable ? " or null" : ""));
    }
    if (!report || typeof report !== "object") return { ok: false, errors: ["report is missing"] };
    if (report.schema !== REPORT_SCHEMA) bad("unsupported schema: " + String(report.schema));
    if (!Object.prototype.hasOwnProperty.call(report, "targetCommit")) bad("targetCommit is missing");
    else if (report.targetCommit !== null && !(typeof report.targetCommit === "string" && /^[0-9a-f]{7,40}$/i.test(report.targetCommit))) bad("targetCommit must be null or a commit hash");
    if (!report.chain || typeof report.chain !== "object") bad("chain is missing");
    else {
      if (report.chain.expectedId !== 1) bad("chain.expectedId must be 1");
      if (!(report.chain.id === null || typeof report.chain.id === "number")) bad("chain.id must be number or null");
    }
    if (!report.foundry || typeof report.foundry !== "object") bad("foundry is missing");
    if (!Array.isArray(report.defects) || report.defects.some(function (d) { return typeof d !== "string"; })) bad("defects must be an array of strings");
    requireTimestamp(report.generatedAt, "generatedAt", false);
    requireTimestamp(report.readAt, "readAt", false);
    if (!(typeof report.pinnedBlock === "number" && isFinite(report.pinnedBlock) && report.pinnedBlock > 0)) bad("pinnedBlock must be a positive number");
    requireTimestamp(report.blockTimestamp, "blockTimestamp", true);
    requireString(report.rpc, "rpc", false);
    if (typeof report.rpcIsPublic !== "boolean") bad("rpcIsPublic must be boolean");
    requireString(report.rpcFallback, "rpcFallback", true);
    if (!(typeof report.rpcTimeoutMs === "number" && report.rpcTimeoutMs > 0)) bad("rpcTimeoutMs must be positive");
    if (!Array.isArray(report.rpcEndpointsUsed) || report.rpcEndpointsUsed.some(function (x) { return typeof x !== "string"; })) bad("rpcEndpointsUsed must be an array of strings");
    if (!report.rpcEndpointSuccesses || typeof report.rpcEndpointSuccesses !== "object") bad("rpcEndpointSuccesses is missing");
    if (!report.rpcEndpointFailures || typeof report.rpcEndpointFailures !== "object") bad("rpcEndpointFailures is missing");
    if (typeof report.rpcFallbackUsed !== "boolean") bad("rpcFallbackUsed must be boolean");
    if (typeof report.rpcFallbackAttempted !== "boolean") bad("rpcFallbackAttempted must be boolean");

    if (!report.operator || typeof report.operator !== "object") bad("operator is missing");
    else {
      if (report.operator.confirmed !== undefined && typeof report.operator.confirmed !== "boolean") bad("operator.confirmed must be boolean");
      if (report.operator.confirmedAt !== null && report.operator.confirmedAt !== undefined) requireTimestamp(report.operator.confirmedAt, "operator.confirmedAt", true);
      if (report.operator.deadline !== null && report.operator.deadline !== undefined) requireTimestamp(report.operator.deadline, "operator.deadline", true);
      if (report.operator.delegatee !== null && report.operator.delegatee !== undefined && !isAddress(report.operator.delegatee)) bad("operator.delegatee must be an address or null");
    }
    if (!Array.isArray(report.gates) || !report.gates.length) bad("gates must be a non-empty array");
    else {
      report.gates.forEach(function (g, i) {
        if (!g || typeof g !== "object") { bad("gates[" + i + "] must be an object"); return; }
        if (typeof g.id !== "number") bad("gates[" + i + "].id must be number");
        if (!["PASS", "FAIL", "OPEN"].includes(g.status)) bad("gates[" + i + "].status is invalid");
        requireString(g.name, "gates[" + i + "].name", false);
        requireString(g.evidence, "gates[" + i + "].evidence", false);
        requireString(g.need, "gates[" + i + "].need", false);
        if (!(g.block === null || typeof g.block === "number")) bad("gates[" + i + "].block must be number or null");
        if (g.readAt !== null) requireTimestamp(g.readAt, "gates[" + i + "].readAt", true);
      });
    }
    if (!Array.isArray(report.reads) || !report.reads.length) bad("reads must be a non-empty array");
    else {
      report.reads.forEach(function (r, i) {
        if (!r || typeof r !== "object") { bad("reads[" + i + "] must be an object"); return; }
        ["section", "label", "contract", "call", "args"].forEach(function (k) { requireString(r[k], "reads[" + i + "]." + k, false); });
        if (!["read", "unavailable"].includes(r.status)) bad("reads[" + i + "].status is invalid");
        if (!(r.block === null || typeof r.block === "number")) bad("reads[" + i + "].block must be number or null");
        if (!(r.blockScope === null || r.blockScope === undefined || typeof r.blockScope === "string")) bad("reads[" + i + "].blockScope must be string or null");
        if (r.readAt !== null) requireTimestamp(r.readAt, "reads[" + i + "].readAt", true);
        if (!(r.endpoint === null || typeof r.endpoint === "string")) bad("reads[" + i + "].endpoint must be string or null");
        if (!Array.isArray(r.attempts)) bad("reads[" + i + "].attempts must be an array");
        if (typeof r.hasValue !== "boolean") bad("reads[" + i + "].hasValue must be boolean");
        if (!Object.prototype.hasOwnProperty.call(r, "value")) bad("reads[" + i + "].value is missing");
      });
    }
    if (!report.values || typeof report.values !== "object") bad("values is missing");
    else {
      Object.keys(report.values).forEach(function (k) {
        var v = report.values[k];
        if (!v || typeof v !== "object") { bad("values[" + k + "] must be an object"); return; }
        if (!["read", "unavailable"].includes(v.status)) bad("values[" + k + "].status is invalid");
        if (!Object.prototype.hasOwnProperty.call(v, "value")) bad("values[" + k + "].value is missing");
        if (v.status === "unavailable" && v.value !== null) bad("values[" + k + "].value must be null when unavailable");
      });
    }
    if (!Array.isArray(report.knownUnavailable)) bad("knownUnavailable must be an array");
    if (!report.comparison || typeof report.comparison !== "object") bad("comparison is missing");
    else {
      if (!report.comparison.changed || !Array.isArray(report.comparison.changed.gates) || !Array.isArray(report.comparison.changed.values)) bad("comparison.changed must contain gates and values arrays");
      if (report.comparison.previousGeneratedAt !== null) requireTimestamp(report.comparison.previousGeneratedAt, "comparison.previousGeneratedAt", true);
    }
    if (!report.determinism || !Array.isArray(report.determinism.variableFields) || !Array.isArray(report.determinism.stableFields)) bad("determinism metadata is missing");
    requireString(report.verdict, "verdict", false);
    requireString(report.claimedBasis, "claimedBasis", false);
    if (typeof report.readsAnswered !== "number") bad("readsAnswered must be number");
    if (typeof report.readsUnavailable !== "number") bad("readsUnavailable must be number");
    if (typeof report.targetUsdc !== "string") bad("targetUsdc must be string");
    var a = validateAuthorisation(report);
    if (!a.ok) a.errors.forEach(function (e) { bad(e); });
    return { ok: errors.length === 0, errors: errors };
  }

  function loadReportStore(storage, key) {
    try {
      var raw = storage.getItem(key);
      if (!raw) return { ok: true, history: [] };
      var data = JSON.parse(raw);
      if (!data || !Array.isArray(data.history) || data.schema !== REPORT_STORE_SCHEMA) {
        return { ok: false, history: [], error: "the saved report store has a wrong shape or schema" };
      }
      var good = [], bad = [];
      data.history.forEach(function (x) { if (x && x.schema === REPORT_SCHEMA) good.push(x); else bad.push(x); });
      if (bad.length) return { ok: false, history: good, error: "stored report has an unsupported schema" };
      return { ok: true, history: good };
    } catch (e) {
      return { ok: false, history: [], error: e && e.message ? e.message : "localStorage read failed" };
    }
  }
  function saveReportStore(storage, key, history) {
    try {
      storage.setItem(key, JSON.stringify({ schema: REPORT_STORE_SCHEMA, history: history }));
      return { ok: true };
    } catch (e) {
      return { ok: false, error: e && e.message ? e.message : "localStorage write failed" };
    }
  }
  function storeReportEntry(history, report, limit) {
    history = Array.isArray(history) ? history.slice() : [];
    var previous = history[0] || null;
    var same = !!(previous && previous.pinnedBlock === report.pinnedBlock && previous.readAt === report.readAt);
    var next = same ? [report].concat(history.slice(1)) : [report].concat(history);
    return { history: next.slice(0, limit || 12), previous: same ? (history[1] || null) : previous, replacedSame: same };
  }

  return Object.freeze({
    REPORT_SCHEMA: REPORT_SCHEMA,
    REPORT_STORE_SCHEMA: REPORT_STORE_SCHEMA,
    OP_SCHEMA: OP_SCHEMA,
    TARGET_USDC: TARGET_USDC,
    HF_FLOOR: HF_FLOOR,
    DEFECT_IDS: DEFECT_IDS,
    isHexQuantity: isHexQuantity,
    parseHexQuantity: parseHexQuantity,
    parseBlockNumber: parseBlockNumber,
    parseHexTimestamp: parseHexTimestamp,
    usdcBase: usdcBase,
    units: units,
    escapeHtml: escapeHtml,
    norm: norm,
    stable: stable,
    isAddress: isAddress,
    isTimestamp: isTimestamp,
    authorisation: authorisation,
    validateAuthorisation: validateAuthorisation,
    createRpcClient: createRpcClient,
    validateOperatorRecord: validateOperatorRecord,
    evaluateGate6: evaluateGate6,
    collectValues: collectValues,
    compareReports: compareReports,
    validateReport: validateReport,
    loadReportStore: loadReportStore,
    saveReportStore: saveReportStore,
    storeReportEntry: storeReportEntry
  });
});
