/* EWB signing-only Aave payloads — local ABI encoding, validation and wallet
 * signing over EIP-1193.  This module never broadcasts: it only builds calldata,
 * validates the pinned reads, and asks the wallet for eth_signTransaction.
 * No send/broadcast method is defined or called here.
 */
(function (root, factory) {
  if (typeof module === "object" && module.exports) module.exports = factory();
  else root.EWBSigningOnly = factory();
})(typeof globalThis !== "undefined" ? globalThis : this, function () {
  "use strict";

  var CHAIN_ID = 1;
  var CHAIN_HEX = "0x1";
  var ADDR = Object.freeze({
    POOL: "0x87870Bca3F3fD6335C3F4ce8392D69350B4fA4E2",
    USDC: "0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48",
    DEBT_USDC: "0x72E95b8931767C79bA4eEe721354d6E99a61D004",
    A_WETH: "0x4d5F47FA6A74757f35C14fD3a6Ef8E3C9BC514E8",
    OWNER: "0xc82A59594560A3010F336ebe2e9CC4794DCD46cf"
  });
  var DRAW_AMOUNT = "5000000000"; // 5,000 USDC at 6 decimals
  var MAX_READ_AGE_MS = 3 * 60 * 60 * 1000; // same 3-hour STALE boundary the pages use
  var SIGS = Object.freeze({
    borrow: "borrow(address,uint256,uint256,uint16,address)",
    approveDelegation: "approveDelegation(address,uint256)"
  });
  var EXPECTED_SELECTORS = Object.freeze({
    borrow: "0xa415bcad",
    approveDelegation: "0xc04a8a10"
  });
  var STATUS = Object.freeze({
    PREPARED: "PREPARED",
    SIGNED_NO_BROADCAST: "SIGNED — NOT BROADCAST",
    NOT_SIGNABLE: "NOT SIGNABLE",
    EXECUTED: "EXECUTED"
  });
  // The signing workflow never changes these audit findings.  They are kept as
  // constants so a signature can never be mistaken for a cleared gate.
  var KNOWN_BLOCKERS = Object.freeze({
    gates: Object.freeze({ 3: "FAIL", 5: "FAIL", 7: "OPEN" }),
    defects: Object.freeze({
      "F-12": "High — contract wiring: EWBCreditBridge.creditBridge() mismatch",
      "F-13": "High — contract wiring: EWBCreditBridge.whaleVault() is MintingRightsVault",
      "F-14": "Medium — contract wiring: MintingRightsVault.creditBridge() reverts"
    })
  });
  // Only these wallet methods are ever called by this module.  None broadcasts.
  var WALLET_METHODS_USED = Object.freeze([
    "eth_requestAccounts",
    "eth_accounts",
    "eth_chainId",
    "eth_signTransaction"
  ]);
  var SEND_METHODS = Object.freeze([
    "eth_sendTransaction",
    "eth_sendRawTransaction",
    "wallet_sendCalls",
    "eth_sendUserOperation"
  ]);

  // ---- Keccak-256 (original Ethereum padding) ----
  var MASK64 = 0xffffffffffffffffn;
  var KECCAK_RC = [
    0x0000000000000001n, 0x0000000000008082n, 0x800000000000808an, 0x8000000080008000n,
    0x000000000000808bn, 0x0000000080000001n, 0x8000000080008081n, 0x8000000000008009n,
    0x000000000000008an, 0x0000000000000088n, 0x0000000080008009n, 0x000000008000000an,
    0x000000008000808bn, 0x800000000000008bn, 0x8000000000008089n, 0x8000000000008003n,
    0x8000000000008002n, 0x8000000000000080n, 0x000000000000800an, 0x800000008000000an,
    0x8000000080008081n, 0x8000000000008080n, 0x0000000080000001n, 0x8000000080008008n
  ];
  var KECCAK_ROT = [
    [0, 36, 3, 41, 18],
    [1, 44, 10, 45, 2],
    [62, 6, 43, 15, 61],
    [28, 55, 25, 21, 56],
    [27, 20, 39, 8, 14]
  ];
  function rotl64(x, n) {
    var s = BigInt(n);
    return ((x << s) | (x >> (64n - s))) & MASK64;
  }
  function keccakF(s) {
    var x, y, round;
    var C = new Array(5);
    var D = new Array(5);
    var B = new Array(25);
    for (round = 0; round < 24; round++) {
      for (x = 0; x < 5; x++) C[x] = s[x] ^ s[x + 5] ^ s[x + 10] ^ s[x + 15] ^ s[x + 20];
      for (x = 0; x < 5; x++) D[x] = C[(x + 4) % 5] ^ rotl64(C[(x + 1) % 5], 1);
      for (x = 0; x < 5; x++) for (y = 0; y < 5; y++) s[x + 5 * y] ^= D[x];
      for (x = 0; x < 5; x++) for (y = 0; y < 5; y++) {
        B[y + 5 * ((2 * x + 3 * y) % 5)] = rotl64(s[x + 5 * y], KECCAK_ROT[x][y]);
      }
      for (x = 0; x < 5; x++) for (y = 0; y < 5; y++) {
        s[x + 5 * y] = B[x + 5 * y] ^ ((B[(x + 1) % 5 + 5 * y] ^ MASK64) & B[(x + 2) % 5 + 5 * y]);
      }
      s[0] ^= KECCAK_RC[round];
    }
    return s;
  }
  function keccak256(text) {
    var bytes = new TextEncoder().encode(String(text));
    var rate = 136;
    var len = Math.ceil((bytes.length + 1) / rate) * rate;
    var padded = new Uint8Array(len);
    padded.set(bytes);
    padded[bytes.length] = 0x01;
    padded[len - 1] |= 0x80;
    var s = new Array(25);
    var i, off, j, k, lane;
    for (i = 0; i < 25; i++) s[i] = 0n;
    for (off = 0; off < len; off += rate) {
      for (j = 0; j < rate / 8; j++) {
        lane = 0n;
        for (k = 0; k < 8; k++) lane |= BigInt(padded[off + j * 8 + k]) << BigInt(8 * k);
        s[j] ^= lane;
      }
      keccakF(s);
    }
    var out = "";
    for (i = 0; i < 4; i++) {
      for (k = 0; k < 8; k++) {
        out += Number((s[i] >> BigInt(8 * k)) & 0xffn).toString(16).padStart(2, "0");
      }
    }
    return out;
  }
  function selector(sig) { return "0x" + keccak256(sig).slice(0, 8); }

  var SEL = Object.freeze({
    borrow: selector(SIGS.borrow),
    approveDelegation: selector(SIGS.approveDelegation)
  });
  if (SEL.borrow !== EXPECTED_SELECTORS.borrow || SEL.approveDelegation !== EXPECTED_SELECTORS.approveDelegation) {
    throw new Error("EWBSigningOnly selector self-test failed: borrow " + SEL.borrow + ", approveDelegation " + SEL.approveDelegation);
  }

  // ---- basic helpers ----
  function stripHex(h) {
    var s = String(h == null ? "" : h);
    return s.slice(0, 2).toLowerCase() === "0x" ? s.slice(2) : s;
  }
  function isHex(h) { return typeof h === "string" && /^0x[0-9a-fA-F]*$/.test(h); }
  function isAddress(a) { return typeof a === "string" && /^0x[0-9a-fA-F]{40}$/.test(a); }
  function isZeroAddress(a) { return isAddress(a) && /^0x0{40}$/i.test(a); }
  function sameAddress(a, b) { return isAddress(a) && isAddress(b) && a.toLowerCase() === b.toLowerCase(); }
  function toBigInt(v) {
    if (typeof v === "bigint") return v;
    if (typeof v === "number") {
      if (!isFinite(v) || Math.floor(v) !== v) throw new Error("not an integer");
      return BigInt(v);
    }
    if (typeof v === "string" && /^(0x[0-9a-fA-F]+|\d+)$/.test(v.trim())) return BigInt(v.trim());
    throw new Error("not an integer: " + v);
  }
  function encAddress(a) {
    if (!isAddress(a)) throw new Error("invalid address: " + a);
    return a.slice(2).toLowerCase().padStart(64, "0");
  }
  function encUint(v) {
    var b = toBigInt(v);
    if (b < 0n || b > ((1n << 256n) - 1n)) throw new Error("uint256 out of range");
    return b.toString(16).padStart(64, "0");
  }
  function wordsOf(hex) {
    var h = stripHex(hex);
    if (h.length % 64 !== 0) throw new Error("unexpected ABI length: " + h.length + " hex chars");
    var out = [];
    for (var i = 0; i < h.length; i += 64) out.push(h.slice(i, i + 64));
    return out;
  }
  function decodeAddressWord(w) {
    if (typeof w !== "string" || w.length !== 64) return null;
    if (!/^0{24}[0-9a-fA-F]{40}$/.test(w)) return null;
    return "0x" + w.slice(24);
  }
  function decodeUintWord(w) {
    if (typeof w !== "string" || !/^[0-9a-fA-F]{64}$/.test(w)) throw new Error("invalid uint word");
    return BigInt("0x" + w);
  }
  function normalizeChainId(v) {
    try {
      if (typeof v === "number") return v === CHAIN_ID ? CHAIN_ID : v;
      if (typeof v === "string") {
        var s = v.trim();
        if (/^0x[0-9a-fA-F]+$/.test(s)) return Number(BigInt(s));
        if (/^\d+$/.test(s)) return Number(s);
        return null;
      }
      if (typeof v === "bigint") return Number(v);
    } catch (e) { return null; }
    return null;
  }
  function parseUsdc(text) {
    var t = String(text == null ? "" : text).trim().replace(/,/g, "");
    if (!/^\d+(\.\d{1,6})?$/.test(t)) return null;
    var p = t.split(".");
    var atoms = BigInt(p[0] + (p[1] || "").padEnd(6, "0"));
    return atoms > 0n ? atoms : null;
  }

  // ---- ABI encoding / decoding ----
  function encodeBorrow(args) {
    args = args || {};
    var asset = args.asset;
    var onBehalfOf = args.onBehalfOf;
    var mode = args.interestRateMode !== undefined ? args.interestRateMode : args.mode;
    var referral = args.referralCode !== undefined ? args.referralCode : args.referral;
    if (!isAddress(asset)) throw new Error("borrow asset is not an address");
    if (!isAddress(onBehalfOf)) throw new Error("borrow onBehalfOf is not an address");
    var data = SEL.borrow +
      encAddress(asset) + encUint(args.amount) + encUint(mode) + encUint(referral) + encAddress(onBehalfOf);
    return Object.freeze({
      function: SIGS.borrow,
      selector: SEL.borrow,
      to: ADDR.POOL,
      data: data,
      calldata: data,
      decoded: Object.freeze({
        asset: asset,
        amount: toBigInt(args.amount).toString(),
        interestRateMode: toBigInt(mode).toString(),
        referralCode: toBigInt(referral).toString(),
        onBehalfOf: onBehalfOf
      })
    });
  }
  function decodeBorrow(data) {
    try {
      var h = stripHex(data);
      if (h.length !== 8 + 64 * 5) return { ok: false, error: "borrow calldata is not one selector and five words" };
      if ("0x" + h.slice(0, 8).toLowerCase() !== SEL.borrow) return { ok: false, error: "borrow selector does not match " + SEL.borrow };
      var w = wordsOf("0x" + h.slice(8));
      var asset = decodeAddressWord(w[0]);
      var onBehalfOf = decodeAddressWord(w[4]);
      if (asset === null) return { ok: false, error: "borrow asset word is not an address" };
      if (onBehalfOf === null) return { ok: false, error: "borrow onBehalfOf word is not an address" };
      return {
        ok: true, error: null, asset: asset, amount: decodeUintWord(w[1]).toString(),
        interestRateMode: decodeUintWord(w[2]).toString(), referralCode: decodeUintWord(w[3]).toString(),
        onBehalfOf: onBehalfOf
      };
    } catch (e) {
      return { ok: false, error: e && e.message ? e.message : String(e) };
    }
  }
  function encodeApproveDelegation(args) {
    args = args || {};
    if (!isAddress(args.delegatee)) throw new Error("delegatee is not an address");
    var data = SEL.approveDelegation + encAddress(args.delegatee) + encUint(args.amount);
    return Object.freeze({
      function: SIGS.approveDelegation,
      selector: SEL.approveDelegation,
      to: ADDR.DEBT_USDC,
      data: data,
      calldata: data,
      decoded: Object.freeze({ delegatee: args.delegatee, amount: toBigInt(args.amount).toString() })
    });
  }
  function decodeApproveDelegation(data) {
    try {
      var h = stripHex(data);
      if (h.length !== 8 + 64 * 2) return { ok: false, error: "approveDelegation calldata is not one selector and two words" };
      if ("0x" + h.slice(0, 8).toLowerCase() !== SEL.approveDelegation) return { ok: false, error: "approveDelegation selector does not match " + SEL.approveDelegation };
      var w = wordsOf("0x" + h.slice(8));
      var delegatee = decodeAddressWord(w[0]);
      if (delegatee === null) return { ok: false, error: "delegatee word is not an address" };
      return { ok: true, error: null, delegatee: delegatee, amount: decodeUintWord(w[1]).toString() };
    } catch (e) {
      return { ok: false, error: e && e.message ? e.message : String(e) };
    }
  }

  // ---- request builders ----
  function buildBorrowRequest(opts) {
    opts = opts || {};
    var from = opts.caller || opts.from;
    var onBehalfOf = opts.onBehalfOf || opts.borrower;
    var amount = opts.amount !== undefined ? opts.amount : DRAW_AMOUNT;
    var asset = opts.asset || ADDR.USDC;
    var mode = opts.interestRateMode !== undefined ? opts.interestRateMode : 2;
    var referral = opts.referralCode !== undefined ? opts.referralCode : 0;
    var enc = encodeBorrow({ asset: asset, amount: amount, interestRateMode: mode, referralCode: referral, onBehalfOf: onBehalfOf });
    return Object.freeze({
      kind: "borrow",
      chainId: opts.chainId !== undefined ? normalizeChainId(opts.chainId) : CHAIN_ID,
      from: from,
      to: ADDR.POOL,
      value: 0n,
      data: enc.data,
      calldata: enc.data,
      selector: enc.selector,
      function: enc.function,
      asset: asset,
      amount: toBigInt(amount).toString(),
      interestRateMode: Number(mode),
      referralCode: Number(referral),
      onBehalfOf: onBehalfOf,
      decoded: enc.decoded
    });
  }
  function buildDelegationRequest(opts) {
    opts = opts || {};
    var from = opts.delegator || opts.from;
    var amount = opts.amount !== undefined ? opts.amount : DRAW_AMOUNT;
    var enc = encodeApproveDelegation({ delegatee: opts.delegatee, amount: amount });
    return Object.freeze({
      kind: "delegation",
      chainId: opts.chainId !== undefined ? normalizeChainId(opts.chainId) : CHAIN_ID,
      from: from,
      delegator: from,
      delegatee: opts.delegatee,
      delegateeConfirmed: opts.delegateeConfirmed === true,
      to: ADDR.DEBT_USDC,
      value: 0n,
      data: enc.data,
      calldata: enc.data,
      selector: enc.selector,
      function: enc.function,
      amount: toBigInt(amount).toString(),
      decoded: enc.decoded
    });
  }
  function delegationRequired(input) {
    input = input || {};
    var delegator = input.delegator || input.from;
    var delegatee = input.delegatee;
    if (!isAddress(delegator) || !isAddress(delegatee)) return false;
    if (sameAddress(delegator, delegatee)) return false;
    return input.delegateeConfirmed === true;
  }

  // ---- read freshness and validation ----
  function readsFresh(pin, readAt, now) {
    var n = now !== undefined && now !== null ? Number(now) : Date.now();
    if (!pin || typeof pin !== "object") return { ok: false, error: "no pinned read block" };
    var block = Number(pin.block);
    if (!isFinite(block) || block <= 0) return { ok: false, error: "no pinned read block" };
    var at = pin.readAt !== undefined ? pin.readAt : readAt;
    if (!at || isNaN(Date.parse(at))) return { ok: false, error: "no read timestamp" };
    var t = Date.parse(at);
    if (t > n + 5 * 60 * 1000) return { ok: false, error: "read timestamp is in the future" };
    if (n - t > MAX_READ_AGE_MS) return { ok: false, error: "reads are stale (older than 3 hours)" };
    return { ok: true, error: null };
  }
  function checkCode(ctx, errors) {
    var code = (ctx && ctx.code) || {};
    if (code.pool !== true) errors.push("Aave Pool code was not verified at the pinned block");
    if (code.usdc !== true) errors.push("USDC code was not verified at the pinned block");
    if (code.debtUsdc !== true) errors.push("USDC variable debt token code was not verified at the pinned block");
    if (code.aEthWeth !== true) errors.push("aEthWETH code was not verified at the pinned block");
  }
  function checkDecimals(ctx, errors) {
    var d = (ctx && ctx.decimals) || {};
    if (d.usdc !== 6) errors.push("USDC decimals were not read as 6");
    if (d.weth !== 18) errors.push("WETH decimals were not read as 18");
  }
  function checkAccount(ctx, address, role, errors) {
    if (!isAddress(address)) { errors.push(role + " is not a valid address"); return; }
    if (isZeroAddress(address)) { errors.push(role + " is the zero address"); return; }
    var list = (ctx && ctx.allowedAccounts) || [];
    var listed = false;
    for (var i = 0; i < list.length; i++) if (sameAddress(list[i], address)) listed = true;
    if (!listed) errors.push(role + " is not one of the verified accounts");
    var reads = (ctx && ctx.accountReads) || {};
    if (reads[address.toLowerCase()] !== true) errors.push(role + " account data was not read at the pinned block");
  }
  function checkPinnedReads(ctx, errors) {
    if (!ctx || ctx.chainId === undefined || normalizeChainId(ctx.chainId) !== CHAIN_ID) {
      errors.push("read chain is not Ethereum Mainnet (chain 1)");
    }
    var f = readsFresh(ctx && ctx.pin, null, ctx && ctx.now);
    if (!f.ok) errors.push(f.error);
    checkCode(ctx, errors);
    checkDecimals(ctx, errors);
  }
  function checkValueZero(req, errors) {
    try { if (toBigInt(req.value || 0) !== 0n) errors.push("transaction value must be zero for this call"); }
    catch (e) { errors.push("transaction value is not a valid integer"); }
  }

  function validateBorrowRequest(req, ctx) {
    var errors = [];
    req = req || {};
    ctx = ctx || {};
    try {
      if (normalizeChainId(req.chainId) !== CHAIN_ID) errors.push("request chain is not Ethereum Mainnet (chain 1)");
      checkPinnedReads(ctx, errors);
      if (!isAddress(req.from)) errors.push("sender is not a valid address");
      if (!isAddress(req.onBehalfOf)) errors.push("borrower is not a valid address");
      if (ctx.caller !== undefined && !sameAddress(req.from, ctx.caller)) errors.push("sender does not match the selected verified caller");
      if (ctx.borrower !== undefined && !sameAddress(req.onBehalfOf, ctx.borrower)) errors.push("borrower does not match the selected verified borrower");
      checkAccount(ctx, req.from, "caller", errors);
      checkAccount(ctx, req.onBehalfOf, "borrower", errors);
      if (!req.to || !sameAddress(req.to, ADDR.POOL)) errors.push("borrow target is not the Aave Pool");
      if (!req.asset || !sameAddress(req.asset, ADDR.USDC)) errors.push("borrow asset is not USDC");
      try {
        if (toBigInt(req.amount).toString() !== DRAW_AMOUNT) errors.push("borrow amount is not 5,000 USDC base units (5000000000)");
      } catch (e) { errors.push("borrow amount is not an integer"); }
      if (Number(req.interestRateMode) !== 2) errors.push("interest-rate mode is not 2 (variable)");
      if (Number(req.referralCode) !== 0) errors.push("referral code is not 0");
      checkValueZero(req, errors);
      var d = decodeBorrow(req.data);
      if (!d.ok) errors.push("borrow calldata does not decode: " + d.error);
      else {
        if (!sameAddress(d.asset, req.asset)) errors.push("decoded asset does not match the requested USDC");
        if (d.amount !== DRAW_AMOUNT) errors.push("decoded amount is not 5000000000");
        if (d.interestRateMode !== "2") errors.push("decoded interest-rate mode is not 2");
        if (d.referralCode !== "0") errors.push("decoded referral code is not 0");
        if (!sameAddress(d.onBehalfOf, req.onBehalfOf)) errors.push("decoded onBehalfOf does not match the requested borrower");
      }
    } catch (e) {
      errors.push(e && e.message ? e.message : String(e));
    }
    return { ok: errors.length === 0, errors: errors, request: req };
  }

  function validateDelegationRequest(req, ctx) {
    var errors = [];
    req = req || {};
    ctx = ctx || {};
    try {
      if (!delegationRequired({ delegator: req.from || ctx.delegator, delegatee: req.delegatee, delegateeConfirmed: req.delegateeConfirmed })) {
        return { ok: false, required: false, errors: ["delegation is NOT REQUIRED for this path"], request: req };
      }
      if (normalizeChainId(req.chainId) !== CHAIN_ID) errors.push("request chain is not Ethereum Mainnet (chain 1)");
      checkPinnedReads(ctx, errors);
      if (!isAddress(req.from)) errors.push("delegator/sender is not a valid address");
      if (!isAddress(req.delegatee)) errors.push("delegatee is not a valid address");
      if (sameAddress(req.from, req.delegatee)) errors.push("delegatee is the same as the delegator — delegation is NOT REQUIRED for the same-wallet path");
      if (req.delegateeConfirmed !== true) errors.push("delegatee is not confirmed as the separately verified intended borrower");
      if (ctx.delegator !== undefined && !sameAddress(req.from, ctx.delegator)) errors.push("sender does not match the selected delegator");
      checkAccount(ctx, req.from, "delegator", errors);
      checkAccount(ctx, req.delegatee, "delegatee", errors);
      if (!req.to || !sameAddress(req.to, ADDR.DEBT_USDC)) errors.push("delegation target is not the USDC variable debt token");
      if (req.to && sameAddress(req.to, ADDR.POOL)) errors.push("delegation target must not be the Aave Pool");
      try {
        if (toBigInt(req.amount).toString() !== DRAW_AMOUNT) errors.push("delegation amount is not 5,000 USDC base units (5000000000)");
      } catch (e) { errors.push("delegation amount is not an integer"); }
      checkValueZero(req, errors);
      var d = decodeApproveDelegation(req.data);
      if (!d.ok) errors.push("delegation calldata does not decode: " + d.error);
      else {
        if (!sameAddress(d.delegatee, req.delegatee)) errors.push("decoded delegatee does not match the requested delegatee");
        if (d.amount !== DRAW_AMOUNT) errors.push("decoded amount is not 5000000000");
      }
    } catch (e) {
      errors.push(e && e.message ? e.message : String(e));
    }
    return { ok: errors.length === 0, required: true, errors: errors, request: req };
  }

  // ---- wallet (EIP-1193) — read methods and signing only ----
  function assertWalletMethod(method) {
    if (WALLET_METHODS_USED.indexOf(method) === -1) throw new Error("wallet method not allowed by this module: " + method);
    if (SEND_METHODS.indexOf(method) !== -1) throw new Error("broadcast method must not be called: " + method);
  }
  function walletRequest(provider, method, params) {
    assertWalletMethod(method);
    if (!provider) return Promise.reject(new Error("no wallet provider (window.ethereum)"));
    if (typeof provider.request === "function") {
      return Promise.resolve(provider.request({ method: method, params: params || [] }));
    }
    if (typeof provider.sendAsync === "function") {
      return new Promise(function (resolve, reject) {
        try {
          provider.sendAsync({ jsonrpc: "2.0", id: Date.now(), method: method, params: params || [] }, function (err, res) {
            if (err) reject(err);
            else if (res && res.error) reject(res.error);
            else resolve(res ? res.result : undefined);
          });
        } catch (e) { reject(e); }
      });
    }
    return Promise.reject(new Error("wallet does not expose request() or sendAsync()"));
  }
  function connectWallet(provider) {
    return walletRequest(provider, "eth_requestAccounts", []).then(function (accounts) {
      if (!Array.isArray(accounts) || !accounts.length) throw new Error("wallet returned no account");
      return walletRequest(provider, "eth_chainId", []).then(function (chainHex) {
        return { account: accounts[0], chainId: normalizeChainId(chainHex), accounts: accounts };
      });
    });
  }
  function walletChainId(provider) {
    return walletRequest(provider, "eth_chainId", []).then(function (h) { return normalizeChainId(h); });
  }
  function toTxParams(tx) {
    if (!tx || !isAddress(tx.from)) throw new Error("signing request has no valid from");
    if (!isAddress(tx.to)) throw new Error("signing request has no valid to");
    if (!isHex(tx.data)) throw new Error("signing request has no valid calldata");
    return {
      from: tx.from,
      to: tx.to,
      value: "0x" + toBigInt(tx.value || 0).toString(16),
      data: tx.data,
      chainId: "0x" + toBigInt(tx.chainId !== undefined ? tx.chainId : CHAIN_ID).toString(16)
    };
  }
  function classifySignatureError(err) {
    var code = err && err.code;
    var msg = String(err && err.message ? err.message : err);
    if (code === 4001 || /reject|denied|cancel/i.test(msg)) {
      return { kind: "rejected", error: msg };
    }
    if (code === 4200 || /not supported|unsupported|does not support|method not found|not implemented/i.test(msg)) {
      return { kind: "unsupported", error: msg };
    }
    return { kind: "error", error: msg };
  }
  // Calls eth_signTransaction once.  Never falls back to a broadcast method.
  function signTransactionOnly(provider, tx) {
    var params;
    try {
      params = toTxParams(tx);
    } catch (e) {
      return Promise.resolve({
        ok: false, status: STATUS.NOT_SIGNABLE, kind: "invalid", error: e && e.message ? e.message : String(e),
        raw: null, broadcast: false, method: "eth_signTransaction", transactionHash: null
      });
    }
    return walletRequest(provider, "eth_signTransaction", [params]).then(function (result) {
      var raw = null;
      if (typeof result === "string" && isHex(result) && result.length > 2) raw = result;
      else if (result && typeof result.raw === "string" && isHex(result.raw) && result.raw.length > 2) raw = result.raw;
      if (!raw) {
        return {
          ok: false, status: STATUS.NOT_SIGNABLE, kind: "unsupported",
          error: "wallet returned no signed raw transaction (signing-only unsupported by this wallet flow)",
          raw: null, broadcast: false, method: "eth_signTransaction", transactionHash: null
        };
      }
      return {
        ok: true, status: STATUS.SIGNED_NO_BROADCAST, kind: "signed", error: null,
        raw: raw, broadcast: false, method: "eth_signTransaction", transactionHash: null
      };
    }).catch(function (err) {
      var c = classifySignatureError(err);
      return {
        ok: false,
        status: c.kind === "rejected" ? STATUS.PREPARED : STATUS.NOT_SIGNABLE,
        kind: c.kind,
        error: c.error,
        raw: null, broadcast: false, method: "eth_signTransaction", transactionHash: null
      };
    });
  }

  return Object.freeze({
    CHAIN_ID: CHAIN_ID,
    CHAIN_HEX: CHAIN_HEX,
    ADDR: ADDR,
    DRAW_AMOUNT: DRAW_AMOUNT,
    MAX_READ_AGE_MS: MAX_READ_AGE_MS,
    SIGS: SIGS,
    SEL: SEL,
    EXPECTED_SELECTORS: EXPECTED_SELECTORS,
    STATUS: STATUS,
    KNOWN_BLOCKERS: KNOWN_BLOCKERS,
    WALLET_METHODS_USED: WALLET_METHODS_USED,
    SEND_METHODS: SEND_METHODS,
    keccak256: keccak256,
    selector: selector,
    isAddress: isAddress,
    sameAddress: sameAddress,
    normalizeChainId: normalizeChainId,
    parseUsdc: parseUsdc,
    encodeBorrow: encodeBorrow,
    decodeBorrow: decodeBorrow,
    encodeApproveDelegation: encodeApproveDelegation,
    decodeApproveDelegation: decodeApproveDelegation,
    buildBorrowRequest: buildBorrowRequest,
    buildDelegationRequest: buildDelegationRequest,
    delegationRequired: delegationRequired,
    readsFresh: readsFresh,
    validateBorrowRequest: validateBorrowRequest,
    validateDelegationRequest: validateDelegationRequest,
    toTxParams: toTxParams,
    connectWallet: connectWallet,
    walletChainId: walletChainId,
    signTransactionOnly: signTransactionOnly,
    classifySignatureError: classifySignatureError
  });
});
