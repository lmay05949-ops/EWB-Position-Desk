/* Primary EWB facility — read-only, fail closed. No wallet or signing dependency. */
(function (root, factory) {
  if (typeof module === 'object' && module.exports) module.exports = factory();
  else root.EWBFacility = factory();
})(typeof globalThis !== 'undefined' ? globalThis : this, function () {
  'use strict';
  const A = Object.freeze({
    pool: '0x87870bca3f3fd6335c3f4ce8392d69350b4fa4e2',
    usdc: '0xa0b86991c6218b36c1d19d4a2e9eb0ce3606eb48',
    weth: '0xc02aaa39b223fe8d0a0e5c4f27ead9083c756cc2',
    recipient: '0xc82a59594560a3010f336ebe2e9cc4794dcd46cf',
    delta: '0x173ee583c3263fbe41ac08b25484e9798102c12d',
    bridge: '0xb4145e014a8338531f136fe73ecfed0dd452ba57',
    mintVault: '0x2e4c26b33ae96823e1c37cdbcb28df0169a2738d',
    whale: '0x7048fdfa11f70b7f4cd08ba5e8f7f299dcb07529'
  });
  const AMOUNT = 10000000000n, HF_FLOOR = 2000000000000000000n;
  const ENDPOINT = 'https://ethereum-rpc.publicnode.com';
  const blockers = Object.freeze([
    'Private funding vault and authorised external WETH collateral owner are unverified.',
    'Existing deployed drawdown adapter and borrower/delegatee authority are unverified.',
    'EWB ERC-20 identity, custody/lien and enforceable default recovery are unverified.',
    'Repayment accounting and payout wiring of the secured route are unverified.',
    'Exact secured transaction simulation has not run.'
  ]);
  function address(value) {
    if (typeof value !== 'string' || !/^0x[0-9a-f]{40}$/i.test(value) || /^0x0{40}$/i.test(value)) throw Error('Invalid nonzero Ethereum address');
    return value.toLowerCase();
  }
  function calldata(selector, ...args) { return selector + args.map(v => address(v).slice(2).padStart(64, '0')).join(''); }
  function words(hex, count) {
    if (typeof hex !== 'string' || !/^0x[0-9a-f]+$/i.test(hex) || hex.length !== 2 + count * 64) throw Error('Unexpected ABI return length');
    return Array.from({length: count}, (_, i) => BigInt('0x' + hex.slice(2 + i * 64, 66 + i * 64)));
  }
  function wordAddress(hex) {
    const [v] = words(hex, 1);
    if (v >= 1n << 160n) throw Error('Invalid ABI address');
    return address('0x' + v.toString(16).padStart(40, '0'));
  }
  function quantity(value) {
    if (typeof value !== 'string' || !/^0x(?:0|[1-9a-f][0-9a-f]*)$/i.test(value)) throw Error('Invalid RPC quantity');
    return BigInt(value);
  }
  function projection(account, price) {
    if (account.length !== 6 || account.some(v => typeof v !== 'bigint' || v < 0n) || account[3] > 10000n || price <= 0n) throw Error('Invalid account or price');
    const debtAdded = (AMOUNT * price + 999999n) / 1000000n;
    const hf = (account[0] * account[3] / 10000n) * 10n ** 18n / (account[1] + debtAdded);
    return {debtAdded, hf, capacityOk: account[2] >= debtAdded, hfOk: hf >= HF_FLOOR};
  }
  function reviewPayload() {
    return {
      schema: 'ewb-facility-review-v1', execution: 'BLOCKED', executable: false, signed: false,
      chainId: 1, protocol: 'Aave V3', requestedAmountUSDC: '10000', amountBaseUnits: AMOUNT.toString(),
      loanAsset: A.usdc, collateralAsset: A.weth, security: { type: 'ERC-20', symbol: 'EWB', tokenAddress: null, enforcementContract: null },
      debtMode: 2, minimumProjectedHealthFactor: '2.0', intendedPayout: A.recipient,
      referencePool: A.pool, fundingVault: null, delegator: null, drawdownAdapter: null,
      simulation: { status: 'BLOCKED', exactSecuredTransaction: false }, transactionRequest: null,
      calldata: null, nonce: null, blockers: [...blockers]
    };
  }
  // This is a diagnostic only: even positive Aave reads cannot certify the secured route.
  async function inspect(rpc, candidate = A.recipient, delegatee = null, now = Date.now()) {
    candidate = address(candidate); if (delegatee) delegatee = address(delegatee);
    if (quantity(await rpc('eth_chainId', [])) !== 1n) throw Error('Wrong chain; Ethereum Mainnet required');
    const head = await rpc('eth_getBlockByNumber', ['latest', false]);
    const height = quantity(head?.number); const stamp = quantity(head?.timestamp);
    if (!/^0x[0-9a-f]{64}$/i.test(head?.hash || '') || height === 0n || stamp > BigInt(Math.floor(now / 1000) + 30) || BigInt(Math.floor(now / 1000)) - stamp > 300n) throw Error('Missing or stale Mainnet block');
    const tag = head.number;
    const call = (to, data) => rpc('eth_call', [{to: address(to), data}, tag]);
    const code = async a => {
      const v = await rpc('eth_getCode', [address(a), tag]);
      if (!/^0x(?:[0-9a-f]{2})+$/i.test(v)) throw Error('Missing deployed code: ' + a);
    };
    await code(A.pool);
    const provider = wordAddress(await call(A.pool, '0x0542975c'));
    await code(provider);
    const oracle = wordAddress(await call(provider, '0xfca513a8'));
    const dataProvider = wordAddress(await call(provider, '0xe860accb'));
    const debtToken = wordAddress(await call(A.pool, calldata('0x365090a0', A.usdc)));
    const aweth = wordAddress(await call(A.pool, calldata('0xcff027d9', A.weth)));
    await Promise.all([code(oracle), code(dataProvider), code(debtToken), code(aweth)]);
    const results = await Promise.all([
      call(oracle, '0x8c89b64f'),
      call(oracle, calldata('0xb3596f07', A.usdc)),
      call(A.usdc, '0x313ce567'),
      call(A.pool, calldata('0xbf92857c', candidate)),
      call(dataProvider, calldata('0x28dd2d01', A.weth, candidate)),
      call(debtToken, calldata('0x70a08231', candidate)),
      call(A.usdc, calldata('0x70a08231', A.recipient)),
      delegatee ? call(debtToken, calldata('0x6bd76d24', candidate, delegatee)) : Promise.resolve(null)
    ]);
    if (words(results[0], 1)[0] !== 100000000n || words(results[2], 1)[0] !== 6n) throw Error('Unexpected oracle or USDC units');
    const price = words(results[1], 1)[0];
    const acct = words(results[3], 6);
    // Aave V3 data provider: currentATokenBalance, stable debt, variable debt,
    // principal stable debt, scaled variable debt, rates, timestamp, collateral enabled.
    const weth = words(results[4], 9);
    if (weth[8] !== 0n && weth[8] !== 1n) throw Error('Invalid WETH collateral flag');
    const allowance = results[7] === null ? null : words(results[7], 1)[0];
    const last = await rpc('eth_getBlockByNumber', [tag, false]);
    if (!last || last.hash !== head.hash || last.number !== tag) throw Error('Pinned block changed during reads');
    return {block: height, timestamp: stamp, candidate, delegatee, oracle, debtToken, aweth, price, acct,
      wethBalance: weth[0], wethEnabled: weth[8] === 1n, variableDebt: words(results[5], 1)[0],
      payoutBalance: words(results[6], 1)[0], allowance, ...projection(acct, price), execution: 'BLOCKED'};
  }
  function makeRpc(fetcher, timeout = 15000) {
    const allowed = new Set(['eth_chainId', 'eth_getBlockByNumber', 'eth_getCode', 'eth_call']);
    let id = 0;
    return async (method, params) => {
      if (!allowed.has(method)) throw Error('Non-read RPC method blocked');
      const reqId = ++id;
      const controller = new AbortController();
      const timer = setTimeout(() => controller.abort(), timeout);
      try {
        const response = await fetcher(ENDPOINT, {method:'POST', headers:{'Content-Type':'application/json'},
          body: JSON.stringify({jsonrpc:'2.0', id:reqId, method, params}), signal: controller.signal, credentials:'omit'});
        if (!response.ok) throw Error('RPC HTTP ' + response.status);
        const body = await response.json();
        if (body?.id !== reqId || body?.jsonrpc !== '2.0' || body?.error || !Object.prototype.hasOwnProperty.call(body, 'result')) throw Error('RPC result unavailable');
        return body.result;
      } finally { clearTimeout(timer); }
    };
  }
  function units(n, decimals) {
    const s = n.toString().padStart(decimals + 1, '0');
    return decimals ? s.slice(0, -decimals) + '.' + s.slice(-decimals) : s;
  }
  return Object.freeze({A, AMOUNT, HF_FLOOR, ENDPOINT, blockers, reviewPayload, inspect, makeRpc, projection, units, address});
});
