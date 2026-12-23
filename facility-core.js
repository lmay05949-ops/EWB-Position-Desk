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
    collection: '0x0c06d6a17eb208a9bc7bd698eb6f22379209e3a4',
    registry: '0x000000006551c19487814612e58fe06813775758',
    usdcDebt: '0x72e95b8931767c79ba4eee721354d6e99a61d004',
    delta: '0x173ee583c3263fbe41ac08b25484e9798102c12d',
    bridge: '0xb4145e014a8338531f136fe73ecfed0dd452ba57',
    mintVault: '0x2e4c26b33ae96823e1c37cdbcb28df0169a2738d',
    whale: '0x7048fdfa11f70b7f4cd08ba5e8f7f299dcb07529',
    whaleClone: '0x7b9fe9a6965f6b4878821ee2bbee84c641639a08',
    revenueRouter: '0xc810418cfb38e4b6cfe7cc0acb1bb4d0cf318c80'
  });
  const AMOUNT = 10000000000n, HF_FLOOR = 2000000000000000000n;
  const ENDPOINT = 'https://ethereum-rpc.publicnode.com';
  const DEFAULT_TOKEN = '6234';
  const RECORDED_IDS = Object.freeze(['638','6234','4283','5919','6037','9332','9246','8949']);
  const blockers = Object.freeze([
    'Existing deed ownership, authorised ERC-6551 account and debt-linked lock deployment are unverified.',
    'Existing deployed drawdown adapter and borrower/delegatee authority are unverified.',
    'Lock implementation, prior encumbrances and enforceable recovery are unverified; deed face value is not WETH.',
    'Actual WETH supply, repayment accounting and atomic payout wiring are unverified.',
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
  function deedId(value) {
    if (!/^[0-9]{1,78}$/.test(String(value))) throw Error('Enter a valid deed token ID');
    const id = BigInt(value);
    if (id <= 0n || id >= 1n << 256n) throw Error('Invalid deed token ID');
    if (id === 636n || id === 640n) throw Error('Token excluded by the existing lock ring fence');
    return id;
  }
  function uintWord(v) { return v.toString(16).padStart(64, '0'); }
  function addrVal(v) { if (v >= 1n << 160n) throw Error('Invalid ABI address'); return '0x' + uintWord(v).slice(24); }
  function reviewPayload(token = DEFAULT_TOKEN) {
    return {
      schema: 'ewb-facility-review-v2', execution: 'BLOCKED', executable: false, signed: false,
      chainId: 1, protocol: 'Aave V3', requestedAmountUSDC: '10000', amountBaseUnits: AMOUNT.toString(),
      loanAsset: A.usdc, collateralAsset: A.weth, security: { type: 'ERC-6551', symbol: 'EWB', collection: A.collection, tokenId: deedId(token).toString(), tokenAddress: null, tokenBoundAccount: null, enforcementContract: null },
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

  // This is a diagnostic of the existing debt-linked lock ABI, not source authentication.
  // No account is guessed or created. Each observation uses the same pinned Mainnet block.
  async function inspectDeed(rpc, token = DEFAULT_TOKEN, policy = null, delegatee = null, now = Date.now(), accountCandidate = null) {
    accountCandidate = accountCandidate ? address(accountCandidate) : null;
    const id = deedId(token); policy = policy ? address(policy) : null; delegatee = delegatee ? address(delegatee) : null;
    if (quantity(await rpc('eth_chainId', [])) !== 1n) throw Error('Wrong chain; Ethereum Mainnet required');
    const genesis = await rpc('eth_getBlockByNumber', ['0x0', false]);
    if (genesis?.hash?.toLowerCase() !== '0xd4e56740f876aef8c010b86a40d5f56745a118d0906a34e69aec8c0db1cb8fa3') throw Error('Mainnet genesis mismatch');
    const head = await rpc('eth_getBlockByNumber', ['latest', false]);
    const height = quantity(head?.number), stamp = quantity(head?.timestamp);
    if (!/^0x[0-9a-f]{64}$/i.test(head?.hash || '') || height === 0n || stamp > BigInt(Math.floor(now / 1000) + 30) || BigInt(Math.floor(now / 1000)) - stamp > 60n) throw Error('Missing or stale Mainnet block');
    const tag = head.number;
    const call = (to, data) => rpc('eth_call', [{to:address(to),data},tag]);
    const code = async a => {
      const v = await rpc('eth_getCode',[address(a),tag]);
      if (!/^0x(?:[0-9a-f]{2})+$/i.test(v)) throw Error('Missing deployed code: '+a);
    };
    const getU = async (to,data) => words(await call(to,data),1)[0];
    const getA = async (to,data) => addrVal(await getU(to,data));
    const tokenArg = uintWord(id);
    await Promise.all([code(A.collection),code(A.weth)]);
    let owner=null, ownerIssue=null;
    try { owner=address(await getA(A.collection,'0x6352211e'+tokenArg)); }
    catch(error){ ownerIssue=error.message; }

    const walletWeth = await getU(A.weth,calldata('0x70a08231',A.recipient));
    const walletApproval = await getU(A.weth,calldata('0xdd62ed3e',A.recipient,A.pool));
    const result = {block:height,timestamp:stamp,hash:head.hash,tokenId:id,owner,ownerMatches:owner===A.recipient,
      walletWeth,walletApproval,policy,delegatee,ownerIssue,account:null,position:null,existingLock:null,cloneLock:null,routerTba:null,routerStatus:'unavailable',accountSource:null,policyIssue:null,adapterIssue:null,
      execution:'BLOCKED'};
    // The legacy vault read is an observation, not proof of custody or a deployable route.
    try {
      const legacyId = await getU(A.whale,'0x63ee75fd'+tokenArg);
      const flag = await getU(A.whale,'0xa6cd5f88'+tokenArg);
      if (flag > 1n) throw Error('Invalid lock flag');
      result.existingLock = {vault:A.whale,lockId:legacyId,locked:flag===1n};
    } catch (_) { /* unavailable, never zero */ }
    try {
      const cloneId=await getU(A.whaleClone,'0x63ee75fd'+tokenArg);
      const flag=await getU(A.whaleClone,'0xa6cd5f88'+tokenArg);
      if(flag>1n)throw Error('Invalid clone flag');
      result.cloneLock={vault:A.whaleClone,lockId:cloneId,locked:flag===1n};
    } catch (_) { /* unverified clone observation only */ }
    // Existing system directory, not an authoritative registry search.
    // A zero mapping does not rule out accounts created independently.
    try {
      const mapped=await getA(A.revenueRouter,'0x674cc378'+tokenArg);
      if(BigInt(mapped)===0n){result.routerStatus='not recorded';}
      else { result.routerTba=address(mapped);result.routerStatus='recorded'; }
    } catch (_) { /* unavailable */ }
    if (owner!==A.recipient) {
      result.policyIssue='Deed owner is not verified as the intended wallet; account inspection blocked';
    } else if (policy) {
      try {
        await code(policy);
        const [collection,reg,debt,policyOwner,implementation,account] = await Promise.all(
          ['0x697b2365','0x06433b1b','0x43a70d01','0x8da5cb5b','0x11464fbe','0x8f4e4321'+tokenArg].map(data=>getA(policy,data)));
        if (collection!==A.collection || reg!==A.registry || debt!==A.usdcDebt || policyOwner!==A.recipient) throw Error('Debt-linked policy identity mismatch');
        await Promise.all([code(implementation),code(reg),code(account)]);
        const expected = await getA(reg,'0x246a0021'+uintWord(BigInt(implementation))+uintWord(0n)+uintWord(1n)+uintWord(BigInt(A.collection))+tokenArg);
        const binding = words(await call(account,'0xfc0c546a'),3);
        if ((accountCandidate && accountCandidate!==account) || expected!==account || binding[0]!==1n || addrVal(binding[1])!==A.collection || binding[2]!==id ||
            await getA(account,'0x0505c8c9')!==policy || await getA(account,'0x8da5cb5b')!==owner ||
            await getU(policy,calldata('0x773c02d4',account))!==id) throw Error('ERC-6551 deed/policy binding mismatch');
        const lock = await getU(policy,calldata('0xcbf9fe5f',account));
        const expires = await getU(policy,calldata('0xa87644c8',account));
        if (lock>1n || (lock===1n && expires===0n)) throw Error('Invalid lock state');
        result.account=account;result.accountSource='policy accountOf';result.locked=lock===1n;result.expires=expires;
        result.accountWeth=await getU(A.weth,calldata('0x70a08231',account));
        // Reuse the existing market reader, but force its "latest" block to the
        // original head. Its end-of-read reorg check still queries the node.
        result.position=await inspect((method,params)=>method==='eth_getBlockByNumber'&&params[0]==='latest'?Promise.resolve(head):rpc(method,params),account,delegatee,now);
        if (result.position.debtToken!==A.usdcDebt ||
            await getU(policy,calldata('0xd283e75f',account))!==result.position.variableDebt) throw Error('Aave debt-token mapping mismatch');
      } catch (error) {
        result.policyIssue=error.message;result.account=null;result.position=null;result.locked=null;result.expires=null;result.accountWeth=null;
      }
    }
    if (!policy && owner===A.recipient && !accountCandidate && result.routerTba) {
      accountCandidate=result.routerTba;result.accountSource='existing revenue router tokenTBA mapping';
    }
    if (!policy && owner===A.recipient && accountCandidate) {
      if(!result.accountSource)result.accountSource='user-supplied candidate';

      try {
        await code(accountCandidate);
        const binding=words(await call(accountCandidate,'0xfc0c546a'),3);
        if(binding[0]!==1n || addrVal(binding[1])!==A.collection || binding[2]!==id ||
           await getA(accountCandidate,'0x8da5cb5b')!==owner) throw Error('Candidate account deed/owner mismatch');
        result.account=accountCandidate;result.locked=null;result.expires=null;
        result.accountWeth=await getU(A.weth,calldata('0x70a08231',accountCandidate));
        result.position=await inspect((method,params)=>method==='eth_getBlockByNumber'&&params[0]==='latest'?Promise.resolve(head):rpc(method,params),accountCandidate,delegatee,now);
        if(result.position.debtToken!==A.usdcDebt)throw Error('Aave debt-token mapping mismatch');
        result.policyIssue='Candidate token() and owner() observed; canonical registry and debt-linked enforcement unverified';
      } catch(error){result.policyIssue=error.message;result.account=null;result.position=null;result.accountWeth=null;}
    }
    if (delegatee && result.position) {
      try {
        await code(delegatee);
        const [pool,usdc,debt,adapterOwner,recipient] = await Promise.all(
          ['0x7535d246','0x89a30271','0x43a70d01','0x8da5cb5b','0x66d003ac'].map(data=>getA(delegatee,data)));
        if (pool!==A.pool||usdc!==A.usdc||debt!==A.usdcDebt||adapterOwner!==A.recipient||recipient!==A.recipient) throw Error('Delegatee identity or recipient mismatch');
        const minHF=await getU(delegatee,'0xb5627e42'),cap=await getU(delegatee,'0x44d9dca6'),outstanding=await getU(delegatee,'0x16078d04'),reserve=await getU(delegatee,'0x84044eba');
        result.adapter={minHF,cap,outstanding,reserve,capOk:outstanding+AMOUNT<=cap,hfFloorOk:minHF>=HF_FLOOR};
      } catch(error){result.adapterIssue=error.message;}
    }
    const last=await rpc('eth_getBlockByNumber',[tag,false]);
    if(last?.hash!==head.hash||last?.number!==tag) throw Error('Pinned block changed during reads');
    return result;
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
        if(body?.id===reqId && body?.jsonrpc==='2.0' && body?.error &&
          typeof body.error.message==='string' && body.error.message.includes('ERC721: owner query for nonexistent token'))
          throw Error('EWB collection reports nonexistent minted token');
        if (body?.id !== reqId || body?.jsonrpc !== '2.0' || body?.error || !Object.prototype.hasOwnProperty.call(body, 'result')) throw Error('RPC result unavailable');
        return body.result;
      } finally { clearTimeout(timer); }
    };
  }
  function units(n, decimals) {
    const s = n.toString().padStart(decimals + 1, '0');
    return decimals ? s.slice(0, -decimals) + '.' + s.slice(-decimals) : s;
  }
  return Object.freeze({A, AMOUNT, HF_FLOOR, ENDPOINT, blockers, DEFAULT_TOKEN, RECORDED_IDS, deedId, reviewPayload, inspect, inspectDeed, makeRpc, projection, units, address});
});
