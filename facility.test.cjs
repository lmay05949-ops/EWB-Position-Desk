'use strict';
const {test} = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const vm = require('node:vm');
const f = require('./facility-core.js');
const instr = n => '0x' + BigInt(n).toString(16);
const abi = (...items) => '0x' + items.map(v => BigInt(v).toString(16).padStart(64,'0')).join('');
const addresses = Array.from({length:5}, (_,i) => '0x'+String(i+1).padStart(40,'0'));
const [provider, oracle, dp, debt, aweth] = addresses;
const NOW = 1760000000000;
const head = {number:'0x1234',timestamp:instr(BigInt(NOW/1000)),hash:'0x'+'1'.repeat(64)};
function mock(opts={}) {
  const calls=[];
  const rpc=async(method, params) => {
    calls.push([method,params]);
    if(method==='eth_chainId') return opts.chain||'0x1';
    if(method==='eth_getBlockByNumber') return params[0]==='latest' ? (opts.head||head) : (opts.reorg ? {...head,hash:'0x'+'2'.repeat(64)} : head);
    if(method==='eth_getCode') {assert.equal(params[1],head.number);return opts.noCode ? '0x' : '0x6001';}
    assert.equal(method,'eth_call');assert.equal(params[1],head.number);
    const [{data,to}]=params;
    switch(data.slice(0,10)){
      case '0x0542975c': assert.equal(to,f.A.pool);return abi(provider);
      case '0xfca513a8': assert.equal(to,provider);return abi(oracle);
      case '0xe860accb': assert.equal(to,provider);return abi(dp);
      case '0x365090a0': assert.equal(to,f.A.pool);return abi(debt);
      case '0xcff027d9': return abi(aweth);
      case '0x8c89b64f': return abi(100000000n);
      case '0xb3596f07': return abi(opts.price ?? 100000000n);
      case '0x313ce567': return abi(6);
      case '0xbf92857c': return opts.short ? '0x' : abi(...(opts.account||[3000000000000n,0,2200000000000n,8000,7500,0]));
      case '0x28dd2d01': assert.equal(to,dp);return abi(10000000000000000000n,0,0,0,0,0,0,0,1);
      case '0x70a08231': return abi(0);
      case '0x6bd76d24': assert.equal(to,debt);return abi(10000000000n);
      default: throw Error('Unexpected selector '+data);
    }
  };
  return {rpc,calls};
}
test('fixed 10k facility, variable debt, exact units and 2.0 floor; static review cannot be signed', () => {
 const p=f.reviewPayload();assert.equal(p.requestedAmountUSDC,'10000');assert.equal(p.amountBaseUnits,'10000000000');assert.equal(p.chainId,1);assert.equal(p.debtMode,2);assert.equal(p.minimumProjectedHealthFactor,'2.0');assert.equal(p.execution,'BLOCKED');assert.equal(p.executable,false);assert.equal(p.transactionRequest,null);assert.equal(p.calldata,null);assert.equal(p.security.tokenAddress,null);assert.equal(p.simulation.status,'BLOCKED');assert.deepEqual(JSON.parse(fs.readFileSync('aave-sign-payload.json','utf8')),p);
});
test('zero collateral cannot pass HF or capacity',()=>{const p=f.projection([0n,0n,0n,0n,0n,0n],100000000n);assert.equal(p.hf,0n);assert.equal(p.hfOk,false);assert.equal(p.capacityOk,false);});
test('projection counts existing debt and rounds added debt upward',()=>{const p=f.projection([3000000000000n,500000000000n,2200000000000n,8000n,7500n,0n],100000001n);assert.equal(p.debtAdded,1000000010000n);assert.equal(p.hfOk,false);assert.equal(p.capacityOk,true);});
test('exact 2.0 floor boundary passes diagnostic only',()=>{const p=f.projection([2500000000000n,0n,1000000000000n,8000n,7500n,0n],100000000n);assert.equal(p.hf,f.HF_FLOOR);assert.equal(p.hfOk,true);});
test('pinned funded candidate and allowance still BLOCKED',async()=>{const {rpc,calls}=mock();const r=await f.inspect(rpc,f.A.recipient,f.A.delta,NOW);assert.equal(r.execution,'BLOCKED');assert.equal(r.hfOk,true);assert.equal(r.capacityOk,true);assert.equal(r.allowance,f.AMOUNT);assert.equal(r.debtToken,debt);assert.equal(r.wethEnabled,true);assert.equal(calls.filter(x=>x[0]==='eth_getBlockByNumber').length,2);});
test('wrong chain fails closed',async()=>{await assert.rejects(f.inspect(mock({chain:'0x5'}).rpc,f.A.recipient,null,NOW),/Wrong chain/);});
test('stale head fails closed',async()=>{await assert.rejects(f.inspect(mock({head:{...head,timestamp:instr(BigInt(NOW/1000)-301n)}}).rpc,f.A.recipient,null,NOW),/stale/);});
test('missing bytecode fails closed',async()=>{await assert.rejects(f.inspect(mock({noCode:true}).rpc,f.A.recipient,null,NOW),/Missing deployed code/);});
test('empty ABI result fails closed',async()=>{await assert.rejects(f.inspect(mock({short:true}).rpc,f.A.recipient,null,NOW),/ABI return/);});
test('reorg fails closed',async()=>{await assert.rejects(f.inspect(mock({reorg:true}).rpc,f.A.recipient,null,NOW),/Pinned block changed/);});
test('invalid candidate fails before network',async()=>{await assert.rejects(f.inspect(()=>{throw Error('network called');},'0x0',null,NOW),/Invalid nonzero/);});
test('transport rejects transaction/signing methods without network', async()=>{const rpc=f.makeRpc(()=>{throw Error('network called');});for(const method of ['eth_sendTransaction','eth_sendRawTransaction','eth_signTransaction','eth_requestAccounts','wallet_sendCalls','eth_estimateGas'])await assert.rejects(rpc(method,[]),/Non-read RPC method blocked/);});
test('transport rejects wrong response ID and errors', async()=>{const rpc=f.makeRpc(async()=>({ok:true,json:async()=>({jsonrpc:'2.0',id:99,result:'0x1'})}));await assert.rejects(rpc('eth_chainId',[]),/unavailable/);});
test('all active HTML/JS pages exclude connection and signing runtime',()=>{
 const paths=['index.html','sign.html','stack-panel/index.html','system-readiness/index.html','credit-bridge/index.html','facility-core.js','facility-ui.js'];
 for(const path of paths){const s=fs.readFileSync(path,'utf8');assert.doesNotMatch(s,/window\.ethereum|eth_requestAccounts|eth_signTransaction|WalletConnect|Reown|signing-only\.js/i,path);if(path.endsWith('.html'))for(const m of s.matchAll(/<script(?:\s[^>]*)?>([\s\S]*?)<\/script>/g))if(m[1].trim())new vm.Script(m[1],{filename:path});}
 assert.equal(fs.existsSync('signing-only.js'),false);assert.equal(fs.existsSync('stack-panel/signing-only.js'),false);
 const html=fs.readFileSync('index.html','utf8');assert.match(html,/id="primary-facility"/);assert.match(html,/id="sec-locks"/);assert.match(html,/Etherscan contract panel/);assert.match(html,/BLOCKED/);
});

test('active panels use only Allnodes PublicNode and Etherscan links; facility transaction remains blocked; manual official links only',()=>{
 const paths=['index.html','sign.html','stack-panel/index.html','system-readiness/index.html','credit-bridge/index.html','facility-core.js','facility-ui.js'];
 for(const path of paths){const s=fs.readFileSync(path,'utf8');assert.doesNotMatch(s,/app\.aave\.com|cloudflare-eth\.com|rpc\.nodeflare\.app/i,path);}
 const sign=fs.readFileSync('sign.html','utf8');assert.match(sign,/BLOCKED — no executable facility transaction/);assert.match(sign,/Private managed node not connected/);assert.match(sign,/f466bb8b5db67461232e20d3c8b530087536f3a029561e99be608ec1507cd31a/);
 const writeLinks=[...sign.matchAll(/href="([^"]+#write(?:Proxy)?Contract)"/g)].map(m=>m[1]);
 assert.deepEqual(writeLinks, ['https://etherscan.io/address/0xC02aaA39b223FE8D0A0e5C4F27eAD9083C756Cc2#writeContract','https://etherscan.io/address/0x87870Bca3F3fD6335C3F4ce8392D69350B4fA4E2#writeProxyContract']);
 assert.equal(f.ENDPOINT,'https://ethereum-rpc.publicnode.com');
});
