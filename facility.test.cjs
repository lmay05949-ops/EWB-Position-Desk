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
 const p=f.reviewPayload();assert.equal(p.requestedAmountUSDC,'10000');assert.equal(p.amountBaseUnits,'10000000000');assert.equal(p.chainId,1);assert.equal(p.debtMode,2);assert.equal(p.minimumProjectedHealthFactor,'2.0');assert.equal(p.execution,'BLOCKED');assert.equal(p.executable,false);assert.equal(p.transactionRequest,null);assert.equal(p.calldata,null);assert.equal(p.security.tokenAddress,null);assert.equal(p.security.type,'ERC-6551');assert.equal(p.security.tokenId,'6234');assert.equal(p.simulation.status,'BLOCKED');assert.deepEqual(JSON.parse(fs.readFileSync('aave-sign-payload.json','utf8')),p);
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

const deedAccount='0x'+'7'.repeat(40), policy='0x'+'8'.repeat(40), implementation='0x'+'9'.repeat(40);
function deedMock(opts={}){
 const base=mock(), calls=[];
 const rpc=async(method,params)=>{
  calls.push([method,params]);
  if(method==='eth_getBlockByNumber'&&params[0]==='0x0')return {hash:opts.badGenesis?'0x0':'0xd4e56740f876aef8c010b86a40d5f56745a118d0906a34e69aec8c0db1cb8fa3'};
  if(method==='eth_getBlockByNumber'&&params[0]!=='latest'&&opts.reorg)return {...head,hash:'0x'+'2'.repeat(64)};
  if(method!=='eth_call')return base.rpc(method,params);
  assert.equal(params[1],head.number);
  const [{to,data}]=params, sig=data.slice(0,10);
  if(sig==='0x6352211e'){assert.equal(to,f.A.collection);assert.equal(BigInt('0x'+data.slice(10)),638n);if(opts.nonexistent)throw Error('EWB collection reports nonexistent minted token');return abi(opts.otherOwner||f.A.recipient);}
  if(sig==='0x674cc378')return abi(opts.routerAccount||0);
  if(sig==='0xdd62ed3e')return abi((1n<<256n)-1n);
  if(sig==='0x63ee75fd'||sig==='0xa6cd5f88')return abi(0);
  if(sig==='0x697b2365')return abi(f.A.collection);
  if(sig==='0x06433b1b')return abi(f.A.registry);
  if(sig==='0x43a70d01')return abi(f.A.usdcDebt);
  if(sig==='0x8da5cb5b')return abi(f.A.recipient);
  if(sig==='0x11464fbe')return abi(implementation);
  if(sig==='0x8f4e4321'||sig==='0x246a0021')return abi(deedAccount);
  if(sig==='0xfc0c546a')return abi(1,f.A.collection,opts.mismatch?639:638);
  if(sig==='0x0505c8c9')return abi(policy);
  if(sig==='0x773c02d4')return abi(638);
  if(sig==='0xcbf9fe5f')return abi(opts.locked?1:0);
  if(sig==='0xa87644c8')return abi(opts.locked?2000000000:0);
  if(sig==='0xd283e75f')return abi(0);
  if(sig==='0x365090a0')return abi(f.A.usdcDebt);
  if(sig==='0x70a08231')return abi(0);
  return base.rpc(method,params);
 };
 return {rpc,calls};
}
test('deed 638: no old vault fallback, large approval is not WETH and unknown account is unavailable',async()=>{
 const m=deedMock(),r=await f.inspectDeed(m.rpc,638,null,null,NOW);
 assert.equal(r.ownerMatches,true);assert.equal(r.walletWeth,0n);assert.equal(r.walletApproval,(1n<<256n)-1n);
 assert.equal(r.account,null);assert.equal(r.position,null);assert.equal(r.execution,'BLOCKED');
 assert.equal(m.calls.some(([method,p])=>method==='eth_call'&&p[0].to===f.A.delta),false);
});
test('existing account without policy: inspect token binding and actual Aave position but lock unknown',async()=>{
 const r=await f.inspectDeed(deedMock().rpc,638,null,null,NOW,deedAccount);
 assert.equal(r.account,deedAccount);assert.equal(r.locked,null);assert.equal(r.position.wethBalance,10000000000000000000n);assert.equal(r.execution,'BLOCKED');
});
test('existing debt-linked policy: resolve account and observe unlocked state; not execution approval',async()=>{
 const r=await f.inspectDeed(deedMock().rpc,638,policy,null,NOW);
 assert.equal(r.account,deedAccount);assert.equal(r.locked,false);assert.equal(r.position.debtToken,f.A.usdcDebt);assert.equal(r.execution,'BLOCKED');
});
test('mismatched token binding invalidates Aave position',async()=>{
 const r=await f.inspectDeed(deedMock({mismatch:true}).rpc,638,policy,null,NOW);
 assert.equal(r.account,null);assert.equal(r.position,null);assert.match(r.policyIssue,/binding mismatch/);
});
test('frozen tokens rejected before network; review rejects too',async()=>{
 for(const id of [636,640]){await assert.rejects(f.inspectDeed(()=>{throw Error('network called')},id,null,null,NOW),/ring fence/);assert.throws(()=>f.reviewPayload(id),/ring fence/);}
});
test('wrong genesis and reorg invalidate deed diagnostics',async()=>{
 await assert.rejects(f.inspectDeed(deedMock({badGenesis:true}).rpc,638,null,null,NOW),/genesis mismatch/);
 await assert.rejects(f.inspectDeed(deedMock({reorg:true}).rpc,638,null,null,NOW),/Pinned block changed/);
});

test('missing minted deed is explicit and still reports wallet WETH and approval; no account inspected',async()=>{
 const r=await f.inspectDeed(deedMock({nonexistent:true}).rpc,638,null,null,NOW);
 assert.equal(r.owner,null);assert.match(r.ownerIssue,/nonexistent/);assert.equal(r.walletWeth,0n);
 assert.equal(r.account,null);assert.equal(r.position,null);assert.equal(r.execution,'BLOCKED');
});
test('registered Revenue Router TBA is observed and validated, never treated as a verified lock',async()=>{
 const r=await f.inspectDeed(deedMock({routerAccount:deedAccount}).rpc,638,null,null,NOW);
 assert.equal(r.routerTba,deedAccount);assert.equal(r.account,deedAccount);assert.match(r.accountSource,/router/);assert.equal(r.locked,null);assert.equal(r.execution,'BLOCKED');
});
test('zero router mapping is not proof of absence and no old vault fallback',async()=>{
 const r=await f.inspectDeed(deedMock().rpc,638,null,null,NOW);
 assert.equal(r.routerStatus,'not recorded');assert.equal(r.routerTba,null);assert.equal(r.account,null);
});
test('other deed owner blocks the account even when a router address is recorded',async()=>{
 const r=await f.inspectDeed(deedMock({routerAccount:deedAccount,otherOwner:implementation}).rpc,638,null,null,NOW);
 assert.equal(r.ownerMatches,false);assert.equal(r.account,null);assert.equal(r.position,null);
});
test('RPC transports surface the specific nonexistent-token revert, not a zero balance',async()=>{
 const rpc=f.makeRpc(async()=>({ok:true,json:async()=>({jsonrpc:'2.0',id:1,error:{code:3,message:'execution reverted: ERC721: owner query for nonexistent token'}})}));
 await assert.rejects(rpc('eth_call',[]),/nonexistent minted token/);
});
