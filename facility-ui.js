(function () {
  'use strict';
  const core=window.EWBFacility, el=id=>document.getElementById(id);
  const out=(id,value)=>{el(id).textContent=value;};
  const fmt=(v,d)=>core.units(v,d);
  const inputs=['facility-token','facility-account','facility-policy','facility-adapter'];
  const results=['facility-deed-data','facility-funding-data','facility-delegation-data','facility-draw-data','facility-repay-data'];
  let timer=0,busy=false;
  function clear(){
    clearTimeout(timer); for(const id of results)out(id,'Not verified.');
    el('facility-debt-link').hidden=true;el('facility-debt-link').removeAttribute('href');
    el('facility-review').hidden=true;el('facility-review').value='';out('facility-copy-state','');
  }
  el('facility-read').addEventListener('click',async()=>{
    if(busy)return;busy=true;clear();el('facility-read').disabled=true;inputs.forEach(id=>el(id).disabled=true);
    out('facility-read-state','Reading deed and market at one Ethereum Mainnet block…');
    try{
      const started=Date.now();
      const r=await core.inspectDeed(core.makeRpc(window.fetch.bind(window)),el('facility-token').value.trim(),el('facility-policy').value.trim()||null,el('facility-adapter').value.trim()||null,Date.now(),el('facility-account').value.trim()||null);
      if(Date.now()-started>=60000 || Date.now()-Number(r.timestamp)*1000>=60000)throw Error('Snapshot expired during reads; read again');
      out('facility-read-state','Pinned block '+r.block+' · '+new Date(Number(r.timestamp)*1000).toISOString()+' · provider observations only; BLOCKED.');
      out('facility-deed-data','Token #'+r.tokenId+' · '+(r.owner?'current owner: '+r.owner+' · '+(r.ownerMatches?'matches payout wallet':'does not match payout wallet'):'ownership unavailable: '+(r.ownerIssue||'no valid owner'))+'. '+(r.existingLock?'Legacy WhaleVault lock ID: '+r.existingLock.lockId+'; reported flag '+r.existingLock.locked+'. ':'Legacy lock record unavailable. ')+(r.cloneLock?'Unverified clone lock ID: '+r.cloneLock.lockId+'; flag '+r.cloneLock.locked+'. ':'Clone lock record unavailable. ')+'Revenue Router TBA: '+(r.routerTba||r.routerStatus)+'. '+(r.account?'Observed ERC-6551 account: '+r.account+' ('+r.accountSource+'). '+(r.policyIssue||'Source/enforcement still unverified.'):'Account unavailable: '+(r.policyIssue||'no deployed account or policy mapping found')+'.'));
      const direct='Wallet direct WETH: '+fmt(r.walletWeth,18)+' · wallet→Pool WETH approval: '+fmt(r.walletApproval,18)+' (approval is not funds). ';
      out('facility-funding-data',direct+(r.position?'Account direct WETH: '+fmt(r.accountWeth,18)+' · supplied WETH: '+fmt(r.position.wethBalance,18)+' · collateral '+(r.position.wethEnabled?'enabled':'disabled')+'.':'Account supply unavailable.'));
      if(r.position){
        const p=r.position;
        el('facility-debt-link').href='https://etherscan.io/address/'+core.address(p.debtToken)+'#readProxyContract';el('facility-debt-link').hidden=false;
        out('facility-delegation-data',p.allowance===null?'No delegatee supplied.':'Account → exact delegatee allowance: '+fmt(p.allowance,6)+' USDC ('+(p.allowance>=core.AMOUNT?'amount met':'insufficient')+'). '+(r.adapter?'Adapter cap '+(r.adapter.capOk?'met':'insufficient')+' · contract HF floor '+fmt(r.adapter.minHF,18)+' ('+(r.adapter.hfFloorOk?'meets 2.0':'below 2.0')+').':'Adapter verification unavailable: '+(r.adapterIssue||'unverified')+'.'));
        out('facility-draw-data','Available borrowing: '+fmt(p.acct[2],8)+' base currency · projected aggregate HF '+fmt(p.hf,18)+' · 2.0 requirement '+(p.hfOk?'met':'not met')+' · '+(p.capacityOk?'capacity met':'capacity insufficient')+'. No atomic borrow-and-forward or exact secured simulation verified.');
        out('facility-repay-data','Observed policy lock: '+(r.locked===null?'unverified':r.locked?'locked':'not locked')+' · expiration Unix seconds: '+(r.expires===null?'unverified':r.expires)+' · actual variable USDC debt '+fmt(p.variableDebt,6)+' · payout wallet USDC '+fmt(p.payoutBalance,6)+'. Release authority and other encumbrances remain unverified.');
      }else{
        out('facility-delegation-data','Unavailable: no validated token-bound account.');
        out('facility-draw-data','Unavailable: no validated token-bound account. No executable payload.');
        out('facility-repay-data','Lock and debt unavailable; no assertion of locked or unlocked status.');
      }
      timer=setTimeout(()=>{clear();out('facility-read-state','Snapshot expired; read again. BLOCKED.');},Math.max(1,60000-(Date.now()-Number(r.timestamp)*1000)));
    }catch(error){clear();out('facility-read-state','Unavailable — '+(error?.message||String(error))+'. BLOCKED.');}
    finally{busy=false;el('facility-read').disabled=false;inputs.forEach(id=>el(id).disabled=false);}
  });
  for(const id of inputs)el(id).addEventListener('input',()=>{clear();out('facility-read-state','Input changed; read again. BLOCKED.');});
  el('facility-copy').addEventListener('click',async()=>{
    try{
      const json=JSON.stringify(core.reviewPayload(el('facility-token').value.trim()),null,2);
      el('facility-review').value=json;el('facility-review').hidden=false;
      try{await navigator.clipboard.writeText(json);out('facility-copy-state','Non-executable review copied. No calldata or transaction.');}
      catch(_){el('facility-review').focus();el('facility-review').select();out('facility-copy-state','Select and copy this non-executable review.');}
    }catch(error){out('facility-copy-state',error.message);}
  });
})();
