(function () {
  'use strict';
  const core = window.EWBFacility;
  const el = id => document.getElementById(id);
  const out = (id, value) => { el(id).textContent = value; };
  const fmt = (v, d) => core.units(v, d);
  const clear = () => {
    for (const id of ['facility-funding-data','facility-delegation-data','facility-draw-data','facility-repay-data']) out(id, 'Not verified.');
    el('facility-debt-link').hidden = true; el('facility-debt-link').removeAttribute('href');
  };
  let busy = false;
  el('facility-read').addEventListener('click', async () => {
    if (busy) return;
    busy = true; clear(); el('facility-read').disabled = true;
    el('facility-delegator').disabled = true; el('facility-adapter').disabled = true;
    out('facility-read-state', 'Reading one Ethereum Mainnet block using Allnodes PublicNode…');
    try {
      const result = await core.inspect(core.makeRpc(window.fetch.bind(window)), el('facility-delegator').value.trim() || core.A.recipient, el('facility-adapter').value.trim() || null);
      out('facility-read-state', 'Pinned block ' + result.block + ' · ' + new Date(Number(result.timestamp) * 1000).toISOString() + ' · candidate only; secured route remains blocked.');
      out('facility-funding-data', 'Candidate supplied WETH: ' + fmt(result.wethBalance, 18) + ' · collateral flag: ' + (result.wethEnabled ? 'enabled' : 'disabled') + ' · total available borrow (USD): ' + fmt(result.acct[2], 8) + '. Authorisation and private funding vault unverified.');
      el('facility-debt-link').href = 'https://etherscan.io/address/' + core.address(result.debtToken) + '#readProxyContract';
      el('facility-debt-link').hidden = false;
      out('facility-delegation-data', 'USDC variable debt token: ' + result.debtToken + ' · ' + (result.allowance === null ? 'No candidate delegatee entered; authority unverified.' : 'Candidate allowance: ' + fmt(result.allowance, 6) + ' USDC. Adapter identity and authority unverified.'));
      out('facility-draw-data', 'Projected aggregate HF: ' + fmt(result.hf, 18) + ' (minimum 2.0: ' + (result.hfOk ? 'met' : 'not met') + ') · Aave capacity: ' + (result.capacityOk ? 'sufficient' : 'insufficient') + '. Exact secured simulation remains blocked.');
      out('facility-repay-data', 'Candidate variable USDC debt: ' + fmt(result.variableDebt, 6) + ' · Ballet address USDC balance: ' + fmt(result.payoutBalance, 6) + '. Neither proves an EWB facility payout or repayment.');
    } catch (error) {
      clear(); out('facility-read-state', 'Unavailable — ' + (error?.message || String(error)) + '. No gate passed; BLOCKED.');
    } finally {
      busy = false; el('facility-read').disabled = false; el('facility-delegator').disabled = false; el('facility-adapter').disabled = false;
    }
  });
  for (const id of ['facility-delegator','facility-adapter']) el(id).addEventListener('input', () => {clear();out('facility-read-state','Candidate changed; read again. BLOCKED.');});
  el('facility-copy').addEventListener('click', async () => {
    const json = JSON.stringify(core.reviewPayload(), null, 2);
    el('facility-review').value = json;
    el('facility-review').hidden = false;
    try { await navigator.clipboard.writeText(json); out('facility-copy-state', 'Unsigned review copied. No transaction fields or calldata.'); }
    catch (_) { el('facility-review').focus(); el('facility-review').select(); out('facility-copy-state', 'Select and copy the unsigned review below.'); }
  });
})();
