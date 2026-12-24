> **Historical audit:** describes the retired 5,000 USDC signing workflow. It is not current execution evidence. The primary 10,000 USDC facility remains HOLD; legacy signing files are removed.

# Audit — Position Desk, sign page and the 5,000 USDC payload

2026-12-19. Read-only audit of the pages this repository builds. Nothing was
signed, sent or broadcast; every check below is a read of the live pages or of
the repository's own modules, at the blocks named.

## Verified live

- **Sign page prepare**: PREPARED at block `26667082` — nonce 685, gas limit
  60,000,000 (block gasLimit; `eth_estimateGas` reverted), base fee 60,933,293
  wei, priority fee 1,885 wei, max fee 121,868,471 wei; USDC 6 / WETH 18
  decimals read; Pool, USDC, USDC variable debt and aEthWETH have code.
- **Unsigned raw hex rebuilt from the page's own module** (`EWBSigningOnly.unsignedType2Raw`):
  the rebuilt `rawHex` and `signingHash` equal the file's exactly — 209 bytes,
  `0x02 || RLP`, signing hash `0x0ee5e28888c5ec6a08d2098f1ca7e725c0b31fa1284b3159a8f9cfb7f1927fd0`.
- **Calldata**: `decodeBorrow` gives asset USDC, amount `5000000000` (5,000
  USDC), mode 2 (variable), referral 0, onBehalfOf the Owner wallet — the same
  bytes as the sign page's `DATA`.
- **5,000 USDC readiness run** at block `26667046`: `eth_estimateGas`
  Unavailable (execution reverted, node head), projected health factor 0;
  gates 1 PASS, 2 OPEN, 3 FAIL, 4 PASS, 5 FAIL, 6 FAIL, 7 OPEN; verdict NOT
  READY — 3 failed, 2 open.
- **Tests**: the repository's `test` job (Node, `signing-only.test.cjs` and
  `readiness.test.cjs`, including the new unsigned raw hex test) passed in CI
  on the commits named below; the Workers build passed.

## Bugs found and fixed

| # | Where | What was wrong | Fix |
| --- | --- | --- | --- |
| B-1 | `sign.html` | `ADDR` had no `WETH`, so the WETH `decimals()` `eth_call` went out without `to`; the node answered "stack underflow (0 <=> 1)" and Prepare was always NOT PREPARED | WETH address added; a failed decimals read is now named in the error | `31f08d3` |
| B-2 | `sign.html` | the Gate 6 row said OPEN; with the 5,000 USDC simulation it is FAIL (projected health factor 0) | the row now states both and that signing does not change it | `2b124af` |
| B-3 | `aave-sign-payload.json` | the preparation block/values were the earlier 26667044 read and there was no pointer to the raw hex | consolidated into one sign payload at the block 26667082 read, with the unsigned raw hex and signing hash recorded | same commit |
| B-4 | `sign.html` | the heading rendered "AAave dapp · Ballet sign" (the `A` mark plus "Aave") | now "Aave dapp · Ballet sign" | `a7fe1eb` |

## Open findings

| # | Severity | Finding |
| --- | --- | --- |
| O-1 | Medium | **Upfront gas cost exceeds the wallet.** 60,000,000 × 121,868,471 wei = 0.00731210826 ETH, while the Owner wallet holds 0.000193226908279146 ETH (block 26666904). A broadcast of this exact payload would be rejected for insufficient funds unless the wallet is topped up or a real `eth_estimateGas` answers (it reverts today). Signing is unaffected. |
| O-2 | Low | Two copies of `signing-only.js` exist — the root copy (with `unsignedType2Raw`, the type-2 builder and signature verification) and `stack-panel/signing-only.js` (shorter, no `unsignedType2Raw`). They have drifted. |
| O-3 | Low | The sign page withholds the raw signed bytes; the stack panel's signing cell shows `st.raw`. The two pages describe raw signed bytes differently. |
| O-4 | Info | Separate pinned blocks: preparation at 26667082, readiness at 26667046. They are printed as separate reads, not one snapshot. |

## Where the USDC lands

Aave V3 `Pool.borrow` transfers the borrowed asset to `msg.sender`. The
payload's `from` (caller) and `onBehalfOf` are both the Owner wallet
`0xc82A…46cf`, so the 5,000 USDC would go straight to the Owner wallet. It
would revert today: eligible collateral reads 0 (Gate 3 FAIL) and available
borrow reads 0 (Gate 5 FAIL), and `eth_estimateGas` reverts — signing is a
signature test, not a drawdown.

## Node-payment payload (separate, not populated)

`node-payment-payload.json` — the repositories hold **no node-payment
schedule**: no node recipients, amounts, token, payment contract or total
(searched all eleven repositories). The fields are `null` and `recipients` is
`[]` until a schedule or manifest is supplied; nothing was invented. The 5,000
USDC Aave payload is a drawdown, and the dashboard's minting-rights locks are
not a payment schedule.

## The stop-send raw hex

One consolidated sign payload, `aave-sign-payload.json` (replacing `aave-payload.json`
and `aave-payload-raw-hex.json`): **one contract — the Aave Pool** — and one
transaction, the unsigned EIP-2718 type-2 borrow call (`rawHex`, 209 bytes), its
signing hash, the decoded fields, the prepared reads, the upfront cost and the
recorded readiness. The dashboard, readiness, stack panel and snapshot remain
live and read-only. No signed bytes, no transaction hash and no broadcast are
included; no send method (`eth_sendTransaction`, `eth_sendRawTransaction`,
`wallet_sendCalls`) is called by the module.

## 2026-12-24 — Position Desk deployment and signing remediation

Status: execution BLOCKED. This section supersedes historical signing descriptions for the primary 10,000 USDC branch; historical 5,000 USDC payloads are not approved for reuse.

- User-supplied Cloudflare production record: main, deployment version 8684a57d, December 20, Ready. Preview branches are not production evidence. GitHub comparison: primary-10k-no-reown-hold was 3 commits ahead of main; ewb-pay-preview 1; fix/erc6551-deed-638-preflight 5.
- Primary branch deliberately removed legacy signing modules and replaced them with read-only facility diagnostics. The payment preview disables simulation and execution. The review manifest has null funding vault, delegator, adapter, enforcement contract, calldata and transaction request.
- Remediation: retain production dashboard; restore a minimal unsigned payload review panel only after exact secured route verification. Exclude ERC-6551 and obsolete 5k payloads. Do not bypass EWB security using direct Aave borrowing. Verify existing lock, vault callback and bridge mappings at a pinned block, collateral owner, eligible WETH, USDC debt delegation, liquidity, repayment and recovery wiring.
- Require a new Tenderly simulation of the actual existing secured route, with no state overrides or contract creation, proving 10,000 USDC delivery to 0xc82A59594560A3010F336ebe2e9CC4794DCD46cf and projected HF >= 2.0. Record trace, balances, debt and revert reason if any. Prior empty CREATE simulation e4904955-37fe-4ebb-a20d-c4472809fb41 is not financing evidence.
- Keep Foundry audit separate from static frontend deployment. Sentry build remediation belongs to the separate interface repository, not this static desk. Preserve TypeScript checks there.
- No live chain verification, test execution, funding, signing or broadcast performed in this audit. Do not promote preview to production based on this record.
