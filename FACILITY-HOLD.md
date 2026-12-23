# Primary facility — funding and execution blocked

The existing Position Desk is retained. The primary panel fixes 10,000 USDC (10,000,000,000 units), Ethereum Mainnet, Aave V3 variable debt, WETH collateral, proposed EWB ERC-20 security, minimum projected health factor 2.0, and intended payout to the existing Ballet address. The public view does not request a wallet connection, a signature, or an approval. It does not broadcast.

## Recovered contract mappings and module disposition

| Existing module | Disposition |
| --- | --- |
| Legacy EWB WhaleVault, MintingRightsVault, CreditBridge and Delta vault | Existing legacy ledger and monitoring retained. Aave candidate reading added; these addresses are references, not an assertion of eligibility, funding, or a functional bridge. |
| Drawdown bridge / drawdown vault prototypes from the existing Lock Adapter | Source reviewed; no verified deployed adapter and no ERC-20 secured route recovered. Prior HF 1.5 does not meet this facility's 2.0 requirement. |
| Lend pool / rights credit prototypes | Source reviewed; recorded default/lien and NFT approvals do not establish ERC-20 seizure or repayment of Aave debt. No live call enabled. |
| V4, ERC-6551 and unverified clone routes | Excluded from the primary facility. Historical monitoring is kept distinct from the primary route. |

Legacy wiring discrepancy (recorded in the source repository's mapping): WhaleVault callback does not point at the verified V1 CreditBridge, and the V1 bridge's vault mapping points at the MintingRightsVault. Reconfirm at a pinned block before any integration; do not substitute an unverified callback or deploy duplicates. The private funding vault and authorised delegator remain unidentified.

## Diagnostic behavior

Read-only JSON-RPC uses a fixed public Mainnet endpoint; this static page has no private Allnodes URL or credentials. It verifies chain ID, pins a fresh block, checks deployed code, derives Aave addresses from the official pool/provider and reads collateral status, available borrowing capacity, variable debt, candidate delegation allowance and the recipient's USDC balance. The aggregate projected HF is a conservative estimate from the current account liquidation threshold, not a secured-path simulation. Positive reads never certify the EWB lock, the counterparty's authorisation or a payout; unavailable reads are not treated as zero. No arbitrary call-data entry is provided.

## Release evidence

The owner requested removal of the administrative HOLD. Execution remains BLOCKED by unmet funding, delegation, deployed security and simulation requirements; a positive collateral diagnostic alone cannot certify this route. Before an executable unsigned transaction can exist, verify the EWB ERC-20 token and deployed enforcement contract including custody/lien, default recovery and release restrictions; identify the existing private funding vault and collateral owner; prove sufficient eligible collateral, delegatee code and allowance, market capacity, payout path and repayment/accounting; then simulate the exact secured route from its real sender at a fresh pinned block, including final receipt, debt and health checks. No raw transaction or nonce is generated. Direct Aave calls would bypass the EWB security and are not substitutes.

The old 5,000 USDC signing workflow is retired; sign.html is now an Etherscan contract directory; its old payload is replaced with a non-executable review manifest. Historical read-only diagnostics and the prior Git history are retained. The Etherscan contract panel replaces the external Aave dApp link. Its official contract links include read views and clearly separated manual WETH and Aave Pool contract-write navigation; these are not prefilled transactions or wallet connectors. Etherscan controls its own wallet options. The shared RPC across the active desk is Allnodes PublicNode; no other public RPC fallback is configured. Allnodes hosting and a private managed RPC connection have not been configured.

## Recovered historical borrowing reference

The existing gateway recorded at 0x44839adEFd73eAB2c0929267D996762107f7E452 is not approved: its reconstructed interface describes an Aave borrow and payout to the wallet, but no verified source, a fixed 1.5 HF floor, and differing debt/allowance account constants. The actual funding/delegation for the requested route is unverified. The recorded Delta vault's revenue router is 0xC810418CFB38E4b6cfE7Cc0ACb1bb4d0CF318c80. The primary reader uses the historically recorded Delta vault and Minting Rights Vault as read-only candidates, not confirmed participants. The adapter's historical fork job 151764617787 in run 49321184484 completed successfully on 14 December 2026; its validation record reports 52 fork tests at block 26629394. That historical success is not exact transaction simulation or proof of funded collateral. The dashboard excludes stated valuations and mock/sample balances from current readings and exported snapshots. Test fixtures remain local to automated tests and are not published assets.

The two user-identified EWB layer token contracts are directory references only. The 28 November 2026 approval is historical evidence, not a funding or delegation gate. The variable USDC debt token link is derived from a successful live pinned pool read. Private RPC credentials belong in the authorised server environment, not this static repository or frontend.
