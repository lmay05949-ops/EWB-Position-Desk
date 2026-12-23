# 10,000 USDC ERC-6551 facility — read-only review (BLOCKED)

This branch updates the primary facility on the Position Desk while retaining historical ledgers and diagnostics. The default read-only candidate is now previously recorded spare EWB #6234; the requested #638 ownerOf reverted. No ownership, enforceable lock, funding or account deployment is inferred from selecting an ID. Other token IDs may be inspected individually, except the ring-fenced 636 and 640. No collateral is pooled or pledged. The prior Delta vault and Minting Rights Vault are not default funding or delegatee addresses.

- Ethereum Mainnet, Aave V3, variable USDC debt, WETH collateral, 10,000 USDC (10,000,000,000 base units), intended payout to 0xc82A59594560A3010F336ebe2e9CC4794DCD46cf, projected HF floor 2.0.
- Reads deed owner, legacy WhaleVault lock observations (unavailable on failure), direct wallet WETH and wallet-to-Pool approval, separately.
- An optional existing ERC-6551 account address may be inspected even when no lock exists. Its token() and owner() are observations, not source authentication or canonical registry verification.
- With a supplied existing debt-linked lock policy, validate its accountOf and reverse mapping, collection, debt token, owner, implementation code, canonical registry account() (salt zero), token(), policy(), and observed locked/expiry state; no address is invented or account created.
- Read the mapped account's direct WETH, supplied WETH/collateral flag, available borrowing, variable debt, exact delegatee allowance and projected HF at the same block. Compare the debt token against the expected V3 mapping, and observe delegatee addresses, cap, recipient and contract HF floor if the supported ABI answers.
- The existing Revenue Router tokenTBA directory is read automatically at the pinned block. Zero means no entry in that directory, not that no account exists elsewhere. Nonzero mappings must pass account token()/owner() checks before position reads. The unverified V2 clone lock observation is kept separate. The selector lists previously observed owned NFTs. Shared Allnodes PublicNode RPC. Chain ID and genesis checked, fresh pinned block checked for changed hash. Results expire; changing inputs clears them. Provider results are assertions, not proofs. No private RPC credentials.
- Source reference: EWBWhaleVaultV2 commit 846587d34838b8d325772a16d2d86a1914565251, contracts/EWBAaveDebtLinkedLock.sol and contracts/EWBDrawdownDelegatee.sol. That source is a prototype; the lock stops account execution, so real funding and delegation must precede lock. Its delegatee uses a 1.5 floor and separate borrowFor/forwardUSDC calls; deployed mapping, source matching, atomicity, encumbrances, and effective repayment/recovery authority are not established. Never conflate ownership or recorded face valuation with liquid WETH.
- The old 10k review JSON is replaced with a non-executable ERC-6551 review manifest; no calldata, transaction or signing. Existing legacy pages remain historical/read-only or manual navigation, not a facility authorisation.

## Release evidence

The source changes are not a deployment and do not assert that any candidate has a funded account or an enforceable lock. No funding, token transfers, approvals, contract deployment, locking, loan or signatures were performed. A current deployed account, policy and adapter must be independently authenticated and audited, actual collateral and delegation must be sufficient, EWB rights and prior encumbrances verified, and the full atomic drawdown/payout/debt effects simulated before any executable transaction. Aave liquidation may still occur. The 47 local tests use mock RPC responses; they are not a mainnet test. The exact live Hostinger source has not been authenticated against this branch; the branch is a review patch, not a live-site update.

## Read-only live observations — 23 December 2026

Allnodes PublicNode Ethereum Mainnet block 26694839, hash 0x472753038099df9b2f48ed933de1cd4fae0d38173a498b11e98fd2b9aec4d68c. Block hash was rechecked after the ownership and balance reads.

- EWB collection ownerOf(638) reverted with "ERC721: owner query for nonexistent token". No mint or substitute token is created.
- ownerOf(4283), ownerOf(5919), ownerOf(6037), ownerOf(6234), ownerOf(9332), ownerOf(9246), ownerOf(8949) each returned the Ballet address. The verified legacy vault and unverified clone returned lock ID zero and false lock flag for each. These are limited observations, not proof of no other liens.
- Revenue Router tokenTBA returned the zero address for all eight IDs. No independently created registry account has been ruled out. The full-range canonical registry creation-log request was denied (HTTP 403); only the recent 5,000-block filtered request succeeded and returned no matches. Do not infer non-existence of all token-bound accounts.
- Canonical WETH balanceOf(Ballet) = 0; WETH allowance(Ballet, Pool) = 500 raw wei (0.0000000000000005 WETH). Neither the approval history nor the NFT face funds a loan.
- At the earlier fresh block 26694835, Aave Pool getUserAccountData(Ballet) returned zero collateral, zero debt and zero available borrowing, with the no-debt max health-factor sentinel. No account-specific funded debt position could be verified.

#6234 is the previously recorded spare and the default for inspection only; ownership is not fresh pledge consent. Other existing candidates remain selectable. No loan, signature, approval, mint, lock, fund movement, deployment or pledge has occurred.
