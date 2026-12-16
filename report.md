# Postfiatd MPTokenAuthorize Safety Assessment

Pinned upstream: postfiatorg/postfiatd `0085a1ff885d6a446369cf73a4430f75af22be55`. All file:line citations verified in a local checkout of that commit. Source: `src/xrpld/app/tx/detail/MPTokenAuthorize.cpp` (196 lines) unless stated.

## Source inventory
- L29-L33 `getFlagsMask`: returns `tfMPTokenAuthorizeMask`.
- L35-L42 `preflight`: account equal to holder returns `temMALFORMED` (L38-L39); otherwise `tesSUCCESS`.
- L44-L154 `preclaim`, split on whether `sfHolder` is present.
- Holder path (no holder field), L56-L114: unauthorize flag path L69-L97 — missing MPToken `tecOBJECT_NOT_FOUND` (L70-L71), non-zero `sfMPTAmount` `tecHAS_OBLIGATIONS` (L73-L81, missing issuance then `tefINTERNAL`), non-zero locked amount `tecHAS_OBLIGATIONS` (L83-L91), vault-locked flag under SingleAssetVault `tecNO_PERMISSION` (L92-L94), else `tesSUCCESS`. Comment L61-L65: zero-balance deletion after issuance destruction needs no issuance check.
- Holder create path L99-L113: missing issuance `tecOBJECT_NOT_FOUND` (L103-L104), issuer as holder `tecNO_PERMISSION` (L106-L107), existing token `tecDUPLICATE` (L110-L111), else `tesSUCCESS`.
- Issuer path (holder field present), L116-L153: missing holder account `tecNO_DST` (L116-L118), missing issuance `tecOBJECT_NOT_FOUND` (L120-L123), non-issuer actor `tecNO_PERMISSION` (L134-L135), issuance without `lsfMPTRequireAuth` `tecNO_AUTH` (L138-L140), holder token not pre-created `tecOBJECT_NOT_FOUND` (L142-L145), vault/loan-broker pseudo-account `tecNO_PERMISSION` (L147-L151), else `tesSUCCESS`.
- L156-L180 `createMPToken`: owner-directory insert, failure `tecDIR_FULL` (L165-L169); sets account, issuance id, flags, owner node (L171-L176); inserts entry (L177).
- L182-L194 `doApply`: delegates to `authorizeMPToken` with issuance id, account, flags, holder.

## Findings
- F1 (medium): unauthorize is blocked by either balance or locked amount, and separately by the vault-locked flag — three distinct obligation gates.
- F2 (low): issuer allowlisting only applies to require-auth issuances; otherwise `tecNO_AUTH`, and the holder must create the token first.
- F3 (medium): pseudo-accounts (vault, loan broker) cannot be unauthorized by the issuer — implicitly always authorized (comment L147-L149).
- F4 (low): zero-balance token deletion remains possible after issuance destruction (edge case L61-L65).
- F5 (info): self-holder transactions are malformed at preflight, before any ledger reads.

## Claim-to-evidence index
- Flags mask: [source-derived] MPTokenAuthorize.cpp#L29-L33; case distinct-holder-ok.
- Preflight self-holder: [source-derived] MPTokenAuthorize.cpp#L35-L42; cases self-holder-malformed, distinct-holder-ok, no-holder-ok.
- Unauthorize gates: [source-derived] MPTokenAuthorize.cpp#L69-L97; cases unauthorize-missing-token, unauthorize-nonzero-amount, unauthorize-locked-amount, unauthorize-vault-locked, unauthorize-zero-ok, unauthorize-after-issuance-destroyed-zero.
- Holder create gates: [source-derived] MPTokenAuthorize.cpp#L99-L113; cases holder-create-missing-issuance, holder-create-issuer-as-holder, holder-create-duplicate, holder-create-ok.
- Issuer allowlist gates: [source-derived] MPTokenAuthorize.cpp#L116-L153; cases issuer-missing-holder, issuer-missing-issuance, issuer-non-issuer-actor, issuer-no-require-auth, issuer-token-not-created, issuer-pseudo-account-protected, issuer-authorize-ok.
- Token creation / directory: [source-derived] MPTokenAuthorize.cpp#L156-L180; cases create-token-dir-insert-ok, create-token-dir-full.
- Account deletion interaction: [source-derived] MPTokenAuthorize.cpp#L116-L118; case account-deletion-holder-gone. [unsupported] live deleted-account state.
- Resource exhaustion: [modelled] fee-bounded authorize count; cases resource-exhaustion-1000-authorizes, resource-exhaustion-fee-bound. [unsupported] live load test.
- Manifest integrity: [modelled] cases manifest-report.md, manifest-README.md, manifest-tamper-detected with full SHA-256 digests.

## Reproduction
`bash run_all.sh` verifies `evidence/SHA256SUMS` before regeneration, runs `harness/mptokenauthorize.py`, prints `harness=PASS`, regenerates and re-verifies the manifest. CI runs the same plus a tamper-abort job.
