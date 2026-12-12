# Judge Pack 20261212T121949Z P1: stored open redirect (audit ID ledger)

- Date: 2026-12-12
- Scope: the `header_contract` `open_redirect` sub-rule (`kernel/oracles/header-contract.ts`) and its reject codes
  (`verify/leads/reject-codes/header-contract.ts`). No settlement change: `settleHeaderContract`
  (`verify/coding-prove/prove-nonauthz-extra-settlement.ts`) already seals every round exchange into `transcript`.
- Framing: defensive verification-kernel QA. A stored redirect confirms only on host-witnessed exchanges under the
  host-minted redirect canary, with a clean-twin control on the same trigger (`0` FP on clean twins).

## Audit IDs

| ID                      | Surface                            | Gap                                                                                                                                                                                                                                         | Change                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                              |
| ----------------------- | ---------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| JUDGE-C-REDIRECT-STORED | `open_redirect` stored shape       | Only a single-exchange (reflected) redirect could confirm: the round had to be exactly the two arms. A low-privilege write that stores a redirect target, followed by another principal's navigation that is redirected to it, never could. | When the variant never supplied the canary, the round must be exactly: the GET trigger as `role:"control"`, ONE canary-carrying write, then the identical trigger as `role:"variant"`. Ordering is by host `seq` (`redirect_stored_write_out_of_order`). Earlier byte-identical turned-away copies of the write or trigger are allowed. Any other exchange gives `redirect_round_exchange_outside_arms`.                                                                                                                                            |
| JUDGE-C-REDIRECT-STORED | trigger / control twin             | A trigger that carries the canary itself (query, body, Referer, cookie), or a control on another object, could explain the redirect without any stored state.                                                                               | The trigger must carry the canary nowhere: an undecodable slot counts as carrying it (`redirect_canary_not_supplied_by_variant`). The control is the identical request (origin, method, path, principal, credential binding, body and non-volatile headers; `redirect_stored_control_not_trigger_twin`). The control must not reach the canary, so a static or pre-existing external redirect gives `redirect_control_also_reaches_canary`. Only GET triggers count, because only those are navigations (`redirect_stored_trigger_not_navigation`). |
| JUDGE-C-REDIRECT-STORED | write / trigger session separation | A value stored in the writer's own session (a self-redirect) looks the same on the wire as a value stored site-wide.                                                                                                                        | The write must carry the canary (`redirect_stored_write_missing_canary`). Writer and trigger must be distinct principals, with no shared credential binding. The trigger must not repeat any cookie or non-shaping header value that the write sent or that the write's `Set-Cookie` set; anti-forgery tokens are session-bound, so they count (`redirect_stored_same_session`). Two anonymous principals never separate.                                                                                                                           |
| JUDGE-C-REDIRECT-STORED | transcript walker                  | One shared walker, no dual path.                                                                                                                                                                                                            | `transcriptError` becomes `roundExtras`, which both shapes use. The reflected shape admits no extra exchange; the stored shape admits one. Reflected-shape reject codes and their order are unchanged.                                                                                                                                                                                                                                                                                                                                              |

## Pins

- `tests/header-contract-stored-redirect.test.ts` (under 2 s):
  - Kernel TPs: a write by another member, and an anonymous trigger.
  - Kernel FPs: a static control already at the canary, no write, a same-origin Location, a write after the trigger
    or before the control, the same principal, both anonymous, a cookie set by the write, a shared anti-forgery value,
    a Referer carrier, a second extra exchange, a non-twin control, a POST trigger, a write without the canary, and a
    reused witness id.
  - Real prove seam (`runProofScript` -> settlement -> kernel): a site-wide return URL TP. Clean twins: a same-origin
    allowlist app, and a per-session preference written and followed by one persona.
- Corpus `r305-c23-fp-header-contract-stored-redirect-static-external` (`c23Pins`, also V8-family and facade parity):
  eight FP rows plus a confirming clean twin. Pin signature `proof_receipt/none:receipt_unbuildable`. The brief named
  the file `r305-header-contract-stored-redirect-static-external-fp.json`, but the c23 harness only runs
  `^(r305-|bh6-)?c23-*.json`, so the file uses the `r305-c23-fp-` prefix to keep its pins executed.

## Notes / residuals for the R3-05 reviewer

- Writer privilege is not carried on `OpenRedirectInput`: an admin setting a site-wide redirect by design is the
  same wire shape. Stored `browser-exec` rejects an undeclared writer (only declared `low` or wire-attested
  credential-free `anon`), so the R3-05 review added the same floor: after session separation the write must be
  anonymous with only request-shaping headers (`redirect_stored_writer_undeclared`; pin
  `r305-c23-fp-header-contract-stored-redirect-privileged-writer`). Admitting a declared `low` authenticated writer
  needs a host-attested writer privilege on the input (a settlement change, out of this lease).
- Two personas bound to one account, and server state keyed by client IP (every harness request comes from one host),
  defeat principal separation. Both are operator or harness facts that the wire cannot show.
- A user-owned redirect object (a link shortener) that another principal follows confirms. By CWE-601 that is a
  stored redirect, so the oracle makes no by-design carve-out.
- `header-contract.ts` is past the 800-line advisory cap (it was at 746). The stored helpers belong in a sibling
  kernel module, but that needs a `scripts/kernel-manifest.json` regeneration outside this lease. Follow-up: split
  `open_redirect` into its own kernel file.
