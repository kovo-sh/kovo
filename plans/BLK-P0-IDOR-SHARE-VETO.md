# P0: victim-setup IDOR later-share veto (audit ID ledger)

- Date: 2026-12-10
- Scope: confirmation-kernel `kernel/invariants/victim-setup-idor.ts` (`findVictimSetupCandidate` later-share veto) and
  `kernel/fact-graph/predicates.ts` (share/grant path + op-id helpers).
- Framing: defensive verification-kernel QA (control vs. variant). Clean twins keep rejecting (`0` FP).

## Audit IDs

| ID                     | Oracle / seam                                            | Gap                                                                                                                                                                                                                                                                                                                                                                                             | Fail-closed invariants kept                                                                                                                                                                            |
| ---------------------- | -------------------------------------------------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| BLK-P0-IDOR-SHARE-VETO | 2-persona victim-setup IDOR (`findVictimSetupCandidate`) | The victim-later-share veto used a local share/grant regex that drifted from `predicates.ts` (missed membership/role/privacy segments and `addXMember`-style op ids), then still depended on an exact-segment wordlist (share-link / sharing / `shares.json` / percent-encoded / query-action sub-routes slipped through). A victim's own later sharing of the minted object confirmed as IDOR. | Any landed victim mutation naming the minted id inside the setup..terminal window vetoes the candidate (no wordlist). Setup-time share/grant/visibility input still vetoes via `hasShareOrGrantInput`. |

## Rejecting FP pins

`tests/parity/corpus/kern-2persona-victim-setup-later-share-link-subword-opus-fp.json` (victim share-link sub-route
between setup and probe). `kern-2persona-victim-setup-intervening-victim-delete-opus-fp` now rejects earlier at
`attacker_provenance` (stage-only repin, still `confirmed=false`). Zero TP losses across the parity corpus.

## Independent R3-05 review

Fresh-session `claude-opus-5-5` review (2026-12-10) of the raw diff: the predicates unification is a strict superset of
the old local regexes (no new accept path); the residual exact-wordlist gap above was closed in the review commit.
