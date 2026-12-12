# COHORT-B-HANDLE-VETO-STRUCTURAL-PLANES: tenancy handle veto structural planes (audit ID ledger)

- Date: 2026-12-12
- Scope: `src/server/kernel/oracles/tenancy-handle-veto.ts` (`victimIssuedHandle` redeemer plane).
- Framing: defensive verification-kernel QA (Cohort B P0 sound fix). This is a scoped loosening of the
  `intervening_share_or_grant` veto. Every value carrier stays matched, and the forbidden "must first appear on
  principal_b" exemption is not introduced.

## Audit IDs

| ID                                     | Surface                                                  | Defect                                                                                                                                                                                                                                                                                                                                                    | Guard                                                                                                                                                                                                                                                                                                                                              |
| -------------------------------------- | -------------------------------------------------------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| COHORT-B-HANDLE-VETO-STRUCTURAL-PLANES | tenancy canary victim-issued handle (C47 FP-08 / C53 K1) | Live server-rendered (HTML form) bindings were vetoed by false `victimIssuedHandle` collisions: an ISO calendar date (`2026-12-12`), HTML form field keys (`password_1` / `password_2`) declared by a principal_b page and submitted by principal_a, and an IPv4 loopback authority (`127.0.0.1:<port>`) whose spelling differs from the recorded origin. | `redeemPlanes`: (1) pure ISO `YYYY-MM-DD` tokens and IPv4 address literals / the exchange's own origin hostname are dropped from the redeemer plane (whole tokens only); (2) a token the request carries ONLY as a query / urlencoded / multipart / JSON key is matched against issued values minus HTML form-control `name` declarations (`<input | select | textarea | button name=...>`). A key equal to any other issued value (JSON leaf, text, hidden-input `value`, header) still vetoes. |

## Preserved pins

- R3-05 C53 key carriers: `c53-k1-tenancy-grant-map-key-fp`, plus the `organizationId` GraphQL-variable key, query-key,
  cookie-name and header-name rows in `tests/kernel-tenancy-issued-handle.test.ts`. They are JSON-issued, so they still reject.
- `c53-tenancy-anon-public-pre-run-join-link-fp`, `c53-tenancy-anon-public-pre-run-share-query-fp`, and all of
  `tests/kernel-tenancy-handle-squat.test.ts`.
- `publicBeforeIssue` still reads the whole raw request (`rawReq`) as its echo plane, so that rule only gets tighter.

## Pins

- Corpus: `tests/parity/corpus/r305-cohort-b-handle-veto-form-value-and-date-suffix-fp.json` (`side: fp`,
  `intervening_share_or_grant`). A date-prefixed opaque join code (`2026-12-12-x9k2m`) sits in a principal_b hidden-input value. principal_a redeems it as a form value, beside schema keys, a pure date and a loopback `Origin`. Its no-code twin confirms
  on this kernel and was falsely vetoed before.
- Rung-1: `tests/tenancy-handle-veto-structural-planes.test.ts`. It covers the three collision classes with their rejecting twins: form value, hidden-input
  value as value / key, date-suffix code, JSON-issued value as a key, a form-control name echoed as text / sent as a value /
  in the path, a share path under the origin, a foreign `Host`, and a join link in a form value.

## Known residuals (documented, not closed)

- A handle a principal_b page issues ONLY as an HTML form-control `name` and principal_a sends ONLY as a request key is
  treated as form schema.
- Key / value planes need a declared `application/x-www-form-urlencoded` or `multipart/form-data` media type, or a
  JSON-parseable body. A form body with no content type stays all-value and still vetoes on its keys (fail-closed).
- A capability that is the entire hostname of an exchange's own origin, or an IPv4 literal, is treated as transport
  addressing. The labels of a named host stay scanned.
- Date-time tokens (`2026-12-12t10`) and RFC 850 dates (`12-dec-26`) are not exempted (fail-closed).
