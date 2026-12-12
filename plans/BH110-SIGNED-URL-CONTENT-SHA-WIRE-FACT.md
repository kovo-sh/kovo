# BH110 bug hunt: signed-URL upload policy reads the signed content-sha256 value only from the wire (audit ID ledger)

- Audit ID: `BH110-SIGNED-URL-CONTENT-SHA-WIRE-FACT`
- Date: 2026-12-11
- Scope: `src/server/kernel/oracles/signed-url-upload-policy.ts` (`evaluateSignedUrlUploadPolicy`). Kernel lane (R3-05).
- Framing: defensive verification-kernel QA. Follow-up to BH101 (`plans/BH101-SIGNED-URL-ATTESTED-CLAIMS.md`), which made
  script arguments reject-only inputs on every path except one. Clean twins whose mint response itself carries the
  fact still confirm (0 false negatives on the clean path).

## Audit IDs

| ID                                                                                                                       | Surface                                        | Defect (false positive)                                                                                                                                                                                                                                                                                                                                                                                              | Guard                                                                                                                                                                                                                                                                                                                                                                                                                                                       |
| ------------------------------------------------------------------------------------------------------------------------ | ---------------------------------------------- | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `src/server/kernel/oracles/signed-url-upload-policy.ts:evaluateSignedUrlUploadPolicy:script-claim-as-evidence-fail-open` | `signed_url_upload_policy` terminal settlement | Whether a signed `x-amz-content-sha256` header bounds the upload was decided by `ex.mintedHeaders` first. The prove settlement forwards that value verbatim from `kovo.args.mintedHeaders`. A presign that signs `host;x-amz-content-sha256` and whose mint response does not echo the hash (the hash may be fixed at signing time) confirmed as an unbounded upload URL once the script claimed `UNSIGNED-PAYLOAD`. | The value now comes only from BH101's shared reader, `boundWireFacts`: the one JSON object that holds the minted URL (its own keys, its `fields` form, and a `headers` sibling), and only when that holder names no other link. The URL's own query is the other wire source. Script `mintedHeaders` stay reject-only (`bounded_minted_header`) and are never evidence. Any concrete hash anywhere in the response still rejects (`bounded_response_json`). |

## Pins

- End to end (prove host -> settlement -> kernel): `tests/signed-url-content-sha-signed-header-custody.test.ts`. The
  script-claimed `UNSIGNED-PAYLOAD` case confirms on main and rejects now. The control (no claim) rejects
  `bounded_signed_header` on both. The host-only PUT twin confirms on both.
- Kernel unit pins (`tests/kern-modern-saas-oracles.test.ts`, `BH110`). These confirm on main and reject now: a script-only
  claim over `{ url, method: 'PUT' }`, a `headers` claim in a holder that names another link, a `headers` claim on a
  parent object, and a `headers` claim in a holder of a URL held twice. Clean twins (confirm on both): a `headers`
  sibling, and a direct holder key, naming `UNSIGNED-PAYLOAD`.
- Parity corpus: `bh110-signed-url-unbound-parent-unsigned-payload-header-fp` (confirms on main, rejects now). Clean
  twin: `bh110-signed-url-wire-unsigned-payload-header-twin-tp`. R3-05 review pin:
  `bh110-review-signed-url-root-holder-other-link-unsigned-payload-header-fp` (confirms on main, rejects now).
- Review unit pins: a value the mint request carries and the response echoes rejects (main rejects it too; the first
  draft confirmed it), and a one-element array value never stands in for the header string.

## Notes

- **Corpus reach.** The parity harness derives `mintedHeaders` from the mint response's top-level `headers`, so it cannot
  express a script-only claim. That path is pinned end to end and at the kernel unit boundary. The corpus pins the
  closest wire variant: a root `headers` object that is not the URL's own holder.
- **TP trade-off.** A mint response whose `UNSIGNED-PAYLOAD` header sits outside the URL's own object (a parent or
  wrapper), or in a holder beside another link, no longer waives a signed content-sha256. This matches BH101's binding
  rule for the method.
- **Review round 1 (claude-opus-5-5, fresh session): APPROVE-WITH-FIXES, fixes applied.** No new confirm path compared
  with main. Fixed: (F1) a bound value the mint request carrier also contains (header name and `UNSIGNED-PAYLOAD`) is a
  client echo and is dropped, the same rule BH101 round 4 applies to the method; (F2) only a string value counts;
  (F3) the `boundWireFacts` doc now says a bound sha may come from the holder's `fields` form (still bound to the
  holder). Accepted loss, in line with BH101: a holder that also names another link (a download or callback URL) no
  longer waives the sha.
- **Delta verification (claude-opus-5-5, fresh session): APPROVE.** All three round-1 findings are closed and the fixes
  only remove confirm paths (HEAD confirms a subset of the first draft; base confirmed every HEAD-confirmed input once a
  script `mintedHeaders` claim is added).
- **R3-05 independent review (claude-opus-5-5, fresh session): APPROVE, no kernel change.** Every HEAD-confirmed input
  was confirmable on main with a script `mintedHeaders` claim; a concrete hash in the response or URL query still
  rejects first. Corpus pin `bh110-review2-signed-url-request-echoed-unsigned-payload-header-fp` (confirms on main,
  rejects now): the mint request's own query names `x-amz-content-sha256=UNSIGNED-PAYLOAD` and the URL holder echoes
  it, so the echo rule is reachable through the parity harness (via the query, not the body). modernSaas-only cases are
  not `kernel-parity-pin` pinnable, so the rejecter is pinned by `rejectedByOneOf` in `path-parity`.
- **Follow-up (exists on main, out of this lease).** The shared request carrier (`normalizeRequestCarrier`) does not
  base64-decode, so a base64-wrapped request echo is not seen. This affects the BH101 method-echo rule and this sha-echo
  rule alike. Fix it once in the carrier, not per fact.
