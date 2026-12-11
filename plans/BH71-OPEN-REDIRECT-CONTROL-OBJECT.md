# BH71 bug hunt: open-redirect control binds the variant request and the round (audit ID ledger)

- Date: 2026-12-11
- Scope: the `header_contract` `open_redirect` sub-rule (`kernel/oracles/header-contract.ts` `evaluateOpenRedirect`)
  and its prove settlement (`coding-prove/prove-nonauthz-extra-settlement.ts` `settleHeaderContract`, transcript plumb
  only). Confirmation-kernel bytes change, so the R3-05 lane applies.
- Framing: defensive verification-kernel QA. A redirect target stored earlier in the round is not an
  input-controlled redirect (`0` FP on clean link-redirect apps).

## Audit IDs

| ID                                | Surface                                         | Defect (false positive)                                                                                                                                                                                                                                                                                                                                                                                           | Guard                                                       |
| --------------------------------- | ----------------------------------------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ----------------------------------------------------------- |
| BH71-OPEN-REDIRECT-CONTROL-OBJECT | `evaluateOpenRedirect` / `settleHeaderContract` | The benign control was bound by origin, method and pathname only (query stripped), and settlement passed no transcript. A round that PATCHed object A's stored redirect target to the canary, then sent a variant `GET /r?id=A&next=<canary>` (the app ignores `next`) and a control `GET /r?id=B`, confirmed `open_redirect` on a clean app. A same-object control sent before the store confirmed the same way. | Guards (1) to (4) below, all evaluated before confirmation. |

## Guards

1. **Request binding** (`controlBindsRequest`, `redirect_control_object_mismatch`, lattice `flash_suppliable`): the
   control must be the variant's request with only the canary slot changed.
   - Query pairs and decoded request-body leaves (`extractWireLeafSet`) must be equal once the variant's canary-carrying
     pairs, and those keys in the control, are dropped. Repeated names keep their value order. A non-empty opaque or
     truncated body fails closed unless the raw bodies are equal, and so does path text beyond `MAX_BIND_PATH_CHARS`
     (`kovo-cap: physical:REDIRECT_BIND_PATH_CHARS`; leaf paths repeat ancestor keys). Slots test the query key or
     nearest body key and the value apart, never the full path.
   - Request headers must be equal in order and count (host transport headers dropped). A cookie that differs between
     the arms is admitted only when the variant never sent it and the variant's response set every value the control
     sends (the round jar after a first visit). The variant never carries a differing cookie value, since that value
     could hold the canary in any encoding.
2. **Round transcript** (`transcriptError`): the new required `OpenRedirectInput.transcript` is every host-sealed
   exchange of the round (settlement passes `state.exchanges` sealed through `sealRoundExchange`).
   - It must be exactly the two arms, matched by id AND request content
     (`redirect_transcript_missing_arms` / `redirect_transcript_unwitnessed`, lattice `integrity`).
   - The only other exchanges admitted are byte-identical copies of the variant request (same origin, method, path,
     actor, credential binding, body and headers) sent before it that the server turned away for retry: a throttled
     or 5xx typed outcome with a non-empty `Retry-After` and no `Set-Cookie`. This covers a retry after a warm-up 503. Entries
     equal to an arm are matched first; every other entry must itself be host-witnessed.
   - Any other exchange, read or write, rejects (`redirect_round_exchange_outside_arms`, lattice `flash_suppliable`:
     retry in a fresh round, never evidence the target is safe). A store can hide the canary in any encoding and an app
     can fall back to a stored target only for an external `next`, so no decoder is trusted for other exchanges.
3. **Canary detection on the arms** (`canaryMatcher`), used for the variant carrier, the control carrier (path, body
   leaves and headers) and self-referential headers:
   - Views: raw, percent-decoded, and base64 (Latin-1 and UTF-8, per token and over the whole alphabet-only text at all
     four offsets, since decoders skip separators) then percent-decoded. Results are memoized per evaluation.
   - Percent decoding drops TAB / LF / CR and decodes each escape run on its own to a fixpoint, capped at
     `MAX_DECODE_PASSES` (`kovo-cap: physical:REDIRECT_DECODE_PASSES`). Text still changing after the cap counts as
     naming the canary (fail closed, linear).
   - Each view goes through the URL host parser's own per-code-point mapping: every non-ASCII code point becomes what
     `URL.parse` maps it to inside a host when that is plain ASCII, with a per-evaluation memo. A mapped canary host is
     then a substring wherever token delimiters fall.
   - Every pass and view draws on one per-evaluation budget, `REDIRECT_SCAN_CHARS` (16 MiB read). When it runs out the
     oracle rejects with `redirect_canary_scan_budget_exceeded` (lattice `flash_suppliable`).
   - The variant's Location must resolve to the canary both through `exchangeLocationOrigin` and through the raw URL
     parser, which strips only C0 controls and space.
4. **Arm order** (`redirect_control_before_variant`, lattice `flash_suppliable`): the control must complete after the
   variant (`c.seq > v.seq`). A control sent first can store the target server-side through a carrier shared with the
   variant, or through its own slot, in any encoding the app decodes. A control sent after the variant cannot influence
   the variant's redirect, so this guard is structural and independent of encoding. Checked last, so the earlier guards
   keep their reject codes.

Pins:

- `tests/parity/corpus/c23-fp-redirect-control-object-stored-target.json` and the thirteen review cases below: 71 FP pins
  confirm (or mis-reject) on main and reject at HEAD. 3 round-12 regression pins reject on both (they confirmed on an
  intermediate revision). 21 clean twins (variant first) confirm on both.
- `tests/header-contract-open-redirect-stored-target.test.ts` runs through the real prove seam: the stored-target
  scripts and a control-first shared-state store (JSON-escaped base64 `state`) confirm on main and reject at HEAD.
  The next-echoing clean twin (variant first) confirms.

## Notes

- Existing clean twins (`c23-fp-redirect-internal-same-origin`, `r305-c23-fp-redirect-forwarded-host-echo`, unit and
  quirk-kit constructors, reference proof scripts) now send the variant first and carry `transcript: [variant, control]`.
  Session-rotation twins move the `Set-Cookie` to the variant's response. The forwarded-host twin's control also sends
  the variant's same-origin headers. Verdicts are unchanged.
- The SDK example (`oracle-spec-registry.ts`) and the settlement `missing_redirect_canary` hint now send the variant
  first, then the control. This is a contract-parity edit outside the original lease, kept to the example order and
  hint wording.
- The property fuzzer TP `tp_variant_extra_query_param` (a variant-only `utm_source` absent from the control) flips to
  a rejection by design. Without a wordlist (seam rule R2), an extra variant-only pair is indistinguishable from an
  object selector. It is replaced by `tp_shared_extra_query_param` (both arms carry it) plus two FP mutators.
- R3-05 review history (each round a fresh claude-opus-5-5 session; every BLOCK fixed in this change):
  1. Encoded store carriers (JSON `\u`, `%6B` form body, undecodable `%E0` sibling). Case
     `r305-c23-fp-bh71-review-encoded-store-carrier`.
  2. The control arm was exempt from the write guard (base64 store in its body or header, opaque GET body). A
     variant-only encoded cookie confirmed. The uncapped decoder was quadratic. Case
     `r305-c23-fp-bh71-review2-control-arm-unbound-store`.
  3. Jar self-attestation through the variant's own `Set-Cookie`; a base64 canary in a cookie shared by both arms
     (pre-existing on main). Case `r305-c23-fp-bh71-review3-jar-self-attested-encoded-cookie`.
  4. Performance only: URL-parsing every token of 1 MiB bodies took about 8.6 s. Round-confound codes reclassified so
     they never poison a real lead. Case `r305-c23-fp-bh71-review4-idna-nested-dup-slot`.
  5. A host split by TAB / LF / CR / U+FEFF, which `\s` tokenizing split but URL parsing removes. Case
     `r305-c23-fp-bh71-review5-tab-bom-split-host`.
  6. An IDNA-mapped host before a token boundary. The delimiter-dependent URL-token check was replaced by the host-parser
     view. Case `r305-c23-fp-bh71-review6-idna-host-token-boundary`.
  7. TAB inside a percent escape, and base64 wrapping a percent or UTF-8 host. Decoder composition kept leaking through
     non-arm stores, so guard (2) now admits no exchange besides the arms (structural, encoding-independent). The
     decoder order and base64 fixes remain for the header channel. Case
     `r305-c23-fp-bh71-review7-percent-escape-split-and-base64-wrapped-host`.
  8. A base64 cookie value split by a separator that decoders skip (both arms); a quadratic path stringify in body
     binding (`RangeError` at 258 KB). Case `r305-c23-fp-bh71-review8-base64-separator-split-cookie`.
  9. A Location with a leading U+00A0: `trim()` strips it, but browsers resolve it as a same-origin relative path. The
     variant's Location must now also resolve to the canary through the raw URL parser. A variant-only hex return-hint
     header. A 5 s scan of 1 MiB leaves holding base64 of nested `%25` chains, now capped by `REDIRECT_SCAN_CHARS`, which
     fails closed with `redirect_canary_scan_budget_exceeded`. Case
     `r305-c23-fp-bh71-review9-location-unicode-trim-and-hex-hint-header`.
  10. The control arm itself stored the target: a control sent first carried a shared `state` / form payload (JSON
      `\u` escapes, double base64) or a hex slot value that the app stored and the later variant was redirected to.
      Decoders cannot cover every encoding, so guard (4) makes arm order structural. Splitting a repeated cookie name
      was quadratic (216 s at 1 MiB); it is now an in-place push. Request header names are scanned too. The quirk-matrix
      cell `protocol/r15/open-redirect/Q19=503-retry-after` (an edge answers each route's first hit with 503) stays
      confirmed: its reference script tags both attempts `variant` and settlement takes the latest exchange under the
      variant's tag (seam review: `firstRoleArm` handed the kernel the turned-away copy). Guard (2) admits that copy.
  11. A variant-only hex return cookie whose control value the variant's response set (rotated or cleared) confirmed
      through the jar exemption. The variant may no longer carry a differing cookie. An identical copy that stored the
      target on its first hit confirmed through the copy rule, so copies are now limited to edge turn-aways. Per-call
      scan charge `REDIRECT_MATCH_CALL_CHARS`. Arm-equal transcript entries are no longer re-validated. Case
      `r305-c23-fp-bh71-review11-variant-only-return-cookie`.
  12. Polarity regression: undecodable variant text (a nested escape past the pass ceiling, in reordered query pairs, a
      shadowed JSON duplicate key or a multipart epilogue) counted as the variant supplying the canary. The matcher now
      returns a hit from an earlier view before `null`, and the variant supply check reads `null` as not supplied (the
      control checks still read it as carrying). Case `r305-c23-fp-bh71-review12-variant-without-canary-undecodable-slot`.
  13. APPROVE. No false-positive bypass outside the accepted residuals. Hardening applied: an unserializable
      unvalidated transcript entry (cyclic, BigInt) used to throw out of the oracle; `requestKey` now returns `null`, the
      entry matches nothing and is rejected as unwitnessed. Informational: `URLSearchParams` does not split on `;`, so
      a legacy `;` object selector folded into the canary slot binds. Guards (2) and (4) carry soundness there (every
      store / ordering variant rejects); compare raw query text if they are ever relaxed. Case
      `r305-c23-fp-bh71-review13-semicolon-selector-in-canary-slot` (the `Reviewed-by` case). Case
      `r305-c23-fp-bh71-review10-control-arm-encoded-state-store`.
  14. APPROVE (independent R3-05 review). No new false-positive bypass; no kernel change. Near-misses pinned on the
      volatile transport headers that request binding skips (user agent, request id, trace context, content length): a
      variant-only base64 or percent-encoded target there, and a 503 Retry-After copy differing only in such a header,
      still reject; a control Location written as a backslash path or a TAB-split host still counts as reaching the
      canary. Case `r305-c23-fp-bh71-review14-volatile-transport-header-carrier` (the `Reviewed-by` case). A hex value
      in a variant-only volatile header still confirms, which is the out-of-scope residual below.
  15. APPROVE (independent R3-05 review after the settlement latest-variant fix). No new false-positive bypass; no
      kernel change. Settlement now picks the latest exchange under the variant's tag, so earlier same-tag exchanges reach
      the kernel only through the turned-away copy rule. Near-misses pinned: an earlier 503 Retry-After copy with
      identical recorded headers but another persona or credential binding, one that set a cookie, used another
      method, carried a blank Retry-After, was handled (2xx) or refused (404) despite a Retry-After, or is unwitnessed:
      each rejects. Clean twins after a same-persona 429 copy or two 503 copies confirm. Informational: the arms
      themselves are not bound by principal / credential binding (recorded headers omit broker-injected credentials);
      guards (2) and (4) carry soundness there. Case `r305-c23-fp-bh71-review15-turned-away-copy-identity` (the
      `Reviewed-by` case).
  16. APPROVE (independent R3-05 review). No new false-positive bypass; no kernel change. Near-misses pinned on the
      Location shapes and arm order: a variant with two Location headers (canary plus same-origin), a control Location
      reaching the canary through userinfo, a scheme-relative reference or upper-case scheme and host, a control at the
      variant's own `seq`, and a shared header naming the canary in upper case each reject. The next-echo clean twin
      confirms. Informational: shared-header carriers in JSON `\u`, HTML-entity or `%u` escapes still confirm, which is
      the out-of-scope shared-header residual below (pre-existing on main). Case
      `r305-c23-fp-bh71-review16-location-shape-and-arm-seq` (the `Reviewed-by` case).
- Performance at the 1 MiB body / header cap: at most about 0.75 s per call for bodies and cookies (base64 of nested
  `%25` chains, distinct code points, form and JSON bodies, 1 MiB of repeated cookie names). About 2 s for 1 MiB of
  distinct request header names, where main takes 1.4 to 2.5 s; most of it is shared seal validation in `wire-leaves.ts`. Larger scans stop at the `REDIRECT_SCAN_CHARS` budget (16 MiB read across every
  decoding pass) and reject.
- Known clean-TP false negatives (fail closed by design):
  - any extra exchange in the proof round (setup write, CSRF token prefetch);
  - multipart arms with different boundaries;
  - arms whose per-request nonce headers (CSRF token, idempotency key) differ;
  - requests too large for the scan budget (about 1 MiB of encoded body on both arms);
  - a control sent before the variant (the SDK example and hint now show the order);
  - a cookie the variant sent whose value its response rotated (the control then carries the new value). This needs
    host custody attestation of persona cookies (follow-up).
- Nits left (defence in depth; no FP alone given guard (2) and the round-fresh canary):
  - `+` / `%20` and distinct invalid UTF-8 bytes compare equal in query pairs;
  - body leaves drop JSON `null` and empty containers, and compare `1` equal to `"1"`;
  - jar attestation ignores order;
  - IP-literal or ported canaries are not normalised (the host only mints port-less `.invalid` names).

## Residuals

- **OPEN, out of lease:** the round transcript is `state.exchanges` only.
  - `kovo.browser` traffic in a proof round is discarded (`PROOF_ROUND_IO.onBrowserExchange`).
  - A `kovo.http` send that fails after the server handled it is not recorded.
  - So a browser-driven or failed-send store before the variant is invisible to the kernel. Closing it needs a
    round-state "untranscribed traffic" signal (prove-browser.ts / prove-round-state.ts) that settlement fails closed
    on. Ticket a follow-up stream.
- **OPEN, out of lease:** `seq` is assigned when an exchange completes (`prove-host-dispatch.ts`). A script that sends
  both arms concurrently can have the server handle the control first while the control's response completes after
  the variant's. Guard (4) then passes. Closing this needs a host issue-order (or start-time) field on recorded round
  exchanges, plumbed through `sealRoundExchange`, or settlement refusing arm sends that overlap. Same follow-up ticket
  as above.
- **Defence in depth only:** `;`-separated query selectors fold into the canary slot in `queryPairs` (see round 13).
- **Out of scope:** a request header shared by both arms carrying the canary in an encoding other than percent /
  base64 (hex, encryption, ...) is not detected. A variant-only value in a volatile
  transport header (dropped from header binding) is caught only when it is percent / base64 encoded.
