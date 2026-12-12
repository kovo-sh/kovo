# BH101 bug hunt: signed-URL upload policy reads only host-attested evidence (audit ID ledger)

- Audit ID: `BH101-SIGNED-URL-ATTESTED-CLAIMS`
- Date: 2026-12-11
- Scope: `src/server/kernel/oracles/signed-url-upload-policy.ts` (`evaluateSignedUrlUploadPolicy`). Kernel lane (R3-05).
- Framing: defensive verification-kernel QA. Script arguments (`kovo.args.mintedMethod`, `policy`, `fields`) are
  forwarded by the prove settlement verbatim. They are inputs the kernel may check against the wire and reject on.
  They are never evidence. Clean twins whose mint response itself carries the fact still confirm (0 false negatives on
  the clean path).

## Audit IDs

| ID                                                                                                                 | Surface                                        | Defect (false positive)                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                   | Guard                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                       |
| ------------------------------------------------------------------------------------------------------------------ | ---------------------------------------------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `src/server/kernel/oracles/signed-url-upload-policy.ts:evaluateSignedUrlUploadPolicy:unattested-claim-as-evidence` | `signed_url_upload_policy` terminal settlement | Upload intent was satisfied by `mintedMethod === 'PUT' \| 'POST'`, a script argument. An S3 SigV4 presign with `X-Amz-SignedHeaders=host` is byte-identical for GET and PUT, and the method was only cross-checked when the response named one. A GET download presign in a `{ url }` mint response, with the script claiming `PUT`, confirmed as an unbounded upload URL. The same class covered script-supplied `policy` / `fields.policy` (counted as upload intent and as the verifiable expiry) and `fields` (POST-policy signature and object key). | Evidence is read only from wire facts bound to the minted URL: the one JSON object that holds it as a direct value (its own keys, plus a `fields` sibling, the presigned POST form), plus the URL's own query. A URL held by more than one object or array, or carried only in `Location`, binds no facts. A method binds only when no other link (absolute, protocol-relative or path) sits anywhere in the holder outside its `fields` form. Upload intent is a PUT/POST method bound that way and not echoed from the mint request, a URL-intrinsic write signal, or a POST-policy form (a bare bucket URL with no query, a bound policy plus a bound signature, and no non-POST method on the wire). The POST-policy signature, object key and credential come from the bound fields, and the policy expiry from bound policies. Script `mintedMethod` must agree with the wire and still rejects on GET/HEAD. Script `policy` / `fields` are still inspected and reject when bounded or expired, but are never evidence. Distinct method values anywhere in one response fail closed (`method_conflict_with_response`) instead of resolving last-wins. |

## Pins

- End to end (prove host -> settlement -> kernel): `tests/signed-url-minted-method-wire-attestation.test.ts`. The
  GET-download twin with a script-claimed `PUT` confirms on main and rejects after the fix. The clean twin whose mint
  response names `method: 'PUT'` still confirms.
- Kernel unit pins (`tests/kern-modern-saas-oracles.test.ts`). These confirm on main and reject now: a script-only `PUT`
  over a host-only presign, GET + PUT method ambiguity, a POST signature present only in script `fields`, an equal
  signature in an unrelated response object, a policy in an unrelated response object, and a policy beside a
  query-signed URL. A URL repeated in a decoy object and a POST form beside a bound `PUT` also reject. These guard the first draft's
  regression: a HATEOAS self-link method, and a `Location`-only URL beside a nested link method. TPs now carry the fact
  on the wire (`method: 'PUT'` beside the URL, the POST signature inside the response `fields`).
- Parity corpus. These confirm on main and reject now: `bh101-signed-url-method-last-wins-get-download-fp` and
  `bh101-signed-url-unbound-nested-policy-get-download-fp`. The R3-05 review pins
  `bh101-review-signed-url-unbound-wire-method-get-download-fp` and
  `bh101-review-signed-url-bounded-upload-sibling-get-download-fp` reject on main and confirmed on the first draft.
  Round 2 review pins: `bh101-review2-signed-url-root-api-method-nested-download-href-fp` (confirms on main and on the
  first draft), `bh101-review2-signed-url-flat-upload-url-method-get-download-fp` and
  `bh101-review2-signed-url-location-only-root-method-fp` (reject on main, confirmed on the round-1 fix).
  Round 3 review pins: `bh101-review3-signed-url-v4-get-download-sibling-post-form-fields-fp` (confirms on main) and
  `bh101-review3-signed-url-nested-part-url-upload-method-get-download-fp` (rejects on main, confirmed on the round-2
  fix). Round 4 review pins: `bh101-review4-signed-url-held-twice-verb-labelled-get-download-fp` and
  `bh101-review4-signed-url-array-listed-twice-get-download-fp` (both confirm on main). Clean twins: `bh101-signed-url-wire-named-put-twin-tp`, and a unit POST form beside a CDN link.

## Notes

- **Corpus reach.** The parity harness (`tests/helpers/modern-saas-kernel-inputs.ts`) derives `mintedMethod`,
  `fields` and `policy` from the mint response itself, so it cannot express a script-only claim. That path is pinned
  end to end and at the kernel unit boundary. The method-ambiguity variant is reachable and is pinned in the corpus.
- **TP trade-off.** A host-only SigV4 PUT presign whose mint response names no method and has no other write signal no
  longer confirms. The wire cannot tell it apart from a GET download, so this is the binding spec. A POST-policy mint
  whose response omits the signature no longer confirms either: the client could not upload without it.
- **Review round 1 (claude-opus-5-5): REJECT, fixed.** The first draft took the response method from any depth as
  upload intent, so a GET download URL beside a HATEOAS `POST` self link, or beside a separate bounded upload object,
  confirmed (a regression against main). Echoed fields were matched by key and value anywhere in the response. Both
  are now bound to the minted URL's object. The same binding closes a pre-existing gap: an unbounded policy anywhere in
  the response counted as upload intent. The POST-policy path no longer needs the script's `mintedMethod === 'POST'`:
  a bound policy plus a bound signature is the wire fact.
- **Review round 2 (claude-opus-5-5, fresh session): REJECT, fixed.** One flat object holding the GET URL, a separate
  bounded PUT URL and `uploadMethod: 'PUT'` mixed the two URLs' facts. A `Location`-only URL took the whole root
  object as bound. Now a holder beside another http(s) URL, a URL held twice, and `Location`-only bind nothing. Also
  fixed: a policy no longer gives intent to a query-signed URL (only the POST-policy scheme does, which closes a
  pre-existing gap), and a bound non-POST method withholds the POST-policy path.
- **Review round 3 (claude-opus-5-5, fresh session): REJECT, fixed.** The other-URL check read only the holder's
  direct values, so a second URL in a child object or array (`parts: [{ url }]`), or a relative `action` path, let the
  holder's method describe the minted GET URL. The whole holder subtree is now checked for any link, skipping only the
  one `fields` form the kernel reads. A second form-named key is checked like any other. Per the review, other links
  block only the method: an unsigned bucket root is writable only through its bound POST form, so
  `{ url: bucketRoot, fields, fileUrl }` still confirms. The POST form is withheld whenever any non-POST method is on
  the wire.
- **Review round 4 (claude-opus-5-5, fresh session): APPROVE-WITH-FIXES, fixes applied.** No P0 and no regression
  against main. Fixed in this change: a request field the server echoes back (`?method=PUT`, or `{ ...req.body, url }`
  with `uploadMethod`) is a worker claim, so a bound method key and token that the mint request carrier also contains
  are withheld. An array that lists the URL now counts as a holder, so "held twice" cannot be dodged with
  `hrefs: [url]`. The POST-policy path needs a minted URL with no query, so a query-signed URL (S3 V2) never rides a
  sibling form. Unit pins cover the query echo, the body echo and the V2 form. The body echo is not corpus-expressible:
  the runner sends no request body.
- **Delta verification (claude-opus-5-5, fresh session): APPROVE.** The round-4 fixes only remove confirm paths. All
  three findings are closed, both clean twins still confirm, and an empty minted URL does not crash. A GCS V2 URL with
  a sibling form, which main confirmed, now rejects as a fail-closed FN.
- **Review round 5 (claude-opus-5-5, fresh session): APPROVE-WITH-FIX, fix applied.** The other-link scan skipped the
  holder's `fields` form, so `{ url: <GET presign>, method: 'PUT', fields: { next: <PUT presign> } }` bound the method
  to the download URL (main confirms it too, so not a regression). The form is no longer exempt: only the POST-policy
  path reads it, and that path needs a query-less URL and never reads the bound method. Links used as object keys now
  count as other links too. Pin: `bh101-review5-signed-url-form-nested-upload-link-method-get-download-fp` (modernSaas
  only, so pinned by path-parity, not `pin-signatures/`).
- **Follow-ups (P3, not regressions: the previous fix round and main confirm them too).** (a) The echo check compares
  method key names exactly, so a renamed echo (`upload_method` echoed as `uploadMethod`, or a method header echoed as
  `httpMethod`) still binds. Fix: fold keys and the request carrier to alphanumerics. (b) Only the last bound method
  key is echo-checked. (c) A URL used as an object key is not counted as a holder.
- **Follow-ups (exist on main, out of this lease).** (1) The POST-policy path does not compare the policy's `bucket`
  condition with the URL's bucket, and does not exclude R2, which has no form upload. Main confirmed both when the
  script claimed `POST`. (2) A repeated key in one JSON object resolves last-wins inside `JSON.parse` before the kernel
  sees it (`{"method":"GET","method":"PUT"}`). The settlement needs to pass a duplicate-key flag, the same class as
  BH67. (3) Separate targets written without `//` or a leading `/` (`bucket.s3.amazonaws.com/key`, `api/upload`) are
  not seen as other links. This falls under the accepted residual.
- **Known fail-closed FN.** A method named on a parent or wrapper object (`{ method: 'PUT', data: { url } }`) or a URL
  inside an array, or a URL carried only in `Location`, no longer supplies method intent. URL-intrinsic write signals and bound policies still do.
- **Accepted residual.** A method label right beside the URL is the evidence the spec allows, even when it echoes
  the request method (`{ url, method: 'POST' }`). Only the response can say which method the URL was signed for.
- **Residual (out of scope).** `METHOD_FIELD_KEYS` reads only method-named keys, so a read-only label under another key
  is invisible. With sibling binding this only drops a reject, it cannot add intent.
- **Test-env note.** On node 26.12 the `node:test` harness enables an async hook at root bootstrap, so every prove-host
  round is refused `host_promise_hooks_active` (including `tests/signed-url-handler-witness-custody.test.ts` on main).
  The pins were run on node 26.14.
