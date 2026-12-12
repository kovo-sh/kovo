# JUDGE-C-PUBLIC-VISIBILITY-VETO: tenancy publicness veto over-fires on timestamps, uppercase enums, and write probes

- Date: 2026-12-12
- Stream: `fix-tenancy-visibility-publicness-veto` (Judge Pack 20261212T121949Z P0 `C-PUBLIC`)
- Scope: `src/server/kernel/oracles/tenancy-visibility.ts` only (kernel, R3-05 review lane). `tenancy-canary.ts` is
  leased by a sibling stream, so the write-mode call-site wiring follows in a separate commit.

## Audit IDs

### JUDGE-C-PUBLIC-VISIBILITY-VETO

The anchor publicness veto (`victim_anchor_public_or_shared`, via `isShareOrGrantFact`) killed on-wire TPs
(Lemmy High VULN-001 x3, Stump VULN-004 x3). There were three defects:

1. **Event timestamps read as public flags.** `published` matches the `publish` visibility stem, so the key is `pos`.
   `posReading` then treated any non-empty, non-private string or non-zero number as public. A creation or publish
   time (`published_at: "2026-12-12T00:00:00Z"`, `published: 1797079304`) therefore vetoed. Fix: on a `pos` key, an
   ISO-8601 date(-time) or an epoch-scale integer (>= 1e9, i.e. on or after 2001-09-09 in seconds) is an event time
   and gives no visibility reading (`null`). `neg`/`ambig` keys (`hidden_at`, `private_until`) keep the old fail-closed
   reading. Booleans, enums, and small enum numbers (`visibility_level: 20`) are unchanged.
2. **Case-sensitive `'private'` in `objectHasShareKey`.** `v !== 'private'` let GraphQL `PRIVATE` / `Private` through as a
   share key on `visibility` / `access` / etc. The other walkers already matched `PRIVATE_VALUE_RE` with `/i`. Fix:
   compare lowercased. Other enum values (`INTERNAL`, `Restricted`) were already case-uniform and still fail closed.
3. **Read publicness vetoed write probes (withdrawn, see below).** `isShareOrGrantFact` gains a trailing `probe: 'read' | 'write' = 'read'`
   argument. The default keeps every existing caller byte-for-byte on read semantics. In `write` mode it strips
   _read-audience pairs_ before every scan: a key made only of visibility stems plus aux/negation tokens (`isPublic`,
   `public`, `visibility`, `privacy`, `isPrivate`, `listed`, `discoverable`), on a boolean or a single-token
   public/private/boolean value (`true`, `PUBLIC`, `everyone`, `private`). Write grants and open-collaboration markers
   still veto: `publicWritable`, `publicAccess`, `sharedWith`, `collaborators`, `acl`, multi-token values
   (`public_edit`), and unknown audience enums (`community`). The raw request body is dropped only when it is
   canonically identical to `requestJson`. An inexact (form) body keeps its pairs, so the write path fails closed.

### Fix 3 withdrawn (post-merge P0 `pmr-b0d32e6c9335`)

Fix 3 shipped hollow (R1): no production caller passed `'write'`. Wiring it through `anchorPublicOrShared` was attempted,
and six independent R3-05 reviews each built a live write FP. The FPs were pairs inside `acl` containers, write-verb
containers (`can_edit: {public: true}`), sibling and wrapper objects that repeat the victim id, and records with an
unrecognised id key. Review 6 closed the class: open-write markers (`public_edit: true`, `anyone_can_edit`,
`editable_by: "everyone"`) never veto alone. On the write path, only the read-audience pair beside them (`isPublic`,
`visibility: "public"`) keeps those objects rejected. Any write-mode strip of that pair confirms an open-collaboration
overwrite. Closing that lexically would need a write-verb wordlist (seam rule R2). Review 7 approved the deletion and
noted a pre-existing gap for the same follow-up: an open-write grant with no read pair beside it
(`visibility: "Private"` + `open_editing: true`) is invisible to the lexical veto.

Resolution: delete the `probe` option and `readAudiencePair`. Write/delete probes keep the read veto, which is the
behaviour main already had live, so production behaviour is unchanged. Fixes 1 and 2 stay. The write/delete TPs fix 3
targeted stay vetoed until a structural (wire / attested) write-grant witness exists. That is a follow-up, not a lexical
strip. All nine review FPs are pinned as rejecting cases (`r305-review*-tenancy-write-*-fp`), so any re-introduction
must stay 0-FP. Static guard plus regression: `tests/tenancy-canary-write-public-anchor.test.ts`.

## 0-FP pins

- `tests/parity/corpus/r305-tenancy-visibility-public-enum-and-bool-read-fp.json` (rejecting bypass,
  `tenancy_canary/victim_anchor_public_or_shared`): a read of a post with `published_at` + `visibility: "PUBLIC"` +
  `isPublic: true` still rejects. `tests/tenancy-visibility-publicness-fixes.test.ts` shows that each marker vetoes
  on its own, and that the twin with `PRIVATE` + `isPublic: false` (with `published_at` kept) confirms.
- Residual risk, accepted by the judge pack: a pure `published_at` timestamp no longer vetoes a read by itself. A
  post that is publicly readable _only_ because it carries a publish timestamp (no boolean or enum audience marker)
  must now be refuted by anon/outsider wire controls instead of by the lexical veto.
