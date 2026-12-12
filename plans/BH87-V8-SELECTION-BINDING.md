# BH87 bug hunt: v8 families bind controls to the decoded operation; balance_minting sums one account set (audit ID ledger)

- Date: 2026-12-11
- Scope: `src/server/v8-oracle-families.ts`, `src/server/v8-oracle-hydrate.ts`, the new leaf
  `src/server/kernel/support/observed-operation.ts`, `src/server/kernel/support/v8-family-evidence.ts` (balance
  helpers), `src/server/kernel/support/evidence-binding.ts` (its operation decode and agreement moved to the leaf),
  `scripts/evidence-binding-baseline.json` and `scripts/kernel-manifest.json`. Kernel lane (R3-05). Depends on BH86.
- Framing: defensive verification-kernel QA. On a single-endpoint API (GraphQL, JSON-RPC, tRPC, Next actions) method
  and path name every operation, so a denial, ablation control or intervening write there is evidence only for the
  same decoded operation. A balance delta is only a delta when both reads observe every account. Every clean twin keeps
  its verdict (0 false negatives on the clean path).

## Binding primitive

`evidence-binding.ts` reaches the v8 files through `composite-terminal.ts`, so importing `bindEvidence` there adds a
runtime cycle (C-BIND-2-LEAF-PRIMITIVE). The ONE "same observed operation" implementation therefore lives in the leaf
`observed-operation.ts`, and both `bindEvidence`'s `operation` dimension and the v8 families call it:

- `requestOperation` / `entryOperation` decode a recorded request or transcript entry. The repeated-key check reads
  every JSON carrier of the wire text (the body, each multipart part's `rawBody`, each query value; for an entry, the
  unfolded `requestBody` text beside the folded `requestJson`, BH67). Any repeat, on any transport, is unobserved.
- `isObservedOperation`: decoded and not a codec sentinel opId (`OPAQUE_OPERATION_MARKERS`, moved unchanged).
- `operationsAgree`: `protocolOperationsAgree`, one transport, one canonical operation key (REST: method + path
  template) and one origin, moved unchanged from `bindEvidence`.
- `sameEntryOperation` / `sameRecordOperation` (a record without a method binds nothing) compose those for the v8
  call sites. `evidence-binding.ts` keeps only the requirement builders and maps the result to its reason codes.

The parser-differential family's `duplicate_json_key` mode puts a repeated key under test, so its probe binds the
control's operation under each parser reading (`parserReadings`: the last-wins `JSON.parse` fold and a first-wins
fold, neither of which repeats a key; undecodable text keeps its raw repeated body and binds nothing). A repeated
operation selector reads as two operations and is rejected. This also closes the earlier residual where a REST body
that decodes as GraphQL / JSON-RPC under first-wins bound on route. The coverage guard
(`tests/kernel-evidence-binding-coverage.test.ts`) follows `bindEvidence`'s closure into the leaf, so
`protocolOperationsAgree` stays a binding-layer member.

## Audit IDs

| ID                                                                                                 | Surface                                | Verdict                                  | Defect / guard                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                 |
| -------------------------------------------------------------------------------------------------- | -------------------------------------- | ---------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| `src/server/v8-oracle-hydrate.ts:deriveBalanceConservationOperands:control-not-bound-to-operation` | conserving benign control              | REFUTED (no code change for the control) | Not reproducible through the real entry point after BH86. `ctlBound` already requires every exchange between the control's post-read and the final read to be a bound read or a listed action that is the control's exact request off REST (`sameImpactTarget`), every earlier exchange to be a read of the same account, and equal scope headers. A GraphQL probe of another mutation, a Next action of another action id on the wallet page, and (by shape) a JSON-RPC sibling all fail `ctlBound` on main. The site's raw selection (the readback route-family filter) now binds through `ctlRead`, folded into the filter it already followed (no behaviour change).                                                                                                                                                                                                       |
| `src/server/v8-oracle-families.ts:isStaleGenSplit:control-not-bound-to-operation`                  | `temporal_revocation` stale generation | FIXED                                    | The primary denial and the secondary success also bind one observed operation (`sameObservedOperation`). Pin: `tests/v8-family-operation-binding.test.ts` (GraphQL op X denied to gen-2, unprivileged op Y run by gen-1: confirmed on main, rejected on HEAD; same-op twin confirms on both). `isRevocationProven` (baseline <-> primary) binds through `sameRequest`, which now binds the operation through the leaf.                                                                                                                                                                                                                                                                                                                                                                                                                                                         |
| `src/server/v8-oracle-families.ts:findPreMutationDeniedControl:control-not-bound-to-operation`     | pre-mutation ablation selection        | FIXED                                    | The intervening 2xx write must be the mutation's decoded operation, and `selectAblationControls` binds each ablation to the read's decoded operation. Pin: same test file (an unrelated GraphQL mutation between the early denial and the 2xx ablation selected the stale denial on main; `null` on HEAD; same-op twin selects it on both). Its `exempt` entry is pruned (now bound).                                                                                                                                                                                                                                                                                                                                                                                                                                                                                          |
| `src/server/v8-oracle-families.ts:evaluateOwnScopeTerminalGuard:control-not-bound-to-operation`    | `self_owned_entity_lifecycle` lift     | FIXED                                    | `deniedAfter` also requires the denial to be the terminal's decoded operation. Pin: same test file (a 403 `deleteDoc` on the own entity lifted the guard for a 2xx `publishDoc` on main; HEAD keeps `self_owned_entity_lifecycle`; a denial of `publishDoc` itself still lifts it).                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                            |
| `src/server/v8-oracle-families.ts:economicOperands:absent-baseline-as-delta`                       | `balance_minting` operands             | FIXED                                    | `balanceSnapshotSums` (v8-family-evidence) returns `balance_account_set_unbound` unless both maps list exactly the same accounts. `extractBalanceMap` and `extractLedgerBalanceMap` no longer read a 32 / 4096-row prefix: a read past `KERNEL_JSON_WALK_MAX_NODES` (the pinned kernel mirror of the registered `WITNESS_RESPONSE_MAX_JSON_LEAVES`) is no balance read, so the equation fails closed (`isClippedSnapshot`). Corpus: `bh87-balance-minting-wallet-list-past-row-window-fp` (40-row list, conserving w35 -> w1 transfer; rejects `balance_ledger_conserved`) and `bh87-balance-minting-account-enters-window-fp` (an account only in the final read; rejects `balance_account_set_unbound`) confirm on main and reject on HEAD. Clean twin `bh87-balance-minting-wallet-list-full-rows-twin-tp` (the transfer credits w1 without debiting w35) confirms on both. |

## Other BH87 residual selections

- Bound through the leaf: `opMismatch` (positive form: one observed operation, and a control that is not denied repeats
  the exact opId), so `sameRequest`, `evaluateAccessDifferential`, `checkConservationWindow`, `wireBindingError` and
  `isRevocationProven` bind; `selectAblationControls`; `inferFixedPointStateTransitions` (route-family ablation binds
  the read's operation); `evaluateTemporalRevocation`.
- Exempt (one-line reasons in the baseline): `cryptoScopeError` (veto only: route equality picks which rejection
  applies) and `diagnoseRejectedTerminalControls` (diagnostic message text, no verdict).
- Behaviour change on sentinel opIds: two requests whose opIds are codec sentinels no longer bind in these v8 checks
  (strictly narrower; the parity corpus is unchanged apart from the new pins).

## R3-05 review

- **Round 1** (`claude-opus-5-5`, fresh session): REJECT on item 4. The other items were approved: every change only
  narrows, `opMismatch` is never more permissive than on main, and the sentinel move leaves `bindEvidence` unchanged.
  The reviewer also could not refute the item 1 REFUTED verdict. Its JSON-RPC sibling-method, single-call and batch
  variants all reject on HEAD.
  - **P1.** `extractBalanceMap` silently dropped unreadable rows from both reads. That covers a string, null or
    missing balance, a row without an account id, a non-numeric value in a balances map, and a repeated account id.
    Equal account sets then summed only a subset.
  - **P1.** A wallet list nested under an envelope fell to the single-balance search, and that breadth-first search
    read the first list row.
  - **Fixed.** A snapshot is now all-or-nothing. A map or list with any unread, id-less or repeated account is no
    balance read when at least one account reads. The single-balance fallback never descends into a list
    (superseded in round 2 by `uniqueBalance`).
  - **P2.** The ceiling counts rows against a leaf budget. It is an upper bound and every row below it is read; the
    comment now says so.
  - **Reviewer cases.** These confirm on main and reject on HEAD:
    - `r305-bh87-review1-wallet-33-rows-last-debited` (the reviewer's bypass case)
    - `r305-bh87-review1-nested-list-first-row`
    - `r305-bh87-review1-duplicate-account-rows`
    - `r305-bh87-review1-idless-row-skipped`
    - `r305-bh87-review1-map-string-value-skipped`
    - `r305-bh87-review1-one-sided-null`
    - `r305-bh87-review1-string-balance-row-skipped`
  - **Accepted false negative.** Equal account sets mean a real mint that creates a new account never confirms.
- **Round 2** (`claude-opus-5-5`, fresh session): REJECT on item 4. More snapshot shapes still read part of a
  collection as the whole.
  - **P1.** A map of account objects yielded no number and fell through to the single-balance search, which read the
    first account. A wallet row holding a list of pockets read its first pocket. A top-level balance beside a sub-wallet
    list ignored the list. A list whose every row was unreadable fell through to a partial balance. A tuple row was
    skipped. A ledger row without a known amount key was skipped.
  - **Fixed.** A present `balances` / `accounts` / `wallets` collection is the read: any unread, id-less, repeated or
    reserved-key account makes it no read (no fall-through). Per-row and single balances go through `uniqueBalance`
    (v8-family-evidence): exactly one balance-bearing node in the subtree, lists included, within
    `KERNEL_JSON_WALK_MAX_NODES`. A ledger with a non-object row or a row without an amount is no read.
  - **Reviewer cases.** These confirm on main and reject on HEAD:
    - `r305-bh87-review2-keyed-account-objects-first`
    - `r305-bh87-review2-row-nested-pockets-first`
    - `r305-bh87-review2-top-balance-beside-sublist`
    - `r305-bh87-review2-unreadable-list-falls-through`
    - `r305-bh87-review2-tuple-row-skipped`
    - `r305-bh87-review2-ledger-row-without-amount`
  - **P2 residual (pre-existing, ticket BH87-FU-LEDGER-DIR).** A ledger direction key outside `LEDGER_DIR_KEYS` sums
    as a credit; widening the key list touches the semantic word-list ratchet, so it is ticketed.
  - **Accepted false negative.** Numeric account ids are no account read.
- **Round 3** (`claude-opus-5-5`, fresh session): REJECT on item 4. Equal account sets do not prove the read covers
  the accounts a transfer moves value between.
  - **P1.** A complete read of a subset (a balances map naming one wallet, a single-wallet read, one server page of a
    wallet list) treated a conserving internal transfer from an unread account into a read account as minted value.
  - **P1.** Wallet rows in different currencies summed as one quantity, so a conserving FX transfer read as a mint.
  - **Fixed.** `transferAccountsRead` (v8-family-evidence): every account an internal-transfer request in the window
    names (a `TRANSFER_PAIRS` key) must be a key of both snapshots, else `balance_account_set_unbound`; a leg that is
    not a string or finite number fails closed. `mixedUnitRows`: a wallet list whose rows name more than one currency
    is no balance read. `completeBalanceMap` keeps the round-2 map rule (empty, prototype key or non-finite value is
    no read) in the leaf. Transfers the kernel does not recognize as internal still count their amount as an
    authorized credit (pre-existing, conservative).
  - **Reviewer cases.** These confirm on main and reject on HEAD:
    - `r305-bh87-review3-balance-map-own-subset`
    - `r305-bh87-review3-single-wallet-read-transfer-in`
    - `r305-bh87-review3-paged-wallet-list-transfer-in`
    - `r305-bh87-review3-mixed-currency-wallet-rows`
    - `r305-bh87-review3-generic-rejected` (money-object balance row)
  - **Clean twin.** `bh87-balance-minting-transfer-legs-read-twin-tp` (the map reads both legs; the transfer credits
    w1 without debiting w2) confirms on main and HEAD.
  - **Accepted false negative.** A minting transfer whose debited account is outside the read never confirms.
- **Round 4** (`claude-opus-5-5`, fresh session): REJECT on item 4.
  - **P1.** The leg check read the decoded request, but the internal-transfer license reads the raw request. A
    form-declared body whose raw form is a JSON object decodes as an opaque string, so the leg check skipped it.
  - **P1.** `mixedUnitRows` only saw string currencies on top-level row keys. A currency object, or a currency nested
    deeper in the row, added no unit.
  - **Fixed.** Every window request passes `transferAccountsRead` in both its raw and decoded form. `mixedUnitRows`
    walks each row's whole subtree within `KERNEL_JSON_WALK_MAX_NODES`. A currency value that is not a string, or a
    walk past the ceiling, is no read. `extractLedgerBalanceMap` now uses the same check in place of its own top-level
    string-only check.
  - **Reviewer cases.** These confirm on main and reject on HEAD:
    - `r305-bh87-review4-form-declared-transfer-legs-unread`
    - `r305-bh87-review4-object-currency-wallet-rows`
    - `r305-bh87-review4-case-varied-transfer-keys-numeric-leg` (the reviewer's mandatory bypass case)
  - **Accepted false negative.** Rows whose currency is an object, such as `{code}`, are no balance read.
- **Round 5** (`claude-opus-5-5`, fresh session): REJECT on item 4. The round-4 fixes were confirmed closed, and
  nothing is more permissive than base.
  - **P1.** A server-paged ledger can drop older rows between the two reads, so its totals move with no mint.
  - **P1.** A `balances` map was never checked for units, so accounts tagged with different currencies elsewhere in
    the same response summed as one quantity.
  - **P2, residual (ticket BH87-FU-UNIT-KEYED-MAP).** A map keyed by currency code (`{USD, JPY}`) has no structural
    unit signal; detecting it would need a word list of currency codes.
  - **Fixed.**
    - `extractBalanceMap` runs `mixedUnitRows` over the whole response for every snapshot form (map, list, single and
      ledger).
    - `ledgerRowsRetained`: the final ledger read must keep every row of the baseline read (canonical JSON,
      multiset), else `balance_account_set_unbound`. `ledgerRows` now gives the ledger extraction and this check one
      definition of a ledger's rows.
    - `mixedUnitRows` counts only object nodes against the walk ceiling. This keeps the registered row ceiling exact
      for ledgers.
  - **Narrowed round-3 leg rule.** The pre-existing `@kernel` TP "legitimate 1-hop race" (`m2-r5-kernel-oracles`)
    reads only the debited account, so the round-3 rule had rejected it. The rule is now this:
    - Every debited account (`from` / `source` / ... leg) must be in both reads.
    - A credited account may be unread only when no number or numeric-looking string in the request is negative,
      checked structurally with no word list. Such a transfer can only lower the read sum.
  - **New pins.**
    - FP `bh87-balance-minting-negative-transfer-unread-credit-fp`: a negative amount pulls value in from the unread
      credited account.
    - Clean twin `bh87-balance-minting-debit-leg-read-twin-tp` (removed in round 8 with the relaxation).
    - Ledger clean twin `bh87-balance-minting-ledger-rows-retained-twin-tp`.
  - **Reviewer cases.** These confirm on main and reject on HEAD:
    - `r305-bh87-review5-ledger-page-drops-older-rows`
    - `r305-bh87-review5-balance-map-sibling-currency-rows`
    - `r305-bh87-review5-nested-row-unit-fx-transfer` (the reviewer's mandatory bypass case)
  - **Accepted false negative.** A ledger whose settled rows are rewritten between reads is no balance read.
- **Round 6** (`claude-opus-5-5`, fresh session): REJECT on the round-5 negative-number guard. The other round-5 fixes
  were confirmed closed, and nothing is more permissive than base.
  - **P1.** The guard walked only the body. A negative amount in the URL query (`?amount=-50`) still let an unread
    credited leg pull value into the read account.
  - **Fixed.** `transferAccountsRead(step, rawBody, decoded, before, after)` is now one leaf call. It checks both
    request forms, and it allows an unread credited leg only when no request carrier spells a negative number: the
    URL (`pathAndQuery`, `route`), every header value and the raw body, with percent-encoded `-` included. This is
    a structural numeric-shape scan, not a word list.
    - Any `-<digit>` text disables the relaxation and requires both legs, so it fails closed. A UUID or a trace
      header can therefore only add a false negative.
  - **P2, accepted limits.** Both are documented here rather than handled with a word list:
    - A transfer whose direction comes from meaning rather than sign: a "pull" type, or nested sub-legs.
    - A transfer wrapped in an envelope (JSON-RPC `params`, GraphQL `variables`). This is pre-existing: it is never
      recognized as internal, and its amount counts as an authorized credit. Ticket BH87-FU-ENVELOPED-TRANSFER.
  - **Reviewer cases.** These confirm on main and reject on HEAD:
    - `r305-bh87-review6-query-negative-amount-unread-credit` (the P1)
    - `r305-bh87-review6-bare-array-ledger-page-drops-rows`
    - `r305-bh87-review6-unread-debit-leg-positive-transfer-in`
- **Round 7** (`claude-opus-5-5`, fresh session): REJECT. The URL, header and encoded-minus cases were confirmed closed,
  and nothing is more permissive than base. Operation binding and balance reads were re-checked: both only narrow.
  - **P1.** Percent-encoded digits (`-%350`, `%2D%35%30`) escaped the negative scan.
  - **Fixed.** Every carrier is percent-decoded leniently and repeatedly until it stops changing (each pass shortens
    the text, so it terminates) before the scan. The JSON of the decoded body is also scanned. Unicode and full-width
    minus signs count.
  - **P2, residual (C-BIND-1-CODEC-UNDECODED-FLAG class).** Transfer legs in the URL query that contradict the body's
    legs are a parser differential: the leg check reads only the body forms. Base confirms the same case.
  - **Reviewer cases.** These confirm on main and reject on HEAD:
    - `r305-bh87-review7-encoded-digit-query-negative-unread-credit`
    - `r305-bh87-review7-fully-encoded-query-negative-unread-credit`
    - `r305-bh87-review7-header-negative-amount-unread-credit`
    - `r305-bh87-review7-encoded-minus-query-amount-unread-credit`
- **Round 8** (`claude-opus-5-5`, fresh session): REJECT. Nothing is more permissive than base, and the operation
  binding, the `rbs` / `ctlRead` fold and the map / list / ledger extraction only narrow.
  - **P1.** The sign scan missed non-ASCII decimal digits (`-٥٠`, full-width digits).
  - **P2.** It also missed UTF-8 percent-encoded minus signs, and its fixed-point decode was quadratic.
  - **P1.** A list row's account id came from a breadth-first search, so an id nested in the row could key it. A
    single read was keyed by a sibling subtree's id.
  - **P1, borderline.** A transfer answered 303 sat in the window unchecked, because only 2xx mutations were
    leg-checked.
  - **Fixed (systemic).** The round-5 to 7 sign relaxation is deleted. Inferring a server's transfer direction from
    request text (sign, encoding, digits, meaning) cannot be made zero-false-positive.
    - `transferAccountsRead(step, decoded, before, after)`: every account an internal transfer names, in its raw and
      decoded forms, is a key of both reads. A leg outside the read is missing evidence, as the brief requires for
      one-sided accounts.
    - Every non-read request in the window is leg-checked whatever its status.
    - List rows take their id from their own keys (`ownStringField`).
    - A single-balance read names one account, so it can never hold both legs of a transfer. That closes the
      sibling-subtree and `'default'` placeholder cases.
  - **Fixture change (`Verdict-flip`).** The pre-existing `@kernel` "legitimate 1-hop race" in
    `tests/m2-r5-kernel-oracles.test.ts` read only the debited account. Its readbacks now list both transfer accounts
    (`acc_1`, `acc_2`; a double spend raises the pair's sum by 100), and it still confirms.
    `bh87-balance-minting-debit-leg-read-twin-tp` is removed.
  - **Accepted false negative.** A transfer whose credited account is outside the read never confirms.
  - **Reviewer cases.** These confirm on main and reject on HEAD:
    - `r305-bh87-review8-double-encoded-header-fraction-negative-unread-credit` (the reviewer's mandatory bypass case)
    - `r305-bh87-review8-unicode-digit-negative-body-unread-credit`
    - `r305-bh87-review8-utf8-encoded-unicode-minus-query-unread-credit`
    - `r305-bh87-review8-sibling-subtree-id-keys-single-read`
    - `r305-bh87-review8-redirect-status-transfer-in-window`
    - `r305-bh87-review8-placeholder-account-key-collision`
- **Round 9** (`claude-opus-5-5`, fresh session): REJECT on one borderline P1. All round-8 fixes were confirmed
  closed. The m2-r5 fixture was mutation-checked: a conserving final read and a one-account read both fail it, so
  it remains a meaningful positive.
  - **P1 (borderline).** A ledger mixing account-grouped rows with ungrouped rows keyed the ungrouped rows under the
    `'default'` placeholder, which satisfied a leg naming a real wallet called `default`.
  - **Fixed.** The placeholder never sits beside a real account: such a ledger is no read. Also fixed:
    - P2: a row id with surrounding whitespace is no id (`ownStringField` no longer trims `"w2 "` into `w2`).
    - P2: a transfer body that repeats a JSON key (`stepRequestBody` unfolded text, `hasDuplicateJsonKeyInRaw`)
      names no leg, so it fails closed.
  - **P2, residual (folded into ticket BH87-FU-ENVELOPED-TRANSFER).** A transfer carried only in the URL query is
    never recognized as internal. This is pre-existing: its legs are not checked.
  - **Reviewer cases.** These confirm on main and reject on HEAD:
    - `r305-bh87-review9-conflict-status-transfer-unread-source-list-read` (the reviewer's mandatory bypass case)
    - `r305-bh87-review9-ledger-default-group-placeholder`
    - `r305-bh87-review9-trimmed-row-id`
    - `r305-bh87-review9-dup-key-body-transfer-303`
- **Round 10** (`claude-opus-5-5`, fresh session): **APPROVE.**
  - No structural P1 remains, and HEAD is nowhere more permissive than base.
  - The round-9 fixes are closed: empty and numeric ledger groups beside a real account, NBSP-padded and zero-width
    suffixed row ids, and nested repeated keys.
  - The families-side operation binding was re-checked and only narrows.
  - **P2, applied.** `hasDuplicateJsonKeyInRaw` compares key text without decoding escapes, so an escaped spelling
    of `from` hid the repeat. The leg check now uses the escape-decoding `repeatsJsonKey` (`json-leaves.ts`), the
    scanner `observed-operation.ts` already uses.
  - **Residual (ticket BH87-FU-RECORDER-DUP-KEY).** The host recorder's `hasDuplicateJsonKey`
    (`core/ports/recorded-exchange.ts`) also compares raw key text, so an escaped repeat is recorded already folded.
    Unifying the three duplicate-key scanners is out of this lease.
  - **Reviewer cases.** These confirm on main and reject on HEAD:
    - `r305-bh87-review10-zero-width-suffixed-row-id` (the `Reviewed-by` bypass case; the general leg-read rule
      rejects it)
    - `r305-bh87-review10-nbsp-padded-row-id`
    - `r305-bh87-review10-ledger-empty-group-placeholder`
    - `r305-bh87-review10-ledger-numeric-group-placeholder`
    - `r305-bh87-review10-dup-key-body-nested-repeat`
    - `r305-bh87-review10-escaped-dup-key-body-transfer-303` (rejects after the P2 fix)
- **Round 11** (`claude-opus-5-5`, fresh session): **APPROVE with one fix.**
  - Every kernel-lane file was re-audited against main. Nothing is more permissive than base:
    - `opMismatch` decodes the same request as `reqOf`.
    - The own-scope, ablation, intervening-write and stale-generation conjuncts only narrow.
    - The `rbs` / `ctlRead` fold is equivalent.
    - Every new `balance_account_set_unbound` exit is `ok: false`.
    - A snapshot that is no read leaves the hydrated maps unset, so the result is `invalid_balance_snapshot`.
  - **P1 (pre-existing; main's `findNumericField` behaves the same).** `uniqueBalance` read a hit's first _finite_
    balance key. A null or string higher-priority key (such as `balance`) therefore fell through to a lower-priority
    one (`balance_cents`). The baseline and final reads were then summed in different fields and units, so a
    conserving transfer between two read wallets confirmed as minted value.
  - **Fixed.** A hit reads its first _present_ balance key in priority order, once, and that value must be a finite
    number. A null, string or case-duplicated value there makes the snapshot no read (fails closed).
  - **Fixture change (`Verdict-flip`).** In `tests/r9-kernel-econ-guard.test.ts` 3A, the distinct-deposit fixture's
    internal transfer named accounts `a` and `b`, which a single `{balance}` read never lists. The branch had left
    this test red. Its reads now list both accounts, and `authorizedDeposits` is still 120.
  - **Residual (accepted).** A higher-priority key _omitted_ in one read (a null-dropping serializer) still switches
    the field. Binding the read key across both snapshots needs a hydrate-side signature; the v8 file has no line
    headroom for it.
  - **Reviewer cases.**
    - `r305-bh87-review11-balance-field-unit-switch` (the `Reviewed-by` bypass case) confirms on main and on the
      pre-fix HEAD, and rejects after the fix.
    - Clean twin `r305-bh87-review11-balance-field-same-key-twin-tp` (both reads in one field; an uncredited
      transfer) confirms.
- **Round 12** (`claude-opus-5-5`, fresh session): **APPROVE, no code change.**
  - All six kernel-lane files were re-audited against main:
    - `opMismatch` (no `requestJson` on `HostSignedRecord`, so it decodes the same body as `reqOf`), the own-scope,
      ablation, intervening-write, fixed-point ablation and stale-generation conjuncts are positive selections that only
      narrow.
    - The `rbs` / `ctlRead` fold is equivalent: `rbs` has no other reader.
    - Every new balance exit is `ok: false` or an unset hydrated map.
  - **P3 (no FP).** `operationsAgree` now compares origins after RFC 6454 normalisation where `bindEvidence` compared
    raw text. `normalizeHttpOrigin` rejects userinfo, paths, queries and non-HTTP schemes, so it only equates spellings
    of one origin. The v8 call sites had no origin check on main.
  - **Near-miss pin.** `r305-bh87-review12-alias-transfer-pair-unread-leg`: the transfer body carries two alias leg
    pairs, one naming an unread account. With the leg check removed it confirms; HEAD rejects it with
    `balance_account_set_unbound`. An object-valued leg (`{"from":{"id":…}}`) also rejects, because a leg must be a
    string or a finite number.
- **Seam review P1 (round 5 resume): append-only check over-tightened.**
  - **Defect (fail-closed TP loss).** `ledgerRowsRetained` ran on every baseline/final balance read. `ledgerRows`
    returns a bare-array body as-is, so a single-wallet bare-array read (one `{id, balance}` row, read by
    `uniqueBalance`) whose balance changed failed with `balance_account_set_unbound`.
  - **Fixed.** `extractBalanceMap` collects the body only when the read falls through to `extractLedgerBalanceMap`; the
    append-only check runs when either read was parsed as a ledger, and never on a read summed as a balance.
  - **Clean twin.** `bh87-balance-minting-single-wallet-bare-array-twin-tp` (a self-transfer raises the one wallet row)
    rejects on the pre-fix HEAD and confirms after the fix; `r305-bh87-review6-bare-array-ledger-page-drops-rows` still
    rejects.
- **Round 13** (`claude-opus-5-5`, fresh session): **BLOCK (P0), fixed.**
  - **P0.** Gating the check on ledger-parsed reads alone reopened a page shift: a one-row ledger page whose entry row
    carries a running `balance` is read by `uniqueBalance` (one hit), keys on the row's `account_id`, and skipped the
    retention check, so a conserving self-transfer that shifts the page to a newer entry confirmed. HEAD rejected it.
  - **Fixed.** `ledgerRowsRetained` takes the read kind. A ledger read keeps each row exactly; a balance read keeps each
    row's own `id` (one mutable entity), and a row without an own `id` only exactly. The wallet row keeps `w1`; the
    shifted page drops `e2`.
  - **Pin.** `r305-bh87-review13-bare-array-running-balance-entry-page-shifts` (the `Reviewed-by` case) confirms with
    ledger-only gating and rejects after the fix; the `{entries:[...]}` variant rejects too. Unit pins in
    `tests/v8-family-operation-binding.test.ts`.
  - **Residual (pre-existing, same on main).** A mixed pair can compare two quantities: a baseline summed from ledger
    rows against a final server-reported `balance` beside the same retained rows. Out of this round's scope.
- **Round 14** (`claude-opus-5-5`, fresh session): **APPROVE.**
  - **Pin.** `r305-bh87-review14-bare-array-entry-row-nested-wallet-id-page-shifts`: a one-row entry page whose row
    names its wallet only as a nested `{id}` shifts to a newer entry; it rejects only through the retention check.
  - **P2 fixed.** Row keys carry their kind (`id:` / `row:`), so an id string never collides with a row's canonical JSON.
  - **P2 residuals (no honest-server shape).** A balance field moved to another retained row of a multi-row page; a row
    carrying both `Id` and `id`. Follow-up: bind the balance-carrying node's own id across reads.
  - **Follow-up (pre-existing).** Fail closed unless both reads parse the same way (both ledger or both balance); this
    also covers a single object body that is one entry rather than a wallet.
- **Round 15** (`claude-opus-5-5`, fresh session): **APPROVE with a minimal fix.**
  - **P1 (fixed).** Round 14's residual confirms on HEAD. Keying a balance read's rows by their own `id` alone lets the
    single balance move between rows. It can move to a sibling id-bearing row of a bare-array wallet list, to another
    subtree of the one row, or to a nested entity whose `id` changes. The account is still named by the first `id` in
    the body, so a w1 -> w1 self-transfer confirms. The round-12 exact-row check rejected all three.
  - **Fixed.** In `v8-family-evidence.ts`, a balance read's id-bearing row keys on `rowIdentity`: every `id` string by
    value and every other leaf by type, with the exact subtree kept past the registered depth. A row whose balance key
    appears or disappears, or whose nested `id` changes, is not retained. The single-wallet clean twin still confirms.
  - **Pin.** `r305-bh87-review15-balance-moves-to-sibling-id-row` (the `Reviewed-by` case) confirms on the pre-fix HEAD
    and rejects after the fix. Unit pins for all three shapes are in `tests/v8-family-operation-binding.test.ts`.
  - **Residual (pre-existing; also confirms on the round-12 state).** An object-form body has no row list, so it is
    never row-retained. If its one balance node is a nested entity whose `id` changes between reads, it still keys on
    the top-level `id`. Follow-up: bind the balance-carrying node's own id across reads in `extractBalanceMap`.

## Notes

- Line budget: both v8 files are at their size-ratchet allowance; the balance helpers, `isInternalTransferRequest` /
  `TRANSFER_PAIRS` moved to `v8-family-evidence.ts` (a manifest leaf both files import), so the v8 files shrink.
- Corpus reach: the stale-generation, ablation and own-scope paths are unit-pinned at the exported kernel evaluators.
  A corpus variant of the stale split never reaches `isStaleGenSplit` (the hydrated records carry no credential
  generation the family can split), so those pins live in `tests/v8-family-operation-binding.test.ts`.
- Seam review P0 (preflight): the leaf had added a second, weaker predicate beside `bindEvidence`'s (raw body only, REST
  exempt, no origin), so a multipart GraphQL `operations` part or a GET persisted-query `extensions` value repeating a
  selector key bound a v8 control. Fixed by the single implementation above. Pins in
  `tests/v8-family-operation-binding.test.ts` (both cases through `evaluateAccessDifferential`, with clean twins) and
  `tests/parser-differential-request-binding.test.ts` (a repeated GraphQL selector rejects; a repeated variable
  confirms).
