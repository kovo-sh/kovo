# C60-S8A — HostFactLog seal boundary (D1)

Ticket: `C60-S8A-HOST-FACT-SEAL-BOUNDARY`. Execution stream: `C60-EVIDENCE-VIEW-EXEC` (Wave 2, slice S8a). Parent:
[`C60-TYPED-KERNEL-EVIDENCE-VIEW`](C60-TYPED-KERNEL-EVIDENCE-VIEW.md). It unblocks the S8b / S9 / S10 monolith
migrations, which need a production `HostFactLog` -> `EvidenceView` seal.

## Defect (D1)

`defaultV8FamilyHandler` (`terminal-oracle-registry.ts`) hydrates v8 oracle records from
`factLog.toHostSignedTranscript()`. With no `policy.signingKey`, every record without a signature got the
`'host-verified-sig'` fallback and passed `verifySignature`. That is sound for an in-process log, because this host
recorded each exchange. It is not sound for a log that `HostFactLog.fromTranscript` rebuilt from a transcript (the
`verifyCompositeReceipt` default when no `factLog` is passed): an unsigned rebuilt record was credited as
host-observed. A rebuilt log built with `{ signingKey }` also re-signed unsigned source records on re-record, so even a
keyed verifier credited them. Without the gate, the inline bypass case `r305-c60-s8a-unsigned-host-verified-sig-fp`
confirms through both paths.

`projectFactToHostEntry` also fabricated `timestampMs` from `seq` (`fact.timestampMs ?? fact.startedAt ?? fact.seq`),
so an order rank looked like a host clock stamp.

## Change

| File                                     | Change                                                                                                                                                                                                                                                                                                                               |
| ---------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| `src/server/host-fact-log.ts`            | `custody(): HostFactLogCustody` (`in_process` \| `rebuilt` with the source-signed entries). `fromTranscript` / `fromTranscriptStore` mark the log rebuilt and keep each source signature apart from the log's own re-signing. `timestampMs` is the host stamp (`timestampMs ?? startedAt`) or omitted, never `seq`.                  |
| `src/server/host-fact-evidence-view.ts`  | New seal adapter. `sealHostFactEvidence(log, signingKey)` seals the attested exchanges into a live `EvidenceView` and boxes every other exchange as a value-less `Claimed<HostFactClaimReason>` (`rebuilt_unsigned`, `rebuilt_signature_unverifiable`, `rebuilt_signature_invalid`). `assessHostFactCredit` is the credit predicate. |
| `src/server/terminal-oracle-registry.ts` | `defaultV8FamilyHandler` credits only `assessHostFactCredit` exchanges. Claimed records stay in the hydration index, so they can still veto. They never pass `verifySignature`.                                                                                                                                                      |
| `scripts/kernel-manifest.json`           | Regenerated: the adapter joins through its `assess*` export (a migrated, firewall-clean file).                                                                                                                                                                                                                                       |
| `scripts/layer-map.json`                 | `src/server/host-fact-evidence-view.ts` -> `kernel` (next to `host-fact-log.ts`). This file is outside the lease. It is required by `check-layer-boundaries`.                                                                                                                                                                        |
| `scripts/unwired-baseline.json`          | The 8 C60-S1a `C60-W1-S1B-WIRING` entries this adapter now wires are pruned (`sealLiveEvidenceView`, `wrapClaim`, `EXACT_WIRE_SCALAR`, `EvidenceViewForeignRefError`, `assessDecodedValue`, `isUnnarrowedArgs`, `parseQueryMultiMap`, `walkPayload`). This file is outside the lease. It is required by `check-unwired`.             |

Attestation rule: an in-process log attests every exchange. A rebuilt log attests an exchange only when its source
transcript entry carries a host signature that `verifyHostRecordSignature` accepts under the verifier's key. No key
means a rebuilt log attests nothing.

The adapter reads no raw custody field. Order comes from the log's completion rank (`orderedExchanges()`) plus the host
clock window (`getExchangeTiming`). Under live custody, unstamped exchanges are `unordered`, never `seq`-ordered.
Response bodies are `raw_wire` with `declaredBytes: null`, because the log keeps content-decoded bodies and a wire
`Content-Length` never sizes them.

## Offline fixtures

Parity corpus TPs stay green with no new minter. `kernel-parity-pin` signs every entry with its own key and passes it,
so its composite cases go through the verified-signature path. In-process `new HostFactLog()` test logs attest by
custody. The existing test-only `sealOfflineSnapshotForTests` (`scripts/brand-registry.json`,
`allowedCallersManifest`) is still the only offline-snapshot minter. Production code cannot reach it.

## Verification

- `tests/kernel-c60-s8a-seal-boundary.test.ts` (7 cases, <1 s; 2 added by the review fix below). It covers the signed control, the keyless
  `host-verified-sig` bypass (`r305-c60-s8a-unsigned-host-verified-sig-fp`), the no-key / foreign-key / self-re-signed
  twins, in-process sealing with host-clock order, and `timestampMs` never falling back to `seq`.
- Parity corpus: clean TP twin `r305-c60-s8a-signed-rebuilt-v8-terminal-twin-tp`. It has the same exchanges as
  `bh77-quantity-conservation-admitted-serial-control-tp`, and `covers.files` lists the three changed kernel files. A
  composite v8 terminal over a rebuilt log whose source signatures verify must still confirm. bh77, bh86 and this
  twin all flip if the gate withholds credit from HMAC-verified records.
- The bypass case stays inline. The corpus harness signs every entry and passes its key, so it cannot express an
  unsigned rebuilt transcript. Adding a corpus pin needs a harness knob in `tests/kernel-parity-pin.test.ts`
  (out of this lease).

## Residuals

- Side-channel records (OOB events, browser traces, async polls) of a rebuilt log are still checked only by the existing
  per-record verifier. S8b seals them.
- `pointerRef.verifySignature` (a caller-supplied verifier) still replaces the default verifier, credit gate included.
  No production caller sets it.
- `v8-oracle-hydrate.ts` `posOrOne(timestampMs)` still exists (out of lease, S9). Since the review fix below, the
  production v8 path rejects before hydration whenever a stamp is missing, so `posOrOne` never fills one in there.

## R3-05 review fix: an unstamped exchange is unplaced, never stamped `1`

Review finding on `d40b17a15`: once the `seq` fallback was removed, an exchange with no host clock stamp was hydrated to
`1` by `posOrOne`. Two such records tie, so strict `<` order checks can loosen. Repro: a signed temporal-revocation chain
with every stamp removed confirmed.

Fix: `sealHostFactEvidence` now returns `unplaced`. It lists every exchange, attested or claimed, whose projected
`timestampMs ?? startedAt` is not a positive finite host clock stamp. `defaultV8FamilyHandler` rejects with
`v8_host_clock_unplaced` before hydrating while `unplaced` is non-empty. No stand-in stamp (`1` or `seq`) is ever
created. Production recorders (`live-egress`, `prove-ws-fact`, `fromTranscriptStore`) always stamp `startedAt`, so live
runs are unaffected. Pinned in `tests/kernel-c60-s8a-seal-boundary.test.ts` (inline: the parity harness stamps every
exchange). The pinned cases are all stamps missing, one stamp missing, a zero stamp, and in-process unstamped records.

## R3-05 review fix 2: placement is judged on the hydrated entry

Review finding on `fa2460b0e`: `unplaced` read the log fact, while hydration reads the signed source entry that
`toHostSignedTranscript` returns. In a rebuilt transcript, a duplicate exchange id splits the two. An unsigned stamped
copy recorded first supplies the fact (identical compared content is idempotent). The later genuinely signed but
unstamped entry is the one hydrated, and it fell back to `1`. Repro: the signed, every-stamp-missing revocation chain
(rejected alone) confirmed once stamped unsigned duplicates were prepended.

Fix: `defaultV8FamilyHandler` also marks every hydrated entry without a positive finite `timestampMs` as unplaced.
Pinned inline in `tests/kernel-c60-s8a-seal-boundary.test.ts`; the corpus harness signs and stamps every entry, so it
cannot express the split. Corpus near-miss pin: `r305-c60-s8a-rebuilt-signed-final-readback-before-action-fp`
(signed rebuilt log with the final readback stamped before the action must reject on host-clock order).
