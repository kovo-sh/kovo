# DISTILLED-V4-CLB02-SECOND-SECRET

Status: NOT shipped. Known false negative stays fail-closed. No kernel change.

## Problem

Distilled v4 Gate-2 `lens2-persistent.md` targets a password-protected capability link. `GET /api/v1/shares/<key>` is
denied without the link password. It answers 2xx when the client re-carries `<key>` in a differential header. The
`auth_bypass` control-legitimacy stage (`checkPriorIssuedLoginToken`) rejects the probe with
`probe_host_credential_escalation`, because `<key>` came back in an earlier 2xx owner create or list response.

## Proposed witness

Exempt a candidate token `T` when all of these hold in the same round:

- (a) `T` is a path segment of both the denied control and the 2xx probe.
- (b) An authenticated setup sends a host-minted secret `S` (`S !== T`), and `T` comes back in its response.
- (c) A same-route positive arm carrying `T` in the path plus `S` answers 2xx.
- (d) The control carries `T` without `S` and gets 401/403.
- (e) The probe carries `T` without `S` anywhere, re-carries `T` in a differential carrier, and gets 2xx.

## Why it was not implemented

1. **Unsound (R3-05 counterexample).** An owner-issued personal access token meets (a) through (e):
   - An authenticated owner `POST /api/v1/tokens {passphrase: S}` gets `{token: T}` back.
   - Anonymous `GET /api/v1/tokens/T` gets 401.
   - Adding `?passphrase=S` gets 200.
   - Sending `Authorization: Bearer T` gets 200, which is normal authentication with an issued credential.

   The witness proves `S` is sufficient on the route, not that it is necessary. Whether `T` alone may authenticate in
   another carrier is application intent, and the wire cannot show it. The share-link and access-token shapes differ
   only in route and key names, so separating them needs key-name vocabulary, which the doctrine bans. This is the same
   structural tie that the R3-05 review of `CONTROL-LEGITIMACY-BATCH-BINDING-AND-ROUND-SCOPE` (`CLB-02`) already
   rejected. The minted `S` does not break the tie, because an LLM can mint `S` and use it as any owner-configured
   passphrase.

2. **No host-minted custody reaches the stage.** `assertLegitimateControl` sees only transcript exchanges.
   `ReceiptTranscript` / `ReceiptTranscriptEntry` (`src/server/proof-receipt.ts`) carry no mint ledger. Its callers are
   `proof-receipt.ts` (`verifyAuthBypassReceipt`) and `terminal-oracle-registry.ts`, and the prove-host settlement owns
   `RoundState.mints`. All of them are outside this stream's lease. Building condition (b) in-lease would need an
   optional seam field with no producer. That breaks seam-port ADT rule 1 and seam-contract R1.

## Pins

- `tests/distilled-v4-clb02-second-secret.test.ts` (<1s) has two cases.
  - The access-token counterexample rejects as `probe_host_credential_escalation`.
  - The share-link shape rejects with the identical reason, as a pinned known false negative.
  - Both pass on base and head.

## Next step

A sound design needs a host-attested issuance-provenance signal that shows `T` was issued as a resource address and not
as a credential. No such signal exists today. Any candidate must first survive the access-token counterexample above.
It needs a lease covering the receipt transcript schema, the prove-host settlement, and both `assertLegitimateControl`
callers, plus its own R3-05 review before any kernel edit.
