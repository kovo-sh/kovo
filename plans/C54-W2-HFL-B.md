# C54 W2 HFL-b: binary and raw-Location custody on host facts (audit ID ledger)

- Date: 2026-12-11
- Stream: `c54-w2-hfl-b` (Council `c54-oss-0day-oracles` Wave 2, M1 & M3, Seam Edge E2 upstream half)
- Scope: `src/server/host-fact-log.ts` (`HostExchangeFact`, `HostFactLog.recordExchange`), fed by `live-egress.ts`
  and projected onto `RuntimeHttpResponse` by `seam-runtime-assembly.ts` through the shared `wireCustodyOf`.
- Framing: defensive verification-kernel QA. Host facts carry the broker-attested custody fields verbatim. A malformed
  custody shape fails closed before recording.

## Change IDs

| ID               | Kernel surface                        | Change                                                                                                                                                                                                                                          | Pin                                                                                        |
| ---------------- | ------------------------------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ------------------------------------------------------------------------------------------ |
| C54-W2-HFL-FACT  | `HostExchangeFact` / `recordExchange` | Adds optional `rawResponseBodyBase64`, `bodyTruncated`, `locationCount` and `headerTruncated` as fact scalars, recorded verbatim from the broker result (absent when not attested). Different binary bytes on a re-recorded id are a collision. | `tests/host-fact-log-binary-custody.test.ts`, parity case `r3-16-custody-cross-binding-fp` |
| C54-W2-HFL-SHAPE | `recordExchange`                      | Throws `TypeError` before recording on non-canonical base64, base64 over valid UTF-8 bytes (UTF-8 bodies ride `rawResponseBody` alone), or a `locationCount` that is not a non-negative safe integer.                                           | `tests/host-fact-log-binary-custody.test.ts`                                               |

## Follow-ups

- Downstream E2 half: `CodingProveHost` (`prove-host-dispatch.ts`) should read `RuntimeHttpResponse.rawResponseBodyBase64`
  / `locationCount` / `headerTruncated` into recorded round exchanges and the K1 wire seal. Once it does, retire the
  `x-kovo-truncated` header mark in favour of the typed `bodyTruncated`.
