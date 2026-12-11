# C54 K1 wire seal: binary response custody on the witnessed-exchange seal (audit ID ledger)

- Date: 2026-12-11
- Stream: `c54-k1-wire-seal` (Council `c54-oss-0day-oracles` Wave 0, Kernel M1)
- Scope: `src/server/kernel/wire-leaves.ts`, covering `WitnessedWireExchange`, `sealDigest` and `witnessedExchangeError`.
- Framing: defensive verification-kernel QA. Mountless binary oracles read host binary response custody. A forged or
  malformed custody field must fail closed (`0` FP on clean twins).

## Change IDs

| ID                   | Kernel surface                         | Change                                                                                                                                                                                                                                                                                                   | Pin                                                                                                                  |
| -------------------- | -------------------------------------- | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | -------------------------------------------------------------------------------------------------------------------- |
| C54-K1-WIRE-SEAL     | `WitnessedWireExchange` / `sealDigest` | Adds the optional primitive fields `responseBodyBase64` and `responseBodyTruncated`. When either is present, the seal appends a tagged positional tuple, so a carried seal plus a flipped, truncated, swapped or stripped custody field reports `_not_sealed`. Custody-free digests stay byte-identical. | `tests/kernel-wire-binary-custody-seal.test.ts`, parity case `bh6-c23-fp-witness-mutated-after-brand`                |
| C54-K1-CUSTODY-SHAPE | `witnessedExchangeError`               | Fails closed with `<label>_invalid_binary_custody` on non-canonical base64 (lenient decoders skip junk), a non-boolean flag, or a flag without bytes or bytes without a flag (R3-05 review: a prefix never poses as the whole body). A live `Uint8Array` fails `frozenData` and reports `_not_sealed`.   | `tests/kernel-wire-binary-custody-seal.test.ts`, parity case `c23-fp-binary-custody-unflagged-or-forged-after-brand` |

## Follow-ups

- No production producer yet. Host fact-log / seam assembly (c54 Wave 2) must project broker `rawResponseBodyBase64`
  into these fields before oracles read them.
