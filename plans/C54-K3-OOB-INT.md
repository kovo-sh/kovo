# C54 K3-OOB-INT: generalized internal-service OOB custody (audit ID ledger)

- Date: 2026-12-11
- Stream: `c54-k3-oob-int` (Council `c54-oss-0day-oracles` Wave 3, Kernel M4)
- Scope: `src/server/kernel/oracles/oob-custody.ts` (`evaluateOobCustody`, `oobReceiptBoundaryCode`).
- Framing: defensive verification-kernel QA. A blind callback to a URL the target was handed is the by-design webhook
  shape; the internal sentinel only proves a boundary crossing when the host attests the external callback base is
  non-private and the internal sentinel base is private (`0` FP on co-hosted / loopback twins).

## Change IDs

| ID                 | Kernel surface                    | Change                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                        | Pin                                                                                                |
| ------------------ | --------------------------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | -------------------------------------------------------------------------------------------------- |
| C54-K3-OOB-INT     | Tier A / Tier B boundary evidence | Tier A accepts an `internal_hit` receipt whose attested secret the probe response echoes (`response_secret_readback`, any address class). Tier B treats `imds_hit` and `internal_hit` receipts as one internal tier; any blind `internal_hit` confirms `internal_service_boundary` only under `addressClass` `externalIsPrivate === false && internalIsPrivate === true`, else `oob_internal_address_class_unattested`. Control-watch overlap is `oob_internal_control_overlap`; off-run / probe-token / pre-send / non-HTTP receipts are `oob_internal_unattested`. All-`imds_hit` keeps `internal_imds_boundary` unchanged. | `tests/kernel-oob-internal-service.test.ts`, parity case `c54-k3-oob-internal-service-boundary-fp` |
| C54-K3-OOB-TIE     | Tier B receipt window             | A sentinel receipt at `receivedAtMs === startedAtMs` (1ms host clock, same-millisecond loopback) is in window, matching the collector-hit rule. A receipt 1ms before the send still fails closed.                                                                                                                                                                                                                                                                                                                                                                                                                             | `tests/kernel-oob-internal-service.test.ts`                                                        |
| C54-K3-OOB-RECEIPT | `oobReceiptBoundaryCode`          | The receipt plane admits the `internal_service_boundary` tier (still bound to the unique carrier exchange). Receipt kinds are never tiers.                                                                                                                                                                                                                                                                                                                                                                                                                                                                                    | `tests/kernel-oob-internal-service.test.ts`                                                        |

## Independent kernel review (2026-12-11)

- Closed under `C54-K3-OOB-INT` (pin `r3-05-oob-custody-internal-shared-secret-fp`): the blind `internal_service_boundary` tier
  confirmed a receipt whose served sentinel secret also sat in the inert-control / request planes (a shared cached internal
  fetch). An `internal_hit` Tier-A readback rejected as `oob_readback_echo_not_isolated` also fell through to Tier B over the
  same receipt. Tier B now rejects any `internal_hit` whose secret matches a raw hex window of an isolation plane, and that
  isolation veto now stops the fall-through.
- Residuals (host side, the seam is unwired): broker receipts carry no peer attestation, so a non-target client that can reach
  the private internal listener (for example the proof sandbox) can mint an in-window `internal_hit`. The receipt token is the
  sentinel token, not the carrier, so binding the carrier to the probe relies on the host. Without a host-supplied readback
  secret, an encoded (non-hex) secret echo in the control planes is not detected.
