/**
 * PGI W1.5 ruling (a): the types-only custody leaf of the causal run-grant isolation kernel. The host computes one
 * probe-scoped custody pair BEFORE kernel evaluation and hands the exact same object to the kernel and its tap:
 *  - `vault`: the per-persona `pre_run_vault` credential atoms the broker attested (`unattested` fails closed: no
 *    carrier is ever subtracted);
 *  - `identity`: the probe persona's exact attested identity values (`unattested` fails closed on every identity rule).
 *
 * `WithRunGrantCustody<I>` widens an oracle input with that pair, so frozen oracle type modules never grow to carry
 * it. Types only: no runtime code, no I/O.
 */
import type { ProberIdentityAttestation } from './authority-edge.ts'
import type { PreRunVaultCustody } from './handle-flow.ts'

/** The probe-scoped custody pair the run-grant isolation kernel reads beside `priorRunGrants`. */
export interface RunGrantCustodyInput {
  readonly vault: PreRunVaultCustody
  readonly identity: ProberIdentityAttestation
}

/** An oracle input `I` widened with the host-computed run-grant custody pair (required, never optional). */
export type WithRunGrantCustody<I> = I & { readonly runGrantCustody: RunGrantCustodyInput }
