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
import type { WireBindingHmac } from '../../core/ports/kernel-host-ports.ts'

/** The host's per-persona identity attestation for the probe's principal (never a run-wide unattributed digest). */
export type ProberIdentityAttestation =
  | {
      readonly kind: 'attested'
      readonly persona: string
      /** Exact identity values the host attested for `persona` (user id, login, email, held tenant / workspace ids). */
      readonly identities: ReadonlySet<string>
    }
  | { readonly kind: 'unattested'; readonly persona: string }

/**
 * Host attestation of the credential atoms each persona's pre-run broker vault holds (`vaultOrigin: 'pre_run_vault'`).
 * `unattested`: no per-persona vault custody reached the kernel, so no carrier is ever subtracted.
 */
export type PreRunVaultCustody =
  | {
      readonly kind: 'attested'
      readonly atomsByPersona: ReadonlyMap<string, readonly WireBindingHmac[]>
    }
  | { readonly kind: 'unattested'; readonly reason: string }

/** The probe-scoped custody pair the run-grant isolation kernel reads beside `priorRunGrants`. */
export interface RunGrantCustodyInput {
  readonly vault: PreRunVaultCustody
  readonly identity: ProberIdentityAttestation
}

/** An oracle input `I` widened with the host-computed run-grant custody pair (required, never optional). */
export type WithRunGrantCustody<I> = I & { readonly runGrantCustody: RunGrantCustodyInput }
