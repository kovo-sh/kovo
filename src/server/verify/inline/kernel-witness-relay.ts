/**
 * The host's relay of a kernel confirmation witness (PPIR W0-B2, `layer: verify`): a relayed verdict says
 * `confirmed: true` only while carrying the `KernelConfirmedVerdict` the kernel facade minted for it. The host never
 * mints or casts one, so a settlement seam that requires `KernelWitness` refuses a raw `true` at compile time.
 */
import type { KernelConfirmedVerdict } from '../../kernel/index.ts'

/** Any kernel-minted confirmation, whichever oracle's verdict it witnesses. */
export type KernelWitness = KernelConfirmedVerdict<{ readonly confirmed: boolean }>

/** A kernel facade verdict as the host relays it: a plain rejection, or its minted confirmation. */
export type KernelRelayInput = { readonly confirmed: false } | KernelWitness

/** `confirmed`-discriminated relay fields: a confirmation always carries its witness, a rejection has none. */
export type KernelWitnessRelay =
  | { readonly confirmed: false }
  | { readonly confirmed: true; readonly witness: KernelWitness }

/** Relay one kernel verdict's `confirmed`, keeping the minted witness of a confirmation. */
export const relayKernelWitness = (v: KernelRelayInput): KernelWitnessRelay =>
  v.confirmed ? { confirmed: v.confirmed, witness: v } : { confirmed: v.confirmed }
