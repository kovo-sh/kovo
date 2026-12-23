/**
 * The host's relay of a kernel confirmation witness (PPIR W0-B2, `layer: verify`): a relayed verdict says
 * `confirmed: true` only while carrying the `KernelConfirmedVerdict` the kernel facade minted for it. The host never
 * mints or casts one, so a settlement seam that requires `KernelWitness` refuses a raw `true` at compile time.
 * Types only: each relay site spreads the kernel verdict's own two arms, so no verdict-returning helper lives outside
 * the kernel (`scripts/kernel-verdict-tripwire.ts`).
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
