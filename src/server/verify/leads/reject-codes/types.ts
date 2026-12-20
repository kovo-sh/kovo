import type { LeadRejectClass } from '../../../../lead.ts'

/** Every lead class except `'refuted'`: refutations live in a registry's `refuted` table, never as a class value. */
export type NonRefutedRejectClass = Exclude<LeadRejectClass, 'refuted'>

/**
 * One oracle family's slice of the closed reject lattice. Each family owns its module under `reject-codes/`, so an
 * oracle stream adds its codes there and never edits `reject-lattice.ts` / `refuted-reject-codes.ts`. A code is
 * registered exactly once across every table of every registry (`assertRejectCodeRegistriesDisjoint`).
 */
export interface OracleRejectCodes {
  /** Registry id (the module's file stem), named in duplicate-code diagnostics. */
  readonly registry: string
  /** Non-refuted kernel reject literals -> class; also classified under a protocol-state `<oracleId>_` prefix. */
  readonly kernel: Readonly<Record<string, NonRefutedRejectClass>>
  /** Host (non-kernel) stage codes -> class; never prefix-stripped. */
  readonly host: Readonly<Record<string, NonRefutedRejectClass>>
  /** Kernel literals meaning the kernel REFUTED the claim (contradicting evidence / safe target behaviour). */
  readonly refuted: Readonly<Record<string, true>>
}

/** The three lattice tables every registry contributes to. */
export type RejectCodeTable = 'kernel' | 'host' | 'refuted'

/**
 * C74 M7: the closed retry disposition a reject code carries, keyed to the lattice classes it may sit on. A typed
 * annotation of the code only; it never blocks, gates, or refuses a prove round.
 *   - `transient_glue`      host scheduling artifact (throttling): the same script may settle on an unchanged re-run
 *   - `reanchorable_setup`  contaminated proof SETUP (the caller held a share/grant in the window): re-anchor
 *   - `window_scheduling`   proof-WINDOW scheduling artifact (sibling mutations, unquiesced origin, non-overlapping
 *                           burst): the same script may settle in a fresh window
 *   - `owner_seed_absence`  refutation that the probe lacked the owner's canary, real only when the owner seed persisted
 *   - `state_readback`      no finite number at `args.statePath` in the conserved-state readbacks
 */
export const RETRY_DISPOSITION_CLASSES = Object.freeze({
  transient_glue: ['glue'],
  reanchorable_setup: ['flash_suppliable', 'structural_block'],
  window_scheduling: ['flash_suppliable'],
  owner_seed_absence: ['refuted'],
  state_readback: ['flash_suppliable'],
} as const satisfies Record<string, readonly LeadRejectClass[]>)

/** A disposition a registry declares on a code (every other code resolves to its lattice class alone). */
export type CoachedRetryDisposition = keyof typeof RETRY_DISPOSITION_CLASSES

/** The closed, total disposition every classified code resolves to (`class_default` = no declared disposition). */
export type RetryDisposition = CoachedRetryDisposition | 'class_default'

/** One registry module's declared retry dispositions (codes it registers, or their protocol-state prefixed spelling). */
export interface RetryDispositionRegistry {
  /** Registry id of the owning `reject-codes/<oracle>.ts` module (named in duplicate diagnostics). */
  readonly registry: string
  readonly codes: Readonly<Record<string, CoachedRetryDisposition>>
}

declare const registeredRejectCodeTag: unique symbol
/**
 * c85 W0: a reason code registered in exactly one table of the closed reject registry (`ORACLE_REJECT_CODE_REGISTRIES`).
 * Nominal so a raw string can never fill a `rejected` outcome's `reasonCode`; the registry-membership minter in
 * `registry.ts` lands with its first production settlement caller (W1), so W0 reserves the brand only.
 */
export type RegisteredRejectCode = string & { readonly [registeredRejectCodeTag]: true }
