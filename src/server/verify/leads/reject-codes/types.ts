import type { LeadRejectClass } from '../../../../lead.ts'

/** Every lead class except `'refuted'`: refutations live in a registry's `refuted` table, never as a class value. */
export type NonRefutedRejectClass = Exclude<LeadRejectClass, 'refuted'>

/**
 * What a refuted literal proves by itself. `target_safe`: a well-formed attempt was answered safely (or the data is
 * public), at EVERY kernel site that emits the code. `true`: the claim is refuted, but the code may also name an
 * incomplete or malformed attempt (a missing control, a wrong sender, a stale mask) or a response nobody could read;
 * another attempt on the same object may still prove the claim. The default is `true`, so a new code never vetoes alone.
 */
export type RefutedReading = true | 'target_safe'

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
  readonly refuted: Readonly<Record<string, RefutedReading>>
}

/** The three lattice tables every registry contributes to. */
export type RejectCodeTable = 'kernel' | 'host' | 'refuted'

declare const registeredRejectCodeTag: unique symbol
/**
 * c85 W0: a reason code registered in exactly one table of the closed reject registry (`ORACLE_REJECT_CODE_REGISTRIES`).
 * Nominal so a raw string can never fill a `rejected` outcome's `reasonCode`; the registry-membership minter in
 * `registry.ts` lands with its first production settlement caller (W1), so W0 reserves the brand only.
 */
export type RegisteredRejectCode = string & { readonly [registeredRejectCodeTag]: true }
