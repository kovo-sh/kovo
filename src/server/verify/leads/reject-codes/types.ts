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
