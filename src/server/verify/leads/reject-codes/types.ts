import type { LeadRejectClass } from '../../../../lead.ts'

/**
 * What an integrity code says beyond its own attempt. `provenance_taint`: a value the claim rests on was already in the
 * target, or already sent by someone else, before the probe, so no attempt on the object can attribute it.
 * `script_defect`: this attempt's own evidence is malformed, misordered or unsealed, which says nothing about another.
 */
export type IntegrityReading = 'script_defect' | 'provenance_taint'

/**
 * What a non-refuted table entry reads as: its lead class, with `integrity` spelled as its `IntegrityReading`
 * (`classifyKernelRejectCode` folds it back). A refutation lives in a registry's `refuted` table, never here.
 */
export type NonRefutedRejectClass =
  | Exclude<LeadRejectClass, 'refuted' | 'integrity'>
  | IntegrityReading

/**
 * What a refuted literal says beyond its own attempt. `target_safe`: the target answered safely, or the probing persona
 * was entitled to the object (its own, a shared or a public one): it refutes the oracle's claim on that object, alone or
 * beside another attempt. `actor_entitled`: the acting persona's own rank already allowed the operation. It refutes that
 * persona's other attempts on the object, but judged no lower-ranked one, so it never vetoes alone (an exported veto names
 * no persona). `attempt_defect`: the code names, or may name, an incomplete or malformed attempt (a missing
 * control, a wrong sender, a stale mask) or an unreadable response: only that attempt drops, and another one on the same
 * object may still prove the claim. A code that mixes both is an `attempt_defect`, unless its unread arm can only follow
 * a probe the kernel already accepted (e.g. `readback_no_state_delta`).
 */
export type RefutedReading = 'target_safe' | 'actor_entitled' | 'attempt_defect'

/** What a refuted literal shows about the probe itself, so also about another oracle's claim on that same probe. */
export type SiblingVetoKind = 'own_object' | 'public_access' | 'bidirectional_shared_channel'

/**
 * One oracle family's slice of the closed reject lattice. Each family owns its module under `reject-codes/`, so an
 * oracle stream adds its codes there and never edits `reject-lattice.ts` / `refuted-reject-codes.ts`. A code is
 * registered exactly once across every table of every registry (`assertRejectCodeRegistriesDisjoint`).
 */
export interface OracleRejectCodes {
  /** Registry id (the module's file stem), named in duplicate-code diagnostics. */
  readonly registry: string
  /** Non-refuted kernel reject literals -> reading; also classified under a protocol-state `<oracleId>_` prefix. */
  readonly kernel: Readonly<Record<string, NonRefutedRejectClass>>
  /** Host (non-kernel) stage codes -> reading; never prefix-stripped. */
  readonly host: Readonly<Record<string, NonRefutedRejectClass>>
  /** Kernel literals meaning the kernel REFUTED the claim (contradicting evidence / safe target behaviour). */
  readonly refuted: Readonly<Record<string, RefutedReading>>
}

/** The three lattice tables every registry contributes to. */
export type RejectCodeTable = 'kernel' | 'host' | 'refuted'

declare const registeredRejectCodeTag: unique symbol
/**
 * c85 W0: a reason code registered in exactly one table of the closed reject registry (`ORACLE_REJECT_CODE_REGISTRIES`).
 * Nominal so a raw string can never pass for a registered code; minted only by `readRejectCode` (`reject-lattice.ts`).
 */
export type RegisteredRejectCode = string & { readonly [registeredRejectCodeTag]: true }
