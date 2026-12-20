/**
 * DJ-BL4 S1 k0 leaf: the pure boolean-pair receipt shapes the proof-kernel round checks read, so
 * `proof-kernel/boolean-differential.ts` never imports the flat `proof-receipt.ts` barrel or a k4 receipt module.
 *
 * The host-custodied halves stay where their custody lives: `proof-receipt-1.ts` extends the challenge and stamp
 * shapes with the `nonce-ledger.ts` stamp and owns the `HostMintedOracle` class, and `proof-receipt-2.ts`'s
 * `ReceiptTranscriptEntry` extends the {@link ReceiptTranscriptEntry} core with its host-custody fields (including
 * the per-exchange `hostBooleanPair` stamp, which round checks read through an explicit `stampOf` accessor).
 *
 * Types only: no runtime code.
 */
import type { ImpactStep } from './oracle-invariants-types.ts'

export type BooleanPairStyle = 'numeric' | 'single_quote' | 'double_quote'
export type BooleanPairArm = 'baseline' | 'true' | 'false'

export interface SqlBooleanBreakout {
  readonly closeParens?: string
  readonly castType?: string
  readonly commentTail?: string
}

/** A host-minted boolean predicate pair challenge, without the host nonce custody stamp. */
export interface HostMintedBooleanPairChallengeBase {
  readonly challengeId: string
  readonly baseValue: string
  readonly style: BooleanPairStyle
  readonly sqlBreakout?: SqlBooleanBreakout
  readonly param?: string | null
  readonly trueSuffix: string
  readonly falseSuffix: string
  readonly trueValue: string
  readonly falseValue: string
  readonly mintedAtMs: number
}

/** A per-exchange host-stamped boolean-pair arm, without the host nonce custody stamp. */
export interface HostStampedBooleanPairBase {
  readonly challengeId: string
  readonly arm: BooleanPairArm
  readonly mintedValue: string
  readonly baseValue: string
  readonly trueValue: string
  readonly falseValue: string
  readonly param?: string | null
  readonly style?: BooleanPairStyle
  readonly sqlBreakout?: SqlBooleanBreakout
}

/**
 * The k0 core of one host-recorded receipt exchange (the fields a boolean-pair round check reads besides the stamp).
 * `proof-receipt-2.ts`'s `ReceiptTranscriptEntry` extends it with its host-custody fields, including the
 * nonce-stamped per-exchange `hostBooleanPair`.
 */
export interface ReceiptTranscriptEntry {
  exchangeId: string
  step: ImpactStep
  /** Host-recorded target origin of this exchange. */
  origin?: string
}

/** The binding a host boolean-pair stamp is verified against. */
export interface BooleanPairStampBinding {
  readonly runId: string
  readonly origin: string
  readonly method: string
  readonly route: string
  readonly param: string
  readonly armRole: BooleanPairArm
  readonly exchangeId: string
}

/** The host oracle's boolean-pair stamp verifier (`HostMintedOracle.verifyBooleanPair`). */
export interface HostBooleanPairVerifier<
  Stamp,
  Challenge extends HostMintedBooleanPairChallengeBase,
> {
  verifyBooleanPair(stamp: Stamp, expected: BooleanPairStampBinding): Challenge | null
}
