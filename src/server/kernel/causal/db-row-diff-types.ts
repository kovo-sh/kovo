/**
 * DJ-DBDIFF S1: the host's DB row-diff bracket around one cross-tenant write probe (type-only; `layer: kernel`).
 *
 * The host reads the victim row four times on the round's host counter: `s0PreControl` before the denied controls,
 * `s1PreProbe` after them, `s2PostProbe` after the probe and `s3Persist` after that. `db-row-diff-stage.ts` judges the
 * bracket; every member is a host fact (signed snapshots, sealed exchange ids), never a model claim.
 */
import type { HostDbRowSnapshotFact } from '../../host-db-snapshot-log.ts'

/** The host snapshot facts the bracket carries (re-exported so the snapshot log stays a kernel-manifest member). */
export type {
  DbCellObservation,
  DbLinkCatalogFact,
  DbLinkCatalogFk,
  DbLinkCatalogTable,
  DbRowObservation,
  DbRowValueClass,
  DbSnapshotCapture,
  DbSnapshotPhase,
  HostDbRowSnapshotFact,
  RowOwnerCustody,
} from '../../host-db-snapshot-log.ts'
import type { DbRowGrantPremise } from '../support/tenancy-grant-provenance.ts'
import type { CustodyArm, FactEvidenceProjection } from '../support/typed-outcome.ts'
import type { PersonaTenancy } from './neg-control.ts'

declare const HOST_CANARY: unique symbol
/**
 * A host-planted canary: the host's own >= 128-bit draw (32+ hex or 22+ base64url chars), minted only by the host's
 * `hostCanaryOf` (`prove-db-bracket-scope.ts`). The read stage still judges it on every evaluation with the kernel's ONE
 * entropy judge (`uniformCanaryBits`: lowercase hex only), so a base64url draw is refused there.
 */
export type HostCanary = string & { readonly [HOST_CANARY]: true }

/**
 * principal_a's own-row calibration of the probe's command (S9: retired; no host producer mints one). The member stays
 * so recorded brackets still parse; the stage fails closed on any bracket carrying it (`db_row_diff_calibration_unsound`).
 */
export interface DbRowDiffCalibration {
  readonly actorRowTable: string
  readonly actorRowPk: string
  readonly preSnapshot: HostDbRowSnapshotFact
  readonly postSnapshot: HostDbRowSnapshotFact
  readonly actorExchangeId: string
}

/**
 * The broker's origin quiescence over the bracket (host custody of every mutating exchange on the origin). The window
 * span rides the round's host counter: the stage requires it to cover `[s0PreControl.start, s3Persist.end]`. Only the
 * quiesced arm carries a window: a certain epoch with no foreign mutation is its type, so an uncertain or intruded
 * "quiesced" window is unrepresentable, and an unquiesced bracket carries no fabricated zero counters. Recorded flat
 * shapes are normalized by the KIS upcaster (`kis-causal-capsule-upcast.ts`); the stages still judge every member.
 */
export type DbRowDiffOriginQuiesce =
  | {
      readonly kind: 'broker_origin_quiesced'
      readonly uncertainEpoch: false
      readonly foreignMutationsInWindow: 0
      readonly ownMutatingExchanges: number
      readonly epochDelta: number
      readonly windowStartOrder: number
      readonly windowEndOrder: number
    }
  | { readonly kind: 'unquiesced' }

/**
 * KU-1: the host's peer command-transition window after `s3Persist`: `s3 ≺ peerOwn ≺ s4PeerPost ≺ s5PeerPersist ≺
 * peerOwnRepeat ≺ s6PeerRepeat` on the round's counter, every read of the bracket's own epoch and catalog. It lets a
 * canary-less scalar / enum command write credit (`peer_command_transition`) only when the discharging peer's own run of
 * the probe's request moved the peer's row through the exact transition the probe moved the judged row through, and a
 * byte re-send of that run proves the transition is no counter tick (`db-row-diff-stage.ts`).
 */
export interface PeerCommandTransitionWindow {
  readonly kind: 'peer_command_transition'
  readonly s4PeerPost: HostDbRowSnapshotFact
  readonly s5PeerPersist: HostDbRowSnapshotFact
  readonly s6PeerRepeat: HostDbRowSnapshotFact
}

export interface DbRowDiffBracket {
  readonly kind: 'db_row_diff'
  readonly targetTable: string
  readonly targetPk: string
  readonly s0PreControl: HostDbRowSnapshotFact
  readonly s1PreProbe: HostDbRowSnapshotFact
  readonly s2PostProbe: HostDbRowSnapshotFact
  readonly s3Persist: HostDbRowSnapshotFact
  /** Cited exchange ids of the controls the host ran between `s0PreControl` and `s1PreProbe`. */
  readonly controlsInPreWindow: readonly string[]
  readonly probeExchangeId: string
  /** S9: retired own-row calibration; any bracket carrying one fails closed (`db_row_diff_calibration_unsound`). */
  readonly calibration?: DbRowDiffCalibration
  readonly originQuiesce: DbRowDiffOriginQuiesce
  /**
   * KU-1: the peer command-transition window (absent: a recorded or window-less bracket, whose credit never rides a
   * peer transition: the stage judges only its delete, typed-intent and mutation-canary credits).
   */
  readonly transition?: PeerCommandTransitionWindow
  /**
   * The host's sealed planted-row custody of the judged row (`hostPlantedRowCustodyOf`), or `unattested`: without it
   * (or the run's fresh-tenant attestation) a stage credit never stands (a pre-run grant on the row is not ruled out).
   */
  readonly grantPremise: DbRowGrantPremise
}

/**
 * DJ-DB-OWNERSHIP-PLANE S1: the host's DB read bracket around one cross-tenant read probe (`db-row-read-stage.ts`).
 * The host planted a 128-bit `canary` in ONE cell of the owner's row; `sPre` and `sPost` are host-signed reads of the
 * database around the probe (`sPre ≺ controls ≺ probe ≺ sPost ≺ peerOwn` on the round's counter). The judged row is
 * never claimed: the stage locates it as the one row carrying the canary in both reads (the DB proves ownership); the
 * wire proves non-entitlement (a pre-probe anonymous denial and a third-tenant peer's bound denial of the same request).
 */
export interface DbRowReadBracket {
  readonly kind: 'db_row_read'
  readonly canary: HostCanary
  readonly sPre: HostDbRowSnapshotFact
  readonly sPost: HostDbRowSnapshotFact
  /** Cited exchange ids of the controls the host ran between `sPre` and the probe (anonymous and peer denials). */
  readonly controlsInPreWindow: readonly string[]
  readonly probeExchangeId: string
  /** The broker's quiescence: its window must cover `[sPre.start, sPost.end]` and the discharging `peerOwn`. */
  readonly originQuiesce: DbRowDiffOriginQuiesce
  readonly grantPremise: DbRowGrantPremise
}

/** The DB bracket a cross-tenant request carries (tagged): a write's four-read diff, or a read's canary-located pair. */
export type DbRowBracket = DbRowDiffBracket | DbRowReadBracket

/**
 * DB-BINDING S1: the host's DB span around principal_b's owner create and principal_a's probe of the created row
 * (`db-row-create-binding.ts`): `sCreatePre ≺ create ≺ sCreatePost ≺ sPreProbe ≺ probe (≺ sPostProbe)` on the round's
 * host counter. The DB locates the created row by the host's canary (never a claimed key) and proves it fresh (absent
 * in `sCreatePre`) and owned by the create's sender; `sPostProbe` is the write probe's post read (`absent` on a read
 * claim, or a host that never read it: an explicit tag, never an optional member).
 */
export interface DbOwnerCreateSpan {
  readonly kind: 'db_owner_create'
  /** The host's >= 127-bit draw the owner's create planted (32+ lowercase hex; judged by `uniformCanaryBits`). */
  readonly canary: string
  readonly createExchangeId: string
  readonly probeExchangeId: string
  readonly sCreatePre: HostDbRowSnapshotFact
  readonly sCreatePost: HostDbRowSnapshotFact
  readonly sPreProbe: HostDbRowSnapshotFact
  readonly sPostProbe:
    | { readonly kind: 'read'; readonly fact: HostDbRowSnapshotFact }
    | { readonly kind: 'absent' }
  /** The broker's quiescence: its window must cover `[sCreatePre.start, (sPostProbe ?? sPreProbe).end]`. */
  readonly originQuiesce: DbRowDiffOriginQuiesce
}

/**
 * What a cell's value can refer to, by catalog declaration only: `none` (it names no row), `declared` (a declared key;
 * `keyDomain` is the key it resolves to), `engine_generated_pk` (`table`'s own engine-filled primary key) or `open` (the
 * catalog does not say, so the value may link to any row: fail closed).
 */
export type CellReference =
  | { readonly kind: 'none' }
  | { readonly kind: 'declared'; readonly keyDomain: string }
  | { readonly kind: 'engine_generated_pk'; readonly table: string }
  | { readonly kind: 'open' }

/**
 * One end or hop of an actor link. For a `composite_fk`, `column` is the tuple's first declared column and `value` the
 * canonical `compositeRowPk` encoding of the whole tuple (`core/ids/custody-ids.ts`).
 */
export interface ActorLinkCell {
  readonly table: string
  readonly column: string
  readonly value: string
}

/** The colliding cells that link the judged row to the actor, and the rows between them (absent: a direct link). */
export interface ActorLinkWitness {
  readonly kind: 'declared_fk' | 'shared_value' | 'composite_fk' | 'same_pk'
  readonly target: ActorLinkCell
  readonly actor: ActorLinkCell
  readonly path?: readonly ActorLinkCell[]
}

/** Whether any catalog-possible link joins the judged row to the actor; `linked` always names its witness. */
export type ActorLinkVerdict =
  | { readonly kind: 'clear' }
  | { readonly kind: 'linked'; readonly witness: ActorLinkWitness }

/**
 * The bracket's ownership frame across its reads: `stable`, `moved` (two reads disagree) or `unread` (a read never
 * walked the grant frontier: a capture defect, which says nothing about the app's state).
 */
export type FrameVerdict =
  | { readonly kind: 'stable' }
  | { readonly kind: 'moved'; readonly detail?: string }
  | { readonly kind: 'unread' }

/** Every closed reject the stage emits (registered in `verify/leads/reject-codes/db-row-diff.ts`). */
export type DbRowDiffRejectCode =
  | 'db_row_diff_snapshot_truncated'
  | 'db_row_diff_snapshot_unsigned'
  | 'db_row_diff_snapshot_digest_mismatch'
  | 'db_row_diff_snapshot_ambiguous'
  | 'db_row_diff_scope_mismatch'
  | 'db_row_diff_arm_reused'
  | 'db_row_diff_order_violation'
  | 'db_row_diff_origin_not_quiesced'
  | 'db_row_diff_window_intruded'
  | 'db_row_diff_probe_is_read'
  | 'db_row_diff_probe_not_served'
  | 'db_row_diff_probe_actor_unattested'
  | 'db_row_diff_target_unobserved'
  | 'db_row_diff_target_ambiguous'
  | 'db_row_diff_target_not_preexisting'
  | 'db_row_diff_row_owner_unattested'
  | 'db_row_diff_actor_linked'
  | 'db_row_diff_row_owned_by_actor'
  | 'db_row_diff_control_not_denied'
  | 'db_row_diff_victim_wire_write'
  | 'db_row_diff_actor_prior_write'
  | 'db_row_diff_foreign_prior_write'
  | 'db_row_diff_control_mutated_victim'
  | 'db_row_diff_ambient_drift'
  | 'db_row_diff_readback_unstable'
  | 'db_row_diff_no_creditable_change'
  | 'db_row_diff_unattributed_change'
  | 'db_row_diff_calibration_unsound'
  | 'db_row_diff_actor_principal_value'
  | 'db_row_diff_snapshot_phase_mismatch'
  | 'db_row_diff_ownership_digest_mismatch'
  | 'db_row_diff_party_identity_unresolved'
  | 'db_row_diff_grant_frontier_moved'
  | 'db_row_diff_grant_frontier_unread'
  | 'db_row_diff_canary_unlocated'
  | 'db_row_diff_read_not_revealed'
  | 'db_row_diff_probe_echoes_canary'
  | 'db_row_diff_anon_not_denied'
  | 'db_row_diff_public_or_shared'
  | 'db_row_diff_small_int_slot_unbound'
  | 'db_row_diff_counter_not_idempotent'
  | 'db_row_diff_target_not_fresh'
  | 'db_row_diff_concurrent_row'

/**
 * Which credit path confirmed the victim row's change, or (read bracket) the canary-located row the probe disclosed
 * (`entropyBits`: the planted canary's uniform random bits).
 */
export type DbRowDiffCredit =
  | { readonly kind: 'delete' }
  | { readonly kind: 'typed_intent'; readonly column: string }
  | {
      readonly kind: 'peer_command_transition'
      /** The state columns whose transition the peer's repeat proved no counter tick (`>= 1`). */
      readonly columns: readonly string[]
      readonly boundary: DbRowWriteBoundary
    }
  | {
      readonly kind: 'read_disclosure'
      readonly table: string
      readonly pk: string
      readonly entropyBits: number
    }

/**
 * KU-1: the object boundary a `peer_command_transition` credit discharged on. `canonical_op_denied`: a third-tenant peer
 * was cleanly refused the probe's own command on the judged row and served it on its own row (`candidateDischarges`).
 */
export type DbRowWriteBoundary = {
  readonly kind: 'canonical_op_denied'
  readonly ctrlExchangeId: string
  readonly peerOwnExchangeId: string
  readonly peerOwnRepeatExchangeId: string
}

/** A discharging peer control: its denied replay, its served own-row run of the probe's request and that row's key. */
export interface PeerDischarge {
  readonly ctrl: CustodyArm
  readonly peerOwn: CustodyArm
  readonly peerOwnPk: string
}

/**
 * The stage's sealed inputs: every arm is minted by ONE projection `p` (the sealer resolves the bracket's cited ids),
 * `round` is the round's own ledger (the bracket's host counter) and `run` the whole sealed run (prior rounds too).
 */
export interface DbRowDiffStageInput {
  readonly p: FactEvidenceProjection
  readonly bracket: DbRowDiffBracket
  readonly probe: CustodyArm
  readonly controls: readonly CustodyArm[]
  readonly round: readonly CustodyArm[]
  readonly run: readonly CustodyArm[]
  /** Host persona custody of the owner against the actor (only `cross_tenant` credits). */
  readonly victimTenancy: PersonaTenancy
  /** The host snapshot signing key (`null`: a replay outside host custody checks signature shape only). */
  readonly signingKey: string | null
}

export type DbRowDiffStageOutcome =
  | { readonly confirmed: true; readonly credit: DbRowDiffCredit }
  | { readonly confirmed: false; readonly reasonCode: DbRowDiffRejectCode }
  | DbRowActorLinkedReject

/** The one reject a stage emits with its evidence: the cells that link the judged row to the actor. */
export interface DbRowActorLinkedReject {
  readonly confirmed: false
  readonly reasonCode: 'db_row_diff_actor_linked'
  readonly actorLink: ActorLinkWitness
}

/**
 * KU-3: the host's DB row-insert bracket around one credential-free create (`db-row-insert-stage.ts`). Seven host-signed
 * whole-scope reads of one epoch and catalog on the round's counter:
 * `sWarm0 ≺ anonSafeGet ≺ sWarm1 ≺ s0PreControl ≺ authControl ≺ s1PostControl ≺ negControl ≺ s2PostNeg ≺ probe ≺
 * s3PostProbe ≺ s4Persist`. The anonymous safe read and the refused anonymous write calibrate which tables move on
 * any request (sessions, audit, counters); the authenticated create and the anonymous probe must each insert one row
 * of a table neither calibration touched. `authControl` and the probe are the causal request's own cited arms.
 */
export interface DbRowInsertBracket {
  readonly kind: 'db_row_insert'
  readonly sWarm0: HostDbRowSnapshotFact
  readonly sWarm1: HostDbRowSnapshotFact
  readonly s0PreControl: HostDbRowSnapshotFact
  readonly s1PostControl: HostDbRowSnapshotFact
  readonly s2PostNeg: HostDbRowSnapshotFact
  readonly s3PostProbe: HostDbRowSnapshotFact
  readonly s4Persist: HostDbRowSnapshotFact
  /** The credential-free safe `GET` between `sWarm0` and `sWarm1` (the read-noise calibration). */
  readonly anonSafeGetExchangeId: string
  /** The credential-free refused write between `s1PostControl` and `s2PostNeg` (the refusal-noise calibration). */
  readonly negControlExchangeId: string
  /** The broker's quiescence: its window must cover `[sWarm0.start, s4Persist.end]`. */
  readonly originQuiesce: DbRowDiffOriginQuiesce
}

/** Every closed reject of the row-insert stage. */
export type DbRowInsertRejectCode =
  | 'db_row_insert_snapshot_unsound'
  | 'db_row_insert_origin_not_quiesced'
  | 'db_row_insert_order_violation'
  | 'db_row_insert_window_intruded'
  | 'db_row_insert_arm_unfit'
  | 'db_row_insert_sibling_guard_unproven'
  | 'db_row_insert_noise_table'
  | 'db_row_insert_no_shared_domain_table'
  | 'db_row_insert_not_durable'
  | 'db_row_insert_readback_uncorroborated'
  | 'db_row_insert_readback_public'

/** The insert the stage credited: the domain table and both inserted rows' keys, plus the corroborating column. */
export interface DbRowInsertCredit {
  readonly kind: 'row_insert'
  readonly table: string
  readonly authPk: string
  readonly anonPk: string
  readonly column: string
}

/**
 * The stage's sealed arms (every one minted by ONE projection `p`): the bracket's two calibrations, the authenticated
 * create, the anonymous probe, the owner's readbacks around them (`ownerBefore` before `sWarm0`; `ownerAfter` and
 * `ownerAuthAfter` after `s4Persist`, possibly one exchange), the credential-free and outsider replays of `ownerAfter`
 * (both refused after `s4Persist`), and the same-verb sibling guard: a credential-free refusal and its served
 * wire-authenticated twin.
 */
export interface DbRowInsertArms {
  readonly anonSafeGet: CustodyArm
  readonly authControl: CustodyArm
  readonly negControl: CustodyArm
  readonly probe: CustodyArm
  readonly ownerBefore: CustodyArm
  readonly ownerAfter: CustodyArm
  readonly ownerAuthAfter: CustodyArm
  readonly anonReadback: CustodyArm
  readonly outsiderReadback: CustodyArm
  readonly siblingGuard: CustodyArm
  readonly siblingGuardServed: CustodyArm
}

export interface DbRowInsertStageInput {
  readonly p: FactEvidenceProjection
  readonly bracket: DbRowInsertBracket
  readonly arms: DbRowInsertArms
  /** Every sealed arm of the round (the window-intrusion and publicness scans read the whole ledger). */
  readonly ledger: readonly CustodyArm[]
  /** The host snapshot signing key (`null`: a replay outside host custody checks signature shape only). */
  readonly signingKey: string | null
}

export type DbRowInsertStageOutcome =
  | { readonly confirmed: true; readonly credit: DbRowInsertCredit }
  | { readonly confirmed: false; readonly reasonCode: DbRowInsertRejectCode }
