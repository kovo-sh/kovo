/**
 * A round's DB bracket ledger (`layer: verify`): every keyed lab DB read a prove round takes, by the bracket that took it
 * (the write bracket `prove-db-row-bracket.ts`, the read bracket `prove-db-read-bracket.ts`, the owner-create spans
 * `prove-db-create-bracket.ts`). One ledger per `RoundState`: a sub-round (`subRoundOf`) opens its own, under its own
 * epoch and signing key, so no read, scope or settlement of one is ever adopted by the other. It dies with its round.
 */
import { randomBytes, randomUUID } from 'node:crypto'
import type { HostDbRowSnapshotFact } from '../../host-db-snapshot-log.ts'
import type { PersonaTenancy } from '../../kernel/causal/neg-control.ts'
import type {
  DbPlantChoice,
  DbRowTarget,
  DbSnapshotOwnershipContext,
} from '../../runtime/lab/db-row-snapshot.ts'
import type { BracketAddress } from './prove-db-bracket-peer.ts'
import type { DbBracketQuiesceCursor, DbPeerReplay, ReadPlane } from './prove-db-bracket-scope.ts'
import type { DbCreateBracket } from './prove-db-create-bracket.ts'
import type { DbRowDiffBracketArgs } from './prove-db-row-bracket.ts'
import type { ReadBracketState, ReplayLocated } from './prove-db-read-bracket.ts'
import type { PageProbeRead } from './prove-page-create-span.ts'

/**
 * DJ-DBDIFF: the four DB row-diff bracket reads of a write probe, in host order (`prove-db-row-bracket.ts`), then KU-1's
 * peer command-transition window: `s4PeerPost` / `s5PeerPersist` after the peer's own-row run, `s6PeerRepeat` after its
 * byte re-send.
 */
export type DbBracketPhase =
  | 's0PreControl'
  | 's1PreProbe'
  | 's2PostProbe'
  | 's3Persist'
  | 's4PeerPost'
  | 's5PeerPersist'
  | 's6PeerRepeat'

/**
 * What one DB row-diff bracket reads: its victim row (and the request slot addressing it), every host-planted row, the
 * discovered seeded peer row when no claimed row gives the peer one, and their owners' sealed anchors.
 */
export interface DbBracketScope extends BracketAddress {
  readonly targets: readonly DbRowTarget[]
  readonly ownership: DbSnapshotOwnershipContext
  /** The lab database every read of the bracket rides: a located or pre-seeded target pins the one it sits in. */
  readonly plant: DbPlantChoice
  /** The broker seq cursor opened on the round's lease right before `s0PreControl` (DBOP M2). */
  readonly cursor: DbBracketQuiesceCursor
  /**
   * The hop that opened it: a claimed `probe` hop, or (P27-KU1) an untagged write the script may bind as its probe
   * only after sending it (`kovo.bind({ probe: r })`), which a later claimed probe hop supersedes, and so does a later
   * untagged write once this one landed as a clean `4xx` (`supersededScopeOf`).
   */
  readonly opener: 'claimed_probe' | 'unclaimed_write'
  /** How many brackets of the round this one superseded: its controls' demands are its own (`controlDemandKeyOf`). */
  readonly generation: number
}

/** An armed write bracket's members and its owner's tenancy against the probe's actor. */
export interface ArmedDbWrite {
  readonly bracket: DbRowDiffBracketArgs
  readonly victimTenancy: PersonaTenancy
}

/** DB-BINDING S2: the round's owner-create DB spans, one per `victimCanary` whose create opened one. */
export interface CreateSpanLedger {
  /** Each span's stage, by its canary's mint handle (a handle with no entry opened none). */
  readonly spans: Map<string, DbCreateBracket>
  /** The `sPreProbe` reads of page hops not committed yet (`prove-page-create-span.ts`). */
  readonly pageProbes: Set<PageProbeRead>
}

/**
 * The ledger: per-round HMAC key and epoch, the write bracket's scope (`null`: none opened), its signed reads (each
 * beside the live plane it was read under) and its peer replay, the read bracket with a pending G5b replay's own locate,
 * and the owner-create spans.
 */
export interface DbBracketLedger {
  readonly epochId: string
  readonly signingKey: string
  scope: DbBracketScope | null
  readonly snapshots: {
    readonly phase: DbBracketPhase
    readonly fact: HostDbRowSnapshotFact
    readonly plane: ReadPlane
  }[]
  /** What the write bracket was armed with, for the AuthZ cores' reading of the same round (`null`: not armed). */
  armed: ArmedDbWrite | null
  /** The write bracket's third-tenant peer replay and the dispatch it rode (`null`: none armed). */
  peerReplay: DbPeerReplay | null
  /** The round's read bracket (`null`: none opened). */
  read: ReadBracketState | null
  /** A G5b replay's own locate, consumed by the pre-window its dispatch opens (`null`: no replay in flight). */
  replayLocated: ReplayLocated | null
  readonly creates: CreateSpanLedger
}

/** A fresh, empty ledger under its own epoch and signing key (every round, and every sub-round). */
export const newDbBracketLedger = (): DbBracketLedger => ({
  epochId: randomUUID(),
  signingKey: randomBytes(32).toString('hex'),
  scope: null,
  snapshots: [],
  armed: null,
  peerReplay: null,
  read: null,
  replayLocated: null,
  creates: { spans: new Map(), pageProbes: new Set() },
})
