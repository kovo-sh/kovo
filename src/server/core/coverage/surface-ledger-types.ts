/** The raw facts `RunSurfaceLedger` records and the snapshot it returns: never a verdict, a rank or a rewritten key. */
import type { CanonicalOrigin } from '../ports/floor-and-load.ts'
import type { ObligationOutcome } from '../ports/kovo-scan-runtime.ts'
import type {
  OperationIdentity,
  OperationSpelling,
  ScopedOperationKey,
} from './operation-identity.ts'

/** How the run learned of an operation: the repo's spec, a spec served live, a browser frame, or a source reading. */
export type SurfaceDiscoverySource =
  | 'declared_spec'
  | 'served_spec'
  | 'wire_index'
  | 'source_attested'

export interface SurfaceDiscovery extends OperationSpelling {
  readonly source: SurfaceDiscoverySource
}

/** What one answered request showed, bound to its host fact-log exchange. */
export interface SurfaceSighting {
  readonly exchangeId: string
  /** The persona id the host sent it as (the roster's own id for an anonymous send). */
  readonly persona: string
  /** Host-attested: the persona is an `authenticated` roster persona (`false`: anonymous or not on the roster). */
  readonly authenticated: boolean
  readonly status: number
  /** The scrubbed route a `3xx` answer pointed at (`null`: no redirect, or no `Location`). */
  readonly locationTemplate: string | null
  readonly workerId: string
  readonly roundId: string
}

/** One answered request on one operation. */
export interface SurfaceExchange extends OperationSpelling, SurfaceSighting {
  /** The concrete path it proves live (`null`: not a `2xx`, answered by a lab fork, or a host value was scrubbed). */
  readonly liveExemplar: string | null
}

/**
 * Whether a kernel judged a prove round's claim. An `unjudged` round leaves the operation as unproved as it was: the host
 * could not arm or attest it, it failed transiently, or a prerequisite was missing.
 */
export type ProofSettlementState =
  | {
      readonly kind: 'kernel_judged'
      readonly outcome: 'confirmed' | 'enforced_control' | 'not_applicable' | 'kernel_open'
    }
  | {
      readonly kind: 'unjudged'
      readonly gap: 'host_unarmed' | 'transient_error' | 'blocked_missing_prereq'
    }

/** One settled kernel prove round on one operation, as the host classified its verdict. */
export interface SurfaceProve extends OperationSpelling {
  readonly oracle: string
  readonly persona: string
  readonly outcome: ObligationOutcome
  readonly settlement: ProofSettlementState
  readonly reasonCode: string | null
  /** The host receipt; set exactly when `outcome` is `confirmed`. */
  readonly receiptId: string | null
}

/**
 * When a fact was observed: in this session (`live`), in an earlier session of the same run (`resumed`), or by another run
 * whose checkpoint this one started from (`prior_run`: never one of this run's own answers or verdicts).
 */
export type SurfacePhase = 'live' | 'resumed' | 'prior_run'

/**
 * Where a mount path was seen: the base path a served spec declares, the path the root `GET /` redirected to, or an
 * attested auth pathname. Recorded beside the operations; no operation is ever re-keyed under one.
 */
export type ObservedMountKind = 'served_spec' | 'root_redirect' | 'auth_path'

/** One mount sighting as its producer reports it. */
export interface MountObservation {
  readonly kind: ObservedMountKind
  readonly origin: string
  readonly path: string
}

/** One recorded mount sighting; `path` is the observed pathname (query and fragment dropped). */
export interface ObservedMountFact {
  readonly kind: ObservedMountKind
  readonly origin: CanonicalOrigin
  readonly path: string
}

/** One distinct `(persona, status, redirect target)` answer and the first exchange that showed it. */
export interface SurfaceAnswer extends SurfaceSighting {
  readonly phase: SurfacePhase
}

/** One distinct prove verdict and how many rounds ended on it. */
export interface SurfaceProof extends Omit<SurfaceProve, keyof OperationSpelling> {
  readonly phase: SurfacePhase
  readonly attempts: number
}

/** One operation with everything recorded about it, each list in first-seen order. */
export interface SurfaceOperationRecord {
  readonly identity: OperationIdentity
  readonly sources: readonly SurfaceDiscoverySource[]
  readonly answers: readonly SurfaceAnswer[]
  readonly proofs: readonly SurfaceProof[]
  /** The first concrete path this run saw answer `2xx` (`null`: none it may send again). */
  readonly liveExemplar: string | null
}

export type SurfaceRejection =
  | 'invalid_origin'
  | 'invalid_operation'
  | 'invalid_mount_path'
  | 'unbound_exchange'

type SurfaceRefusal = { readonly kind: 'rejected'; readonly reason: SurfaceRejection }

export type SurfaceRecordResult =
  | { readonly kind: 'recorded'; readonly key: ScopedOperationKey }
  | SurfaceRefusal

export type SurfaceExchangeResult =
  | {
      readonly kind: 'recorded'
      readonly key: ScopedOperationKey
      /** No earlier exchange of this run showed this answer on the operation. */
      readonly fresh: boolean
    }
  | SurfaceRefusal

export type MountRecordResult =
  | { readonly kind: 'recorded'; readonly fact: ObservedMountFact }
  | SurfaceRefusal

export interface RunSurfaceSnapshot {
  readonly operations: readonly SurfaceOperationRecord[]
  readonly mounts: readonly ObservedMountFact[]
  /** Distinct operations a spec names, the repo's or a served one (`0`: the run has seen no spec operation). */
  readonly declaredSpecOps: number
  /**
   * Repo-relative files that sit in the directory of a route's handler file and hold no registered route themselves,
   * sorted. Raw directory entries, whatever they contain; this session's registrations only.
   */
  readonly unanchoredSiblingFiles: readonly string[]
  /** Observations refused, per reason: an empty ledger with rejections is not an empty surface. */
  readonly rejected: Readonly<Record<SurfaceRejection, number>>
}
