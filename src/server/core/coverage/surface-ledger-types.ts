/** The raw facts `RunSurfaceLedger` records and the snapshot it returns: never a verdict, a rank or a rewritten key. */
import type { CanonicalOrigin } from '../ports/floor-and-load.ts'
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

/** One answered request, bound to its host fact-log exchange. */
export interface SurfaceExchange extends OperationSpelling {
  readonly exchangeId: string
  /** `null`: sent anonymously. */
  readonly persona: string | null
  readonly status: number
}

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

/** One distinct `(persona, status)` answer and the first exchange that showed it. */
export type SurfaceAnswer = Pick<SurfaceExchange, 'exchangeId' | 'persona' | 'status'>

/** One operation with everything recorded about it, each list in first-seen order. */
export interface SurfaceOperationRecord {
  readonly identity: OperationIdentity
  readonly sources: readonly SurfaceDiscoverySource[]
  readonly answers: readonly SurfaceAnswer[]
}

export type SurfaceRejection =
  | 'invalid_origin'
  | 'invalid_operation'
  | 'invalid_mount_path'
  | 'unbound_exchange'

export type SurfaceRecordResult =
  | { readonly kind: 'recorded'; readonly key: ScopedOperationKey }
  | { readonly kind: 'rejected'; readonly reason: SurfaceRejection }

export type MountRecordResult =
  | { readonly kind: 'recorded'; readonly fact: ObservedMountFact }
  | { readonly kind: 'rejected'; readonly reason: SurfaceRejection }

export interface RunSurfaceSnapshot {
  readonly operations: readonly SurfaceOperationRecord[]
  readonly mounts: readonly ObservedMountFact[]
  /** Observations refused, per reason: an empty ledger with rejections is not an empty surface. */
  readonly rejected: Readonly<Record<SurfaceRejection, number>>
}
