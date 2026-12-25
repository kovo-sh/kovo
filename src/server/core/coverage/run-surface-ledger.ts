/**
 * One run's surface as raw facts: which operations something named, which the wire answered, and where mounts were seen.
 * Every spelling of an operation joins on its `ScopedOperationKey`. Re-observing a fact changes nothing, and a malformed
 * observation is refused and counted, never guessed.
 */
import { toCanonicalOrigin } from '../ports/floor-and-load.ts'
import {
  operationIdentityOf,
  type OperationIdentity,
  type ScopedOperationKey,
} from './operation-identity.ts'
import type {
  MountObservation,
  MountRecordResult,
  ObservedMountFact,
  RunSurfaceSnapshot,
  SurfaceAnswer,
  SurfaceDiscovery,
  SurfaceDiscoverySource,
  SurfaceExchange,
  SurfaceRecordResult,
  SurfaceRejection,
} from './surface-ledger-types.ts'

interface OperationEntry {
  readonly identity: OperationIdentity
  readonly sources: Set<SurfaceDiscoverySource>
  /** First answer per `(persona, status)`. */
  readonly answers: Map<string, SurfaceAnswer>
}

export class RunSurfaceLedger {
  private readonly operations = new Map<ScopedOperationKey, OperationEntry>()
  private readonly mounts = new Map<string, ObservedMountFact>()
  private readonly rejected: Record<SurfaceRejection, number> = {
    invalid_origin: 0,
    invalid_operation: 0,
    invalid_mount_path: 0,
    unbound_exchange: 0,
  }

  recordDiscovery(discovery: SurfaceDiscovery): SurfaceRecordResult {
    const result = operationIdentityOf(discovery)
    if (result.kind === 'rejected') return this.reject(result.reason)
    this.entryOf(result.identity).sources.add(discovery.source)
    return { kind: 'recorded', key: result.identity.key }
  }

  recordExchange(exchange: SurfaceExchange): SurfaceRecordResult {
    const { exchangeId, persona, status } = exchange
    if (exchangeId.trim() === '') return this.reject('unbound_exchange')
    const result = operationIdentityOf(exchange)
    if (result.kind === 'rejected') return this.reject(result.reason)
    const { answers } = this.entryOf(result.identity)
    const slot = JSON.stringify([persona, status])
    if (!answers.has(slot)) answers.set(slot, { exchangeId, persona, status })
    return { kind: 'recorded', key: result.identity.key }
  }

  recordMount({ kind, origin: rawOrigin, path: rawPath }: MountObservation): MountRecordResult {
    const origin = toCanonicalOrigin(rawOrigin)
    if (origin === null) return this.reject('invalid_origin')
    // `//host` and `/\host` resolve to another origin.
    const url =
      rawPath.startsWith('/') && URL.canParse(rawPath, origin) ? new URL(rawPath, origin) : null
    if (url === null || url.origin !== origin) return this.reject('invalid_mount_path')
    const fact: ObservedMountFact = { kind, origin, path: url.pathname }
    this.mounts.set(JSON.stringify([kind, origin, fact.path]), fact)
    return { kind: 'recorded', fact }
  }

  /** Everything recorded so far, detached from later recording. */
  snapshot(): RunSurfaceSnapshot {
    return {
      operations: [...this.operations.values()].map(({ identity, sources, answers }) => ({
        identity,
        sources: [...sources],
        answers: [...answers.values()],
      })),
      mounts: [...this.mounts.values()],
      rejected: { ...this.rejected },
    }
  }

  private entryOf(identity: OperationIdentity): OperationEntry {
    const known = this.operations.get(identity.key)
    if (known !== undefined) return known
    const entry: OperationEntry = { identity, sources: new Set(), answers: new Map() }
    this.operations.set(identity.key, entry)
    return entry
  }

  private reject(reason: SurfaceRejection): {
    readonly kind: 'rejected'
    readonly reason: SurfaceRejection
  } {
    this.rejected[reason] += 1
    return { kind: 'rejected', reason }
  }
}
