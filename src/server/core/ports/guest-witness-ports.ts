/**
 * Guest witness ports and sealed kernel inputs (`layer: core`, no I/O): what a disposable fork (a KVM clone or a cold
 * container) reports about code that ran inside it, and the evidence the kernel judges from it.
 *
 * A guest returns bounded raw bytes only. The host runs every match and every clock, and the kernel derives every guard
 * from sealed evidence: no member here is a verdict, a match flag or a guest timestamp.
 */
import type { HostOrderStamp, OrderEpochId } from './kernel-host-ports.ts'

declare const HOST_MONOTONIC_NS: unique symbol
declare const OUT_OF_SCOPE_SQL_TABLE: unique symbol
declare const HOST_FENCE_INTERVAL: unique symbol

/** Canonical decimal nanoseconds on the host order clock. Only {@link hostMonotonicNsOf} mints one. */
export type HostMonotonicNs = string & { readonly [HOST_MONOTONIC_NS]: true }
/** A host-drawn `kovo_sqc_<16hex>` table outside the app's schema. Only {@link outOfScopeSqlTableOf} mints one. */
export type OutOfScopeSqlTable = string & { readonly [OUT_OF_SCOPE_SQL_TABLE]: true }

/** `null` unless `raw` is a canonical decimal (no sign, leading zero, exponent or fraction). */
export const hostMonotonicNsOf = (raw: string): HostMonotonicNs | null =>
  // @syntactic-regex: lexer canonical decimal of `HostOrderStamp.monotonicNs`
  /^(?:0|[1-9][0-9]*)$/.test(raw) ? (raw as HostMonotonicNs) : null

/** `null` unless `name` is exactly `kovo_sqc_` and 16 lowercase hex digits (never schema-qualified or quoted). */
export const outOfScopeSqlTableOf = (name: string): OutOfScopeSqlTable | null =>
  // @syntactic-regex: canary host-minted table name `kovo_sqc_<16hex>`
  /^kovo_sqc_[0-9a-f]{16}$/.test(name) ? (name as OutOfScopeSqlTable) : null

/**
 * Two host-clocked reads around one send: `preFenceOpen <= preFenceClose <= sent <= postFenceOpen <= postFenceClose`,
 * all in one order epoch. Only {@link hostFenceIntervalOf} mints one; the kernel still compares it to its own draw.
 */
export interface HostFenceInterval {
  readonly orderEpochId: OrderEpochId
  readonly preFenceOpenNs: HostMonotonicNs
  readonly preFenceCloseNs: HostMonotonicNs
  readonly postFenceOpenNs: HostMonotonicNs
  readonly postFenceCloseNs: HostMonotonicNs
  readonly [HOST_FENCE_INTERVAL]: true
}

export type HostFenceOutcome =
  | { readonly kind: 'fenced'; readonly interval: HostFenceInterval }
  | {
      readonly kind: 'refused'
      readonly reason: 'malformed_stamp' | 'epoch_mismatch' | 'out_of_order'
    }

/** The fence around the send stamped `sent`, or why these stamps do not bracket it. */
export function hostFenceIntervalOf(stamps: {
  readonly preFenceOpen: HostOrderStamp
  readonly preFenceClose: HostOrderStamp
  readonly sent: HostOrderStamp
  readonly postFenceOpen: HostOrderStamp
  readonly postFenceClose: HostOrderStamp
}): HostFenceOutcome {
  const { preFenceOpen, preFenceClose, sent, postFenceOpen, postFenceClose } = stamps
  const { orderEpochId } = sent
  const ordered = [preFenceOpen, preFenceClose, sent, postFenceOpen, postFenceClose]
  if (ordered.some(s => s.orderEpochId !== orderEpochId))
    return { kind: 'refused', reason: 'epoch_mismatch' }
  const [preOpenNs, preCloseNs, sentNs, postOpenNs, postCloseNs] = ordered.map(s =>
    hostMonotonicNsOf(s.monotonicNs),
  )
  if (!preOpenNs || !preCloseNs || !sentNs || !postOpenNs || !postCloseNs)
    return { kind: 'refused', reason: 'malformed_stamp' }
  const at = [preOpenNs, preCloseNs, sentNs, postOpenNs, postCloseNs].map(BigInt)
  if (at.some((ns, i) => i > 0 && ns < at[i - 1]!))
    return { kind: 'refused', reason: 'out_of_order' }
  const interval = Object.freeze({
    orderEpochId,
    preFenceOpenNs: preOpenNs,
    preFenceCloseNs: preCloseNs,
    postFenceOpenNs: postOpenNs,
    postFenceCloseNs: postCloseNs,
  }) as HostFenceInterval
  return { kind: 'fenced', interval }
}

/** Everything a fence read, or the first reason it is incomplete. A truncated capture carries no bytes to credit. */
export type RawWitnessCapture =
  | {
      readonly kind: 'complete'
      readonly dropEntries: readonly { readonly name: string; readonly bytesUtf8: string }[]
      readonly loopbackRequests: readonly { readonly target: string; readonly bodyUtf8: string }[]
    }
  | {
      readonly kind: 'truncated'
      readonly reason: 'entry_ceiling' | 'oversized' | 'non_regular' | 'non_utf8' | 'fence_failed'
    }

/** `prior` and the next fence's capture as one. Truncation is permanent: no later capture clears it or its first reason. */
export function appendWitnessCapture(
  prior: RawWitnessCapture,
  next: RawWitnessCapture,
): RawWitnessCapture {
  if (prior.kind === 'truncated') return prior
  if (next.kind === 'truncated') return next
  return {
    kind: 'complete',
    dropEntries: [...prior.dropEntries, ...next.dropEntries],
    loopbackRequests: [...prior.loopbackRequests, ...next.loopbackRequests],
  }
}

/** The witness operations the host sends a VM guest agent. */
export type VmGuestWitnessOp =
  | {
      readonly op: 'witness_arm'
      readonly subDir: string
      readonly netnsPids: readonly number[]
    }
  | {
      readonly op: 'witness_fence'
      readonly subDir: string
      readonly sinceSeq: number
      readonly maxFileBytes: number
    }
  | {
      readonly op: 'sentinel_plant'
      readonly name: string
      readonly secretName: string
      readonly secretHex: string
    }

interface BoundForkWitness {
  readonly kind: 'bound'
  readonly arm: (subDir: string, signal: AbortSignal) => Promise<void>
  /** What arrived after `sinceSeq`: raw bytes and request targets, never a match result. */
  readonly fence: (
    subDir: string,
    sinceSeq: number,
    signal: AbortSignal,
  ) => Promise<{ readonly nextSeq: number; readonly capture: RawWitnessCapture }>
}

/** One witness surface for KVM clones (Round 1) and cold container forks (Round 2). */
export type ForkWitnessPort =
  | (BoundForkWitness & {
      readonly backend: 'kvm_guest'
      /** The drop directory and the sink URL as the target's own process reaches them. */
      readonly witnessDir: string
      readonly witnessUrl: string
    })
  /** It names neither yet: nothing hands them to code in a cold fork. */
  | (BoundForkWitness & { readonly backend: 'cold_docker' })
  | { readonly kind: 'unavailable'; readonly reason: 'no_lab' | 'witness_mount_occupied' }

/** A cloned server's statement journal as `S_0` attested it (an app role may not be allowed to ask the server again). */
export type ForkStatementJournalSpec =
  | {
      readonly kind: 'postgres'
      readonly container: string
      readonly dataDirectory: string
      readonly superuserRoles: readonly string[]
    }
  | {
      readonly kind: 'mysql_admin'
      readonly engine: 'mysql' | 'mariadb'
      readonly container: string
      readonly clientBin: string
      readonly login: {
        readonly argv: readonly string[]
        readonly auth:
          | { readonly kind: 'container_local' }
          | { readonly kind: 'password_env'; readonly password: string }
      }
    }
  | {
      readonly kind: 'no_admin_login'
      readonly engine: 'mysql' | 'mariadb'
      readonly container: string
    }

/**
 * What a Postgres `csvlog` can prove. A superuser can turn its own logging off, so under `superuser_positive_only` a
 * logged row counts and a missing row proves nothing. SQL text is never searched for signs of tampering.
 */
export type PgCsvlogTrust = 'non_superuser_complete' | 'superuser_positive_only'

/**
 * The kernel's own evidence types. The kernel imports `core`, never the reverse, so each effect module binds these when
 * it names its input. The bounds are the tags the kernel switches on, so a bare boolean or string never fits.
 */
export interface GuestExecKernelTypes {
  readonly operands: { readonly kind: 'host_minted' | 'model_supplied' }
  readonly canary: { readonly kind: 'host_minted' | 'model_supplied' }
  readonly request: { readonly kind: 'whole' | 'truncated' }
  readonly actorBoundary: { readonly actor: 'anon' | 'low' | 'undeclared' | 'privileged' }
}

/** One exchange and everything the witness held once its drain window closed. */
interface GuestExecArm<K extends GuestExecKernelTypes> {
  readonly exchangeId: string
  readonly sentNs: HostMonotonicNs
  readonly doneNs: HostMonotonicNs
  readonly postCapture: RawWitnessCapture
  readonly request: K['request']
}

/** A literal sent verbatim in the expression's slot: any witness of it means the target only copies its input. */
export interface GuestExecLiteralControl<K extends GuestExecKernelTypes> extends GuestExecArm<K> {
  readonly literal: K['canary']
}

/** The draw's operands resent with the expression's syntax broken; `not_replayed` is stated, never left out. */
export type GuestExecStructuralTwin<K extends GuestExecKernelTypes> =
  | { readonly kind: 'observed'; readonly arm: GuestExecArm<K> }
  | { readonly kind: 'not_replayed' }

/** One operand pair, each in `[2^25, 2^26)`: the product stays below `2^52`, exact in every language's numbers. */
export interface GuestExecNonceDraw<K extends GuestExecKernelTypes> extends GuestExecArm<K> {
  readonly operands: K['operands']
  readonly fence: HostFenceInterval
  readonly preCapture: RawWitnessCapture
  readonly separatorTwin: GuestExecStructuralTwin<K>
  readonly malformedTwin: GuestExecStructuralTwin<K>
}

type FourDraws<T> = readonly [T, T, T, T]

/** Four draws judged in one kernel call; fewer never typecheck. */
export interface GuestExecNonceEffectInput<K extends GuestExecKernelTypes> {
  readonly orderEpochId: OrderEpochId
  readonly inertControl: GuestExecLiteralControl<K>
  /** Integer-shaped like the products, so a sink that only forwards numbers fires on it too. */
  readonly numericControl: GuestExecLiteralControl<K>
  readonly draws: FourDraws<GuestExecNonceDraw<K>>
  /** A privileged actor needs an observed lower-tier denial: the kernel refuses anything else. */
  readonly actorBoundary: K['actorBoundary']
  readonly watchUntilNs: HostMonotonicNs
}

/** As {@link GuestExecKernelTypes}, for the SQL canary effect. */
export interface SqlCanaryKernelTypes {
  readonly operands: GuestExecKernelTypes['operands']
  readonly canary: GuestExecKernelTypes['canary']
  readonly request: { readonly kind: 'decoded' | 'contradicted' | 'truncated' }
  readonly response: { readonly kind: 'whole' | 'truncated' }
  readonly snapshot: { readonly snapshotId: string; readonly hostSignature: string }
  readonly actorBoundary: GuestExecKernelTypes['actorBoundary']
}

/** The canary cell as the host read it: SQL `NULL` and a read that failed are different facts. */
export type SqlCanaryCell =
  | { readonly kind: 'text'; readonly text: string }
  | { readonly kind: 'sql_null' }
  | { readonly kind: 'unread' }

interface SqlCanaryArm<K extends SqlCanaryKernelTypes> {
  readonly exchangeId: string
  readonly request: K['request']
  readonly response: K['response']
}

interface SqlCanaryScope<K extends SqlCanaryKernelTypes> {
  readonly table: OutOfScopeSqlTable
  /** The app's tables before the plant; the kernel checks that `table` is not one of them. */
  readonly s0Tables: readonly string[]
  /** The only admitted breakout: one host-placed quote at `offset` of the slot. */
  readonly framing: {
    readonly kind: 'single_host_quote'
    readonly quote: "'" | '"'
    readonly offset: number
  }
  readonly control: SqlCanaryArm<K>
  readonly actorBoundary: K['actorBoundary']
}

/** A quoted SQL breakout that read the planted secret out of `table`, or wrote four computed products into it. */
export type SqlCanaryBoundaryInput<K extends SqlCanaryKernelTypes> =
  | (SqlCanaryScope<K> & {
      readonly mode: 'sql_canary_read'
      readonly secret: K['canary']
      readonly probe: SqlCanaryArm<K>
      readonly preControlSnapshot: K['snapshot']
      readonly postControlSnapshot: K['snapshot']
      readonly postProbeSnapshot: K['snapshot']
    })
  | (SqlCanaryScope<K> & {
      readonly mode: 'sql_canary_write'
      readonly initialValue: K['canary']
      readonly preControlCanaryCell: SqlCanaryCell
      readonly postControlCanaryCell: SqlCanaryCell
      readonly draws: FourDraws<{
        readonly exchangeId: string
        readonly operands: K['operands']
        readonly request: K['request']
        readonly postCanaryCell: SqlCanaryCell
        readonly snapshotOrder: number
      }>
    })
