/**
 * Broker-custodied pre-response jar snapshots (`layer: boundary`; recall-074ad9ed52). A persona's read on a round jar
 * keeps the exact jar entries that rode it behind an opaque handle; the prove host may hand that handle back once, on
 * the round's `frozen_jar` session, to re-send a later read of the same persona under them. No cookie name or value
 * ever leaves the broker: the handle is an empty frozen object and the entries live here, keyed weakly by it, so they
 * are released with the round that holds the handle.
 */
import { sessionScopeOf } from '../../core/auth/principal-binding.ts'
import { isBodilessReadMethod } from '../../core/http/method-semantics.ts'
import type { RuntimeJarSnapshotHandle } from '../../core/ports/kovo-scan-runtime-http.ts'
import type { NamedSecret } from '../../redact.ts'
import type { JarCookieEntry } from './broker-jar-types.ts'
import type { BrokerHttpRequest } from './broker-types.ts'

/** Whose jar a snapshot is: it is replayed only for the same run, persona, origin and dialed universe. */
interface JarSnapshotOwner {
  readonly runKey: string
  readonly persona: string
  readonly origin: string
  /** The dialed lab fork (`null`: the live target). */
  readonly forkId: string | null
}

interface JarSnapshot {
  readonly owner: JarSnapshotOwner
  readonly entries: readonly JarCookieEntry[]
}

const SNAPSHOTS = new WeakMap<RuntimeJarSnapshotHandle, JarSnapshot>()

/** One hop as the snapshot reads it, at its cookie merge (before it is sent). */
export interface JarSnapshotHop {
  readonly req: Pick<
    BrokerHttpRequest,
    'session' | 'hostCookieSlotSwap' | 'pinnedJarSnapshot' | 'authMutation' | 'forkDial'
  >
  readonly runKey: string
  /** The persona whose credential the hop carries (`null`: none). */
  readonly persona: string | null
  readonly origin: string
  readonly method: string
}

const ownerOf = (hop: JarSnapshotHop, persona: string): JarSnapshotOwner => ({
  ...{ runKey: hop.runKey, persona, origin: hop.origin },
  forkId: hop.req.forkDial?.forkId ?? null,
})

/**
 * Snapshot the jar entries eligible to ride `hop` (`null`: not a persona's plain bodiless read on a session-labelled
 * jar). An empty jar is a snapshot too: the replay then omits every cookie introduced since.
 */
export function captureJarSnapshot(
  hop: JarSnapshotHop,
  eligible: ReadonlyMap<string, readonly JarCookieEntry[]>,
): RuntimeJarSnapshotHandle | null {
  const { req, persona } = hop
  if (persona === null || req.session === undefined || !isBodilessReadMethod(hop.method))
    return null
  if (req.hostCookieSlotSwap || req.pinnedJarSnapshot || req.authMutation) return null
  const handle = Object.freeze({}) as RuntimeJarSnapshotHandle
  const entries = [...eligible.values()].flat().map(e => ({ ...e }))
  SNAPSHOTS.set(handle, { owner: ownerOf(hop, persona), entries })
  return handle
}

/** The jar entries `hop` rides: its session jar's own, a pinned snapshot's, or why the pin cannot ride it. */
export type HopJarEntries =
  | { readonly kind: 'session_jar' }
  | { readonly kind: 'pinned'; readonly entries: readonly JarCookieEntry[] }
  | { readonly kind: 'refused'; readonly why: string }

/** Resolve `hop`'s pinned snapshot; any mismatch refuses the hop (nothing is sent). */
export function pinnedJarEntriesOf(hop: JarSnapshotHop): HopJarEntries {
  const { req, persona } = hop
  if (req.pinnedJarSnapshot === undefined) return { kind: 'session_jar' }
  const refused = (why: string): HopJarEntries => ({ kind: 'refused', why })
  const snapshot = SNAPSHOTS.get(req.pinnedJarSnapshot)
  if (snapshot === undefined) return refused('the snapshot is unknown')
  if (sessionScopeOf(req.session)?.kind !== 'frozen_jar')
    return refused('the hop does not ride a frozen_jar session')
  if (req.hostCookieSlotSwap || req.authMutation) return refused('the hop mutates a credential')
  if (!isBodilessReadMethod(hop.method)) return refused('the hop is not a bodiless read')
  const own = persona === null ? null : ownerOf(hop, persona)
  const { owner } = snapshot
  if (
    own === null ||
    own.runKey !== owner.runKey ||
    own.persona !== owner.persona ||
    own.origin !== owner.origin ||
    own.forkId !== owner.forkId
  )
    return refused('the snapshot belongs to another run, persona, origin or fork')
  return { kind: 'pinned', entries: snapshot.entries }
}

/** The pinned values as exchange secrets: the live jar may have rotated them out of the run's redaction set. */
export const pinnedJarSecrets = (entries: readonly JarCookieEntry[]): NamedSecret[] =>
  entries.flatMap(({ cookie: e }) =>
    e.value.length < MIN_REDACTED_VALUE_CHARS
      ? []
      : [{ placeholder: `[redacted:jar:${e.name}]`, value: e.value }],
  )

/** The jar's own redaction floor (`bindJarSecretSlot`): a shorter value is never registered as a secret. */
const MIN_REDACTED_VALUE_CHARS = 4
