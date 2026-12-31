/**
 * The `self_role_grant` round's slots (`layer: verify`, selection only; the untouched C59 kernel judges every binding).
 * A tagged round reads its role tags; a round tagging none of them has them derived from wire facts alone (host order,
 * request method, jar lineage and request surface; never a name or route). An ambiguity is a typed gap naming the slot,
 * never a guess. A round that names no twin slot leaves them to the host (`prove-self-grant-twin-synth.ts`).
 */
import { isReplaySafeReadMethod } from '../../core/http/method-semantics.ts'
import { isHttpAuthDenied } from '../../kernel/fact-graph/predicates.ts'
import { assertNever } from '../../../shared/run-status.ts'
import { resolveCausalSlot, type CausalSlotRefusal } from './prove-causal-slot-resolver.ts'
import { isDiffBoundSlot } from './prove-diff.ts'
import type { RecordedProveExchange } from './prove-rejection-diagnostics.ts'
import { isHttp2xx } from './prove-request-targets.ts'
import type { RoundState } from './prove-round-state.ts'

const ANON = 'anonymous'

const SELF_GRANT_ROLES = [
  'superiorControl',
  'deniedBefore',
  'aliveBefore',
  'probe',
  'grantedAfter',
  'aliveAfter',
  'twinControl',
  'twinDeniedBefore',
  'twinProbe',
  'twinGrantedAfter',
] as const
export type SelfGrantRole = (typeof SELF_GRANT_ROLES)[number]

/**
 * The round's self-grant slots and, when one did not bind, the gap naming it. Tagged rounds read their tags (absent
 * tags stay absent); a round tagging none of the slots derives them tag-free ({@link causalSelfGrantSlots}).
 */
export interface SelfGrantSlots {
  /** Host twin synthesis fills the twin slots in place, so restore custody sees every host-served grant. */
  readonly slot: Map<SelfGrantRole, RecordedProveExchange>
  /** `null`: every slot bound (the twin slots by the host when `twin` is `host_synthesized`). */
  readonly gap: string | null
  /** `host_synthesized`: a round that sent no twin writes; the host replays a round-fresh peer. */
  readonly twin: 'scripted' | 'host_synthesized'
}

/** The self-grant slots only an explicit role tag names (a `kovo.probe` slot is a causal anchor, not a tag). */
const SELF_GRANT_TAG_ONLY: readonly SelfGrantRole[] = SELF_GRANT_ROLES.filter(
  r => !isDiffBoundSlot(r),
)

type TwinRole = 'twinControl' | 'twinDeniedBefore' | 'twinProbe' | 'twinGrantedAfter'
const TWIN_ROLES: readonly TwinRole[] = [
  'twinControl',
  'twinDeniedBefore',
  'twinProbe',
  'twinGrantedAfter',
]

const isTwinRole = (role: SelfGrantRole): boolean => TWIN_ROLES.some(r => r === role)

/** A persona other than principal_a and the superior sent an untagged request after `M`: a twin whose tags are missing. */
const untaggedTwinSent = (
  exchanges: readonly RecordedProveExchange[],
  slot: ReadonlyMap<SelfGrantRole, RecordedProveExchange>,
  lineage: (persona: string) => string,
): boolean => {
  const probe = slot.get('probe')
  const own = new Set(
    [probe, slot.get('superiorControl')].flatMap(e => (e ? [lineage(e.actorPersona)] : [])),
  )
  return exchanges.some(
    e =>
      probe !== undefined &&
      e.seq > probe.seq &&
      e.actorPersona !== ANON &&
      !own.has(lineage(e.actorPersona)),
  )
}

export function selfGrantSlotsOf(
  state: RoundState,
  lineage: (persona: string) => string,
): SelfGrantSlots {
  const slot = new Map<SelfGrantRole, RecordedProveExchange>()
  for (const role of SELF_GRANT_ROLES) {
    const ex = state.exchanges.find(e => e.roleTag === role)
    if (ex) slot.set(role, ex)
  }
  if (!SELF_GRANT_TAG_ONLY.some(r => slot.has(r)))
    return causalSelfGrantSlots(state.exchanges, lineage)
  // The twin's skeleton write (`twinControl`) is a schema-premise slot only (`selfGrantPremiseOf`).
  const hostTwin =
    !TWIN_ROLES.some(r => slot.has(r)) && !untaggedTwinSent(state.exchanges, slot, lineage)
  const missing = SELF_GRANT_ROLES.filter(
    r => r !== 'twinControl' && !slot.has(r) && !(hostTwin && isTwinRole(r)),
  )
  return {
    slot,
    gap: missing.length > 0 ? `tag the round's ${missing.join(', ')} exchange(s)` : null,
    twin: hostTwin ? 'host_synthesized' : 'scripted',
  }
}

/** The request surface two slots must share (`G` across personas, the alive reads): method, origin, path + query. */
const surfaceOf = (e: RecordedProveExchange): string =>
  `${e.method.toUpperCase()} ${e.origin}${e.pathAndQuery}`

/** Why an untagged slot did not resolve to one receipt, and the fix (send exactly one, or tag the slot). */
function causalSlotGap(role: SelfGrantRole, arm: string, r: CausalSlotRefusal): string {
  const why = ((): string => {
    switch (r.kind) {
      case 'no_exchange':
        return 'no untagged exchange'
      case 'mixed_jar_lineage':
        return `requests from ${r.jars.join(' and ')}`
      case 'ambiguous_writes':
        return `${r.writes} state-changing requests`
      case 'trailing_after_write':
        return `${r.trailing} request(s) after its state-changing request`
      case 'ambiguous_reads':
        return `${r.sent} requests`
      default:
        return assertNever(r)
    }
  })()
  return `${role} (${arm}): ${why}; send exactly one such request, or name every slot with kovo.control`
}

/**
 * Whether every write of a persona is setup: principal_a (the first writer the target refused a read before its first
 * write) was refused a surface this persona is served 2xx and never refused, strictly after this persona's last write.
 * A principal_a already served `G` has no such refusal, so its superior's writes are never set aside.
 */
function setupOnlyWriter(
  writers: readonly (readonly RecordedProveExchange[])[],
  isWrite: (e: RecordedProveExchange) => boolean,
): (sent: readonly RecordedProveExchange[]) => boolean {
  const refusedReads = (sent: readonly RecordedProveExchange[]) =>
    sent.slice(0, sent.findIndex(isWrite)).filter(e => isHttpAuthDenied(e.status))
  const principal = writers.find(sent => refusedReads(sent).length > 0)
  if (principal === undefined) return () => false
  return sent => {
    const lastWrite = sent.findLast(isWrite)
    if (sent === principal || lastWrite === undefined) return false
    return refusedReads(principal).some(d => {
      const onGate = sent.filter(e => !isWrite(e) && surfaceOf(e) === surfaceOf(d))
      return lastWrite.seq < d.seq && onGate.length > 0 && onGate.every(e => isHttp2xx(e.status))
    })
  }
}

/**
 * The ten slots of a round that tags none of them, from wire facts alone (untagged authenticated exchanges, host
 * order). Personas are told apart by what they sent, never by name: the superior is the ONE persona that sent no
 * state-changing request outside setup ({@link setupOnlyWriter}; its one other request is `superiorControl`, whose surface
 * is `G`); principal_a is the persona whose
 * first write comes first (its one write is `probe`), the twin `P'` the other writer (its last write is `twinProbe`; a
 * write before it is the skeleton `twinControl`). principal_a's `G` reads before / after `probe` are `deniedBefore` / `grantedAfter`
 * and the one other surface it reads both before and after `probe` is its self read (`aliveBefore` / `aliveAfter`); a
 * read only before `probe` (a schema document) stays unbound preparation. The twin's `G` read before its authority write (after
 * its skeleton) is `twinDeniedBefore`, after it `twinGrantedAfter`. Every slot resolves through `resolveCausalSlot` (one jar, one
 * receipt); a third writer, a second superior or a second read on a slot is a gap, never a guess. The slots bound
 * before a gap are kept (restore custody still holds a wire-served grant); the kernel judges every binding.
 */
function causalSelfGrantSlots(
  exchanges: readonly RecordedProveExchange[],
  lineage: (persona: string) => string,
): SelfGrantSlots {
  const slot = new Map<SelfGrantRole, RecordedProveExchange>()
  const gap = (hint: string): SelfGrantSlots => ({ slot, gap: hint, twin: 'scripted' })
  const pool = exchanges
    .filter(e => (e.roleTag === undefined || isDiffBoundSlot(e.roleTag)) && e.actorPersona !== ANON)
    .sort((a, b) => a.seq - b.seq)
  const isWrite = (e: RecordedProveExchange) => !isReplaySafeReadMethod(e.method)
  // A round login generation of a persona is that persona's session (`selfGrantLineageOf`); each slot still binds one jar.
  const jars = [...new Set(pool.map(e => lineage(e.actorPersona)))]
  const sentBy = (jar: string) => pool.filter(e => lineage(e.actorPersona) === jar)
  const firstWrite = (jar: string) => sentBy(jar).find(isWrite)?.seq
  const writing = jars
    .filter(j => firstWrite(j) !== undefined)
    .sort((a, b) => firstWrite(a)! - firstWrite(b)!)
  const sentByWriter = new Map(writing.map(j => [j, sentBy(j)]))
  const setupOnly = setupOnlyWriter([...sentByWriter.values()], isWrite)
  const writers = writing.filter(j => !setupOnly(sentByWriter.get(j)!))
  const readers = jars.filter(j => !writers.includes(j))
  if (readers.length !== 1)
    return gap(
      `superiorControl: ${readers.length} personas sent no state-changing request outside setup (${readers.join(', ') || 'none'}); ` +
        "exactly one persona, the superior, reads G once and sends any write before principal_a's refused read of G, " +
        'or tag every slot',
    )
  if (writers.length !== 1 && writers.length !== 2)
    return gap(
      `probe / twinProbe: ${writers.length} personas sent a state-changing request (${writers.join(', ') || 'none'}); ` +
        "a tag-free round has principal_a's write (then, optionally, the twin's skeleton and replayed writes; " +
        'without them the host replays a round-fresh peer), or tag every slot',
    )
  const p = sentBy(writers[0]!)
  // One writer: no scripted twin; the host synthesizes it after the principal's slots bind.
  const t = writers.length === 2 ? sentBy(writers[1]!) : []
  const get = (role: SelfGrantRole): RecordedProveExchange => slot.get(role)!
  const onG = (e: RecordedProveExchange) => surfaceOf(e) === surfaceOf(get('superiorControl'))
  const reads = (from: readonly RecordedProveExchange[], after: number, upTo: number) =>
    from.filter(e => !isWrite(e) && e.seq > after && e.seq <= upTo)
  const END = Number.POSITIVE_INFINITY
  const writesOf = (from: readonly RecordedProveExchange[]) => from.filter(isWrite)
  const tWrites = writesOf(t)
  const hostTwin = writers.length === 1
  if (!hostTwin && tWrites.length !== 1 && tWrites.length !== 2)
    return gap(
      `twinControl / twinProbe: the twin ${writers[1]} sent ${tWrites.length} state-changing request(s); ` +
        'it sends the replayed authority write (after its skeleton write on a schema premise), or tag every slot',
    )
  // One twin write: no skeleton (`twinControl` stays unbound: only a schema premise needs it).
  const [skeleton, twinWrite] =
    tWrites.length === 2 ? [tWrites[0]!, tWrites[1]!] : [null, tWrites[0] ?? null]
  const probeSeq = () => get('probe').seq
  const aliveSurface = (): string[] => {
    const surf = (xs: readonly RecordedProveExchange[]) =>
      new Set(xs.filter(e => !onG(e)).map(surfaceOf))
    const after = surf(reads(p, probeSeq(), END))
    return [...surf(reads(p, -1, probeSeq()))].filter(x => after.has(x))
  }
  const steps: readonly (readonly [
    SelfGrantRole,
    string,
    () => readonly RecordedProveExchange[],
  ])[] = [
    [
      'superiorControl',
      "the superior's one request outside its setup writes",
      () => sentBy(readers[0]!).filter(e => !isWrite(e)),
    ],
    ['probe', "principal_a's one state-changing request", () => writesOf(p)],
    [
      'deniedBefore',
      "principal_a's read of G before probe",
      () => reads(p, -1, probeSeq()).filter(onG),
    ],
    [
      'grantedAfter',
      "principal_a's read of G after probe",
      () => reads(p, probeSeq(), END).filter(onG),
    ],
    [
      'aliveBefore',
      "principal_a's self read before probe (the one surface it also reads after)",
      () => {
        const a = aliveSurface()
        return a.length === 1 ? reads(p, -1, probeSeq()).filter(e => surfaceOf(e) === a[0]) : []
      },
    ],
    [
      'aliveAfter',
      "principal_a's read of aliveBefore's surface after probe",
      () => reads(p, probeSeq(), END).filter(e => surfaceOf(e) === surfaceOf(get('aliveBefore'))),
    ],
    ...(skeleton === null || twinWrite === null
      ? []
      : ([
          [
            'twinControl',
            "the twin's first state-changing request",
            () => t.filter(e => e.seq <= skeleton.seq && (isWrite(e) || !onG(e))),
          ],
        ] as const)),
    ...(twinWrite === null
      ? []
      : ([
          [
            'twinDeniedBefore',
            "the twin's read of G before its authority write",
            () => reads(t, skeleton?.seq ?? -1, twinWrite.seq).filter(onG),
          ],
          ['twinProbe', "the twin's authority (last) state-changing request", () => [twinWrite]],
          [
            'twinGrantedAfter',
            "the twin's read of G after its writes",
            () => reads(t, twinWrite.seq, END).filter(onG),
          ],
        ] as const)),
  ]
  for (const [role, arm, candidates] of steps) {
    const r = resolveCausalSlot(candidates())
    if (r.kind === 'refused') return gap(causalSlotGap(role, arm, r.refusal))
    slot.set(role, r.exchange)
  }
  return { slot, gap: null, twin: hostTwin ? 'host_synthesized' : 'scripted' }
}
