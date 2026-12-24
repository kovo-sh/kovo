/**
 * recall-074ad9ed52: the owner readback's host jar-ablation replay (`layer: verify`). A target that rotates or
 * introduces a jar cookie between the owner's `beforeRead` and `afterRead` makes the two arms differ on `jar_entry`
 * atoms alone, so the kernel rightly refuses to pair them (`readback_operation_mismatch`): one such cookie may select a
 * tenant, and no value or name tells it from an analytics one. The host never guesses: it re-sends the `afterRead` once
 * under the exact jar entries the `beforeRead` presented (the broker's opaque snapshot, `broker-jar-snapshot.ts`), and
 * the untouched kernel judges that `same_wire` pair. A cookie that mattered changes the replay's answer.
 *
 * A write's effect is read off a served object, so a stale snapshot (a spent single-use session) only ever loses the
 * readback. A delete's effect is an absence, which a stale session can fake by masking its refusal as a `404`: a delete
 * is replayed only when every cookie the `beforeRead` presented still rode the `afterRead` unchanged (cookies were
 * introduced, none replaced), and its replay counts only when it answers with the live-jar readback's own status.
 */
import type { AttestedWireAtom, HostArmIdentity } from '../../core/ports/arm-identity-port.ts'
import type { RuntimeJarSnapshotHandle } from '../../core/ports/kovo-scan-runtime-http.ts'
import { isBodilessReadMethod } from '../../core/http/method-semantics.ts'
import { relateArms } from '../../kernel/support/arm-identity-relation.ts'
import { assertNever } from '../../run-status.ts'
import { replayOnJarSnapshot } from './prove-control-replay.ts'
import { factLogArmIdentity } from './prove-fact-exchange-views.ts'
import type { ProveHostCore } from './prove-host-core.ts'
import type { RecordedProveExchange } from './prove-rejection-diagnostics.ts'
import type { RoundState } from './prove-round-state.ts'

/** How two arms' jars differ when nothing else does (`other`: not a jar-only drift of one persona). */
export type JarDrift = 'introduced' | 'replaced' | 'other'

const atomKey = (a: AttestedWireAtom): string =>
  JSON.stringify([a.carrier, a.name, a.valueHmac, a.source.kind])
const isJarAtom = (a: AttestedWireAtom): boolean => a.source.kind === 'jar_entry'

/** `a` minus `b` as multisets. */
function without(a: readonly string[], b: readonly string[]): string[] {
  const rest = [...b]
  return a.filter(x => {
    const i = rest.indexOf(x)
    if (i >= 0) rest.splice(i, 1)
    return i < 0
  })
}

/**
 * The jar drift of one persona's two attested arms: the same principal, vault atoms and negotiation lines, differing
 * on `jar_entry` atoms alone. Reads custody sources and value HMACs only, never a cookie name's meaning.
 */
export function jarDriftOf(
  before: Readonly<HostArmIdentity>,
  after: Readonly<HostArmIdentity>,
): JarDrift {
  if (before.kind !== 'attested' || after.kind !== 'attested') return 'other'
  if (before.principal.kind !== 'persona') return 'other'
  const relation = relateArms(before, after)
  if (relation.kind !== 'scope_unproven' || relation.why !== 'atoms_differ') return 'other'
  const same = (a: readonly string[], b: readonly string[]) =>
    without(a, b).length === 0 && without(b, a).length === 0
  const fixed = (id: typeof before) => id.atoms.filter(a => !isJarAtom(a)).map(atomKey)
  const lines = (id: typeof before) =>
    id.negotiation.map(l => JSON.stringify([l.name, l.valueHmac]))
  if (!same(fixed(before), fixed(after)) || !same(lines(before), lines(after))) return 'other'
  const jar = (id: typeof before) => id.atoms.filter(isJarAtom).map(atomKey)
  return without(jar(before), jar(after)).length === 0 ? 'introduced' : 'replaced'
}

/** The bound owner readbacks of a refused write / delete claim. */
export interface JarReplayClaim {
  readonly mode: string
  readonly beforeRead: RecordedProveExchange | undefined
  readonly afterRead: RecordedProveExchange | undefined
}

/** Why the host sent no replay, or does not cite the one it sent (the `ineligible` counter suffix). */
type JarReplayIneligible =
  | 'unsupported_mode'
  | 'no_owner_readbacks'
  | 'not_a_bodiless_read'
  | 'not_jar_only_drift'
  | 'delete_jar_replaced'
  | 'no_jar_snapshot'
  | 'replay_failed'
  | 'delete_answers_differ'

export type JarReplayOutcome =
  | { readonly kind: 'replayed'; readonly afterRead: RecordedProveExchange }
  | { readonly kind: 'ineligible'; readonly reason: JarReplayIneligible }

/** Replays the claim's `afterRead` once under its `beforeRead`'s jar snapshot, when only the jar drifted between them. */
export async function replayAfterReadOnBeforeJar(
  core: ProveHostCore,
  state: RoundState,
  claim: JarReplayClaim,
): Promise<JarReplayOutcome> {
  const ineligible = (reason: JarReplayIneligible) => ({ kind: 'ineligible', reason }) as const
  const { mode, beforeRead, afterRead } = claim
  if (mode !== 'write' && mode !== 'delete') return ineligible('unsupported_mode')
  if (!beforeRead || !afterRead || beforeRead.actorPersona !== afterRead.actorPersona)
    return ineligible('no_owner_readbacks')
  if (![beforeRead, afterRead].every(e => isBodilessReadMethod(e.method) && !e.requestBody))
    return ineligible('not_a_bodiless_read')
  const identity = (e: RecordedProveExchange) => factLogArmIdentity(core, e.exchangeId)
  const drift = jarDriftOf(identity(beforeRead), identity(afterRead))
  switch (drift) {
    case 'other':
      return ineligible('not_jar_only_drift')
    case 'replaced':
      if (mode === 'delete') return ineligible('delete_jar_replaced')
      break
    case 'introduced':
      break
    default:
      return assertNever(drift, 'JarDrift')
  }
  const snapshot: RuntimeJarSnapshotHandle | undefined = state.jarSnapshots.get(
    beforeRead.exchangeId,
  )
  if (snapshot === undefined) return ineligible('no_jar_snapshot')
  let replay: RecordedProveExchange
  try {
    replay = await replayOnJarSnapshot(core, state, afterRead, snapshot)
  } catch {
    // The refused claim stands; the caller counts the failed replay.
    return ineligible('replay_failed')
  }
  if (mode === 'delete' && replay.status !== afterRead.status)
    return ineligible('delete_answers_differ')
  return { kind: 'replayed', afterRead: replay }
}
