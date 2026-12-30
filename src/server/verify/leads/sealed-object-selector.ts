/**
 * The query parameter a sealed attempt binds its object through (`/doc?doc_id=7`), so two object-bound actions of one
 * path are two operations. It is read by VALUE alone: the parameter must carry an object id the capsule itself attests,
 * at the position the host sealed it, or one the app issued in the owner's own create. No parameter name is special,
 * and a display parameter (`?sort=name`) carries no such id.
 *
 * Fail closed: no attested id, or one that several parameters carry, names no selector and the attempt keeps the plain
 * operation. Pure over sealed facts.
 */
import {
  objectBoundOperationKey,
  type LeadOperationKey,
} from '../../core/url/lead-operation-key.ts'
import { bindCreatedEntity, type CodecPath } from '../../kernel/causal/entity-binding.ts'
import { parseJsonSafe } from '../../protocol/json-path-helpers.ts'
import type { KernelInputSnapshotV1, KisFact } from '../replay/kernel-input-snapshot.ts'
import { authzCoreOf } from '../replay/kis-authz-core-shape.ts'
import { isRec, isStr, kisQueryPairsOf } from '../replay/kis-capsule-arms.ts'
import { isCodecPath } from '../replay/kis-causal-capsule-upcast.ts'
import { kisPlantedCustodyRowsOf } from '../replay/kis-planted-row-codec.ts'
import { readsAsIssued } from '../policy-corroboration/issued-capability.ts'
import {
  decodedRequestOf,
  requestTextOf,
  responseLeavesOf,
  statusMayHaveLanded,
} from '../policy-corroboration/wire-facts.ts'

/** The id the response of a cited create holds at the sealed `entityPath`. */
function createdIdOf(facts: readonly KisFact[], create: string, entityPath: unknown): string[] {
  if (!isCodecPath(entityPath)) return []
  const f = facts.find(({ exchangeId }) => exchangeId === create)
  const read = f?.responseJson === undefined ? parseJsonSafe(f?.responseBody ?? '') : null
  const root = read === null ? f?.responseJson : read.ok ? read.value : undefined
  const bound = bindCreatedEntity({ kind: 'json', root }, entityPath as CodecPath)
  return bound.ok ? [String(bound.binding.handle.value)] : []
}

/**
 * The ids the app issued in the owner's sealed create (`claims.anchor`): values its answer shows and it never sent. A word
 * or a small number may be a state or a counter as well (`?status=open`, `?page=1`), so neither attests an object.
 */
function anchoredIdsOf({ facts, claims }: KernelInputSnapshotV1): string[] {
  const anchor = facts.find(f => f.exchangeId === claims.anchor)
  if (anchor === undefined || anchor.exchangeId === claims.probe) return []
  if (!statusMayHaveLanded(anchor.status) || decodedRequestOf(anchor).isReadOperation) return []
  const answer = responseLeavesOf(anchor)
  if (answer.kind !== 'json') return []
  const sent = requestTextOf(anchor)
  return [...answer.leaves.values()]
    .map(value => value.toLowerCase())
    .filter(v => !sent.includes(v) && readsAsIssued(v) && [...v].some(ch => ch >= '0' && ch <= '9'))
}

/** Every object id the capsule attests, case-folded: created entities, atoms born in the round, rows under host custody. */
function attestedObjectIdsOf(snapshot: KernelInputSnapshotV1): ReadonlySet<string> {
  const { causal, facts } = snapshot
  const created: string[] = []
  // A causal family cites its create beside its `entityPath`, on the request itself or on the effect it holds.
  const walk = (node: unknown): void => {
    if (Array.isArray(node)) return node.forEach(walk)
    if (!isRec(node)) return
    if (isStr(node.create)) created.push(...createdIdOf(facts, node.create, node.entityPath))
    Object.values(node).forEach(walk)
  }
  if (causal !== undefined) {
    const { ledger: _exchanges, ...request } = causal
    walk(request)
  }
  const core = authzCoreOf(snapshot)
  const born = core?.family === 'authz_effect' ? core.bornInRoundAddressAtoms : []
  const planted = kisPlantedCustodyRowsOf(snapshot).map(row => row.pk)
  const ids = [...created, ...born, ...planted, ...anchoredIdsOf(snapshot)]
  return new Set(ids.map(id => id.toLowerCase()))
}

/** The query parameters a probe sent, and the one its capsule seals an object under. */
export interface ObjectSelection {
  readonly sent: ReadonlySet<string>
  readonly sealed: string | null
}

export function objectSelectionOf(
  snapshot: KernelInputSnapshotV1,
  probe: KisFact,
): ObjectSelection {
  const pairs = kisQueryPairsOf(probe)
  const sent = new Set(pairs.map(([name]) => name))
  if (sent.size === 0) return { sent, sealed: null }
  const attested = attestedObjectIdsOf(snapshot)
  const binding = new Set(
    pairs.flatMap(([name, value]) => (attested.has(value.toLowerCase()) ? [name] : [])),
  )
  const [only = null] = binding
  return { sent, sealed: binding.size === 1 ? only : null }
}

interface SelectedOperation {
  /** Origin and plain operation: the attempts one selector is sealed for. */
  readonly op: string
  readonly operationKey: LeadOperationKey
  readonly selection: ObjectSelection
}

/** What the attempts read so far on one operation have named. */
interface NamedSelectors {
  /** Each sealed selector, and the one its lead key names: `null` where it took over the lead of the plain key. */
  readonly keyed: Map<string, string | null>
  /** Every parameter that an attempt under the plain key sent. */
  readonly sentPlain: Set<string>
}

/** The selector the next attempt's key names, recorded in `named`. */
function nextSelectorOf(
  { keyed, sentPlain }: NamedSelectors,
  { sent, sealed }: ObjectSelection,
): string | null {
  if (sealed !== null) {
    const known = keyed.get(sealed)
    if (known !== undefined) return known
    const isPlainFree = ![...keyed.values()].includes(null)
    const selector = isPlainFree && sentPlain.has(sealed) ? null : sealed
    keyed.set(sealed, selector)
    return selector
  }
  const [only, ...others] = [...keyed].filter(([name]) => sent.has(name))
  if (only !== undefined && others.length === 0) return only[1]
  for (const name of sent) sentPlain.add(name)
  return null
}

/**
 * The lead key of each attempt, in attempt order. A stored lead, its conviction, its acquittal and its triage all hang on
 * that key, so it rests on the attempts BEFORE it alone: what a later one seals never renames it. How much a round sealed
 * splits no action either: an attempt that seals no selector takes the key of the only sealed one it sends, and the first
 * selector sealed after a plain attempt that sent it keeps the plain key. Two sealed selectors never share a key.
 */
export function leadKeyReaderOf(
  attempts: readonly SelectedOperation[],
): (attempt: SelectedOperation) => LeadOperationKey {
  const namedOn = new Map<string, NamedSelectors>()
  const keys = new Map<SelectedOperation, LeadOperationKey>()
  for (const attempt of attempts) {
    const named = namedOn.get(attempt.op) ?? { keyed: new Map(), sentPlain: new Set() }
    namedOn.set(attempt.op, named)
    const selector = nextSelectorOf(named, attempt.selection)
    keys.set(attempt, objectBoundOperationKey(attempt.operationKey, selector))
  }
  return attempt => keys.get(attempt)!
}
