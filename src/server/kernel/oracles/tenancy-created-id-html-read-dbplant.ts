/**
 * DJ-WIRE-ANCHOR F3b: the sealed response plane the server-rendered HTML bindings read (`tenancy-created-id-html-read.ts`),
 * and the mint shapes of a host-planted (`DbPlant`) row's read-mode HTML anchor. The live host binds a planted marker to its
 * owner's own GET readback (`bindDbPlantedCanaryToOwnerReadback`: the readback is the mint record's `mintedInExchangeId`, and
 * the custody carrier rides its address), so a planted mint is EITHER the owner's in-place write that sends the canary OR
 * that host-custodied readback, which never sends it ({@link plantedMintShape}). A readback mint anchors only when it is
 * ONE isolated HTML record of the planted pk ({@link plantedRecordIsolated}) and no exchange ever sent the canary (a flash
 * of a sent value is never durable custody). Pure: zero I/O, every fact read off the sealed transcript.
 */
import { isHttp2xx, isSubstantiveSuccess } from '../fact-graph/predicates.ts'
import type { EvidenceFactGraph, FactExchange } from '../fact-graph/types.ts'
import { objectBindingKey, victimPrivateObjectHandle } from '../support/entity-handle.ts'
import { ownerRecordHolds } from '../support/object-binding-id-plane.ts'
import { plantedRowSlot } from '../support/planted-row-target.ts'
import type { HostCanaryMintRecord } from '../support/tenancy-types.ts'
import { exchangeIsPostRedirectGet } from '../support/typed-outcome.ts'
import { runPool, sealedRun, type PrgRunInput } from '../support/tenancy-sealed-run.ts'
import { requestContainsLiteral } from '../support/tenancy-visibility-helpers.ts'
import {
  factPrincipalKey,
  sealFactTranscript,
  sealedAddressRequest,
} from '../support/tenancy-wire-primitives.ts'
import { responseLeaf } from './tenancy-context-swap.ts'

/** `s` holds none of `chars` (a fragment / query / escape / matrix spelling makes a target ambiguous). */
export const free = (s: string, chars: string): boolean => [...chars].every(ch => !s.includes(ch))
/** C60: `f` sealed alone in a legacy host-window `EvidenceView`; null when the seal refuses it (a status-less record). */
export function sealedRef(f: FactExchange) {
  const v = sealFactTranscript([f]),
    r = v?.ref(f.exchangeId)
  return v && r && !('kind' in r) ? { v, r } : null
}
/** `f`'s sealed request target carries no query pair (an undecodable, contradicted or unsealed target does). */
export function queryFree(f: FactExchange): boolean {
  const s = sealedRef(f),
    q = s?.v.queryPairs(s.r)
  return q?.ok === true && q.value.length === 0
}
/** `f`'s sealed response wire text: `''` = none recorded; null = unobservable (cut, pre-parsed only, unsealed). */
export function responseText(f: FactExchange): string | null {
  const s = sealedRef(f),
    t = s?.v.rawBodyText(s.r, 'response')
  if (!s || !t) return null
  return 'kind' in t ? (t.suffix === 'envelope_absent' ? '' : null) : s.v.read(t)
}
/** Credit: the sealed response text carries `c`; veto ({@link responseMayCarry}): it does, or it is unobservable. */
export const responseCarries = (f: FactExchange, c: string): boolean =>
  !!responseText(f)?.includes(c)
export const responseMayCarry = (f: FactExchange, c: string) => (responseText(f) ?? c).includes(c)
/** Empty / non-JSON create body: the only create whose id may come from `Location` (any parsed JSON stays on root keys). */
export const isNonJsonCreate = (f: FactExchange): boolean => (responseLeaf(f) ?? null) === null
export const isNonJsonText = (f: FactExchange): boolean => isNonJsonCreate(f) && !!responseText(f)
/**
 * `f` renders `c` as a page: a substantive (`2xx`, never a redirect) non-JSON read on a `%#`-free path whose sealed body
 * carries `c` ({@link responseCarries}) that its request does not reflect. The one predicate for an owner readback, the
 * read that consumes a flash slot (so the consumer is never laxer) and a planted readback mint ({@link plantedMintShape}).
 */
export const rendersCanary = (f: FactExchange, c: string): boolean =>
  f.isReadOperation &&
  isSubstantiveSuccess(f) &&
  free(f.pathAndQuery.split('?')[0]!, '%#') &&
  isNonJsonText(f) &&
  responseCarries(f, c) &&
  !requestContainsLiteral(f, c)

/**
 * How a read-mode HTML anchor's mint `mf` names the canary's object:
 *   - `in_place_write`: an authenticated `POST` / `PUT` / `PATCH` non-read whose request carries the canary, answered 2xx
 *     or a same-origin PRG bounce (the fresh-create anchor and the planted row's in-place update);
 *   - `planted_readback`: the owner's host-custodied readback of a planted row ({@link rendersCanary}: it renders the
 *     canary without sending it); only the `DbPlant` custody leg admits it, never a fresh-create anchor.
 * Both shapes need a canonical credentialed actor and no typed denial; anything else is null (fail closed).
 */
export type PlantedMintShape = 'in_place_write' | 'planted_readback'
export const CREATE_METHODS: ReadonlySet<string> = new Set(['POST', 'PUT', 'PATCH'])
export function plantedMintShape(mf: FactExchange, c: string): PlantedMintShape | null {
  if (mf.canonicalActor === null || !mf.hasAuthHeaders || mf.hasTypedDenialError) return null
  const write =
    CREATE_METHODS.has(mf.method.toUpperCase()) &&
    !mf.isReadOperation &&
    (isHttp2xx(mf.status) || exchangeIsPostRedirectGet(mf)) &&
    requestContainsLiteral(mf, c)
  return write ? 'in_place_write' : rendersCanary(mf, c) ? 'planted_readback' : null
}

/**
 * DJ-WIRE-ANCHOR S3 / F3b: the canary's ONE host `custody` {@link plantedRowSlot} pk (a read `victim_seed`), when every
 * record of the canary is that same owner's record of that same row: the live ledger rides the owner persona's
 * `grant_seed` record of the planted row beside its bound `victim_seed`. Two custody rows, another row, a record with no
 * row, or a co-owner's record of the row (another persona or tenant may be entitled to it) keep it null (fail closed).
 */
export function plantedCustodyPk(w: {
  readonly mode: string
  readonly victimCanary: string
  readonly hostMintLedger?: readonly HostCanaryMintRecord[]
}): string | null {
  const mints = (w.hostMintLedger ?? []).filter(m => m.canary === w.victimCanary)
  const held = mints.filter(m => plantedRowSlot(m, w.mode).kind === 'custody')
  const one = held.length === 1 ? held[0]! : null
  const same = (m: HostCanaryMintRecord) =>
    m.ownerPersona === one?.ownerPersona &&
    m.ownerTenant === one.ownerTenant &&
    m.plantedRow?.table === one.plantedRow?.table &&
    m.plantedRow?.pk === one.plantedRow?.pk
  return one?.plantedRow !== undefined && mints.every(same) ? one.plantedRow.pk : null
}

/** The tenancy canary's PRG-run seal port over the shared wire primitives (`tenancy-wire-primitives.ts`). */
const SEAL = { sealFactTranscript, factPrincipalKey, sealedAddressRequest }
/**
 * A `planted_readback` mint's custody floors: no exchange in the transcript ever sent canary `c` (a host-planted value
 * that reached the wire may be a flash or another object's echo, never durable row custody), and `mf`'s sealed row in ONE
 * sealed run of the canary's exchanges holds ONE record carrying pk `pk` and `c` (`ownerRecordHolds`: the smallest
 * element enclosing both names no other value of the pk's slot role, so a listing bleed beside `/records/6` is refused).
 */
export function plantedRecordIsolated(
  graph: EvidenceFactGraph,
  w: PrgRunInput,
  mf: FactExchange,
  pk: string,
): boolean {
  const c = w.victimCanary
  if (graph.exchanges.some(e => requestContainsLiteral(e, c))) return false
  const run = sealedRun(graph, w, mf.exchangeId, runPool(w), SEAL),
    row = run?.rowOfFact(mf.exchangeId) ?? null,
    key = objectBindingKey(victimPrivateObjectHandle(pk))
  return run !== null && row !== null && key !== null
    ? ownerRecordHolds(run.view, row, key, c, null) === 'held'
    : false
}
