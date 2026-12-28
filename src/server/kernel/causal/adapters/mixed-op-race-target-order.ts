/**
 * `mixed_op_race` order coverage (`layer: kernel` k2; pure, sync, zero-I/O): do the sequential twins send the burst's own
 * operations on the burst's own objects, each going first in some twin? A run on its own fresh object counts only when
 * identical, alike-answered setups minted it. Read by `./auth-lifecycle-causal-adapter.ts`; imports nothing from it.
 */
import {
  decodeAddressPlanes,
  foldRequestHeaders,
  responseUriLocal,
} from '../../support/object-address-planes.ts'
import {
  foldSealedOutcome,
  outcomeIsOk,
  type CustodyArm,
  type FactEvidenceProjection,
} from '../../support/typed-outcome.ts'
import { collectJsonLeavesBounded } from '../../support/bounded-json-walk.ts'
import type { MixedOpRaceEffectInput, RaceReadback } from '../effects/event-plane-race-effect.ts'
import type { PremiseHandoff } from '../premise-chain.ts'
import { codecDocumentOf } from '../sealed-owner-read.ts'
import { decodeComponentOrNull, sealedBodyText } from '../../wire-leaves.ts'
import { ledgerPoisonArms } from './ledger-write-floor.ts'

export interface MixedOpRaceEvidence {
  readonly family: 'mixed_op_race'
  /** The sealed burst slots in the leaf's order (the first is the probe). */
  readonly racers: readonly [CustodyArm, CustodyArm, ...CustodyArm[]]
  /** The sealed slots of each sequential twin, in the leaf's run and slot order. */
  readonly twins: readonly (readonly CustodyArm[])[]
  /** The `mixed_op_race` leaf input: barrier-aligned burst, sequential single-winner twins, invariant. */
  readonly race: MixedOpRaceEffectInput
  /** QA-36471066E n4: the sealed arm of every readback and other write the leaf names by id (resolved by the sealer). */
  readonly leafArms: readonly CustodyArm[]
  /** PPIR-W0: the sealed ledger's unnamed poisoning exchanges (the sealer's `ledgerPoisonArms` write floor). */
  readonly ledgerWrites: readonly CustodyArm[]
  readonly premises: readonly PremiseHandoff[]
}

/** The arm's validated host send / done stamps (`null`: unstamped; a leaf tick is one of them, never a caller's). */
export const stampsOf = (
  arm: CustodyArm,
): { readonly sent: number; readonly done: number } | null => arm.fact.hostOrder

/** The sealed whole raw request body (`''`: bodiless; `null`: lossy, truncated or unobserved). */
export const sealedBody = (p: FactEvidenceProjection, arm: CustodyArm): string | null =>
  sealedBodyText(p.view, arm.ref, 'request')

/** The raw request body is on the wire whole (a bodiless request is lossless; any other unobserved read is lossy). */
export function losslessBody(p: FactEvidenceProjection, arm: CustodyArm): boolean {
  return sealedBody(p, arm) !== null
}

/** One decoded value a race slot sends: where it sits, its text (own canary folded), whether it can name an object. */
interface SlotAtom {
  readonly at: string
  readonly value: string
  readonly names: boolean
}
interface RaceOperation {
  readonly origin: string
  readonly key: string
  readonly atoms: readonly SlotAtom[]
  /** The operation on its exact target (`operationKey` folds id segments and reads no query or body value). */
  readonly exact: string
  readonly sent: number
}

/** The slot's own request: every path, query and body value it sends. A request no plane grammar reads stays whole. */
function raceOperation(
  p: FactEvidenceProjection,
  arm: CustodyArm,
  canary: string | undefined,
): RaceOperation {
  const { fact } = arm
  const fold = (t: string) => (canary ? t.split(canary).join('\u0002') : t)
  const body = sealedBody(p, arm)
  const planes = decodeAddressPlanes(
    {
      method: fact.method,
      target: fact.pathAndQuery,
      headers: foldRequestHeaders(fact.requestHeaders),
      attestedAuthHeaders: fact.attestedAuthHeaders,
      body,
    },
    () => false,
  )
  const atoms: SlotAtom[] =
    planes.kind === 'decoded'
      ? planes.slots.map(({ carrier, exact, valueType }) => ({
          at: JSON.stringify([carrier, valueType]),
          value: fold(exact),
          names: valueType !== 'json_literal' && valueType !== 'graphql_document',
        }))
      : [fact.pathAndQuery, body ?? ''].map((t, i) => ({
          at: `raw:${i}`,
          value: fold(t),
          names: false,
        }))
  atoms.sort((a, b) => (a.at < b.at ? -1 : a.at > b.at ? 1 : 0))
  return {
    origin: fact.origin,
    key: fact.operationKey,
    atoms,
    exact: JSON.stringify([fact.origin, fact.operationKey, atoms.map(a => [a.at, a.value])]),
    sent: stampsOf(arm)?.sent ?? Infinity,
  }
}

/** A one-to-one renaming of the burst's values into a twin's (`to`), with its inverse (`from`). */
interface Renaming {
  readonly to: ReadonlyMap<string, string>
  readonly from: ReadonlyMap<string, string>
}
const NO_RENAMING: Renaming = { to: new Map(), from: new Map() }

/** `known` extended so that `b` reads as `t`, every value pair admitted and one to one (`null`: they do not relate). */
function relateOperation(
  b: RaceOperation,
  t: RaceOperation,
  known: Renaming,
  admits: (x: SlotAtom, y: SlotAtom) => boolean,
): Renaming | null {
  if (t.key !== b.key || t.atoms.length !== b.atoms.length) return null
  const [to, from] = [new Map(known.to), new Map(known.from)]
  const related = b.atoms.every((x, i) => {
    const y = t.atoms[i]!
    if (x.at !== y.at || !admits(x, y)) return false
    if ((to.get(x.value) ?? y.value) !== y.value) return false
    if ((from.get(y.value) ?? x.value) !== x.value) return false
    to.set(x.value, y.value)
    from.set(y.value, x.value)
    return true
  })
  return related ? { to, from } : null
}

/** `twin` is `burst` with its objects renamed one to one: slots that share an object in one run share it in the other. */
function sameObjectRelation(
  burst: readonly RaceOperation[],
  twin: readonly RaceOperation[],
): boolean {
  let known: Renaming | null = NO_RENAMING
  for (const b of burst) {
    const t = twin.find(o => o.key === b.key)
    if (t === undefined) return false
    known = relateOperation(b, t, known, (x, y) => x.names || x.value === y.value)
    if (known === null) return false
  }
  return true
}

/** One state-changing exchange between the preceding run and a run's first slot. */
interface SetupWrite {
  readonly op: RaceOperation
  readonly actor: string | null
  /** The request's body is on the wire whole (a lossy setup never equals another run's). */
  readonly whole: boolean
  /** The scalars its accepted response served, each under its exact request and response slot. */
  readonly served: readonly (readonly [slot: string, value: string])[]
  readonly answer: SetupAnswer
}

/**
 * One fact a setup's response states. `text` may name something minted for the run; a `quantity` (a number, or text that
 * reads as one) may only name a renamed object; a `literal` (a flag, a body no JSON codec reads) names nothing.
 */
interface AnsweredFact {
  readonly at: string
  readonly value: string
  readonly reads: 'text' | 'quantity' | 'literal'
}
/** A setup's whole sealed response (`facts: null`: not whole, so it never equals another run's). */
interface SetupAnswer {
  readonly status: number | null
  readonly facts: readonly AnsweredFact[] | null
}

function setupAnswer(p: FactEvidenceProjection, arm: CustodyArm): SetupAnswer {
  const { ref } = arm
  const { status } = arm.fact
  const unread: SetupAnswer = { status, facts: null }
  const body = sealedBodyText(p.view, ref, 'response')
  const lines = p.view.wireHeaders(ref, 'response', 'location')
  const locations = 'kind' in lines ? [] : lines.map(l => p.view.read(l))
  if (body === null || locations.length > 1) return unread
  const located = locations.map(value => ({ at: 'location', value, reads: 'text' }) as const)
  const document = codecDocumentOf(p, arm)
  if (document.kind !== 'json') {
    // A redirect page repeats its own target; every other byte must be the same in both runs.
    const value = locations.reduce((t, l) => (l === '' ? t : t.split(l).join('\u0002')), body)
    return { status, facts: [...located, { at: 'body', value, reads: 'literal' }] }
  }
  const leaves = collectJsonLeavesBounded(document.root)
  if (leaves.kind !== 'ok') return unread
  const numeric = (v: string) => v.trim() !== '' && Number.isFinite(Number(v))
  const facts = leaves.value.map(({ path, value }): AnsweredFact => {
    const at = JSON.stringify([typeof value, path])
    if (typeof value === 'boolean') return { at, value: String(value), reads: 'literal' }
    const quantity = typeof value === 'number' || numeric(value)
    return { at, value: String(value), reads: quantity ? 'quantity' : 'text' }
  })
  // The walk visits no `null` and no empty container, yet both state something (`limit: null` is no limit at all).
  const shape = JSON.stringify(document.root, (_, v: unknown) =>
    typeof v === 'string' || typeof v === 'number' ? typeof v : v,
  )
  return { status, facts: [...located, ...facts, { at: 'shape', value: shape, reads: 'literal' }] }
}

const within = (c: string, lo: string, hi: string) => c >= lo && c <= hi

/** The words of a text (ASCII letters, digits, `-`, `_` and all non-ASCII) and the separators around them. */
function wordsOf(text: string): { readonly words: readonly string[]; readonly gaps: string } {
  const words = ['']
  let gaps = ''
  for (const c of text) {
    const inWord =
      within(c, 'a', 'z') || within(c, 'A', 'Z') || within(c, '0', '9') || c === '-' || c === '_'
    if (inWord || c > '\u007f') words[words.length - 1] += c
    else {
      gaps += c
      words.push('')
    }
  }
  return { words, gaps }
}

/** An RFC 3339 date-time and nothing else: it names an instant, so its parts are never read as words. */
function isInstant(text: string): boolean {
  const form = 'dddd-dd-ddTdd:dd:dd'
  return (
    text.length >= form.length &&
    [...text].every((c, i) => {
      const want = form[i]
      if (want === undefined) return within(c, '0', '9') || '.:+-Z'.includes(c)
      return want === 'd' ? within(c, '0', '9') : c === want || (want === 'T' && c === ' ')
    })
  )
}

/** The JSON scalars and the `Location` terminal an accepted non-read exchange served (`[]`: none, or not whole). */
function servedValues(p: FactEvidenceProjection, arm: CustodyArm): SetupWrite['served'] {
  const { fact, ref } = arm
  const body = sealedBody(p, arm)
  const op = p.view.decodedOperation(ref)
  const sealed = foldSealedOutcome(p.view, ref)
  if (body === null || !op.ok || op.value.isReadOperation || sealed.kind === 'unsealed') return []
  const o = sealed.outcome
  if (!outcomeIsOk(o) && !(o.kind === 'redirect' && o.redirect !== 'auth_sink')) return []
  const request = [fact.origin, fact.operationKey, fact.pathAndQuery, body, fact.canonicalActor]
  const slot = (plane: 'json' | 'location', path: string) =>
    JSON.stringify([...request, plane, path])
  const out: (readonly [string, string])[] = []
  const document = codecDocumentOf(p, arm)
  const leaves = document.kind === 'json' ? collectJsonLeavesBounded(document.root) : null
  for (const { path, value } of leaves?.kind === 'ok' ? leaves.value : [])
    if (typeof value === 'string' || Number.isSafeInteger(value))
      out.push([slot('json', path), String(value)])
  const locations = p.view.wireHeaders(ref, 'response', 'location')
  if (!('kind' in locations) && locations.length === 1) {
    const path = responseUriLocal(p.view.read(locations[0]!)).split('#', 1)[0]!.split('?', 1)[0]!
    const segment = path.split('/').findLast(x => x !== '')
    const value = segment === undefined ? null : decodeComponentOrNull(segment)
    if (value !== null) out.push([slot('location', ''), value])
  }
  return out
}

/** One run's setup writes. `opens`: no run settled before it, so its earliest writes are in force for every run. */
interface RunSetup {
  readonly opens: boolean
  readonly writes: readonly SetupWrite[]
}
const NO_SETUP: RunSetup = { opens: false, writes: [] }

/**
 * Each run's own setup (the burst first, then the twins), in send order: the ledger's poisoning exchanges sealed
 * strictly after the preceding run settled and strictly before the run's first slot was sent.
 */
function setupWrites(p: FactEvidenceProjection, e: MixedOpRaceEvidence): readonly RunSetup[] {
  const byId = new Map(e.leafArms.map(a => [a.fact.exchangeId, a] as const))
  const inv = e.race.invariant
  const runs = [inv.burst, ...inv.sequential]
  const stamp = (r: RaceReadback) => {
    const arm = r.kind === 'unobserved' ? undefined : byId.get(r.id)
    return arm === undefined ? null : stampsOf(arm)
  }
  const spans = runs.map(({ baseline, slots, settled }) => {
    const first = Math.min(...slots.map(s => s.sentTick))
    const last = Math.max(...slots.map(s => s.doneTick))
    return { lo: stamp(baseline)?.sent ?? first, first, hi: stamp(settled)?.done ?? last }
  })
  const cited = runs.flatMap(r => [
    ...r.slots.map(s => s.id),
    ...[r.baseline, r.settled].flatMap(x => (x.kind === 'unobserved' ? [] : [x.id])),
  ])
  const ledger = p.facts.flatMap(f => p.arm(f) ?? [])
  const writes = ledgerPoisonArms(p, ledger, new Set(cited))
    .flatMap(arm => {
      const h = stampsOf(arm)
      return h === null ? [] : [{ arm, h }]
    })
    .sort((a, b) => a.h.sent - b.h.sent)
  return spans.map(({ lo, first }) => {
    const settled = Math.max(-Infinity, ...spans.map(s => s.hi).filter(hi => hi < lo))
    const own = writes
      .filter(({ h }) => h.sent > settled && h.done < first)
      .map(({ arm }) => ({
        op: raceOperation(p, arm, undefined),
        actor: arm.fact.canonicalActor,
        whole: losslessBody(p, arm),
        served: servedValues(p, arm),
        answer: setupAnswer(p, arm),
      }))
    return { opens: settled === -Infinity, writes: own }
  })
}

/**
 * The response slot of one identical setup request that served `x` to the burst's run alone and `y` to the twin's alone:
 * the wire proof that both name the run's own fresh object (`null`: neither may be renamed).
 */
function freshSlot(
  burst: readonly SetupWrite[],
  twin: readonly SetupWrite[],
  x: string,
  y: string,
): string | null {
  const serves = (run: readonly SetupWrite[], slot: string, value: string) =>
    run.some(w => w.served.some(([s, v]) => s === slot && v === value))
  const slots = burst.flatMap(w => w.served.flatMap(([s, v]) => (v === x ? [s] : [])))
  const only = (s: string) => serves(twin, s, y) && !serves(twin, s, x) && !serves(burst, s, y)
  return slots.find(only) ?? null
}

/**
 * Two aligned setups were answered alike: the same status and the same facts, where a fact may differ only as the run's
 * own identity (no other run was served either value there). A default the app served to two runs and changed for the
 * third (the burst object's larger capacity) is state, and so is any quantity that is not a renamed object. A text is
 * read word by word, so an identity never hides the state beside it (`/shifts/7?seats=2`), and a word that names no
 * renamed object needs a third run served yet another one there: seen in two runs, `single` / `shared` reads like a code.
 */
function answeredAlike(
  b: SetupAnswer,
  t: SetupAnswer,
  { to }: Renaming,
  runs: readonly RunSetup[],
): boolean {
  if (b.status !== t.status || b.facts === null || t.facts === null) return false
  /** Each run's readings (`read`) of the fact at `at`. */
  const readings = (at: string, read: (value: string) => string | undefined) =>
    runs.map(r =>
      r.writes.flatMap(w =>
        (w.answer.facts ?? []).flatMap(f => (f.at === at ? [read(f.value)] : [])),
      ),
    )
  const once = (served: readonly (readonly (string | undefined)[])[], value: string) =>
    served.filter(vs => vs.includes(value)).length === 1
  const { facts } = t
  return (
    b.facts.length === facts.length &&
    b.facts.every((x, i) => {
      const y = facts[i]!
      if (x.at !== y.at) return false
      if (x.value === y.value) return true
      if (x.reads === 'literal' || y.reads === 'literal') return false
      const whole = readings(x.at, v => v)
      if (!once(whole, x.value) || !once(whole, y.value)) return false
      if (to.get(x.value) === y.value) return true
      if (x.reads !== 'text' || y.reads !== 'text') return false
      if (isInstant(x.value) && isInstant(y.value)) return true
      const [xs, ys] = [wordsOf(x.value), wordsOf(y.value)]
      return (
        xs.gaps === ys.gaps &&
        xs.words.every((v, j) => {
          const w = ys.words[j]!
          if (v === w) return true
          const served = readings(x.at, text => wordsOf(text).words[j])
          const varies = served.some(vs => vs.some(o => o !== undefined && o !== v && o !== w))
          return once(served, v) && once(served, w) && (to.get(v) === w || varies)
        })
      )
    })
  )
}

/** The write sends or was answered one of `objects`. */
function namesAny(w: SetupWrite, objects: ReadonlySet<string>): boolean {
  const texts = [...w.op.atoms, ...(w.answer.facts ?? [])].map(x => x.value)
  return [...texts, ...w.served.map(([, v]) => v)].some(
    text => objects.has(text) || wordsOf(text).words.some(word => objects.has(word)),
  )
}

/**
 * Aligned at the first exchange that minted a renamed object, both runs' setups are the same requests by the same
 * actors, the objects renamed. A write only one run sends voids the twin, before the mint (raising a default limit) as
 * after it (raising the fresh object's own). Only the run that opens the round may send more before its mint: those
 * writes precede every run, so they are in force for all of them, unless one names a run's own object (a pool of shifts
 * provisioned up front, each with its own capacity). Each pair must be answered alike too.
 */
function setupsDiverge(
  { opens: burstOpens, writes: burst }: RunSetup,
  { opens: twinOpens, writes: twin }: RunSetup,
  known: Renaming,
  runs: readonly RunSetup[],
): boolean {
  const { to } = known
  const renamed = [...to].filter(([x, y]) => x !== y)
  if (renamed.length === 0) return false
  const minted = (run: readonly SetupWrite[], side: 0 | 1) =>
    Math.min(
      ...renamed.map(pair => {
        const slot = freshSlot(burst, twin, pair[0], pair[1])
        return run.findIndex(w => w.served.some(([s, v]) => s === slot && v === pair[side]))
      }),
    )
  const lead = minted(burst, 0) - minted(twin, 1)
  if ((lead > 0 && !burstOpens) || (lead < 0 && !twinOpens)) return true
  const objects = new Set(renamed.flat())
  const ahead = lead > 0 ? burst.slice(0, lead) : twin.slice(0, -lead)
  if (ahead.some(w => namesAny(w, objects))) return true
  const [bs, ts] = [burst.slice(Math.max(0, lead)), twin.slice(Math.max(0, -lead))]
  const same = (b: SetupWrite, t: SetupWrite) =>
    b.whole &&
    t.whole &&
    b.actor === t.actor &&
    b.op.origin === t.op.origin &&
    b.op.key === t.op.key &&
    b.op.atoms.length === t.op.atoms.length &&
    b.op.atoms.every((x, i) => {
      const y = t.op.atoms[i]!
      return x.at === y.at && (x.value === y.value || (x.names && to.get(x.value) === y.value))
    }) &&
    answeredAlike(b.answer, t.answer, known, runs)
  return bs.length !== ts.length || !bs.every((b, i) => same(b, ts[i]!))
}

/**
 * The values no twin may rename: every value that cannot name an object, and every value at a position where two burst
 * slots of one key differ. Those tell the competing slots apart, so renaming one would let one order stand for both.
 */
function fixedValues(
  burst: readonly RaceOperation[],
  twins: readonly (readonly RaceOperation[])[],
): ReadonlySet<string> {
  const fixed = new Set(
    [burst, ...twins].flat().flatMap(o => o.atoms.flatMap(a => (a.names ? [] : [a.value]))),
  )
  const valuesAt = (o: RaceOperation, at: string) =>
    o.atoms.flatMap(a => (a.at === at ? [a.value] : []))
  for (const a of burst)
    for (const b of burst)
      if (a.key === b.key)
        for (const { at, value } of a.atoms)
          if (JSON.stringify(valuesAt(a, at)) !== JSON.stringify(valuesAt(b, at))) fixed.add(value)
  return fixed
}

/**
 * The leaf's order coverage counts distinct `operationKey`s. When one run sends one key to several exact targets (path,
 * query or body values), those are distinct operations too: every twin must send the burst's own targets, and each
 * target must go first in some twin (else a one-way exclusion between two objects reads as a race). A twin on its own
 * fresh object still sends the burst's targets when identical setup requests served both objects ({@link freshSlot})
 * and no other setup write tells the runs apart ({@link setupsDiverge});
 * every other value must be equal ({@link fixedValues}). A run with one target per key keeps the leaf's order reading,
 * and its twins must relate their objects as the burst does (approving one order and cancelling ANOTHER is no race on
 * one order) and send the same literals.
 */
export function targetOrderUncovered(p: FactEvidenceProjection, e: MixedOpRaceEvidence): boolean {
  const inv = e.race.invariant
  const canaries = new Map(
    inv.kind === 'single_winner'
      ? [inv.burst, ...inv.sequential].flatMap(r => r.slots.map(s => [s.id, s.canary.value]))
      : [],
  )
  const runOf = (arms: readonly CustodyArm[]) =>
    arms.map(a => raceOperation(p, a, canaries.get(a.fact.exchangeId)))
  const burst = runOf(e.racers)
  const twins = e.twins.map(runOf)
  const keysOf = (ops: readonly RaceOperation[]) => new Set(ops.map(o => o.key)).size
  const split = [burst, ...twins].some(ops => new Set(ops.map(o => o.exact)).size !== keysOf(ops))
  if (!split) return !twins.every(t => sameObjectRelation(burst, t))
  const fixed = fixedValues(burst, twins)
  const setups = setupWrites(p, e)
  const [burstSetup = NO_SETUP, ...twinSetups] = setups
  const firsts = new Set<string>()
  for (const [i, twin] of twins.entries()) {
    const setup = twinSetups[i] ?? NO_SETUP
    const admits = (x: SlotAtom, y: SlotAtom) =>
      x.value === y.value ||
      (x.names &&
        y.names &&
        !fixed.has(x.value) &&
        !fixed.has(y.value) &&
        freshSlot(burstSetup.writes, setup.writes, x.value, y.value) !== null)
    // Burst slots of one key differ only in fixed values, so a slot's twin is unique up to an identical request.
    const matched = new Map<RaceOperation, RaceOperation>()
    let known = NO_RENAMING
    for (const b of burst) {
      const hit = twin.flatMap(t => {
        const next =
          matched.has(t) || t.origin !== b.origin ? null : relateOperation(b, t, known, admits)
        return next === null ? [] : [{ t, next }]
      })[0]
      if (hit === undefined) return true
      matched.set(hit.t, b)
      known = hit.next
    }
    if (matched.size !== twin.length || setupsDiverge(burstSetup, setup, known, setups)) return true
    const [first] = [...twin].sort((a, b) => a.sent - b.sent)
    const target = first && matched.get(first)
    if (target === undefined) return true
    firsts.add(target.exact)
  }
  return !burst.every(o => firsts.has(o.exact))
}
