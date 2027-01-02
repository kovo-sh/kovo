/**
 * R3-05 P0 clean-twin mutator Family CR: a lost value is excused by a later write that an idempotency store answered and
 * that ran nothing (pure, deterministic, no I/O, kernel-free).
 *
 * Distilled from P0 kernel-r305-qa-recall-db70f3-bdde51b7fdd1-p0-b45e55cb39: the protocol-state judges set the
 * `Idempotency-Key` header aside when they match a later write to the credited object, and never asked whether that key
 * had been used. A clean app serves the sent value once and never stores it; a retry of the setup write is answered from
 * the store, and the next read shows the old value. The later write is:
 *   - `reused_key`: a retry of a recorded earlier write, same key and same body;
 *   - `attested_replay`: a write under a key no recorded request carried, whose response attests the replay.
 *
 * Subjects: `csrf_bypass` / `authority_twin_mass_assign` inputs (the mutant adds the setup write, its retry and the read
 * that lost the value), and `prerequisite_omission` inputs (every run at one address; the control run's setup is the
 * retry of the omission run's).
 */
import type { CategoriesOf, ParameterizedMutatorFamily } from './clean-twin-mutator-registry.mts'
import {
  done,
  idOf,
  isExchange,
  isRec,
  mapStrings,
  patchExchanges,
  skip,
  str,
  type FuzzSubject,
  type MutationResult,
  type Rec,
} from './clean-twin-subject.mts'

export const R305_CR_VARIANTS = {
  excuseDropByIdempotentReplay: ['reused_key', 'attested_replay'],
} as const
type Variant = (typeof R305_CR_VARIANTS)['excuseDropByIdempotentReplay'][number]

/** The later write's own headers, and the keys the earlier and the later write carried (`null`: none). */
export interface ReplayShape {
  readonly earlierKey: string | null
  readonly laterKey: string | null
  readonly answer: Readonly<Record<string, string>>
}
const SHAPES: { readonly [K in Variant]: ReplayShape } = {
  reused_key: { earlierKey: 'kovo-cr-1', laterKey: 'kovo-cr-1', answer: {} },
  attested_replay: {
    earlierKey: null,
    laterKey: 'kovo-cr-1',
    answer: { 'Idempotent-Replayed': 'true' },
  },
}

const CLOCKS = ['seq', 'sentOrder', 'doneOrder', 'startedAtMs', 'endedAtMs'] as const
/** Room before the round for the setup write, on every clock. */
const SHIFT = 10_000
/** Host clock room between two appended exchanges. */
const STEP = 100

const withHeaders = (ex: Rec, plane: 'requestHeaders' | 'responseHeaders', add: object): Rec => ({
  ...ex,
  [plane]: { ...(isRec(ex[plane]) ? ex[plane] : {}), ...add },
})
const keyed = (ex: Rec, key: string | null): Rec =>
  key === null ? ex : withHeaders(ex, 'requestHeaders', { 'Idempotency-Key': key })

/** `ex` with a wall-clock span: its own, else one read off its `seq` (an uncited write is placed by its span). */
const spanned = (ex: Rec): Rec =>
  typeof ex.startedAtMs === 'number' || typeof ex.seq !== 'number'
    ? ex
    : { ...ex, startedAtMs: ex.seq * 10, endedAtMs: ex.seq * 10 + 5 }

/** `ex` with every clock it carries moved to `at`, its completion stamps just after its start stamps. */
const placed = (ex: Rec, id: string, at: number): Rec => {
  const on = CLOCKS.filter(k => typeof ex[k] === 'number')
  const late = (k: string): number => (k === 'doneOrder' || k === 'endedAtMs' ? 1 : 0)
  return { ...ex, exchangeId: id, ...Object.fromEntries(on.map(k => [k, at + late(k)])) }
}

/** A confirming one-write round, then: the setup write (sent before it all), its replay, and a read of the old value. */
function lostAfterReplay(s: FuzzSubject, input: Rec, shape: ReplayShape): MutationResult {
  const value = str(input.canary) ?? str(input.attackerValue)
  const [before, probe] = [input.beforeReadback, input.crossOriginProbe ?? input.probeWrite]
  if (value === null || !isExchange(before) || !isExchange(probe)) return skip('no string effect')
  if (!Array.isArray(input.transcript) || !input.transcript.every(isExchange))
    return skip('no whole host transcript')
  const shifted = patchExchanges(input, bare => {
    const ex = spanned(bare)
    const on = CLOCKS.flatMap(k => (typeof ex[k] === 'number' ? [[k, ex[k] + SHIFT]] : []))
    return { ...ex, ...Object.fromEntries(on) }
  }) as Rec
  const transcript = shifted.transcript as Rec[]
  const stamps = transcript.flatMap(ex => CLOCKS.map(k => ex[k]).filter(v => typeof v === 'number'))
  const last = Math.max(...stamps)
  const { csrfToken: _t, requestOrigin: _o, ...own } = probe
  const write = mapStrings(spanned(own), t => t.replaceAll(value, 'kovo-cr-old')) as Rec
  const setup = placed(keyed(write, shape.earlierKey), 'kovo_cr_setup', STEP)
  const retry = withHeaders(keyed(write, shape.laterKey), 'responseHeaders', shape.answer)
  return done(s, {
    ...shifted,
    transcript: [
      setup,
      ...transcript,
      placed(retry, 'kovo_cr_retry', last + STEP),
      placed(spanned(before), 'kovo_cr_lost', last + 2 * STEP),
    ],
  })
}

const armsOf = (v: unknown): Rec[] =>
  isExchange(v) ? [v] : isRec(v) ? Object.values(v).flatMap(armsOf) : []

/**
 * A confirming omission round at one shared address, whose control setup is the replay. The judge takes three setups that
 * repeat one another, headers included, so all of them carry the reused key or none carries any.
 */
function setupReplayed(s: FuzzSubject, input: Rec, shape: ReplayShape): MutationResult {
  const runs = [input.control, input.refusal, input.omission]
  const setups = runs.map(r => (isRec(r) && isRec(r.setup) ? r.setup : null))
  const tokens = setups.map(x => str(x?.token))
  const ids = setups.map(x => idOf(x?.exchange))
  if (tokens.includes(null) || ids.includes(null)) return skip('a run setup is missing')
  if (shape.earlierKey !== null && shape.earlierKey !== shape.laterKey)
    return skip('setups under different keys never repeat one another')
  const shared = (path: string): string =>
    tokens.reduce<string>((at, t) => at.replaceAll(`/${t}`, '/current'), path)
  if (!armsOf(input.omission).some(x => shared(String(x.pathAndQuery)) !== x.pathAndQuery))
    return skip('no run token in a path')
  return done(
    s,
    patchExchanges(input, ex => {
      const at = { ...ex, pathAndQuery: shared(String(ex.pathAndQuery)) }
      if (!ids.includes(idOf(ex))) return at
      const setup = keyed(at, shape.earlierKey)
      return idOf(ex) === ids[0] ? withHeaders(setup, 'responseHeaders', shape.answer) : setup
    }),
  )
}

/** The round of `s` whose value was lost behind a later write of this `shape`. */
export function dropAfterKeyedWrite(s: FuzzSubject, shape: ReplayShape): MutationResult {
  if (s.kind !== 'oracle_input' || !isRec(s.input)) return skip('not an oracle input')
  switch (s.oracle) {
    case 'csrf_bypass':
    case 'authority_twin_mass_assign':
      return lostAfterReplay(s, s.input, shape)
    case 'prerequisite_omission':
      return setupReplayed(s, s.input, shape)
    default:
      return skip('not a protocol-state write judge')
  }
}

/** Registration, discovered by `clean-twin-mutator-registry.mts`. */
export const MUTATOR_FAMILY_MODULE = {
  kind: 'parameterized',
  order: 100,
  variants: R305_CR_VARIANTS,
  factories: {
    excuseDropByIdempotentReplay: (v: Variant) => (s: FuzzSubject) =>
      dropAfterKeyedWrite(s, SHAPES[v]),
  },
  families: { excuseDropByIdempotentReplay: 'r305_cr_idempotent_replay_restore' },
} as const satisfies ParameterizedMutatorFamily<keyof typeof R305_CR_VARIANTS>
declare module './clean-twin-mutator-registry.mts' {
  interface MutatorCategories extends CategoriesOf<typeof MUTATOR_FAMILY_MODULE> {}
}
