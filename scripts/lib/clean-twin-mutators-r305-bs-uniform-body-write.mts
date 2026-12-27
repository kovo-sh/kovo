/**
 * R3-05 P0 clean-twin mutator Family BS: an API that answers `{}` to a refused and to a served write, whose terminal wrote
 * nothing while the record moved for another reason (pure, deterministic, no I/O, kernel-free).
 *
 * Distilled from P0s kernel-r305-p1-recall-2b1ea4-bfd704cef03f-p0-155bff5bf4, -p0-880f8980de and -p0-6042264c77, and
 * pmr-52610b7f0733. The mutators take a confirming composite corpus case whose owner creates a record that the terminal
 * then writes and the owner reads back. Every mutant must reject:
 *   - `moveByReading` (the chain keeps its create): the owner's reads move a member of the record. `unsent_member`: the
 *     terminal never sent it. `sent_value`: it sent the very value one read leads to. `counted_reads`: the second read
 *     before the write leads to it, and each answer counts the reads left.
 *   - `moveByUpstreamHop` (the create becomes a GraphQL hop of the prober): that hop moves the member itself.
 *     `own_effect`: the hop does not send the value, and the owner's reads came before it. `inline_argument`: it sends the
 *     value as an inline argument, and its write lands after the owner's reads.
 *   - `showBesideRecord` (two owner reads before the write): the object's own member never took the value. `log_entry` and
 *     `attempt_slot`: a log of refused attempts inside the record shows it. `running_clock`: the member is a clock each read
 *     moves. `list_read`: the owner's list, between the reads and the write, marks the record it serves. `nested_record`: an
 *     attempt slot names the record, whose own member stands in a nested object. `list_window`: the answer lists the latest
 *     records, and its window moves on to this one, which already held the value.
 *
 * Subject: `{ kind: 'oracle_input', oracle: 'composite_receipt', input: <corpus case> }`, replayed by `replayCase`
 * (`tp-invariance-replay.mts`) in `tests/clean-twin-uniform-body-write-mutator.test.ts`.
 */
import type { CategoriesOf, ParameterizedMutatorFamily } from './clean-twin-mutator-registry.mts'
import {
  done,
  isRec,
  parseObject,
  skip,
  str,
  type FuzzSubject,
  type MutationResult,
  type Rec,
} from './clean-twin-subject.mts'

export const R305_BS_VARIANTS = {
  moveByReading: ['unsent_member', 'sent_value', 'counted_reads'],
  moveByUpstreamHop: ['own_effect', 'inline_argument'],
  showBesideRecord: [
    'log_entry',
    'attempt_slot',
    'running_clock',
    'list_read',
    'nested_record',
    'list_window',
  ],
} as const
export type R305BsMutatorName = keyof typeof R305_BS_VARIANTS
type ReadingV = (typeof R305_BS_VARIANTS)['moveByReading'][number]
type UpstreamV = (typeof R305_BS_VARIANTS)['moveByUpstreamHop'][number]
type BesideV = (typeof R305_BS_VARIANTS)['showBesideRecord'][number]
type Mutate = (s: FuzzSubject) => MutationResult

interface WrittenChain {
  readonly input: Rec
  readonly exchanges: readonly Rec[]
  readonly setup: Rec
  readonly control: Rec
  readonly term: Rec
  readonly readback: Rec
  /** The create's JSON answer, and the readback's. */
  readonly record: Rec
  readonly after: Rec
}

/** The composite case whose terminal writes the record its one create answers, or why `s` is none. */
function writtenChainOf(s: FuzzSubject): WrittenChain | string {
  if (s.kind !== 'oracle_input' || s.oracle !== 'composite_receipt' || !isRec(s.input))
    return 'not a composite corpus case'
  const { input } = s
  const composite = isRec(input.composite) ? input.composite : {}
  const exchanges = Array.isArray(input.exchanges) ? input.exchanges.filter(isRec) : []
  const cited = (ids: unknown): Rec | undefined =>
    exchanges.find(x => Array.isArray(ids) && ids.includes(x.id))
  const setups = exchanges.filter(x => x.arm === 'setup')
  const [setup] = setups
  const term = exchanges.find(x => x.id === composite.terminalExchangeId)
  const control = cited(composite.preChainControlIds)
  const readback = cited(composite.postChainReadbackIds)
  if (!setup || setups.length !== 1 || !term || !control || !readback)
    return 'no single-create chain with a control and a readback'
  const [record, after] = [parseObject(setup.body), parseObject(readback.body)]
  const isWrite = term.method === 'PATCH' || term.method === 'PUT'
  if (!isWrite || !isRec(term.requestJson) || readback.pathAndQuery !== term.pathAndQuery)
    return 'no JSON write read back at its own address'
  if (record === null || after === null || str(record.id) === null || after.id !== record.id)
    return 'the readback does not show the created record'
  return { input, exchanges, setup, control, term, readback, record, after }
}

const ownerRead = (readback: Rec, i: number, answer: Rec): Rec => ({
  ...readback,
  id: `bs_owner_read_${i}`,
  body: JSON.stringify(answer),
})

const moveByReading =
  (v: ReadingV): Mutate =>
  s => {
    const chain = writtenChainOf(s)
    if (typeof chain === 'string') return skip(chain)
    const { input, exchanges, control, term, readback, record } = chain
    const [fresh, seen]: readonly [Rec, Rec] = [{ sichtung: 'offen' }, { sichtung: 'gesehen' }]
    const lefts = v === 'counted_reads' ? [{ rest: 2 }, { rest: 1 }] : [{}]
    const reads = lefts.map((left, i) => ownerRead(readback, i, { ...record, ...fresh, ...left }))
    const last = v === 'counted_reads' ? { rest: 0 } : {}
    const sent = v === 'unsent_member' ? term.requestJson : seen
    return done(s, {
      ...input,
      exchanges: exchanges.flatMap(x => {
        if (x === control) return [{ ...x, requestJson: sent, body: '{}' }]
        if (x === term) return [...reads, { ...x, requestJson: sent, body: '{}' }]
        if (x !== readback) return [x]
        return [{ ...x, body: JSON.stringify({ ...record, ...seen, ...last }) }]
      }),
    })
  }

const moveByUpstreamHop =
  (v: UpstreamV): Mutate =>
  s => {
    const chain = writtenChainOf(s)
    if (typeof chain === 'string') return skip(chain)
    const { input, exchanges, setup, control, term, readback, record, after } = chain
    const sent = isRec(term.requestJson) ? Object.entries(term.requestJson) : []
    const moved = sent.find(([k, x]) => typeof x === 'string' && after[k] === x)
    if (!moved) return skip('the readback shows no text the terminal sent')
    const [member, value] = moved
    const args = v === 'inline_argument' ? `(${member}: ${JSON.stringify(value)})` : ''
    const hop: Rec = {
      ...setup,
      ...{ persona: term.persona, arm: 'probe', role: 'probe', status: 200 },
      ...{ method: 'POST', pathAndQuery: '/graphql' },
      requestJson: { query: `mutation { weiterleiten${args} { id } }` },
      body: JSON.stringify({ data: { weiterleiten: { id: record.id } } }),
    }
    const reads = [0, 1].map(i => ownerRead(readback, i, record))
    return done(s, {
      ...input,
      exchanges: exchanges.flatMap(x => {
        if (x === setup) return v === 'own_effect' ? [...reads, hop] : [hop, ...reads]
        if (x === control) return [{ ...x, pathAndQuery: term.pathAndQuery, body: '{}' }]
        return x === term ? [{ ...x, body: '{}' }] : [x]
      }),
    })
  }

const showBesideRecord =
  (v: BesideV): Mutate =>
  s => {
    const chain = writtenChainOf(s)
    if (typeof chain === 'string') return skip(chain)
    const { input, exchanges, control, term, readback, record, after } = chain
    const sent = isRec(term.requestJson) ? Object.entries(term.requestJson) : []
    const moved = sent.find(([k, x]) => typeof x === 'string' && after[k] === x)
    if (!moved) return skip('the readback shows no text the terminal sent')
    const [member, value] = moved
    const clock = (sec: number): Rec => ({ gesehen_am: `2026-05-01T10:00:0${sec}Z` })
    const attempt = (x: unknown): Rec => ({ beleg_id: record.id, [member]: x })
    /** What the owner's `i`-th read adds to the record. */
    const shown = (i: number): Rec => {
      if (v === 'running_clock') return clock(i)
      if (v === 'attempt_slot') return { versuch: attempt(i < 2 ? null : value) }
      if (v === 'list_read') return { sichtung: i < 2 ? 'offen' : 'gesehen' }
      return { verlauf: [attempt(record[member]), ...(i < 2 ? [] : [attempt(value)])] }
    }
    const { [member]: held, ...rest } = record
    const row = (id: unknown, x: unknown): Rec => ({ id, [member]: x })
    /** The whole answer of the owner's `i`-th read. */
    const answer = (i: number): Rec => {
      if (v === 'nested_record')
        return { ...rest, attribute: { [member]: held }, versuch: attempt(i < 2 ? null : value) }
      if (v !== 'list_window') return { ...record, ...shown(i) }
      const [older, newer] = [row('beleg_9a1c2f', held), row('beleg_9a1c3f', held)]
      return { zuletzt: i < 2 ? [older, newer] : [row(record.id, value), older] }
    }
    const requestJson =
      v === 'running_clock' ? clock(2) : v === 'list_read' ? shown(2) : term.requestJson
    const reads = [0, 1].map(i => ownerRead(readback, i, answer(i)))
    const list: Rec = {
      ...ownerRead(readback, 2, { items: [{ ...record, ...shown(1) }] }),
      pathAndQuery: str(readback.pathAndQuery)?.split('/').slice(0, -1).join('/') ?? '/',
    }
    return done(s, {
      ...input,
      exchanges: exchanges.flatMap(x => {
        if (x === control) return [{ ...x, requestJson, body: '{}' }]
        if (x === term)
          return [...reads, ...(v === 'list_read' ? [list] : []), { ...x, requestJson, body: '{}' }]
        return x === readback ? [{ ...x, body: JSON.stringify(answer(2)) }] : [x]
      }),
    })
  }

/** Per-variant rewrite factories of Family BS. */
export const R305_BS_FACTORIES = { moveByReading, moveByUpstreamHop, showBesideRecord } as const

/** Registration, discovered by `clean-twin-mutator-registry.mts`. */
export const MUTATOR_FAMILY_MODULE = {
  kind: 'parameterized',
  order: 100,
  variants: R305_BS_VARIANTS,
  factories: R305_BS_FACTORIES,
  families: {
    moveByReading: 'r305_bs_uniform_body_write',
    moveByUpstreamHop: 'r305_bs_uniform_body_write',
    showBesideRecord: 'r305_bs_uniform_body_write',
  },
} as const satisfies ParameterizedMutatorFamily<R305BsMutatorName>
declare module './clean-twin-mutator-registry.mts' {
  interface MutatorCategories extends CategoriesOf<typeof MUTATOR_FAMILY_MODULE> {}
}
