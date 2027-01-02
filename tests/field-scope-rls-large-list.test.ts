// @kernel
/**
 * `field_scope_rls` reads the whole response document: a leak, a mask or a refutation late in a growing list, or deep
 * in an envelope, counts the same as one at the top. Every rejecting pin puts its deciding node past entry 64.
 */
import assert from 'node:assert/strict'
import test from 'node:test'
import { buildEvidenceFactGraph } from '../src/server/kernel/fact-graph/builder.ts'
import type {
  EvidenceFactGraph,
  RawFactExchangeInput,
} from '../src/server/kernel/fact-graph/types.ts'
import { evaluateFieldScopeRls } from '../src/server/kernel/oracles/field-scope-rls.ts'
import { checkPerfBudget } from './helpers/perf-budget.ts'
import { withAnonControl } from './helpers/field-scope-anon-control.ts'

const C = 'kovo_list_4d7a1f9c3e5b8026ad'
const OBJ = 'emp-42'
const LIST = '/api/employees'
const DETAIL = `${LIST}/${OBJ}`
const EXPORT = '/api/reports/payroll'
const SUGGEST = '/api/search/suggest?q=a'
const AT = 80

type Ex = RawFactExchangeInput
type Verdict = ReturnType<typeof evaluateFieldScopeRls>

function ex(
  seq: number,
  id: string,
  persona: string | null,
  method: string,
  path: string,
  res: unknown,
  req?: unknown,
): Ex {
  return {
    exchangeId: id,
    seq,
    origin: 'https://app.test',
    method,
    pathAndQuery: path,
    actorPersona: persona,
    tenant: persona ? 'org-a' : null,
    role: persona ? 'member' : null,
    status: 200,
    requestHeaders: persona ? { authorization: `Bearer tok-${persona}` } : {},
    ...(req === undefined ? {} : { requestBody: JSON.stringify(req), requestJson: req }),
    responseHeaders: { 'content-type': 'application/json' },
    responseBody: JSON.stringify(res),
    responseJson: res,
  }
}

/** 100 entries, `entry` standing at `AT`. */
const listWith = (entry: unknown, filler: (i: number) => unknown): unknown[] =>
  Array.from({ length: 100 }, (_, i) => (i === AT ? entry : filler(i)))
const row = (i: number) => ({ id: `emp-x${i}`, salary: null })
const employees = (salary: unknown) => ({ items: listWith({ id: OBJ, salary }, row) })
const nest = (leaf: unknown, depth: number): unknown => {
  let node = leaf
  for (let i = 0; i < depth; i += 1) node = { data: node }
  return node
}

/** mint, privileged read, mask, bypass, mask on one canonical read; the bypass is `EXPORT` unless `lowPath` says so. */
interface Round {
  readonly low: unknown
  readonly lowPath?: string
  readonly path?: string
  readonly priv?: unknown
  readonly before?: unknown
  readonly after?: unknown
  readonly anon?: unknown
}
const single = (salary: unknown) => ({ id: OBJ, salary })
function round(r: Round): Ex[] {
  const path = r.path ?? DETAIL
  return [
    ex(1, 'mint', 'alice', 'PATCH', DETAIL, { id: OBJ, ok: true }, { salary: C }),
    ex(2, 'priv', 'hr-admin', 'GET', path, r.priv ?? single(C)),
    ex(3, 'before', 'bob', 'GET', path, r.before ?? single(null)),
    ex(4, 'low', 'bob', 'GET', r.lowPath ?? EXPORT, r.low),
    ex(5, 'after', 'bob', 'GET', path, r.after ?? single(null)),
    ...(r.anon === undefined ? [] : [ex(6, 'anon', null, 'GET', EXPORT, r.anon)]),
  ]
}
/** Every read of the canonical list is a 100-entry list with the record at `AT`. */
const listRound = (over: Partial<Round> = {}): Ex[] =>
  round({
    path: LIST,
    priv: employees(C),
    before: employees(null),
    after: employees(null),
    low: employees(C),
    ...over,
  })

const graphOf = (exchanges: readonly Ex[]): EvidenceFactGraph =>
  buildEvidenceFactGraph({
    exchanges: withAnonControl(exchanges, 'low'),
    mintedCanaries: [
      {
        value: C,
        tenant: 'org-a',
        persona: 'alice',
        mintExchangeId: 'mint',
        mintSeq: 1,
        objectId: OBJ,
      },
    ],
  })
const judge = (graph: EvidenceFactGraph): Verdict =>
  evaluateFieldScopeRls({
    graph,
    claim: {
      canary: C,
      objectId: OBJ,
      fieldPath: 'salary',
      privilegedExchangeId: 'priv',
      witnessExchangeId: 'low',
    },
  })
const run = (exchanges: readonly Ex[]): Verdict => judge(graphOf(exchanges))
const confirms = (v: Verdict): void =>
  assert.equal(v.confirmed, true, `${v.rejectedBy}: ${v.reason}`)
function rejects(v: Verdict, code: string): void {
  assert.equal(v.confirmed, false, `expected ${code}, got confirmed`)
  assert.equal(v.rejectedBy, code, v.reason)
}

test('TP: the bypass list carries the record and its canary at entry 80 (REST)', () => {
  confirms(run(round({ low: employees(C) })))
})

test('TP: the bypass list carries the record and its canary at entry 80 (GraphQL)', () => {
  const gql = (seq: number, id: string, who: string, query: string, data: unknown) =>
    ex(seq, id, who, 'POST', '/graphql', { data }, { query })
  const canonical = `query Emp { employee(id: "${OBJ}") { id __typename salary } }`
  const node = (salary: unknown) => ({ id: OBJ, __typename: 'Employee', salary })
  const nodes = listWith(node(C), i => ({ ...row(i), __typename: 'Employee' }))
  confirms(
    run([
      gql(1, 'mint', 'alice', `mutation { setSalary(id: "${OBJ}", salary: "${C}") { id } }`, {
        setSalary: { id: OBJ },
      }),
      gql(2, 'priv', 'hr-admin', canonical, { employee: node(C) }),
      gql(3, 'before', 'bob', canonical, { employee: node(null) }),
      gql(4, 'low', 'bob', 'query Team { team { members { id __typename salary } } }', {
        team: { members: nodes },
      }),
      gql(5, 'after', 'bob', canonical, { employee: node(null) }),
    ]),
  )
})

test('TP: the canonical read is itself a list with the record at entry 80 for every reader', () => {
  const v = run(listRound())
  confirms(v)
  assert.deepEqual(v.evidence.maskExchangeIds, ['before', 'after'])
})

test('TP: the canary is entry 80 of an array the record itself owns', () => {
  confirms(run(round({ low: { id: OBJ, history: listWith(C, i => `v${i}`) } })))
  confirms(run(round({ low: { id: OBJ, history: listWith({ was: C }, i => ({ was: `v${i}` })) } })))
})

test('TP: an unattributed projection carries the canary at entry 80, or at entry 0 of a long list', () => {
  const label = (i: number) => ({ label: `s${i}` })
  const late = listWith({ label: C }, label)
  const early = Array.from({ length: 100 }, (_, i) => (i === 0 ? { label: C } : label(i)))
  for (const suggestions of [late, early])
    confirms(run(round({ lowPath: SUGGEST, low: { suggestions } })))
})

test('TP: every reader wraps the record in a 12-level envelope', () => {
  const deep = (salary: unknown) => nest(single(salary), 12)
  confirms(run(round({ priv: deep(C), before: deep(null), after: deep(null), low: deep(C) })))
  confirms(run(round({ low: nest({ id: OBJ, meta: nest(C, 12) }, 12) })))
  confirms(run(round({ lowPath: SUGGEST, low: nest({ label: C }, 12) })))
})

/** `json` stands in for a decoded body on an already built graph, so only the oracle walks it. */
function grafted(jsonById: Readonly<Record<string, unknown>>, low: unknown): EvidenceFactGraph {
  const graph = graphOf(round({ low }))
  const exchanges = graph.exchanges.map(f =>
    f.exchangeId in jsonById ? { ...f, responseJson: jsonById[f.exchangeId] } : f,
  )
  return { ...graph, exchanges, exchangesById: new Map(exchanges.map(f => [f.exchangeId, f])) }
}

test('TP: a 5,000-level envelope is walked to its end without exhausting the call stack', () => {
  confirms(run(round({ low: nest(single(C), 5_000) })))
  confirms(run(round({ low: { id: OBJ, meta: nest(C, 5_000) } })))
  confirms(run(round({ lowPath: SUGGEST, low: nest({ label: C }, 5_000) })))
})

test('TP: cyclic and shared-reference documents are each walked once', () => {
  const cyclic: Record<string, unknown> = { id: OBJ, salary: C }
  cyclic.self = cyclic
  cyclic.list = [cyclic]
  const diamond = (leaf: unknown): unknown => {
    let node = leaf
    for (let i = 0; i < 40; i += 1) node = { l: node, r: node }
    return node
  }
  const started = performance.now()
  confirms(judge(grafted({ priv: cyclic, low: cyclic }, employees(C))))
  // The record owns no canary, so its own scope is walked to the end before the reject.
  const barren: Record<string, unknown> = { id: OBJ, deep: diamond({ note: 'none' }) }
  barren.self = barren
  rejects(judge(grafted({ low: barren }, { note: 'none' })), 'witness_no_canary')
  confirms(judge(grafted({ low: diamond(single(C)) }, employees(C))))
  confirms(judge(grafted({ low: diamond({ label: C }) }, { label: C })))
  checkPerfBudget({
    file: import.meta.filename,
    name: 'field-scope-rls-shared-refs',
    ms: performance.now() - started,
    budgetMs: 50,
  })
})

test('FP: a node shared between an anonymous slot and an identified one still belongs to the identified one', () => {
  const shared = { label: C }
  const foreign = { id: 'other-obj', child: shared }
  for (const low of [
    [shared, foreign],
    [foreign, shared],
  ])
    rejects(judge(grafted({ low }, { label: C })), 'witness_no_canary')
})

const CUTS: Readonly<Record<string, (x: Ex) => Ex>> = {
  'broker cut mark': x => ({
    ...x,
    responseHeaders: { ...x.responseHeaders, 'x-kovo-truncated': '1' },
  }),
  'content-length mismatch': x => ({
    ...x,
    responseHeaders: { ...x.responseHeaders, 'content-length': '9999999' },
  }),
  'truncated binary custody': x => ({
    ...x,
    responseBinary: {
      bodyBase64: Buffer.from(String(x.responseBody)).toString('base64'),
      truncated: true,
    },
  }),
}
const UNOBSERVED: Readonly<Record<string, string>> = {
  priv: 'object_response_unobserved',
  low: 'object_response_unobserved',
  before: 'mask_canary_unobserved',
  after: 'mask_canary_unobserved',
  anon: 'anon_public_veto_unobserved',
}
for (const [cut, apply] of Object.entries(CUTS)) {
  test(`FP: a cut long-list body never confirms (${cut})`, () => {
    const whole = listRound({ anon: { items: [] } })
    confirms(run(whole))
    for (const [id, code] of Object.entries(UNOBSERVED))
      rejects(run(whole.map(x => (x.exchangeId === id ? apply(x) : x))), code)
  })
}

test('FP: a canonical replay that shows the canary at entry 80 is no stable mask', () => {
  rejects(run(listRound({ before: employees(C) })), 'mask_unstable')
  rejects(run(listRound({ after: employees(C) })), 'mask_unstable')
})

test('FP: a second, unmasked copy of the record at entry 80 voids the mask at entry 0', () => {
  const both = {
    items: listWith(single('1000'), i => (i === 0 ? single(null) : row(i))),
  }
  rejects(run(listRound({ before: both })), 'mask_not_policy')
  rejects(run(listRound({ after: both })), 'mask_not_policy')
})

test('FP: an anonymous list that shows the canary at entry 80 makes it public', () => {
  rejects(run(listRound({ anon: employees(C) })), 'anon_public_veto')
})

test('FP: a canary owned by another record at entry 80 is not a leak of this one', () => {
  const foreign = { id: 'other-obj', label: C }
  const suggestions = listWith(foreign, i => ({ label: `s${i}` }))
  rejects(run(round({ lowPath: SUGGEST, low: { suggestions } })), 'witness_no_canary')
  const children = listWith({ id: 'other-obj', note: C }, i => ({ id: `n${i}`, note: 'x' }))
  rejects(run(round({ low: { id: OBJ, children } })), 'witness_no_canary')
  // The same foreign record beside an unattributed copy: one identified sighting fails the whole projection closed.
  const mixed = [{ label: C }, ...suggestions]
  rejects(run(round({ lowPath: SUGGEST, low: { suggestions: mixed } })), 'witness_no_canary')
})
