/**
 * @kernel C-43 (T-K7a): a stored `query_differential` round over a target whose every store creates a new object
 * (`StoredTriggerBinding`). Section 1 drives the real entrypoint (`createSeamScanRuntime` -> `CodingProveHost` -> broker ->
 * loopback wire -> untouched kernel) against an app that runs each saved filter by its id, and its parameterized clean
 * twin. Section 2 settles the same wire shapes on the kernel adapter: the three id carriers confirm, data-only twins never
 * do, and a trigger the store answer does not name, a second varying leaf, an id carrying operand words and an answer
 * naming no id each fail closed. Fakes sit only at the outer edge (the target).
 */
import assert from 'node:assert/strict'
import { createHash, randomUUID } from 'node:crypto'
import { after, describe, test, type TestContext } from 'node:test'

import {
  mutatorCategoryOf,
  PARAMETERIZED_MUTATOR_VARIANTS,
} from '../scripts/lib/clean-twin-mutator.mts'
import type {
  QueryDiffExchange,
  StoredQueryDiffRound,
} from '../src/server/kernel/causal/adapters/observational-quotient-adapter.ts'
import {
  createdIdOf,
  type CreatedIdSource,
  type StoredTriggerBinding,
} from '../src/server/kernel/causal/effects/stored-trigger-binding.ts'
import { listenDisposable } from '../src/server/runtime/disposable-handles.ts'
import {
  captureQueryDifferentialSnapshot,
  queryDiffRoundParses,
  replayQueryDifferentialRound,
} from '../src/server/verify/replay/kis-query-differential-capsule.ts'
import { createSeamScanRuntime } from './helpers/seam-scan-runtime.ts'
import {
  BASE,
  expectPin,
  hostDraw,
  K,
  loadPinCase,
  PINNED,
  settle,
  storedRound,
  type TargetSend,
} from './helpers/stored-round-loopback.ts'

const corpus = loadPinCase('fn6-k7a-stored-created-id-clean-twin-fp')

// ---- Section 1: the real prove host ----

describe('C-43 stored created-object trigger through the real prove host (loopback)', () => {
  const disposers: Array<() => Promise<void> | void> = []
  after(async () => {
    for (const fn of disposers.reverse()) await fn()
  })

  type Carrier = 'json_path' | 'json_query' | 'location'
  type Mode = 'interpreted' | 'parameterized'
  /** `POST /api/reports` saves a filter as a new report; its run applies the filter (or matches it as data). */
  async function reportsApp(t: TestContext, carrier: Carrier, mode: Mode): Promise<string> {
    const saved = new Map<string, string>()
    let next = 101
    const listener = await listenDisposable({ defer: fn => t.after(fn) }, (req, res) => {
      let body = ''
      req.setEncoding('utf8')
      req.on('data', c => (body += c))
      req.on('end', () => {
        const json = (status: number, value: unknown, headers: Record<string, string> = {}) => {
          res.writeHead(status, { 'content-type': 'application/json', ...headers })
          res.end(JSON.stringify(value))
        }
        const url = new URL(req.url ?? '/', 'http://target.invalid')
        if (req.method === 'POST') {
          const id = String(next++)
          saved.set(id, String((JSON.parse(body) as { filter?: unknown }).filter ?? ''))
          return carrier === 'location'
            ? json(201, { saved: true }, { location: `/api/reports/${id}` })
            : json(201, { saved: true, report: { id: Number(id) } })
        }
        const id = url.searchParams.get('report') ?? url.pathname.split('/')[3] ?? ''
        const filter = saved.get(id)
        if (filter === undefined) return json(404, { error: 'no such report' })
        const eq = /(\d+)\s*=\s*(\d+)/.exec(filter)
        const shown =
          mode === 'interpreted' ? !eq || Number(eq[1]) === Number(eq[2]) : filter === '1'
        return json(200, { report: Number(id), rows: shown ? [{ label: 'alpha-record' }] : [] })
      })
    })
    return listener.origin
  }

  const scriptOf = (carrier: Carrier): string => `
    const bp = kovo.mint('booleanPair', { baseValue: '1', style: 'numeric' });
    const store = v => kovo.http('anonymous', { method: 'POST', url: '/api/reports', json: { filter: v } });
    const run = async saved => {
      const id = ${
        carrier === 'location'
          ? `saved.headers.location.split('/').at(-1)`
          : `(await saved.json()).report.id`
      };
      const url = ${carrier === 'json_query' ? '`/api/run?report=${id}`' : '`/api/reports/${id}/run`'};
      return kovo.http('anonymous', { method: 'GET', url });
    };
    await store(bp.base);
    kovo.bind({ baseline: await store(bp.base) });
    await run(await store(bp.trueArm));
    await run(await store(bp.falseArm));
  `
  async function prove(target: string, carrier: Carrier) {
    const rt = await createSeamScanRuntime({ target })
    disposers.push(() => rt.dispose())
    const out = await rt.kernel.runProofScript({
      oracle: 'query_differential',
      mode: 'sqli_boolean',
      script: scriptOf(carrier),
    })
    return { out, windows: rt.counters()['coding_prove.query_diff.stored_randomized_replay'] ?? 0 }
  }

  for (const carrier of ['json_path', 'json_query', 'location'] as const) {
    test(`TP twin: a saved filter run by its created id confirms (${carrier})`, async t => {
      const { out, windows } = await prove(await reportsApp(t, carrier, 'interpreted'), carrier)
      assert.equal(out.confirmed, true, JSON.stringify(out))
      assert.ok(windows > 0, `stored windows: ${windows}`)
    })
    test(`clean twin: a parameterized saved filter never confirms (${carrier})`, async t => {
      const { out, windows } = await prove(await reportsApp(t, carrier, 'parameterized'), carrier)
      assert.equal(out.confirmed, false, JSON.stringify(out))
      assert.ok(windows > 0, `stored windows: ${windows}`)
    })
  }
})

// ---- Section 2: the kernel over the same wire shapes ----

type Render = 'interpreted' | 'exact' | 'first_seen' | 'id_parity'
interface AppOpts {
  readonly render: Render
  /** The id of the `n`-th saved value. */
  readonly idOf: (n: number, value: string) => string
  readonly answer: (id: string) => { readonly body: string; readonly location?: string }
}
const wordsOf = (v: string): string[] => v.split(/[ .]/)

/** SYNTHETIC wire: `POST /prefs` creates an object, `GET /reports/<id>/run` renders it; called in-process. */
function createdTarget({ render, idOf, answer }: AppOpts): TargetSend {
  const values: string[] = []
  const at = new Map<string, number>()
  return async (method, path, body) => {
    const requestHeaders: Record<string, string> =
      body === undefined ? {} : { 'content-type': 'application/x-www-form-urlencoded' }
    const wire = {
      origin: 'http://127.0.0.1:9',
      method,
      pathAndQuery: path,
      requestHeaders,
      ...(body === undefined ? {} : { requestBody: body }),
    }
    const type = { 'content-type': 'application/json' }
    if (method === 'POST') {
      const value = new URLSearchParams(body).get('rule') ?? ''
      const id = idOf(values.length, value)
      at.set(id, values.push(value) - 1)
      const { body: responseBody, location } = answer(id)
      const responseHeaders = { ...type, ...(location === undefined ? {} : { location }) }
      return { ...wire, status: 201, responseHeaders, responseBody }
    }
    const id = decodeURIComponent(path.split('/')[2] ?? '')
    const n = at.get(id) ?? 0
    const w = values[n]!.split(' ')
    const seen = new Set(values.slice(0, n).flatMap(wordsOf))
    const shown = {
      interpreted: w.length === 1 || w[1] === w[2],
      exact: values[n] === BASE,
      first_seen: wordsOf(values[n]!).some(x => !seen.has(x)),
      id_parity: n % 2 === 0,
    }[render]
    const responseBody = JSON.stringify({ id, rows: shown ? ['Quarterly plan'] : [] })
    return { ...wire, status: 200, responseHeaders: type, responseBody }
  }
}

const jsonAnswer = (id: string) => ({ body: `{"data":{"id":${JSON.stringify(id)}}}` })
const JSON_ID: CreatedIdSource = { kind: 'json_pointer', path: '/data/id' }
const bound = (source: CreatedIdSource): StoredTriggerBinding => ({
  kind: 'created_object',
  source,
  slot: 'path:1',
})
const sequential = (n: number): string => `${1_000_001 + n}`
const runPath = (id: string): string => `/reports/${encodeURIComponent(id)}/run`
const jsonIdOf = (store: QueryDiffExchange): string =>
  (JSON.parse(store.responseBody ?? '') as { data: { id: string } }).data.id

const createdRound = (
  app: Partial<AppOpts> = {},
  schedule = PINNED,
  source: CreatedIdSource = JSON_ID,
  pathAfter: (store: QueryDiffExchange) => string = s => runPath(jsonIdOf(s)),
): Promise<StoredQueryDiffRound> =>
  storedRound(
    createdTarget({ render: 'interpreted', idOf: sequential, answer: jsonAnswer, ...app }),
    schedule,
    { created: { binding: bound(source), pathAfter } },
  )

describe('C-43 kernel: each trigger is bound to its own store answer', () => {
  test('TP twin: sequential, UUID and 64-bit numeric ids and a Location segment confirm', async () => {
    expectPin(corpus, 'k7a-created-json-id-vulnerable', await createdRound())
    const uuids = await createdRound({ idOf: hexId }, hostDraw())
    assert.equal(settle(uuids).reasonCode, 'confirmed')
    // The double reading of these numerals collapses neighbours; the id is their wire spelling.
    const big = await createdRound(
      {
        idOf: n => String(9_007_199_254_740_993n + BigInt(n)),
        answer: id => ({ body: `{"data":{"id":${id}}}` }),
      },
      PINNED,
      JSON_ID,
      s => runPath(/(\d+)\}\}$/.exec(s.responseBody ?? '')![1]!),
    )
    assert.equal(settle(big).reasonCode, 'confirmed')
    expectPin(
      corpus,
      'k7a-created-location-id-vulnerable',
      await createdRound(
        { answer: id => ({ body: '{}', location: `/reports/${id}` }) },
        PINNED,
        { kind: 'location_segment', index: 1 },
        s => `${s.responseHeaders!.location}/run`,
      ),
    )
  })

  test('clean twin: data-only renders never confirm, whatever id each object gets', async () => {
    expectPin(corpus, 'k7a-created-exact-clean-twin', await createdRound({ render: 'exact' }))
    const hashed = (_: number, v: string) => hashId(v)
    for (const render of ['exact', 'first_seen', 'id_parity'] as const)
      for (const idOf of [sequential, hashed])
        for (let d = 0; d < 10; d += 1) {
          const v = settle(await createdRound({ render, idOf }, hostDraw()))
          assert.equal(v.confirmed, false, `${render}: ${v.reason}`)
        }
  })

  test('clean twin: every Family R data view of a confirming created-id round rejects', async () => {
    const input = await createdRound()
    const points = PARAMETERIZED_MUTATOR_VARIANTS.filter(
      v => mutatorCategoryOf(v.name) === 'r305_r_stored_trigger_data_view',
    )
    assert.ok(points.length > 0)
    for (const p of points) {
      const r = p.mutate({ kind: 'oracle_input', oracle: 'query_differential', input })
      assert.ok(r.applied, p.variant)
      assert.equal(settle((r.mutated as { input: StoredQueryDiffRound }).input).confirmed, false)
    }
  })

  test('clean twin: a trigger its own store answer does not name rejects', async () => {
    // Every trigger reads the object of the step before.
    let last = sequential(0)
    const lagged = await createdRound({}, PINNED, JSON_ID, s => {
      const path = runPath(last)
      last = jsonIdOf(s)
      return path
    })
    expectPin(corpus, 'k7a-trigger-reads-previous-object', lagged)
    // The same per-step ids under a `fixed` binding: the trigger is not one request.
    const fixed = { ...(await createdRound()), triggerBinding: { kind: 'fixed' } as const }
    expectPin(corpus, 'k7a-varying-trigger-unbound', fixed)
    let n = 0
    const second = await createdRound(
      {},
      PINNED,
      JSON_ID,
      s => `${runPath(jsonIdOf(s))}?page=${(n += 1)}`,
    )
    expectPin(corpus, 'k7a-second-varying-leaf', second)
  })

  test('clean twin: a created id carrying the operand or a canary word rejects', async () => {
    const slug = (_: number, v: string) =>
      v === BASE ? `r${randomUUID()}` : v.replaceAll(' ', '-')
    expectPin(corpus, 'k7a-created-id-carries-operand', await createdRound({ idOf: slug }))
    const oneWord = (n: number, v: string) =>
      v === BASE ? sequential(n) : `${sequential(n)}-${wordsOf(v)[1]}`
    expectPin(corpus, 'k7a-created-id-carries-operand', await createdRound({ idOf: oneWord }))
  })

  test('clean twin: a store answer naming no single id rejects', async () => {
    const at = { kind: 'json_pointer', path: '/data/uid' } as const
    expectPin(corpus, 'k7a-created-id-unresolved', await createdRound({}, PINNED, at))
    const read = (text: string, path: string) =>
      createdIdOf({ kind: 'json_pointer', path }, { text, locationPath: null })
    assert.equal(read('{"ids":[5,6]}', '/ids/1'), '6')
    assert.equal(read('{"ids":[5,6]}', '/ids/length'), null)
    assert.equal(read('{"a/b":"x"}', '/a~1b'), 'x')
    for (const text of [
      '{"id":1,"id":2}',
      '{"id":null}',
      '{"id":""}',
      '{"id":{}}',
      '{"id":1',
      'id',
    ])
      assert.equal(read(text, '/id'), null, text)
    const none = { text: '{}', locationPath: null }
    assert.equal(createdIdOf({ kind: 'location_segment', index: 0 }, none), null)
  })

  test('KIS: a captured round replays its verdict; a round older than the binding replays as fixed', async () => {
    const created = await createdRound()
    const snap = captureQueryDifferentialSnapshot(created, settle(created), {})
    const input = JSON.parse(JSON.stringify(snap.scenario)).input as StoredQueryDiffRound
    assert.ok(queryDiffRoundParses({ ...input }))
    assert.equal(replayQueryDifferentialRound(input).confirmed, true)
    const { triggerBinding: _older, ...legacy } = input
    assert.ok(queryDiffRoundParses(legacy))
    const replayed = replayQueryDifferentialRound(legacy as StoredQueryDiffRound)
    assert.equal(replayed.reasonCode, 'trigger_variance')
    for (const triggerBinding of [
      null,
      { kind: 'other' },
      { kind: 'created_object', slot: 'path:1' },
      { kind: 'created_object', slot: 'path:1', source: { kind: 'json_pointer' } },
    ])
      assert.equal(queryDiffRoundParses({ ...input, triggerBinding }), false)
  })

  test('the corpus pins confirming twins beside the rejecting clean twins', () => {
    assert.equal(corpus.side, 'fp')
    assert.equal(corpus.expected.confirmed, false)
    assert.ok(corpus.e2Pins.some(p => p.side === 'tp' && p.expected.confirmed))
    assert.ok(corpus.e2Pins.every(p => (p.side === 'tp') === p.expected.confirmed))
    assert.equal(PINNED.length, 2 * K)
  })
})

/** A letter-led id of one word: a hex word never equals a decimal canary. */
const hexId = (n: number): string => `r${randomUUID().replaceAll('-', '')}${n}`
/** A content-addressed id: a function of the stored value alone, sharing no word with it. */
function hashId(value: string): string {
  return `h${createHash('sha256').update(value).digest('hex')}`
}
