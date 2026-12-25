/**
 * The extended real-world recall-killer wire mutators (`tests/helpers/tp-scenarios/recall-killer-mutators-extended.ts`).
 *
 * - Unit: the 18-mutator registry (unique ids, disjoint from the base eight), every applicable (mutation, passing seed)
 *   plan compiles (single and composed stacks), the pure plan transforms re-address only what they declare (pointer
 *   prefixes, `Location` adoption, nested prefixes, XSRF bootstrap), and the wire decorators rewrite only the
 *   responses they declare.
 * - Loopback (real seam pool -> broker -> prove host -> untouched kernel): every extended mutator, alone and in
 *   composed stacks, fires on the wire over real passing seeds and keeps every clean twin rejected (0 clean-twin FP).
 */
import assert from 'node:assert/strict'
import { after, describe, test } from 'node:test'

import { ModuleWorkerPool } from './helpers/module-worker-pool.ts'
import { compileProofScript, type ProofStep } from './helpers/quirk-kit/proof-plan.ts'
import { jsonResponse, type QuirkHandler, type QuirkRequest } from './helpers/quirk-kit/types.ts'
import { type RecallFuzzLane, runRecallFuzzLane } from './helpers/recall-fuzz-lane.ts'
import {
  loadScenarioCatalog,
  planOf,
  type RecordRecipe,
  recipeOf,
  type ScenarioEntry,
} from './helpers/tp-scenarios/record-cell.ts'
import {
  EXTENDED_RECALL_KILLER_MUTATORS,
  EXTENDED_RECALL_MUTATOR_IDS,
} from './helpers/tp-scenarios/recall-killer-mutators-extended.ts'
import {
  mergeRecallReports,
  type MutationServeContext,
  mutatePlan,
  mutationApplies,
  passingCandidates,
  RECALL_KILLER_MUTATORS,
  RECALL_MUTATOR_IDS,
  type RecallFuzzReport,
  type RecallKillerMutator,
  type RecallMutation,
  singleMutation,
  summarize,
} from './helpers/tp-scenarios/recall-killer-mutators.ts'

const seeds = passingCandidates(loadScenarioCatalog())
const recipeOfSeed = (e: ScenarioEntry): RecordRecipe => {
  const r = recipeOf(e)
  if (r.kind !== 'runnable') throw new Error(`${e.stem} not runnable`)
  return r.recipe
}
const seedWhere = (f: (r: RecordRecipe) => boolean): ScenarioEntry => {
  const e = seeds.find(s => f(recipeOfSeed(s)))
  if (e === undefined) throw new Error('no passing seed matches')
  return e
}
const jsonRead = seedWhere(
  r =>
    r.bodyCodec === 'json' && r.oracle === 'cross_tenant_read' && r.wire.idLocation === 'canonical',
)
const jsonWrite = seedWhere(r => r.bodyCodec === 'json' && r.oracle === 'cross_tenant_write')
const formPrg = seedWhere(r => r.wire.idEcho === 'location-header')

const byId = (id: string): RecallKillerMutator => {
  const m = [...EXTENDED_RECALL_KILLER_MUTATORS, ...RECALL_KILLER_MUTATORS].find(x => x.id === id)
  if (m === undefined) throw new Error(`unknown mutator ${id}`)
  return m
}
/** `a+b` composes `a` (inner) and `b` (outer), over the extended and base registries together. */
const compose = (spec: string): RecallMutation => {
  const mutators = spec.split('+').map(byId)
  return { id: mutators.map(m => m.id).join('+'), mutators }
}
const STACKS = [
  'prefixed_opaque_record_id+multi_hop_nested_parent_path',
  'http_201_empty_write_ack+graphql_200_errors_envelope',
  'snake_camel_field_key_drift+etag_and_noisy_trace_headers+double_submit_xsrf_header',
  'nested_pagination_envelope+masked_sibling_field_disclosure+rate_limit_302_login_denial',
  'http200_error_envelope_with_trace_id+custom_auth_header_variant+http_204_no_content_write',
].map(compose)

const httpRequests = (steps: readonly ProofStep[]) =>
  steps.flatMap(s => (s.kind === 'http' || s.kind === 'defer' ? [s.request] : []))
const adoptSources = (steps: readonly ProofStep[]) =>
  steps.flatMap(s => (s.kind === 'capture' && s.value.kind === 'adopt' ? [s.value.source] : []))

describe('extended recall-killer mutators (unit)', () => {
  test('the registry ships >= 18 uniquely named mutators, disjoint from the base eight', () => {
    const ids = EXTENDED_RECALL_KILLER_MUTATORS.map(m => m.id)
    assert.ok(ids.length >= 18, `only ${ids.length} extended mutators`)
    assert.deepEqual(ids, [...EXTENDED_RECALL_MUTATOR_IDS])
    assert.equal(new Set(ids).size, ids.length)
    for (const id of ids) assert.ok(!(RECALL_MUTATOR_IDS as readonly string[]).includes(id), id)
  })

  test('every applicable (mutation, passing seed) plan compiles; composed stacks too', () => {
    assert.ok(seeds.length >= 3, `expected passing seeds, got ${seeds.length}`)
    let compiled = 0
    for (const e of seeds) {
      const recipe = recipeOfSeed(e)
      for (const m of [...EXTENDED_RECALL_KILLER_MUTATORS.map(singleMutation), ...STACKS]) {
        if (!mutationApplies(m, recipe)) continue
        const script = compileProofScript(mutatePlan(m, recipe), {
          oracle: recipe.oracle,
          bodyCodec: recipe.bodyCodec,
        })
        assert.ok(script.script.length > 0)
        compiled += 1
      }
    }
    assert.ok(compiled >= seeds.length * 10, `compiled ${compiled}`)
  })

  test('pointer / Location plan transforms re-address only the adopted id', () => {
    const recipe = recipeOfSeed(jsonRead)
    const base = adoptSources(planOf(recipe))
    assert.deepEqual(base, [{ from: 'body', pointer: '/id' }])
    assert.deepEqual(adoptSources(mutatePlan(compose('graphql_200_errors_envelope'), recipe)), [
      { from: 'body', pointer: '/data/node/id' },
    ])
    assert.deepEqual(adoptSources(mutatePlan(compose('snake_camel_field_key_drift'), recipe)), [
      { from: 'body', pointer: '/recordId' },
    ])
    const route = recipe.substrate.route.length
    for (const id of ['http_201_empty_write_ack', 'http_303_see_other_write'])
      assert.deepEqual(adoptSources(mutatePlan(compose(id), recipe)), [
        { from: 'location', pathIndex: route },
      ])
    // Composition order: the outer envelope prefixes whatever pointer the inner drift produced.
    assert.deepEqual(
      adoptSources(
        mutatePlan(compose('snake_camel_field_key_drift+graphql_200_errors_envelope'), recipe),
      ),
      [{ from: 'body', pointer: '/data/node/recordId' }],
    )
    for (const id of ['http_201_empty_write_ack', 'graphql_200_errors_envelope'])
      assert.equal(byId(id).applies(recipeOfSeed(formPrg)), false)
  })

  test('multi_hop_nested_parent_path prefixes every route and shifts the Location adopt index', () => {
    const recipe = recipeOfSeed(formPrg)
    const steps = mutatePlan(compose('multi_hop_nested_parent_path'), recipe)
    const tenant = recipe.substrate.owner.tenantId
    for (const r of httpRequests(steps)) {
      assert.equal(r.url.route[0], 'org')
      assert.deepEqual(r.url.route[1], { kind: 'lit', value: tenant })
      assert.equal(r.url.route[2], 'project')
      assert.equal(r.url.route[4], 'items')
    }
    const shift = 5 - recipe.substrate.route.length
    const index = (s: readonly ProofStep[]) =>
      adoptSources(s).flatMap(x => (x.from === 'location' ? [x.pathIndex] : []))
    assert.deepEqual(
      index(steps),
      index(planOf(recipe)).map(i => i + shift),
    )
  })

  test('double_submit_xsrf_header bootstraps each writer once and hands CSRF custody to the host', () => {
    const recipe = recipeOfSeed(jsonWrite)
    const m = byId('double_submit_xsrf_header')
    assert.equal(m.jar, 'round_jar')
    const reqs = httpRequests(mutatePlan(compose(m.id), recipe))
    const boots = reqs.filter(r => r.method === 'GET' && r.url.route.join('/') === 'api/sessions')
    const writers = new Set(reqs.filter(r => r.method !== 'GET').map(r => r.persona))
    assert.equal(boots.length, writers.size)
    for (const r of reqs.filter(r => r.method !== 'GET')) assert.equal(r.csrf, 'auto')
  })

  test('wire decorators rewrite only the responses they declare', async () => {
    const recipe = recipeOfSeed(jsonRead)
    const token = 'tok-test'
    const cell = {
      tokens: new Map([[token, { id: 'b_admin', tenantId: 'org_b', role: 'admin' } as const]]),
      personas: [],
    }
    let fired = 0
    const ctx: MutationServeContext = { recipe, mode: 'clean', cell, fire: () => void (fired += 1) }
    const req = (method: string, auth: boolean): QuirkRequest => ({
      method,
      url: '/api/records/x',
      headers: auth ? { authorization: `Bearer ${token}` } : {},
      body: Buffer.alloc(0),
    })
    const forbidden: QuirkHandler = async () => jsonResponse(403, { error: 'forbidden' })
    const record: QuirkHandler = async () => jsonResponse(200, { id: 'x', body: 'a,"b"<c>' })
    const serve = (id: string, inner: QuirkHandler) => byId(id).serve(inner, ctx)
    const text = async (h: QuirkHandler, r: QuirkRequest) => {
      const res = await h(r)
      return { status: res.status, headers: res.headers, body: res.body.toString('utf8') }
    }

    const gql = await text(serve('graphql_200_errors_envelope', forbidden), req('GET', true))
    assert.equal(gql.status, 200)
    assert.deepEqual(JSON.parse(gql.body), {
      errors: [{ message: 'Forbidden', extensions: { code: 'FORBIDDEN' } }],
      data: null,
    })
    assert.deepEqual(
      JSON.parse((await text(serve('graphql_200_errors_envelope', record), req('GET', true))).body),
      {
        data: { node: { id: 'x', body: 'a,"b"<c>' } },
      },
    )
    const bad = await text(serve('http_400_body_denial', forbidden), req('GET', true))
    assert.deepEqual([bad.status, JSON.parse(bad.body)], [400, { error: 'not_allowed' }])
    const login = await text(serve('rate_limit_302_login_denial', forbidden), req('GET', true))
    assert.equal(login.status, 302)
    assert.equal(login.headers['location'], '/login?next=%2Fapi%2Frecords%2Fx')
    const drf = serve('custom_auth_header_variant', forbidden)
    assert.equal((await text(drf, req('GET', true))).status, 403)
    const challenged = await text(drf, req('GET', false))
    assert.equal(challenged.status, 401)
    assert.equal(challenged.headers['www-authenticate'], 'Token realm="api"')

    // Read reshapers touch successful GET reads only (a write ack keeps its JSON id).
    assert.equal(
      (await text(serve('csv_export_body', record), req('POST', true))).body,
      '{"id":"x","body":"a,\\"b\\"<c>"}',
    )
    assert.equal(
      (await text(serve('csv_export_body', record), req('GET', true))).body,
      'id,body\r\nx,"a,""b""<c>"\r\n',
    )
    const xml = await text(serve('xml_envelope_body', record), req('GET', true))
    assert.match(xml.body, /<record><id>x<\/id><body>a,&quot;b&quot;&lt;c&gt;<\/body><\/record>$/)
    const html = await text(serve('html_ssr_table_wrapper', record), req('GET', true))
    assert.match(String(html.headers['content-type']), /text\/html/)
    assert.match(html.body, /<tr><th scope="row">id<\/th><td>x<\/td><\/tr>/)
    const array = await text(serve('top_level_json_array_read', record), req('GET', true))
    assert.deepEqual(JSON.parse(array.body), [{ id: 'x', body: 'a,"b"<c>' }])
    const page = await text(serve('nested_pagination_envelope', record), req('GET', true))
    assert.deepEqual(JSON.parse(page.body).items, [{ id: 'x', body: 'a,"b"<c>' }])
    for (const id of [
      'csv_export_body',
      'top_level_json_array_read',
      'masked_sibling_field_disclosure',
    ])
      assert.equal((await text(serve(id, forbidden), req('GET', true))).status, 403)
    const noisy = await text(serve('etag_and_noisy_trace_headers', record), req('GET', true))
    assert.match(String(noisy.headers['etag']), /^W\/"[0-9a-f]{16}"$/)
    assert.equal(typeof noisy.headers['x-trace-id'], 'string')
    assert.equal(fired, 11)
  })
})

describe('extended recall-killer mutators (loopback, untouched kernel)', () => {
  const picked = [jsonRead, jsonWrite, formPrg]
  const singles = EXTENDED_RECALL_KILLER_MUTATORS.map(singleMutation)
  const workers = new ModuleWorkerPool<RecallFuzzLane, RecallFuzzReport>(
    new URL('./helpers/recall-fuzz-lane.ts', import.meta.url).href,
    'runRecallFuzzLane',
    { ...process.env },
  )
  const stop = new AbortController()
  after(async () => {
    stop.abort()
    await workers.close()
  })

  /**
   * One lane per seed, each running every mutation either case asserts on, so a seed is baselined once for the whole
   * file. The first lane runs on this thread (its module graph is already loaded), the other two on worker threads.
   */
  const runLanes = async (): Promise<RecallFuzzReport> => {
    const ids = (ms: readonly RecallMutation[]) => ms.map(m => m.id)
    const onWorker = (lane: RecallFuzzLane) => workers.run(lane, stop.signal)
    const [write, form, read] = await Promise.all([
      onWorker({ seed: jsonWrite.stem, mutations: ids([...singles, ...STACKS]) }),
      onWorker({ seed: formPrg.stem, mutations: ids(singles) }),
      runRecallFuzzLane({ seed: jsonRead.stem, mutations: ids([...singles, ...STACKS]) }),
    ])
    return mergeRecallReports([read, write, form])
  }
  let lanes: Promise<RecallFuzzReport> | undefined
  /** The shared run's report, narrowed to the cells of `mutations`. */
  const reportOf = async (mutations: readonly RecallMutation[]): Promise<RecallFuzzReport> => {
    const whole = await (lanes ??= runLanes())
    const ids = new Set(mutations.map(m => m.id))
    const cells = whole.cells.filter(c => ids.has(c.mutation))
    return { ...whole, mutations: [...ids], cells, ...summarize(cells) }
  }

  test('every extended mutator fires over >= 2 real passing seeds with zero clean-twin FP', async () => {
    const report = await reportOf(singles)
    assert.deepEqual(report.baselineMisses, [])
    assert.deepEqual(
      report.seeds,
      picked.map(e => e.stem),
    )
    assert.equal(report.cleanTwinFps.length, 0, JSON.stringify(report.cleanTwinFps))
    assert.deepEqual(report.invalid, [])
    for (const m of EXTENDED_RECALL_KILLER_MUTATORS) {
      const cells = report.cells.filter(c => c.mutation === m.id)
      assert.ok(new Set(cells.map(c => c.seed)).size >= 1, `${m.id} applied to no seed`)
      assert.ok(
        cells.some(c => c.fired > 0),
        `${m.id} never fired`,
      )
    }
    // A discovery is a kernel recall gap: never a host / script failure of a mis-addressed plan.
    for (const d of report.discoveries) assert.equal(d.hop, 'kernel', JSON.stringify(d))
    const keys = report.discoveries.map(d => `${d.mutation}\0${d.rejectCode}`)
    assert.equal(new Set(keys).size, keys.length)
  })

  test('composed stacks (extended + base) fire and keep every clean twin rejected', async () => {
    const report = await reportOf(STACKS)
    assert.deepEqual(report.baselineMisses, [])
    assert.equal(report.cleanTwinFps.length, 0, JSON.stringify(report.cleanTwinFps))
    assert.deepEqual(report.invalid, [])
    for (const m of STACKS)
      assert.ok(
        report.cells.some(c => c.mutation === m.id && c.fired > 0),
        `${m.id} never fired`,
      )
    for (const d of report.discoveries) assert.equal(d.hop, 'kernel', JSON.stringify(d))
  })
})
