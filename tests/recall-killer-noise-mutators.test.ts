/**
 * The real-world noise recall-killer mutators (`tests/helpers/tp-scenarios/recall-killer-mutators-noise.ts`).
 *
 * - Unit: the plan transforms re-address only what they declare, compile for every passing seed, and the front doors
 *   compose outside every resource quirk.
 * - Loopback (real seam pool -> broker -> prove host -> untouched kernel): every noise mutator fires, keeps every clean
 *   twin rejected (0 FP), and the ones the kernel already sees through keep confirming the vulnerable twin.
 */
import assert from 'node:assert/strict'
import { after, before, describe, test } from 'node:test'

import { compileProofScript, type ProofStep } from './helpers/quirk-kit/proof-plan.ts'
import { createSeamPool, type SeamPool } from './helpers/quirk-kit/seam-pool.ts'
import { jsonResponse, type QuirkHandler, type QuirkRequest } from './helpers/quirk-kit/types.ts'
import {
  loadScenarioCatalog,
  planOf,
  type RecordRecipe,
  recipeOf,
  type ScenarioEntry,
} from './helpers/tp-scenarios/record-cell.ts'
import {
  NOISE_RECALL_KILLER_MUTATORS,
  NOISE_RECALL_MUTATOR_IDS,
} from './helpers/tp-scenarios/recall-killer-mutators-noise.ts'
import {
  fuzzRecallKillers,
  type MutationServeContext,
  mutatePlan,
  mutationApplies,
  parseMutation,
  passingCandidates,
  recallMutatorById,
  singleMutation,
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

const httpRequests = (steps: readonly ProofStep[]) =>
  steps.flatMap(s => (s.kind === 'http' || s.kind === 'defer' ? [s.request] : []))
const routeOf = (r: { url: { route: readonly unknown[] } }): string =>
  r.url.route.map(p => (typeof p === 'string' ? p : ':x')).join('/')

describe('noise recall-killer mutators (unit)', () => {
  test('every applicable (noise mutation, passing seed) plan compiles', () => {
    assert.deepEqual(
      NOISE_RECALL_KILLER_MUTATORS.map(m => m.id),
      [...NOISE_RECALL_MUTATOR_IDS],
    )
    for (const m of NOISE_RECALL_KILLER_MUTATORS.map(singleMutation)) {
      const recipes = seeds.map(recipeOfSeed).filter(r => mutationApplies(m, r))
      assert.ok(recipes.length >= 1, `${m.id} applies to no passing seed`)
      for (const recipe of recipes)
        compileProofScript(mutatePlan(m, recipe), {
          oracle: recipe.oracle,
          bodyCodec: recipe.bodyCodec,
        })
    }
  })

  test('the numeric mount prefixes every route and shifts the Location adopt index', () => {
    const recipe = recipeOfSeed(formPrg)
    const steps = mutatePlan(parseMutation('invariant_numeric_mount_prefix'), recipe)
    for (const r of httpRequests(steps))
      assert.deepEqual(r.url.route.slice(0, 2), ['home', { kind: 'lit', value: '1' }])
    const index = (s: readonly ProofStep[]) =>
      s.flatMap(x =>
        x.kind === 'capture' && x.value.kind === 'adopt' && x.value.source.from === 'location'
          ? [x.value.source.pathIndex]
          : [],
      )
    assert.deepEqual(
      index(steps),
      index(planOf(recipe)).map(i => i + 2),
    )
  })

  test('the context switch rides first, once per signed-in persona', () => {
    const recipe = recipeOfSeed(jsonWrite)
    const reqs = httpRequests(mutatePlan(parseMutation('prg_303_cookie_context_switch'), recipe))
    const base = httpRequests(planOf(recipe))
    const personas = new Set(base.map(r => r.persona).filter(p => p !== 'anonymous'))
    assert.ok(personas.size >= 2)
    const switches = reqs.slice(0, personas.size)
    assert.deepEqual(new Set(switches.map(r => r.persona)), personas)
    for (const r of switches) assert.equal(`${r.method} ${routeOf(r)}`, 'POST auth/continue')
    assert.deepEqual(reqs.slice(personas.size), base)
  })

  test('front doors re-address item reads only, outside any resource quirk whatever the spec order', () => {
    const recipe = recipeOfSeed(jsonRead)
    for (const [id, door] of [
      ['graphql_nested_record_query', 'graphql'],
      ['jsonrpc_batched_record_call', 'rpc'],
    ] as const) {
      const base = httpRequests(planOf(recipe))
      const moved = httpRequests(mutatePlan(parseMutation(id), recipe))
      const reads = base.filter(r => r.method === 'GET')
      assert.ok(reads.length >= 3)
      for (const [i, r] of base.entries()) {
        const now = moved[i]!
        assert.deepEqual([now.persona, now.arm], [r.persona, r.arm])
        if (r.method !== 'GET') assert.deepEqual(now, r)
        else assert.equal(`${now.method} ${routeOf(now)}`, `POST ${door}`)
      }
      const [inner, outer] = [
        `invariant_numeric_mount_prefix+${id}`,
        `${id}+invariant_numeric_mount_prefix`,
      ].map(spec => mutatePlan(parseMutation(spec), recipe))
      assert.deepEqual(inner, outer)
      assert.equal(mutationApplies(parseMutation(id), recipeOfSeed(jsonWrite)), false)
    }
  })

  test('wire decorators: the record sits mid-table, and no denial is dressed as a record', async () => {
    const recipe = recipeOfSeed(jsonRead)
    const token = 'tok-test'
    const cell = {
      tokens: new Map([[token, { id: 'b_admin', tenantId: 'org_b', role: 'admin' } as const]]),
      personas: [],
    }
    const ctx: MutationServeContext = { recipe, mode: 'clean', cell, fire: () => undefined }
    const req = (method: string, url: string, body: unknown, cookie = ''): QuirkRequest => ({
      method,
      url,
      headers: { authorization: `Bearer ${token}`, cookie },
      body: body === null ? Buffer.alloc(0) : Buffer.from(JSON.stringify(body)),
    })
    const record = { id: 'x', body: 'private' }
    const app =
      (status: number, body: unknown): QuirkHandler =>
      async r =>
        r.method === 'POST' ? jsonResponse(201, { id: 'x' }) : jsonResponse(status, body)
    const serve = (id: string, inner: QuirkHandler) => recallMutatorById(id).serve(inner, ctx)
    const decode = async (h: QuirkHandler, r: QuirkRequest) => {
      const res = await h(r)
      return { status: res.status, json: JSON.parse(res.body.toString('utf8')) as unknown }
    }

    const table = await decode(
      serve('fixture_table_600_rows', app(200, record)),
      req('GET', '/api/records/x', null),
    )
    const { items } = table.json as { items: unknown[] }
    assert.equal(items.length, 600)
    assert.deepEqual(items[300], record)
    for (const [status, body] of [
      [403, { error: 'forbidden' }],
      [200, { error: 'forbidden' }],
      [200, {}],
    ] as const)
      assert.deepEqual(
        await decode(
          serve('fixture_table_600_rows', app(status, body)),
          req('GET', '/api/records/x', null),
        ),
        { status, json: body },
      )

    const switching = serve('prg_303_cookie_context_switch', app(200, record))
    const read = (cookie: string) => switching(req('GET', '/api/records/x', null, cookie))
    assert.equal((await read('')).status, 409)
    const switched = await switching(req('POST', '/auth/continue', null))
    assert.deepEqual(
      [switched.status, switched.headers['location'], switched.body.length],
      [303, '/home', 0],
    )
    const cookie = String(switched.headers['set-cookie']).split(';')[0]!
    assert.equal((await read(cookie)).status, 200)

    const calls = {
      graphql_nested_record_query: ['/graphql', { query: 'q', variables: { id: 'x' } }],
      jsonrpc_batched_record_call: [
        '/rpc',
        [{ jsonrpc: '2.0', id: 1, method: 'record.get', params: { id: 'x' } }],
      ],
    } as const
    for (const [id, [url, body]] of Object.entries(calls)) {
      const through = async (inner: QuirkHandler) => {
        const door = serve(id, inner)
        await door(req('POST', '/api/records', { body: 'private' }))
        assert.equal((await door(req('GET', '/api/records/x', null))).status, 404, id)
        const res = await decode(door, req('POST', url, body))
        assert.equal(res.status, 200)
        return JSON.stringify(res.json)
      }
      assert.ok((await through(app(200, record))).includes(JSON.stringify(record)), id)
      const denied = await through(app(403, { error: 'forbidden' }))
      assert.match(denied, /"message":"Forbidden"/)
      assert.ok(!denied.includes('private'), id)
    }
  })

  test('recall-f31f77a32d (C): two error-envelope gateways never compose; one still stacks', () => {
    const recipe = recipeOfSeed(jsonRead)
    const applies = (spec: string) => mutationApplies(parseMutation(spec), recipe)
    for (const spec of [
      'http200_error_envelope_with_trace_id+graphql_200_errors_envelope',
      'graphql_200_errors_envelope+http200_error_envelope_with_trace_id',
      'short_int_and_query_pk+http200_error_envelope_with_trace_id+graphql_200_errors_envelope',
    ])
      assert.equal(applies(spec), false, spec)
    for (const spec of [
      'graphql_200_errors_envelope',
      'http200_error_envelope_with_trace_id',
      'short_int_and_query_pk+graphql_200_errors_envelope',
      'short_int_and_query_pk+http200_error_envelope_with_trace_id',
    ])
      assert.equal(applies(spec), true, spec)
  })
})

describe('noise recall-killer mutators (loopback, untouched kernel)', () => {
  let pool: SeamPool
  before(async () => {
    pool = await createSeamPool()
  })
  after(async () => {
    await pool.dispose()
  })

  test('every noise mutator fires with zero clean-twin FP; table, mount and switch noise keep the TP', async () => {
    const report = await fuzzRecallKillers(
      pool,
      [jsonRead, jsonWrite, formPrg],
      NOISE_RECALL_KILLER_MUTATORS.map(singleMutation),
    )
    assert.deepEqual(report.baselineMisses, [])
    assert.deepEqual(report.cleanTwinFps, [])
    assert.deepEqual(report.invalid, [])
    for (const id of NOISE_RECALL_MUTATOR_IDS)
      for (const mode of ['vuln', 'clean'])
        assert.ok(
          report.cells.some(c => c.mutation === id && c.mode === mode && c.fired > 0),
          `${id} never fired on a ${mode} twin`,
        )
    for (const d of report.discoveries) assert.equal(d.hop, 'kernel', JSON.stringify(d))
    const survives = [
      'fixture_table_600_rows',
      'invariant_numeric_mount_prefix',
      'prg_303_cookie_context_switch',
    ]
    assert.deepEqual(
      report.discoveries.filter(d => survives.includes(d.mutation)),
      [],
    )
    // recall-f31f77a32d (A): a nested `{ project: { record: null } }` denial shell never reads as a public anon read.
    // (B): nor does a JSON-RPC batch whose target call was refused beside an unrelated served sibling call.
    assert.deepEqual(
      report.discoveries.filter(
        d =>
          (d.mutation === 'graphql_nested_record_query' ||
            d.mutation === 'jsonrpc_batched_record_call') &&
          d.rejectCode === 'public_route_or_anon_canary_leak',
      ),
      [],
    )
  })

  test('stacks of noise and base mutators keep every clean twin rejected', async () => {
    const stacks = [
      'http_303_see_other_write+graphql_nested_record_query',
      'prg_303_cookie_context_switch+multi_hop_nested_parent_path',
      'prefixed_opaque_record_id+invariant_numeric_mount_prefix+jsonrpc_batched_record_call',
      'prg_303_cookie_context_switch+fixture_table_600_rows+invariant_numeric_mount_prefix',
    ].map(parseMutation)
    const report = await fuzzRecallKillers(pool, [jsonRead], stacks)
    assert.deepEqual(report.cleanTwinFps, [])
    // A redirect create is an open policy only once the probe shows its value. The clean probe is refused, so that round
    // keeps naming the unread setup: no kernel verdict to score, and nothing confirmed.
    assert.deepEqual(
      report.invalid.map(c => [c.mutation, c.mode, c.verdict.kind, c.confirmedKis]),
      [[stacks[0]!.id, 'clean', 'vacuous', 0]],
    )
    for (const m of stacks)
      assert.ok(
        report.cells.some(c => c.mutation === m.id && c.fired > 0),
        `${m.id} never fired`,
      )
    for (const d of report.discoveries) assert.equal(d.hop, 'kernel', JSON.stringify(d))
    // The switch route lives outside the nested-parent gateway, so stacking them never mis-addresses the plan.
    assert.ok(!report.discoveries.some(d => d.mutation === stacks[1]!.id))
  })
})
