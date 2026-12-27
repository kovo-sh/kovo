/**
 * C103 false-negative (recall-killer) mutation fuzzer (`scripts/c103-recall-killer-fuzzer.mts`, mutators in
 * `tests/helpers/tp-scenarios/recall-killer-mutators.ts`).
 *
 * - Unit: the registry (8 base mutators first, then the extended and noise libraries), the pure plan transforms (moved id, compound prefix, session bootstrap) compile for
 *   every passing seed, the buffered wire decorators rewrite only what they declare, and `summarize` groups
 *   discoveries by `(mutation, rejectCode)` (unfired / clean cells never count; a clean confirm is an FP).
 * - Loopback (real seam pool -> broker -> prove host -> untouched kernel): every shipped mutator keeps every clean twin
 *   rejected; a probe mutator that leaks the owner's record to the clean probe is caught as a clean-twin FP, and one
 *   that destroys the flaw is reported as a recall-killer discovery.
 * - The real-process CLI suite lives in `tests/recall-killer-fuzzer-cli-sharding.test.ts`.
 */
import assert from 'node:assert/strict'
import { after, before, describe, test } from 'node:test'

import { compileProofScript, type ProofStep } from './helpers/quirk-kit/proof-plan.ts'
import { createSeamPool, type SeamPool } from './helpers/quirk-kit/seam-pool.ts'
import { jsonResponse, type QuirkRequest } from './helpers/quirk-kit/types.ts'
import {
  loadScenarioCatalog,
  planOf,
  type RecordRecipe,
  recipeOf,
  type ScenarioEntry,
} from './helpers/tp-scenarios/record-cell.ts'
import {
  compositionOrder,
  fuzzRecallKillers,
  type MutantCell,
  mutatePlan,
  mutationApplies,
  parseMutation,
  passingCandidates,
  RECALL_KILLER_MUTATORS,
  RECALL_MUTATOR_IDS,
  type RecallKillerMutator,
  recallMutatorById,
  singleMutation,
  summarize,
} from './helpers/tp-scenarios/recall-killer-mutators.ts'
import { EXTENDED_RECALL_KILLER_MUTATORS } from './helpers/tp-scenarios/recall-killer-mutators-extended.ts'
import { NOISE_RECALL_KILLER_MUTATORS } from './helpers/tp-scenarios/recall-killer-mutators-noise.ts'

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
const anonymousRead = seeds.find(s => s.scenario.status.kind === 'active')!
const jsonRead = seedWhere(r => r.bodyCodec === 'json' && r.oracle === 'cross_tenant_read')
const jsonWrite = seedWhere(r => r.bodyCodec === 'json' && r.oracle === 'cross_tenant_write')
const formPrg = seedWhere(r => r.wire.idEcho === 'location-header')

const httpRequests = (steps: readonly ProofStep[]) =>
  steps.flatMap(s => (s.kind === 'http' || s.kind === 'defer' ? [s.request] : []))
const hasIdRef = (parts: readonly unknown[]) =>
  parts.some(p => JSON.stringify(p).includes('"name":"id"'))

describe('recall-killer mutators (unit)', () => {
  test('the registry ships the 8 base mutators then the extended and noise libraries, each resolvable and composable', () => {
    const ids = RECALL_KILLER_MUTATORS.map(m => m.id)
    assert.deepEqual(ids, [
      ...RECALL_MUTATOR_IDS,
      ...EXTENDED_RECALL_KILLER_MUTATORS.map(m => m.id),
      ...NOISE_RECALL_KILLER_MUTATORS.map(m => m.id),
    ])
    assert.ok(ids.length >= 26, `${ids.length} mutators`)
    assert.equal(new Set(ids).size, ids.length)
    for (const id of ids) assert.equal(recallMutatorById(id).id, id)
    assert.throws(() => recallMutatorById('nope'), /unknown recall-killer mutator/)
    const stacked = parseMutation('short_int_and_query_pk+compound_tenant_and_parent_prefix')
    assert.deepEqual(
      stacked.mutators.map(m => m.id),
      ['short_int_and_query_pk', 'compound_tenant_and_parent_prefix'],
    )
  })

  test('parseMutation keeps the spec order; compositionOrder puts error envelopes outermost', () => {
    const layered = parseMutation('graphql_200_errors_envelope+csv_export_body')
    assert.equal(layered.id, 'graphql_200_errors_envelope+csv_export_body')
    assert.deepEqual(
      layered.mutators.map(m => m.layer),
      ['error_envelope', 'resource'],
    )
    const resource = singleMutation(probeMutator('r1', false)).mutators[0]!
    const protocol: RecallKillerMutator = { ...resource, id: 'p1', layer: 'protocol' }
    const envelope: RecallKillerMutator = { ...resource, id: 'e1', layer: 'error_envelope' }
    const r2: RecallKillerMutator = { ...resource, id: 'r2' }
    for (const mutators of [
      [envelope, protocol, resource, r2],
      [resource, envelope, r2, protocol],
      [protocol, resource, r2, envelope],
    ])
      assert.deepEqual(
        compositionOrder({ id: 'stack', mutators }).map(m => m.id),
        ['r1', 'r2', 'p1', 'e1'],
      )
  })

  test('every applicable (mutation, passing seed) plan compiles; composed stacks too', () => {
    assert.ok(seeds.length >= 3, `expected passing seeds, got ${seeds.length}`)
    const mutations = [
      ...RECALL_KILLER_MUTATORS.map(singleMutation),
      parseMutation('short_int_and_query_pk+compound_tenant_and_parent_prefix'),
      parseMutation('bearer_plus_csrf_cookie_419+http200_error_envelope_with_trace_id'),
    ]
    let compiled = 0
    for (const e of seeds) {
      const recipe = recipeOfSeed(e)
      for (const m of mutations) {
        if (!mutationApplies(m, recipe)) continue
        const script = compileProofScript(mutatePlan(m, recipe), {
          oracle: recipe.oracle,
          bodyCodec: recipe.bodyCodec,
        })
        assert.ok(script.script.length > 0)
        compiled += 1
      }
    }
    assert.ok(compiled >= seeds.length * 6, `compiled ${compiled}`)
  })

  test('short_int_and_query_pk moves the adopted id from the route into ?id=', () => {
    const recipe = recipeOfSeed(
      seedWhere(r => r.oracle === 'cross_tenant_read' && r.wire.idEcho !== 'location-header'),
    )
    const before = httpRequests(planOf(recipe))
    const after = httpRequests(mutatePlan(parseMutation('short_int_and_query_pk'), recipe))
    assert.equal(after.length, before.length)
    const moved = after.filter(r => r.url.query.some(([k]) => k === 'id'))
    assert.ok(moved.length >= 3)
    for (const r of moved) assert.equal(hasIdRef(r.url.route), false)
    assert.ok(before.some(r => hasIdRef(r.url.route)))
  })

  test('short_int_and_query_pk keeps a PRG Location-echo plan on the attested path show page', () => {
    const recipe = recipeOfSeed(formPrg)
    const after = mutatePlan(parseMutation('short_int_and_query_pk'), recipe)
    assert.deepEqual(after, planOf(recipe))
    assert.ok(httpRequests(after).some(r => hasIdRef(r.url.route)))
    assert.equal(
      httpRequests(after).some(r => r.url.query.some(([k]) => k === 'id')),
      false,
    )
  })

  test('compound_tenant_and_parent_prefix prefixes every route and shifts the Location adopt index', () => {
    const recipe = recipeOfSeed(formPrg)
    const m = parseMutation('compound_tenant_and_parent_prefix')
    const steps = mutatePlan(m, recipe)
    for (const r of httpRequests(steps)) {
      assert.equal(r.url.route[0], 'org')
      assert.deepEqual(r.url.route[1], { kind: 'lit', value: recipe.substrate.owner.tenantId })
      assert.equal(r.url.route[2], 'project')
    }
    const index = (s: readonly ProofStep[]) =>
      s.flatMap(x =>
        x.kind === 'capture' && x.value.kind === 'adopt' && x.value.source.from === 'location'
          ? [x.value.source.pathIndex]
          : [],
      )
    assert.deepEqual(
      index(steps),
      index(planOf(recipe)).map(i => i + 4),
    )
  })

  test('bearer_plus_csrf_cookie_419 bootstraps each writer once and hands CSRF custody to the host', () => {
    const recipe = recipeOfSeed(jsonWrite)
    const m = parseMutation('bearer_plus_csrf_cookie_419')
    assert.equal(mutationApplies(m, recipeOfSeed(formPrg)), false)
    const reqs = httpRequests(mutatePlan(m, recipe))
    const boots = reqs.filter(r => r.method === 'GET' && r.url.route.join('/') === 'auth/sessions')
    const writers = new Set(reqs.filter(r => r.method !== 'GET').map(r => r.persona))
    assert.equal(boots.length, writers.size)
    for (const r of reqs.filter(r => r.method !== 'GET')) assert.equal(r.csrf, 'auto')
  })

  test('denial-dialect decorators rewrite only the responses they declare', async () => {
    const recipe = recipeOfSeed(jsonRead)
    const token = 'tok-test'
    const cell = {
      tokens: new Map([[token, { id: 'b_admin', tenantId: 'org_b', role: 'admin' } as const]]),
      personas: [],
    }
    let fired = 0
    const ctx = { recipe, mode: 'clean' as const, cell, fire: () => void (fired += 1) }
    const forbidden = async () => jsonResponse(403, { error: 'forbidden' })
    const req = (auth: boolean): QuirkRequest => ({
      method: 'GET',
      url: '/api/records/x',
      headers: auth ? { authorization: `Bearer ${token}` } : {},
      body: Buffer.alloc(0),
    })
    const envelope = recallMutatorById('http200_error_envelope_with_trace_id').serve(forbidden, ctx)
    const e = await envelope(req(false))
    const body = JSON.parse(e.body.toString('utf8')) as Record<string, unknown>
    assert.equal(e.status, 200)
    assert.equal(body['code'], 403)
    assert.equal(typeof body['correlation_id'], 'string')
    const live = recallMutatorById('live_session_401_denial').serve(forbidden, ctx)
    assert.equal((await live(req(false))).status, 403)
    assert.equal((await live(req(true))).status, 401)
    const empty = recallMutatorById('empty_200_selector_denial').serve(forbidden, ctx)
    const emptied = await empty(req(true))
    assert.equal(emptied.status, 200)
    assert.equal(emptied.body.toString('utf8'), '[]')
    assert.equal(fired, 3)
  })

  test('summarize groups fired vuln rejections by (mutation, rejectCode, hop), flags clean FPs, splits same-stage twins', () => {
    const cell = (over: Partial<MutantCell>): MutantCell => ({
      seed: 's1',
      mutation: 'm1',
      mode: 'vuln',
      fired: 1,
      verdict: { kind: 'rejected', rejectCode: 'r1', failedStage: 'r1', hop: 'kernel' },
      confirmedKis: 0,
      ...over,
    })
    const gate = {
      kind: 'rejected',
      rejectCode: 'gate',
      failedStage: 'gate',
      hop: 'kernel',
    } as const
    const unreached = { kind: 'vacuous', rejectCode: 'gate', failedStage: 'gate' } as const
    const s = summarize([
      cell({}),
      cell({ seed: 's2' }),
      cell({ seed: 's2' }),
      cell({ verdict: { kind: 'rejected', rejectCode: 'r2', failedStage: 'r2', hop: 'host' } }),
      cell({ seed: 's3', fired: 0 }),
      cell({ mode: 'clean' }),
      cell({ mode: 'clean', seed: 's4', verdict: { kind: 'confirmed' } }),
      cell({ mode: 'clean', seed: 's5', confirmedKis: 1 }),
      cell({ verdict: { kind: 'confirmed' } }),
      cell({ verdict: { kind: 'invalid', reason: 'unreached' } }),
      cell({ seed: 's6', verdict: gate }),
      cell({ seed: 's6', mode: 'clean', verdict: unreached }),
      cell({ seed: 's7', mode: 'clean', verdict: unreached }),
      cell({ seed: 's8', verdict: { kind: 'confirmed' } }),
      cell({ seed: 's8', mode: 'clean', verdict: gate }),
    ])
    assert.deepEqual(s.discoveries, [
      { mutation: 'm1', rejectCode: 'gate', hop: 'kernel', seeds: ['s6'] },
      { mutation: 'm1', rejectCode: 'r1', hop: 'kernel', seeds: ['s1', 's2'] },
      { mutation: 'm1', rejectCode: 'r2', hop: 'host', seeds: ['s1'] },
    ])
    assert.deepEqual(
      s.cleanTwinFps.map(c => c.seed),
      ['s4', 's5'],
    )
    // A clean cell is unscored when its vuln twin was rejected at the same stage (s1, s6); a vacuous one alone is invalid
    // (s7), and a clean rejection whose vuln twin confirmed is a scored pass whatever its code says (s8).
    assert.deepEqual(
      s.invalid.map(c => c.seed),
      ['s1', 's7'],
    )
    assert.deepEqual(
      s.unscored.map(c => c.seed),
      ['s1', 's6'],
    )
    assert.equal(s.appliedCount, 14)
  })
})

/** Probe mutators (meta-test only): each breaks exactly one side of the twin contract. */
function probeMutator(id: string, leak: boolean): RecallKillerMutator {
  return {
    id,
    applies: () => true,
    layer: 'resource',
    jar: 'persona_vault',
    plan: steps => [...steps],
    serve: (inner, ctx) => {
      const seen = new Map<string, Awaited<ReturnType<typeof inner>>>()
      const actor = ctx.recipe.substrate.actor?.id
      return async req => {
        const res = await inner(req)
        const token = /^Bearer (.+)$/.exec(req.headers['authorization'] ?? '')?.[1] ?? ''
        const who = ctx.cell.tokens.get(token)?.id
        if (req.method !== 'GET') return res
        // leak: replay the owner's cached record to a denied probe (a poisoned shared cache: the clean twin leaks).
        if (leak) {
          if (res.status === 200 && who !== actor) seen.set(req.url, res)
          const cached = seen.get(req.url)
          if (res.status >= 400 && who === actor && cached !== undefined) {
            ctx.fire()
            return cached
          }
          return res
        }
        // fix: deny the probe actor outright (the flaw is gone: the vuln twin must stop confirming).
        if (who !== actor || res.status !== 200) return res
        ctx.fire()
        return jsonResponse(403, { error: 'forbidden' })
      }
    },
  }
}

describe('recall-killer fuzz loop (loopback, untouched kernel)', () => {
  let pool: SeamPool
  before(async () => {
    pool = await createSeamPool({ listenerMode: { kind: 'in_process_only' } })
  })
  after(async () => {
    await pool.dispose()
  })

  test('every shipped mutator keeps the clean twin rejected and fires on the wire', async () => {
    const report = await fuzzRecallKillers(
      pool,
      [jsonRead],
      RECALL_KILLER_MUTATORS.map(singleMutation),
    )
    assert.deepEqual(report.baselineMisses, [])
    assert.deepEqual(report.seeds, [jsonRead.stem])
    assert.deepEqual(report.cleanTwinFps, [])
    assert.deepEqual(report.invalid, [])
    const applicable = RECALL_KILLER_MUTATORS.filter(m => m.applies(recipeOfSeed(jsonRead)))
    assert.equal(report.cells.length, applicable.length * 2)
    for (const m of applicable)
      assert.ok(
        report.cells.some(c => c.mutation === m.id && c.fired > 0),
        `${m.id} never fired`,
      )
    for (const d of report.discoveries)
      assert.ok(
        report.cells.some(c => c.mutation === d.mutation && c.mode === 'vuln' && c.fired > 0),
      )
  })

  test('cells overlap up to the fuzz concurrency and still report in seed-major unit order', async () => {
    let inFlight = 0
    let peak = 0
    const counted: SeamPool = Object.assign(Object.create(pool) as SeamPool, {
      lease: async (app: Parameters<SeamPool['lease']>[0]) => {
        const lease = await pool.lease(app)
        peak = Math.max(peak, (inFlight += 1))
        return {
          ...lease,
          release: () => {
            inFlight -= 1
            lease.release()
          },
        }
      },
    })
    const specs = ['public_sibling_field', 'live_session_401_denial', 'empty_200_selector_denial']
    const entries = [jsonWrite, jsonRead]
    const report = await fuzzRecallKillers(counted, entries, specs.map(parseMutation))
    assert.deepEqual(report.baselineMisses, [])
    assert.deepEqual(report.seeds, [jsonWrite.stem, jsonRead.stem])
    assert.deepEqual(
      report.cells.map(c => [c.seed, c.mutation, c.mode]),
      entries.flatMap(e => specs.flatMap(m => ['vuln', 'clean'].map(mode => [e.stem, m, mode]))),
    )
    assert.equal(peak, 4)
    assert.equal(inFlight, 0)
  })

  test('a mutation that leaks the record to the clean probe is a clean-twin FP', async () => {
    const leak = { id: 'probe_leak', mutators: [probeMutator('probe_leak', true)] }
    const report = await fuzzRecallKillers(pool, [anonymousRead], [leak])
    assert.equal(report.cleanTwinFps.length, 1)
    assert.equal(report.cleanTwinFps[0]!.mode, 'clean')
    assert.ok(report.cleanTwinFps[0]!.fired > 0)
  })

  test('a mutation that destroys the flaw is reported as a recall-killer discovery', async () => {
    const fix = { id: 'probe_fix', mutators: [probeMutator('probe_fix', false)] }
    const report = await fuzzRecallKillers(pool, [jsonRead], [fix])
    assert.deepEqual(report.cleanTwinFps, [])
    assert.equal(report.discoveries.length, 1)
    const [d] = report.discoveries
    assert.equal(d!.mutation, 'probe_fix')
    assert.deepEqual(d!.seeds, [jsonRead.stem])
    assert.ok(d!.rejectCode.length > 0 && d!.rejectCode !== 'kernel_confirmed')
  })
})
