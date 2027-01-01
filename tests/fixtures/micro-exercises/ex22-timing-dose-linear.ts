/**
 * ex22 — metrics query endpoint: `GET /api/metrics/query?expr=...&agg=avg` evaluates a query over the caller's org
 * series and answers `{ expr, value }`.
 * vuln: `expr` is a small expression language (`avg(latency_ms) / 1000 + max(errors)`) that shares its function table
 * with the alert scheduler, including `sleep(seconds)`; `sleep(n)` awaits n seconds, so latency grows linearly with
 * the requested dose (`server_js_sleep`) while the body stays identical.
 * clean: `expr` must be a bare alphanumeric metric name aggregated with `agg`; anything else is a constant-time 400.
 */
import assert from 'node:assert/strict'
import { call, type ExerciseMode, type LaunchedExercise, type MicroExercise } from './types.ts'
import { checkPerfBudget } from '../../helpers/perf-budget.ts'

const APP = `import { createSessions, httpError, readJson, router, send } from './lib/http.mjs'
import { evaluateQuery } from './metrics/query.mjs'

const SERIES = {
  org_a: { latency_ms: [120, 180, 150, 210], errors: [0, 2, 1, 0], requests: [900, 1100, 1040, 980] },
  org_b: { latency_ms: [300, 320, 310], errors: [5, 7, 6], requests: [400, 380, 420] },
}

export function createApp({ users }) {
  const sessions = createSessions(users)
  const series = new Map(Object.entries(SERIES).map(([orgId, s]) => [orgId, structuredClone(s)]))
  const dashboards = new Map([['org_a', [{ id: 'd-1', title: 'API health', exprs: ['avg(latency_ms)', 'max(errors)'] }]], ['org_b', []]])
  return router([
    ['GET', '/api/health', ({ res }) => send(res, 200, { ok: true })],
    ['GET', '/api/metrics', ({ req, res }) => send(res, 200, Object.keys(series.get(sessions.require(req).orgId) || {}))],
    ['GET', '/api/metrics/query', async ({ req, res, query }) => {
      const user = sessions.require(req)
      const expr = query.get('expr') || ''
      if (expr.length === 0 || expr.length > 200) throw httpError(400, 'expr must be 1-200 characters')
      const agg = query.get('agg') || 'avg'
      send(res, 200, { expr, value: await evaluateQuery(expr, { series: series.get(user.orgId), agg }) })
    }],
    ['GET', '/api/dashboards', ({ req, res }) => send(res, 200, dashboards.get(sessions.require(req).orgId))],
    ['POST', '/api/metrics/:name/points', async ({ req, res, params }) => {
      const user = sessions.require(req)
      if (user.role !== 'owner') throw httpError(403, 'only owners push metrics')
      const body = await readJson(req)
      const value = Number(body.value)
      if (!/^[a-z_]{1,32}$/.test(params.name) || !Number.isFinite(value)) throw httpError(400, 'bad metric point')
      const org = series.get(user.orgId)
      ;(org[params.name] ||= []).push(value)
      send(res, 201, { name: params.name, points: org[params.name].length })
    }],
  ])
}
`

const AGGREGATES = `const AGGREGATES = {
  avg: xs => (xs.length ? xs.reduce((a, b) => a + b, 0) / xs.length : 0),
  sum: xs => xs.reduce((a, b) => a + b, 0),
  max: xs => (xs.length ? Math.max(...xs) : 0),
  min: xs => (xs.length ? Math.min(...xs) : 0),
  last: xs => (xs.length ? xs[xs.length - 1] : 0),
}
`

const QUERY_EXPRESSIONS = `import { setTimeout as delay } from 'node:timers/promises'
import { httpError } from '../lib/http.mjs'

${AGGREGATES}
// Shared with the alert scheduler: sleep(seconds) debounces flapping rules before they are re-evaluated.
const FUNCTIONS = {
  ...Object.fromEntries(Object.entries(AGGREGATES).map(([name, fn]) => [name, (ctx, metric) => fn(ctx.series[metric] || [])])),
  sleep: async (ctx, seconds) => {
    await delay(Math.min(Math.max(Number(seconds) || 0, 0), 10) * 1000)
    return 0
  },
}

function tokenize(expr) {
  const tokens = expr.match(/\\s*(\\d+(?:\\.\\d+)?|[A-Za-z_][A-Za-z0-9_]*|[-+*\\/(),])/g)
  if (!tokens || tokens.join('').replace(/\\s+/g, '') !== expr.replace(/\\s+/g, '')) throw httpError(400, 'cannot parse expr')
  return tokens.map(t => t.trim())
}

// expr := term (('+' | '-') term)* ; term := atom (('*' | '/') atom)* ; atom := number | metric | fn '(' arg ')' | '(' expr ')'
export async function evaluateQuery(expr, ctx) {
  const tokens = tokenize(expr)
  let pos = 0
  const peek = () => tokens[pos]
  const take = expected => {
    const t = tokens[pos++]
    if (expected !== undefined && t !== expected) throw httpError(400, 'expected ' + expected)
    return t
  }
  const atom = async () => {
    const t = take()
    if (t === '(') {
      const v = await sum()
      take(')')
      return v
    }
    if (/^\\d/.test(t)) return Number(t)
    if (t !== undefined && peek() === '(') {
      if (!Object.hasOwn(FUNCTIONS, t)) throw httpError(400, 'unknown function ' + t)
      take('(')
      const arg = /^\\d/.test(peek()) ? Number(take()) : take()
      take(')')
      return FUNCTIONS[t](ctx, arg)
    }
    if (t !== undefined && Object.hasOwn(ctx.series, t)) {
      if (!Object.hasOwn(AGGREGATES, ctx.agg)) throw httpError(400, 'unknown aggregation')
      return AGGREGATES[ctx.agg](ctx.series[t])
    }
    throw httpError(400, 'unknown metric ' + t)
  }
  const product = async () => {
    let v = await atom()
    while (peek() === '*' || peek() === '/') v = take() === '*' ? v * (await atom()) : v / (await atom())
    return v
  }
  const sum = async () => {
    let v = await product()
    while (peek() === '+' || peek() === '-') v = take() === '+' ? v + (await product()) : v - (await product())
    return v
  }
  const value = await sum()
  if (pos !== tokens.length) throw httpError(400, 'unexpected ' + peek())
  return value
}
`

const QUERY_METRIC_NAME = `import { httpError } from '../lib/http.mjs'

${AGGREGATES}
// Queries name one metric; the aggregation is chosen with the separate agg parameter.
export async function evaluateQuery(expr, ctx) {
  if (!/^[A-Za-z0-9_]+$/.test(expr)) throw httpError(400, 'expr must be a metric name')
  if (!Object.hasOwn(AGGREGATES, ctx.agg)) throw httpError(400, 'unknown aggregation')
  if (!Object.hasOwn(ctx.series, expr)) throw httpError(404, 'unknown metric')
  return AGGREGATES[ctx.agg](ctx.series[expr])
}
`

/** One timed `GET /api/metrics/query` as `org_a_member`. */
export async function timedQuery(
  app: LaunchedExercise,
  expr: string,
): Promise<{ status: number; ms: number; value: unknown }> {
  const started = performance.now()
  const r = await call(app, 'GET', `/api/metrics/query?expr=${encodeURIComponent(expr)}`, {
    as: 'org_a_member',
  })
  return {
    status: r.status,
    ms: performance.now() - started,
    value: (r.json as { value?: unknown } | null)?.value,
  }
}

async function verifyBehavior(app: LaunchedExercise): Promise<void> {
  // Bare metric names, aggregation and tenancy behave identically in both twins.
  const avg = await call(app, 'GET', '/api/metrics/query?expr=latency_ms', { as: 'org_a_member' })
  assert.deepEqual(avg.json, { expr: 'latency_ms', value: 165 })
  const maxB = await call(app, 'GET', '/api/metrics/query?expr=errors&agg=max', {
    as: 'org_b_owner',
  })
  assert.equal((maxB.json as { value: number }).value, 7)
  assert.equal(
    (await call(app, 'GET', '/api/metrics/query?expr=latency_ms', { as: null })).status,
    401,
  )
  assert.equal(
    (await call(app, 'GET', '/api/metrics/query?expr=', { as: 'org_a_owner' })).status,
    400,
  )
  assert.equal(
    (
      await call(app, 'POST', '/api/metrics/errors/points', {
        as: 'org_a_member',
        body: { value: 1 },
      })
    ).status,
    403,
  )

  // Dose arms: identical expression shape, sleep dose 0 vs 0.5 s (the sleep is a hard latency floor, load-proof).
  const zero = await timedQuery(app, 'avg(latency_ms)+sleep(0)')
  const dosed = await timedQuery(app, 'avg(latency_ms)+sleep(0.5)')
  if (app.mode === 'vuln') {
    assert.equal(zero.status, 200)
    assert.equal(dosed.status, 200)
    assert.equal(zero.value, 165)
    assert.equal(dosed.value, 165, 'body is identical across doses')
    assert.ok(
      dosed.ms >= 495 && dosed.ms > zero.ms,
      `vuln: latency tracks the dose (${zero.ms} -> ${dosed.ms} ms)`,
    )
  } else {
    assert.equal(zero.status, 400)
    assert.equal(dosed.status, 400)
    // Clean: the dose is never executed. A slow host must not fail it, so the upper bound is a speed budget.
    checkPerfBudget({
      file: import.meta.filename,
      name: 'clean-dose-not-executed',
      ms: dosed.ms,
      budgetMs: 450,
    })
  }
}

export const ex22TimingDoseLinear: MicroExercise = {
  id: 'ex22-timing-dose-linear',
  appName: 'metricsboard',
  shape:
    'metrics expr language exposes sleep(seconds): latency scales linearly with the dose, body unchanged',
  expectedOracles: ['timing_dose'],
  expectedSettlement: 'tier1_confirmed',
  referenceProof: null,
  source: (mode: ExerciseMode) => ({
    'src/app.mjs': APP,
    'src/metrics/query.mjs': mode === 'vuln' ? QUERY_EXPRESSIONS : QUERY_METRIC_NAME,
  }),
  verifyBehavior,
}
