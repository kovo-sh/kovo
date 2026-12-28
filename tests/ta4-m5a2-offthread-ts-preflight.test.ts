/**
 * The `--prove` TypeScript preflight runs on a worker thread behind a byte-bounded verdict cache (Rung 1, $0): the event
 * loop stays live during a check, a repeated script is not checked again, only the registered byte ceiling evicts, and
 * an idle worker never holds the process open.
 */
import assert from 'node:assert/strict'
import { execFile } from 'node:child_process'
import { it } from 'node:test'
import { fileURLToPath } from 'node:url'
import { promisify } from 'node:util'
import { TS_PREFLIGHT_CACHE_MAX_BYTES } from '../src/server/run-safety-budgets.ts'
import { createCodingProveHost } from '../src/server/verify/coding-prove/index.ts'
import { checkProofTypeScript } from '../src/server/verify/coding-prove/prove-ts-check.ts'
import { proveTypeSurface } from '../src/server/verify/coding-prove/prove-type-surface.ts'
import { preflightProofTypeScript } from '../src/server/verify/coding-prove/prove-ts-preflight.ts'
import { UNBOUND_PERSONAS } from '../src/server/verify/coding-prove/sdk-persona-ids.ts'
import { attestedPersonas, proveHostTestPorts } from './helpers/prove-host-test-ports.ts'

const SERVED = 'coding_prove.preflight.worker_thread_served'
const HIT = 'coding_prove.preflight.cache_hit'
const EVICTED = 'coding_prove.preflight.cache_evicted'
const EVICTED_BYTES = 'coding_prove.preflight.cache_evicted_bytes'

function counters() {
  const seen = new Map<string, number>()
  const onCounter = (name: string, delta = 1): void => {
    seen.set(name, (seen.get(name) ?? 0) + delta)
  }
  return { onCounter, of: (name: string) => seen.get(name) ?? 0 }
}
const check = (script: string, c: ReturnType<typeof counters>) =>
  preflightProofTypeScript(script, 'body', UNBOUND_PERSONAS, c.onCounter)

it('valid and invalid scripts get the checker verdict from the worker, while the event loop keeps turning', async () => {
  const c = counters()
  let turns = 0
  const ticker = setInterval(() => turns++, 1)
  const valid = await check(`const r = await kovo.users.anon.fetch('/a')\nvoid r`, c)
  const invalid = await check('await kovo.mint()', c)
  clearInterval(ticker)
  assert.equal(valid.ok, true)
  assert.equal(invalid.ok, false)
  assert.deepEqual(
    invalid,
    checkProofTypeScript('await kovo.mint()', 'body', UNBOUND_PERSONAS, proveTypeSurface()),
  )
  assert.equal(c.of(SERVED), 2)
  // A check on this thread would let no timer fire until it returned.
  assert.ok(turns > 2, `${turns} timer turns during the checks`)
})

it('a repeated script is served from the cache; another form or persona roster is not', async () => {
  const c = counters()
  const script = `kovo.user('alice')`
  const first = await check(script, c)
  assert.deepEqual(await check(script, c), first)
  assert.deepEqual([c.of(SERVED), c.of(HIT)], [1, 1])
  await preflightProofTypeScript(script, 'expression', UNBOUND_PERSONAS, c.onCounter)
  const roster = { kind: 'run', ids: ['bob'] } as const
  const refused = await preflightProofTypeScript(script, 'body', roster, c.onCounter)
  assert.equal(refused.ok, false)
  assert.deepEqual([c.of(SERVED), c.of(HIT)], [3, 1])
})

it('only the registered byte ceiling evicts, least recently used first, with telemetry', async () => {
  const c = counters()
  // Many small entries stay: there is no entry-count bound.
  const small = Array.from({ length: 40 }, (_, i) => `void ${i}`)
  for (const s of small) await check(s, c)
  for (const s of small) await check(s, c)
  assert.deepEqual([c.of(HIT), c.of(EVICTED)], [small.length, 0])

  // Each entry holds just over a quarter of the ceiling (two bytes per character): three fit, a fourth does not.
  const filler = 'x'.repeat(TS_PREFLIGHT_CACHE_MAX_BYTES / 8)
  const big = (n: number): string => `void ${n} // ${filler}`
  for (const n of [1, 2, 3]) await check(big(n), c)
  assert.equal(c.of(EVICTED), 0)
  await check(big(1), c) // now the most recently used
  await check(big(4), c)
  assert.ok(c.of(EVICTED) > small.length, 'the older small entries and one big one were evicted')
  assert.ok(c.of(EVICTED_BYTES) > TS_PREFLIGHT_CACHE_MAX_BYTES / 4)

  const served = c.of(SERVED)
  await check(big(1), c)
  assert.equal(c.of(SERVED), served, 'the recently used entry was kept')
  await check(big(2), c)
  assert.equal(c.of(SERVED), served + 1, 'the least recently used entry was evicted')
})

it('the real prove host preflights off-thread: a misuse is refused with no send', async () => {
  const c = counters()
  const sent: string[] = []
  const host = createCodingProveHost({
    ...proveHostTestPorts(),
    runId: 'offthread-preflight',
    targetOrigin: 'http://127.0.0.1:9',
    personas: attestedPersonas([
      { id: 'alice', tenant: 't-a', role: 'member', authenticated: true, routingHeaders: {} },
    ]),
    onCounter: c.onCounter,
    send: async (_persona, req) => {
      sent.push(req.url)
      return { status: 404, headers: {}, body: '{}' }
    },
  })
  const script = `await kovo.probee(() => kovo.user('alice').fetch('/a'))`
  const out = await host.runProofScript({ oracle: 'cross_tenant_read', script })
  assert.equal(out.reasonCode, 'sandbox_api_misuse')
  assert.equal(out.preflightRefused, true)
  assert.deepEqual(sent, [])
  assert.ok(c.of(SERVED) > 0)
})

it('a process that ran a preflight exits by itself: the idle worker holds no handle', async () => {
  const url = (file: string): string =>
    JSON.stringify(new URL(`../src/server/verify/coding-prove/${file}`, import.meta.url).href)
  const program = `
    const { preflightProofTypeScript } = await import(${url('prove-ts-preflight.ts')})
    const { UNBOUND_PERSONAS } = await import(${url('sdk-persona-ids.ts')})
    const out = await preflightProofTypeScript('void 1', 'body', UNBOUND_PERSONAS, n => console.log(n))
    console.log('ok=' + out.ok)`
  // `execFile` rejects on a non-zero exit, and on the kill that ends a hung child.
  const { stdout } = await promisify(execFile)(
    process.execPath,
    ['--input-type=module', '--eval', program],
    { cwd: fileURLToPath(new URL('..', import.meta.url)), timeout: 60_000 },
  )
  assert.deepEqual(stdout.trim().split('\n'), [SERVED, 'ok=true'])
})

it('the worker entry never loads the SDK or sandbox modules, whose graph would double a cold first check', async () => {
  const dir = new URL('../src/server/verify/coding-prove/', import.meta.url).href
  const program = `
    import { registerHooks } from 'node:module'
    const loaded = []
    registerHooks({ load: (url, ctx, next) => { loaded.push(url); return next(url, ctx) } })
    await import(${JSON.stringify(`${dir}prove-ts-preflight-worker.ts`)})
    console.log(JSON.stringify(loaded))`
  const { stdout } = await promisify(execFile)(process.execPath, [
    '--input-type=module',
    '--eval',
    program,
  ])
  const loaded = JSON.parse(stdout) as string[]
  assert.ok(loaded.includes(`${dir}prove-ts-check.ts`), 'the hook saw the graph')
  for (const heavy of ['prove-type-surface.ts', 'kovo-sdk-dts.ts', 'prove-sandbox-api.ts'])
    assert.ok(!loaded.includes(`${dir}${heavy}`), `the worker loads ${heavy}`)
})
