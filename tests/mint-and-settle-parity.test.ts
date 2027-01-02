/**
 * Rung-1 (<5s, $0) pins of three `kovo.*` argument rules, each run as a real script in the real seam runtime against a
 * loopback app:
 *  - `kovo.mint('booleanPair')` refuses an unknown `style` or a non-string `baseValue` instead of minting another pair;
 *  - `kovo.settle` ends on any truthy `until` value and refuses `undefined` (a forgotten `return`);
 *  - `passwordCanary` and `stepUpFactor` take a `KovoUser` exactly as they take its `id`.
 */
import assert from 'node:assert/strict'
import { createServer } from 'node:http'
import type { AddressInfo } from 'node:net'
import { after, before, test } from 'node:test'
import { createSeamScanRuntime } from './helpers/seam-scan-runtime.ts'

type Runtime = Awaited<ReturnType<typeof createSeamScanRuntime>>

/** What one script call returned, or the error it threw. */
interface Attempt {
  readonly ok?: unknown
  readonly code?: string
  readonly message?: string
}

let rt: Runtime
let requests: string[] = []
const srv = createServer((req, res) => {
  requests.push(`${req.method} ${req.url}`)
  res.writeHead(200, {
    'content-type': 'application/json',
    ...(req.url === '/signup' ? { 'set-cookie': 'sid=own-signup-4c81; Path=/; HttpOnly' } : {}),
  })
  res.end('{"state":"done"}')
})

before(async () => {
  await new Promise<void>(r => srv.listen(0, '127.0.0.1', r))
  rt = await createSeamScanRuntime({
    target: `http://127.0.0.1:${(srv.address() as AddressInfo).port}`,
    personas: {
      alice: { headers: { authorization: 'Bearer alice-session-5b1f09c2' }, tenant: 't1' },
      bob: { headers: { authorization: 'Bearer bob-session-9d27' }, tenant: 't2' },
    },
  })
  const alice = rt.cell.seam.swarmRuntime?.personas?.get('alice')
  assert.ok(alice, 'the run vault holds alice')
  const totpSeed = 'JBSWY3DPEHPK3PXP'
  alice.loginConfig = { adapter: 'json', email: 'alice@example.test', totpSeed }
})
after(async () => {
  await rt?.dispose()
  await new Promise<void>(r => (srv.closeAllConnections(), srv.close(() => r())))
})

/** Runs `body` (it fills `out`) as one explore script; returns `out` and the requests the app received. */
async function run(body: string) {
  requests = []
  const res = await rt.kernel.runExploreScript({
    timeoutMs: 10_000,
    script: `
      const out: any[] = []
      const attempt = async (fn: () => unknown) => {
        try { out.push({ ok: await fn() }) }
        catch (e: any) { out.push({ code: e.reasonCode, message: e.message }) }
      }
      ${body}
      for (const o of out) console.log('OUT ' + JSON.stringify(o))`,
  })
  assert.equal(res.ok, true, JSON.stringify(res))
  const out = res.consoleLines
    .filter(l => l.includes('OUT '))
    .map(l => JSON.parse(l.slice(l.indexOf('OUT ') + 4)) as Attempt)
  return { out, requests }
}

test('booleanPair: an unknown style is misuse naming the three valid ones; declared and absent styles mint', async () => {
  const { out, requests: sent } = await run(`
    for (const style of ['single', 'Numeric', '', 7, null] as any[])
      await attempt(() => kovo.mint('booleanPair', { baseValue: '7', style }))
    for (const opts of [{}, { style: 'numeric' }, { style: 'single_quote' }, { style: 'double_quote' }] as any[])
      await attempt(() => typeof kovo.mint('booleanPair', { baseValue: '7', ...opts }).trueArm)`)
  for (const o of out.slice(0, 5)) {
    assert.equal(o.code, 'sandbox_api_misuse', JSON.stringify(o))
    assert.match(String(o.message), /unknown style .*"numeric", "single_quote", "double_quote"/)
  }
  assert.match(String(out[0]?.message), /unknown style "single"/)
  assert.deepEqual(out.slice(5), Array(4).fill({ ok: 'string' }))
  assert.deepEqual(sent, [])
})

test('booleanPair: a baseValue that is no string is refused, never coerced', async () => {
  const { out } = await run(`
    for (const baseValue of [7, undefined, null] as any[])
      await attempt(() => kovo.mint('booleanPair', { baseValue, style: 'numeric' }))`)
  assert.deepEqual(
    out.map(o => o.code),
    Array(3).fill('sandbox_api_misuse'),
    JSON.stringify(out),
  )
})

test('settle: any truthy until value ends the poll on that read', async () => {
  const { out, requests: sent } = await run(`
    for (const until of [() => 'yes', () => 1, async (r: any) => await r.json(), () => true])
      await attempt(async () => {
        const s = await kovo.settle(() => kovo.user('alice').fetch('/job'), { until })
        return [s.outcome, s.reads.length]
      })`)
  assert.deepEqual(out, Array(4).fill({ ok: ['until_met', 1] }))
  assert.equal(sent.length, 4)
})

test('settle: a falsy until value keeps polling; undefined is misuse', async () => {
  const { out } = await run(`
    const answers = [0, '', null, 'landed']
    await attempt(async () => {
      const s = await kovo.settle(() => kovo.user('alice').fetch('/job'), { until: () => answers.shift() })
      return [s.outcome, s.reads.length]
    })
    for (const until of [() => {}, async () => {}])
      await attempt(() => kovo.settle(() => kovo.user('alice').fetch('/job'), { until }))`)
  assert.deepEqual(out[0], { ok: ['until_met', 4] })
  for (const o of out.slice(1)) {
    assert.equal(o.code, 'sandbox_api_misuse', JSON.stringify(o))
    assert.match(String(o.message), /until returned undefined/)
  }
  assert.equal(out.length, 3)
})

test('passwordCanary: a KovoUser gets the custody answer of its id, armed and unarmed', async () => {
  const { out } = await run(`
    const own = await kovo.users.anon.loginAs({ label: 'signup', steps: [
      { request: { method: 'POST', url: '/signup' }, capture: { kind: 'set_cookie' } },
    ] })
    for (const user of [own, kovo.user('alice'), kovo.users.anon])
      for (const persona of [user, user.id])
        await attempt(() => {
          const m: any = kovo.mint('passwordCanary', { persona })
          return [m.kind, m.persona, m.reason ?? null]
        })`)
  const own = { ok: ['armed', 'auth-handshake:signup', null] }
  const alice = { ok: ['unarmed', 'alice', 'shared_persona'] }
  const anon = { ok: ['unarmed', 'anonymous', 'anonymous_persona'] }
  assert.deepEqual(out, [own, own, alice, alice, anon, anon])
})

test('stepUpFactor: a KovoUser resolves the enrolled factor of its id, or the same refusal', async () => {
  const { out } = await run(`
    for (const user of [kovo.user('alice'), kovo.user('bob')])
      for (const persona of [user, user.id])
        for (const decoy of [false, true])
          await attempt(() => /^__KOVO_MINT_[0-9a-f]+__$/.test(String(kovo.mint('stepUpFactor', { persona, decoy }))))`)
  assert.deepEqual(out.slice(0, 4), Array(4).fill({ ok: true }))
  assert.equal(out.length, 8)
  for (const o of out.slice(4)) assert.match(String(o.message), /no_host_factor_atom: .*"bob"/)
})

test('persona mints refuse a reference that names nobody', async () => {
  const { out } = await run(`
    for (const kind of ['passwordCanary', 'stepUpFactor'] as any[])
      for (const persona of [undefined, null, {}, { id: 7 }, { id: ' ' }, [kovo.user('alice')]] as any[])
        await attempt(() => kovo.mint(kind, { persona }))`)
  assert.deepEqual(
    out.map(o => o.code),
    Array(12).fill('sandbox_api_misuse'),
    JSON.stringify(out),
  )
})
