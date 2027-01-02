/**
 * `forced_session_invalidation` over 127.0.0.1 when an unrelated unnamed `kovo.control` runs before the named bystander
 * read: the host repeats the named read as `controlAliveBeforeSecond`, never leaves the unnamed control's repeat in that
 * role, so the flaw confirms and each clean twin rejects with its own code.
 */
import assert from 'node:assert/strict'
import { createServer } from 'node:http'
import type { AddressInfo } from 'node:net'
import { test } from 'node:test'
import { mintedLogin } from './helpers/isolated-mint.ts'
import { createSeamScanRuntime } from './helpers/seam-scan-runtime.ts'

type LogoutEffect = 'revokes_victim' | 'enforced' | 'revokes_everyone'

/** `/api/logout?user=<persona>` ends sessions per `effect`; `/api/profile` and `/api/items` need a live one. */
async function prove(
  t: { readonly after: (fn: () => unknown) => void },
  effect: LogoutEffect,
  script: string,
) {
  const owner = new Map(['victor', 'carol', 'bob'].map(p => [`tok-static-${p}-7c1a9e2f`, p]))
  const newest = new Map([...owner].map(([token, p]) => [p, token]))
  const live = new Set(owner.keys())
  const wire: string[] = []
  let minted = 0
  const srv = createServer((req, res) => {
    const url = new URL(req.url ?? '/', 'http://x')
    const token = (req.headers.authorization ?? '').replace(/^Bearer /, '')
    const persona = owner.get(token)
    wire.push(`${persona ?? 'anon'} ${url.pathname}`)
    const json = (status: number, body: unknown) => {
      res.writeHead(status, { 'content-type': 'application/json' })
      res.end(JSON.stringify(body))
    }
    req.resume()
    if (url.pathname === '/api/logout') {
      const victim = newest.get(url.searchParams.get('user') ?? '')
      if (victim !== undefined && effect === 'revokes_victim') live.delete(victim)
      if (victim !== undefined && effect === 'revokes_everyone') live.clear()
      return json(200, { ok: true })
    }
    if (!live.has(token)) return json(401, {})
    if (url.pathname === '/api/profile') return json(200, { user: { name: `Ada ${persona}` } })
    if (url.pathname === '/api/items') return json(200, { items: [`${persona}-item`] })
    return json(404, {})
  })
  await new Promise<void>(r => srv.listen(0, '127.0.0.1', r))
  t.after(() => new Promise<void>(r => (srv.closeAllConnections(), srv.close(() => r()))))
  const rt = await createSeamScanRuntime({
    target: `http://127.0.0.1:${(srv.address() as AddressInfo).port}`,
    personas: Object.fromEntries(
      [...owner].map(([token, p]) => [
        p,
        { headers: { Authorization: `Bearer ${token}` }, tenant: 't1', role: 'member' },
      ]),
    ),
    mintIsolatedSession: async (input: { personaHandle: string }) => {
      const persona = [...newest.keys()].find(p => input.personaHandle.includes(p))
      assert.ok(persona, input.personaHandle)
      const token = `tok-login-${++minted}-${persona}-5d2c8e1a`
      owner.set(token, persona)
      newest.set(persona, token)
      live.add(token)
      return mintedLogin({ headers: { Authorization: `Bearer ${token}` } })
    },
  })
  t.after(() => rt.dispose())
  const out = await rt.kernel.runProofScript({
    oracle: 'forced_session_invalidation',
    mode: 'isolated_generation_target',
    script,
  })
  return { out, wire }
}

const NAMED_READ = `
await kovo.control('controlAliveBefore', () => kovo.user('carol').fetch('/api/profile'))`
const LOGOUT_PROBE = `
await kovo.probe(() => kovo.user('bob').fetch('/api/logout', { query: { user: 'victor' } }), {
  observe: () => kovo.user('victor').fetch('/api/profile'),
})`
const unnamed = (persona: string, path: string) =>
  `await kovo.control(() => kovo.user('${persona}').fetch('${path}'))`

/** The named read's own repeat goes out right after it, before the victim's first read. */
const roundAfter = (control: string) => [
  ...[control, control, 'carol /api/profile', 'carol /api/profile'],
  ...['victor /api/profile', 'bob /api/logout', 'victor /api/profile'],
  ...['carol /api/profile', 'anon /api/profile'],
]

for (const [label, persona, path] of [
  ["the actor's own read", 'bob', '/api/items'],
  ["the bystander's other page", 'carol', '/api/items'],
  ['the same bystander read', 'carol', '/api/profile'],
] as const) {
  const script = unnamed(persona, path) + NAMED_READ + LOGOUT_PROBE
  const round = roundAfter(`${persona} ${path}`)

  test(`TP twin: ${label} as an unnamed control first still confirms`, async t => {
    const { out, wire } = await prove(t, 'revokes_victim', script)
    assert.equal(out.confirmed, true, JSON.stringify(out))
    assert.deepEqual(wire, [...round, ...round])
  })

  for (const [effect, code] of [
    ['enforced', 'victim_session_not_ended'],
    ['revokes_everyone', 'control_session_ended'],
  ] as const)
    test(`clean twin (${effect}): ${label} as an unnamed control first rejects`, async t => {
      const { out, wire } = await prove(t, effect, script)
      assert.equal(out.confirmed, false)
      assert.equal(out.reasonCode, `forced_session_invalidation_${code}`, JSON.stringify(out))
      assert.deepEqual(wire, round)
    })
}

test('a second read the script bound itself keeps its role: out of order, it rejects', async t => {
  const second = `
await kovo.control('controlAliveBeforeSecond', () => kovo.user('carol').fetch('/api/profile'))`
  const { out } = await prove(t, 'revokes_victim', second + NAMED_READ + LOGOUT_PROBE)
  assert.equal(out.confirmed, false)
  assert.equal(out.reasonCode, 'forced_session_invalidation_ordering', JSON.stringify(out))
})
