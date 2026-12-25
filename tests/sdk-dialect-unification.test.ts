/**
 * Rung-1 (<5s, $0, no network) guard: every `kovo.*` sender and lookup speaks ONE dialect, through the public host.
 *   1. `user.fetch`, `kovo.http` and `kovo.jar().fetch` take one Fetch init (`redirect`, `HeadersInit`);
 *   2. `kovo.user()` takes a persona id or one of the five slot names;
 *   3. `kovo.personas` IS `kovo.users.all`, and still serializes as plain metadata;
 *   4. `kovo.mint(kind, opts)` refuses an option key the kind does not take.
 * Values the TypeChecker preflight could already refuse are passed through `JSON.parse`, so the runtime is under test.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import { createCodingProveHost } from '../src/server/verify/coding-prove/index.ts'
import { attestedPersonas, proveHostTestPorts } from './helpers/prove-host-test-ports.ts'

interface Sent {
  readonly persona: string
  readonly path: string
  readonly headers: Readonly<Record<string, string>>
  readonly follow: boolean
}

const PERSONAS = [
  { id: 'alice', tenant: 't-a', role: 'member', authenticated: true, routingHeaders: {} },
  { id: 'bob', tenant: 't-b', role: 'member', authenticated: true, routingHeaders: {} },
] as const

/** Runs one explore script; `/go` answers a 302 to `/end` unless the transport is told to follow it, every other path 200. */
async function explore(script: string) {
  const sent: Sent[] = []
  const host = createCodingProveHost({
    ...proveHostTestPorts(),
    runId: 'sdk-dialect',
    targetOrigin: 'http://127.0.0.1:9',
    personas: attestedPersonas(PERSONAS),
    send: async (persona, req) => {
      const path = new URL(req.url).pathname
      sent.push({
        persona,
        path,
        headers: { ...req.headers },
        follow: req.followRedirects === true,
      })
      const redirected = path === '/go' && req.followRedirects !== true
      const headers: Record<string, string> = redirected ? { location: '/end' } : {}
      return { status: redirected ? 302 : 200, headers, body: '{}' }
    },
  })
  const out = await host.runExploreScript({ script, timeoutMs: 4_000 })
  return { out, sent }
}

/** The script's JSON return value; a refused round fails the test with its error. */
async function valueOf(script: string): Promise<unknown> {
  const { out } = await explore(script)
  assert.equal(out.ok, true, JSON.stringify(out.error))
  return out.returnValue
}

/** `<name>: <message>` of the call's rejection, or its status. */
const ATTEMPT = `const attempt = async f => { try { return (await f()).status } catch (e) { return e.name + ': ' + e.message } }\n`

const SENDERS = {
  'user.fetch': `(url, init) => kovo.user('alice').fetch(url, init)`,
  'kovo.http': `(url, init) => kovo.http('alice', url, init)`,
  'kovo.jar().fetch': `(url, init) => kovo.jar().fetch(url, init)`,
} as const

describe('1. one Fetch init on every sender', () => {
  for (const [name, sender] of Object.entries(SENDERS)) {
    it(`${name}: 'manual' is the default, 'error' rejects a redirect, an unknown mode is refused`, async () => {
      const got = (await valueOf(`${ATTEMPT}const send = ${sender}
return [
  await attempt(() => send('/go')),
  await attempt(() => send('/go', { redirect: 'manual' })),
  await attempt(() => send('/go', { redirect: 'error' })),
  await attempt(() => send('/x', { redirect: 'error' })),
  await attempt(() => send('/x', JSON.parse('{"redirect":"nofollow"}'))),
  await attempt(() => send('/x', JSON.parse('{"role":"probe"}'))),
]`)) as unknown[]
      assert.deepEqual([got[0], got[1], got[3]], [302, 302, 200])
      assert.match(String(got[2]), /^TypeError: fetch failed: redirect mode is 'error'/)
      assert.match(String(got[4]), /redirect must be 'manual', 'error' or 'follow'/)
      assert.match(String(got[5]), /no role option/)
    })

    it(`${name}: takes every HeadersInit shape`, async () => {
      const { out, sent } = await explore(`const send = ${sender}
await send('/x', { headers: { 'x-a': '1' } })
await send('/x', { headers: [['x-a', '1'], ['X-A', '2']] })
await send('/x', { headers: new Headers({ 'x-a': '3' }) })`)
      assert.equal(out.ok, true, JSON.stringify(out.error))
      const values = sent.map(s => new Headers(s.headers).get('x-a'))
      assert.deepEqual(values, ['1', '1, 2', '3'])
    })
  }

  it("redirect: 'follow' reaches the transport for a user and is refused by a jar", async () => {
    const { out, sent } = await explore(`${ATTEMPT}return [
  await attempt(() => kovo.user('alice').fetch('/go', { redirect: 'follow' })),
  await attempt(() => kovo.http('alice', '/go', { redirect: 'follow' })),
  await attempt(() => kovo.jar().fetch('/go', JSON.parse('{"redirect":"follow"}'))),
]`)
    const got = out.returnValue as unknown[]
    assert.deepEqual(
      sent.map(s => s.follow),
      [true, true],
    )
    assert.deepEqual(got.slice(0, 2), [200, 200])
    assert.match(String(got[2]), /fetch refuses redirect: 'follow'/)
  })

  it('a jar still refuses script-held cookies and credentials', async () => {
    const got = (await valueOf(`${ATTEMPT}return [
  await attempt(() => kovo.jar().fetch('/x', { headers: [['authorization', 'Bearer x']] })),
  await attempt(() => kovo.jar().fetch('/x', JSON.parse('{"cookies":{"sid":"x"}}'))),
]`)) as unknown[]
    assert.match(String(got[0]), /refuses credential header/)
    assert.match(String(got[1]), /refuses manual cookies/)
  })

  it('the retired option, url alias and method argument are refused with no send', async () => {
    for (const call of [
      `kovo.http('alice', '/x', JSON.parse('{"followRedirects":true}'))`,
      `kovo.http('alice', JSON.parse('{"path":"/x"}'))`,
      `kovo.http(...JSON.parse('["alice","POST","/x"]'))`,
      `kovo.http(...JSON.parse('["alice","POST","/x",{}]'))`,
    ]) {
      const { out, sent } = await explore(`return await ${call}`)
      assert.equal(out.ok, false, call)
      assert.equal(out.error?.reasonCode, 'sandbox_api_misuse', JSON.stringify(out.error))
      assert.deepEqual(sent, [], call)
    }
  })

  it('kovo.http takes a user, an id or a request object', async () => {
    const { out, sent } = await explore(`const { owner } = kovo.users
await kovo.http(owner, '/a')
await kovo.http('bob', { url: '/b' })
await kovo.http({ persona: owner, url: '/c' })`)
    assert.equal(out.ok, true, JSON.stringify(out.error))
    assert.deepEqual(
      sent.map(s => `${s.persona} ${s.path}`),
      ['alice /a', 'bob /b', 'alice /c'],
    )
  })
})

describe('2. kovo.user takes an id or a slot name', () => {
  it('a slot resolves to the same user as kovo.users', async () => {
    const got = await valueOf(`const { owner, outsider, anon } = kovo.users
return [kovo.user('owner') === owner, kovo.user('outsider') === outsider, kovo.user('anon') === anon,
  kovo.user('bob') === outsider]`)
    assert.deepEqual(got, [true, true, true, true])
  })

  it('an unfilled slot and a name that is no slot are refused', async () => {
    const got =
      (await valueOf(`const name = ref => { try { return kovo.user(ref).id } catch (e) { return e.message } }
return [name('admin'), ...JSON.parse('["disposableUser","all","nobody"]').map(name)]`)) as string[]
    assert.match(got[0]!, /no persona of this run fills slot admin/)
    for (const why of got.slice(1)) assert.match(why, /^kovo\.user: /)
  })
})

describe('3. kovo.personas is kovo.users.all', () => {
  it('is one array of users, serialized as metadata without a capability', async () => {
    const got = (await valueOf(`return {
  same: kovo.personas === kovo.users.all,
  json: JSON.stringify(kovo.personas),
  all: JSON.stringify(kovo.users.all),
  keys: Object.keys(kovo.personas[0]),
  status: (await kovo.personas[0].fetch('/x')).status,
}`)) as { same: boolean; json: string; all: string; keys: string[]; status: number }
    assert.equal(got.same, true)
    assert.equal(got.json, got.all)
    assert.equal(got.status, 200)
    assert.equal(got.keys.includes('fetch'), false)
    const rows = JSON.parse(got.json) as Record<string, unknown>[]
    assert.deepEqual(
      rows.slice(0, 2).map(r => [r['id'], r['tenant'], r['role']]),
      PERSONAS.map(p => [p.id, p.tenant, p.role]),
    )
    for (const row of rows) assert.deepEqual(Object.keys(row), got.keys)
  })
})

describe('4. kovo.mint is one keyed call', () => {
  it('refuses an unknown kind, an unknown option and a non-object option bag', async () => {
    const got =
      (await valueOf(`const mint = args => { try { return kovo.mint(...args) } catch (e) { return e.message } }
return JSON.parse('[["invoice"],["victimCanary",{"kind":"owner"}],["redirectCanary",{"format":"host"}],["victimCanary","slug"]]').map(mint)`)) as string[]
    assert.match(got[0]!, /unsupported mint kind "invoice"/)
    assert.match(got[1]!, /kovo\.mint\("victimCanary"\): unsupported option\(s\) kind/)
    assert.match(got[2]!, /kovo\.mint\("redirectCanary"\): unsupported option\(s\) format/)
    assert.match(got[3]!, /options must be a plain object/)
  })

  it('carries no namespace methods', async () => {
    assert.deepEqual(
      await valueOf(`return ['canary', 'redirect', 'callback'].filter(k => k in kovo.mint)`),
      [],
    )
  })
})
