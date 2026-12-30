/**
 * C92 production vault wiring: `persona_login` / `user.secret` through the real seam assembly — `createSeamKernelPort`
 * (its `seamCredentialVaultPort`) -> real `CodingProveHost` -> `createSeamSend` -> `toBrokerRequest` -> real
 * `RequestBroker` (its isolated-session login mint) over an in-process stateful target.
 *
 * - two `anon.loginAs(owner)` sign-ins of `alice` mint `alice#g0` / `alice#g1`, each its OWN upstream login under a distinct
 *   broker session key; each generation's sends carry only the session its login minted;
 * - `kovo.users.owner.secret('password')` substitutes the vault password on the wire, never into the script;
 * - no password or session value ever reaches the script view;
 * - an unknown persona, an unknown slot or a seam without a persona vault fails closed without vault contents;
 * - a login that holds cookies and a token is accepted where the app takes its cookies alone, and a dead one is refused;
 * - a round that times out mid `loginAs` loop stops: no upstream login starts after the round ended.
 * Hermetic, `$0`, <5s.
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import { liveHostRuntime } from '../src/server/core/fx/host-runtime.ts'
import type { ResolvedPersona } from '../src/server/boundary/custody/vault.ts'
import type { Grant, PublicAddress } from '../src/server/boundary/transport/broker.ts'
import { responseCredentialAttestationOf } from '../src/server/boundary/transport/broker-response-custody.ts'
import { createSeamSend } from '../src/server/engine/coding-swarm/seam-runtime-assembly.ts'
import { createSeamKernelPort } from '../src/server/engine/coding-swarm/seam-kernel-port.ts'
import type { V9Option7ExecutionSeam } from '../src/server/engine/index.ts'
import { toBrokerRequest, type V9EngineHttpRequest } from '../src/server/engine/live-egress.ts'
import { HostFactLog } from '../src/server/host-fact-log.ts'
import { SealedRunBroker } from './helpers/sealed-run-broker.ts'
import { mintedLogin } from './helpers/isolated-mint.ts'

const ORIGIN = 'https://app.vault-login.example'
const PUBLIC_ADDR: PublicAddress = { address: '93.184.216.34', family: 4 }
const EMAIL = 'alice@vault-login.example'
const PASSWORD = `pw-${'q'.repeat(20)}-vault`
/** The persona's shared run session (its run-start login): `persona_login` generations never ride it. */
const SHARED_SID = `sid-shared-${'h'.repeat(16)}`

/** What a request to a cookie-only part carried, and whether the app took it. */
interface PartAsk {
  readonly path: string
  readonly sid: string | null
  readonly bearer: string | null
  readonly accepted: boolean
}

/** Stateful target: `POST /login` (email + password) sets a fresh `sid`; `/me` answers only a live `sid`. */
function loginTarget() {
  let seq = 0
  const live = new Set<string>([SHARED_SID])
  const issued: string[] = []
  const loginBodies: string[] = []
  const meSids: string[] = []
  const partAsks: PartAsk[] = []
  const login = (): string => {
    const sid = `sid-${++seq}-${'s'.repeat(16)}`
    live.add(sid)
    issued.push(sid)
    return sid
  }
  const transport = async (
    url: URL,
    _address: unknown,
    _signal: unknown,
    options?: { method?: string; headers?: Record<string, string>; body?: unknown },
  ) => {
    const method = (options?.method ?? 'GET').toUpperCase()
    const cookie =
      Object.entries(options?.headers ?? {}).find(([k]) => k.toLowerCase() === 'cookie')?.[1] ?? ''
    const bearer = Object.entries(options?.headers ?? {})
      .find(([k]) => k.toLowerCase() === 'authorization')?.[1]
      ?.split(' ')
      .at(-1)
    const sid =
      cookie
        .split(';')
        .map(p => p.trim().split('='))
        .find(([n]) => n === 'sid')?.[1] ?? bearer
    const json = { 'content-type': 'application/json' }
    if (method === 'POST' && url.pathname === '/login') {
      const body = typeof options?.body === 'string' ? options.body : String(options?.body ?? '')
      loginBodies.push(body)
      const creds = JSON.parse(body) as { email?: string; password?: string }
      if (creds.email !== EMAIL || creds.password !== PASSWORD)
        return { status: 401, headers: json, body: '{"error":"bad credentials"}' }
      const fresh = login()
      return {
        status: 200,
        headers: { ...json, 'set-cookie': `sid=${fresh}; Path=/; Secure; HttpOnly` },
        body: JSON.stringify({ token: fresh }),
      }
    }
    // Two parts that take the cookie and refuse any token beside it.
    if (url.pathname.startsWith('/admin/') || url.pathname.startsWith('/billing/')) {
      const accepted = bearer === undefined && sid !== undefined && live.has(sid)
      partAsks.push({ path: url.pathname, sid: sid ?? null, bearer: bearer ?? null, accepted })
      return accepted
        ? { status: 200, headers: json, body: '{"account":"acct-alice"}' }
        : { status: 401, headers: json, body: '{"error":"login required"}' }
    }
    if (url.pathname === '/me') {
      if (sid === undefined || !live.has(sid))
        return { status: 401, headers: json, body: '{"error":"login required"}' }
      meSids.push(sid)
      return { status: 200, headers: json, body: '{"account":"acct-alice"}' }
    }
    return { status: 404, headers: json, body: '{}' }
  }
  const end = (sid: string): void => void live.delete(sid)
  return { login, end, transport, issued, loginBodies, meSids, partAsks }
}

const alice: ResolvedPersona = {
  id: 'persona-alice',
  handle: 'alice',
  roleLabel: 'member:tenant-a',
  originAllowlist: [ORIGIN],
  authKind: 'login',
  headerName: null,
  loginConfig: { adapter: 'json', email: EMAIL, loginUrl: `${ORIGIN}/login` },
  secret: PASSWORD,
  canaryMarkers: [],
  session: { headerType: 'cookie', value: `sid=${SHARED_SID}`, adapterUsed: 'json' },
}

/** A sign-in that yields a cookie and its own token, checked at a cookie-only path its page never used. */
const cookieAndToken: ResolvedPersona = {
  ...alice,
  loginConfig: { ...alice.loginConfig!, verifyPath: '/admin/me' },
}

function harness(
  runId: string,
  opts: {
    readonly vault: boolean
    readonly mintDelayMs?: number
    /** Each login yields a cookie and a token; `dead`: the app has ended it already. */
    readonly cookieAndToken?: 'live' | 'dead'
  },
) {
  const target = loginTarget()
  const mints: string[] = []
  const events: string[] = []
  const vault = new Map([['alice', opts.cookieAndToken === undefined ? alice : cookieAndToken]])
  const grant: Grant = {
    origin: ORIGIN,
    tier: 3,
    allowLocalLab: false,
    maxRpsPerOrigin: 100,
    canRead: o => o === ORIGIN,
    isStateChangeApproved: () => ({ kind: 'approved' as const }),
    audit: () => {},
    personas: vault,
  }
  // The composition root's mint (`compose-app.ts` -> `PersonaAuthManager.mintIsolatedPersonaSession`): a real login.
  const broker = new SealedRunBroker({
    resolve: async () => [PUBLIC_ADDR],
    mintIsolatedSession: async input => {
      mints.push(input.sessionKey)
      if (opts.mintDelayMs !== undefined) await new Promise(r => setTimeout(r, opts.mintDelayMs))
      const sid = target.login()
      if (opts.cookieAndToken === 'dead') target.end(sid)
      const token: Record<string, string> = opts.cookieAndToken
        ? { Authorization: `Bearer tok-${sid}` }
        : {}
      return mintedLogin({ headers: { Cookie: `sid=${sid}`, ...token } })
    },
    transport: target.transport as never,
  })
  const factLog = new HostFactLog()
  const ctx = { run: { id: runId, scopeRevision: 1 }, assignmentId: 'a1', grant, secrets: [] }
  let seq = 0
  const v9Transport = async (wire: V9EngineHttpRequest) => {
    const { brokerReq } = toBrokerRequest(ctx as never, wire, () => {})
    const res = await broker.executeHttp(brokerReq, grant, AbortSignal.timeout(5_000))
    const exchangeId = `${runId}:x${++seq}`
    const custody = wire.hostCustody?.({
      exchangeId,
      origin: res.origin,
      method: res.method,
      pathAndQuery: brokerReq.pathAndQuery,
      requestBody: wire.body ?? null,
    })
    factLog.recordExchange({
      ...custody,
      exchangeId,
      origin: res.origin,
      method: res.method,
      pathAndQuery: brokerReq.pathAndQuery,
      status: res.status,
      requestHeaders: { ...(brokerReq.headers ?? {}) },
      rawRequestBody: wire.body ?? null,
      responseHeaders: res.respHeaders,
      rawResponseBody: res.body,
      actor: wire.principalId ?? null,
      durationMs: res.durationMs,
    })
    return {
      exchangeId,
      status: res.status,
      headers: res.respHeaders,
      bodyText: res.body,
      ...responseCredentialAttestationOf(res),
    }
  }
  const counters = new Map<string, number>()
  const bump = (name: string, delta = 1) =>
    void counters.set(name, (counters.get(name) ?? 0) + delta)
  const seam = {
    hostRuntime: liveHostRuntime,
    v9FsSentinel: { kind: 'host_local_tmp', reason: 'loopback_fixture' },
    v9Transport,
    browser: null,
    storage: { event() {}, run: (id: string) => ({ id, approvedPersonaIds: ['persona-alice'] }) },
    onEvent: (kind: string) => void events.push(kind),
    v9ProveRoundBroker: { workerId: 'a1', broker },
    swarmRuntime: {
      factLog,
      persistSwarmLead: () => {},
      ...(opts.vault ? { personas: vault } : {}),
    },
  } as unknown as V9Option7ExecutionSeam
  const st = { runId, seam, counters, refusals: new Map(), visited: new Set<string>(), bump }
  const { proveSend } = createSeamSend(st as never, new Set(['alice']), () => {}, v9Transport)
  const kernel = createSeamKernelPort(
    st,
    proveSend,
    [ORIGIN],
    [{ id: 'alice', tenant: 'tenant-a', role: 'member', authenticated: true, routingHeaders: {} }],
  )
  const explore = (script: string, timeoutMs = 10_000) =>
    kernel.runExploreScript({ script, timeoutMs })
  return { explore, target, mints, counters, events, close: () => broker.closeTransport() }
}

const LOGIN_SCRIPT = `
const { anon, owner } = kovo.users
const fresh = [await anon.loginAs(owner), await anon.loginAs(owner)]
console.log('LOGIN ' + JSON.stringify(fresh.map(u => u.id)))
for (const u of fresh) {
  const me = await u.fetch('/me')
  console.log('ME ' + u.id + ' ' + me.status + ' ' + (await me.text()))
}
const pw = kovo.users.owner.secret('password')
console.log('PLACEHOLDER ' + pw)
const flow = await anon.loginAs({ label: 'pw', steps: [{
  request: { method: 'POST', url: '/login', headers: { 'content-type': 'application/json' },
    body: JSON.stringify({ email: '${EMAIL}', password: pw }) },
  capture: { kind: 'json_leaf', path: ['token'], carrier: { kind: 'bearer' } },
}] })
console.log('FLOW ' + JSON.stringify(flow))
`

function assertNoVaultLeak(text: string, issued: readonly string[]): void {
  assert.ok(!text.includes(PASSWORD), 'the vault password never reaches the script view')
  assert.ok(!text.includes(SHARED_SID), 'the shared session never reaches the script view')
  for (const sid of issued) assert.ok(!text.includes(sid), 'no minted session value is visible')
}

describe('production seam credential vault: persona_login / user.secret', () => {
  test('persona_login mints alice#g0 / alice#g1 via broker logins; user.secret substitutes on the wire only', async t => {
    const h = harness('run-vault-login', { vault: true })
    t.after(h.close)
    const out = await h.explore(LOGIN_SCRIPT)
    const text = JSON.stringify(out)
    assert.equal(out.ok, true, text)
    const lines = out.consoleLines.join('\n')
    const login = JSON.parse(
      out.consoleLines.find(l => l.startsWith('LOGIN '))!.slice('LOGIN '.length),
    ) as string[]
    assert.deepEqual(login, ['alice#g0', 'alice#g1'], lines)
    assert.ok(lines.includes('ME alice#g0 200 {"account":"acct-alice"}'), lines)
    assert.ok(lines.includes('ME alice#g1 200 {"account":"acct-alice"}'), lines)
    // Two distinct upstream logins, each generation's sends carry ONLY the session its own login minted.
    assert.equal(h.mints.length, 2)
    assert.notEqual(h.mints[0], h.mints[1])
    assert.deepEqual(h.target.meSids.slice(0, 2), h.target.issued.slice(0, 2))
    // The placeholder is opaque; the wire login carried the real password (substituted on the host send only).
    assert.ok(!lines.includes(`PLACEHOLDER ${PASSWORD}`))
    assert.equal(h.target.loginBodies.length, 1)
    assert.ok(h.target.loginBodies[0]!.includes(PASSWORD))
    assert.ok(lines.includes('FLOW {"id":"auth-handshake:pw","tenant":null,'), lines)
    // The flow-minted token reaches the script nowhere: `loginAs` resolves a user view, never the flow's hops.
    assertNoVaultLeak(text, h.target.issued)
    assert.equal(h.counters.get('kernel.credential_vault.bound'), 1)
    assert.equal(h.counters.get('kernel.credential_vault.login.minted'), 2)
  })

  test('a login that holds cookies and a token is accepted where the app takes its cookies alone', async t => {
    const h = harness('run-vault-places', { vault: true, cookieAndToken: 'live' })
    t.after(h.close)
    const out = await h.explore(`
const { anon, owner } = kovo.users
const signedIn = await anon.loginAs(owner)
console.log('LOGIN ' + (await signedIn.fetch('/admin/posts')).status)
const fresh = await owner.freshSession()
console.log('FRESH ' + (await fresh.fetch('/billing/plan')).status)
`)
    const text = JSON.stringify(out)
    assert.equal(out.ok, true, text)
    assert.deepEqual(
      out.consoleLines.filter(l => /^(LOGIN|FRESH) /.test(l)),
      ['LOGIN 200', 'FRESH 200'],
      text,
    )
    assert.ok((h.counters.get('kernel.credential_vault.liveness.minted') ?? 0) >= 1)
    assert.equal(h.counters.get('kernel.credential_vault.liveness.wire_auth_denied'), undefined)
    // Every answer is about the login that asked: the shared session never stands in for it.
    assert.ok(h.target.partAsks.every(({ sid }) => sid !== SHARED_SID))
    assertNoVaultLeak(text, h.target.issued)
  })

  test('a login the app has ended is still refused after it was asked, with no other login in its place', async t => {
    const h = harness('run-vault-places-dead', { vault: true, cookieAndToken: 'dead' })
    t.after(h.close)
    const out = await h.explore('await kovo.users.anon.loginAs(kovo.users.owner)')
    assert.equal(out.ok, false, JSON.stringify(out))
    assert.equal(h.counters.get('kernel.credential_vault.liveness.wire_auth_denied'), 1)
    assert.equal(h.mints.length, 1)
    assert.ok(h.target.partAsks.length > 0)
    assert.ok(h.target.partAsks.every(({ accepted }) => !accepted))
  })

  test('a round timing out mid persona_login loop starts no upstream login after it ended', async t => {
    const h = harness('run-vault-abort', { vault: true, mintDelayMs: 60 })
    t.after(h.close)
    const out = await h.explore(
      'for (let i = 0; i < 40; i++) await kovo.users.anon.loginAs(kovo.users.owner)',
      250,
    )
    assert.equal(out.ok, false, JSON.stringify(out))
    const atRoundEnd = h.mints.length
    assert.ok(atRoundEnd < 40, `round ended after ${atRoundEnd} logins`)
    // Long enough for several more loop iterations had the loop kept running past the round.
    await new Promise(r => setTimeout(r, 400))
    assert.ok(
      h.mints.length <= atRoundEnd + 1,
      `${h.mints.length - atRoundEnd} logins after round end`,
    )
    const settled = h.mints.length
    await new Promise(r => setTimeout(r, 200))
    assert.equal(h.mints.length, settled, 'the loop is stopped, not merely slow')
  })

  test('unknown persona / unknown slot fail closed without vault contents', async t => {
    const h = harness('run-vault-missing', { vault: true })
    t.after(h.close)
    // A persona outside the run (`mallory`) has no `kovo.users` entry, so its vault is unreachable by construction:
    // `loginAs` takes a host-built user (never a persona id string) and fails closed before any login.
    const login = await h.explore(
      "const id = ['mal', 'lory'].join(''); await kovo.users.anon.loginAs(id)",
    )
    assert.equal(login.ok, false, JSON.stringify(login))
    assert.ok(
      JSON.stringify(login).includes('user.loginAs takes a kovo.users entry'),
      JSON.stringify(login),
    )
    assert.deepEqual(h.mints, [], 'an unknown persona never reaches the broker login')
    for (const slot of [
      'sessionToken',
      'secret' /* a login persona holds no static secret slot */,
    ]) {
      const out = await h.explore(`kovo.users.owner.secret('${slot}')`)
      const text = JSON.stringify(out)
      assert.equal(out.ok, false, text)
      assert.ok(text.includes(`no vault value for alice/${slot}`), text)
      assertNoVaultLeak(text, h.target.issued)
    }
  })

  test('a seam without a persona vault keeps persona_login / user.secret unavailable (fail closed)', async t => {
    const h = harness('run-vault-absent', { vault: false })
    t.after(h.close)
    for (const call of [
      'await kovo.users.anon.loginAs(kovo.users.owner)',
      "kovo.users.owner.secret('password')",
    ]) {
      const out = await h.explore(call)
      const text = JSON.stringify(out)
      assert.equal(out.ok, false, text)
      assert.ok(text.includes('seam_persona_vault_absent'), text)
      assertNoVaultLeak(text, h.target.issued)
    }
    assert.deepEqual(h.mints, [])
  })
})
