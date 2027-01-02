/**
 * The account a `kovo.jar()` signs in as (`prove-auth-jar-account.ts`), over a live loopback app and the real
 * `RequestBroker`: once the target refused a read without the jar's new credential and serves it with that credential,
 * that read and the jar's later hops are recorded as a persona of their own. Before that, after a logout, on a failed sign-up and for
 * every other sender they stay `anonymous`, and on the wire a jar hop always travels as `anonymous`.
 */
import assert from 'node:assert/strict'
import type { IncomingMessage, ServerResponse } from 'node:http'
import { describe, it, type TestContext } from 'node:test'
import type { HttpMethod } from '../src/domain.ts'
import { roundSessionBrokerHandle } from '../src/server/boundary/auth/broker-session-keys.ts'
import {
  RequestBroker,
  type BrokerHttpRequest,
  type Grant,
} from '../src/server/boundary/transport/broker.ts'
import { HostFactLog } from '../src/server/host-fact-log.ts'
import {
  ANONYMOUS_PERSONA,
  canonicalPersonaId,
} from '../src/server/verify/coding-prove/persona-aliases.ts'
import {
  JAR_ACCOUNT_ATTESTED_COUNTER,
  JAR_ACCOUNT_ENDED_COUNTER,
  JAR_ACCOUNT_HOP_COUNTER,
} from '../src/server/verify/coding-prove/prove-auth-jar-account.ts'
import {
  openRoundAuthJars,
  sealAuthJarTransition,
} from '../src/server/verify/coding-prove/prove-auth-jar-transition.ts'
import { PROOF_ROUND_IO } from '../src/server/verify/coding-prove/prove-explore.ts'
import {
  buildProveHostCore,
  personaInfoOf,
} from '../src/server/verify/coding-prove/prove-host-core.ts'
import { dispatchExchange } from '../src/server/verify/coding-prove/prove-host-dispatch.ts'
import { factHostPersonaOf } from '../src/server/verify/coding-prove/prove-host-persona-attribution.ts'
import { openRoundSandbox } from '../src/server/verify/coding-prove/prove-host-sandbox.ts'
import type { RecordedProveExchange } from '../src/server/verify/coding-prove/prove-rejection-diagnostics.ts'
import { normalizeUserFetchCall } from '../src/server/verify/coding-prove/prove-sandbox-api.ts'
import { sendBrokerProveHop } from '../src/server/verify/replay/broker-prove-hop.ts'
import { listenDisposable } from './helpers/disposable.ts'
import { proveHostTestPorts } from './helpers/prove-host-test-ports.ts'
import { createSeamScanRuntime } from './helpers/seam-scan-runtime.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

const VAULT = 'owner-vault-credential-91c4'

/** `/signup` opens a session; `/rejected`, `/relogin-form` and `/theme` set a cookie that signs nobody in. */
async function startApp(t: Pick<TestContext, 'after'>) {
  const seen: { readonly path: string; readonly cookie: string }[] = []
  const live = new Set<string>()
  let drawn = 0
  const { origin } = await listenDisposable(t, (req: IncomingMessage, res: ServerResponse) => {
    req.resume()
    req.on('end', () => {
      const path = req.url ?? '/'
      const cookie = req.headers.cookie ?? ''
      seen.push({ path, cookie })
      const send = (status: number, body: unknown, cookies: string[] = []) => {
        res.writeHead(status, { 'content-type': 'application/json', 'set-cookie': cookies })
        res.end(JSON.stringify(body))
      }
      const fresh = () => `value-${String(++drawn).padStart(4, '0')}-${origin.split(':').at(-1)}`
      const open = (value: string) => {
        live.add(value)
        return value
      }
      const held = /(?:^|;\s*)sid=([^;]+)/.exec(cookie)?.[1]
      const token = (req.headers.authorization ?? '').replace(/^Bearer /, '')
      switch (path) {
        case '/signup':
          return send(201, { ok: true }, [`sid=${open(fresh())}; Path=/; HttpOnly`])
        case '/token':
          return send(200, { access_token: open(fresh()) })
        case '/shared':
          return send(200, {}, [`sid=${open('one-server-wide-session')}; Path=/; HttpOnly`])
        case '/rejected':
          return send(400, { error: 'taken' }, [`sid=${fresh()}; Path=/; HttpOnly`])
        case '/relogin-form':
          return send(200, { error: 'wrong password' }, [`sid=${fresh()}; Path=/; HttpOnly`])
        case '/theme':
          return send(200, {}, ['theme=dark-mode-blue; Path=/', 'sid=; Path=/; Max-Age=0'])
        case '/logout':
          if (held !== undefined) live.delete(held)
          return send(200, {}, ['sid=; Path=/; Max-Age=0'])
        case '/public':
          return send(200, { open: true })
        default:
          return (held !== undefined && live.has(held)) || live.has(token) || token === VAULT
            ? send(200, { id: held ?? 'bearer' })
            : send(401, { error: 'unauthenticated' })
      }
    })
  })
  return { origin, seen, expire: () => live.clear() }
}

async function openRound(t: Pick<TestContext, 'after'>) {
  const app = await startApp(t)
  const { origin } = app
  const grant: Grant = {
    ...{ origin, tier: 3, allowLocalLab: true, maxRpsPerOrigin: 1000, personas: new Map() },
    canRead: o => new URL(o).origin === origin,
    audit: () => undefined,
    secrets: [],
  }
  const broker = new RequestBroker({ resolve: async () => [{ address: '127.0.0.1', family: 4 }] })
  t.after(() => broker.closeTransport())
  const factLog = new HostFactLog()
  const recordedIds = new Set<string>()
  const counters = new Map<string, number>()
  /** The persona every request reached the transport as. */
  const transportPersonas: string[] = []
  const core = buildProveHostCore({
    ...proveHostTestPorts({ kind: 'recorded', factLog, recordedIds }),
    ...{ runId: 'run-jar-account', targetOrigin: origin, personas: [] },
    onCounter: (name, delta = 1) => void counters.set(name, (counters.get(name) ?? 0) + delta),
    send: async (persona, req, signal) => {
      transportPersonas.push(persona)
      const url = new URL(req.url)
      const brokerRequest: BrokerHttpRequest = {
        hopCustody: 'host_choreography',
        egress: { plane: 'script_http', roundId: null },
        origin: url.origin,
        method: req.method.toUpperCase() as HttpMethod,
        pathAndQuery: `${url.pathname}${url.search}`,
        headers: { ...(req.headers ?? {}) },
        ...(req.body !== undefined ? { body: req.body } : {}),
        ...(req.session !== undefined ? { session: roundSessionBrokerHandle(req.session) } : {}),
        followRedirects: false,
      }
      const exchangeId = `account:x${recordedIds.size + 1}`
      recordedIds.add(exchangeId)
      return sendBrokerProveHop({
        ...{ factLog, brokerRequest, scriptRequest: req, grant, actorTenant: null },
        execute: armed => broker.executeHttp(armed, grant, signal),
        exchangeIdOf: () => exchangeId,
        onRecordedUnadmitted: () => undefined,
        onWireBodyRecorded: () => undefined,
      })
    },
  })
  const { state } = openRoundSandbox(
    core,
    1,
    1,
    { args: {} },
    new Set(),
    new Map(),
    [],
    PROOF_ROUND_IO,
    null,
  )
  const end = async () => {
    for (const release of state.deferred.splice(0).reverse()) await release()
  }
  t.after(end)
  const openJar = openRoundAuthJars({
    ...{ core, state, scriptFile: 'proof.ts', normalizeScoped: normalizeUserFetchCall },
    csrfProofMode: () => 'token_allowed',
    frameAt: () => recorded => recorded,
    gate: op => op(),
    cleanupWarnings: [],
  })
  const jar = () => {
    const opened = openJar()
    const send = (path: string, init?: object) =>
      opened.fetch(path, init) as Promise<RecordedProveExchange>
    return {
      get: (path: string, headers?: Record<string, string>) => send(path, { headers }),
      post: (path: string, json: unknown = {}) => send(path, { method: 'POST', json }),
    }
  }
  /** One jar the target proved signed in, and the persona its next hop is recorded as. */
  const signedIn = async () => {
    const own = jar()
    const before = await own.get('/me')
    const signup = await own.post('/signup')
    const proof = await own.get('/me')
    const next = await own.get('/orders')
    assert.deepEqual(
      [before, signup, proof, next].map(e => e.status),
      [401, 201, 200, 200],
    )
    return { ...own, before, signup, proof, next, persona: next.actorPersona }
  }
  const anon = (path: string) =>
    dispatchExchange(core, state, ANONYMOUS_PERSONA, { method: 'GET', url: `${origin}${path}` })
  return { ...app, core, state, factLog, counters, transportPersonas, jar, signedIn, anon, end }
}

const isAnonymous = (e: RecordedProveExchange): boolean => e.actorPersona === ANONYMOUS_PERSONA

describe('a jar the target proves signed in', () => {
  it('is anonymous up to the sign-up, then an account of its own from the proving read on', async t => {
    const r = await openRound(t)
    const own = await r.signedIn()
    assert.ok([own.before, own.signup].every(isAnonymous))
    assert.equal(own.proof.actorPersona, own.persona, 'the proving read is the account already')
    assert.equal(own.proof.credentialFingerprint, own.next.credentialFingerprint)
    assert.notEqual(canonicalPersonaId(own.persona), ANONYMOUS_PERSONA)
    const info = personaInfoOf(r.core, own.persona)
    assert.deepEqual([info.authenticated, info.tenant, info.role], [true, null, null])
    assert.ok(info.credentialFingerprint)
    assert.equal(own.next.credentialFingerprint, info.credentialFingerprint)
    const fact = r.factLog.getExchange(own.next.exchangeId)
    assert.equal(fact && factHostPersonaOf(fact)?.persona, own.persona)
    const write = await own.post('/orders')
    assert.equal(write.actorPersona, own.persona, 'a write is the account too')
    assert.equal(r.counters.get(JAR_ACCOUNT_ATTESTED_COUNTER), 1)
    assert.equal(r.counters.get(JAR_ACCOUNT_HOP_COUNTER), 3)
  })

  it('reaches the transport as anonymous on every hop', async t => {
    const r = await openRound(t)
    await r.signedIn()
    assert.deepEqual([...new Set(r.transportPersonas)], [ANONYMOUS_PERSONA])
  })

  it('takes the refusal from an anonymous read outside the jar, before or after the sign-up', async t => {
    const r = await openRound(t)
    const own = r.jar()
    await own.post('/signup')
    assert.equal((await r.anon('/me')).status, 401)
    await own.get('/me')
    assert.ok(!isAnonymous(await own.get('/orders')))
  })

  it('two jars are two accounts', async t => {
    const r = await openRound(t)
    const [a, b] = [await r.signedIn(), await r.signedIn()]
    assert.notEqual(a.persona, b.persona)
  })

  it('a host replay as the account rides its jar, and voids a transition it falls inside', async t => {
    const r = await openRound(t)
    const own = await r.signedIn()
    const replay = await dispatchExchange(r.core, r.state, own.persona, {
      ...{ method: 'GET', url: `${r.origin}/me` },
    })
    assert.deepEqual([replay.status, replay.actorPersona], [200, own.persona])
    const probe = await own.post('/public')
    const after = await own.get('/me')
    const seal = sealAuthJarTransition(r.core, r.state, {
      ...{ before: own.next, ceremony: [probe], after },
    })
    assert.equal(seal.kind === 'unattested' && seal.reason, 'intervening_jar_exchange')
  })

  it('is no longer sendable once its round ended', async t => {
    const r = await openRound(t)
    const own = await r.signedIn()
    await r.end()
    assert.equal(r.core.hostPersonaSessions.get(own.persona)?.kind, 'tombstone')
    assert.equal(personaInfoOf(r.core, own.persona).authenticated, false)
  })
})

describe('clean twins: the jar stays anonymous', () => {
  for (const path of ['/rejected', '/relogin-form', '/theme'])
    it(`after ${path}, whose cookie signs nobody in`, async t => {
      const r = await openRound(t)
      const own = r.jar()
      await own.get('/me')
      await own.post(path)
      const hops = [await own.get('/me'), await own.get('/public'), await own.get('/me')]
      assert.deepEqual(
        hops.map(e => e.status),
        [401, 200, 401],
      )
      assert.ok(hops.every(isAnonymous))
      assert.equal(r.counters.get(JAR_ACCOUNT_ATTESTED_COUNTER) ?? 0, 0)
    })

  it('when no read was ever refused, or the refused read was another request', async t => {
    const r = await openRound(t)
    const own = r.jar()
    await own.post('/signup')
    await own.get('/public')
    await r.anon('/me?other=1')
    await own.get('/me')
    await own.get('/other', { 'x-variant': 'b' })
    assert.ok(isAnonymous(await own.get('/orders')))
  })

  it('on a session value another jar was handed too', async t => {
    const r = await openRound(t)
    await r.anon('/me')
    const [a, b] = [r.jar(), r.jar()]
    for (const jar of [a, b]) await jar.post('/shared')
    await a.get('/me')
    await b.get('/me')
    assert.ok(isAnonymous(await b.get('/orders')))
  })

  it('from the logout on, and never again as the account', async t => {
    const r = await openRound(t)
    const own = await r.signedIn()
    assert.equal((await own.post('/logout')).actorPersona, own.persona)
    assert.ok(isAnonymous(await own.get('/public')))
    await own.post('/signup')
    await own.get('/me')
    assert.ok(isAnonymous(await own.get('/orders')), 'a second sign-in is not the first account')
    assert.equal(r.counters.get(JAR_ACCOUNT_ENDED_COUNTER), 1)
    assert.equal(r.core.hostPersonaSessions.get(own.persona)?.kind, 'tombstone')
  })

  it('after a 401 of its own credentials, from the request after the first new one on', async t => {
    const r = await openRound(t)
    const own = await r.signedIn()
    r.expire()
    for (const path of ['/me', '/orders', '/me']) {
      const refused = await own.get(path)
      assert.deepEqual([refused.status, refused.actorPersona], [401, own.persona], path)
    }
    // A request the account never sent may sign somebody else in on the same cookie value.
    await own.get('/public')
    assert.ok(isAnonymous(await own.get('/me')))
    assert.equal(r.counters.get(JAR_ACCOUNT_ENDED_COUNTER), 1)
    assert.equal(r.core.hostPersonaSessions.get(own.persona)?.kind, 'tombstone')
  })

  it('after a 401, from the request after a write on', async t => {
    const r = await openRound(t)
    const own = await r.signedIn()
    r.expire()
    await own.get('/me')
    await own.post('/public')
    assert.ok(isAnonymous(await own.get('/me')))
  })

  it("on a jar that sent a persona's vault value", async t => {
    const r = await openRound(t)
    const placeholder = 'kovo-secret-0123456789abcdef01234567'
    r.state.secretCustody.push({
      placeholders: new Map([[placeholder, { kind: 'vault', persona: 'owner', slot: 'password' }]]),
      port: {
        allowedOrigins: new Set([r.origin]),
        stepUpFactorCode: () => null,
        personaLoginOrigins: () => new Set([r.origin]),
        vaultSecret: () => VAULT,
      },
    })
    const own = r.jar()
    await own.get('/me')
    await own.post('/signup', { password: placeholder })
    assert.equal((await own.get('/me')).status, 200)
    assert.ok(isAnonymous(await own.get('/orders')))
  })

  it('an explicit anonymous probe carries nothing of a signed-in jar', async t => {
    const r = await openRound(t)
    await r.signedIn()
    const probe = await r.anon('/orders')
    assert.deepEqual([probe.status, isAnonymous(probe)], [401, true])
    assert.equal(r.seen.at(-1)?.cookie, '')
    assert.deepEqual(
      r.factLog.getExchange(probe.exchangeId)?.wireAuthCustody?.wireCredentialAtoms,
      [],
    )
  })
})

describe('through the production seam and run broker', () => {
  const flow = (open: string, signIn: string): string => `
const jar = ${open}
await jar.fetch('/me')
await jar.fetch('${signIn}', { method: 'POST', json: kovo.users.disposable() })
console.log('proof', (await jar.fetch('/me')).status)
console.log('next', (await jar.fetch('/orders')).status)
console.log('anon', (await kovo.users.anon.fetch('/orders')).status)`
  const cases: readonly (readonly [string, string, string, number, number])[] = [
    ['a cookie sign-up', 'kovo.jar()', '/signup', 200, 1],
    ['a JSON token sign-up', "kovo.jar({ bearer: '/access_token' })", '/token', 200, 1],
    ['clean twin: a rejected sign-up', 'kovo.jar()', '/rejected', 401, 0],
  ]
  for (const [name, open, signIn, status, accounts] of cases)
    it(name, async t => {
      const app = await startApp(t)
      const rt = await createSeamScanRuntime({
        target: app.origin,
        personas: { owner: { headers: { authorization: `Bearer ${VAULT}` } } },
      })
      t.after(() => rt.dispose())
      const args = { effect: 'session_elevation', statePath: '/id', identityPath: '/id' }
      const out = await rt.kernel.runProofScript({
        ...{ oracle: 'step_up_bypass', args, script: flow(open, signIn) },
      })
      const lines = (out.console?.round1 ?? []).join('\n')
      for (const line of [`proof ${status}`, `next ${status}`, 'anon 401'])
        assert.ok(lines.includes(line), JSON.stringify(out))
      assert.equal(out.confirmed, false)
      const counted = rt.counters()
      assert.equal((counted[JAR_ACCOUNT_ATTESTED_COUNTER] ?? 0) > 0, accounts > 0)
      assert.equal((counted[JAR_ACCOUNT_HOP_COUNTER] ?? 0) > 0, accounts > 0)
      assert.equal(counted['broker.refused.UNKNOWN_PERSONA'] ?? 0, 0)
    })
})
