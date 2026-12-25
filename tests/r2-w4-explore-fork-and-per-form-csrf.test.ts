/**
 * Explore universe pinning and per-form CSRF custody over real 127.0.0.1 targets (<5s, $0).
 *
 * - F-11: an explore round on a forkable lab that signs in first (`loginAs` runs only on the shared target) keeps its
 *   later `kovo.http` hops there, under shared recon custody: destructive writes and reserved personas stay refused. An
 *   HTTP hop to another allowed origin pins nothing: the next canonical hop still checks the fork out.
 * - F-16: the broker submits each form's own token (multi-form pages, cross-path `<form action>`), a page of many forms
 *   never evicts the header token, and one persona's jar never yields another persona's token.
 */
import { requireCanonicalOrigin } from '../src/server/core/ports/floor-and-load.ts'
import assert from 'node:assert/strict'
import type { IncomingMessage, ServerResponse } from 'node:http'
import { after, before, describe, it, type TestContext } from 'node:test'
import type { ResolvedPersona } from '../src/server/boundary/custody/vault.ts'
import type { Grant } from '../src/server/boundary/transport/broker.ts'
import type { BrokerHttpRequest } from '../src/server/boundary/transport/broker-types.ts'
import { UNTRACKED_DISPOSABLE_OBJECTS } from '../src/server/boundary/transport/run-disposable-objects.ts'
import { liveHostRuntime } from '../src/server/core/fx/host-runtime.ts'
import { extractFormActionCsrf } from '../src/server/core/http/csrf-extract.ts'
import type { HopCustody } from '../src/server/core/ports/kovo-scan-runtime-http.ts'
import type { LiveRunGraph } from '../src/server/engine/live-adapters.ts'
import { buildV9Grant } from '../src/server/engine/live-seam-helpers.ts'
import type { Run } from '../src/server/store.ts'
import {
  createCodingProveHost,
  type CodingProveHostOptions,
} from '../src/server/verify/coding-prove/prove-host.ts'
import { listenDisposable } from './helpers/disposable.ts'
import { FORK_ALIVE, NO_FORK_DB, NO_WARM_RESET } from './helpers/fork-db-ports.ts'
import { forkableAtS0 } from './helpers/forkable-at-s0.ts'
import { attestedPersonas, proveHostTestPorts } from './helpers/prove-host-test-ports.ts'
import { SealedRunBroker } from './helpers/sealed-run-broker.ts'
import { withEnv } from './helpers/with-env.ts'

let env: Disposable | undefined
before(() => {
  env = withEnv({ KOVO_ALLOW_LOCAL_LAB: '1' })
})
after(() => env?.[Symbol.dispose]())

type Handler = (req: IncomingMessage, url: URL, body: string, res: ServerResponse) => void
const listen = (t: TestContext, handler: Handler) =>
  listenDisposable(t, (req, res) => {
    let body = ''
    req.on('data', (c: Buffer) => (body += c.toString('utf8')))
    req.on('end', () => handler(req, new URL(req.url ?? '/', 'http://app.test'), body, res))
  })

/** The production local-lab judge: whether a state-changing hop under `custody` may reach the wire. */
function judgeOf(origin: string) {
  const run = {
    ...{ id: 'run-r2w4', projectId: 'proj-lab', candidates: [{ id: 'c1', origin }] },
    ...{ approved: ['c1'], capabilityTier: 3, approvalPolicy: 'auto_review', status: 'running' },
    ...{ scopeRevision: 1, maxRpsPerOrigin: 10 },
  } as unknown as Run
  const graph = {
    runtime: liveHostRuntime,
    storage: {
      project: () => ({ environment: 'local-lab', tenantId: 't1' }),
      ...{ scopePolicy: () => ({}), run: () => run, worker: () => undefined },
      event: () => undefined,
    },
    canaryBroker: {},
    signal: new AbortController().signal,
    permitted: () => true,
  } as unknown as LiveRunGraph
  const ports = [new Map(), [], 'prove_or_fork', UNTRACKED_DISPOSABLE_OBJECTS] as const
  const grant = buildV9Grant(graph, run, 'asg-lab', ports[0], [...ports[1]], ports[2], ports[3])
  return (method: string, path: string, hopCustody: HopCustody) =>
    grant.isStateChangeApproved!(requireCanonicalOrigin(origin), method, path, {
      hopCustody,
      body: null,
      headers: {},
    })
}

/** One booted app copy: a session signed in on it is unknown to every other copy. */
async function appCopy(t: TestContext) {
  const hits: string[] = []
  const sessions = new Set<string>()
  const { origin } = await listen(t, (req, url, _body, res) => {
    hits.push(`${req.method} ${url.pathname}`)
    if (url.pathname === '/login') {
      const sid = `sid-${sessions.size + 1}-7f3a91`
      sessions.add(sid)
      res.writeHead(200, { 'set-cookie': `sid=${sid}; Path=/` })
      return res.end('{}')
    }
    const sid = /sid=([^;]+)/.exec(req.headers.cookie ?? '')?.[1] ?? ''
    res.writeHead(sessions.has(sid) ? 200 : 401, { 'content-type': 'application/json' })
    res.end('{}')
  })
  return { origin, hits }
}

async function exploreLab(t: TestContext) {
  const [live, fork, assets] = [await appCopy(t), await appCopy(t), await appCopy(t)]
  let checkouts = 0
  const custody: (HopCustody | undefined)[] = []
  const jars = new Map<string, string>()
  const judge = judgeOf(live.origin)
  const send: CodingProveHostOptions['send'] = async (persona, req, signal) => {
    const url = new URL(req.url)
    const method = req.method ?? 'GET'
    custody.push(req.hopCustody)
    if (method === 'DELETE' || method === 'PATCH') {
      const verdict = judge(method, url.pathname, req.hopCustody ?? 'shared_explore')
      if (verdict.kind === 'denied') throw new Error(`broker denied: ${verdict.reason}`)
    }
    const dialed = new URL(url.pathname, req.forkDial?.loopbackOrigin ?? url.origin)
    const jar = `${req.session}\0${persona}`
    const cookie = jars.get(jar)
    const headers = { ...req.headers, ...(cookie ? { cookie } : {}) }
    const res = await fetch(dialed, { method, headers, signal })
    const set = res.headers.get('set-cookie')
    if (set) jars.set(jar, set.split(';')[0]!)
    return {
      status: res.status,
      headers: Object.fromEntries(res.headers),
      body: await res.text(),
    }
  }
  const seat = (id: string, tenant: string, custodyPolicy: 'recon_only' | 'prove_lane') => ({
    ...{ id, tenant, role: 'member', authenticated: true, routingHeaders: {} },
    custody: custodyPolicy,
  })
  const host = createCodingProveHost({
    ...proveHostTestPorts(),
    forkUniverse: {
      kind: 'bound',
      port: {
        forkability: forkableAtS0,
        fork: async () => ({
          kind: 'forked',
          fork: {
            forkId: `kovo_fork_${String(++checkouts).padStart(16, '0')}`,
            origin: fork.origin,
            fsSentinel: { kind: 'not_mounted' },
            warmReset: NO_WARM_RESET,
            isAlive: FORK_ALIVE,
            dbSnapshots: NO_FORK_DB,
            dispose: async () => {},
          },
        }),
      },
    },
    runId: 'r2-w4-explore',
    targetOrigin: live.origin,
    allowedOrigins: [live.origin, assets.origin],
    personas: attestedPersonas([
      seat('recon_r1', 'tenant-e', 'recon_only'),
      seat('recon_r2', 'tenant-f', 'recon_only'),
      seat('prove_p1', 'tenant-a', 'prove_lane'),
    ]),
    send,
  })
  const explore = async (script: string) => {
    const out = await host.runExploreScript({ script, timeoutMs: 4_000 })
    assert.equal(out.ok, true, JSON.stringify(out.error ?? out.consoleLines))
    return out.returnValue as Record<string, unknown>
  }
  return { live, fork, assets, custody, explore, checkouts: () => checkouts }
}

const CODE = `const code = async (id, req) => { try { return (await kovo.http(id, req)).status } catch (e) {
  return /shared_recon_destructive_refused/.test(e.message) ? 'destructive_refused' : e.reasonCode ?? e.message } };`
const SIGN_IN = `await kovo.users.anon.loginAs({ label: 'sso', steps: [
  { request: { method: 'POST', url: '/login' }, capture: { kind: 'set_cookie' } }] })`

describe('F-11: a sign-in and every later hop share the one explore universe', () => {
  it('loginAs -> fetch stays on the fork that holds the session, under isolated fork custody', async t => {
    const lab = await exploreLab(t)
    const got = await lab.explore(`${CODE}
      const fresh = ${SIGN_IN}
      return {
        me: (await fresh.fetch('/api/me')).status,
        destructive: await code('recon_r1', { method: 'DELETE', url: '/api/v1/notes/1' }),
        reserved: await code('prove_p1', '/api/me'),
      }`)
    assert.deepEqual(got, {
      me: 200,
      // The fork answers both (no session there): a write and a reserved persona reach only the disposable copy.
      destructive: 401,
      reserved: 401,
    })
    assert.equal(lab.checkouts(), 1)
    const hits = ['POST /login', 'GET /api/me', 'DELETE /api/v1/notes/1', 'GET /api/me']
    assert.deepEqual(lab.fork.hits, hits)
    assert.deepEqual(lab.live.hits, [])
    assert.ok(lab.custody.every(c => c === 'isolated_fork_explore'))
  })

  it('fetch -> loginAs signs in on that same fork, and an off-target hop first does not pin the round', async t => {
    const lab = await exploreLab(t)
    const got = await lab.explore(`${CODE}
      const asset = await code('recon_r1', '${lab.assets.origin}/app.js')
      const reserved = await code('prove_p1', '/api/me')
      let signIn = 'signed_in'
      try { ${SIGN_IN} } catch (e) { signIn = e.reasonCode ?? e.message }
      return { asset, reserved, signIn }`)
    // Both copies answer 401 (no session): the reserved persona reached the disposable fork.
    assert.deepEqual(got, { asset: 401, reserved: 401, signIn: 'signed_in' })
    assert.equal(lab.checkouts(), 1)
    assert.deepEqual(lab.fork.hits, ['GET /api/me', 'POST /login'])
    assert.deepEqual(lab.live.hits, [])
  })
})

const LOGOUT = 'tok-logout-91c2e07a'
const EDIT = 'tok-edit-5b80d3f6'
const CREATE = 'tok-create-e4417ac9'
const META = 'tok-meta-08fd62b1'
const form = (action: string, token: string) =>
  `<form method="post" action="${action}"><input type="hidden" name="_token" value="${token}"></form>`

interface Submit {
  readonly path: string
  readonly header: string | undefined
  readonly body: string
}

/** A real broker against a real app whose pages render forms; `submits` is what the app received. */
async function formLab(t: TestContext, manyForms = 0) {
  const submits: Submit[] = []
  const { origin } = await listen(t, (req, url, body, res) => {
    const who = /sid=([a-z]+)/.exec(req.headers.cookie ?? '')?.[1] ?? 'none'
    if (req.method === 'POST') {
      const header = req.headers['x-csrf-token']
      submits.push({ path: url.pathname, header: header as string | undefined, body })
      return res.end('{}')
    }
    const many = Array.from({ length: manyForms }, (_, i) => form(`/rows/${i}`, `tok-row-${i}-a7`))
    const pages: Record<string, string> = {
      '/items/1/edit': form('/logout', `${LOGOUT}-${who}`) + form('/items/1', `${EDIT}-${who}`),
      '/items/new': form('/api/v1/items', `${CREATE}-${who}`),
      '/app/home': `<meta name="csrf-token" content="${META}">`,
      '/rows/all': many.join(''),
    }
    res.writeHead(200, { 'content-type': 'text/html' })
    res.end(`<html><body>${pages[url.pathname] ?? ''}</body></html>`)
  })
  const persona = (handle: string): ResolvedPersona => ({
    ...{ id: handle, handle, roleLabel: handle, originAllowlist: [origin] },
    ...{ authKind: 'cookie', headerName: null, secret: `sid=${handle}`, canaryMarkers: [] },
  })
  const grant: Grant = {
    ...{ origin, tier: 3, allowLocalLab: true, maxRpsPerOrigin: 1_000 },
    canRead: o => o === origin,
    isStateChangeApproved: () => ({ kind: 'approved' }),
    audit: () => undefined,
    personas: new Map(['alice', 'bob'].map(h => [h, persona(h)])),
  }
  const broker = new SealedRunBroker({ rejectUnauthorized: false })
  const send = (who: string, method: 'GET' | 'POST', path: string, body?: string) => {
    const req: BrokerHttpRequest = {
      ...{ hopCustody: 'isolated_prove', egress: { plane: 'script_http', roundId: null } },
      ...{ origin, method, pathAndQuery: path, persona: who, session: 'round-1', csrfBind: true },
      ...{ runId: 'run-r2w4', assignmentId: 'w1', followRedirects: false },
      headers: body === undefined ? {} : { 'content-type': 'application/x-www-form-urlencoded' },
      ...(body === undefined ? {} : { body }),
    }
    return broker.executeHttp(req, grant, AbortSignal.timeout(4_000))
  }
  const submit = async (who: string, path: string, body: string) => {
    await send(who, 'POST', path, body)
    const { header, body: wire } = submits.at(-1)!
    return { header, token: new URLSearchParams(wire).get('_token'), wire }
  }
  return { send, submit }
}

/** The custody placeholder the page shows for the hidden field of the form posting to `action`. */
function shownToken(body: string, action: string): string {
  const shown = body.split(`action="${action}"`)[1]?.split('value="')[1]?.split('"')[0] ?? ''
  assert.match(shown, /^\[redacted:csrf:.*#sha256-[0-9a-f]{64}\]$/)
  return shown
}

describe('F-16: per-form action-keyed CSRF custody', () => {
  it('a page with a logout form before its edit form submits each form its own token', async t => {
    const lab = await formLab(t)
    await lab.send('alice', 'GET', '/items/1/edit')
    const edit = await lab.submit('alice', '/items/1', 'title=x')
    assert.deepEqual([edit.token, edit.header], [`${EDIT}-alice`, `${EDIT}-alice`])
    const logout = await lab.submit('alice', '/logout', 'all=1')
    assert.equal(logout.token, `${LOGOUT}-alice`)
    const other = await lab.submit('alice', '/unrelated', 'a=1')
    assert.equal(other.token, `${LOGOUT}-alice`, 'no matching form: the page-level token')
  })

  it('a token copied out of the edit form rides to a sibling object as that form token', async t => {
    const lab = await formLab(t)
    const page = await lab.send('alice', 'GET', '/items/1/edit')
    const echoed = new URLSearchParams({ _token: shownToken(String(page.body), '/items/1') })
    assert.equal((await lab.submit('alice', '/items/2', String(echoed))).token, `${EDIT}-alice`)
  })

  it('a form served at /items/new binds at its action /api/v1/items, past a newer page token', async t => {
    const lab = await formLab(t)
    await lab.send('alice', 'GET', '/items/new')
    await lab.send('alice', 'GET', '/items/1/edit')
    assert.equal((await lab.submit('alice', '/api/v1/items', 'n=1')).token, `${CREATE}-alice`)
  })

  it('a page of many forms keeps the header token of an earlier page', async t => {
    const lab = await formLab(t, 80)
    await lab.send('alice', 'GET', '/app/home')
    await lab.send('alice', 'GET', '/rows/all')
    const { header } = await lab.submit('alice', '/app/save', 'a=1')
    assert.equal(header, META)
    assert.equal((await lab.submit('alice', '/rows/79', 'a=1')).token, 'tok-row-79-a7')
  })

  it("another persona's echoed placeholder never resolves to that persona's token", async t => {
    const lab = await formLab(t)
    const page = await lab.send('alice', 'GET', '/items/1/edit')
    const foreign = shownToken(String(page.body), '/items/1')
    const unarmed = await lab.submit(
      'bob',
      '/items/1',
      String(new URLSearchParams({ _token: foreign })),
    )
    assert.equal(unarmed.token, foreign, 'an empty jar leaves it literal')
    await lab.send('bob', 'GET', '/items/1/edit')
    const body = String(new URLSearchParams({ _token: foreign, nonce: foreign }))
    const armed = await lab.submit('bob', '/items/1', body)
    assert.equal(armed.token, `${EDIT}-bob`, "the carrier slot holds bob's own token")
    assert.equal(
      new URLSearchParams(armed.wire).get('nonce'),
      foreign,
      'any other field is literal',
    )
    assert.ok(!armed.wire.includes('alice'))
  })

  it('resolves actions as a browser does and drops cross-origin forms', () => {
    const at = (html: string) =>
      extractFormActionCsrf('text/html', html, new URL('https://app-a.test/a/b?q=1')).map(f => [
        f.actionPath,
        f.value,
      ])
    assert.deepEqual(at(form('', 'v1') + form('c?x=1', 'v2') + form('/a/b', 'v3')), [
      ['/a/b', 'v1'],
      ['/a/c', 'v2'],
    ])
    assert.deepEqual(at(`<base href="/root/">${form('save', 'v1')}`), [['/root/save', 'v1']])
    assert.deepEqual(at(form('https://app-b.test/x', 'v1') + form('javascript:void(0)', 'v2')), [])
  })
})
