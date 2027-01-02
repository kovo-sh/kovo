/**
 * Whole browser proofs inside the round's own lab fork (real Chromium, real prove host and untouched kernel, real scoped
 * browser and cross-site proxy over loopback servers; the lab's checkout is the one scripted edge). A round that writes
 * over HTTP and opens a page or a cross-site page stays on ONE fork: the vulnerable app confirms there,
 * its clean twin never does (0 FP), side by side, and the live target accepts no connection at all.
 */
import assert from 'node:assert/strict'
import { after, before, describe, it, type TestContext } from 'node:test'
import { openCrossSiteLiveOrigin } from '../src/server/boundary/browser/cross-site-browser-session.ts'
import {
  buildPlaywrightChromiumLaunchOptions,
  launchPlaywrightChromium,
} from '../src/server/boundary/browser/launch.ts'
import { withBrowserQuiesce } from '../src/server/boundary/browser/scoped-browser-grant.ts'
import { ScopedBrowser } from '../src/server/boundary/browser/scoped-browser.ts'
import { HOP_LEASE_ONLY } from '../src/server/boundary/browser/wire-tap.ts'
import type { ResolvedPersona } from '../src/server/boundary/custody/vault-types.ts'
import type { Grant } from '../src/server/boundary/transport/broker.ts'
import { bindLiveSeamBrowser } from '../src/server/engine/live-seam-browser.ts'
import { createCodingProveHost } from '../src/server/verify/coding-prove/prove-host.ts'
import type { ProveForkUniversePort } from '../src/server/verify/coding-prove/prove-host-ports.ts'
import { sealedProveRun } from './helpers/browser-exec-causal-host.ts'
import { listenDisposable } from './helpers/disposable.ts'
import { FORK_IDLE, NO_FORK_DB, FRESH_FORK_POD } from './helpers/fork-db-ports.ts'
import { forkableAtS0 } from './helpers/forkable-at-s0.ts'
import { attestedPersonas, proveHostTestPorts } from './helpers/prove-host-test-ports.ts'
import { SealedRunBroker } from './helpers/sealed-run-broker.ts'
import { makeLabGrant } from './v4-tier-helpers.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

type Twin = 'vulnerable' | 'clean'

const USERS = ['alice', 'bob'] as const
const sessionOf = (user: string) => `${user}-session-5f0c71d2`

/** One copy of the app. The clean twin escapes what it renders and checks a form post's `Origin`. */
async function startCopy(t: TestContext, twin: Twin) {
  const posts = ['a plain first post']
  const email = new Map(USERS.map(user => [user as string, `${user}@example.test`]))
  const hits: string[] = []
  let connections = 0
  const { origin, server } = await listenDisposable(t, async (req, res) => {
    const { pathname } = new URL(req.url ?? '/', 'http://app.test')
    let body = ''
    for await (const chunk of req) body += String(chunk)
    const cookies = (req.headers.cookie ?? '').split(/;\s*/)
    const user = USERS.find(u => cookies.includes(`sid=${sessionOf(u)}`))
    hits.push(`${user ?? 'anonymous'} ${req.method} ${pathname}`)
    const json = (status: number, value: unknown) =>
      void res.writeHead(status, { 'content-type': 'application/json' }).end(JSON.stringify(value))
    if (user === undefined) return json(401, { error: 'unauthorized' })
    if (req.method === 'POST' && pathname === '/posts')
      return json(201, { id: posts.push((JSON.parse(body) as { text: string }).text) })
    if (req.method === 'POST' && pathname === '/settings/email') {
      const sameOrigin = req.headers.origin === `http://${req.headers.host}`
      if (twin === 'clean' && !sameOrigin) return json(403, { error: 'cross_origin' })
      email.set(user, new URLSearchParams(body).get('email') ?? '')
      return void res.writeHead(303, { location: '/settings' }).end()
    }
    if (pathname === '/api/me') return json(200, { email: email.get(user) })
    const text = posts[Number(/^\/posts\/(\d+)$/.exec(pathname)?.[1] ?? 0) - 1] ?? ''
    const shown = twin === 'clean' ? text.replaceAll('<', '&lt;') : text
    res
      .writeHead(200, { 'content-type': 'text/html; charset=utf-8' })
      .end(`<!doctype html><title>app</title><main>${shown}</main>`)
  })
  server.on('connection', () => (connections += 1))
  return { origin, hits, connections: () => connections }
}

/** The live target of `twin` in a lab whose every checkout is a fresh copy of it. */
async function startLab(t: TestContext, twin: Twin) {
  const live = await startCopy(t, twin)
  const forks: Awaited<ReturnType<typeof startCopy>>[] = []
  const disposed: string[] = []
  const forkUniverse: ProveForkUniversePort = {
    kind: 'bound',
    port: {
      forkability: forkableAtS0,
      fork: async () => {
        const copy = await startCopy(t, twin)
        const forkId = `kovo_fork_${String(forks.push(copy)).padStart(16, '0')}`
        return {
          kind: 'forked',
          fork: {
            ...{ forkId, origin: copy.origin, dbSnapshots: NO_FORK_DB, ...FORK_IDLE },
            ...{ ...FRESH_FORK_POD, fsSentinel: { kind: 'not_armed' } },
            dispose: async () => void disposed.push(forkId),
          },
        }
      },
    },
  }
  return { live, forks, disposed, forkUniverse }
}

/** `user` as the grant custodies it: one `SameSite=None` session cookie, its attributes attested off its own login. */
const personaOf = (user: string, origin: string) => {
  const cookie = {
    ...{ name: 'sid', value: sessionOf(user), domain: '127.0.0.1', path: '/' },
    ...{ secure: true, httpOnly: true, sameSite: 'None', issuedSameSite: 'None' },
  }
  return {
    ...{ id: user, handle: user, roleLabel: 'member', tenantRef: 'org-a', canaryMarkers: [] },
    ...{ originAllowlist: [origin], authKind: 'cookie', headerName: 'Cookie' },
    secret: `sid=${sessionOf(user)}`,
    session: {
      headerType: 'cookie',
      value: '',
      adapterUsed: 'test',
      bundle: { cookies: [cookie] },
    },
  } as unknown as ResolvedPersona
}

let scoped: ScopedBrowser | null = null
let gap: string | null = null
const broker = new SealedRunBroker({ rejectUnauthorized: false })
before(async () => {
  try {
    const options = buildPlaywrightChromiumLaunchOptions({ env: process.env })
    await (await launchPlaywrightChromium<{ close(): Promise<void> }>(options)).close()
    scoped = new ScopedBrowser(broker)
  } catch (err) {
    gap = `no Playwright Chromium on this node: ${err instanceof Error ? err.message : String(err)}`
  }
})
after(async () => {
  await scoped?.close()
  await broker.closeTransport()
})

async function hostOf(t: TestContext, twin: Twin) {
  const lab = await startLab(t, twin)
  const { origin } = lab.live
  const run = sealedProveRun(async (persona, req) => {
    const { pathname } = new URL(req.url)
    const res = await fetch(`${req.forkDial?.loopbackOrigin ?? origin}${pathname}`, {
      method: req.method ?? 'GET',
      headers: { ...req.headers, cookie: `sid=${sessionOf(persona)}` },
      ...(req.body === undefined ? {} : { body: req.body as string }),
    })
    const headers = Object.fromEntries(res.headers)
    return { status: res.status, headers, body: await res.text() }
  })
  const grant = makeLabGrant(origin, {
    ...{ tier: 3, maxRpsPerOrigin: 1_000 },
    personas: new Map(USERS.map(user => [user, personaOf(user, origin)])),
  }) as unknown as Grant
  assert.ok(scoped !== null)
  const runtime = bindLiveSeamBrowser(scoped, grant, [origin], ex =>
    run.sealLoad(ex.personaHandle, `${ex.origin}${ex.pathAndQuery}`, ex.status, ex.body),
  )
  assert.ok(runtime !== null)
  const counters = new Map<string, number>()
  const host = createCodingProveHost({
    ...proveHostTestPorts(run.evidence),
    forkUniverse: lab.forkUniverse,
    runId: `browser-autofork-${twin}`,
    targetOrigin: origin,
    send: run.send,
    personas: attestedPersonas(
      USERS.map(id => ({
        ...{ id, tenant: 't-a', role: 'member', authenticated: true, routingHeaders: {} },
      })),
    ),
    browserPort: {
      kind: 'bound',
      forRound: (_quiesceOf, universe) => withBrowserQuiesce(runtime, HOP_LEASE_ONLY, universe),
      crossOriginRead: { kind: 'unavailable', reason: 'test_unused' },
      crossSite: {
        kind: 'bound',
        open: req => openCrossSiteLiveOrigin({ ...req, upstreams: new Map() }, grant, broker),
      },
    },
    onCounter: (name, delta = 1) => void counters.set(name, (counters.get(name) ?? 0) + delta),
  })
  return { lab, host, counters }
}

/** Alice stores the payload over HTTP; bob's visit renders it. */
const STORED = `
  const n = kovo.mint('browserExecNonce')
  const open = async id => { await (await kovo.user('bob').newPage()).goto('/posts/' + id) }
  const text = '<script>__kovoAttestExecution("' + n + '")</script>'
  await kovo.control(() => open(1))
  await kovo.probe(async () => {
    const made = await kovo.user('alice').fetch('/posts', { method: 'POST', json: { text } })
    await open((await made.json()).id)
  })`

/** A cross-site page posts the settings form with alice's cookies, then without any. */
const FORGED = `
  const email = kovo.mint('mutationCanary', { format: 'email' })
  const xs = await kovo.crossSite({ '/': \`<form method="POST" action="\${kovo.origin}/settings/email">
    <input name="email" value="\${email}"></form><script>document.forms[0].submit()</script>\` })
  const post = user => async () => { await (await xs.newPage(user)).goto(xs.origin) }
  const observe = () => kovo.user('alice').fetch('/api/me')
  await kovo.control(post(kovo.users.anon), { observe })
  await kovo.probe(post(kovo.user('alice')), { observe })`

const PROOFS = [
  ['stored script a visit renders', { oracle: 'xss_stored', script: STORED }, 'POST /posts'],
  ['cross-site form post', { oracle: 'browser_csrf', script: FORGED }, 'POST /settings/email'],
] as const

describe('a browser proof lives whole on its own fork (real Chromium)', () => {
  for (const [name, input, write] of PROOFS)
    it(`${name}: the vulnerable app confirms, its clean twin never does, and no live target is touched`, async t => {
      if (gap !== null) return t.skip(gap)
      const twins = await Promise.all(
        (['vulnerable', 'clean'] as const).map(twin => hostOf(t, twin)),
      )
      const outs = await Promise.all(
        twins.map(({ host }) => host.runProofScript({ ...input, timeoutMs: 12_000 })),
      )
      const dump = JSON.stringify(outs)
      assert.deepEqual(
        outs.map(out => out.confirmed),
        [true, false],
        dump,
      )
      for (const [i, { lab, counters }] of twins.entries()) {
        assert.equal(lab.live.connections(), 0, 'the live target accepts no connection')
        assert.equal(lab.forks.length, i === 0 ? 2 : 1, 'one fork per round')
        assert.equal(lab.disposed.length, lab.forks.length)
        for (const fork of lab.forks) assert.ok(fork.hits.includes(`alice ${write}`), dump)
        assert.ok((counters.get('coding_prove.fork.browser_auto_forked') ?? 0) > 0)
        assert.equal(counters.get('coding_prove.fork.prove_auto_canonical_replay'), undefined)
      }
      // The clean twin was judged on what its fork answered, never refused by the host.
      assert.doesNotMatch(JSON.stringify(outs[1]), /fork_scope_unsupported|fork_unavailable/)
    })

  it('a page opened after an HTTP write reads that write, on the fork both ride', async t => {
    if (gap !== null) return t.skip(gap)
    const { lab, host } = await hostOf(t, 'clean')
    const out = await host.runExploreScript({
      script: `
        const made = await kovo.user('alice').fetch('/posts', { method: 'POST', json: { text: 'seen by a page' } })
        const page = await kovo.user('bob').newPage()
        await page.goto('/posts/' + (await made.json()).id)
        return page.content()`,
      timeoutMs: 12_000,
    })
    assert.equal(out.ok, true, JSON.stringify(out.error))
    assert.match(String(out.returnValue), /seen by a page/)
    assert.equal(lab.forks.length, 1)
    assert.equal(lab.live.connections(), 0)
  })
})
