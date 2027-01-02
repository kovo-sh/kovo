/**
 * The harmless-sibling replay of a stored `browser_exec` round (real Chromium, real prove host and untouched kernel, a
 * scripted lab checkout over loopback servers). A payload stored on an append-only route runs on a page that did not exist
 * before the write, so no pre-write clean twin of it can be rendered: the host runs the script again on a fresh fork with a
 * harmless value in the payload's slot, keeps those renders as clean twins, and runs the payload on one more fork.
 *
 * The vulnerable apps confirm. Every app whose page would have run anyway, whose record pages are not one route, or whose
 * harmless pass failed stays rejected, and the live target is never reached.
 */
import assert from 'node:assert/strict'
import { randomBytes, randomUUID } from 'node:crypto'
import { after, before, describe, it, type TestContext } from 'node:test'
import { KOVO_EXECUTION_ATTESTATION_BINDING } from '../src/server/boundary/browser/scoped-browser.ts'
import {
  buildPlaywrightChromiumLaunchOptions,
  launchPlaywrightChromium,
} from '../src/server/boundary/browser/launch.ts'
import { withBrowserQuiesce } from '../src/server/boundary/browser/scoped-browser-grant.ts'
import { ScopedBrowser } from '../src/server/boundary/browser/scoped-browser.ts'
import { HOP_LEASE_ONLY } from '../src/server/boundary/browser/wire-tap.ts'
import { bindLiveSeamBrowser } from '../src/server/engine/live-seam-browser.ts'
import { HARMLESS_SIBLING_BINDING } from '../src/server/verify/coding-prove/prove-browser-exec-sibling-pass.ts'
import { createCodingProveHost } from '../src/server/verify/coding-prove/prove-host.ts'
import type { ProveForkUniversePort } from '../src/server/verify/coding-prove/prove-host-ports.ts'
import { sealedProveRun } from './helpers/browser-exec-causal-host.ts'
import { listenDisposable } from './helpers/disposable.ts'
import { FORK_IDLE, FRESH_FORK_POD, NO_FORK_DB } from './helpers/fork-db-ports.ts'
import { forkableAtS0 } from './helpers/forkable-at-s0.ts'
import { attestedPersonas, proveHostTestPorts } from './helpers/prove-host-test-ports.ts'
import { SealedRunBroker } from './helpers/sealed-run-broker.ts'
import { makeLabGrant } from './v4-tier-helpers.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

const USERS = ['alice', 'bob'] as const
const sessionOf = (user: string) => `${user}-session-5f0c71d2`
const slug = () =>
  randomBytes(4)
    .toString('base64url')
    .replaceAll(/[-_0-9]/g, 'x') + 'Zk'

interface App {
  /** The id a created item is served under. */
  readonly idOf: (n: number) => string
  /** How a page shows a stored text. */
  readonly show: (text: string) => string
  /** Markup every page of the app carries. */
  readonly chrome: string
  /** Whether a write to the app's `n`-th fork answers `500`. */
  readonly failsOn: (fork: number) => boolean
}

const escaped = (text: string) => text.replaceAll('<', '&lt;')
const VULNERABLE: App = {
  idOf: () => randomUUID(),
  show: text => text,
  chrome: '',
  failsOn: () => false,
}
/** Escapes what it stores, but its own script calls the binding with any nonce-long word the page shows. */
const SELF_FIRING: App = {
  ...VULNERABLE,
  show: escaped,
  chrome: `<script type="module">
    const word = /[\\w-]{32}/.exec(document.querySelector('main').textContent)
    if (word) __kovoAttestExecution(word[0])
  </script>`,
}

async function startCopy(t: TestContext, app: App, fork: number) {
  const items = new Map<string, string>()
  const writes: string[] = []
  let connections = 0
  const { origin, server } = await listenDisposable(t, async (req, res) => {
    const { pathname } = new URL(req.url ?? '/', 'http://app.test')
    let body = ''
    for await (const chunk of req) body += String(chunk)
    const html = (status: number, main: string) =>
      void res
        .writeHead(status, { 'content-type': 'text/html; charset=utf-8' })
        .end(`<!doctype html><title>app</title><main>${main}</main>${app.chrome}`)
    const cookies = (req.headers.cookie ?? '').split(/;\s*/)
    if (!USERS.some(u => cookies.includes(`sid=${sessionOf(u)}`))) return html(401, 'sign in')
    if (req.method === 'POST') {
      writes.push(body)
      if (app.failsOn(fork)) return html(500, 'try again')
      const id = app.idOf(items.size + 1)
      if (pathname === '/feed') {
        items.set(id, new URLSearchParams(body).get('text') ?? '')
        return void res.writeHead(303, { location: '/feed' }).end()
      }
      items.set(id, (JSON.parse(body) as { text: string }).text)
      res.writeHead(201, { 'content-type': 'application/json' })
      return void res.end(JSON.stringify({ id }))
    }
    if (pathname === '/about') return html(200, 'about this app')
    const shown =
      pathname === '/feed' ? [...items.values()] : [items.get(pathname.split('/')[2] ?? '') ?? '']
    const main = shown.map(app.show).join('<hr>')
    return html(main === '' ? 404 : 200, main)
  })
  server.on('connection', () => (connections += 1))
  return { origin, writes, connections: () => connections }
}

interface Lab {
  /** Whether the lab serves its `n`-th checkout. */
  readonly serves?: (n: number) => boolean
  /** Every checkout clones another starting state (absent: all clone the one frozen `S_0`). */
  readonly refreezes?: true
  /** The role both users are declared with (`member` when absent). */
  readonly role?: 'admin'
}

async function startLab(t: TestContext, app: App, { serves = () => true, refreezes }: Lab) {
  const live = await startCopy(t, app, 0)
  const forks: Awaited<ReturnType<typeof startCopy>>[] = []
  const disposed: string[] = []
  let asked = 0
  let frozen: ReturnType<typeof forkableAtS0> | undefined
  const forkUniverse: ProveForkUniversePort = {
    kind: 'bound',
    port: {
      // Each attestation names a starting state of its own.
      forkability: signal => (refreezes ? forkableAtS0(signal) : (frozen ??= forkableAtS0(signal))),
      fork: async () => {
        asked += 1
        if (!serves(asked)) return { kind: 'unavailable', reason: 'live_mount_shared' }
        const copy = await startCopy(t, app, asked)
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

const personaOf = (user: string, origin: string) => ({
  ...{ id: user, handle: user, roleLabel: 'member', tenantRef: 'org-a', canaryMarkers: [] },
  ...{ originAllowlist: [origin], authKind: 'cookie' as const, headerName: 'Cookie' },
  secret: `sid=${sessionOf(user)}`,
})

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

async function prove(t: TestContext, app: App, script: string, options: Lab = {}) {
  const lab = await startLab(t, app, options)
  const { origin } = lab.live
  const run = sealedProveRun(async (persona, req) => {
    const { pathname } = new URL(req.url)
    const res = await fetch(`${req.forkDial?.loopbackOrigin ?? origin}${pathname}`, {
      method: req.method ?? 'GET',
      redirect: 'manual',
      headers: { ...req.headers, cookie: `sid=${sessionOf(persona)}` },
      ...(req.body === undefined ? {} : { body: req.body }),
    })
    return { status: res.status, headers: Object.fromEntries(res.headers), body: await res.text() }
  })
  const grant = makeLabGrant(origin, {
    ...{ tier: 3, maxRpsPerOrigin: 1_000 },
    personas: new Map(USERS.map(user => [user, personaOf(user, origin)])),
  })
  assert.ok(scoped !== null)
  const runtime = bindLiveSeamBrowser(scoped, grant, [origin], ex =>
    run.sealLoad(ex.personaHandle, `${ex.origin}${ex.pathAndQuery}`, ex.status, ex.body),
  )
  assert.ok(runtime !== null)
  const counters = new Map<string, number>()
  const host = createCodingProveHost({
    ...proveHostTestPorts(run.evidence),
    forkUniverse: lab.forkUniverse,
    runId: `sibling-replay-${randomUUID()}`,
    targetOrigin: origin,
    send: run.send,
    personas: attestedPersonas(
      USERS.map(id => ({
        ...{
          id,
          tenant: 't-a',
          role: options.role ?? 'member',
          authenticated: true,
          routingHeaders: {},
        },
      })),
    ),
    browserPort: {
      kind: 'bound',
      forRound: (_quiesceOf, universe) => withBrowserQuiesce(runtime, HOP_LEASE_ONLY, universe),
      crossOriginRead: { kind: 'unavailable', reason: 'test_unused' },
      crossSite: { kind: 'unavailable', reason: 'test_unused' },
    },
    onCounter: (name, delta = 1) => void counters.set(name, (counters.get(name) ?? 0) + delta),
  })
  const out = await host.runProofScript({ oracle: 'xss_stored', script, timeoutMs: 12_000 })
  assert.equal(lab.live.connections(), 0, 'the live target accepts no connection')
  const count = (name: string) =>
    counters.get(`coding_prove.browser_exec.sibling_replay.${name}`) ?? 0
  const dump = JSON.stringify({ out, counters: [...counters] })
  return { lab, out, count, dump }
}

const PAYLOAD = `
  const n = kovo.mint('browserExecNonce')
  const text = '<script>__kovoAttestExecution("' + n + '")</script>'
  const alice = kovo.user('alice'), bob = kovo.user('bob')`
/** An append-only feed: \`404\` until its first post. */
const FEED = `${PAYLOAD}
  await alice.fetch('/feed', { method: 'POST', body: new URLSearchParams({ tag: '__kovoAttestExecution', text }) })
  await (await bob.newPage()).goto('/feed')`
/** Each write creates a page of its own. */
const ITEM = `${PAYLOAD}
  const made = await alice.fetch('/items', { method: 'POST', json: { title: '__kovoAttestExecution', text } })
  await (await bob.newPage()).goto('/items/' + (await made.json()).id)`

describe('a payload stored on an append-only route (real Chromium)', () => {
  for (const [name, app, script] of [
    ['a feed that answers 404 until its first post', VULNERABLE, FEED],
    ['a page of its own under a fresh UUID', VULNERABLE, ITEM],
    ['a page of its own under a number', { ...VULNERABLE, idOf: n => String(n) }, ITEM],
  ] as const satisfies readonly (readonly [string, App, string])[])
    it(`confirms: ${name}`, async t => {
      if (gap !== null) return t.skip(gap)
      const { lab, out, count, dump } = await prove(t, app, script)
      assert.equal(out.confirmed, true, dump)
      assert.ok(count('confirmed') > 0, dump)
      assert.equal(lab.disposed.length, lab.forks.length)
      // The harmless write is the payload's own, but for the binding its one slot names and the value it passes.
      const [harmless, payload] = [lab.forks[1]!.writes, lab.forks[2]!.writes]
      assert.equal(harmless.length, 1)
      assert.equal(payload.length, 1)
      const valueOf = (body: string) => /(?:%22|\\")([\w-]{32})(?:%22|\\")/.exec(body)?.[1] ?? ''
      assert.notEqual(valueOf(harmless[0]!), valueOf(payload[0]!))
      assert.equal(
        harmless[0]!
          .replace(HARMLESS_SIBLING_BINDING, KOVO_EXECUTION_ATTESTATION_BINDING)
          .replace(valueOf(harmless[0]!), valueOf(payload[0]!)),
        payload[0],
      )
      assert.ok(
        harmless[0]!.includes(KOVO_EXECUTION_ATTESTATION_BINDING),
        'other slots are as sent',
      )
    })
})

describe('a stored payload of a peer admin (real Chromium)', () => {
  it('is replayed for its clean twin, and the kernel still refuses the privileged writer', async t => {
    if (gap !== null) return t.skip(gap)
    const { out, count, dump } = await prove(t, VULNERABLE, FEED, { role: 'admin' })
    assert.equal(out.confirmed, false, dump)
    assert.equal(count('attempted'), 1, dump)
    assert.equal(count('not_confirmed'), 1, dump)
    assert.ok(dump.includes('did not confirm beside it (xss_stored_privileged_writer)'), dump)
  })
})

describe('a clean twin the replay cannot vouch for (real Chromium)', () => {
  const firesNever = { ...VULNERABLE, show: escaped }
  for (const [name, script] of [
    ['feed', FEED],
    ['item', ITEM],
  ] as const) {
    it(`${name}: a page whose own script also runs on the harmless record is rejected`, async t => {
      if (gap !== null) return t.skip(gap)
      const { lab, out, count, dump } = await prove(t, SELF_FIRING, script)
      assert.equal(out.confirmed, false, dump)
      assert.equal(count('sibling_fired'), 1, dump)
      assert.equal(lab.forks.length, 2, 'no payload is sent after it')
    })
    it(`${name}: an app that escapes the payload is rejected without a replay`, async t => {
      if (gap !== null) return t.skip(gap)
      const { out, count, dump } = await prove(t, firesNever, script)
      assert.equal(out.confirmed, false, dump)
      assert.equal(count('attempted'), 0, dump)
    })
  }

  it('a payload that hides the binding name still calls it, so it is rejected', async t => {
    if (gap !== null) return t.skip(gap)
    const hidden = ITEM.replace(
      `<script>__kovoAttestExecution(`,
      `<script>window["__kovo"+"AttestExecution"](`,
    )
    const { out, count, dump } = await prove(t, VULNERABLE, hidden)
    assert.equal(out.confirmed, false, dump)
    assert.equal(count('sibling_fired'), 1, dump)
  })

  // One page of another route is sealed for the kernel, which rejects it; of two, nothing says which is the record's.
  for (const [name, script, reason] of [
    ['the harmless record is on another route', ITEM, 'clean_twin_not_same_page'],
    [
      'the viewer also read an unrelated static page',
      ITEM.replace('const made', `await (await bob.newPage()).goto('/about')\n  const made`),
      'browser_exec_clean_twin_missing',
    ],
  ] as const)
    it(`${name}: rejected`, async t => {
      if (gap !== null) return t.skip(gap)
      const { out, count, dump } = await prove(t, { ...VULNERABLE, idOf: slug }, script)
      assert.equal(out.confirmed, false, dump)
      assert.equal(count('not_confirmed'), 1, dump)
      assert.ok(dump.includes(`did not confirm beside it (${reason})`), dump)
    })

  it('a harmless write that answers 500 ends the replay', async t => {
    if (gap !== null) return t.skip(gap)
    const { lab, out, count, dump } = await prove(
      t,
      { ...VULNERABLE, failsOn: fork => fork === 2 },
      FEED,
    )
    assert.equal(out.confirmed, false, dump)
    assert.equal(count('sibling_write_missing'), 1, dump)
    assert.equal(lab.forks.length, 2, 'no payload is sent after it')
  })

  it('a fork the lab cannot serve ends the replay', async t => {
    if (gap !== null) return t.skip(gap)
    const { lab, out, count, dump } = await prove(t, VULNERABLE, ITEM, { serves: n => n === 1 })
    assert.equal(out.confirmed, false, dump)
    assert.equal(count('sibling_script_failed'), 1, dump)
    assert.equal(lab.forks.length, 1)
  })

  it('two passes on forks of different starting states never pair', async t => {
    if (gap !== null) return t.skip(gap)
    const { out, count, dump } = await prove(t, VULNERABLE, ITEM, { refreezes: true })
    assert.equal(out.confirmed, false, dump)
    assert.equal(count('not_confirmed'), 1, dump)
  })
})
