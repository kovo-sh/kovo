/**
 * A stored `browser_exec` proof whose viewer page also puts the stored value in its own image URL, whole (real Chromium,
 * the engine's own round custody over one real `RequestBroker`, real prove host, untouched kernel; loopback app).
 *
 * Alice saves a display name through one `user.fetch()`; bob opens her profile, which shows the name in a heading and
 * asks for `/avatar?name=<name>`, as generated-avatar services do. That image GET is a read bob's page sends after its
 * document was served, so it cannot have planted the name:
 *   - the raw heading executes and must confirm, with the avatar as without it;
 *   - the escaped heading never confirms, although its page sends the same avatar request (0 FP).
 * The run fact log is the `sealedProveRun` test fill of the broker WireTap.
 */
import assert from 'node:assert/strict'
import { rmSync } from 'node:fs'
import { join } from 'node:path'
import { after, before, describe, it, type TestContext } from 'node:test'
import {
  buildPlaywrightChromiumLaunchOptions,
  launchPlaywrightChromium,
} from '../src/server/boundary/browser/launch.ts'
import { ScopedBrowser } from '../src/server/boundary/browser/scoped-browser.ts'
import type { ResolvedPersona } from '../src/server/boundary/custody/vault-types.ts'
import type { Grant } from '../src/server/boundary/transport/broker.ts'
import { liveHostRuntime } from '../src/server/core/fx/host-runtime.ts'
import { createSeamRoundCustody } from '../src/server/engine/coding-swarm/seam-kernel-port.ts'
import type { V9Option7ExecutionSeam } from '../src/server/engine/index.ts'
import { bindLiveSeamBrowser } from '../src/server/engine/live-seam-browser.ts'
import { createCodingProveHost } from '../src/server/verify/coding-prove/prove-host.ts'
import { sealedProveRun } from './helpers/browser-exec-causal-host.ts'
import { listenDisposable } from './helpers/disposable.ts'
import { attestedPersonas, proveHostTestPorts } from './helpers/prove-host-test-ports.ts'
import { SealedRunBroker } from './helpers/sealed-run-broker.ts'
import {
  NO_FRONTIER_STORE,
  NO_SEAM_RUN_CONTROLS,
  ZERO_SEAM_METRICS,
  createTestCodingSwarmSeam,
  seamFieldsFor,
} from './helpers/seam-test-factory.ts'
import { storeScratchDir } from './helpers/store-scratch-root.ts'
import { openPrimedStore } from './helpers/store-template.ts'
import { makeLabGrant } from './v4-tier-helpers.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

const USERS = ['alice', 'bob'] as const
const sessionOf = (user: string) => `${user}-session-7be1d04a`

interface App {
  readonly heading: 'raw' | 'escaped'
  /** The page's image URL for a member's name. */
  readonly imageOf: (name: string) => string
}
const NAMED_AVATAR = (name: string) => `/avatar?name=${encodeURIComponent(name)}`
const PLAIN_IMAGE = () => '/logo.svg'
/** A Latin-1 file name: a percent escape that is not UTF-8, with nothing of the member in it. */
const LATIN1_IMAGE = () => '/img/caf%E9.svg'

const escapeHtml = (t: string) => t.replace(/[&<>"']/g, c => `&#${c.charCodeAt(0)};`)
const SVG = '<svg xmlns="http://www.w3.org/2000/svg" width="8" height="8"/>'

async function startApp(t: TestContext, { heading, imageOf }: App) {
  const names = ['Plain Member']
  const hits: string[] = []
  const { origin } = await listenDisposable(t, async (req, res) => {
    const { pathname } = new URL(req.url ?? '/', 'http://app.test')
    let body = ''
    for await (const chunk of req) body += String(chunk)
    const cookies = (req.headers.cookie ?? '').split(/;\s*/)
    const user = USERS.find(u => cookies.includes(`sid=${sessionOf(u)}`)) ?? 'anonymous'
    hits.push(`${user} ${req.method} ${req.url}`)
    if (user === 'anonymous') return void res.writeHead(401).end()
    if (req.method === 'POST' && pathname === '/members') {
      names.push((JSON.parse(body) as { name: string }).name)
      const id = names.length
      res.writeHead(201, { 'content-type': 'application/json' })
      return void res.end(JSON.stringify({ id }))
    }
    const name = names[Number(/^\/members\/(\d+)$/.exec(pathname)?.[1]) - 1]
    if (name === undefined)
      return void res.writeHead(200, { 'content-type': 'image/svg+xml' }).end(SVG)
    const shown = heading === 'raw' ? name : escapeHtml(name)
    res
      .writeHead(200, { 'content-type': 'text/html; charset=utf-8' })
      .end(`<!doctype html><title>member</title><h1>${shown}</h1><img src="${imageOf(name)}">`)
  })
  return { origin, hits }
}

const personaOf = (user: string, origin: string) =>
  ({
    ...{ id: user, handle: user, roleLabel: 'member', tenantRef: 'org-a', canaryMarkers: [] },
    ...{ originAllowlist: [origin], authKind: 'cookie', headerName: 'Cookie' },
    secret: `sid=${sessionOf(user)}`,
  }) as unknown as ResolvedPersona

/** Bob opens a plain profile, alice saves her name once, bob opens hers. The nonce is in no URL the script opens. */
const SCRIPT = `
  const n = kovo.mint('browserExecNonce')
  const [alice, bob] = [kovo.user('alice'), kovo.user('bob')]
  const open = async id => { await (await bob.newPage()).goto('/members/' + id) }
  await kovo.control(() => open(1))
  await kovo.probe(async () => {
    const name = '<script>__kovoAttestExecution("' + n + '")</script>'
    const made = await alice.fetch('/members', { method: 'POST', json: { name } })
    await open((await made.json()).id)
    return made
  })`

const broker = new SealedRunBroker({ rejectUnauthorized: false })
const storeDir = storeScratchDir('kovo-static-echo-')
const storage = openPrimedStore(storeDir)
let scoped: ScopedBrowser | null = null
let gap: string | null = null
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
  storage.close()
  rmSync(storeDir, { recursive: true, force: true })
})

let runs = 0
async function prove(t: TestContext, shape: App) {
  const app = await startApp(t, shape)
  const { origin } = app
  const runId = `run-static-echo-${++runs}`
  const run = sealedProveRun(async (persona, req) => {
    const res = await fetch(req.url, {
      method: req.method,
      headers: { ...req.headers, cookie: `sid=${sessionOf(persona)}` },
      ...(typeof req.body === 'string' ? { body: req.body } : {}),
    })
    const headers = Object.fromEntries(res.headers)
    return { status: res.status, headers, body: await res.text() }
  })
  const grant = makeLabGrant(origin, {
    ...{ tier: 3, maxRpsPerOrigin: 1_000 },
    personas: new Map(USERS.map(user => [user, personaOf(user, origin)])),
    isStateChangeApproved: () => ({ kind: 'approved' }),
    // The run whose origin barrier admits the round's page hops.
    scopePolicy: { mode: 'ephemeral_lab', targetOrigins: [origin], runId },
  }) as unknown as Grant
  assert.ok(scoped !== null)
  const browser = bindLiveSeamBrowser(scoped, grant, [origin], ex => {
    const url = new URL(ex.pathAndQuery, ex.origin)
    return run.sealLoad(ex.personaHandle, url.href, ex.status, ex.body)
  })
  assert.ok(browser !== null)
  const seam: V9Option7ExecutionSeam = {
    ...NO_SEAM_RUN_CONTROLS,
    frontierStore: NO_FRONTIER_STORE,
    getMetrics: ZERO_SEAM_METRICS,
    hostRuntime: liveHostRuntime,
    ...seamFieldsFor(createTestCodingSwarmSeam()),
    ...{ storage, browser },
    v9ProveRoundBroker: { workerId: 'w-static-echo', broker },
    v9CrossOriginRead: null,
    v9CrossSiteOrigin: null,
    hostPassiveIntrospect: { kind: 'unavailable' },
    v9TargetLogs: { kind: 'unavailable', reason: 'no_lab_target' },
    v9DbSnapshot: { kind: 'unavailable', reason: 'no_lab_db' },
    v9PlaneCaptures: { kind: 'unavailable', reason: 'no_lab_ext' },
    v9StatementJournal: { kind: 'unavailable', reason: 'test_no_lab_db' },
    v9LabCopy: { state: () => ({ kind: 'idle' }) },
    v9ForkUniverse: { kind: 'unavailable', reason: 'no_lab_fork' },
    v9FsSentinel: { kind: 'host_local_tmp', reason: 'loopback_fixture' },
  }
  const state = { runId, seam, counters: new Map(), bump: () => undefined }
  const custody = createSeamRoundCustody(state, run.send)
  const counters: string[] = []
  const host = createCodingProveHost({
    ...proveHostTestPorts(run.evidence),
    ...{ runId, targetOrigin: origin, send: run.send, runtime: custody.runtime },
    ...{ browserPort: custody.browser, originQuiesce: custody.originQuiesce },
    personas: attestedPersonas(
      USERS.map(id => ({
        ...{ id, tenant: 't-a', role: 'member', authenticated: true, routingHeaders: {} },
      })),
    ),
    onCounter: name => void counters.push(name),
  })
  const out = await host.runProofScript({
    ...{ oracle: 'xss_stored', script: SCRIPT, timeoutMs: 25_000 },
  })
  return { out, app, counters }
}

describe("a stored value the viewer's own page repeats in an image URL (real Chromium)", () => {
  const VULNERABLE: Readonly<Record<string, App['imageOf']>> = {
    'an image URL without the name': PLAIN_IMAGE,
    'an avatar URL that repeats the name': NAMED_AVATAR,
    'an image URL with a Latin-1 escape and no name': LATIN1_IMAGE,
  }
  for (const [name, imageOf] of Object.entries(VULNERABLE))
    it(`raw heading, ${name}: confirms`, async t => {
      if (gap !== null) return t.skip(gap)
      const { out, app, counters } = await prove(t, { heading: 'raw', imageOf })
      const breaches = counters.filter(c => c.includes('nonce_breach') || c.includes('egress_'))
      const dump = JSON.stringify({ out, hits: app.hits, breaches }, null, 1)
      // Alice's one write, then bob's document, then the image his page asked for.
      const written = app.hits.findIndex(h => h === 'alice POST /members')
      const viewed = app.hits.indexOf('bob GET /members/2')
      const drawn = app.hits.findIndex((h, i) => i > viewed && !h.includes('/members'))
      assert.ok(written !== -1 && written < viewed && viewed < drawn, dump)
      assert.equal(out.confirmed, true, dump)
    })

  it('escaped heading, an avatar URL that repeats the name: never confirms (0 FP)', async t => {
    if (gap !== null) return t.skip(gap)
    const { out, app } = await prove(t, { heading: 'escaped', imageOf: NAMED_AVATAR })
    const dump = JSON.stringify({ out, hits: app.hits }, null, 1)
    assert.ok(
      app.hits.some(h => h.startsWith('bob GET /avatar?name=%3Cscript')),
      dump,
    )
    assert.equal(out.confirmed, false, dump)
  })
})
