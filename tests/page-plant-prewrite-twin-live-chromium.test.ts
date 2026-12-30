/**
 * A stored `browser_exec` proof planted through the WRITER's own page, whole (real Chromium, the engine's own round
 * custody over one real `RequestBroker` and its origin barrier, real prove host, untouched kernel; loopback app).
 *
 * Alice's compose page submits the payload. That write is held back, already admitted, until the host rendered bob's
 * clean twin on the round's own admission and a second browser slot, so nothing waits on itself:
 *   - the vulnerable app confirms, and the target saw bob's twin render before alice's write;
 *   - the escaping app never confirms (0 FP).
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

const COMPOSE = `<!doctype html><title>compose</title>
  <label>Text <input id="text"></label><button>Save</button><output></output><script>
  document.querySelector('button').onclick = async () => {
    const body = JSON.stringify({ text: document.querySelector('#text').value })
    const headers = { 'content-type': 'application/json' }
    const res = await fetch('/posts', { method: 'POST', headers, body })
    document.querySelector('output').textContent = 'saved ' + res.status
  }</script>`

async function startApp(t: TestContext, escapes: boolean) {
  const posts = ['a plain first post']
  const hits: string[] = []
  const written: string[] = []
  const { origin } = await listenDisposable(t, async (req, res) => {
    const { pathname } = new URL(req.url ?? '/', 'http://app.test')
    let body = ''
    for await (const chunk of req) body += String(chunk)
    const cookies = (req.headers.cookie ?? '').split(/;\s*/)
    const user = USERS.find(u => cookies.includes(`sid=${sessionOf(u)}`)) ?? 'anonymous'
    if (pathname === '/posts') hits.push(`${user} ${req.method}`)
    if (user === 'anonymous') return void res.writeHead(401).end()
    if (req.method === 'POST') {
      written.push(body)
      posts.push((JSON.parse(body) as { text: string }).text)
      return void res.writeHead(201, { 'content-type': 'application/json' }).end('{"ok":true}')
    }
    const shown = posts.map(p => `<li>${escapes ? p.replaceAll('<', '&lt;') : p}</li>`).join('')
    res
      .writeHead(200, { 'content-type': 'text/html; charset=utf-8' })
      .end(pathname === '/compose' ? COMPOSE : `<!doctype html><title>posts</title>${shown}`)
  })
  return { origin, hits, written }
}

const personaOf = (user: string, origin: string) =>
  ({
    ...{ id: user, handle: user, roleLabel: 'member', tenantRef: 'org-a', canaryMarkers: [] },
    ...{ originAllowlist: [origin], authKind: 'cookie', headerName: 'Cookie' },
    secret: `sid=${sessionOf(user)}`,
  }) as unknown as ResolvedPersona

/** Bob reads the page, alice's page plants the payload on it, bob's page opens it again. */
const SCRIPT = `
  const n = kovo.mint('browserExecNonce')
  const [alice, bob] = [kovo.user('alice'), kovo.user('bob')]
  await kovo.setup(() => bob.fetch('/posts'))
  await kovo.probe(async () => {
    const page = await alice.newPage()
    await page.goto('/compose')
    await page.getByLabel('Text').fill('<script>__kovoAttestExecution("' + n + '")</script>')
    await page.getByRole('button').click()
    await page.getByText('saved 201').waitFor()
    await (await bob.newPage()).goto('/posts')
  })`

const broker = new SealedRunBroker({ rejectUnauthorized: false })
const storeDir = storeScratchDir('kovo-page-plant-')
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

async function prove(t: TestContext, escapes: boolean) {
  const app = await startApp(t, escapes)
  const { origin } = app
  const runId = `run-page-plant-${escapes ? 'clean' : 'vulnerable'}`
  const run = sealedProveRun(async (persona, req) => {
    const res = await fetch(req.url, { headers: { cookie: `sid=${sessionOf(persona)}` } })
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
    if (ex.method === 'GET') return run.sealLoad(ex.personaHandle, url.href, ex.status, ex.body)
    return run.sealHop(ex.personaHandle, {
      ...{ method: ex.method, url, status: ex.status, responseBody: ex.body },
      ...{
        requestHeaders: { 'content-type': 'application/json' },
        body: app.written.at(-1) ?? null,
      },
      responseHeaders: { 'content-type': 'application/json' },
    })
  })
  assert.ok(browser !== null)
  const seam: V9Option7ExecutionSeam = {
    ...NO_SEAM_RUN_CONTROLS,
    frontierStore: NO_FRONTIER_STORE,
    getMetrics: ZERO_SEAM_METRICS,
    hostRuntime: liveHostRuntime,
    ...seamFieldsFor(createTestCodingSwarmSeam()),
    ...{ storage, browser },
    v9ProveRoundBroker: { workerId: 'w-page-plant', broker },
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

describe('a payload planted through the page UI (real Chromium, real round custody)', () => {
  it('confirms on the vulnerable app: the viewer twin rendered before the write', async t => {
    if (gap !== null) return t.skip(gap)
    const { out, app, counters } = await prove(t, false)
    const dump = JSON.stringify({ out, hits: app.hits }, null, 1)
    assert.equal(out.confirmed, true, dump)
    // Bob's setup read, then the host's render of his twin, both ahead of alice's write.
    assert.deepEqual(app.hits.slice(0, 3), ['bob GET', 'bob GET', 'alice POST'], dump)
    assert.ok(!counters.some(c => c.includes('prewrite_twin_dropped')), dump)
  })

  it('never confirms on the escaping clean twin (0 FP)', async t => {
    if (gap !== null) return t.skip(gap)
    const { out, app } = await prove(t, true)
    const dump = JSON.stringify({ out, hits: app.hits }, null, 1)
    assert.equal(out.confirmed, false, dump)
    assert.equal(out.reasonCode, 'binding_not_invoked', dump)
  })
})
