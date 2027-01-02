/**
 * Two false declines of the stored-sink auto-armer (`choreography/stored-sink.ts`), over the production spine
 * (`createSeamScanRuntimeOnHost` -> real broker -> `CodingProveHost` -> untouched kernel) against 127.0.0.1 apps:
 *   - the writer opens the page that shows its own stored markup with `user.newPage()`: the host renders it once more as
 *     `principal_b`, and only the app that stores raw markup confirms (real Chromium);
 *   - an outbound-callback round no second principal could answer never counts as a stored write that was not committed.
 * Defensive QA verification only: synthetic apps and a benign execution canary.
 */
import assert from 'node:assert/strict'
import { after, before, describe, it, type TestContext } from 'node:test'
import {
  buildPlaywrightChromiumLaunchOptions,
  launchPlaywrightChromium,
} from '../src/server/boundary/browser/launch.ts'
import { CanaryBroker } from '../src/server/boundary/transport/canary-broker.ts'
import { PROVE_OOB_DRAIN_WINDOW } from '../src/server/verify/coding-prove/oob/custody-session.ts'
import { listenDisposable } from './helpers/disposable.ts'
import { createSeamScanRuntime, type SeamScanPersonaWire } from './helpers/seam-scan-runtime.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

const STORED_SINK = 'coding_prove.auto_armer.stored_sink'
const member = (id: string): SeamScanPersonaWire => ({
  headers: { cookie: `sid=${id}-session-token` },
  tenant: 'tenant-a',
  role: 'member',
  privilege: 'member',
})
const PERSONAS = { alice: member('alice'), bob: member('bob') }
const storedSinkCounters = (counters: Readonly<Record<string, number>>) =>
  Object.fromEntries(Object.entries(counters).filter(([name]) => name.startsWith(STORED_SINK)))

let gap: string | null = null
before(async () => {
  try {
    const options = buildPlaywrightChromiumLaunchOptions({ env: process.env })
    await (await launchPlaywrightChromium<{ close(): Promise<void> }>(options)).close()
  } catch (err) {
    gap = `no Playwright Chromium on this node: ${err instanceof Error ? err.message : String(err)}`
  }
})

const escapeHtml = (t: string): string => t.replace(/[&<>"']/g, c => `&#${c.charCodeAt(0)};`)

/** Both members read the feed, alice comments, and alice alone opens the feed in a live page. */
const WRITER_VIEWS_OWN_COMMENT = `
const n = kovo.mint('browserExecNonce')
const alice = kovo.user('alice'), bob = kovo.user('bob')
await alice.fetch('/feed')
await bob.fetch('/feed')
const text = '<img src="data:," onerror="__kovoAttestExecution(\\'' + n + '\\')">'
await alice.fetch('/comments', { method: 'POST', json: { text } })
await (await alice.newPage()).goto('/feed')`

async function proveFeed(t: TestContext, render: (text: string) => string) {
  const comments: string[] = []
  const { origin } = await listenDisposable(t, async (req, res) => {
    let raw = ''
    for await (const chunk of req) raw += String(chunk)
    const { pathname } = new URL(req.url ?? '/', 'http://app-a.example')
    if (pathname === '/comments' && req.method === 'POST') {
      comments.push((JSON.parse(raw) as { text: string }).text)
      return void res.writeHead(201, { 'content-type': 'application/json' }).end('{"ok":true}')
    }
    res
      .writeHead(pathname === '/feed' ? 200 : 404, { 'content-type': 'text/html; charset=utf-8' })
      .end(`<!doctype html><title>Feed</title><ul>${comments.map(render).join('')}</ul>`)
  })
  const rt = await createSeamScanRuntime({ target: origin, browser: true, personas: PERSONAS })
  try {
    const script = WRITER_VIEWS_OWN_COMMENT
    const out = await rt.kernel.runProofScript({ oracle: 'xss_stored', script })
    const counters = storedSinkCounters(rt.counters())
    return { out, counters, dump: JSON.stringify({ out, counters }) }
  } finally {
    await rt.dispose()
  }
}

describe('stored markup only its writer opened, in a live page (real Chromium)', () => {
  it('TP twin: raw markup confirms once the host renders the page as principal_b', async t => {
    if (gap) return t.skip(gap)
    const { out, counters, dump } = await proveFeed(t, text => text)
    assert.equal(out.confirmed, true, dump)
    assert.deepEqual(Object.keys(counters), [`${STORED_SINK}.confirmed`], dump)
  })

  it('clean twin: escaped markup rejects (0 FP)', async t => {
    if (gap) return t.skip(gap)
    const { out, counters, dump } = await proveFeed(t, escapeHtml)
    assert.equal(out.confirmed, false, dump)
    assert.equal(out.reasonCode, 'binding_not_invoked', dump)
    assert.equal(counters[`${STORED_SINK}.confirmed`], undefined, dump)
  })
})

let broker: CanaryBroker
before(async () => {
  broker = new CanaryBroker()
  await broker.startListener({ host: '127.0.0.1', port: 0 })
})
after(async () => {
  await broker.stopListener()
  broker.closeOob()
})

const SINGLE_HOP = `
const send = url => kovo.user('alice').fetch('/hooks', { method: 'POST', json: { url } })
await kovo.control(() => send(kovo.mint('oobCanary', { carrier: 'inert' })))
await kovo.probe(() => send(kovo.mint('oobCanary')))`

async function proveUnfetched(t: TestContext, script: string) {
  using _narrow = PROVE_OOB_DRAIN_WINDOW.narrowForTests(200)
  const { origin } = await listenDisposable(t, async (req, res) => {
    for await (const _ of req);
    res.writeHead(202, { 'content-type': 'application/json' }).end('{"queued":true}')
  })
  const rt = await createSeamScanRuntime({
    target: origin,
    personas: PERSONAS,
    canaryBroker: broker,
  })
  try {
    const out = await rt.kernel.runProofScript({ oracle: 'oob_custody', script })
    const counters = storedSinkCounters(rt.counters())
    return { out, counters, dump: JSON.stringify({ out, counters }) }
  } finally {
    await rt.dispose()
  }
}

describe('what a rejected outbound-callback round counts', () => {
  it('a single hop that was never fetched counts no stored-sink decline at all', async t => {
    const { out, counters, dump } = await proveUnfetched(t, SINGLE_HOP)
    assert.equal(out.confirmed, false, dump)
    assert.equal(out.reasonCode, 'oob_no_connection_hit', dump)
    assert.deepEqual(counters, {}, dump)
  })
})
