/**
 * A same-origin subframe read still in flight when a `kovo.probe` phase returns is recorded in the round ledger
 * (real Chromium, real broker, prove host and kernel, a 127.0.0.1 app).
 *
 * The page embeds a slow `/embed/panel`. The script returns the document's response only once the target holds the panel
 * request: the page's `/embed/received.png` (a passive image, never an operation) answers after the panel request
 * arrived, so the read is always in flight when the page closes.
 *   - vulnerable: the panel read has its ledger row, and the round settles on the note the other tenant read;
 *   - owner-enforced twin: the same page shape around a refusal never confirms;
 *   - a panel the target never answers, or whose query repeats a key, still fails the phase closed.
 */
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import type { IncomingMessage, ServerResponse } from 'node:http'
import { before, describe, it, type TestContext } from 'node:test'
import { setTimeout as delay } from 'node:timers/promises'

import {
  buildPlaywrightChromiumLaunchOptions,
  launchPlaywrightChromium,
} from '../src/server/boundary/browser/launch.ts'
import { LiveSubframeReads } from '../src/server/boundary/browser/live-subframe-reads.ts'
import type { PageRoute } from '../src/server/boundary/browser/wire-tap-native-hops.ts'
import { listenDisposable } from './helpers/disposable.ts'
import { createSeamScanRuntime } from './helpers/seam-scan-runtime.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

const USERS: Readonly<Record<string, string>> = {
  'sid-alice-7c1e93': 'alice',
  'sid-bob-4f9a02': 'bob',
}
const PERSONAS = {
  alice: { cookies: { sid: 'sid-alice-7c1e93' }, tenant: 'tenant-a', role: 'member' },
  bob: { cookies: { sid: 'sid-bob-4f9a02' }, tenant: 'tenant-b', role: 'member' },
} as const

/** Long enough that a close which does not wait for the panel always ends before it is answered. */
const PANEL_DELAY_MS = 400

type Embed = 'document' | 'subframe_fetch'
interface AppShape {
  readonly access: 'any_member' | 'owner_only'
  readonly panel: 'answered' | 'dropped'
  readonly embed: Embed
  readonly panelQuery: string
}

const embedMarkup = (embed: Embed, src: string): string =>
  embed === 'document'
    ? `<iframe src="${src}"></iframe>`
    : `<iframe srcdoc="<script>fetch('${src}')</script>"></iframe>`

async function serveNotes(t: TestContext, shape: AppShape) {
  const notes = new Map<string, { owner: string; body: string }>()
  let panelsSent = 0
  const received = Promise.withResolvers<void>()
  const app = await listenDisposable(t, (req: IncomingMessage, res: ServerResponse) => {
    const answer = async (): Promise<void> => {
      const chunks: Buffer[] = []
      for await (const chunk of req) chunks.push(chunk as Buffer)
      const url = new URL(req.url ?? '/', 'http://loopback')
      const who = USERS[/sid=([^;]+)/.exec(req.headers.cookie ?? '')?.[1] ?? '']
      const send = (status: number, type: string, body: string): void => {
        res.writeHead(status, { 'content-type': type })
        res.end(body)
      }
      const page = (status: number, text: string): void => {
        const panel = embedMarkup(shape.embed, `/embed/panel${shape.panelQuery}`)
        send(
          status,
          'text/html',
          `<!doctype html><p>${text}</p><img src="/embed/received.png">${panel}`,
        )
      }
      if (url.pathname === '/embed/panel') {
        panelsSent += 1
        received.resolve()
        await delay(PANEL_DELAY_MS)
        if (shape.panel === 'dropped') return void res.destroy()
        return send(200, 'text/html', '<p>side panel</p>')
      }
      if (url.pathname === '/embed/received.png') {
        await received.promise
        return send(200, 'image/png', '')
      }
      if (who === undefined) return send(401, 'text/plain', 'login required')
      if (req.method === 'POST' && url.pathname === '/notes') {
        const id = randomUUID()
        const { body } = JSON.parse(Buffer.concat(chunks).toString()) as { body: string }
        notes.set(id, { owner: who, body })
        return send(201, 'application/json', JSON.stringify({ id }))
      }
      const note = notes.get(url.pathname.split('/')[2] ?? '')
      if (note === undefined) return send(404, 'text/plain', 'not found')
      if (shape.access === 'owner_only' && note.owner !== who) return page(403, 'forbidden')
      return page(200, note.body)
    }
    answer().catch((err: unknown) => res.destroy(err instanceof Error ? err : undefined))
  })
  return { origin: app.origin, panelsSent: () => panelsSent }
}

const READ_IN_PAGE = `
  const canary = kovo.mint('victimCanary')
  const { id } = await (await kovo.setup(() =>
    kovo.user('alice').fetch('/notes', { method: 'POST', json: { body: canary } }))).json()
  await kovo.control(() => kovo.user('alice').fetch('/notes/' + id))
  await kovo.probe(async () => {
    const page = await kovo.user('bob').newPage()
    const [res] = await Promise.all([
      page.goto('/notes/' + id, { waitUntil: 'commit' }),
      page.waitForResponse('**/embed/received.png'),
    ])
    return res
  })
`

async function prove(t: TestContext, over: Partial<AppShape> = {}) {
  const app = await serveNotes(t, {
    ...{ access: 'any_member', panel: 'answered', embed: 'document', panelQuery: '' },
    ...over,
  })
  const rt = await createSeamScanRuntime({ target: app.origin, personas: PERSONAS, browser: true })
  t.after(() => rt.dispose())
  const out = await rt.kernel.runProofScript({
    oracle: 'tenancy_canary',
    mode: 'read',
    script: READ_IN_PAGE,
  })
  const counter = (name: string): number => rt.counters()[`coding_prove.live_round.${name}`] ?? 0
  const panelRows = (out.trace ?? []).filter(row => row.includes('GET /embed/panel'))
  const background = rt.counters()['coding_prove.phase.background_hop_unrecorded.unanswered'] ?? 0
  const brief = JSON.stringify(out)
  return { out, counter, background, panelRows, panelsSent: app.panelsSent(), brief }
}

describe('a subframe read in flight when the proof phase returns', () => {
  let chromiumGap: string | null = null
  before(async () => {
    try {
      const probe = await launchPlaywrightChromium<{ close(): Promise<void> }>(
        buildPlaywrightChromiumLaunchOptions({ env: process.env }),
      )
      await probe.close()
    } catch (err) {
      chromiumGap = `no Playwright Chromium on this node: ${err instanceof Error ? err.message : String(err)}`
    }
  })

  for (const embed of ['document', 'subframe_fetch'] as const)
    it(`vulnerable (${embed}): the read is recorded and the round settles`, async t => {
      if (chromiumGap) return t.skip(chromiumGap)
      const { out, counter, panelRows, panelsSent, brief } = await prove(t, { embed })
      assert.equal(out.reasonCode, 'effect_policy_open', brief)
      assert.equal(panelsSent, 1)
      assert.equal(panelRows.length, 1, brief)
      assert.match(panelRows[0]!, /bob .*GET \/embed\/panel -> 200/)
      assert.equal(counter('unanswered_unrecorded'), 0)
      assert.equal(counter('hop_committed'), 2, 'the document and its panel')
    })

  it('owner-enforced twin: the same page around a refusal never confirms (0 FP)', async t => {
    if (chromiumGap) return t.skip(chromiumGap)
    const { out, counter, panelRows, brief } = await prove(t, { access: 'owner_only' })
    assert.equal(out.confirmed, false, brief)
    assert.equal(out.receiptId, undefined)
    assert.notEqual(out.reasonCode, 'effect_policy_open', brief)
    assert.notEqual(out.reasonCode, 'sandbox_api_misuse', brief)
    assert.equal(panelRows.length, 1, brief)
    assert.equal(counter('unanswered_unrecorded'), 0)
  })

  it('a panel the target never answers is background: the returned document still settles', async t => {
    if (chromiumGap) return t.skip(chromiumGap)
    const { out, counter, background, panelRows, brief } = await prove(t, { panel: 'dropped' })
    assert.equal(out.reasonCode, 'effect_policy_open', brief)
    assert.equal(panelRows.length, 0, brief)
    assert.equal(counter('unanswered_unrecorded'), 1)
    assert.equal(background, 1, 'the lost hop is counted by its cause')
  })

  it('a panel whose query repeats a key is recorded pair by pair and the round settles', async t => {
    if (chromiumGap) return t.skip(chromiumGap)
    const { out, counter, background, panelRows, brief } = await prove(t, {
      panelQuery: '?tag=a&tag=b',
    })
    assert.equal(out.reasonCode, 'effect_policy_open', brief)
    assert.equal(panelRows.length, 1, brief)
    assert.equal(counter('repeated_query_recorded'), 1)
    assert.equal(counter('hop_committed'), 2)
    assert.equal(background, 0)
  })

  for (const over of [{ panel: 'dropped' }, { panelQuery: '?tag=a&tag=b' }] as const)
    it(`owner-enforced twin beside ${JSON.stringify(over)} never confirms (0 FP)`, async t => {
      if (chromiumGap) return t.skip(chromiumGap)
      const { out, brief } = await prove(t, { access: 'owner_only', ...over })
      assert.equal(out.confirmed, false, brief)
      assert.equal(out.receiptId, undefined)
      assert.notEqual(out.reasonCode, 'effect_policy_open', brief)
      assert.notEqual(out.reasonCode, 'sandbox_api_misuse', brief)
    })
})

describe('LiveSubframeReads: what a closing lease waits for', () => {
  const APP = 'http://127.0.0.1:9'
  function routeOf(method: string, path: string, inSubframe: boolean) {
    const aborts: string[] = []
    const main = { url: () => `${APP}/notes/1` }
    const frame = {
      parentFrame: () => (inSubframe ? main : null),
      page: () => ({ mainFrame: () => main }),
    }
    const request = { method: () => method, url: () => new URL(path, APP).href, frame: () => frame }
    const route = {
      request: () => request,
      abort: async (code?: string) => void aborts.push(code ?? ''),
      fulfill: async () => undefined,
    } as unknown as PageRoute
    return { route, aborts }
  }
  const pendingForever = (): Promise<void> => new Promise(() => undefined)

  it('waits for a same-origin subframe read alone, and an aborted lease stops the wait', async () => {
    const live = new AbortController().signal
    for (const [method, path, inSubframe] of [
      ['GET', '/poll', false],
      ['POST', '/embed/save', true],
      ['GET', 'http://127.0.0.1:10/widget', true],
    ] as const) {
      const reads = new LiveSubframeReads()
      void reads.track(routeOf(method, path, inSubframe).route, pendingForever)
      await reads.settle(live)
    }
    const reads = new LiveSubframeReads()
    const owner = new AbortController()
    void reads.track(routeOf('GET', '/embed/panel', true).route, pendingForever)
    let settled = false
    const settling = reads.settle(owner.signal).then(() => (settled = true))
    await delay(5)
    assert.equal(settled, false)
    owner.abort()
    await settling
  })

  it('a closing lease starts no new read, and never hides a write from the ledger', async () => {
    const reads = new LiveSubframeReads()
    await reads.settle(new AbortController().signal)
    const answered: string[] = []
    const read = routeOf('GET', '/embed/late', true)
    await reads.track(read.route, () => void answered.push('read'))
    const write = routeOf('POST', '/embed/late', true)
    await reads.track(write.route, () => void answered.push('write'))
    assert.deepEqual(answered, ['write'])
    assert.deepEqual(read.aborts, ['blockedbyclient'])
    assert.deepEqual(write.aborts, [])
  })
})
