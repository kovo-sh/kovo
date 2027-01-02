/**
 * Where a stored marker is traced to (Rung 1, `$0`, no internal mocks): documents its own writer opens, served uploads a
 * browser opens as documents, pages that draw it with script (real Chromium), and reads of another explore round.
 * Every landing is a raw fact: nothing here files a finding.
 */
import assert from 'node:assert/strict'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { before, describe, it, type TestContext } from 'node:test'

import {
  buildPlaywrightChromiumLaunchOptions,
  launchPlaywrightChromium,
} from '../src/server/boundary/browser/launch.ts'
import { RunSurfaceLedger } from '../src/server/core/coverage/run-surface-ledger.ts'
import type { ExploreScriptExchange } from '../src/server/core/ports/kovo-scan-runtime.ts'
import { parseCanonicalOperationKey } from '../src/server/core/url/lead-operation-key.ts'
import { foldExploreRound } from '../src/server/engine/coding-swarm/kovo-run-diff.ts'
import { RunRoundLedger } from '../src/server/engine/coding-swarm/run-round-ledger.ts'
import { RunSurfaceAdapter } from '../src/server/engine/coding-swarm/seam-surface-adapter.ts'
import {
  tracedSinksOf,
  type SightedExchange,
} from '../src/server/engine/coding-swarm/traced-sinks.ts'
import { requireCanonicalOrigin } from '../src/server/core/ports/floor-and-load.ts'
import { HostFactLog } from '../src/server/host-fact-log.ts'
import { markupTraceOf } from '../src/server/verify/coding-prove/prove-markup-trace.ts'
import { originDispatchLedgerOf } from '../src/server/verify/coding-prove/prove-origin-dispatch-ledger.ts'
import { listenDisposable } from './helpers/disposable.ts'
import { createSeamScanRuntime } from './helpers/seam-scan-runtime.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

const ORIGIN = requireCanonicalOrigin('http://app-a.test')
const SEED = `kovo_exp_${'0123456789abcdef'.repeat(2)}`

const routeOf = (method: string, path: string): SightedExchange['route'] => {
  const key = parseCanonicalOperationKey(`${method} ${path}`)
  assert.ok(key)
  return key
}

interface Hop {
  readonly method?: string
  readonly path: string
  readonly actor?: string
  readonly body?: string
  readonly requestType?: string
  readonly answer?: string
  readonly headers?: Readonly<Record<string, string>>
}

/** A run log whose hops are sent and answered one after another on the live target. */
function runOf(...hops: readonly Hop[]) {
  const log = new HostFactLog()
  const sighted = new Map<string, SightedExchange>()
  let n = 0
  const send = (hop: Hop): string => {
    const { method = 'GET', path, actor = 'alice', body, answer = '' } = hop
    const dispatch = originDispatchLedgerOf(log).dispatch(ORIGIN, method, { kind: 'canonical' })
    dispatch.admitted()
    const exchangeId = `x${(n += 1)}`
    const fact = log.recordExchange({
      ...{ exchangeId, origin: ORIGIN, method, pathAndQuery: path, status: 200, actor },
      requestHeaders: { 'content-type': hop.requestType ?? 'application/json' },
      ...{ rawRequestBody: body ?? null, rawResponseBody: answer },
      responseHeaders: hop.headers ?? { 'content-type': 'text/html' },
    })
    dispatch.recorded(fact)
    dispatch.settle()
    const at = { origin: ORIGIN, route: routeOf(method, path), wireObservedServedIdParams: [] }
    sighted.set(exchangeId, { ...at, persona: actor })
    return exchangeId
  }
  for (const hop of hops) send(hop)
  const trace = markupTraceOf(log)
  const landings = () => trace.landings([])
  return {
    ...{ send, trace, landings },
    traced: () =>
      tracedSinksOf(landings(), id => sighted.get(id)).map(
        ({ write, sink }) => `${write.persona} ${write.route} -> ${sink.persona} ${sink.route}`,
      ),
  }
}

const WRITE: Hop = { method: 'POST', path: '/notes', body: JSON.stringify({ text: SEED }) }

describe('a stored marker its own writer sees first', () => {
  it('TP twin: stays traced in every place of a document', () => {
    const answer = `<a title="${SEED}">x</a><p>${SEED}</p><!-- ${SEED} -->`
    const run = runOf(WRITE, { path: '/notes', answer })
    assert.deepEqual(
      run.landings().map(l => l.context.kind),
      ['attribute', 'text', 'markup'],
    )
    assert.deepEqual(run.traced(), ['alice POST /notes -> alice GET /notes'])
  })

  it('TP twin: stays traced where only the rendered page shows it', () => {
    const run = runOf(WRITE)
    const documentExchangeId = run.send({ path: '/board', answer: '<main></main>' })
    const html = `<html><main><b>${SEED}</b></main></html>`
    run.trace.noteRenderedDom({ documentExchangeId, url: `${ORIGIN}/board`, html })
    assert.deepEqual(
      run.landings().map(l => l.context),
      [{ kind: 'dom', place: { kind: 'text', element: null } }],
    )
    assert.deepEqual(run.traced(), ['alice POST /notes -> alice GET /board'])
  })

  it('clean twin: an API answer that hands it back is an echo; another persona reading it is not', () => {
    const read: Hop = {
      path: '/api/notes',
      answer: JSON.stringify({ text: SEED }),
      headers: { 'content-type': 'application/json' },
    }
    const run = runOf(WRITE, read)
    assert.deepEqual(run.landings(), [])
    assert.deepEqual(run.traced(), [])
    run.send({ ...read, actor: 'bob' })
    const [landing] = run.landings()
    assert.equal(landing?.context.kind, 'json_field')
    assert.deepEqual(run.traced(), ['alice POST /notes -> bob GET /api/notes'])
    // The join holds the same rule for an echo the trace did not drop (one persona under two spellings).
    const route = routeOf('GET', '/x')
    const at = { origin: ORIGIN, route, wireObservedServedIdParams: [], persona: 'bob' }
    assert.deepEqual(
      tracedSinksOf([landing!], () => at),
      [],
    )
  })
})

describe('an upload served back', () => {
  const upload = (type: string): Hop => ({
    ...{ method: 'POST', path: '/files', requestType: 'multipart/form-data; boundary=b' },
    body:
      `--b\r\nContent-Disposition: form-data; name="file"; filename="a"\r\nContent-Type: ${type}\r\n\r\n` +
      `<svg xmlns="http://www.w3.org/2000/svg"><text>${SEED}</text></svg>\r\n--b--\r\n`,
  })
  const answer = `<svg xmlns="http://www.w3.org/2000/svg"><text>${SEED}</text></svg>`

  for (const type of ['text/html', 'image/svg+xml', 'application/xhtml+xml'])
    it(`TP twin: is traced as a document when served as ${type}`, () => {
      const headers = { 'content-type': `${type}; charset=utf-8` }
      const run = runOf(upload(type), { path: '/files/1', answer, headers })
      assert.deepEqual(
        run.landings().map(l => [l.sinkPage, l.context.kind]),
        [['/files/1', 'text']],
      )
      assert.deepEqual(run.traced(), ['alice POST /files -> alice GET /files/:id'])
    })

  it('clean twin: an opaque download of the same bytes is no document', () => {
    const headers = {
      'content-type': 'application/octet-stream',
      'content-disposition': 'attachment; filename="a.svg"',
      'x-content-type-options': 'nosniff',
    }
    const run = runOf(upload('image/svg+xml'), { path: '/files/1', answer, headers, actor: 'bob' })
    assert.deepEqual(run.landings(), [])
    assert.deepEqual(run.traced(), [])
  })
})

describe('noteRenderedDom', () => {
  const url = `${ORIGIN}/board`
  const html = `<main>${SEED}</main>`
  const note = (hops: readonly Hop[], id: string, at = url) => {
    const run = runOf(...hops)
    run.trace.noteRenderedDom({ documentExchangeId: id, url: at, html })
    return run.landings().map(l => l.context.kind)
  }
  const board: Hop = { path: '/board', answer: '<main></main>' }

  it('adds nothing for a place the served bytes already showed', () => {
    assert.deepEqual(note([WRITE, { ...board, answer: html }], 'x2'), ['text'])
  })

  it('links no page loaded before the write, no echo of its own URL and no unknown document', () => {
    assert.deepEqual(note([board, WRITE], 'x1'), [])
    assert.deepEqual(note([WRITE, board], 'x2', `${url}#q=${SEED}`), [])
    assert.deepEqual(note([WRITE, board], 'x9'), [])
    assert.deepEqual(note([WRITE, board], 'x2'), ['dom'])
  })
})

describe('foldExploreRound over a landing of two rounds', () => {
  const landings = runOf(WRITE, {
    ...{ path: '/notes', answer: `<p>${SEED}</p>`, actor: 'bob' },
  }).landings()

  function notesOf(t: TestContext, exchangeId: string): string[] {
    const dir = mkdtempSync(join(tmpdir(), 'kovo-a0200-'))
    t.after(() => rmSync(dir, { recursive: true, force: true }))
    const ledger = new RunSurfaceAdapter({
      ...{ ledger: new RunSurfaceLedger(), target: ORIGIN, counter: () => {} },
      ...{ personas: [], onAnomaly: () => {} },
    })
    const exchange: ExploreScriptExchange = {
      ...{ exchangeId, persona: 'alice', method: 'GET', path: '/notes', status: 200, bytes: 2 },
      universe: { kind: 'canonical' as const },
      ...{ preview: '', bodyDigest: 'sha256:1', foreignCanaryHits: [] },
    }
    const out = foldExploreRound({
      ...{ ledger, landings, personas: [], sessionWorkerId: 'w1', counter: () => {} },
      input: {
        script: '',
        archive: { scratchDir: dir, shared: { dir, containerDir: '/kovo-shared' }, runTag: 'r1' },
      },
      outcome: {
        ...{ ok: true, exitCode: 0, consoleLines: [], notes: [], browserExchanges: 0 },
        exchanges: [exchange],
      },
    })
    return out.notes.filter(n => n.label === 'host.sink_trace').map(n => String(n.detail))
  }

  it('shows it to the round that wrote and to the round that read, and to no other', t => {
    const line = 'POST /notes text -> GET /notes viewer=bob excerpt=`<p>[mint]</p>`'
    assert.deepEqual(notesOf(t, 'x1'), [line], 'the write is of this round, the read of another')
    assert.deepEqual(notesOf(t, 'x2'), [line])
    assert.deepEqual(notesOf(t, 'x7'), [])
  })
})

describe('a page that draws a stored value with script (real Chromium)', () => {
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

  /** One stored note the board page fetches and draws through `sink`. */
  async function board(t: TestContext, sink: 'innerHTML' | 'textContent') {
    let note = ''
    const { origin } = await listenDisposable(t, async (req, res) => {
      let raw = ''
      for await (const chunk of req) raw += String(chunk)
      const send = (type: string, body: string): void =>
        void res.writeHead(200, { 'content-type': type }).end(body)
      if (req.method === 'POST') {
        note = String((JSON.parse(raw) as { text: unknown }).text)
        return send('application/json', '{}')
      }
      if (req.url === '/api/note') return send('application/json', JSON.stringify({ note }))
      send(
        'text/html',
        `<!doctype html><main></main><script>fetch('/api/note').then(r => r.json()).then(b => {
          document.querySelector('main').${sink} = b.note
          document.querySelector('main').dataset.drawn = '' })</script>`,
      )
    })
    const persona = {
      headers: { 'x-api-key': 'alice-session-778899' },
      tenant: 't1',
      role: 'member',
    }
    const rt = await createSeamScanRuntime({
      ...{ target: origin, personas: { alice: persona }, browser: true },
    })
    t.after(() => rt.dispose())
    const dir = mkdtempSync(join(tmpdir(), 'kovo-a0200-'))
    t.after(() => rmSync(dir, { recursive: true, force: true }))
    const routeLedger = new RunSurfaceAdapter({
      ...{ ledger: new RunSurfaceLedger(), target: origin, counter: () => {} },
      ...{ personas: rt.personas, onAnomaly: () => {} },
    })
    const { kernel } = new RunRoundLedger({
      ...{ srt: rt, routeLedger, wireIndexFile: () => null },
      ...{ spillRouteCoverage: async () => {}, counter: () => {} },
    } as unknown as ConstructorParameters<typeof RunRoundLedger>[0]).runtimeFor('w1')
    return async (close: string) => {
      const out = await kernel.runExploreScript({
        script: `
          const alice = kovo.user('alice')
          const m = kovo.mint('victimCanary')
          await alice.fetch('/notes', { method: 'POST', json: { text: '<b title="' + m + '">x</b>' } })
          const page = await alice.newPage()
          await page.goto('/board')
          await page.locator('main[data-drawn]').waitFor()
          ${close}`,
        archive: {
          ...{ scratchDir: join(dir, 'w1'), runTag: 'r1' },
          shared: { dir, containerDir: '/kovo-shared' },
        },
      })
      assert.equal(out.ok, true, JSON.stringify(out))
      assert.equal('confirmed' in out, false)
      assert.equal(rt.counters()['coding_prove.rendered_dom.read'], 1)
      return out.notes.filter(n => n.label === 'host.sink_trace').map(n => String(n.detail))
    }
  }

  for (const [how, close] of [
    ['the script left open', ''],
    ['the script closed', 'await page.close()'],
  ] as const)
    it(`TP twin: traces the write to a page ${how}`, async t => {
      if (chromiumGap) return t.skip(chromiumGap)
      const traced = await (await board(t, 'innerHTML'))(close)
      assert.equal(traced.length, 1, traced.join('\n'))
      assert.ok(
        traced[0]!.startsWith('POST /notes text -> GET /board rendered_dom viewer=alice'),
        traced[0],
      )
      assert.ok(traced[0]!.includes('<b title="[mint]">x</b></main>'), traced[0])
    })

  it('escaping twin: the same trace shows the text entities, and no markup', async t => {
    if (chromiumGap) return t.skip(chromiumGap)
    const traced = await (await board(t, 'textContent'))('')
    assert.equal(traced.length, 1, traced.join('\n'))
    assert.ok(traced[0]!.includes('&lt;b title="[mint]"&gt;x&lt;/b&gt;'), traced[0])
  })
})
