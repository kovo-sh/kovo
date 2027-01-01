/**
 * A `browser_exec` page whose document load was refused is named by its HTTP status, never as a page that did not settle
 * nor as a clean twin nobody served. The first half runs the whole chain over a loopback app (real Chromium, broker, prove
 * host and kernel): a page load carries only cookies, so a page that wants a sign-in answers `401` to a user who holds just
 * a bearer token, and the reject says which header was left out. The second half settles hand-built rounds.
 */
import assert from 'node:assert/strict'
import { describe, it, type TestContext } from 'node:test'
import type { RuntimeBrowserHydration } from '../src/server/core/ports/kovo-scan-runtime.ts'
import {
  captureRenderSweepTwinsBeforeWrite,
  mintBrowserExecNonce,
  recordBrowserAttestation,
  type BrowserExecRenderSweep,
} from '../src/server/verify/coding-prove/prove-browser-exec-settlement.ts'
import type { RenderSweepBrowserPort } from '../src/server/verify/coding-prove/prove-browser-render-sweep.ts'
import type { BrowserAttestationRecord } from '../src/server/verify/coding-prove/prove-round-state.ts'
import {
  browserExecTestHost,
  sealedLoad,
  settleBrowserExecRoundWithRenderSweep,
} from './helpers/browser-exec-causal-host.ts'
import { QUIESCED_HYDRATION } from './helpers/browser-visit-outcome.ts'
import { listenDisposable } from './helpers/disposable.ts'
import { bearerOf, liveChromiumProver, userOf } from './helpers/live-chromium-prover.ts'
import { newState, ORIGIN, recorded, silentSweep } from './helpers/live-witness-round.ts'

const UNSERVED = 'browser_exec_probe_document_unserved'
const UNSETTLED = 'browser_exec_probe_hydration_unsettled'
const WITHHELD = /withheldPersonaHeaders=\[authorization\]/

const prover = liveChromiumProver('kovo-unserved-document-')
const escapeHtml = (t: string) => t.replace(/[&<>"']/g, c => `&#${c.charCodeAt(0)};`)

/** Every route takes a cookie or a bearer token. `/board` lists all notes, `/notes/<n>` shows one. */
async function startApp(t: TestContext, markup: 'raw' | 'escaped') {
  const notes = ['plain']
  let written: string | null = null
  const documents: number[] = []
  const { origin } = await listenDisposable(t, async (req, res) => {
    let body = ''
    for await (const chunk of req) body += String(chunk)
    const { pathname } = new URL(req.url ?? '/', 'http://app.test')
    const byCookie = userOf(req.headers.cookie)
    const caller = byCookie === 'anonymous' ? bearerOf(req.headers.authorization) : byCookie
    const html = (status: number, text: string) =>
      void res
        .writeHead(status, { 'content-type': 'text/html; charset=utf-8' })
        .end(`<!doctype html><title>note</title>${text}`)
    if (req.method === 'POST' && pathname === '/api/notes') {
      if (caller === 'anonymous') return void res.writeHead(401).end()
      written = body
      notes.push((JSON.parse(body) as { text: string }).text)
      res.writeHead(201, { 'content-type': 'application/json' })
      return void res.end(JSON.stringify({ id: notes.length }))
    }
    const one = notes[Number(/^\/notes\/(\d+)$/.exec(pathname)?.[1]) - 1]
    const note = pathname === '/board' ? notes.join('<hr>') : one
    if (note === undefined) return html(404, '<h1>Not found</h1>')
    const status = caller === 'anonymous' ? 401 : 200
    documents.push(status)
    if (status === 401) return html(401, '<h1>Sign in</h1>')
    return html(200, `<h1>${markup === 'raw' ? note : escapeHtml(note)}</h1>`)
  })
  return { origin, documents, lastWrittenBody: () => written }
}

/** Bob opens a plain note, alice saves one that carries the nonce, bob opens it. */
const SCRIPT = `
  const n = kovo.mint('browserExecNonce')
  const [alice, bob] = [kovo.user('alice'), kovo.user('bob')]
  const open = async id => { await (await bob.newPage()).goto('/notes/' + id) }
  await kovo.control(() => open(1))
  await kovo.probe(async () => {
    const text = '<script>__kovoAttestExecution("' + n + '")</script>'
    const made = await alice.fetch('/api/notes', { method: 'POST', json: { text } })
    await open((await made.json()).id)
    return made
  })`

/** Bob only reads the board over HTTP; the host renders it as bob around alice's write. */
const SWEEP_SCRIPT = `
  const n = kovo.mint('browserExecNonce')
  const [alice, bob] = [kovo.user('alice'), kovo.user('bob')]
  await kovo.setup(() => bob.fetch('/board'))
  const text = '<script>__kovoAttestExecution("' + n + '")</script>'
  await kovo.probe(() => alice.fetch('/api/notes', { method: 'POST', json: { text } }))`

describe('a page load the app refuses (real Chromium, loopback app)', () => {
  let runs = 0
  const prove = async (
    t: TestContext,
    signIn: 'cookie' | 'bearer',
    markup: 'raw' | 'escaped',
    script = SCRIPT,
  ) => {
    const app = await startApp(t, markup)
    const runId = `run-unserved-document-${++runs}`
    const { host } = prover.hostFor({ ...app, runId, signIn })
    const out = await host.runProofScript({
      ...{ oracle: 'xss_stored', script, timeoutMs: 25_000 },
    })
    return { out, app, dump: JSON.stringify({ out, documents: app.documents }, null, 1) }
  }

  it('a bearer-only user on a page that wants a sign-in: names the 401 and the withheld header', async t => {
    const gap = prover.gap()
    if (gap !== null) return t.skip(gap)
    const { out, app, dump } = await prove(t, 'bearer', 'raw')
    assert.ok(app.documents.length > 0 && app.documents.every(s => s === 401), dump)
    assert.deepEqual([out.confirmed, out.reasonCode], [false, UNSERVED], dump)
    assert.match(out.hint ?? '', /answered HTTP 401/)
    assert.match(out.hint ?? '', WITHHELD)
    assert.doesNotMatch(out.hint ?? '', /page\.locator|waitFor/)
  })

  it("the host's own renders of a page closed to a bearer-only user name the same facts", async t => {
    const gap = prover.gap()
    if (gap !== null) return t.skip(gap)
    const { out, app, dump } = await prove(t, 'bearer', 'raw', SWEEP_SCRIPT)
    // Bob's HTTP read, then the host's render before the write and the one after it.
    assert.deepEqual(app.documents, [200, 401, 401], dump)
    assert.deepEqual([out.confirmed, out.reasonCode], [false, UNSERVED], dump)
    assert.match(out.hint ?? '', WITHHELD)
    const cookie = await prove(t, 'cookie', 'raw', SWEEP_SCRIPT)
    assert.equal(cookie.out.confirmed, true, cookie.dump)
    const clean = await prove(t, 'cookie', 'escaped', SWEEP_SCRIPT)
    assert.deepEqual([clean.out.confirmed, clean.out.reasonCode], [false, 'binding_not_invoked'])
  })

  it('TP twin: cookie users on the same page confirm', async t => {
    const gap = prover.gap()
    if (gap !== null) return t.skip(gap)
    const { out, dump } = await prove(t, 'cookie', 'raw')
    assert.equal(out.confirmed, true, dump)
  })

  it('clean twin: cookie users on the escaped page never confirm (0 FP)', async t => {
    const gap = prover.gap()
    if (gap !== null) return t.skip(gap)
    const { out, app, dump } = await prove(t, 'cookie', 'escaped')
    assert.ok(app.documents.includes(200), dump)
    assert.deepEqual([out.confirmed, out.reasonCode], [false, 'binding_not_invoked'], dump)
  })
})

const EXHAUSTED: RuntimeBrowserHydration = {
  ...{ kind: 'budget_exhausted', cycles: 1, inflightRequests: 1, elapsedMs: 9 },
}

interface Answer {
  readonly status: number
  readonly withheld?: readonly string[]
  readonly hydration?: RuntimeBrowserHydration | null
  readonly calls?: number
  readonly shown?: boolean
}

/** What the host sees of `url` when its document answers `answer`. */
async function rendered(url: string, answer: Answer) {
  const { status, withheld, hydration = QUIESCED_HYDRATION, calls = 0, shown } = answer
  const page = silentSweep(undefined, calls, undefined, { status })
  const visit = await page.port.visit({ url } as Parameters<RenderSweepBrowserPort['visit']>[0])
  assert.ok(visit.kind === 'loaded')
  const load = sealedLoad(url, `doc-${++loads}`, status)
  const hops = [{ ...load.hops[0], ...(withheld ? { withheldPersonaHeaders: withheld } : {}) }]
  const documentLoad = { ...load, hops }
  const renderedMarkupCarriesNonce = shown ?? visit.attestation.renderedMarkupCarriesNonce
  const attestation = { ...visit.attestation, hydration, renderedMarkupCarriesNonce, documentLoad }
  return { ...visit, hydration: hydration ?? QUIESCED_HYDRATION, attestation }
}
let loads = 0

const judge = async (
  state: ReturnType<typeof newState>,
  oracle: 'xss_stored' | 'xss_reflected',
  sweep: BrowserExecRenderSweep,
) => {
  const host = browserExecTestHost(p => `fp-${p}`)
  const input = { oracle, script: '' }
  return settleBrowserExecRoundWithRenderSweep(state, input, host, sweep, () => 'low')
}

/** Bob's recorded control and probe visits; the host's own visits of the round answer as the probe did. */
async function manualRound(
  probe: Answer,
  {
    control = probe,
    oracle = 'xss_stored',
    ...over
  }: Partial<Pick<BrowserAttestationRecord, 'entry' | 'finalPageUrl'>> & {
    readonly control?: Answer
    readonly oracle?: 'xss_stored' | 'xss_reflected'
  } = {},
) {
  const state = newState()
  const { nonce, handle } = mintBrowserExecNonce(state, 'run-unserved', Date.now())
  const visit = async (roleTag: 'probe' | 'control', url: string, answer: Answer) => {
    const seen = await rendered(url, answer)
    recordBrowserAttestation(state, {
      ...seen.attestation,
      ...{ committedUrls: [url], finalPageUrl: url, entry: 'visit', stepsCarryNonce: false },
      ...{ persona: 'bob', roleTag, attestationNonce: nonce, ...over },
      ...{ startedAtMs: seen.startedAtMs, endedAtMs: seen.endedAtMs },
      priorExchangeCount: state.exchanges.length,
    })
  }
  const reflected = oracle === 'xss_reflected'
  await visit('control', `${ORIGIN}${reflected ? '/search?q=plain' : '/notes'}`, control)
  if (!reflected) recorded(state, 'alice', 'POST', '/notes', 201, [handle])
  await visit('probe', `${ORIGIN}${reflected ? `/search?q=${nonce}` : '/notes'}`, probe)
  const base = silentSweep()
  assert.ok(base.sweep.kind === 'bound')
  const port: RenderSweepBrowserPort = { visit: req => rendered(req.url, probe) }
  return { nonce, out: await judge(state, oracle, { ...base.sweep, port }) }
}

/** No visit of the script's own: the host renders `answers`' pages as bob before and after alice's write. */
async function sweptRound(answers: Readonly<Record<string, readonly [Answer, Answer]>>) {
  const state = newState()
  const mint = mintBrowserExecNonce(state, 'run-unserved-sweep', Date.now())
  for (const path of Object.keys(answers)) recorded(state, 'bob', 'GET', path, 200)
  let planted = false
  const base = silentSweep()
  assert.ok(base.sweep.kind === 'bound')
  const port: RenderSweepBrowserPort = {
    visit: req => {
      const pair = answers[req.url.slice(ORIGIN.length)] ?? [{ status: 404 }, { status: 404 }]
      return rendered(req.url, pair[planted ? 1 : 0])
    },
  }
  const sweep: BrowserExecRenderSweep = { ...base.sweep, port }
  const hop = {
    ...{ persona: 'alice', method: 'POST', resolvedUrl: new URL(`${ORIGIN}/api/notes`), query: {} },
    resolvedHeaders: { 'content-type': 'application/json' },
    ...{ resolvedBody: '{}', usedHandles: new Set([mint.handle]) },
  }
  await captureRenderSweepTwinsBeforeWrite(state, hop, () => sweep)
  recorded(state, 'alice', 'POST', '/api/notes', 201, [mint.handle])
  planted = true
  return judge(state, 'xss_stored', sweep)
}

describe('a refused probe document in a recorded round', () => {
  it('names the status, settled or not, whatever the control page answered', async () => {
    for (const status of [401, 403, 404, 500])
      for (const hydration of [null, EXHAUSTED, QUIESCED_HYDRATION])
        for (const control of [{ status }, { status: 200 }]) {
          const { out } = await manualRound({ status, hydration }, { control })
          assert.deepEqual([out.confirmed, out.reasonCode], [false, UNSERVED], out.hint ?? '')
          assert.match(
            out.hint ?? '',
            new RegExp(`GET "?${ORIGIN}/notes"? as 'bob' answered HTTP ${status}`),
          )
          assert.doesNotMatch(out.hint ?? '', /withheldPersonaHeaders|page\.locator/)
        }
  })

  it('a reflected probe names the status, not an inert control that could not run, and hides the nonce', async () => {
    const probe = { status: 401, withheld: ['authorization'] }
    const { out, nonce } = await manualRound(probe, { oracle: 'xss_reflected' })
    assert.equal(out.reasonCode, UNSERVED, out.hint ?? '')
    assert.match(out.hint ?? '', WITHHELD)
    assert.ok(!(out.hint ?? '').includes(nonce))
  })

  it('a 2xx page that never settled keeps its own reject and next step', async () => {
    const live = (await manualRound({ status: 200, hydration: null }, { entry: 'session' })).out
    assert.equal(live.reasonCode, UNSETTLED)
    assert.match(live.hint ?? '', /page\.locator/)
    const isolated = (await manualRound({ status: 200, hydration: EXHAUSTED })).out
    assert.equal(isolated.reasonCode, UNSETTLED)
    assert.match(isolated.hint ?? '', /never settled \(budget_exhausted after 9ms\)/)
  })

  it('TP twin: an error-status page that runs the input still confirms', async () => {
    const { out } = await manualRound({ status: 404, calls: 1 }, { control: { status: 200 } })
    assert.equal(out.confirmed, true, `${out.reasonCode} ${out.hint ?? ''}`)
  })

  it('a page that shows the input, or a stepped session that moved on, is no refused page', async () => {
    const control = { status: 200 }
    const shown = (await manualRound({ status: 404, shown: true }, { control })).out
    assert.equal(shown.reasonCode, 'binding_not_invoked')
    const moved = (await manualRound({ status: 401 }, { control, entry: 'session' })).out
    assert.notEqual(moved.reasonCode, UNSERVED)
  })
})

describe('a refused page of the render sweep', () => {
  const refused = { status: 401, withheld: ['authorization'] }

  it('a page refused before and after the write names the 401, never an unserved clean twin', async () => {
    const out = await sweptRound({ '/notes': [refused, refused] })
    assert.deepEqual([out.confirmed, out.reasonCode], [false, UNSERVED], out.hint ?? '')
    assert.match(out.hint ?? '', /answered HTTP 401/)
    assert.match(out.hint ?? '', WITHHELD)
  })

  it('never hides another page: one that runs the input confirms, a served silent one is judged', async () => {
    const served = { status: 200 }
    const fired = await sweptRound({
      '/notes': [refused, refused],
      '/feed': [served, { status: 200, calls: 1 }],
    })
    assert.equal(fired.confirmed, true, `${fired.reasonCode} ${fired.hint ?? ''}`)
    const silent = await sweptRound({ '/notes': [refused, refused], '/feed': [served, served] })
    assert.deepEqual([silent.confirmed, silent.reasonCode], [false, 'binding_not_invoked'])
  })
})
