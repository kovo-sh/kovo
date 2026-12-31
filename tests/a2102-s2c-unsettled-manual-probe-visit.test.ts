/**
 * A recorded manual `probe` navigation that stayed silent and was never observed settled proves nothing, so the host
 * opens its URL once more in a visit it watches settle and judges that render. Loopback app over real HTTP, the real
 * settlement and the untouched kernel; only the browser is a double (it reads the served page for binding calls).
 */
import assert from 'node:assert/strict'
import { createServer } from 'node:http'
import { after, before, describe, it } from 'node:test'
import type { RuntimeBrowserHydration } from '../src/server/core/ports/kovo-scan-runtime.ts'
import {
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
import { newState, recorded, silentSweep } from './helpers/live-witness-round.ts'

const EXHAUSTED: RuntimeBrowserHydration = {
  kind: 'budget_exhausted',
  cycles: 1,
  inflightRequests: 1,
  elapsedMs: 9,
}
const escapeHtml = (t: string): string => t.replace(/[&<>"']/g, c => `&#${c.charCodeAt(0)};`)

let origin = ''
let escaped = false
let stored = ''
/** `/search` echoes its `q`; every other page lists the stored note. The clean app escapes both. */
const server = createServer((req, res) => {
  const url = new URL(req.url ?? '/', 'http://loopback')
  const text = url.pathname === '/search' ? (url.searchParams.get('q') ?? '') : stored
  res.writeHead(200, { 'content-type': 'text/html' })
  res.end(`<html><body><p>notes</p>${escaped ? escapeHtml(text) : text}</body></html>`)
})
before(async () => {
  await new Promise<void>(done => server.listen(0, '127.0.0.1', done))
  const address = server.address()
  assert.ok(address !== null && typeof address === 'object')
  origin = `http://127.0.0.1:${address.port}`
})
after(() => {
  server.closeAllConnections()
  server.close()
})

const call = (nonce: string) => `<script>attest("${nonce}")</script>`

interface RoundOptions {
  readonly app: 'vulnerable' | 'clean'
  readonly oracle?: 'xss_stored' | 'xss_reflected'
  /** What the script's own silent probe page looked like when it ended (absent: closed before it settled). */
  readonly probe?: Partial<
    Pick<BrowserAttestationRecord, 'hydration' | 'entry' | 'stepsCarryNonce' | 'rejectedAttempts'>
  >
  /** How the host's visit settled (absent: quiesced). */
  readonly visit?: RuntimeBrowserHydration
  readonly control?: 'missing' | 'fired'
  readonly browser?: 'unavailable'
}

async function round(opts: RoundOptions) {
  escaped = opts.app === 'clean'
  stored = ''
  const oracle = opts.oracle ?? 'xss_stored'
  const state = newState()
  const { nonce, handle } = mintBrowserExecNonce(state, 'run-s2c', Date.now())
  const visits: string[] = []
  const counters: string[] = []
  const page = silentSweep()
  assert.ok(page.sweep.kind === 'bound')
  const port: RenderSweepBrowserPort = {
    visit: async req => {
      visits.push(req.url)
      const html = await (await fetch(req.url)).text()
      const calls = html.split(call(nonce)).length - 1
      const now = Date.now()
      const seen = await page.port.visit(req)
      assert.ok(seen.kind === 'loaded')
      const hydration = opts.visit ?? QUIESCED_HYDRATION
      const callback = { frameUrl: req.url, runtimeOrigin: origin, attestedAtMs: now }
      return {
        ...seen,
        hydration,
        startedAtMs: now,
        endedAtMs: now,
        attestation: {
          ...seen.attestation,
          hydration,
          callback:
            calls > 0 ? { frameOrigin: origin, attestedAtMs: now, frameUrl: req.url } : null,
          callbackCount: calls,
          callbacks: Array.from({ length: calls }, () => ({
            ...callback,
            channel: 'isolated_binding' as const,
          })),
          documentLoad: sealedLoad(req.url, `doc-visit-${visits.length}`),
        },
      }
    },
  }
  const record = async (
    roleTag: 'probe' | 'control',
    url: string,
    over: Partial<BrowserAttestationRecord>,
  ) => {
    const silent = await page.port.visit({ url } as Parameters<RenderSweepBrowserPort['visit']>[0])
    assert.ok(silent.kind === 'loaded')
    recordBrowserAttestation(state, {
      ...silent.attestation,
      documentLoad: sealedLoad(url, `doc-script-${roleTag}`),
      committedUrls: [url],
      finalPageUrl: url,
      entry: 'visit',
      stepsCarryNonce: false,
      persona: 'bob',
      roleTag,
      attestationNonce: nonce,
      startedAtMs: silent.startedAtMs,
      endedAtMs: silent.endedAtMs,
      priorExchangeCount: state.exchanges.length,
      ...over,
    })
  }
  const reflected = oracle === 'xss_reflected'
  const probeUrl = reflected
    ? `${origin}/search?q=${encodeURIComponent(call(nonce))}`
    : `${origin}/notes`
  if (opts.control !== 'missing') {
    const at = Date.now()
    const url = reflected ? `${origin}/search?q=plain` : probeUrl
    const fired = {
      callback: { frameOrigin: origin, attestedAtMs: at, frameUrl: url },
      callbackCount: 1,
      callbacks: [
        {
          frameUrl: url,
          runtimeOrigin: origin,
          attestedAtMs: at,
          channel: 'isolated_binding' as const,
        },
      ],
    }
    await record('control', url, opts.control === 'fired' ? fired : {})
  }
  if (!reflected) {
    recorded(state, 'alice', 'POST', '/notes', 201, [handle])
    stored = call(nonce)
  }
  await record('probe', probeUrl, { hydration: null, ...opts.probe })
  const sweep: BrowserExecRenderSweep =
    opts.browser === 'unavailable'
      ? { kind: 'unavailable', reason: 'browser_closed_in_test' }
      : { ...page.sweep, port, emitCounter: name => void counters.push(name) }
  const out = await settleBrowserExecRoundWithRenderSweep(
    state,
    { oracle, script: '' },
    browserExecTestHost(p => `fp-${p}`),
    sweep,
    () => 'low',
  )
  const settledVisits = counters.filter(c => c.includes('.settled_visit.'))
  const probeVisits = visits.filter(url => url === probeUrl).length
  return { out, visits, probeVisits, settledVisits, verdict: [out.confirmed, out.reasonCode] }
}

const UNSETTLED = [false, 'browser_exec_probe_hydration_unsettled']
const OBSERVED = ['coding_prove.browser_live_witness.settled_visit.observed']

describe('a silent manual probe the host never observed settled', () => {
  it('TP twin: confirms a stored execution the page closed too early for', async () => {
    for (const hydration of [null, EXHAUSTED]) {
      const r = await round({ app: 'vulnerable', probe: { hydration } })
      assert.equal(r.out.confirmed, true, r.out.hint ?? r.out.reasonCode)
      assert.deepEqual(r.settledVisits, OBSERVED)
      assert.equal(r.visits.length, 1)
      assert.deepEqual(r.out.receipt?.['navigationIds'], ['r1:1:sweep:probe', 'r1:1:nav:1'])
    }
  })

  it('clean twin: escaped output settles silent on the one host visit and is refuted', async () => {
    const r = await round({ app: 'clean' })
    assert.deepEqual(r.verdict, [false, 'binding_not_invoked'])
    assert.deepEqual(r.settledVisits, OBSERVED)
    assert.equal(r.visits.length, 1)
  })

  it('reflected: the host visit confirms behind the inert control, and refutes the escaped page', async () => {
    const vulnerable = await round({ app: 'vulnerable', oracle: 'xss_reflected' })
    assert.equal(vulnerable.out.confirmed, true, vulnerable.out.hint ?? vulnerable.out.reasonCode)
    assert.equal(vulnerable.probeVisits, 1)
    assert.equal(vulnerable.visits.length, 2)
    const clean = await round({ app: 'clean', oracle: 'xss_reflected' })
    assert.deepEqual(clean.verdict, [false, 'binding_not_invoked'])
    assert.equal(clean.probeVisits, 1)
  })

  it('never confirms beside a control that fired', async () => {
    const r = await round({ app: 'vulnerable', control: 'fired' })
    assert.deepEqual(r.verdict, [false, 'clean_twin_fired'])
  })

  it('stays unsettled when no visit is conclusive, or no clean twin lets the kernel judge its silence', async () => {
    const unsettled = await round({ app: 'clean', visit: EXHAUSTED })
    assert.deepEqual(unsettled.verdict, UNSETTLED)
    assert.equal(unsettled.visits.length, 1)
    assert.deepEqual(
      (await round({ app: 'vulnerable', browser: 'unavailable' })).verdict,
      UNSETTLED,
    )
    assert.deepEqual((await round({ app: 'clean', control: 'missing' })).verdict, UNSETTLED)
  })
})

describe('a manual probe the host never opens again', () => {
  it('a silence already observed settled stays authoritative', async () => {
    const r = await round({ app: 'vulnerable', probe: { hydration: QUIESCED_HYDRATION } })
    assert.deepEqual(r.verdict, [false, 'binding_not_invoked'])
    assert.deepEqual(r.visits, [])
  })

  it('a driven session, a typed nonce, or a page whose binding calls were refused', async () => {
    for (const probe of [
      { entry: 'session' },
      { stepsCarryNonce: true },
      { rejectedAttempts: 1 },
    ] as const) {
      const r = await round({ app: 'vulnerable', probe })
      assert.deepEqual(r.verdict, UNSETTLED, JSON.stringify(probe))
      assert.deepEqual(r.visits, [])
    }
  })
})
