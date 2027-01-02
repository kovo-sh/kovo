/**
 * A reflected round of two live `user.newPage()` pages (a plain control, then the nonce URL) settles on observed
 * evidence: a silent live page closed with its script, so the host opens its URL again in a visit it watches settle and
 * judges that render. Real lease attestation, witness selection, settlement and kernel; only the browser is a double.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import { LiveExecAttestation } from '../src/server/boundary/browser/scoped-browser-live-attest.ts'
import { LIVE_PAGE_SEAL_DEADLINE_MS } from '../src/server/core/budgets/run-safety-budgets-witness.ts'
import { withLiveWitnessEntry } from '../src/server/verify/coding-prove/prove-browser-exec-live-witness.ts'
import {
  mintBrowserExecNonce,
  type BrowserExecRenderSweep,
} from '../src/server/verify/coding-prove/prove-browser-exec-settlement.ts'
import type { RenderSweepBrowserPort } from '../src/server/verify/coding-prove/prove-browser-render-sweep.ts'
import {
  browserExecTestHost,
  settleBrowserExecRoundWithRenderSweep,
} from './helpers/browser-exec-causal-host.ts'
import {
  attestorHelper,
  custodyDouble,
  FEED,
  leasePage,
  type ManualTwin,
  newState,
  recordManualTwin,
  silentSweep,
} from './helpers/live-witness-round.ts'

type Render = 'silent' | 'fired' | 'unsettled'

/** bob's live control and probe pages, and what the host's own settled visit of each URL then observes. */
async function reflectedRound(opts: {
  readonly liveProbeCalls: number
  readonly liveControlCalls?: number
  readonly control?: Render
  readonly probe?: Render
  readonly manual?: ManualTwin
  readonly browser?: 'unavailable'
}) {
  const state = newState()
  const { nonce } = mintBrowserExecNonce(state, 'run-live-reflected', Date.now())
  const controlUrl = `${FEED}?q=plain`
  const probeUrl = `${FEED}?q=${nonce}`
  for (const [i, url, calls] of [
    [1, controlUrl, opts.liveControlCalls ?? 0],
    [2, probeUrl, opts.liveProbeCalls],
  ] as const) {
    const attestor = attestorHelper(calls)
    const lease = new LiveExecAttestation({
      nonces: () => [nonce],
      helpers: attestor.helpers,
      scrub: t => t,
      signal: new AbortController().signal,
      sealDeadlineMs: LIVE_PAGE_SEAL_DEADLINE_MS,
    })
    const { page, commit } = leasePage()
    await lease.attach(page)
    const custody = custodyDouble(() => lease.witness())
    await withLiveWitnessEntry(state, async (_p, _c, op) => op())('bob', custody, async () => {
      lease.noteUrl(new URL(url))
      lease.noteScriptNavigation()
      const respondedAtMs = Date.now()
      const exchangeRef = `doc-live-${i}`
      lease.noteRootDocument({ url, status: 200, exchangeRef, redirect: null, respondedAtMs })
      commit(url)
      attestor.execute()
    })
  }
  if (opts.manual !== undefined) await recordManualTwin(state, nonce, opts.manual)
  const visits: string[] = []
  const quiet = silentSweep()
  const fired = silentSweep(undefined, 1, undefined, {}, 'fired')
  const port: RenderSweepBrowserPort = {
    visit: async req => {
      // Any other URL is the inert-mint control of the probe, always silent here.
      const seen =
        req.url === controlUrl ? opts.control : req.url === probeUrl ? opts.probe : 'silent'
      visits.push(req.url === controlUrl ? 'control' : req.url === probeUrl ? 'probe' : 'inert')
      const visit = await (seen === 'fired' ? fired : quiet).port.visit(req)
      if (seen !== 'unsettled' || visit.kind !== 'loaded') return visit
      const hydration = {
        kind: 'budget_exhausted',
        cycles: 1,
        inflightRequests: 1,
        elapsedMs: 9,
      } as const
      return { ...visit, hydration, attestation: { ...visit.attestation, hydration } }
    },
  }
  assert.ok(quiet.sweep.kind === 'bound')
  const sweep: BrowserExecRenderSweep =
    opts.browser === 'unavailable'
      ? { kind: 'unavailable', reason: 'browser_closed_in_test' }
      : { ...quiet.sweep, port }
  const out = await settleBrowserExecRoundWithRenderSweep(
    state,
    { oracle: 'xss_reflected', script: '' },
    browserExecTestHost(p => `fp-${p}`),
    sweep,
    () => 'low',
  )
  return { out, visits, verdict: [out.confirmed, out.reasonCode] as const }
}

describe('an executing live reflected probe beside a silent live control', () => {
  it('confirms on the settled render of the control URL', async () => {
    const { out, visits } = await reflectedRound({ liveProbeCalls: 1 })
    assert.equal(out.confirmed, true, out.hint ?? out.reasonCode)
    assert.deepEqual(out.receipt?.['navigationIds'], ['r1:1:live:2', 'r1:1:sweep:control'])
    assert.deepEqual(visits, ['inert', 'control'])
  })

  it('never confirms when that render fires, or was never observed settled', async () => {
    const fired = await reflectedRound({ liveProbeCalls: 1, control: 'fired' })
    assert.deepEqual(fired.verdict, [false, 'clean_twin_fired'])
    const unsettled = await reflectedRound({ liveProbeCalls: 1, control: 'unsettled' })
    assert.deepEqual(unsettled.verdict, [false, 'browser_exec_twin_hydration_unsettled'])
  })

  it('keeps a live control that fired, and a recorded control visit, in the slot', async () => {
    const live = await reflectedRound({ liveProbeCalls: 1, liveControlCalls: 1 })
    assert.deepEqual(live.verdict, [false, 'clean_twin_fired'])
    const manual = { persona: 'bob', when: 'before_write', calls: 1 } as const
    const recorded = await reflectedRound({ liveProbeCalls: 1, manual })
    assert.deepEqual(recorded.verdict, [false, 'clean_twin_fired'])
    const settled = { persona: 'bob', when: 'before_write' } as const
    const silent = await reflectedRound({
      liveProbeCalls: 1,
      manual: settled,
      control: 'unsettled',
    })
    assert.equal(silent.out.confirmed, true, silent.out.hint ?? silent.out.reasonCode)
  })
})

describe('a silent live reflected probe', () => {
  it('is refuted only on a settled, silent render of its own URL', async () => {
    const refuted = await reflectedRound({ liveProbeCalls: 0 })
    assert.deepEqual(refuted.verdict, [false, 'binding_not_invoked'])
    for (const over of [{ probe: 'unsettled' }, { browser: 'unavailable' }] as const) {
      const { verdict } = await reflectedRound({ liveProbeCalls: 0, ...over })
      assert.deepEqual(verdict, [false, 'browser_exec_probe_hydration_unsettled'])
    }
  })

  it('confirms an execution the closed page was too early for, behind the inert control', async () => {
    const { out, visits } = await reflectedRound({ liveProbeCalls: 0, probe: 'fired' })
    assert.equal(out.confirmed, true, out.hint ?? out.reasonCode)
    assert.deepEqual(visits, ['probe', 'inert', 'control'])
  })
})
