/**
 * Two live pages of one user in a reflected / DOM round: one only opened the nonce URL and stayed silent, the other ran
 * the payload. The silent page's own settled render may still confirm, but its silence never refutes the round while
 * another page executed. Real lease attestation, witness selection, settlement and kernel; only the browser is a double.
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
  newState,
  silentSweep,
} from './helpers/live-witness-round.ts'

interface LivePage {
  readonly at: 'nonce_url' | 'plain_url'
  readonly calls: number
  /** The script typed the nonce into the page. */
  readonly typed?: true
}

const SILENT: LivePage = { at: 'nonce_url', calls: 0 }
const CONTROL: LivePage = { at: 'plain_url', calls: 0 }
const TYPED: LivePage = { at: 'plain_url', calls: 1, typed: true }

/** Settle a round of bob's live `pages`; `settledProbeCalls` is what the host's own visit of the nonce URL observes. */
async function round(
  oracle: 'xss_reflected' | 'xss_dom',
  pages: readonly LivePage[],
  settledProbeCalls = 0,
) {
  const state = newState()
  const { nonce } = mintBrowserExecNonce(state, 'run-live-sibling', Date.now())
  const probeUrl = `${FEED}?q=${nonce}`
  for (const [i, { at, calls, typed }] of pages.entries()) {
    const url = at === 'nonce_url' ? probeUrl : `${FEED}?q=plain`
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
      const answered = { status: 200, exchangeRef: `doc-live-${i + 1}`, redirect: null }
      lease.noteRootDocument({ url, ...answered, respondedAtMs: Date.now() })
      commit(url)
      if (typed) lease.noteValue(nonce, 'fill')
      attestor.execute()
    })
  }
  const quiet = silentSweep()
  const fired = silentSweep(undefined, settledProbeCalls, undefined, {}, 'fired')
  const port: RenderSweepBrowserPort = {
    visit: req => (req.url === probeUrl ? fired : quiet).port.visit(req),
  }
  assert.ok(quiet.sweep.kind === 'bound')
  const sweep: BrowserExecRenderSweep = { ...quiet.sweep, port }
  return settleBrowserExecRoundWithRenderSweep(
    state,
    { oracle, script: '' },
    browserExecTestHost(p => `fp-${p}`),
    sweep,
    () => 'low',
  )
}

for (const oracle of ['xss_reflected', 'xss_dom'] as const)
  describe(`${oracle}: a silent URL-delivered live page`, () => {
    for (const [order, pages] of [
      ['before', [CONTROL, SILENT, TYPED]],
      ['after', [CONTROL, TYPED, SILENT]],
    ] as const)
      it(`opened ${order} a self-tainted executing page never refutes the round`, async () => {
        const out = await round(oracle, pages)
        assert.equal(out.confirmed, false)
        assert.equal(out.reasonCode, 'browser_exec_live_witness_self_tainted')
        assert.match(out.hint ?? '', /nonce typed via fill/)
      })

    it('never refutes a round whose untainted page executed', async () => {
      const out = await round(oracle, [SILENT, { at: 'plain_url', calls: 1 }])
      assert.equal(out.confirmed, false)
      assert.equal(out.reasonCode, 'browser_exec_clean_twin_missing')
    })

    it('still confirms beside that page when its own settled render executes', async () => {
      const out = await round(oracle, [CONTROL, SILENT, TYPED], 1)
      assert.equal(out.confirmed, true, out.hint ?? out.reasonCode)
    })

    it('alone, is refuted by its settled silent render', async () => {
      const out = await round(oracle, [CONTROL, SILENT])
      assert.deepEqual([out.confirmed, out.reasonCode], [false, 'binding_not_invoked'])
    })
  })
