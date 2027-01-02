/**
 * What an anonymous hop or an anonymous planting write does to a stored `browser_exec` round: a sign-in sent first never
 * uses up the clean twins of a later change, and the page of a signed-in viewer is judged before the visitor's own. Same
 * hermetic edge as `helpers/live-witness-round.ts`: only the Chromium page is a double.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import { LiveExecAttestation } from '../src/server/boundary/browser/scoped-browser-live-attest.ts'
import { LIVE_PAGE_SEAL_DEADLINE_MS } from '../src/server/core/budgets/run-safety-budgets-witness.ts'
import { withLiveWitnessEntry } from '../src/server/verify/coding-prove/prove-browser-exec-live-witness.ts'
import {
  captureRenderSweepTwinsBeforeWrite,
  mintBrowserExecNonce,
} from '../src/server/verify/coding-prove/prove-browser-exec-settlement.ts'
import {
  browserExecTestHost,
  settleBrowserExecRoundWithRenderSweep,
} from './helpers/browser-exec-causal-host.ts'
import {
  ORIGIN,
  attestorHelper,
  custodyDouble,
  leasePage,
  newState,
  recorded,
  silentSweep,
} from './helpers/live-witness-round.ts'

const PAGE = '/posts/5'
const PERSONAS = ['alice', 'bob', 'anonymous']
const credentialOf = (p: string) => (p === 'anonymous' ? null : `fp-${p}`)

/** `twinCalls`: how often every page calls the binding before the write (a page that executes without the payload). */
function newRound(twinCalls = 0) {
  const state = newState()
  const mint = mintBrowserExecNonce(state, 'run-anonymous-writer', Date.now())
  /** What the target answers for the page right now. */
  const at = { status: 200 }
  const { sweep } = silentSweep(credentialOf, twinCalls, PERSONAS, at)
  /** One script write, in the order `prepareExchange` runs it: capture the clean twins, then send. */
  const write = async (persona: string, method: string, path: string, plant = false) => {
    const handles = plant ? [mint.handle] : []
    const hop = {
      ...{ persona, method, resolvedUrl: new URL(`${ORIGIN}${path}`), query: {} },
      ...{ resolvedHeaders: { 'content-type': 'application/json' }, resolvedBody: '{}' },
      usedHandles: new Set(handles),
    }
    await captureRenderSweepTwinsBeforeWrite(state, hop, () => sweep)
    recorded(state, persona, method, path, 200, handles, credentialOf(persona))
  }
  /** `persona`'s live `user.newPage()` of the page, on which the stored payload runs. */
  const openExecutingPage = async (persona: string) => {
    const url = `${ORIGIN}${PAGE}`
    const attestor = attestorHelper(1)
    const lease = new LiveExecAttestation({
      ...{ nonces: () => [mint.nonce], helpers: attestor.helpers, scrub: t => t },
      ...{ signal: new AbortController().signal, sealDeadlineMs: LIVE_PAGE_SEAL_DEADLINE_MS },
    })
    const { page, commit } = leasePage(url)
    await lease.attach(page)
    const custody = custodyDouble(() => lease.witness())
    await withLiveWitnessEntry(state, async (_p, _c, op) => op())(persona, custody, async () => {
      lease.noteUrl(new URL(url))
      lease.noteScriptNavigation()
      const doc = { url, status: 200, exchangeRef: `doc-live-${persona}`, redirect: null }
      lease.noteRootDocument({ ...doc, respondedAtMs: Date.now() })
      commit(url)
      attestor.execute()
    })
  }
  const settle = (privilege: 'low' | 'anon') =>
    settleBrowserExecRoundWithRenderSweep(
      state,
      { oracle: 'xss_stored', script: '' },
      browserExecTestHost(credentialOf),
      sweep,
      () => privilege,
    )
  const read = (persona: string) =>
    recorded(state, persona, 'GET', PAGE, 200, [], credentialOf(persona))
  return { at, write, read, openExecutingPage, settle }
}

type Sender = 'alice' | 'bob' | 'anonymous'

describe('an anonymous write before the signed-in writer changes the page', () => {
  /** alice takes her post offline, then publishes it again with the payload; bob read it before and opens it after. */
  const republished = async ({
    first = [],
    between = [],
  }: {
    first?: readonly Sender[]
    between?: readonly Sender[]
  }) => {
    const r = newRound()
    // A sign-in before the page is known renders nothing of it: alice's own change must still be preceded by a capture.
    for (const p of first) await r.write(p, 'POST', '/login')
    r.read('bob')
    await r.write('alice', 'POST', `${PAGE}/unpublish`)
    r.at.status = 404
    for (const p of between) await r.write(p, 'POST', '/login')
    await r.write('alice', 'PUT', PAGE, true)
    r.at.status = 200
    await r.openExecutingPage('bob')
    return r.settle('low')
  }

  it('control: without it, the render of the page before it went offline is the clean twin', async () => {
    const out = await republished({})
    assert.equal(out.confirmed, true, out.reasonCode)
  })

  it('a sign-in request sent first does not cost the round that clean twin', async () => {
    const out = await republished({ first: ['anonymous'] })
    assert.equal(out.confirmed, true, out.reasonCode)
  })

  for (const sender of ['anonymous', 'bob'] as const)
    it(`nor does a request ${sender} sends while the page is offline`, async () => {
      const out = await republished({ between: [sender] })
      assert.equal(out.confirmed, true, out.reasonCode)
    })

  it('a page that already executed before the write never confirms', async () => {
    const r = newRound(1)
    r.read('bob')
    for (const p of ['anonymous', 'bob', 'alice']) await r.write(p, 'POST', '/login')
    await r.write('alice', 'PUT', PAGE, true)
    await r.openExecutingPage('bob')
    const out = await r.settle('low')
    assert.equal(out.confirmed, false)
    assert.equal(out.reasonCode, 'clean_twin_fired')
  })
})

describe('a payload planted by an anonymous visitor', () => {
  const planted = async (viewers: readonly string[], writer = 'anonymous', twinCalls = 0) => {
    const r = newRound(twinCalls)
    for (const p of PERSONAS) r.read(p)
    await r.write(writer, 'POST', '/comments', true)
    for (const v of viewers) await r.openExecutingPage(v)
    return r.settle(writer === 'anonymous' ? 'anon' : 'low')
  }

  it('confirms on the page of the signed-in viewer', async () => {
    const out = await planted(['bob'])
    assert.equal(out.confirmed, true, out.reasonCode)
  })

  it('control: a signed-in writer who opens the page first does not hide the viewer', async () => {
    const out = await planted(['alice', 'bob'], 'alice')
    assert.equal(out.confirmed, true, out.reasonCode)
  })

  it('confirms when the visitor opened the page before the signed-in viewer did', async () => {
    const out = await planted(['anonymous', 'bob'])
    assert.equal(out.confirmed, true, out.reasonCode)
  })

  it("never confirms on the visitor's own page alone", async () => {
    const out = await planted(['anonymous'])
    assert.equal(out.confirmed, false)
  })

  it('never confirms on a page that already executed for the signed-in viewer', async () => {
    const out = await planted(['anonymous', 'bob'], 'anonymous', 1)
    assert.equal(out.confirmed, false)
    assert.equal(out.reasonCode, 'clean_twin_fired')
  })
})
