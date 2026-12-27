/**
 * Cross-site `kovo.diff` arm windows fail closed on foreign traffic (post-merge P0s pmr-925bfcceb3df,
 * pmr-d8c72c402f9f): a direct owner write sent from the probe callback (or a write-then-revert inside the control arm)
 * between an arm's readbacks must never let `browser_csrf` / `browser_clickjacking` credit the cross-site page with
 * the state change, and a round with no `kovo.diff` recording is never assembled from guessed readbacks.
 */
import assert from 'node:assert/strict'
import { test } from 'node:test'
import type {
  CrossSiteOriginPageSession,
  CrossSiteSessionCookie,
} from '../src/server/boundary/browser/cross-site-browser-session.ts'
import type { CrossSiteWireExchange } from '../src/server/core/ports/browser-witness.ts'
import type { ProveHostCore } from '../src/server/verify/coding-prove/prove-host-core.ts'
import { buildCrossSiteDiffRecord } from '../src/server/verify/coding-prove/prove-cross-site-record-assembly.ts'
import {
  recordCrossSitePage,
  recordExchangeHostSpan,
  type CrossSitePageRecord,
} from '../src/server/verify/coding-prove/prove-cross-site-round-records.ts'
import type { WitnessDrain } from '../src/server/boundary/browser/browser-witness-cdp.ts'
import {
  drainCrossSiteRound,
  settleCrossSiteRound,
} from '../src/server/verify/coding-prove/prove-cross-site-settlement.ts'
import { crossSiteContextActor } from '../src/server/verify/coding-prove/prove-cross-site-enrol.ts'
import { CROSS_SITE_CDP_TAG } from '../src/server/verify/coding-prove/prove-explicit-binding-keys.ts'
import {
  newRoundOrderClock,
  recordHostOrder,
} from '../src/server/verify/coding-prove/prove-host-order.ts'
import { HostHop, withHostHop } from '../src/server/verify/coding-prove/prove-host-hop.ts'
import type { RecordedProveExchange } from '../src/server/verify/coding-prove/prove-rejection-diagnostics.ts'
import { newRoundPhaseLedger } from '../src/server/verify/coding-prove/prove-phase-ledger.ts'
import type { RoundState } from '../src/server/verify/coding-prove/prove-round-state.ts'
import { CANONICAL_DIAL } from '../src/server/verify/coding-prove/prove-fork-round-ledger.ts'
import { losslessWire, rootWitness } from './helpers/cross-site-session-fake.ts'

const TARGET = 'http://app-a.test'
const CANARY = 'http://canary.test'
const COOKIE: CrossSiteSessionCookie = { name: 'sid', valueHmac: 'h', sameSite: 'None' }

/** A round ledger: every exchange carries its commit `seq`, host order stamps and host clock span. */
function round() {
  const state = {
    hostClock: newRoundOrderClock(),
    exchanges: [] as RecordedProveExchange[],
    deferred: [],
    phases: newRoundPhaseLedger(),
  } as unknown as RoundState
  let tick = 0
  const commit = (
    method: string,
    body: string,
    roleTag?: string,
    actor = 'owner',
  ): RecordedProveExchange => {
    const seq = state.exchanges.length + 1
    const fields = {
      exchangeId: `x${seq}`,
      seq,
      method,
      path: '/api/me',
      pathAndQuery: '/api/me',
      responseHeaders: {},
      responseBody: body,
      actorPersona: actor,
      usedHandles: [],
      ...(roleTag !== undefined ? { roleTag } : {}),
    } as unknown as RecordedProveExchange
    const sent = ++tick
    const done = ++tick
    const hop = new HostHop({ kind: 'stamped', sentOrder: sent, doneOrder: done })
    const ex = withHostHop(fields, hop)
    recordHostOrder(state, ex.exchangeId, sent, done)
    recordExchangeHostSpan(ex, { sent, done })
    state.exchanges.push(ex)
    return ex
  }
  return { state, commit, now: () => ++tick }
}

function crossSiteRequest(context: string, at: number): CrossSiteWireExchange {
  return {
    sealed: true,
    browserContextId: context,
    frameId: null,
    initiatorOrigin: CANARY,
    resourceType: 'document',
    method: 'POST',
    url: `${TARGET}/settings/email`,
    requestHeaders: { kind: 'lossless', lines: [] },
    requestEntity: { kind: 'lossless', mediaType: '', text: '' },
    attachedCookies: { kind: 'lossless', cookies: [{ name: 'sid', valueHmac: 'h' }] },
    status: 200,
    responseHeaders: { kind: 'lossless', lines: [] },
    responseEntity: { kind: 'lossless', mediaType: 'text/html', text: '' },
    hostSpan: { sent: at, done: at },
  } as unknown as CrossSiteWireExchange
}

function page(context: string, authenticated: boolean, at: number): CrossSitePageRecord {
  const exchange = crossSiteRequest(context, at)
  const session = {
    browserContextId: context,
    authenticated,
    persona: authenticated ? 'owner' : null,
    sessionCookies: [COOKIE],
    wireLog: () => ({ kind: 'lossless', exchanges: [{ exchange, redirectFollowUp: false }] }),
  } as unknown as CrossSiteOriginPageSession
  const twinReplay = {
    routes: new Map(),
    replay: () => Promise.reject(new Error('twin replay unused')),
  }
  const dial = CANONICAL_DIAL
  return { origin: CANARY, targetOrigin: TARGET, dial, session, actions: () => [], twinReplay }
}

/** The settlement's host core: its target origin and every counter it emitted. */
function countedCore() {
  const counters: string[] = []
  const core = {
    targetOrigin: TARGET,
    onCounter: (name: string) => void counters.push(name),
  } as unknown as ProveHostCore
  return { core, counters }
}

/** One cross-site diff: twin readbacks around the control page, victim readbacks around the probe page. */
function diff(opts: {
  readonly inControl?: (r: ReturnType<typeof round>) => void
  readonly inProbe?: (r: ReturnType<typeof round>) => void
  readonly readbackMethod?: string
  /** The browser context the probe arm's CDP row is attributed to (default: the probe page's own). */
  readonly probeCdpContext?: string
}) {
  const r = round()
  const m = opts.readbackMethod ?? 'GET'
  const twinBefore = r.commit(m, '{"email":"a"}')
  const twinPage = page('ctx-twin', false, r.now())
  r.commit('POST', '', CROSS_SITE_CDP_TAG, crossSiteContextActor('ctx-twin'))
  opts.inControl?.(r)
  const twinAfter = r.commit(m, '{"email":"a"}')
  const victimBefore = r.commit(m, '{"email":"a"}')
  const ownerPage = page('ctx-victim', true, r.now())
  r.commit(
    'POST',
    '',
    CROSS_SITE_CDP_TAG,
    crossSiteContextActor(opts.probeCdpContext ?? 'ctx-victim'),
  )
  opts.inProbe?.(r)
  const victimAfter = r.commit(m, '{"email":"b"}')
  const input = {
    twinBefore,
    twinPages: [twinPage],
    twinAfter,
    victimBefore,
    preClickStabilityReadback: null,
    ownerPages: [ownerPage],
    victimAfter,
  }
  return { r, input }
}

test('a clean cross-site diff (only CDP hops between readbacks) is recorded', () => {
  const { r, input } = diff({})
  assert.equal(buildCrossSiteDiffRecord(input, r.state).record.kind, 'recorded')
})

test("C7: another context's CDP hop inside the probe window fails the record closed", () => {
  const { r, input } = diff({ probeCdpContext: 'ctx-concurrent' })
  const { record } = buildCrossSiteDiffRecord(input, r.state)
  assert.equal(record.kind === 'incomplete' && record.reasonCode, 'cross_site_window_contaminated')
})

test('a direct owner write inside the probe window fails the record closed', () => {
  const { r, input } = diff({ inProbe: r => void r.commit('POST', '{}') })
  const { record } = buildCrossSiteDiffRecord(input, r.state)
  assert.equal(record.kind, 'incomplete')
  assert.equal(record.kind === 'incomplete' && record.reasonCode, 'cross_site_window_contaminated')
})

test('a write-then-revert inside the control window fails the record closed', () => {
  const { r, input } = diff({
    inControl: r => {
      r.commit('POST', '{}')
      r.commit('POST', '{}')
    },
  })
  const { record } = buildCrossSiteDiffRecord(input, r.state)
  assert.equal(record.kind === 'incomplete' && record.reasonCode, 'cross_site_window_contaminated')
})

test('an unawaited write overlapping the window (committed after it) fails the record closed', () => {
  const { r, input } = diff({})
  const late = {
    exchangeId: 'late',
    seq: 99,
    method: 'POST',
    path: '/api/me',
    responseHeaders: {},
    responseBody: '',
  } as unknown as RecordedProveExchange
  // Sent right after the victim before-readback completed, landed after the after-readback was dispatched.
  recordHostOrder(r.state, 'late', 11.5, 100)
  r.state.exchanges.push(late)
  const { record } = buildCrossSiteDiffRecord(input, r.state)
  assert.equal(record.kind === 'incomplete' && record.reasonCode, 'cross_site_window_contaminated')
})

test('a state-changing observe readback fails the record closed', () => {
  const { r, input } = diff({ readbackMethod: 'POST' })
  const { record } = buildCrossSiteDiffRecord(input, r.state)
  assert.equal(record.kind === 'incomplete' && record.reasonCode, 'cross_site_readback_not_read')
})

test('a round with cross-site pages but no kovo.diff recording never guesses its readbacks', async () => {
  const { r, input } = diff({})
  for (const p of [...input.twinPages, ...input.ownerPages]) recordCrossSitePage(r.state, p)
  const { core } = countedCore()
  const csrf = { oracle: 'browser_csrf', script: '' }
  const result = settleCrossSiteRound(core, r.state, csrf, { kind: 'not_drained' })
  assert.equal(result.confirmed, false)
  assert.match(JSON.stringify(result), /cross_site_recording_count/)
})

/** Drain, then settle, a `browser_sso` round over one evidence-free page whose own drain ended as `outcome`. */
async function ssoRoundAfter(outcome: WitnessDrain, messages: readonly unknown[] = []) {
  const { state } = round()
  const base = page('ctx-sso', true, 1)
  const witness = {
    requests: () => [],
    messageLog: () => ({ kind: 'complete', messages }),
    omitted: () => 0,
  }
  const session = {
    ...base.session,
    drain: async () => outcome,
    wireLog: losslessWire([]),
    witness,
    witnesses: rootWitness(witness),
  } as unknown as CrossSiteOriginPageSession
  recordCrossSitePage(state, { ...base, session })
  const { core, counters } = countedCore()
  const input = { oracle: 'browser_sso', script: '' }
  const drained = await drainCrossSiteRound(state, input)
  return { drained, counters, result: settleCrossSiteRound(core, state, input, drained) }
}

test('an SSO round whose page drain hit its deadline names the host wait, never missing evidence', async () => {
  const late = { kind: 'deadline', pending: ['wire', 'body'] } as const
  const { drained, counters, result } = await ssoRoundAfter(late)
  assert.deepEqual(drained, late)
  assert.equal(result.confirmed, false)
  assert.equal(result.reasonCode, 'cross_site_sso_drain_deadline')
  assert.match(result.hint ?? '', /wire, body still pending/)
  assert.ok(counters.includes('coding_prove.browser_sso.drain_deadline'))
})

test('a settled SSO round without evidence still reads as missing evidence', async () => {
  const { counters, result } = await ssoRoundAfter({ kind: 'settled' })
  assert.equal(result.reasonCode, 'cross_site_sso_missing_evidence')
  assert.ok(!counters.includes('coding_prove.browser_sso.drain_deadline'))
  assert.ok(!counters.includes('coding_prove.browser_sso.callback_unreadable'))
})

test('an over-ceiling callback of the target is named; a forged, foreign or empty one is not', async () => {
  const message = (over: Record<string, unknown>) => ({
    ...{ isTrusted: true, origin: TARGET, frameUrl: `${CANARY}/cb`, target: 'page' },
    ...{ data: { kind: 'over_ceiling', chars: 70_000 }, ...over },
  })
  const named = await ssoRoundAfter({ kind: 'settled' }, [message({})])
  assert.equal(named.result.reasonCode, 'cross_site_sso_missing_evidence')
  assert.match(named.result.hint ?? '', /over_ceiling, 70000 chars/)
  assert.ok(named.counters.includes('coding_prove.browser_sso.callback_unreadable'))
  const silent = await ssoRoundAfter({ kind: 'settled' }, [
    message({ isTrusted: false }),
    message({ origin: 'https://other.example.test' }),
    message({ data: { kind: 'empty' } }),
  ])
  assert.doesNotMatch(silent.result.hint ?? '', /could not read/)
  assert.ok(!silent.counters.includes('coding_prove.browser_sso.callback_unreadable'))
})
