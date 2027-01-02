/**
 * Which pages may say "clean" in a stored `browser_exec` round, and which reject it (`prove-browser-exec-clean-pages.ts`):
 * every source of a clean page crossed with every state it can be in, settled by the real selection, the real judge buffer
 * and the untouched kernel.
 *   - any page of the probe's own tier that called the binding, never settled, overlapped another nonce or never had the
 *     binding installed rejects, whatever a silent page beside it shows;
 *   - a clean render of the probe's own document is never vetoed by its siblings; without one, they decide;
 *   - each distinct viewer that executed is judged on its own pages, and the round keeps one evaluation alone.
 * Only the Chromium page is a double (the external browser process edge).
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import { LiveExecAttestation } from '../src/server/boundary/browser/scoped-browser-live-attest.ts'
import { LIVE_PAGE_SEAL_DEADLINE_MS } from '../src/server/core/budgets/run-safety-budgets-witness.ts'
import { createKernel } from '../src/server/kernel/index.ts'
import type { HostFactLog } from '../src/server/host-fact-log.ts'
import { withLiveWitnessEntry } from '../src/server/verify/coding-prove/prove-browser-exec-live-witness.ts'
import {
  captureRenderSweepTwinsBeforeWrite,
  mintBrowserExecNonce,
  recordBrowserAttestation,
  sealBrowserExecRoundWithRenderSweep,
  type BrowserExecRenderSweep,
} from '../src/server/verify/coding-prove/prove-browser-exec-settlement.ts'
import type { ArmedVisitFacts } from '../src/server/verify/coding-prove/prove-browser.ts'
import type { RoundForkLedger } from '../src/server/verify/coding-prove/prove-fork-round-ledger.ts'
import type { RoundState } from '../src/server/verify/coding-prove/prove-round-state.ts'
import { judgeBrowserExec } from '../src/server/verify/coding-prove/projector/builders/browser-exec.ts'
import { openJudgeBuffer } from '../src/server/verify/coding-prove/projector/judge-buffer.ts'
import {
  browserExecTestHost,
  sealedLoad,
  sealedProveRun,
  settleBrowserExecRoundWithRenderSweep,
} from './helpers/browser-exec-causal-host.ts'
import { QUIESCED_HYDRATION } from './helpers/browser-visit-outcome.ts'
import {
  attestorHelper,
  custodyDouble,
  inArm,
  leasePage,
  newState,
  ORIGIN,
  recorded,
} from './helpers/live-witness-round.ts'
import { openTestWriteSeal } from './helpers/prove-browser-custody.ts'

const PROBE = '/items/9'
const fpOf = (persona: string) => `fp-${persona}`

/** `deaf`: the host binding never installed, so the page could not have reported a call. */
type PageState = 'silent' | 'fired' | 'refused' | 'unsettled' | 'breached' | 'error_page' | 'deaf'

/** One clean-page candidate: who saw it, where, and how its page behaved. */
interface Seen {
  readonly path: string
  readonly state?: PageState
  readonly persona?: string
}

let loads = 0

function factsOf({ path, state = 'silent' }: Seen, atMs: number): ArmedVisitFacts {
  const frameUrl = `${ORIGIN}${path}`
  const fired = state === 'fired'
  const status = state === 'error_page' ? 404 : 200
  return {
    hydration:
      state === 'unsettled'
        ? { kind: 'unreadable', reason: 'test', elapsedMs: 1 }
        : QUIESCED_HYDRATION,
    renderedMarkupCarriesNonce: fired,
    renderedMarkupTruncated: false,
    callback: fired ? { frameOrigin: ORIGIN, attestedAtMs: atMs, frameUrl } : null,
    callbackCount: fired ? 1 : 0,
    callbacks: fired
      ? [{ frameUrl, runtimeOrigin: ORIGIN, attestedAtMs: atMs, channel: 'isolated_binding' }]
      : [],
    documentLoad: sealedLoad(frameUrl, `doc-${++loads}`, status),
    rejectedAttempts: state === 'refused' ? 1 : 0,
    shortAlias: { status: 'unattached' },
    binding:
      state === 'deaf'
        ? { kind: 'failed', reason: 'install_rejected', detail: 'test' }
        : { kind: 'attached' },
    priorNonceCalls: {
      ...{ settled: 0, unsettled: state === 'breached' ? 1 : 0 },
      latestSettledAtMs: null,
    },
  }
}

function recordVisit(state: RoundState, role: 'probe' | 'control', nonce: string, seen: Seen) {
  const startedAtMs = Date.now()
  recordBrowserAttestation(state, {
    ...factsOf(seen, startedAtMs),
    ...{ committedUrls: [`${ORIGIN}${seen.path}`], finalPageUrl: null, entry: 'visit' },
    ...{ stepsCarryNonce: false, persona: seen.persona ?? 'bob', roleTag: role },
    ...{ attestationNonce: nonce, startedAtMs, endedAtMs: startedAtMs },
    priorExchangeCount: state.exchanges.length,
  })
}

interface LivePage {
  readonly persona?: string
  readonly path?: string
  readonly calls: number
  readonly rejected?: number
  /** The page's own script surface could have handed it the nonce. */
  readonly tainted?: true
}

async function openLive(
  state: RoundState,
  nonce: string,
  arm: 'control' | 'probe',
  { persona = 'bob', path = PROBE, calls, rejected, tainted }: LivePage,
): Promise<void> {
  const url = `${ORIGIN}${path}`
  const attestor = attestorHelper(calls, rejected)
  const lease = new LiveExecAttestation({
    ...{ nonces: () => [nonce], helpers: attestor.helpers, scrub: (t: string) => t },
    ...{ signal: new AbortController().signal, sealDeadlineMs: LIVE_PAGE_SEAL_DEADLINE_MS },
  })
  const { page, commit } = leasePage(url)
  await lease.attach(page)
  const custody = custodyDouble(() => lease.witness())
  const enter = withLiveWitnessEntry(state, async (_p, _c, op) => op())
  await inArm(arm, state.exchanges.at(-1)!, () =>
    enter(persona, custody, async () => {
      lease.noteUrl(new URL(url))
      lease.noteScriptNavigation()
      const answered = { url, status: 200, exchangeRef: `doc-live-${++loads}`, redirect: null }
      lease.noteRootDocument({ ...answered, respondedAtMs: Date.now() })
      commit(url)
      attestor.execute()
      if (tainted) lease.noteRoute()
    }),
  )
}

/** What the round holds; alice always plants and every viewer's `prewrite` page is rendered by the host before that. */
interface Round {
  readonly prewrite?: readonly Seen[]
  /** Pages the run loaded before this round: the host renders them too, as twins that never stand in. */
  readonly loadedOnly?: readonly Seen[]
  /** The script's recorded `control` visit. */
  readonly recordedControl?: Seen
  readonly liveControl?: LivePage
  /** `manual`: bob's recorded `probe`; `swept`: nothing but the host's sweep; else live pages, in order. */
  readonly probe?: 'manual' | 'swept' | readonly LivePage[]
  readonly onFork?: true
}

async function settle(o: Round) {
  const state = newState()
  if (o.onFork) {
    const universe = { kind: 'prove_auto_fork', dial: { kind: 'fork' } }
    const ledger = { ...state.fork, universe } as unknown as RoundForkLedger
    Object.assign(state, { fork: ledger })
  }
  const mint = mintBrowserExecNonce(state, 'run-one-collector', Date.now())
  const { prewrite = [], loadedOnly = [], probe = 'manual' } = o
  let log: HostFactLog | undefined
  if (loadedOnly.length > 0) {
    const run = sealedProveRun(async () => assert.fail('no send'))
    for (const { path, persona = 'bob' } of loadedOnly)
      run.sealLoad(persona, `${ORIGIN}${path}`, 200, '<html><body>page</body></html>')
    log = run.factLog
  }
  for (const { persona = 'bob', path } of prewrite) recorded(state, persona, 'GET', path, 200)
  const visits: string[] = []
  let planted = false
  const sweep: BrowserExecRenderSweep = {
    ...{ kind: 'bound', log, personas: ['alice', 'bob', 'carol'], credentialOf: fpOf },
    ...{ declaredPrivilegeOf: () => 'low', budget: { remainingMs: () => 30_000 } },
    ...{ openWriteSeal: openTestWriteSeal, emitCounter: () => undefined },
    port: {
      visit: async ({ persona, url }) => {
        const path = url.slice(ORIGIN.length)
        visits.push(`${persona} ${path}`)
        const before = [...prewrite, ...loadedOnly].find(
          p => p.path === path && (p.persona ?? 'bob') === persona,
        )
        // After the write only the probe's page runs the stored payload.
        const seen: Seen = planted
          ? { path, state: path === PROBE ? 'fired' : 'silent' }
          : (before ?? assert.fail(`unexpected visit of ${path} as ${persona}`))
        const startedAtMs = Date.now()
        const attestation = factsOf(seen, startedAtMs)
        const status = seen.state === 'error_page' ? 404 : 200
        return {
          ...{ kind: 'loaded', attestation, startedAtMs, endedAtMs: startedAtMs, wire: [] },
          ...{ documentLoad: { finalUrl: url, status }, finalUrl: url, subresources: null },
          hydration: attestation.hydration ?? QUIESCED_HYDRATION,
        }
      },
    },
  }
  const hop = {
    ...{ persona: 'alice', method: 'POST', resolvedUrl: new URL(`${ORIGIN}/items`), query: {} },
    resolvedHeaders: { 'content-type': 'application/json' },
    ...{ resolvedBody: '{}', usedHandles: new Set([mint.handle]) },
  }
  if (prewrite.length + loadedOnly.length > 0)
    await captureRenderSweepTwinsBeforeWrite(state, hop, () => sweep)
  recorded(state, 'bob', 'GET', '/', 200)
  if (o.recordedControl) recordVisit(state, 'control', mint.nonce, o.recordedControl)
  if (o.liveControl) await openLive(state, mint.nonce, 'control', o.liveControl)
  recorded(state, 'alice', 'POST', '/items', 201, [mint.handle])
  planted = true
  if (probe === 'manual') recordVisit(state, 'probe', mint.nonce, { path: PROBE, state: 'fired' })
  else if (probe !== 'swept')
    for (const page of probe) await openLive(state, mint.nonce, 'probe', page)
  const before = visits.length
  const captured: unknown[] = []
  const none = () => undefined
  const buffer = openJudgeBuffer({
    kernel: createKernel(),
    kernelSnapshots: {
      ...{ kind: 'bound', onTenancyCanaryEvaluated: none, onProjectorSettled: none },
      ...{ onScenarioOracleEvaluated: none, onDirectKernelEvaluated: none },
      onCausalProofEvaluated: request => void captured.push(request),
    },
    onCounter: none,
  })
  const host = {
    ...browserExecTestHost(fpOf),
    hold: (sealed: Parameters<typeof judgeBrowserExec>[1]) =>
      buffer.hold(port => judgeBrowserExec(port, sealed)),
  }
  const input = { oracle: 'xss_stored', script: '' }
  const { held } = await sealBrowserExecRoundWithRenderSweep(state, input, host, sweep, () => 'low')
  const out = buffer.seal(buffer.adopt(held, held.value)).commit()
  return {
    ...{ out, captured: captured.length, settlementVisits: visits.slice(before) },
    verdict: out.confirmed ? 'confirmed' : String(out.reasonCode),
    navigations: out.receipt?.['navigationIds'],
    sibling: state.fork.sibling.kind,
  }
}

type Verdict = string
const SIBLING = '/items/1'
const CLEAN_OWN: Seen = { path: PROBE }
const CLEAN_SIBLING: Seen = { path: SIBLING }
const UNSETTLED = 'browser_exec_twin_hydration_unsettled'
const BREACH = 'browser_exec_twin_quiesce_breach'
const FIRED = 'clean_twin_fired'
const DEAF = 'clean_twin_binding_absent'

describe('one clean page, every source and state', () => {
  const expected: readonly (readonly [PageState, Verdict])[] = [
    ['silent', 'confirmed'],
    ['fired', FIRED],
    ['refused', FIRED],
    ['unsettled', UNSETTLED],
    ['breached', BREACH],
    ['error_page', 'clean_twin_unserved'],
    ['deaf', DEAF],
  ]
  const sources: readonly (readonly [string, (state: PageState) => Round])[] = [
    [
      "the host's render of the probe's own document",
      state => ({ prewrite: [{ path: PROBE, state }] }),
    ],
    ['the recorded control', state => ({ recordedControl: { path: SIBLING, state } })],
    ["the host's render of a sibling", state => ({ prewrite: [{ path: SIBLING, state }] })],
  ]
  for (const [source, roundOf] of sources)
    it(source, async () => {
      for (const [state, verdict] of expected) {
        const round = await settle(roundOf(state))
        assert.equal(round.verdict, verdict, `${state}: ${round.out.hint}`)
        assert.ok(round.captured <= 1, 'one evaluation is kept')
      }
    })

  it('a live control page closes with its script: silent it proves nothing, called it rejects', async () => {
    const probe = [{ calls: 1 }]
    const on = (liveControl: LivePage) => settle({ liveControl, probe })
    assert.equal((await on({ calls: 0 })).verdict, UNSETTLED)
    assert.equal((await on({ calls: 1 })).verdict, FIRED)
    assert.equal((await on({ calls: 0, rejected: 1 })).verdict, UNSETTLED)
  })
})

const NOISY_STATES = ['fired', 'refused', 'unsettled', 'breached', 'deaf'] as const

describe('a page that is not clean is never masked by a silent one', () => {
  const noisy: readonly (readonly [PageState, Verdict])[] = [
    ['fired', FIRED],
    ['refused', FIRED],
    ['unsettled', UNSETTLED],
    ['breached', BREACH],
    ['deaf', DEAF],
  ]

  it('own document and recorded control, either way round, manual, live and swept', async () => {
    for (const probe of ['manual', 'swept', [{ calls: 1 }]] as const)
      for (const [state, verdict] of noisy) {
        const label = `${JSON.stringify(probe)} ${state}`
        const own = await settle({
          ...{ probe, prewrite: [{ path: PROBE, state }], recordedControl: CLEAN_SIBLING },
        })
        assert.equal(own.verdict, verdict, `own ${label}`)
        const control = await settle({
          ...{ probe, prewrite: [CLEAN_OWN], recordedControl: { path: SIBLING, state } },
        })
        assert.equal(control.verdict, verdict, `control ${label}`)
      }
  })

  it('a live control page that called the binding, beside a silent own document', async () => {
    for (const probe of ['manual', 'swept', [{ calls: 1 }]] as const) {
      const on = (liveControl: LivePage) => settle({ probe, prewrite: [CLEAN_OWN], liveControl })
      assert.equal((await on({ calls: 1 })).verdict, FIRED)
      assert.equal((await on({ calls: 0, rejected: 1 })).verdict, UNSETTLED)
      const silent = await on({ calls: 0 })
      assert.equal(silent.verdict, 'confirmed', `a silent one vetoes nothing: ${silent.out.hint}`)
    }
  })

  it('one noisy sibling rejects over every silent one, in any order', async () => {
    for (const [state, verdict] of noisy)
      for (const prewrite of [
        [CLEAN_SIBLING, { path: '/items/2', state }],
        [{ path: '/items/2', state }, CLEAN_SIBLING],
      ])
        assert.equal((await settle({ prewrite })).verdict, verdict, state)
  })

  it('a sibling that fired rejects a round whose only silence is a recorded control', async () => {
    const prewrite = [{ path: '/items/2', state: 'fired' }] as const
    assert.equal((await settle({ prewrite, recordedControl: CLEAN_SIBLING })).verdict, FIRED)
  })

  it("a dead render of the probe's own document is no clean page: its siblings cannot confirm over it", async () => {
    const own = { path: PROBE, state: 'deaf' } as const
    const beside = await settle({ prewrite: [own, CLEAN_SIBLING] })
    assert.equal(beside.verdict, DEAF)
    const prewrite = [own, { path: SIBLING, state: 'fired' } as const]
    const masked = await settle({ prewrite, recordedControl: CLEAN_SIBLING })
    assert.equal(masked.verdict, DEAF)
  })

  it('a control that fired on another route rejects too; a refused call there does not', async () => {
    const on = (state: PageState) =>
      settle({ prewrite: [CLEAN_OWN], recordedControl: { path: '/feed', state } })
    assert.equal((await on('fired')).verdict, 'browser_exec_twin_parity_drift')
    for (const state of ['refused', 'unsettled', 'silent'] as const)
      assert.equal((await on(state)).verdict, 'confirmed', state)
  })
})

describe('TP twins: noise that says nothing of the probe', () => {
  it("no sibling vetoes a clean render of the probe's own document", async () => {
    for (const state of [...NOISY_STATES, 'error_page'] as const) {
      const round = await settle({ prewrite: [{ path: SIBLING, state }, CLEAN_OWN] })
      assert.equal(round.verdict, 'confirmed', `${state}: ${round.out.hint}`)
    }
  })

  it('an error page yields to any served silent page', async () => {
    const missing = (path: string): Seen => ({ path, state: 'error_page' })
    for (const round of [
      { prewrite: [missing(PROBE), CLEAN_SIBLING] },
      { prewrite: [CLEAN_SIBLING], recordedControl: missing(SIBLING) },
      { prewrite: [missing(PROBE)], recordedControl: CLEAN_SIBLING },
    ])
      assert.equal((await settle(round)).verdict, 'confirmed', JSON.stringify(round))
  })

  it('a page the run merely loaded neither vetoes nor stands in', async () => {
    const loadedOnly = [{ path: '/items/5', state: 'fired' }] as const
    assert.equal((await settle({ loadedOnly, prewrite: [CLEAN_SIBLING] })).verdict, 'confirmed')
    const alone = await settle({ loadedOnly: [{ path: '/items/5' }] })
    assert.equal(alone.verdict, 'browser_exec_clean_twin_missing')
  })
})

describe('each distinct viewer that executed is judged on its own pages', () => {
  const both = [
    { persona: 'bob', calls: 1 },
    { persona: 'carol', calls: 1 },
  ]
  const carol: Seen = { path: PROBE, persona: 'carol' }

  it("the second viewer's clean page confirms where the first one's is missing or fired", async () => {
    for (const prewrite of [[carol], [{ path: PROBE, state: 'fired' } as const, carol]]) {
      const round = await settle({ prewrite, probe: both })
      assert.equal(round.verdict, 'confirmed', round.out.hint ?? '')
      assert.deepEqual(round.navigations, ['r1:1:live:2', 'r1:1:sweep:control'])
      assert.equal(round.captured, 1, 'the dropped viewer leaves no evaluation')
    }
  })

  it("never pairs one viewer with another one's page", async () => {
    const round = await settle({ prewrite: [carol], probe: both.slice(0, 1) })
    assert.equal(round.verdict, 'browser_exec_clean_twin_missing')
  })

  it('a control that fired rejects every viewer', async () => {
    const prewrite = [CLEAN_OWN, carol]
    const recordedControl = { path: PROBE, state: 'fired' } as const
    for (const control of [{ recordedControl }, { liveControl: { calls: 1 } }]) {
      const round = await settle({ prewrite, probe: both, ...control })
      assert.equal(round.verdict, FIRED)
    }
  })

  it('a tainted page is judged only through a clean distinct viewer', async () => {
    const tainted = { persona: 'bob', calls: 1, tainted: true } as const
    const alone = await settle({ prewrite: [CLEAN_OWN], probe: [tainted] })
    assert.equal(alone.verdict, 'browser_exec_live_witness_self_tainted')
    const writer = { persona: 'alice', calls: 1 }
    const self = await settle({ prewrite: [CLEAN_OWN], probe: [writer, tainted] })
    assert.equal(self.verdict, 'browser_exec_live_witness_self_tainted')
    const beside = await settle({ prewrite: [CLEAN_OWN, carol], probe: [tainted, both[1]!] })
    assert.equal(beside.verdict, 'confirmed', beside.out.hint ?? '')
  })
})

describe('what settling a round asks for', () => {
  it('a harmless sibling only when no pair confirmed and no page called the binding', async () => {
    const onFork = true
    const drifted = { path: '/feed' }
    const asked = await settle({ onFork, recordedControl: drifted })
    assert.deepEqual([asked.out.confirmed, asked.sibling], [false, 'demanded'])
    const missing = await settle({ onFork })
    assert.equal(missing.sibling, 'demanded')
    const confirmed = await settle({ onFork, recordedControl: drifted, prewrite: [CLEAN_SIBLING] })
    assert.deepEqual([confirmed.verdict, confirmed.sibling], ['confirmed', 'none'])
    for (const state of ['fired', 'refused'] as const) {
      const prewrite = [{ path: SIBLING, state }]
      const vetoed = await settle({ onFork, recordedControl: drifted, prewrite })
      assert.deepEqual([vetoed.verdict, vetoed.sibling], [FIRED, 'none'], state)
    }
  })

  it('a manual probe opens no page after the write, confirmed or not', async () => {
    for (const prewrite of [
      [CLEAN_OWN],
      [CLEAN_SIBLING],
      [{ path: PROBE, state: 'fired' } as const],
    ])
      assert.deepEqual((await settle({ prewrite })).settlementVisits, [])
  })
})

type ArmedVisitOver = Partial<Pick<ArmedVisitFacts, 'hydration' | 'rejectedAttempts'>>

/** A reflected round on `/search`: bob's controls open `?q=plain`, and the probe carries the nonce in its own URL. */
async function settleReflected(o: {
  readonly probe: 'manual' | 'live'
  readonly recordedControl?: PageState
  readonly liveControl?: Pick<LivePage, 'calls' | 'rejected'>
  /** What the host's own visit of the control URL, and of the probe's inert copy, then shows. */
  readonly revisit?: ArmedVisitOver
  readonly inert?: ArmedVisitOver
}) {
  const state = newState()
  const { nonce } = mintBrowserExecNonce(state, 'run-one-collector', Date.now())
  const plain = '/search?q=plain'
  const probePath = `/search?q=${nonce}`
  recorded(state, 'bob', 'GET', '/', 200)
  if (o.recordedControl)
    recordVisit(state, 'control', nonce, { path: plain, state: o.recordedControl })
  if (o.liveControl) await openLive(state, nonce, 'control', { path: plain, ...o.liveControl })
  if (o.probe === 'manual') recordVisit(state, 'probe', nonce, { path: probePath, state: 'fired' })
  else await openLive(state, nonce, 'probe', { path: probePath, calls: 1 })
  const sweep: BrowserExecRenderSweep = {
    ...{ kind: 'bound', log: undefined, personas: ['bob'], credentialOf: fpOf },
    ...{ declaredPrivilegeOf: () => 'low', budget: { remainingMs: () => 30_000 } },
    ...{ openWriteSeal: openTestWriteSeal, emitCounter: () => undefined },
    port: {
      visit: async ({ url }) => {
        const startedAtMs = Date.now()
        const path = url.slice(ORIGIN.length)
        const over = (path === plain ? o.revisit : o.inert) ?? {}
        const attestation = { ...factsOf({ path }, startedAtMs), ...over }
        return {
          ...{ kind: 'loaded', attestation, startedAtMs, endedAtMs: startedAtMs, wire: [] },
          ...{ documentLoad: { finalUrl: url, status: 200 }, finalUrl: url, subresources: null },
          hydration: attestation.hydration ?? QUIESCED_HYDRATION,
        }
      },
    },
  }
  const out = await settleBrowserExecRoundWithRenderSweep(
    state,
    { oracle: 'xss_reflected', script: '' },
    browserExecTestHost(fpOf),
    sweep,
    () => 'low',
  )
  return { out, verdict: out.confirmed ? 'confirmed' : String(out.reasonCode) }
}

describe('a refused call on a reflected control page is never dropped', () => {
  const hydration = { kind: 'unreadable', reason: 'test', elapsedMs: 1 } as const
  const refusedUnsettled = { hydration, rejectedAttempts: 1 }

  it('an unsettled host revisit that refused a call rejects beside a silent recorded control', async () => {
    const on = (revisit: ArmedVisitOver) =>
      settleReflected({
        ...{ probe: 'live', recordedControl: 'silent', liveControl: { calls: 0 }, revisit },
      })
    assert.equal((await on(refusedUnsettled)).verdict, UNSETTLED)
    const quiet = await on({ hydration })
    assert.equal(quiet.verdict, 'confirmed', `no call, no veto: ${quiet.out.hint}`)
  })

  it('an inert control that only refused calls and never settled stays unrun', async () => {
    for (const probe of ['manual', 'live'] as const) {
      const on = (inert: ArmedVisitOver) =>
        settleReflected({ probe, recordedControl: 'silent', inert })
      const unsettled = await on(refusedUnsettled)
      assert.equal(unsettled.verdict, 'browser_exec_inert_control_unrun')
      const settled = await on({ rejectedAttempts: 1 })
      assert.equal(settled.verdict, 'confirmed', settled.out.hint ?? '')
    }
  })

  it("a manual probe's plain control page is at parity whatever its query keys", async () => {
    const on = (liveControl: Pick<LivePage, 'calls' | 'rejected'>) =>
      settleReflected({ probe: 'manual', recordedControl: 'silent', liveControl })
    assert.equal((await on({ calls: 0, rejected: 1 })).verdict, UNSETTLED)
    const silent = await on({ calls: 0 })
    assert.equal(silent.verdict, 'confirmed', silent.out.hint ?? '')
  })
})
