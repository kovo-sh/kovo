import assert from 'node:assert/strict'
import { test } from 'node:test'
import type { RawFactExchangeInput } from '../src/server/kernel/fact-graph/types.ts'
import { createKernel } from '../src/server/kernel/index.ts'
import { legacyBrowserPinRequest } from './helpers/browser-exec-legacy-pin.ts'
import {
  captureRenderSweepTwinsBeforeWrite,
  mintBrowserExecNonce,
  recordBrowserAttestation,
  type BrowserExecRenderSweep,
} from '../src/server/verify/coding-prove/prove-browser-exec-settlement.ts'
import { kernelReasonFacts } from '../src/server/verify/coding-prove/prove-browser-exec-reason-facts.ts'
import {
  browserExecTestHost,
  settleBrowserExecRoundWithRenderSweep,
} from './helpers/browser-exec-causal-host.ts'
import { liveRound, newState, ORIGIN, recorded, silentSweep } from './helpers/live-witness-round.ts'

const origin = 'https://app.example.test'
const url = `${origin}/docs/42`
const nonce = 'browser-control-test-nonce'
const runId = 'browser-control-test'
const kernel = createKernel()

// Replay inert host records. No fixture runs page code or sends a write.
function recordedNavigation(
  navigationId: string,
  startedAtMs: number,
  calls: boolean,
  status: number,
) {
  return {
    navigationId,
    persona: 'viewer',
    browserContextId: 'viewer-context',
    origin,
    pathTemplate: '/docs/:id',
    startedAtMs,
    endedAtMs: startedAtMs + 10,
    bindingInstalled: true,
    bindingInvoked: calls,
    carriesNonce: false,
    committedUrls: [url],
    witnesses: calls
      ? [
          {
            nonce,
            origin,
            bindingInvoked: true,
            context: 'isolated_binding',
            navigationId,
            observedAtMs: startedAtMs + 5,
          },
        ]
      : [],
    executingContexts: {
      tuples: calls ? [{ frameUrl: url, runtimeOrigin: origin }] : [],
      omitted: 0,
    },
    documentLoad: { finalUrl: url, status },
  }
}

function assertStoredRejection({
  probeCalled = true,
  twinCalled = false,
  twinStatus = 200,
  twinBody = {},
  reason,
}: {
  probeCalled?: boolean
  twinCalled?: boolean
  twinStatus?: number
  twinBody?: Pick<RawFactExchangeInput, 'responseBody' | 'responseBinary'>
  reason?: string
}) {
  const arming = legacyBrowserPinRequest({
    vulnClass: 'xss_stored',
    runId,
    targetOrigin: origin,
    sinkNonce: { runId, nonce, mintedByHost: true },
    cleanTwin: recordedNavigation('twin', 100, twinCalled, twinStatus),
    probe: recordedNavigation('probe', 300, probeCalled, 200),
    write: {
      exchangeId: 'write',
      browserContextId: 'writer-context',
      persona: 'writer',
      completedAtMs: 200,
      writerPrivilege: 'low',
    },
  })
  assert.equal(arming.kind, 'armed')
  const { request } = arming
  const ledger = request.ledger.map(row =>
    row.exchangeId === 'twin-load' ? { ...row, ...twinBody } : row,
  )
  const verdict = kernel.evaluateCausalProof({ ...request, ledger })
  assert.equal(verdict.ok, false)
  if (reason !== undefined)
    assert.equal('cause' in verdict.unsat ? verdict.unsat.code : verdict.unsat.reason, reason)
}

test('a silent probe cannot confirm a stored finding', () => {
  assertStoredRejection({ probeCalled: false, reason: 'binding_not_invoked' })
})

test('a fired 404 exact control cannot corroborate a stored finding', () => {
  assertStoredRejection({ twinCalled: true, twinStatus: 404 })
})

test('a fired stand-in cannot be masked by a silent manual control', async () => {
  const { out } = await liveRound('bob', 1, undefined, {
    twin: 'fired',
    twinAt: { doc: '/feed?item=1' },
    manualTwin: { persona: 'bob', when: 'before_write' },
  })
  assert.equal(out.confirmed, false)
  assert.equal(out.reasonCode, 'clean_twin_fired')
})

test('an empty 200 control is unserved', () => {
  assertStoredRejection({ twinBody: { responseBody: '' }, reason: 'clean_twin_unserved' })
})

test('a truncated 200 control is unserved', () => {
  assertStoredRejection({
    twinBody: {
      responseBinary: { bodyBase64: Buffer.from('partial').toString('base64'), truncated: true },
    },
    reason: 'clean_twin_unserved',
  })
})

test('a live probe whose hydration was never observed refuses to confirm', async () => {
  const { out } = await liveRound('bob', 0, undefined, {
    viewerArm: 'probe',
    settleSweep: 'unavailable',
  })
  assert.equal(out.confirmed, false)
  assert.equal(out.reasonCode, 'browser_exec_probe_hydration_unsettled')
})

/** One host render of a page: its accepted and refused binding calls, and the status its document answered. */
interface Page {
  readonly refused?: number
  readonly calls?: number
  readonly status?: number
}
const DOC = '/docs/42'
const SIBLING = '/docs/41'

/**
 * Bob read `reads`; alice sends the nonce-free `prior` (a delete), then the write that plants the nonce; bob's probe of
 * `/docs/42` executes it. `render` is what the host sees of `path` once `sent` of alice's hops reached the wire.
 */
async function plantedRound(o: {
  readonly reads: readonly string[]
  readonly prior?: 'DELETE' | 'PUT'
  readonly render: (path: string, sent: number) => Page
}) {
  const state = newState()
  const mint = mintBrowserExecNonce(state, runId, Date.now())
  for (const path of o.reads) recorded(state, 'bob', 'GET', path, 200)
  const captured: string[] = []
  let sent = 0
  let visits = 0
  const open = (href: string, { calls = 0, status = 200 }: Page) =>
    silentSweep(undefined, calls, undefined, { status }, `w0d-${++visits}`).port.visit({
      url: href,
    } as Parameters<ReturnType<typeof silentSweep>['port']['visit']>[0])
  const sweep: BrowserExecRenderSweep = {
    ...(silentSweep().sweep as Extract<BrowserExecRenderSweep, { kind: 'bound' }>),
    port: {
      visit: async req => {
        const path = req.url.slice(ORIGIN.length)
        captured.push(`${sent}:${path}`)
        const page = o.render(path, sent)
        const visit = await open(req.url, page)
        if (visit.kind !== 'loaded') return visit
        const attestation = { ...visit.attestation, rejectedAttempts: page.refused ?? 0 }
        return { ...visit, attestation }
      },
    },
  }
  const send = async (method: string, path: string, status: number, handles: string[]) => {
    const hop = {
      persona: 'alice',
      method,
      resolvedUrl: new URL(`${ORIGIN}${path}`),
      query: {},
      resolvedHeaders: { 'content-type': 'application/json' },
      resolvedBody: '{}',
      usedHandles: new Set(handles),
    }
    await captureRenderSweepTwinsBeforeWrite(state, hop, () => sweep)
    recorded(state, 'alice', method, path, status, handles)
    sent += 1
  }
  if (o.prior !== undefined) await send(o.prior, DOC, 200, [])
  await send('POST', '/docs', 201, [mint.handle])
  const probe = await open(`${ORIGIN}${DOC}`, { calls: 1 })
  assert.ok(probe.kind === 'loaded')
  recordBrowserAttestation(state, {
    ...probe.attestation,
    committedUrls: [`${ORIGIN}${DOC}`],
    finalPageUrl: probe.finalUrl,
    entry: 'visit',
    stepsCarryNonce: false,
    persona: 'bob',
    roleTag: 'probe',
    attestationNonce: mint.nonce,
    startedAtMs: probe.startedAtMs,
    endedAtMs: probe.endedAtMs,
    priorExchangeCount: state.exchanges.length,
  })
  const out = await settleBrowserExecRoundWithRenderSweep(
    state,
    { oracle: 'xss_stored', script: '' },
    browserExecTestHost(p => `fp-${p}`),
    sweep,
    () => 'low',
  )
  return { out, captured }
}

type Outcome = Awaited<ReturnType<typeof liveRound>>['out']
const assertConfirmed = (out: Outcome) =>
  assert.equal(out.confirmed, true, `${out.reasonCode} ${out.hint ?? ''}`)
const assertRejected = (out: Outcome, reasonCode: string) =>
  assert.deepEqual([out.confirmed, out.reasonCode], [false, reasonCode], out.hint ?? '')
/** The fired twin holds the slot. The kernel asks for a served twin first, so an error page's code is the unserved one. */
const assertTwinFired = (out: Outcome, twinStatus: number) => {
  assertRejected(out, twinStatus === 200 ? 'clean_twin_fired' : 'clean_twin_unserved')
  assert.equal(out.facts?.kind, 'clean_twin_fired_gap')
}

test('TP twin: a silent 404 of the probe URL yields to a served, silent sibling', async () => {
  const reads = [DOC, SIBLING]
  const render = (path: string): Page => (path === DOC ? { status: 404 } : {})
  assertConfirmed((await plantedRound({ reads, render })).out)
})

test('clean twin: a 404 that fired, or a fired sibling of a silent 404, always rejects', async () => {
  for (const firing of [DOC, SIBLING]) {
    const render = (path: string): Page => ({
      calls: path === firing ? 1 : 0,
      status: path === DOC ? 404 : 200,
    })
    const { out } = await plantedRound({ reads: [DOC, SIBLING], render })
    assertTwinFired(out, firing === DOC ? 404 : 200)
  }
})

test('a silent 404 with no served sibling stays unserved', async () => {
  for (const reads of [[DOC], [DOC, SIBLING]]) {
    const { out } = await plantedRound({ reads, render: () => ({ status: 404 }) })
    assertRejected(out, 'clean_twin_unserved')
  }
})

test('TP twin: read, delete, upload: the twin rendered before the delete backs the probe', async () => {
  const { out, captured } = await plantedRound({
    reads: [DOC],
    prior: 'DELETE',
    render: (_path, sent) => (sent === 0 ? {} : { status: 404 }),
  })
  assert.deepEqual(captured, [`0:${DOC}`, `1:${DOC}`])
  assertConfirmed(out)
})

test('TP twin: an old payload the round replaced before the plant never speaks for the page', async () => {
  const render = (_path: string, sent: number): Page => ({ refused: sent === 0 ? 1 : 0 })
  assertConfirmed((await plantedRound({ reads: [DOC], prior: 'PUT', render })).out)
})

test('clean twin: a refused call still on the page at the plant, or on the only served render, rejects', async () => {
  const still = await plantedRound({
    reads: [DOC],
    prior: 'PUT',
    render: (_path, sent) => ({ refused: sent }),
  })
  assertRejected(still.out, 'clean_twin_fired')
  const deleted = await plantedRound({
    reads: [DOC],
    prior: 'DELETE',
    render: (_path, sent) => (sent === 0 ? { refused: 1 } : { status: 404 }),
  })
  assertRejected(deleted.out, 'clean_twin_fired')
})

test('clean twin: whichever capture fired speaks for the page', async () => {
  for (const firing of [0, 1])
    for (const status of [200, 404]) {
      const { out } = await plantedRound({
        reads: [DOC],
        prior: 'DELETE',
        render: (_path, sent) => (sent === firing ? { calls: 1, status } : {}),
      })
      assertTwinFired(out, status)
    }
})

test('TP twin: live probe, a silent 404 host twin yields to a served, silent control visit alone', async () => {
  const round = async (
    twin: 'silent' | 'fired',
    control?: { calls?: number; at?: { status: number }; persona?: string },
  ) => {
    const manualTwin = { persona: 'bob', when: 'before_write', ...control } as const
    const opts = { twin, twinAt: { status: 404 }, ...(control && { manualTwin }) }
    return (await liveRound('bob', 1, undefined, opts)).out
  }
  assertConfirmed(await round('silent', {}))
  assertTwinFired(await round('silent', { calls: 1 }), 200)
  assertTwinFired(await round('fired', {}), 404)
  assertRejected(await round('silent'), 'clean_twin_unserved')
  assertRejected(await round('silent', { at: { status: 404 } }), 'clean_twin_unserved')
  assertRejected(await round('silent', { persona: 'dave' }), 'clean_twin_unserved')
})

test('a control visit made after the write never replaces the silent 404 with a confirmation', async () => {
  const manualTwin = { persona: 'bob', when: 'after_write' } as const
  const opts = { twinAt: { status: 404 }, manualTwin }
  assert.equal((await liveRound('bob', 1, undefined, opts)).out.confirmed, false)
})

test('TP twin: a live page that closed before its late render is judged on the settled visit', async () => {
  const settled = (
    settledVisit: NonNullable<Parameters<typeof liveRound>[3]>['settledVisit'],
    twin: 'silent' | 'fired' = 'silent',
    taint?: Parameters<typeof liveRound>[2],
  ) => liveRound('bob', 0, taint, { viewerArm: 'probe', twin, settledVisit }).then(r => r.out)
  assertConfirmed(await settled({ calls: 1 }))
  assertRejected(await settled({ calls: 1 }, 'fired'), 'clean_twin_fired')
  // Shown as text, sent as an attachment or sandboxed: the settled page never calls the binding.
  assertRejected(await settled({ calls: 0 }), 'binding_not_invoked')
  const hydration = {
    kind: 'budget_exhausted',
    cycles: 1,
    inflightRequests: 1,
    elapsedMs: 9,
  } as const
  assertRejected(await settled({ calls: 0, hydration }), 'browser_exec_probe_hydration_unsettled')
  // With no clean twin the kernel cannot judge the settled silence: the script's own page still names the reject.
  const untwinned = { viewerArm: 'probe', twin: 'missing', settledVisit: { calls: 0 } } as const
  const { out } = await liveRound('bob', 0, undefined, untwinned)
  assertRejected(out, 'browser_exec_probe_hydration_unsettled')
  // The script typed the nonce into the page itself: the host never opens it again.
  const typed = await settled({ calls: 1 }, 'silent', (lease, armed) =>
    lease.noteValue(armed, 'fill'),
  )
  assertRejected(typed, 'browser_exec_probe_hydration_unsettled')
})

test('an unserved twin says what its body lacked', () => {
  type Args = Parameters<typeof kernelReasonFacts>
  const probe = { binding: { kind: 'attached' } } as unknown as Args[1]
  const wire = { exchanges: [], alsoRendered: [], scrub: (t: string) => t } as ReturnType<Args[2]>
  const factsOf = (load: Partial<RawFactExchangeInput>) =>
    kernelReasonFacts(
      'clean_twin_unserved',
      probe,
      () => wire,
      () => ({ exchangeId: 'twin', seq: 1, method: 'GET', origin, pathAndQuery: DOC, ...load }),
      null,
    )
  const named = `cleanTwinUrl=${url} cleanTwinStatus=`
  const cut = { bodyBase64: 'cGFydA==', truncated: true }
  assert.equal(factsOf({ status: 404, responseBody: 'gone' }), `${named}404`)
  assert.equal(factsOf({ status: 200, responseBody: '' }), `${named}200 cleanTwinBody=empty`)
  assert.equal(
    factsOf({ status: 206, responseBinary: cut }),
    `${named}206 cleanTwinBody=partial_content+truncated`,
  )
})
