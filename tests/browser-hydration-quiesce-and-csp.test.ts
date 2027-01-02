/**
 * Structural hydration quiescence + node-bound CDP CSP telemetry of the isolated visit
 * (`scoped-browser-hydration-csp.ts`), driven through a structural page double and a host CDP session double:
 *   - quiescence needs a zero-mutation DOM idle cycle AND zero in-flight requests; the reveal runs once per document;
 *   - an unfinished request holds quiescence open until the visit budget closes (`budget_exhausted`), streams never do;
 *   - an unreadable cycle on the same document is `unreadable`; a client-side navigation re-reveals the new document;
 *   - `xss_csp_blocked` counts ONLY enforced issues whose violating node itself carries the minted nonce (0 FP on
 *     report-only issues, node-less issues, ancestors of the payload, and nonce-free nodes); failed reads are counted;
 *   - unarmed visits never enable `Audits`; a page with no CDP channel is `dom_idle_network_unobserved`;
 *   - a refused `Audits.enable` costs the CSP telemetry only: in-flight requests still hold quiescence.
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import {
  attachHydrationCspProbe,
  awaitHydrationQuiesceAndCsp,
  emitHydrationTelemetry,
} from '../src/server/boundary/browser/scoped-browser-hydration-csp.ts'
import type { BrowserHydrationReport } from '../src/server/boundary/browser/scoped-browser-types.ts'
import { LISTENS_NOWHERE } from '../src/server/boundary/egress/lab-firestore-service.ts'

const NONCE = 'kovo-nonce-4f1c2a9e'
const APP = 'https://app.fixture.test'

type Listener = (params: unknown) => void

/** Host CDP session double: records every `send`, dispatches events, answers `DOM.describeNode` from `nodes`. */
function fakeCdp(nodes: Map<number, unknown | Error> = new Map(), refused: string | null = null) {
  const listeners = new Map<string, Listener[]>()
  const sent: string[] = []
  const session = {
    send: async (method: string, params?: Record<string, unknown>) => {
      sent.push(method)
      if (method === refused) throw new Error(`${method} refused`)
      if (method !== 'DOM.describeNode') return {}
      const node = nodes.get(Number(params?.['backendNodeId']))
      if (node instanceof Error) throw node
      if (node === undefined) throw new Error('No node with given id found')
      return { node }
    },
    on: (event: string, l: Listener) => {
      listeners.set(event, [...(listeners.get(event) ?? []), l])
    },
  }
  const emit = (event: string, params: unknown) => {
    for (const l of listeners.get(event) ?? []) l(params)
  }
  const context = { newCDPSession: async () => session }
  return { context, sent, emit }
}

interface Cycle {
  readonly revealed: number
  readonly mutations: number
  readonly complete: boolean
}

/** Page double: each `evaluate` pops the next scripted cycle (an Error rejects; `navigate` swaps the URL first). */
function fakePage(script: Array<Cycle | Error | { navigate: string }>, onCycle?: () => void) {
  let url = `${APP}/page`
  const reveals: boolean[] = []
  const page = {
    url: () => url,
    waitForTimeout: async () => undefined,
    evaluate: async <T, A>(_fn: (arg: A) => T | Promise<T>, arg?: A): Promise<T> => {
      reveals.push(arg === true)
      onCycle?.()
      const next = script.shift() ?? { revealed: 0, mutations: 0, complete: true }
      if (next instanceof Error) throw next
      if ('navigate' in next) {
        url = next.navigate
        throw new Error('Execution context was destroyed')
      }
      return next as T
    },
  }
  return { page, reveals }
}

const budget = (visitTimeoutMs: number) => ({
  deadline: new AbortController().signal,
  visitStartedAt: Date.now(),
  visitTimeoutMs,
  dwellMs: 0,
})

function cspIssue(details: Record<string, unknown>) {
  return {
    issue: {
      code: 'ContentSecurityPolicyIssue',
      details: { contentSecurityPolicyIssueDetails: details },
    },
  }
}

const enforced = (violatingNodeId?: number) => ({
  isReportOnly: false,
  violatedDirective: 'script-src-elem',
  contentSecurityPolicyViolationType: 'kInlineViolation',
  ...(violatingNodeId !== undefined ? { violatingNodeId } : {}),
})

describe('structural hydration quiescence', () => {
  test('quiesces on the first zero-mutation cycle of a complete document with zero in-flight requests', async () => {
    const cdp = fakeCdp()
    const { page, reveals } = fakePage([
      { revealed: 2, mutations: 7, complete: false },
      { revealed: 0, mutations: 0, complete: false },
      { revealed: 0, mutations: 0, complete: true },
    ])
    const probe = await attachHydrationCspProbe(cdp.context, page, null, LISTENS_NOWHERE)
    const report = await awaitHydrationQuiesceAndCsp(page, probe, budget(30_000))
    assert.equal(report.quiescence.kind, 'quiesced')
    assert.ok(report.quiescence.kind === 'quiesced')
    assert.equal(report.quiescence.cycles, 3)
    assert.equal(report.quiescence.revealedDetails, 2)
    assert.deepEqual(reveals, [true, false, false], 'the structural reveal runs once per document')
    assert.deepEqual(report.csp, { kind: 'unarmed' })
    assert.ok(cdp.sent.includes('Network.enable'))
    assert.ok(!cdp.sent.includes('Audits.enable'), 'an unarmed visit never enables Audits')
  })

  test('an in-flight request holds quiescence until it settles; streams never hold it', async () => {
    const cdp = fakeCdp()
    let cycle = 0
    const { page } = fakePage([], () => {
      cycle += 1
      if (cycle === 1) {
        cdp.emit('Network.requestWillBeSent', { requestId: 'r1', type: 'Fetch' })
        cdp.emit('Network.requestWillBeSent', { requestId: 's1', type: 'EventSource' })
        const url =
          'https://firestore.googleapis.com/google.firestore.v1.Firestore/Listen/channel?SID=a&RID=rpc'
        const request = { method: 'GET', url }
        cdp.emit('Network.requestWillBeSent', { requestId: 's2', type: 'XHR', request })
      }
      if (cycle === 3) cdp.emit('Network.loadingFinished', { requestId: 'r1' })
    })
    const probe = await attachHydrationCspProbe(cdp.context, page, null, LISTENS_NOWHERE)
    const report = await awaitHydrationQuiesceAndCsp(page, probe, budget(30_000))
    assert.ok(report.quiescence.kind === 'quiesced')
    assert.equal(
      report.quiescence.cycles,
      3,
      'cycles 1-2 saw r1 in flight; the EventSource and the wait for Firestore never counted',
    )
  })

  test('a wait for Firestore holds it while the first answer to what the page asked is not there', async () => {
    const cdp = fakeCdp()
    let awaited = [{ target: 2 }]
    let cycle = 0
    const { page } = fakePage([], () => {
      cycle += 1
      if (cycle === 1) {
        const request = { method: 'GET', url: 'https://firestore.googleapis.com/a-wait' }
        cdp.emit('Network.requestWillBeSent', { requestId: 'w1', type: 'XHR', request })
      }
      // The same request stays open.
      if (cycle === 3) awaited = []
    })
    const onlyListens = () => awaited.length === 0
    const listening = { awaitedBy: () => awaited, awaited: () => awaited, onlyListens }
    const probe = await attachHydrationCspProbe(cdp.context, page, null, listening)
    const report = await awaitHydrationQuiesceAndCsp(page, probe, budget(30_000))
    assert.ok(report.quiescence.kind === 'quiesced')
    assert.equal(report.quiescence.cycles, 3)
  })

  test('a request that never settles exhausts the visit budget (no invented window)', async () => {
    const cdp = fakeCdp()
    const { page } = fakePage([], () =>
      cdp.emit('Network.requestWillBeSent', { requestId: 'long-poll', type: 'XHR' }),
    )
    const probe = await attachHydrationCspProbe(cdp.context, page, null, LISTENS_NOWHERE)
    // Visit budget = 1 s snapshot reserve + 40 ms of quiescence.
    const report = await awaitHydrationQuiesceAndCsp(page, probe, budget(1_040))
    assert.ok(report.quiescence.kind === 'budget_exhausted')
    assert.equal(report.quiescence.inflightRequests, 1)
    assert.ok(report.quiescence.cycles > 0)
  })

  test('the visit deadline ends quiescence', async () => {
    const cdp = fakeCdp()
    const deadline = new AbortController()
    const { page } = fakePage([], () => deadline.abort(new Error('caller gave up')))
    const probe = await attachHydrationCspProbe(cdp.context, page, null, LISTENS_NOWHERE)
    cdp.emit('Network.requestWillBeSent', { requestId: 'r', type: 'Document' })
    const report = await awaitHydrationQuiesceAndCsp(page, probe, {
      ...budget(30_000),
      deadline: deadline.signal,
    })
    assert.equal(report.quiescence.kind, 'budget_exhausted')
  })

  test('an unreadable cycle on the same document fails closed as unreadable', async () => {
    const { page } = fakePage([new Error('page closed')])
    const probe = await attachHydrationCspProbe(fakeCdp().context, page, null, LISTENS_NOWHERE)
    const report = await awaitHydrationQuiesceAndCsp(page, probe, budget(30_000))
    assert.deepEqual(
      {
        kind: report.quiescence.kind,
        reason: 'reason' in report.quiescence && report.quiescence.reason,
      },
      { kind: 'unreadable', reason: 'page closed' },
    )
  })

  test('a malformed cycle result is unreadable, never quiesced', async () => {
    const { page } = fakePage([{ revealed: 0, mutations: 0 } as unknown as Cycle])
    const probe = await attachHydrationCspProbe(fakeCdp().context, page, null, LISTENS_NOWHERE)
    const report = await awaitHydrationQuiesceAndCsp(page, probe, budget(30_000))
    assert.ok(report.quiescence.kind === 'unreadable')
    assert.equal(report.quiescence.reason, 'hydration_cycle_result_malformed')
  })

  test('a client-side navigation mid-cycle re-reveals and quiesces the new document', async () => {
    const { page, reveals } = fakePage([
      { revealed: 1, mutations: 4, complete: true },
      { navigate: `${APP}/next` },
      { revealed: 3, mutations: 0, complete: true },
    ])
    const probe = await attachHydrationCspProbe(fakeCdp().context, page, null, LISTENS_NOWHERE)
    const report = await awaitHydrationQuiesceAndCsp(page, probe, budget(30_000))
    assert.ok(report.quiescence.kind === 'quiesced')
    assert.equal(report.quiescence.revealedDetails, 4)
    assert.deepEqual(reveals, [true, false, true])
  })

  test('no CDP channel: DOM idle with the network unobserved, never quiesced; CSP unavailable', async () => {
    const { page } = fakePage([{ revealed: 0, mutations: 0, complete: true }])
    const probe = await attachHydrationCspProbe({}, page, NONCE, LISTENS_NOWHERE)
    const report = await awaitHydrationQuiesceAndCsp(page, probe, budget(30_000))
    assert.ok(report.quiescence.kind === 'dom_idle_network_unobserved')
    assert.equal(report.quiescence.reason, 'cdp_session_unavailable')
    assert.deepEqual(report.csp, { kind: 'unavailable', reason: 'cdp_session_unavailable' })
  })

  test('a refused Network.enable leaves the network unobserved', async () => {
    const { page } = fakePage([])
    const probe = await attachHydrationCspProbe(
      fakeCdp(new Map(), 'Network.enable').context,
      page,
      null,
      LISTENS_NOWHERE,
    )
    const report = await awaitHydrationQuiesceAndCsp(page, probe, budget(30_000))
    assert.ok(report.quiescence.kind === 'dom_idle_network_unobserved')
    assert.match(report.quiescence.reason, /Network\.enable refused/)
  })

  for (const [name, settles, expected] of [
    ['an XHR still in flight holds the page unsettled', false, 'budget_exhausted'],
    ['a page whose XHR finished quiesces', true, 'quiesced'],
  ] as const)
    test(`a refused Audits.enable keeps the request tracking: ${name}`, async () => {
      const cdp = fakeCdp(new Map(), 'Audits.enable')
      const { page } = fakePage([])
      const probe = await attachHydrationCspProbe(cdp.context, page, NONCE, LISTENS_NOWHERE)
      cdp.emit('Network.requestWillBeSent', { requestId: 'xhr', type: 'XHR' })
      if (settles) cdp.emit('Network.loadingFinished', { requestId: 'xhr' })
      const report = await awaitHydrationQuiesceAndCsp(page, probe, budget(1_040))
      assert.equal(report.quiescence.kind, expected)
      assert.deepEqual(report.csp, {
        kind: 'unavailable',
        reason: 'audits_enable_failed: Audits.enable refused',
      })
    })
})

describe('node-bound CDP CSP telemetry', () => {
  const nodes = new Map<number, unknown | Error>([
    // Payload node: the inline handler attribute carries the minted nonce.
    [1, { nodeName: 'IMG', attributes: ['src', 'x', 'onerror', `kovoAttest('${NONCE}')`] }],
    // Inline script whose own text carries the nonce.
    [
      2,
      {
        nodeName: 'SCRIPT',
        attributes: [],
        children: [{ nodeType: 3, nodeValue: `a('${NONCE}')` }],
      },
    ],
    // Ancestor of the payload: only a descendant ELEMENT carries the nonce, never bound.
    [
      3,
      {
        nodeName: 'DIV',
        attributes: ['class', 'x'],
        children: [{ nodeType: 1, attributes: ['title', NONCE] }],
      },
    ],
    // The app's own inline script: CSP blocked it, but it carries no nonce (0 FP).
    [4, { nodeName: 'SCRIPT', attributes: [], children: [{ nodeType: 3, nodeValue: 'boot()' }] }],
    // Attribute NAME equal to the nonce never binds (values only).
    [5, { nodeName: 'SPAN', attributes: [NONCE, 'v'] }],
    [6, new Error('Node is detached from document')],
  ])

  async function armedVisit(
    issues: unknown[],
  ): Promise<{ report: BrowserHydrationReport; sent: string[] }> {
    const cdp = fakeCdp(nodes)
    const { page } = fakePage([{ revealed: 0, mutations: 0, complete: true }])
    const probe = await attachHydrationCspProbe(cdp.context, page, NONCE, LISTENS_NOWHERE)
    for (const issue of issues) cdp.emit('Audits.issueAdded', issue)
    const report = await awaitHydrationQuiesceAndCsp(page, probe, budget(30_000))
    return { report, sent: cdp.sent }
  }

  test('only enforced issues resolving to the nonce node count as blocked', async () => {
    const { report, sent } = await armedVisit([
      cspIssue(enforced(1)),
      cspIssue(enforced(2)),
      cspIssue({ ...enforced(1), isReportOnly: true }),
      cspIssue(enforced(3)),
      cspIssue(enforced(4)),
      cspIssue(enforced(5)),
      cspIssue(enforced()),
      { issue: { code: 'MixedContentIssue', details: {} } },
    ])
    assert.ok(sent.includes('Audits.enable'))
    assert.deepEqual(report.csp, {
      kind: 'observed',
      issues: 7,
      nonceNodeBlocked: 2,
      unresolved: 0,
    })
  })

  test('clean twin: CSP blocks only nonce-free nodes, zero blocked', async () => {
    const { report } = await armedVisit([cspIssue(enforced(3)), cspIssue(enforced(4))])
    assert.deepEqual(report.csp, {
      kind: 'observed',
      issues: 2,
      nonceNodeBlocked: 0,
      unresolved: 0,
    })
  })

  test('an unreadable violating node is counted unresolved, never bound', async () => {
    const { report } = await armedVisit([cspIssue(enforced(6)), cspIssue(enforced(99))])
    assert.deepEqual(report.csp, {
      kind: 'observed',
      issues: 2,
      nonceNodeBlocked: 0,
      unresolved: 2,
    })
  })
})

describe('hydration telemetry counters', () => {
  test('quiesced + blocked + unresolved counters; nothing CSP-side when unarmed', () => {
    const counters: Array<[string, number | undefined]> = []
    const onCounter = (name: string, delta?: number) => void counters.push([name, delta])
    const quiesced = {
      kind: 'quiesced',
      cycles: 1,
      revealedDetails: 0,
      elapsedMs: 1,
    } as const
    emitHydrationTelemetry(
      {
        quiescence: quiesced,
        csp: { kind: 'observed', issues: 3, nonceNodeBlocked: 2, unresolved: 1 },
      },
      onCounter,
    )
    emitHydrationTelemetry(
      { quiescence: { kind: 'unreadable', reason: 'x', elapsedMs: 0 }, csp: { kind: 'unarmed' } },
      onCounter,
    )
    assert.deepEqual(counters, [
      ['coding_prove.browser.hydration_quiesced', undefined],
      ['coding_prove.browser.xss_csp_blocked', 2],
      ['coding_prove.browser.csp_node_unresolved', 1],
      ['coding_prove.browser.hydration_not_quiesced', undefined],
    ])
  })
})
