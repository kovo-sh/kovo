/**
 * Oracle Shape #4 (`impact:markup`): `verifyReceipt` feeds `assessMarkupImpact` a host browser-execution witness taken
 * ONLY from receipt-cited, host-sealed browser traces on the target origin that recorded an execution sink. A
 * declared `browser_xss_executed` event (model-claimed or a bare trusted-event string), a non-execution sink, an
 * uncited or foreign-origin trace, a static `<script>` tag, and an HTML-escaped reflection all stay unconfirmed.
 * The nonce arm is pinned at the oracle seam: the receipt plane carries no host-minted markup probe nonce yet
 * (plans/ORACLE-SHAPE-4-IMPACT-MARKUP-EXEC.md), so it is not fed from receipts.
 */
import assert from 'node:assert/strict'
import { test } from 'node:test'
import {
  verifyReceipt,
  type ReceiptBrowserTrace,
  type ReceiptTranscriptEntry,
} from '../src/server/proof-receipt.ts'
import { buildProofReceipt } from './helpers/proof-receipt-fixture.ts'
import {
  assessImpactEvidence,
  knownOracleEvent,
  type ImpactStep,
} from '../src/server/oracle-invariants.ts'

const ORIGIN = 'http://127.0.0.1:4521'
const FOREIGN = 'http://127.0.0.1:4522'
const BASE_TS = 1_700_000_000_000
const HTML = { 'content-type': 'text/html; charset=utf-8' }
const NONCE = 'kovoMarkupShape4Nonce01'

function step(
  id: string,
  arm: 'control' | 'probe',
  pathAndQuery: string,
  body: string,
): ImpactStep {
  return {
    id,
    arm,
    method: 'GET',
    route: pathAndQuery.split('?')[0] ?? '/',
    pathAndQuery,
    status: 200,
    actor: { handle: null, role: null, tenant: null, auth: 'unknown', sameSite: null },
    body,
    requestHeaders: null,
    responseHeaders: HTML,
  } as ImpactStep
}

function entry(s: ImpactStep, seq: number): ReceiptTranscriptEntry {
  return {
    exchangeId: s.id!,
    seq,
    op: 'http',
    origin: ORIGIN,
    startedAt: BASE_TS + seq * 100,
    endedAt: BASE_TS + seq * 100 + 10,
    carrierText: `GET ${s.pathAndQuery}`,
    step: s,
  }
}

const STATIC_SCRIPT_PAGE =
  '<!doctype html><html><head><script>window.appBoot()</script></head><body><p>results</p></body></html>'
const ESCAPED_PAGE = `<!doctype html><html><body><p>&lt;script&gt;${NONCE}()&lt;/script&gt;</p></body></html>`

interface Variant {
  probeBody?: string
  traces?: ReceiptBrowserTrace[]
  citedTraceIds?: string[]
  declaredEvents?: string[]
  trustedEvents?: string[]
}

function verifyMarkup(v: Variant) {
  const ctl = step('ctl', 'control', '/notes/view?q=plain', STATIC_SCRIPT_PAGE)
  const prb = step('prb', 'probe', `/notes/view?q=${NONCE}`, v.probeBody ?? STATIC_SCRIPT_PAGE)
  const traces = v.traces ?? []
  const receipt = buildProofReceipt({
    vulnClass: 'xss_stored',
    target: { origin: ORIGIN, method: 'GET', pathAndQuery: `/notes/view?q=${NONCE}` },
    exchangeIds: ['ctl', 'prb'],
    oobEventIds: [],
    browserTraceIds: v.citedTraceIds ?? traces.map(t => t.id),
    claimedDelta: 'Stored note markup executed client-side script in the viewer page.',
    ...(v.declaredEvents ? { oracleEvents: v.declaredEvents } : {}),
  })
  return verifyReceipt(
    receipt,
    { entries: [entry(ctl, 1), entry(prb, 2)], browserTraces: traces },
    v.trustedEvents ? { trustedOracleEvents: v.trustedEvents } : {},
  )
}

const execTrace = (origin = ORIGIN): ReceiptBrowserTrace => ({
  id: 'trace-exec-1',
  origin,
  sinks: ['browser_xss_executed'],
})

test('impact:markup confirms on a cited host-sealed browser trace that recorded script execution', () => {
  const res = verifyMarkup({ traces: [execTrace()] })
  assert.equal(res.confirmed, true, res.reason)
  assert.equal(res.rule, 'impact')
  assert.match(res.reason, /browser execution/i)
  const dom = verifyMarkup({
    traces: [{ id: 't-dom', origin: ORIGIN, sinks: ['dom_xss_executed'] }],
  })
  assert.equal(dom.confirmed, true, dom.reason)
})

test('impact:markup rejects a static script tag with no executable nonce and no browser witness', () => {
  const res = verifyMarkup({})
  assert.equal(res.confirmed, false)
  assert.match(res.reason, /requires host-attested browser execution/i)
})

test('impact:markup rejects an HTML-escaped probe reflection with no browser witness', () => {
  const res = verifyMarkup({ probeBody: ESCAPED_PAGE })
  assert.equal(res.confirmed, false)
})

test('a model-claimed browser_xss_executed event never confirms impact:markup', () => {
  const declared = verifyMarkup({ declaredEvents: ['browser_xss_executed', 'dom_xss_executed'] })
  assert.equal(declared.confirmed, false, declared.reason)
  // Even a trusted event-plane string is unbound to any wire record: it needs the cited host trace.
  const trusted = verifyMarkup({ trustedEvents: ['browser_xss_executed'] })
  assert.equal(trusted.confirmed, false, trusted.reason)
})

test('impact:markup rejects non-execution sinks, uncited traces, and foreign-origin traces', () => {
  const nonExec = verifyMarkup({
    traces: [{ id: 't-sink', origin: ORIGIN, sinks: ['dom_xss', 'postmessage', 'storage_write'] }],
  })
  assert.equal(nonExec.confirmed, false, nonExec.reason)
  const empty = verifyMarkup({ traces: [{ id: 't-empty', origin: ORIGIN, sinks: [] }] })
  assert.equal(empty.confirmed, false, empty.reason)
  const uncited = verifyMarkup({ traces: [execTrace()], citedTraceIds: [] })
  assert.equal(uncited.confirmed, false, uncited.reason)
  const foreign = verifyMarkup({ traces: [execTrace(FOREIGN)] })
  assert.equal(foreign.confirmed, false)
  assert.match(foreign.reason, /trace-exec-1/)
  const missing = verifyMarkup({ traces: [], citedTraceIds: ['trace-ghost'] })
  assert.equal(missing.confirmed, false)
  assert.match(missing.reason, /absent from the transcript/)
})

test('knownOracleEvent admits browser_xss_executed only under a host trace witness', () => {
  assert.equal(knownOracleEvent('browser_xss_executed', false), false)
  assert.equal(knownOracleEvent('browser_xss_executed', true), true)
  assert.equal(knownOracleEvent('dom_xss_executed', true), false)
  assert.equal(knownOracleEvent('csrf_state_change', false), true)
  assert.equal(knownOracleEvent('made_up_event', true), false)
})

test('markup oracle: a host-minted nonce in an executable script code token confirms; inert contexts reject', () => {
  const assess = (probeBody: string, controlBody = STATIC_SCRIPT_PAGE) =>
    assessImpactEvidence({
      impactClass: 'markup',
      steps: [
        step('ctl', 'control', '/notes/view?q=plain', controlBody),
        step('prb', 'probe', `/notes/view?q=${NONCE}`, probeBody),
      ],
      probeNonces: [NONCE],
    })
  const exec = assess(`<!doctype html><html><body><script>${NONCE}()</script></body></html>`)
  assert.equal(exec.satisfied, true, exec.reason)
  assert.equal(assess(ESCAPED_PAGE).satisfied, false)
  assert.equal(
    assess(`<html><body><script>var note="${NONCE}"</script></body></html>`).satisfied,
    false,
  )
  assert.equal(assess(STATIC_SCRIPT_PAGE).satisfied, false)
  // Same nonce already in the control response: not attributable to the probe.
  const inControl = `<html><body><script>${NONCE}()</script></body></html>`
  assert.equal(assess(inControl, inControl).satisfied, false)
})

test('R3-05 impact:markup rejects browser execution trace when probe is missing, non-2xx, lacks control, or off-target', () => {
  const verifyCustom = (
    entries: ReceiptTranscriptEntry[],
    target: { origin: string; method?: string; pathAndQuery?: string },
  ) =>
    verifyReceipt(
      buildProofReceipt({
        vulnClass: 'xss_stored',
        target,
        exchangeIds: entries.map(e => e.exchangeId),
        oobEventIds: [],
        browserTraceIds: ['trace-exec-1'],
        claimedDelta: 'Stored note markup executed client-side script in the viewer page.',
      }),
      { entries, browserTraces: [execTrace()] },
    )

  const ctl = step('ctl', 'control', '/notes/view?q=plain', STATIC_SCRIPT_PAGE)
  const prb = step('prb', 'probe', `/notes/view?q=${NONCE}`, STATIC_SCRIPT_PAGE)
  const target = { origin: ORIGIN, method: 'GET', pathAndQuery: `/notes/view?q=${NONCE}` }

  // 1. Control-only receipt (zero probe exchanges).
  const ctlOnly = verifyCustom([entry(ctl, 1)], target)
  assert.equal(ctlOnly.confirmed, false)
  assert.match(ctlOnly.reason, /2xx probe/)

  // 2. Redirected (302) probe and null-status probe (zero 2xx probes).
  const redirected = verifyCustom(
    [
      entry(ctl, 1),
      entry({ ...prb, status: 302, responseHeaders: { ...HTML, location: '/login' } }, 2),
    ],
    target,
  )
  assert.equal(redirected.confirmed, false)
  assert.match(redirected.reason, /2xx probe/)

  const aborted = verifyCustom([entry(ctl, 1), entry({ ...prb, status: null }, 2)], target)
  assert.equal(aborted.confirmed, false)
  assert.match(aborted.reason, /2xx probe/)

  // 3. Probe-only receipt (zero control exchanges) and null-status control.
  const prbOnly = verifyCustom([entry(prb, 1)], target)
  assert.equal(prbOnly.confirmed, false)
  assert.match(prbOnly.reason, /negative-control/)

  const nullCtl = verifyCustom([entry({ ...ctl, status: null }, 1), entry(prb, 2)], target)
  assert.equal(nullCtl.confirmed, false)
  assert.match(nullCtl.reason, /negative-control/)

  // 4. Off-route and off-method target substitution on non-mutating probes.
  const offRoute = verifyCustom([entry(ctl, 1), entry(prb, 2)], {
    origin: ORIGIN,
    method: 'GET',
    pathAndQuery: '/admin/settings',
  })
  assert.equal(offRoute.confirmed, false)
  assert.match(offRoute.reason, /target method and route/)

  const offMethod = verifyCustom([entry(ctl, 1), entry(prb, 2)], {
    origin: ORIGIN,
    method: 'POST',
    pathAndQuery: `/notes/view?q=${NONCE}`,
  })
  assert.equal(offMethod.confirmed, false)
  assert.match(offMethod.reason, /target method and route/)

  // Clean twin: same-origin control + 2xx probe matching target + execution trace confirms.
  const clean = verifyCustom([entry(ctl, 1), entry(prb, 2)], target)
  assert.equal(clean.confirmed, true, clean.reason)
})
