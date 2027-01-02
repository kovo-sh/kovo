/**
 * @kernel
 * P2-2B-Pre-3k2: `xss_reflected` / `xss_dom` confirm through the causal microkernel. A `browser_exec` request tagged
 * `delivery: 'direct_navigation'` settles (`settleCausalProofRequest` and the `kernel.evaluateCausalProof` facade) as the
 * self-controlled `browser_sink` leaf over the probe navigation's sealed document load and its silent clean twin. Each FP
 * is a one-fact twin of a confirming TP on the same sealed ledger: the Playwright witness model (`c56-h2` nonce tier /
 * channel, binding installed + invoked, `gen10-w1` / `peel4` executing contexts) and the sealed wire (the reflected
 * payload rode the probe load, never the twin's) each only veto.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { describe, test } from 'node:test'
import type {
  BrowserNavigation,
  BrowserSinkCustody,
} from '../src/server/kernel/causal/adapters/browser-exec-parity.ts'
import { settleCausalProofRequest } from '../src/server/kernel/causal/adapters/causal-request-sealer.ts'
import type { RawFactExchangeInput } from '../src/server/kernel/fact-graph/types.ts'
import {
  createKernel,
  type CausalProofFacadeResult,
  type CausalProofRequest,
  type CausalRejectCode,
} from '../src/server/kernel/index.ts'
import { evaluateSnapshot } from '../src/server/verify/diagnostics/counterfactual-diff.ts'
import {
  causalKisVerdictOf,
  isKisCausalCapsule,
} from '../src/server/verify/replay/kis-causal-capsule.ts'
import {
  captureCausalProofSnapshot,
  sanitizeKernelInputSnapshot,
} from '../src/server/verify/replay/kernel-input-snapshot.ts'
import { browserSinkCustody, SINK_NONCE } from './helpers/browser-sink-custody.ts'
import { MESSAGE_CORPUS, MESSAGE_PINS } from './helpers/browser-message-pins.ts'
import { messageRequest } from './helpers/browser-message-custody.ts'
import { parseKernelInputSnapshot } from './helpers/kis-inline-read.ts'

const kernel = createKernel()
const ORIGIN = 'https://app.example.test'
const HTML = { 'content-type': 'text/html; charset=utf-8' }
/** 16-char base64url, 16 distinct (compact tier: only a host-minted one fires, on the short channel). */
const COMPACT_NONCE = 'c56H2cmpctN0ncQx'

type Raw = Omit<RawFactExchangeInput, 'exchangeId' | 'seq' | 'origin'>
const page = (pathAndQuery: string, status = 200): Raw => ({
  method: 'GET',
  pathAndQuery,
  requestHeaders: { accept: 'text/html' },
  status,
  responseHeaders: HTML,
  responseBody: '<!doctype html><html><body><main>results</main></body></html>',
})
const ledgerOf = (rows: readonly (readonly [string, Raw])[]): readonly RawFactExchangeInput[] =>
  rows.map(([exchangeId, raw], i) => ({ origin: ORIGIN, ...raw, exchangeId, seq: i + 1 }))

type Execution = 'reflected' | 'dom'
interface Opts {
  /** The probe / twin navigations' sealed document loads (honest: the probe load carries the nonce when reflected). */
  readonly probeLoad?: Raw
  readonly twinLoad?: Raw
  readonly custody?: (c: BrowserSinkCustody) => BrowserSinkCustody
  readonly controlTwin?: string
}
/** The confirming request: the twin navigation (control-first) and the probe navigation of `/search`. */
function direct(execution: Execution, o: Opts = {}): CausalProofRequest {
  const probeLoad =
    o.probeLoad ?? page(execution === 'reflected' ? `/search?q=${SINK_NONCE}` : '/search')
  const ledger = ledgerOf([
    ['twin-load', o.twinLoad ?? page('/search?q=benign')],
    ['probe-load', probeLoad],
  ])
  const loads = { frameLoad: 'probe-load', twinLoad: 'twin-load' }
  const custody = browserSinkCustody(ORIGIN, '/search', loads, { kind: execution })
  return {
    family: 'browser_exec',
    delivery: 'direct_navigation',
    ledger,
    probe: 'probe-load',
    controlTwin: o.controlTwin ?? 'twin-load',
    sinkCustody: (o.custody ?? (c => c))(custody),
    premises: [],
  }
}
const probeNav =
  (f: (n: BrowserNavigation) => BrowserNavigation) =>
  (c: BrowserSinkCustody): BrowserSinkCustody => ({ ...c, probe: f(c.probe) })
const contexts = (frameUrl: string, runtimeOrigin: string) =>
  probeNav(n => ({
    ...n,
    executingContexts: { tuples: [{ frameUrl, runtimeOrigin }], omitted: 0 },
  }))

type Settled = CausalProofFacadeResult | ReturnType<typeof settleCausalProofRequest>
function rejected(r: Settled, code: CausalRejectCode, reason: string): void {
  assert.equal(r.ok, false, `expected a reject, got ${JSON.stringify(r)}`)
  if (r.ok) return
  assert.equal(r.rejectCode, code, JSON.stringify(r.unsat))
  const u = r.unsat as { readonly reason?: string; readonly code?: string }
  assert.equal(u.reason ?? u.code, reason, JSON.stringify(u))
}

describe('browser_exec direct_navigation: reflected / DOM TPs through the causal microkernel', () => {
  for (const execution of ['reflected', 'dom'] as const)
    test(`TP xss_${execution}: settleCausalProofRequest discharges the browser_sink leaf`, () => {
      const req = direct(execution)
      const r = settleCausalProofRequest(req)
      assert.ok(r.ok, JSON.stringify(r))
      assert.equal(r.family, 'browser_exec')
      assert.deepEqual(r.evidence, {
        effect: 'browser_sink',
        entropyBits: SINK_NONCE.length * 6,
        premises: [],
      })
      const facade = kernel.evaluateCausalProof(req)
      assert.ok(facade.ok, JSON.stringify(facade))
      assert.equal(facade.verdict.reason, 'causal_proof_confirmed')
      // KIS capture -> sanitize -> JSON -> parse -> replay through the unchanged kernel (the nonce stays verbatim).
      const snap = sanitizeKernelInputSnapshot(
        captureCausalProofSnapshot(req, facade, { opId: 'op-1' }),
      )
      const parsed = parseKernelInputSnapshot(JSON.stringify(snap))
      assert.ok(parsed, 'the persisted capsule passes its structural gate')
      const replay = evaluateSnapshot(parsed)
      assert.ok(replay)
      const v = causalKisVerdictOf(facade)
      assert.deepEqual(
        { confirmed: replay.confirmed, reasonCode: replay.reasonCode, reason: replay.reason },
        v,
      )
    })

  test('TP xss_reflected: a form-submitted navigation carries the nonce in its sealed raw body', () => {
    const form = {
      ...page('/search'),
      method: 'POST',
      requestHeaders: { accept: 'text/html', 'content-type': 'application/x-www-form-urlencoded' },
      requestBody: `q=${SINK_NONCE}`,
    }
    assert.ok(
      kernel.evaluateCausalProof(
        direct('reflected', { probeLoad: form, twinLoad: { ...form, requestBody: 'q=benign' } }),
      ).ok,
    )
  })

  test('TP a compact host-minted nonce fires on the short channel only', () => {
    const compact = (c: BrowserSinkCustody): BrowserSinkCustody => ({
      ...c,
      mint: { nonce: COMPACT_NONCE, mintedByHost: true },
      probe: {
        ...c.probe,
        witnesses: c.probe.witnesses.map(w => ({
          ...w,
          nonce: COMPACT_NONCE,
          context: 'isolated_short_binding',
        })),
      },
    })
    const ok = direct('reflected', {
      custody: compact,
      probeLoad: page(`/search?q=${COMPACT_NONCE}`),
    })
    assert.ok(kernel.evaluateCausalProof(ok).ok)
    const unminted = direct('reflected', {
      custody: c => ({ ...compact(c), mint: { nonce: COMPACT_NONCE, mintedByHost: false } }),
      probeLoad: page(`/search?q=${COMPACT_NONCE}`),
    })
    rejected(
      kernel.evaluateCausalProof(unminted),
      'causal_effect_unwitnessed',
      'compact_nonce_not_host_minted',
    )
  })
})

/** One-fact FP twins of the TPs: each must reject with its typed reason (strict 0.0% FP). */
const FP_PINS: readonly {
  readonly id: string
  readonly execution: Execution
  readonly opts: Opts
  readonly code: CausalRejectCode
  readonly reason: string
}[] = [
  {
    id: 'sandboxed about:srcdoc frame runs opaque',
    execution: 'reflected',
    opts: { custody: contexts('about:srcdoc', 'null') },
    code: 'causal_effect_unwitnessed',
    reason: 'executing_context_origin_mismatch',
  },
  {
    id: 'cross-origin child frame executed',
    execution: 'dom',
    opts: { custody: contexts('https://cdn.example.test/search', 'https://cdn.example.test') },
    code: 'causal_effect_unwitnessed',
    reason: 'executing_context_origin_mismatch',
  },
  {
    id: 'off-page same-origin frame executed',
    execution: 'dom',
    opts: { custody: contexts(`${ORIGIN}/widgets/embed`, ORIGIN) },
    code: 'causal_effect_unwitnessed',
    reason: 'executing_frame_off_page',
  },
  {
    id: 'executing-context tuple dropped by a ceiling',
    execution: 'reflected',
    opts: {
      custody: probeNav(n => ({
        ...n,
        executingContexts: { ...n.executingContexts, omitted: 1 },
      })),
    },
    code: 'causal_effect_unwitnessed',
    reason: 'executing_context_unattested',
  },
  {
    id: 'raw reflection without a binding invocation',
    execution: 'reflected',
    opts: { custody: probeNav(n => ({ ...n, bindingInvoked: false, witnesses: [] })) },
    code: 'causal_effect_unwitnessed',
    reason: 'binding_not_invoked',
  },
  {
    id: 'binding never installed on the probe',
    execution: 'dom',
    opts: { custody: probeNav(n => ({ ...n, bindingInstalled: false })) },
    code: 'causal_effect_unwitnessed',
    reason: 'probe_binding_absent',
  },
  {
    id: 'witness carries another nonce',
    execution: 'reflected',
    opts: {
      custody: probeNav(n => ({
        ...n,
        witnesses: n.witnesses.map(w => ({ ...w, nonce: 'otherSinkN0nce_Qp4Ws8Lk2Zx' })),
      })),
    },
    code: 'causal_effect_unwitnessed',
    reason: 'witness_nonce_mismatch',
  },
  {
    id: 'witness from a sibling origin',
    execution: 'dom',
    opts: {
      custody: probeNav(n => ({
        ...n,
        witnesses: n.witnesses.map(w => ({ ...w, origin: 'https://admin.example.test' })),
      })),
    },
    code: 'causal_effect_unwitnessed',
    reason: 'witness_origin_mismatch',
  },
  {
    id: 'witness on the console channel',
    execution: 'reflected',
    opts: {
      custody: probeNav(n => ({
        ...n,
        witnesses: n.witnesses.map(w => ({ ...w, context: 'console' })),
      })),
    },
    code: 'causal_effect_unwitnessed',
    reason: 'witness_not_isolated_binding',
  },
  {
    id: 'clean twin fired (a static page script calls the sink)',
    execution: 'dom',
    opts: {
      custody: c => ({
        ...c,
        twin: { ...c.twin, bindingInvoked: true, witnesses: c.probe.witnesses },
      }),
    },
    code: 'causal_boundary_uncontrolled',
    reason: 'clean_twin_fired',
  },
  {
    id: 'clean twin without the binding',
    execution: 'reflected',
    opts: { custody: c => ({ ...c, twin: { ...c.twin, bindingInstalled: false } }) },
    code: 'causal_boundary_uncontrolled',
    reason: 'clean_twin_binding_absent',
  },
  {
    id: 'reflected flag without the payload on the sealed probe load',
    execution: 'reflected',
    opts: { probeLoad: page('/search?q=benign-probe') },
    code: 'causal_effect_unwitnessed',
    reason: 'reflected_load_lacks_payload',
  },
  {
    id: 'reflected payload rode only a request header (no plane another origin can force)',
    execution: 'reflected',
    opts: {
      probeLoad: { ...page('/search?q=benign-probe'), requestHeaders: { 'x-search': SINK_NONCE } },
    },
    code: 'causal_effect_unwitnessed',
    reason: 'reflected_load_lacks_payload',
  },
  {
    id: 'reflected navigation the host never saw carry the payload',
    execution: 'reflected',
    opts: { custody: probeNav(n => ({ ...n, carriesNonce: false })) },
    code: 'causal_effect_unwitnessed',
    reason: 'reflected_navigation_lacks_payload',
  },
  {
    id: 'clean twin load carries the payload on the sealed wire',
    execution: 'dom',
    opts: { twinLoad: page(`/search?q=${SINK_NONCE}`) },
    code: 'causal_boundary_uncontrolled',
    reason: 'clean_twin_load_carries_payload',
  },
  {
    id: 'clean twin rendered another page',
    execution: 'reflected',
    opts: { twinLoad: { ...page('/about'), method: 'POST' } },
    code: 'causal_boundary_uncontrolled',
    reason: 'clean_twin_not_same_page',
  },
  {
    id: 'clean twin never served',
    execution: 'dom',
    opts: { twinLoad: page('/search?q=benign', 500) },
    code: 'causal_boundary_uncontrolled',
    reason: 'clean_twin_unserved',
  },
  {
    id: 'clean twin is the probe load',
    execution: 'reflected',
    opts: { controlTwin: 'probe-load' },
    code: 'causal_spec_malformed',
    reason: 'control_span_unbound',
  },
  {
    id: 'a stored execution never rides a direct navigation (writer boundary unproven)',
    execution: 'dom',
    opts: { custody: c => ({ ...c, execution: { kind: 'stored', writer: 'low' } }) },
    code: 'causal_spec_malformed',
    reason: 'execution_write_mismatch',
  },
]

describe('browser_exec direct_navigation: rejecting FP pins (one-fact twins of the TPs)', () => {
  for (const pin of FP_PINS)
    test(`FP ${pin.id}`, () => {
      rejected(kernel.evaluateCausalProof(direct(pin.execution, pin.opts)), pin.code, pin.reason)
    })

  test('FP an untagged delivery fails closed (never defaulted to a stored write)', () => {
    const { delivery: _, ...untagged } = direct('reflected') as Extract<
      CausalProofRequest,
      { readonly delivery: 'direct_navigation' }
    >
    const r = settleCausalProofRequest(untagged as unknown as CausalProofRequest)
    rejected(r, 'causal_spec_malformed', 'delivery_untagged')
  })

  test('FP the retired bounded `stored_write` delivery of an old capsule is refused', () => {
    const retired = { ...direct('reflected'), delivery: 'stored_write' }
    const r = settleCausalProofRequest(retired as unknown as CausalProofRequest)
    rejected(r, 'causal_spec_malformed', 'delivery_untagged')
    assert.equal(isKisCausalCapsule(direct('reflected')), true)
    assert.equal(isKisCausalCapsule(retired), false)
  })

  test('FP a probe or twin id outside the sealed ledger is uncited', () => {
    const req = direct('dom') as Extract<
      CausalProofRequest,
      { readonly delivery: 'direct_navigation' }
    >
    rejected(
      kernel.evaluateCausalProof({ ...req, controlTwin: 'ex-99' }),
      'causal_spec_malformed',
      'arm_uncited',
    )
    rejected(
      kernel.evaluateCausalProof({ ...req, probe: 'ex-99' }),
      'causal_spec_malformed',
      'arm_uncited',
    )
  })
})

describe('browser_exec cross_origin_message (DJ-CBR-1a): Mode-2 postMessage delivery', () => {
  const twinInvoked = (c: BrowserSinkCustody): BrowserSinkCustody => ({
    ...c,
    twin: { ...c.twin, bindingInvoked: true },
  })

  test('TP the frame executed the nonce a trusted cross-site message delivered (KIS replay bit-identical)', () => {
    const req = messageRequest()
    const facade = kernel.evaluateCausalProof(req)
    assert.ok(facade.ok, JSON.stringify(facade))
    assert.equal(facade.verdict.reason, 'causal_proof_confirmed')
    const snap = sanitizeKernelInputSnapshot(
      captureCausalProofSnapshot(req, facade, { opId: 'op-m' }),
    )
    const parsed = parseKernelInputSnapshot(JSON.stringify(snap))
    assert.ok(parsed, 'the persisted message capsule passes its structural gate')
    const replay = evaluateSnapshot(parsed)
    assert.ok(replay)
    const v = causalKisVerdictOf(facade)
    assert.deepEqual(
      { confirmed: replay.confirmed, reasonCode: replay.reasonCode, reason: replay.reason },
      v,
    )
  })

  test('TP the replay twin ran the inert payload (a rejected binding call, never the nonce)', () => {
    assert.ok(kernel.evaluateCausalProof(messageRequest({ custody: twinInvoked })).ok)
  })

  test('FP pins: each rejecting twin (M1-M6 + order / control / plane) of the message TP', () => {
    const corpus = JSON.parse(
      readFileSync(new URL(`./parity/corpus/${MESSAGE_CORPUS}.json`, import.meta.url), 'utf8'),
    ) as { readonly causalSealerPins: readonly { readonly id: string }[] }
    assert.deepEqual(
      corpus.causalSealerPins.map(p => p.id),
      MESSAGE_PINS.map(p => p.id),
      'the persisted corpus pins are exactly the in-code pins',
    )
    for (const pin of MESSAGE_PINS) {
      const r = kernel.evaluateCausalProof(pin.request)
      if (pin.expected.confirmed) assert.ok(r.ok, `${pin.id}: ${JSON.stringify(r)}`)
      else rejected(r, pin.expected.rejectCode, pin.expected.reason)
    }
  })

  test('FP a message execution never rides a stored-write delivery (execution_delivery_mismatch)', () => {
    const req = messageRequest() as Extract<
      CausalProofRequest,
      { readonly delivery: 'direct_navigation' }
    >
    const stored = {
      ...req,
      delivery: 'authorized_stored_write',
      write: 'embedder',
    } as unknown as CausalProofRequest
    rejected(
      kernel.evaluateCausalProof(stored),
      'causal_spec_malformed',
      'execution_delivery_mismatch',
    )
  })

  test('FP a reflected / DOM custody never borrows the message twin admission (twin invoked)', () => {
    rejected(
      kernel.evaluateCausalProof(
        direct('dom', { custody: c => ({ ...c, twin: { ...c.twin, bindingInvoked: true } }) }),
      ),
      'causal_boundary_uncontrolled',
      'clean_twin_fired',
    )
  })
})
