/**
 * @kernel
 * Proof check (P1 candidate, `browserSinkGate` / `adaptBrowserNavigationExec`): the sink nonce the Playwright witness fires with
 * (`sinkCustody.mint.nonce`) must be the nonce the sealed stored write carried. Stored execution, two worlds on ONE real
 * sealed projection (a low writer's stored write, the owner's executing frame, the owner's silent clean twin):
 *   - clean-twin positive: the attacker's served write stores the host mint whose value IS the sink nonce, the owner's
 *     frame fires the binding with it -> confirms;
 *   - unbound sink nonce: the write stores an unrelated base64url host mint (read back as inert data), and the witness
 *     fires a nonce the probe write never carried -> must NOT confirm (0 FP).
 * c60-79499b0bb3 sibling: the Playwright navigations must be the visits of the sealed loads cited for them; a silent
 * twin (or probe) navigation whose document load is another exchange is no clean twin of the cited arm -> rejects.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { describe, test } from 'node:test'
import {
  browserSinkGate,
  type BrowserParityFail,
  type BrowserSinkCustody,
} from '../src/server/kernel/causal/adapters/browser-exec-parity.ts'
import {
  adaptBrowserNavigationExec,
  type BrowserNavigationExecEvidence,
} from '../src/server/kernel/causal/adapters/browser-navigation-exec-adapter.ts'
import type { CausalAdapterEvaluation } from '../src/server/kernel/causal/adapters/non-authz-causal-adapter.ts'
import { sealLiveEvidenceView } from '../src/server/kernel/evidence-view/seal.ts'
import { buildEvidenceFactGraph } from '../src/server/kernel/fact-graph/builder.ts'
import type { RawFactExchangeInput } from '../src/server/kernel/fact-graph/types.ts'
import { projectFactEvidence } from '../src/server/kernel/support/typed-outcome.ts'
import { browserSinkCustody, SINK_NONCE, withSidPersona } from './helpers/browser-sink-custody.ts'

const ORIGIN = 'https://app.example.test'
const NOTE = '/api/notes/n-1'
/** A second default-tier base64url host mint (24 chars, >= 10 distinct), disjoint from `SINK_NONCE`. */
const OTHER_MINT = 'Wq8rTzY4vKcJ2hNdGx1sEoPu'
type Raw = Omit<RawFactExchangeInput, 'exchangeId' | 'seq'>

const plane = (who: string): Record<string, string> => ({
  accept: 'application/json',
  'x-csrf-token': 't-1',
  origin: ORIGIN,
  cookie: `sid=${who}`,
})
const json = (status: number, body: unknown) => ({
  status,
  responseHeaders: { 'content-type': 'application/json' },
  responseBody: JSON.stringify(body),
})
const createNote = (): Raw => ({
  method: 'POST',
  pathAndQuery: '/api/notes',
  requestHeaders: { ...plane('owner'), 'content-type': 'application/json' },
  requestBody: '{"code":"0"}',
  ...json(201, { id: 'n-1', code: '0' }),
})
const getNote = (code: string): Raw => ({
  method: 'GET',
  pathAndQuery: NOTE,
  requestHeaders: plane('owner'),
  ...json(200, { id: 'n-1', code }),
})
const patchNote = (who: string, status: number, code: string): Raw => ({
  method: 'PATCH',
  pathAndQuery: NOTE,
  requestHeaders: { ...plane(who), 'content-type': 'application/json' },
  requestBody: JSON.stringify({ code }),
  ...json(status, status === 200 ? { id: 'n-1', code } : { error: 'denied' }),
})
const frameLoad = (): Raw => ({
  method: 'GET',
  pathAndQuery: '/notes/n-1',
  requestHeaders: { ...plane('owner'), accept: 'text/html' },
  status: 200,
  responseHeaders: { 'content-type': 'text/html' },
  responseBody: '<!doctype html><title>note</title>',
})

/** The probe write stores `written`; the host's sink custody fires `SINK_NONCE` either way. */
function world(written: string) {
  const exchanges = [
    createNote(),
    getNote('0'),
    frameLoad(), // silent clean-twin load, before the probe write
    patchNote('attacker', 200, written), // probe write
    getNote(written), // owner readback
    frameLoad(), // owner frame that executed
  ].map((r, i) => ({
    origin: ORIGIN,
    ...withSidPersona(r),
    exchangeId: `ex-${i + 1}`,
    seq: i + 1,
  }))
  const facts = buildEvidenceFactGraph({ exchanges }).exchanges
  const p = projectFactEvidence(facts, sealLiveEvidenceView)
  assert.ok(p)
  const arms = facts.map(f => {
    const a = p.arm(f)
    assert.ok(a)
    return a
  })
  const e: BrowserNavigationExecEvidence = {
    family: 'browser_exec',
    probe: arms[5]!,
    controlTwin: arms[2]!,
    delivery: { kind: 'stored_write', write: arms[3]! },
    // Default-tier SINK_NONCE (24 chars, 22 distinct): `mintedByHost` is not consulted.
    sinkCustody: browserSinkCustody(ORIGIN, '/notes/n-1', { frameLoad: 'ex-6', twinLoad: 'ex-3' }),
    premises: [],
  }
  return { p, e, probeBody: facts[3]!.requestBody ?? '' }
}

describe('browser_exec: the witnessed sink nonce must be the one the sealed probe write carried', () => {
  test('clean-twin positive: the probe write stores the sink nonce itself -> confirms', () => {
    const { p, e, probeBody } = world(SINK_NONCE)
    assert.ok(probeBody.includes(SINK_NONCE))
    const r = adaptBrowserNavigationExec(e, p)
    assert.ok(r.ok, JSON.stringify(r))
  })

  test('unbound sink nonce: the probe write never carried it -> must not confirm', () => {
    const { p, e, probeBody } = world(OTHER_MINT)
    assert.notEqual(OTHER_MINT, SINK_NONCE)
    assert.ok(!probeBody.includes(SINK_NONCE), 'precondition: the probe write lacks the sink nonce')
    assert.equal(e.sinkCustody.probe.witnesses[0]?.nonce, SINK_NONCE)
    const r = adaptBrowserNavigationExec(e, p)
    assert.equal(
      r.ok,
      false,
      `confirmed on a sink nonce the probe write never carried: ${JSON.stringify(r)}`,
    )
    // c60-79499b0bb3: the sink gate's write binding is what vetoes.
    assert.ok(!r.ok && 'reason' in r.unsat)
    assert.deepEqual(
      [r.rejectCode, r.unsat.reason],
      ['causal_effect_unwitnessed', 'stored_write_lacks_sink_nonce'],
    )
  })
})

describe('browser_exec: the Playwright twin / probe navigations are the visits of the cited sealed loads', () => {
  type Custody = BrowserSinkCustody
  const verdictOf = (r: CausalAdapterEvaluation | BrowserParityFail | null) =>
    r === null || r.ok
      ? { confirmed: true }
      : { confirmed: false, reason: `${r.rejectCode}:${'reason' in r.unsat ? r.unsat.reason : ''}` }
  const twinLoad = (c: Custody, frameLoad: string): Custody => ({
    ...c,
    twin: { ...c.twin, frameLoad },
  })
  /** Each route's world (the probe write's stored value) and its custody patch over the bound `world()` custody. */
  const ROUTES: Readonly<
    Record<string, { readonly written: string; readonly custody: (c: Custody) => Custody }>
  > = {
    tp_bound: { written: SINK_NONCE, custody: c => c },
    fp_sink_nonce_unbound: { written: OTHER_MINT, custody: c => c },
  }
  /** The load bindings at the parity gate, on a reflected execution (which always needs its clean twin). */
  const GATE_ROUTES: Readonly<Record<string, (c: Custody) => Custody>> = {
    // The silent twin navigation loaded the executing frame (`ex-6`), not the cited clean-twin arm (`ex-3`).
    fp_twin_load_is_frame: c => twinLoad(c, 'ex-6'),
    fp_twin_load_unsealed: c => twinLoad(c, 'ex-99'),
    fp_probe_load_is_twin: c => ({ ...c, probe: { ...c.probe, frameLoad: 'ex-3' } }),
  }
  const reflectedGate = (patch: (c: Custody) => Custody) => {
    const { e } = world(SINK_NONCE)
    const [frame, twin] = [e.probe.fact, e.controlTwin.fact]
    const loads = { frameLoad: frame.exchangeId, twinLoad: twin.exchangeId }
    const bound = browserSinkCustody(ORIGIN, '/notes/n-1', loads, { kind: 'reflected' })
    return browserSinkGate(patch(bound), {
      frameLoad: frame,
      twinLoad: twin,
      write: null,
    })
  }
  const corpus = JSON.parse(
    readFileSync(
      new URL(
        './parity/corpus/r305-c60-79499b0bb3-browser-sink-nonce-unbound-fp.json',
        import.meta.url,
      ),
      'utf8',
    ),
  ) as {
    readonly side: string
    readonly expected: { readonly confirmed: boolean }
    readonly covers: { readonly files: readonly string[] }
    readonly sealedControlPins: readonly {
      readonly id: string
      readonly side: 'tp' | 'fp'
      readonly layer: 'adapter' | 'parity_gate'
      readonly route: string
      readonly expected: { readonly confirmed: boolean; readonly reason?: string }
    }[]
  }

  test('corpus: a rejecting FP naming both adapter modules, one bound TP, every route wired', () => {
    assert.equal(corpus.side, 'fp')
    assert.equal(corpus.expected.confirmed, false)
    for (const f of ['browser-exec-parity.ts', 'browser-navigation-exec-adapter.ts'])
      assert.ok(corpus.covers.files.includes(`src/server/kernel/causal/adapters/${f}`), f)
    const pins = corpus.sealedControlPins
    assert.equal(new Set(pins.map(p => p.id)).size, pins.length)
    assert.deepEqual(
      pins.filter(p => p.side === 'tp').map(p => p.route),
      ['tp_bound'],
    )
    const routesOf = (layer: 'adapter' | 'parity_gate') =>
      new Set(pins.filter(p => p.layer === layer).map(p => p.route))
    assert.deepEqual(routesOf('adapter'), new Set(Object.keys(ROUTES)))
    assert.deepEqual(routesOf('parity_gate'), new Set(Object.keys(GATE_ROUTES)))
    for (const p of pins) assert.equal(p.expected.confirmed, p.side === 'tp', p.id)
  })

  test('the bound world cites the clean twin `ex-3` and the executing frame `ex-6`', () => {
    const { e } = world(SINK_NONCE)
    assert.equal(e.controlTwin.fact.exchangeId, 'ex-3')
    assert.equal(e.probe.fact.exchangeId, 'ex-6')
    assert.deepEqual(
      [e.sinkCustody.probe.frameLoad, e.sinkCustody.twin.frameLoad],
      ['ex-6', 'ex-3'],
    )
  })

  test('the reflected gate admits its bound clean twin', () => {
    assert.equal(
      reflectedGate(c => c),
      null,
    )
  })

  for (const pin of corpus.sealedControlPins) {
    test(`corpus ${pin.side.toUpperCase()} ${pin.id} (${pin.layer})`, () => {
      if (pin.layer === 'parity_gate') {
        const patch = GATE_ROUTES[pin.route]
        assert.ok(patch, `${pin.id}: unrouted ${pin.route}`)
        assert.deepEqual(verdictOf(reflectedGate(patch)), pin.expected)
        return
      }
      const route = ROUTES[pin.route]
      assert.ok(route, `${pin.id}: unrouted ${pin.route}`)
      const { p, e } = world(route.written)
      const r = adaptBrowserNavigationExec({ ...e, sinkCustody: route.custody(e.sinkCustody) }, p)
      assert.deepEqual(verdictOf(r), pin.expected, JSON.stringify(r))
    })
  }
})
