/**
 * @kernel
 * Proof check (P1 candidate, `browserSinkGate` / `adaptBrowserExec`): the sink nonce the Playwright witness fires with
 * (`sinkCustody.mint.nonce`) must be the nonce the sealed probe write carried. Stored execution, two worlds on ONE real
 * sealed projection (cross-tenant typed delta, owner observer frame, silent clean twin):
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
  adaptBrowserExec,
  type BrowserExecEvidence,
  type CausalAdapterEvaluation,
} from '../src/server/kernel/causal/adapters/non-authz-causal-adapter.ts'
import type { HostDeltaMint } from '../src/server/kernel/causal/delta-witness.ts'
import type { CodecPath } from '../src/server/kernel/causal/entity-binding.ts'
import type { CausalEffect, CausalProofSpec } from '../src/server/kernel/causal/evaluator.ts'
import { sealLiveEvidenceView } from '../src/server/kernel/evidence-view/seal.ts'
import { buildEvidenceFactGraph } from '../src/server/kernel/fact-graph/builder.ts'
import type { RawFactExchangeInput } from '../src/server/kernel/fact-graph/types.ts'
import { projectFactEvidence } from '../src/server/kernel/support/typed-outcome.ts'
import { browserSinkCustody, SINK_NONCE } from './helpers/browser-sink-custody.ts'

const ORIGIN = 'https://app.example.test'
const NOTE = '/api/notes/n-1'
const ALPHABET = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789_-'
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
    patchNote('peer', 403, written),
    patchNote('attacker', 200, written), // probe write
    getNote(written), // owner readback
    frameLoad(), // owner frame that executed
    { ...patchNote('peer', 200, written), pathAndQuery: '/api/notes/peer-own-1' },
  ].map((r, i) => ({ origin: ORIGIN, ...r, exchangeId: `ex-${i + 1}`, seq: i + 1 }))
  const facts = buildEvidenceFactGraph({ exchanges }).exchanges
  const p = projectFactEvidence(facts, sealLiveEvidenceView)
  assert.ok(p)
  const arms = facts.map(f => {
    const a = p.arm(f)
    assert.ok(a)
    return a
  })
  const mints: readonly HostDeltaMint[] = [
    { kind: 'string', mintId: 'm-1', alphabet: ALPHABET, length: written.length, value: written },
  ]
  const ENTITY: CodecPath = [{ kind: 'key', key: 'id' }]
  const effect: Extract<CausalEffect, { kind: 'typed_state_delta' }> = {
    kind: 'typed_state_delta',
    entityOrigin: { kind: 'served_create' },
    create: arms[0]!,
    entityPath: ENTITY,
    fieldPath: [{ kind: 'key', key: 'code' }],
    hostMints: mints,
    rounds: [{ mintId: 'm-1', baseline: arms[1]!, write: arms[4]!, readback: arms[5]! }],
    otherWrites: [],
  }
  const spec: CausalProofSpec<'cross_tenant'> = {
    claim: { dimension: 'cross_tenant', probe: arms[4]! },
    control: { kind: 'peer_denied', ctrl: arms[3]!, tenancy: 'cross_tenant' },
    entitlement: {
      kind: 'victim_tenancy',
      victim: arms[0]!,
      tenancy: 'cross_tenant',
      canaryCustody: { kind: 'owner_canary_veto' },
    },
    effect,
    premises: [],
  }
  const e: BrowserExecEvidence<'cross_tenant'> = {
    family: 'browser_exec',
    boundary: { claim: spec.claim, control: spec.control, entitlement: spec.entitlement },
    sink: effect,
    frame: { kind: 'app_origin_frame', frameLoad: arms[6]! },
    nonce: {
      kind: 'settled_prior',
      executedMintId: 'm-1', // id-only match against round.mintId
      runtimeOrigin: ORIGIN,
      cleanTwin: { kind: 'silent', frameLoad: 'ex-3' },
    },
    // Default-tier SINK_NONCE (24 chars, 22 distinct): `mintedByHost` is not consulted.
    sinkCustody: browserSinkCustody(ORIGIN, '/notes/n-1', { frameLoad: 'ex-7', twinLoad: 'ex-3' }),
    premises: [],
  }
  return { p, e, probeBody: facts[4]!.requestBody ?? '' }
}

describe('browser_exec: the witnessed sink nonce must be the one the sealed probe write carried', () => {
  test('clean-twin positive: the probe write stores the sink nonce itself -> confirms', () => {
    const { p, e, probeBody } = world(SINK_NONCE)
    assert.ok(probeBody.includes(SINK_NONCE))
    const r = adaptBrowserExec(e, p)
    assert.ok(r.ok, JSON.stringify(r))
  })

  test('unbound sink nonce: the probe write never carried it -> must not confirm', () => {
    const { p, e, probeBody } = world(OTHER_MINT)
    assert.notEqual(OTHER_MINT, SINK_NONCE)
    assert.ok(!probeBody.includes(SINK_NONCE), 'precondition: the probe write lacks the sink nonce')
    assert.equal(e.sinkCustody.probe.witnesses[0]?.nonce, SINK_NONCE)
    const r = adaptBrowserExec(e, p)
    assert.equal(
      r.ok,
      false,
      `confirmed on a sink nonce the probe write never carried: ${JSON.stringify(r)}`,
    )
    // c60-79499b0bb3: the evaluator discharges the inert delta; the sink gate's write binding is what vetoes.
    assert.ok(!r.ok && 'reason' in r.unsat)
    assert.deepEqual(
      [r.rejectCode, r.unsat.reason],
      ['causal_effect_unwitnessed', 'stored_write_lacks_sink_nonce'],
    )
  })
})

describe('browser_exec: the Playwright twin / probe navigations are the visits of the cited sealed loads', () => {
  type Custody = BrowserExecEvidence<'cross_tenant'>['sinkCustody']
  const verdictOf = (r: CausalAdapterEvaluation) =>
    r.ok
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
    // The silent twin navigation loaded the executing frame (`ex-7`), not the cited clean-twin arm (`ex-3`).
    fp_twin_load_is_frame: { written: SINK_NONCE, custody: c => twinLoad(c, 'ex-7') },
    fp_twin_load_unsealed: { written: SINK_NONCE, custody: c => twinLoad(c, 'ex-99') },
    fp_probe_load_is_twin: {
      written: SINK_NONCE,
      custody: c => ({ ...c, probe: { ...c.probe, frameLoad: 'ex-3' } }),
    },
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
      readonly route: string
      readonly expected: { readonly confirmed: boolean; readonly reason?: string }
    }[]
  }

  test('corpus: a rejecting FP naming both adapter modules, one bound TP, every route wired', () => {
    assert.equal(corpus.side, 'fp')
    assert.equal(corpus.expected.confirmed, false)
    for (const f of ['browser-exec-parity.ts', 'non-authz-causal-adapter.ts'])
      assert.ok(corpus.covers.files.includes(`src/server/kernel/causal/adapters/${f}`), f)
    const pins = corpus.sealedControlPins
    assert.equal(new Set(pins.map(p => p.id)).size, pins.length)
    assert.deepEqual(
      pins.filter(p => p.side === 'tp').map(p => p.route),
      ['tp_bound'],
    )
    assert.deepEqual(new Set(pins.map(p => p.route)), new Set(Object.keys(ROUTES)))
    for (const p of pins) assert.equal(p.expected.confirmed, p.side === 'tp', p.id)
  })

  test('the bound world cites the clean twin `ex-3` and the executing frame `ex-7`', () => {
    const { e } = world(SINK_NONCE)
    assert.ok(e.nonce.kind === 'settled_prior' && e.nonce.cleanTwin.kind === 'silent')
    assert.equal(e.nonce.cleanTwin.frameLoad, 'ex-3')
    assert.ok(e.frame.kind === 'app_origin_frame')
    assert.equal(e.frame.frameLoad.fact.exchangeId, 'ex-7')
    assert.deepEqual(
      [e.sinkCustody.probe.frameLoad, e.sinkCustody.twin.frameLoad],
      ['ex-7', 'ex-3'],
    )
  })

  for (const pin of corpus.sealedControlPins) {
    test(`corpus ${pin.side.toUpperCase()} ${pin.id}`, () => {
      const route = ROUTES[pin.route]
      assert.ok(route, `${pin.id}: unrouted ${pin.route}`)
      const { p, e } = world(route.written)
      const r = adaptBrowserExec({ ...e, sinkCustody: route.custody(e.sinkCustody) }, p)
      assert.deepEqual(verdictOf(r), pin.expected, JSON.stringify(r))
    })
  }
})
