/**
 * P2-2A6 (`C95-W2` adapter parity seal, `P0-12` / `RT-P1-02`): the four legacy-oracle vetoes the causal adapters must
 * hold before the legacy oracles retire. Each seal has a positive parity case (the same evidence confirms through the
 * adapter) and rejecting clean-twin pins (one missing host fact each, never a confirm):
 *  - `oob_callback`: a direct-trigger callback needs sealed K4 broker boundary custody; a caller-supplied tier verdict
 *    or blind custody never counts (`oob_external_blind_webhook_only`; P2-2B-Pre-5k2: the kernel derives the tier);
 *  - `blind_exec`: an operand outside the control literal's slot, a differently framed control and bare calculator
 *    grammar veto; a repeated header name fails fact-graph integrity at the facade (the one authoritative seal);
 *  - `browser_exec`: an opaque / foreign runtime origin, a fired / missing / late clean twin, and a privileged writer;
 *    P2-2B-Pre-3k: the legacy Playwright witness model (`browser-exec-parity.ts`), routed from
 *    `tests/parity/corpus/r305-p2-2bpre3k-browser-exec-parity-fp.json`;
 *  - `temporal_revocation`: a `403` effect, a refused fresh login, and a sibling session of G0's persona as revoker;
 *  - `jwt_oauth_bypass`: a served JWS, unobserved custody, an unbound / served / non-garbage invalid control, and a
 *    repeated header name (facade graph integrity).
 */
import assert from 'node:assert/strict'
import { createHash } from 'node:crypto'
import { readFileSync } from 'node:fs'
import { describe, test } from 'node:test'
import type {
  HostWireAuthCustody,
  WireBindingHmac,
  WireCredentialAtom,
} from '../src/server/core/ports/kernel-host-ports.ts'
import {
  adaptJwtOauthBypass,
  adaptTemporalRevocation,
  type JwtOauthBypassEvidence,
  type TemporalRevocationEvidence,
} from '../src/server/kernel/causal/adapters/auth-lifecycle-causal-adapter.ts'
import {
  browserSinkGate,
  type BrowserParityFail,
} from '../src/server/kernel/causal/adapters/browser-exec-parity.ts'
import {
  adaptBlindExec,
  adaptBrowserExec,
  type BlindExecEvidence,
  type BrowserExecEvidence,
  requestCarries,
  type CausalAdapterEvaluation,
} from '../src/server/kernel/causal/adapters/non-authz-causal-adapter.ts'
import type { HostDeltaMint } from '../src/server/kernel/causal/delta-witness.ts'
import {
  bareArithmetic,
  evaluateOobCallbackEffect,
  type BlindExecEffectInput,
  type OobCallbackEffectInput,
} from '../src/server/kernel/causal/effects/oob-blind-exec-effect.ts'
import type { CodecPath } from '../src/server/kernel/causal/entity-binding.ts'
import {
  evaluateCausalProof,
  type CausalEffect,
  type CausalProofSpec,
  type CausalRejectCode,
} from '../src/server/kernel/causal/evaluator.ts'
import { sealLiveEvidenceView } from '../src/server/kernel/evidence-view/seal.ts'
import { buildEvidenceFactGraph } from '../src/server/kernel/fact-graph/builder.ts'
import type { RawFactExchangeInput } from '../src/server/kernel/fact-graph/types.ts'
import { createKernel, type CausalProofRequest } from '../src/server/kernel/index.ts'
import {
  projectFactEvidence,
  type CustodyArm,
  type FactEvidenceProjection,
} from '../src/server/kernel/support/typed-outcome.ts'
import { browserSinkCustody, SINK_NONCE } from './helpers/browser-sink-custody.ts'

const ORIGIN = 'https://app.example.test'
const JSON_HDR = { 'content-type': 'application/json' }
type Raw = Omit<RawFactExchangeInput, 'exchangeId' | 'seq'>

const plane = (who: string | null, extra: Record<string, string> = {}): Record<string, string> => ({
  accept: 'application/json',
  'x-csrf-token': 't-1',
  origin: ORIGIN,
  ...(who === null ? {} : { cookie: `sid=${who}` }),
  ...extra,
})
const jsonRes = (status: number, body: unknown) => ({
  status,
  responseHeaders: JSON_HDR,
  responseBody: JSON.stringify(body),
})

/**
 * Broker wire-auth custody: every cookie pair and an `authorization` header is one HMAC atom; the `sid` cookie binds
 * the vault persona `personaOf(sid)` (`sid` itself unless remapped: a sibling session of one persona).
 */
function brokerCustody(r: Raw, personaOf: (sid: string) => string): Raw {
  const h = r.requestHeaders ?? {}
  const hmac = (v: string) => `hmac-${v}` as WireBindingHmac
  const cookies = (h['cookie'] ?? '')
    .split(';')
    .map(c => c.trim())
    .filter(c => c !== '')
    .map(c => [c.slice(0, c.indexOf('=')), c.slice(c.indexOf('=') + 1)] as const)
  const atoms: WireCredentialAtom[] = cookies.map(([name, v]) => ({
    carrier: 'cookie',
    name,
    valueHmac: hmac(v),
  }))
  if (h['authorization'] !== undefined)
    atoms.push({ carrier: 'header', name: 'authorization', valueHmac: hmac(h['authorization']) })
  const sid = cookies.find(([name]) => name === 'sid')?.[1]
  const custody: HostWireAuthCustody = {
    wireCredentialAtoms: atoms,
    setCookieTransitions: [],
    livenessAblatedAtomHmac: null,
    hostPersonaBinding:
      sid === undefined
        ? { kind: 'unbound' }
        : { kind: 'persona', personaHandle: personaOf(sid), atomHmacs: [hmac(sid)] },
  }
  return { ...r, wireAuthCustody: { kind: 'projected', custody } }
}

interface Sealed {
  readonly p: FactEvidenceProjection
  readonly arms: readonly CustodyArm[]
  readonly ids: readonly string[]
}
function seal(raws: readonly Raw[], personaOf?: (sid: string) => string): Sealed {
  const exchanges = raws.map((r, i) => ({
    origin: ORIGIN,
    ...(personaOf === undefined ? r : brokerCustody(r, personaOf)),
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
  return { p, arms, ids: facts.map(f => f.exchangeId) }
}

function rejected(r: CausalAdapterEvaluation, code: CausalRejectCode, reason: string): void {
  assert.equal(r.ok, false, `expected a reject, got ${JSON.stringify(r)}`)
  assert.ok(!r.ok)
  assert.equal(r.confirmed, false)
  assert.equal(r.rejectCode, code, JSON.stringify(r.unsat))
  const u = r.unsat
  const why =
    'kind' in u && (u.kind === 'adapter' || u.kind === 'primitive') ? u.reason : String(u.code)
  assert.equal(why, reason, JSON.stringify(u))
}
/** One stamp pair as both the causal host order and the host-ms window (P2-2B-Pre-5k3 seals them apart). */
const stamped = (raw: Raw, sentOrder: number, doneOrder: number): Raw => ({
  ...raw,
  ...{ sentOrder, doneOrder },
  ...{ startedAtMs: sentOrder, endedAtMs: doneOrder },
})
const span = (exchangeId: string, startedAtMs: number, endedAtMs: number) => ({
  exchangeId,
  startedAtMs,
  endedAtMs,
})
const minted = (value: string) => ({ kind: 'host_minted', value, entropyBits: 128 }) as const

/**
 * Legacy `repeatsHeaderName` parity at the facade: `req` settles confirmed, and the same request with a case-folded
 * duplicate header on its probe row fails graph integrity before any adapter runs (`ledger_unsealed`).
 */
function repeatedHeaderUnsealed(req: CausalProofRequest, probe: string): void {
  const kernel = createKernel()
  assert.equal(
    kernel.evaluateCausalProof(req).ok,
    true,
    JSON.stringify(kernel.evaluateCausalProof(req)),
  )
  const ledger = req.ledger.map(row =>
    row.exchangeId === probe
      ? { ...row, requestHeaders: { ...row.requestHeaders, 'x-mode': 'a', 'X-Mode': 'b' } }
      : row,
  )
  const r = kernel.evaluateCausalProof({ ...req, ledger })
  assert.ok(!r.ok)
  assert.equal(r.rejectCode, 'causal_spec_malformed')
  assert.ok('reason' in r.unsat && r.unsat.reason === 'ledger_unsealed', JSON.stringify(r.unsat))
}
/** The exact ledger rows `seal` builds (id-addressed requests cite them). */
const ledgerOf = (raws: readonly Raw[], personaOf?: (sid: string) => string) =>
  raws.map((r, i) => ({
    origin: ORIGIN,
    ...(personaOf === undefined ? r : brokerCustody(r, personaOf)),
    exchangeId: `ex-${i + 1}`,
    seq: i + 1,
  }))

// ---- 1. oob_callback: a direct trigger needs sealed broker boundary custody (the kernel derives the tier) ----

describe('P2-2A6 oob_callback: OobBoundaryTier on direct triggers', () => {
  const BROKER: OobCallbackEffectInput['boundary'] = {
    kind: 'broker_custody',
    runId: 'run-oob-tier',
    spentTokens: [],
    readback: { kind: 'none' },
    sentinelReceipts: [],
    directInternal: { kind: 'none' },
  }
  const PROBE = 'probeCanaryAlpha7Q2mX9vL4kT8wN3z'
  const CONTROL = 'controlCanaryBeta5R1nY6pJ2hD7sK0'
  const direct = (boundary: OobCallbackEffectInput['boundary']): OobCallbackEffectInput => ({
    canary: minted(PROBE),
    arms: { kind: 'direct_trigger', trigger: span('px-trigger', 200, 210) },
    control: {
      kind: 'observed',
      canary: minted(CONTROL),
      arms: { kind: 'direct_trigger', trigger: span('cx-trigger', 100, 110) },
    },
    addressClass: 'unattested',
    externalBase: 'attested_private',
    listener: {
      hits: [{ token: PROBE, protocol: 'https', peer: 'external', receivedAtMs: 205 }],
      watchUntilMs: 400,
    },
    boundary,
  })

  test('TP: the listener leaf admits sealed broker custody (the module stage derives its tier)', () => {
    const r = evaluateOobCallbackEffect(direct(BROKER))
    assert.ok(r.ok, JSON.stringify(r))
  })

  test('FP clean twin: blind external custody, any caller-supplied tier verdict, or none at all', () => {
    const veto = (boundary: unknown) => {
      const r = evaluateOobCallbackEffect(direct(boundary as OobCallbackEffectInput['boundary']))
      assert.ok(!r.ok)
      assert.equal(r.rejectCode, 'causal_effect_unwitnessed')
      assert.equal(r.unsat.reason, 'oob_external_blind_webhook_only')
    }
    veto({ kind: 'external_blind' })
    for (const tier of [
      'response_secret_readback',
      'internal_service_boundary',
      'by_design_webhook',
    ])
      veto({ kind: 'tier_attested', tier, probeExchangeId: 'px-trigger' })
    veto(undefined)
  })
})

// ---- 2. blind_exec: slot custody, control parity, repeated headers, calculator grammar ----

describe('P2-2A6 blind_exec: legacy sentinel slot / grammar vetoes on adaptBlindExec', () => {
  const EVALUATED = 'e3b0c44298fc1c149afbf4c8996fb924'
  const [A, B] = ['opA5f1d2c9', 'opB77a9e04']
  const LITERAL = 'literalControlCanary9Zq4Wm2Xc8Vb'
  const render = (
    body: unknown,
    path = '/api/render',
    extra: Record<string, string> = {},
  ): Raw => ({
    method: 'POST',
    pathAndQuery: path,
    requestHeaders: { ...plane('attacker', extra), 'content-type': 'application/json' },
    requestBody: JSON.stringify(body),
    ...jsonRes(200, { ok: true }),
  })
  const planesOf = (arm: CustodyArm): readonly string[] => [
    arm.fact.pathAndQuery,
    ...Object.values(arm.fact.requestHeaders),
    ...(arm.fact.requestBody === null ? [] : [arm.fact.requestBody]),
  ]
  const blind = (probeRaw: Raw, controlRaw: Raw = render({ template: LITERAL })) => {
    const raws = [stamped(controlRaw, 100, 110), stamped(probeRaw, 200, 210)]
    const s = seal(raws)
    const exec: BlindExecEffectInput = {
      channel: { kind: 'oob_listener' },
      challenge: { kind: 'host_minted', fragments: [A, B], evaluated: EVALUATED, entropyBits: 128 },
      probe: {
        exchange: span(s.ids[1]!, 200, 210),
        request: { kind: 'whole', planes: planesOf(s.arms[1]!) },
      },
      control: {
        kind: 'observed',
        literal: minted(LITERAL),
        exchange: span(s.ids[0]!, 100, 110),
        request: { kind: 'whole', planes: planesOf(s.arms[0]!) },
      },
      observations: [{ kind: 'whole', value: `GET /${EVALUATED}`, peer: 'external', atMs: 205 }],
      observedUntilMs: 400,
    }
    const e: BlindExecEvidence = {
      family: 'blind_exec',
      probe: s.arms[1]!,
      literalControl: s.arms[0]!,
      exec,
      premises: [],
    }
    const request: CausalProofRequest = {
      family: 'blind_exec',
      ledger: ledgerOf(raws),
      premises: [],
      probe: s.ids[1]!,
      literalControl: s.ids[0]!,
      exec,
    }
    return { e, r: adaptBlindExec(e, s.p), p: s.p, request }
  }

  test('TP: template syntax around both fragments fills the literal slot; equals the evaluator discharge', () => {
    for (const template of [`{{slot(${A},${B})}}`, `\${${A}+${B}}`, `<%= ${A}.${B} %>`]) {
      const { e, r, p } = blind(render({ template }))
      assert.ok(r.ok, `${template}: ${JSON.stringify(r)}`)
      const spec = {
        boundary: 'effect_controlled',
        probe: e.probe,
        effect: { kind: 'blind_exec', input: e.exec },
        premises: [],
      } as const
      assert.deepEqual(r, evaluateCausalProof(spec, p))
    }
  })

  test('FP bare arithmetic: calculator / formula grammar a by-design formula field evaluates', () => {
    for (const template of [`${A}*${B}`, `SUM(${A},${B})`, `slot(${A},${B})`, `${A} < ${B}`]) {
      const { r } = blind(render({ template }))
      rejected(r, 'causal_boundary_uncontrolled', 'bare_arithmetic')
    }
  })

  test('FP operand outside the expression: a fragment rides the target or a second plane', () => {
    const query = blind(render({ template: `{{${A}}}` }, `/api/render?b=${B}`))
    rejected(query.r, 'causal_boundary_uncontrolled', 'operand_outside_expr')
    const header = blind(render({ template: `{{${A}}}` }, '/api/render', { 'x-operand': B }))
    rejected(header.r, 'causal_boundary_uncontrolled', 'operand_outside_expr')
  })

  test('FP control parity: a control framed differently on a non-expression plane', () => {
    const other = render({ template: LITERAL }, '/api/render', { 'x-mode': 'dry-run' })
    const { r } = blind(render({ template: `{{slot(${A},${B})}}` }), other)
    rejected(r, 'causal_boundary_uncontrolled', 'operand_outside_expr')
  })

  test('FP repeated header name: a case-folded duplicate on the probe fails graph integrity', () => {
    const { request } = blind(render({ template: `{{slot(${A},${B})}}` }))
    repeatedHeaderUnsealed(request, 'ex-2')
  })

  test('bareArithmetic ports the legacy charset, array constants and infix comparisons', () => {
    const bare = (x: string) => bareArithmetic(x, [A, B])
    assert.equal(bare(`(${A}^2)%${B}`), true)
    assert.equal(bare(`{1;2}+${A}*${B}`), true)
    assert.equal(bare(`IF(${A}>=${B},"x",'y')`), true)
    assert.equal(bare(`x=1&f=${A}*${B}`), true)
    // Every decode depth counts: a raw percent-encoded view is itself bare grammar (`%`, digits, letters, `*`).
    assert.equal(bare(`%7B%7B${A}*${B}%7D%7D`), true)
    assert.equal(bare(`{{${A}*${B}}}`), false)
    assert.equal(bare(`#{${A}*${B}}`), false)
    assert.equal(bare(`<%= ${A}*${B} %>`), false)
    assert.equal(bare(`\${${A}*${B}}`), false)
  })
})

// ---- 3. browser_exec: runtime origin, silent clean twin, privileged writer ----

describe('P2-2A6 browser_exec: runtimeOrigin, cleanTwin and privileged-writer vetoes', () => {
  // c60-79499b0bb3: the probe write stores the host sink nonces themselves (one base64url host mint: the default-tier
  // `SINK_NONCE` then the compact route's `COMPACT`), so each route's witnessed nonce is one the sealed write carried.
  const COMPACT = 'c56CmpctN0nc'
  const MINT = `${SINK_NONCE}${COMPACT}`
  const B64URL = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789_-'
  const MINTS: readonly HostDeltaMint[] = [
    { kind: 'string', mintId: 'm-1', alphabet: B64URL, length: MINT.length, value: MINT },
  ]
  const ENTITY: CodecPath = [{ kind: 'key', key: 'id' }]
  const FIELD: CodecPath = [{ kind: 'key', key: 'code' }]
  const NOTE = '/api/notes/n-1'
  const getNote = (who: string, code: string): Raw => ({
    method: 'GET',
    pathAndQuery: NOTE,
    requestHeaders: plane(who),
    ...jsonRes(200, { id: 'n-1', code }),
  })
  const patchNote = (who: string, status: number): Raw => ({
    method: 'PATCH',
    pathAndQuery: NOTE,
    requestHeaders: { ...plane(who), 'content-type': 'application/json' },
    requestBody: JSON.stringify({ code: MINT }),
    ...jsonRes(status, status === 200 ? { id: 'n-1', code: MINT } : { error: 'denied' }),
  })
  const frameLoad = (who: string): Raw => ({
    method: 'GET',
    pathAndQuery: '/notes/n-1',
    requestHeaders: { ...plane(who), accept: 'text/html' },
    status: 200,
    responseHeaders: { 'content-type': 'text/html' },
    responseBody: '<!doctype html><title>note</title>',
  })
  type Nonce = Extract<BrowserExecEvidence<'cross_tenant'>['nonce'], { kind: 'settled_prior' }>
  /** Owner create, baseline, `early` (the twin's slot), peer denied, attacker write, readback, frame, `late`. */
  const browser = (o: {
    early?: Raw[]
    late?: Raw[]
    tenancy?: 'cross_tenant' | 'same_tenant'
  }) => {
    const early = o.early ?? [frameLoad('owner')]
    const k = early.length
    const s = seal([
      {
        method: 'POST',
        pathAndQuery: '/api/notes',
        requestHeaders: { ...plane('owner'), 'content-type': 'application/json' },
        requestBody: '{"code":"0"}',
        ...jsonRes(201, { id: 'n-1', code: '0' }),
      },
      getNote('owner', '0'),
      ...early,
      patchNote('peer', 403),
      patchNote('attacker', 200),
      getNote('owner', MINT),
      frameLoad('owner'),
      ...(o.late ?? []),
      { ...patchNote('peer', 200), pathAndQuery: '/api/notes/peer-own-1' },
    ])
    const sink: Extract<CausalEffect, { kind: 'typed_state_delta' }> = {
      kind: 'typed_state_delta',
      entityOrigin: { kind: 'served_create' },
      create: s.arms[0]!,
      entityPath: ENTITY,
      fieldPath: FIELD,
      hostMints: MINTS,
      rounds: [
        { mintId: 'm-1', baseline: s.arms[1]!, write: s.arms[3 + k]!, readback: s.arms[4 + k]! },
      ],
      otherWrites: [],
    }
    const spec: CausalProofSpec<'cross_tenant'> = {
      claim: { dimension: 'cross_tenant', probe: s.arms[3 + k]! },
      control: { kind: 'peer_denied', ctrl: s.arms[2 + k]!, tenancy: 'cross_tenant' },
      entitlement: {
        kind: 'victim_tenancy',
        victim: s.arms[0]!,
        tenancy: o.tenancy ?? 'cross_tenant',
        canaryCustody: { kind: 'owner_canary_veto' },
      },
      effect: sink,
      premises: [],
    }
    const nonce: Nonce = {
      kind: 'settled_prior',
      executedMintId: 'm-1',
      runtimeOrigin: ORIGIN,
      cleanTwin: { kind: 'silent', frameLoad: k === 0 ? 'ex-none' : s.ids[2]! },
    }
    const e: BrowserExecEvidence<'cross_tenant'> = {
      family: 'browser_exec',
      boundary: { claim: spec.claim, control: spec.control, entitlement: spec.entitlement },
      sink,
      frame: { kind: 'app_origin_frame', frameLoad: s.arms[5 + k]! },
      nonce,
      sinkCustody: browserSinkCustody(ORIGIN, '/notes/n-1', {
        frameLoad: s.ids[5 + k]!,
        twinLoad: nonce.cleanTwin.kind === 'silent' ? nonce.cleanTwin.frameLoad : 'ex-none',
      }),
      premises: [],
    }
    return { s, spec, e, nonce }
  }

  test('TP: app-origin runtime, silent clean twin before the write, outranked writer', () => {
    const { s, spec, e } = browser({})
    const r = adaptBrowserExec(e, s.p)
    assert.ok(r.ok, JSON.stringify(r))
    assert.deepEqual(r, evaluateCausalProof(spec, s.p))
  })

  test('FP runtime origin: an opaque (`"null"`) or foreign executing context', () => {
    const { s, e, nonce } = browser({})
    const run = (runtimeOrigin: string) =>
      adaptBrowserExec({ ...e, nonce: { ...nonce, runtimeOrigin } }, s.p)
    rejected(run('null'), 'causal_effect_unwitnessed', 'runtime_origin_opaque')
    rejected(
      run('https://cdn.example.test'),
      'causal_effect_unwitnessed',
      'runtime_origin_mismatch',
    )
  })

  test('FP clean twin: fired, missing, unsealed, or loaded after the probe write', () => {
    const { s, e, nonce } = browser({})
    const run = (cleanTwin: Nonce['cleanTwin']) =>
      adaptBrowserExec({ ...e, nonce: { ...nonce, cleanTwin } }, s.p)
    rejected(run({ kind: 'fired' }), 'causal_boundary_uncontrolled', 'clean_twin_fired')
    rejected(run({ kind: 'missing' }), 'causal_boundary_uncontrolled', 'clean_twin_missing')
    rejected(
      run({ kind: 'silent', frameLoad: 'ex-99' }),
      'causal_spec_malformed',
      'clean_twin_unsealed',
    )
    const late = browser({ early: [], late: [frameLoad('owner')] })
    const twin = { kind: 'silent', frameLoad: late.s.ids[6]! } as const
    rejected(
      adaptBrowserExec({ ...late.e, nonce: { ...late.nonce, cleanTwin: twin } }, late.s.p),
      'causal_boundary_uncontrolled',
      'clean_twin_after_sink_write',
    )
  })

  test("FP clean twin: another principal's page load is no twin of the observer's frame", () => {
    const { s, e } = browser({ early: [frameLoad('peer')] })
    rejected(adaptBrowserExec(e, s.p), 'causal_boundary_uncontrolled', 'clean_twin_not_same_page')
  })

  test('FP privileged writer: host custody puts the writer inside the owner tenant', () => {
    const { s, e } = browser({ tenancy: 'same_tenant' })
    rejected(
      adaptBrowserExec(e, s.p),
      'causal_boundary_uncontrolled',
      'xss_stored_privileged_writer',
    )
  })

  // ---- P2-2B-Pre-3k: the legacy Playwright witness model (`browser-exec-parity.ts`), corpus-routed ----

  type Custody = BrowserExecEvidence<'cross_tenant'>['sinkCustody']
  type Nav = Custody['probe']
  const withProbe = (c: Custody, patch: (n: Nav) => Partial<Nav>): Custody => ({
    ...c,
    probe: { ...c.probe, ...patch(c.probe) },
  })
  const witness = (c: Custody, patch: Partial<Nav['witnesses'][number]>): Custody =>
    withProbe(c, n => ({ witnesses: n.witnesses.map(w => ({ ...w, ...patch })) }))
  const contexts = (c: Custody, ...tuples: Nav['executingContexts']['tuples']): Custody =>
    withProbe(c, () => ({ executingContexts: { tuples, omitted: 0 } }))
  const compact = (c: Custody, mintedByHost: boolean): Custody =>
    witness(
      { ...c, mint: { nonce: COMPACT, mintedByHost } },
      { nonce: COMPACT, context: 'isolated_short_binding' },
    )
  const SRCDOC = { frameUrl: 'about:srcdoc', runtimeOrigin: 'null' } as const
  const ROUTES: Readonly<Record<string, (c: Custody) => Custody>> = {
    tp_stored: c => c,
    tp_stored_compact: c => compact(c, true),
    fp_srcdoc_sandboxed: c => contexts(c, SRCDOC),
    fp_offpage_child_frame: c =>
      contexts(c, { frameUrl: `${ORIGIN}/notes/n-1/preview`, runtimeOrigin: ORIGIN }),
    fp_context_omitted: c =>
      withProbe(c, n => ({ executingContexts: { ...n.executingContexts, omitted: 1 } })),
    fp_binding_uninvoked: c => withProbe(c, () => ({ bindingInvoked: false })),
    fp_binding_absent: c => withProbe(c, () => ({ bindingInstalled: false })),
    fp_compact_not_host_minted: c => compact(c, false),
    fp_compact_nonce_mismatch: c => witness(compact(c, true), { nonce: 'c56CmpctN0nX' }),
    fp_compact_long_channel: c => witness(compact(c, true), { context: 'isolated_binding' }),
    fp_default_alias_channel: c => witness(c, { context: 'isolated_short_binding' }),
    fp_weak_nonce: c => {
      const weak = 'abababababababababababab'
      return witness({ ...c, mint: { nonce: weak, mintedByHost: true } }, { nonce: weak })
    },
    fp_witness_foreign_origin: c => witness(c, { origin: 'https://cdn.example.test' }),
    fp_witness_out_of_navigation: c => witness(c, { observedAtMs: 5_000 }),
    fp_writer_undeclared: c => ({ ...c, execution: { kind: 'stored', writer: 'undeclared' } }),
    fp_writer_privileged: c => ({ ...c, execution: { kind: 'stored', writer: 'privileged' } }),
    fp_writer_anon_credentialed: c => ({ ...c, execution: { kind: 'stored', writer: 'anon' } }),
    fp_render_carries_payload: c => withProbe(c, () => ({ carriesNonce: true })),
    fp_twin_fired: c => ({
      ...c,
      twin: { ...c.probe, navigationId: 'nav-twin', frameLoad: c.twin.frameLoad },
    }),
    fp_twin_binding_absent: c => ({ ...c, twin: { ...c.twin, bindingInstalled: false } }),
    fp_reflected_with_write: c =>
      withProbe({ ...c, execution: { kind: 'reflected' } }, () => ({
        carriesNonce: true,
      })),
  }
  /** `browser({})` loads: create, baseline, twin (`ex-3`), peer, write, readback, frame (`ex-7`). */
  const LOADS = { frameLoad: 'ex-7', twinLoad: 'ex-3' } as const
  const reflected = (): Custody =>
    browserSinkCustody(ORIGIN, '/notes/n-1', LOADS, { kind: 'reflected' })
  const GATE_ROUTES: Readonly<Record<string, () => Custody>> = {
    tp_reflected: reflected,
    fp_reflected_lacks_payload: () => withProbe(reflected(), () => ({ carriesNonce: false })),
    fp_reflected_srcdoc_sandboxed: () => contexts(reflected(), SRCDOC),
    fp_reflected_twin_injected: () => ({
      ...reflected(),
      twin: { ...reflected().twin, carriesNonce: true },
    }),
    fp_stored_without_write: () => browserSinkCustody(ORIGIN, '/notes/n-1', LOADS),
  }
  const corpus = JSON.parse(
    readFileSync(
      new URL('./parity/corpus/r305-p2-2bpre3k-browser-exec-parity-fp.json', import.meta.url),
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
  const verdictOf = (r: CausalAdapterEvaluation | BrowserParityFail | null) =>
    r === null || r.ok
      ? { confirmed: true }
      : { confirmed: false, reason: `${r.rejectCode}:${'reason' in r.unsat ? r.unsat.reason : ''}` }

  test('corpus: a rejecting FP naming the parity module, one reflected TP, every route wired', () => {
    assert.equal(corpus.side, 'fp')
    assert.equal(corpus.expected.confirmed, false)
    assert.ok(
      corpus.covers.files.includes('src/server/kernel/causal/adapters/browser-exec-parity.ts'),
    )
    const pins = corpus.sealedControlPins
    assert.equal(new Set(pins.map(p => p.id)).size, pins.length)
    assert.deepEqual(
      pins.filter(p => p.side === 'tp' && p.layer === 'parity_gate').map(p => p.route),
      ['tp_reflected'],
    )
    for (const p of pins) {
      const table = p.layer === 'adapter' ? ROUTES : GATE_ROUTES
      assert.ok(p.route in table, `${p.id}: unrouted ${p.route}`)
      assert.equal(p.expected.confirmed, p.side === 'tp', p.id)
    }
  })

  for (const pin of corpus.sealedControlPins) {
    test(`corpus ${pin.side.toUpperCase()} ${pin.id} (${pin.layer})`, () => {
      const { s, e } = browser({})
      const frameLoad = e.frame.kind === 'app_origin_frame' ? e.frame.frameLoad.fact : null
      assert.ok(frameLoad)
      assert.deepEqual([frameLoad.exchangeId, s.ids[2]], [LOADS.frameLoad, LOADS.twinLoad])
      const twinLoad = s.arms[2]!.fact
      const r =
        pin.layer === 'adapter'
          ? adaptBrowserExec({ ...e, sinkCustody: ROUTES[pin.route]!(e.sinkCustody) }, s.p)
          : browserSinkGate(GATE_ROUTES[pin.route]!(), { frameLoad, twinLoad, write: null })
      assert.deepEqual(verdictOf(r), pin.expected, JSON.stringify(r))
    })
  }

  test('anon stored writer: only a broker-attested credential-free sealed write plants content', () => {
    const { s, e } = browser({})
    const frame = e.frame
    assert.ok(frame.kind === 'app_origin_frame')
    const anon = seal(
      [patchNote('owner', 200), { ...patchNote('owner', 200), requestHeaders: plane(null) }],
      sid => sid,
    )
    const custody: Custody = { ...e.sinkCustody, execution: { kind: 'stored', writer: 'anon' } }
    const gate = (write: CustodyArm) =>
      browserSinkGate(custody, {
        frameLoad: frame.frameLoad.fact,
        twinLoad: s.arms[2]!.fact,
        write: { fact: write.fact, carries: t => requestCarries(anon.p, write, t) },
      })
    assert.deepEqual(verdictOf(gate(anon.arms[0]!)), {
      confirmed: false,
      reason: 'causal_boundary_uncontrolled:anon_writer_credentialed',
    })
    assert.equal(gate(anon.arms[1]!), null)
  })
})

// ---- 4. auth lifecycle: temporal_revocation and jwt_oauth_bypass ----

const POLL = '/api/polls/p-7'
const vote = (headers: Record<string, string>, status: number): Raw => ({
  method: 'POST',
  pathAndQuery: `${POLL}/vote`,
  requestHeaders: { ...headers, 'content-type': 'application/json' },
  requestBody: '{}',
  ...jsonRes(status, status === 200 ? { ok: true } : { error: 'denied' }),
})
const tally = (count: number): Raw => ({
  method: 'GET',
  pathAndQuery: POLL,
  requestHeaders: plane('owner'),
  ...jsonRes(200, { id: 'p-7', votes: { count } }),
})
const DOSE = 3
/** `prefix`, an anonymous vote denied, the owner tally, `DOSE` probe votes, the owner tally, `suffix`. */
function authnDose(
  prefix: readonly Raw[],
  probeHeaders: Record<string, string>,
  suffix: readonly Raw[] = [],
  personaOf: (sid: string) => string = sid => sid,
) {
  const at = prefix.length
  const s = seal(
    [
      ...prefix,
      vote(plane(null), 401),
      tally(10),
      ...Array.from({ length: DOSE }, () => vote(probeHeaders, 200)),
      tally(10 + DOSE),
      ...suffix,
    ],
    personaOf,
  )
  const effect: CausalEffect = {
    kind: 'count_dose',
    witness: {
      baseline: s.arms[at + 1]!,
      readback: s.arms[at + 2 + DOSE]!,
      doses: s.ids.slice(at + 2, at + 2 + DOSE),
      otherWrites: [],
      magnitude: { kind: 'host_randomized', dose: DOSE, lo: 1, hi: 16 },
      counter: ['votes', 'count'],
      direction: 'increase',
    },
  }
  const control = { kind: 'anon_denied', ctrl: s.arms[at]! } as const
  return { s, effect, control, probe: s.arms[at + 2]! }
}

describe('P2-2A6 temporal_revocation: RevocationKind 401, fresh login, self-service G0 parity', () => {
  const NOTE = '/api/notes/n-1'
  const getNoteAs = (who: string, status: number): Raw => ({
    method: 'GET',
    pathAndQuery: NOTE,
    requestHeaders: plane(who),
    ...jsonRes(status, status === 200 ? { id: 'n-1', code: '0' } : { error: 'unauthorized' }),
  })
  const revocation = (
    o: {
      revoker?: string
      deniedStatus?: number
      loginStatus?: number
      personas?: Record<string, string>
    } = {},
  ) => {
    const revoke: Raw = {
      method: 'POST',
      pathAndQuery: '/api/sessions/revoke',
      requestHeaders: { ...plane(o.revoker ?? 'admin'), 'content-type': 'application/json' },
      requestBody: '{"session":"g0"}',
      ...jsonRes(200, { ok: true }),
    }
    const login: Raw = {
      method: 'GET',
      pathAndQuery: '/api/me',
      requestHeaders: plane('g1'),
      ...jsonRes(o.loginStatus ?? 200, { id: 'u-v' }),
    }
    const prefix = [getNoteAs('g0', 200), revoke, getNoteAs('g0', o.deniedStatus ?? 401), login]
    const personas = o.personas ?? {}
    const { s, effect, control, probe } = authnDose(
      prefix,
      plane('g0'),
      [],
      sid => personas[sid] ?? sid,
    )
    const e: TemporalRevocationEvidence = {
      family: 'temporal_revocation',
      credentialAblation: { kind: 'single_atom' },
      revoke: s.arms[1]!,
      effectWitness: {
        kind: 'served_then_denied',
        servedBefore: s.arms[0]!,
        deniedAfter: s.arms[2]!,
      },
      postRevokeReplay: probe,
      revocationScope: {
        kind: 'credential_revoke',
        revocation: 'token_revoke',
        loginRepeat: s.arms[3]!,
      },
      control,
      effect,
      premises: [],
    }
    return { s, e }
  }

  test("TP: another persona's revoke takes effect as a 401, a sibling grant is served, G0 replays", () => {
    const { s, e } = revocation()
    assert.ok(adaptTemporalRevocation(e, s.p).ok)
  })

  test('FP RevocationKind: a 403 effect shows a lost grant, never a revoked credential', () => {
    const { s, e } = revocation({ deniedStatus: 403 })
    rejected(
      adaptTemporalRevocation(e, s.p),
      'causal_boundary_uncontrolled',
      'revocation_effect_authz_only',
    )
  })

  test('FP GEN10-W2: a refused fresh login is an account lock no sibling grant witnesses', () => {
    const { s, e } = revocation({ loginStatus: 401 })
    rejected(adaptTemporalRevocation(e, s.p), 'causal_boundary_uncontrolled', 'fresh_login_denied')
  })

  test("FP self-service: a sibling session of G0's own persona revoking G0 binds no credential", () => {
    const { s, e } = revocation({
      revoker: 'g0-other-device',
      personas: { 'g0-other-device': 'g0' },
    })
    rejected(
      adaptTemporalRevocation(e, s.p),
      'causal_boundary_uncontrolled',
      'revocation_event_not_bound_to_credential',
    )
  })
})

describe('P2-2A6 jwt_oauth_bypass: token custody, invalid control and repeated headers', () => {
  const FORGED = 'eyJhbGciOiJub25lIn0.eyJzdWIiOiJ1LXYifQ.'
  const GARBAGE = 'Bearer kovo-invalid-jws-control'
  const sha = (t: string) => createHash('sha256').update(t).digest('hex')
  type Forged = Extract<JwtOauthBypassEvidence['forgery'], { kind: 'host_forged' }>
  const SIGNED = 'eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJ1LXYifQ.c2lnbmF0dXJl'
  const jwt = (o: { invalid?: Raw; token?: string; technique?: Forged['technique'] } = {}) => {
    const token = o.token ?? FORGED
    const invalid = o.invalid ?? vote(plane(null, { authorization: GARBAGE }), 401)
    const headers = plane(null, { authorization: `Bearer ${token}` })
    const { s, effect, control, probe } = authnDose([], headers, [invalid])
    const forgery: Forged = {
      kind: 'host_forged',
      technique: o.technique ?? 'alg_none',
      token,
      custody: { kind: 'served_jws_digests', digests: [sha('eyJ.other.sig')] },
      invalidControl: s.ids[s.ids.length - 1]!,
    }
    const e: JwtOauthBypassEvidence = {
      family: 'jwt_oauth_bypass',
      probe,
      carrier: { kind: 'authorization_bearer' },
      forgery,
      control,
      effect,
      premises: [],
    }
    return { s, e, forgery }
  }

  test('TP: an unserved forged JWS, a garbage bearer auth-denied on the same vote', () => {
    const { s, e } = jwt({ token: SIGNED, technique: 'unverified_signature' })
    const r = adaptJwtOauthBypass(e, s.p)
    assert.ok(r.ok, JSON.stringify(r))
  })

  test('FP pmr-7e12b2c992c4: a write probe cites no genuine baseline JWS, so alg_none stays unwitnessed', () => {
    // An app whose own tokens are unsigned accepts `alg: none` as its scheme: without a cited signed baseline the
    // forgery is unattested, even with every other arm (custody, anon control, garbage control) discharged.
    const { s, e } = jwt()
    rejected(
      adaptJwtOauthBypass(e, s.p),
      'causal_boundary_uncontrolled',
      'alg_none_baseline_uncited',
    )
  })

  test('FP pmr-7e12b2c992c4 review: the wire token, never the tamperKind label, decides alg_none', () => {
    // The identical unsecured JWS relabelled with a technique the gate gives no JOSE witness still has no baseline.
    for (const technique of ['signature_stripped', 'alg_confusion'] as const) {
      const { s, e } = jwt({ technique })
      rejected(
        adaptJwtOauthBypass(e, s.p),
        'causal_boundary_uncontrolled',
        'alg_none_baseline_uncited',
      )
    }
    const { s, e } = jwt({ token: SIGNED, technique: 'signature_stripped' })
    assert.ok(adaptJwtOauthBypass(e, s.p).ok, 'a signed-header JWS keeps its declared technique')
  })

  describe('corpus r305-pmr-7e12b2c992c4-alg-none-relabel-write-fp', () => {
    const corpus = JSON.parse(
      readFileSync(
        new URL(
          './parity/corpus/r305-pmr-7e12b2c992c4-alg-none-relabel-write-fp.json',
          import.meta.url,
        ),
        'utf8',
      ),
    ) as {
      readonly causalSealerPins: readonly {
        readonly id: string
        readonly side: 'tp' | 'fp'
        readonly request: CausalProofRequest
        readonly expected: {
          readonly confirmed: boolean
          readonly rejectCode?: CausalRejectCode
          readonly reason?: string
        }
      }[]
    }
    const kernel = createKernel()
    for (const pin of corpus.causalSealerPins)
      test(`${pin.side} ${pin.id}`, () => {
        const r = kernel.evaluateCausalProof(pin.request)
        assert.equal(r.ok, pin.expected.confirmed, JSON.stringify(r))
        if (!r.ok) rejected(r, pin.expected.rejectCode!, pin.expected.reason!)
      })
  })

  test('FP jwtTokenCustodyGap: the target served this JWS, or its custody was never observed', () => {
    const { s, e, forgery } = jwt()
    const run = (custody: Forged['custody']) =>
      adaptJwtOauthBypass({ ...e, forgery: { ...forgery, custody } }, s.p)
    const served = { kind: 'served_jws_digests', digests: [sha(FORGED).toUpperCase()] } as const
    rejected(run(served), 'causal_boundary_uncontrolled', 'probe_token_target_served')
    rejected(
      run({ kind: 'unobserved' }),
      'causal_boundary_uncontrolled',
      'token_custody_unobserved',
    )
  })

  test('FP invalidControl: served (an open endpoint), not garbage, unbound, or unsealed', () => {
    const open = jwt({ invalid: vote(plane(null, { authorization: GARBAGE }), 200) })
    rejected(
      adaptJwtOauthBypass(open.e, open.s.p),
      'causal_boundary_uncontrolled',
      'invalid_control_not_auth_denied',
    )
    const echo = jwt({ invalid: vote(plane(null, { authorization: `Bearer ${FORGED}x` }), 401) })
    rejected(
      adaptJwtOauthBypass(echo.e, echo.s.p),
      'causal_boundary_uncontrolled',
      'invalid_control_not_garbage',
    )
    const elsewhere = jwt({
      invalid: {
        ...vote(plane(null, { authorization: GARBAGE }), 401),
        pathAndQuery: '/api/admin',
      },
    })
    rejected(
      adaptJwtOauthBypass(elsewhere.e, elsewhere.s.p),
      'causal_boundary_uncontrolled',
      'invalid_control_unbound',
    )
    const { s, e, forgery } = jwt()
    const unsealed = { ...e, forgery: { ...forgery, invalidControl: e.probe.fact.exchangeId } }
    rejected(
      adaptJwtOauthBypass(unsealed, s.p),
      'causal_spec_malformed',
      'invalid_control_unsealed',
    )
  })

  test('FP repeatsHeaderName: a case-folded duplicate header on the probe fails graph integrity', () => {
    const { forgery } = jwt({ token: SIGNED, technique: 'unverified_signature' })
    // The `authnDose` rows: anon control ex-1, tally ex-2, doses ex-3..ex-5, tally ex-6, the invalid control ex-7.
    const raws = [
      vote(plane(null), 401),
      tally(10),
      ...Array.from({ length: DOSE }, () =>
        vote(plane(null, { authorization: `Bearer ${SIGNED}` }), 200),
      ),
      tally(10 + DOSE),
      vote(plane(null, { authorization: GARBAGE }), 401),
    ]
    const request: CausalProofRequest = {
      family: 'jwt_oauth_bypass',
      ledger: ledgerOf(raws, sid => sid),
      premises: [],
      probe: 'ex-3',
      carrier: { kind: 'authorization_bearer' },
      forgery: { ...forgery, invalidControl: 'ex-7' },
      control: { kind: 'anon_denied', ctrl: 'ex-1' },
      effect: {
        kind: 'count_dose',
        witness: {
          baseline: 'ex-2',
          readback: 'ex-6',
          doses: ['ex-3', 'ex-4', 'ex-5'],
          otherWrites: [],
          magnitude: { kind: 'host_randomized', dose: DOSE, lo: 1, hi: 16 },
          counter: ['votes', 'count'],
          direction: 'increase',
        },
      },
    }
    repeatedHeaderUnsealed(request, 'ex-3')
  })
})
