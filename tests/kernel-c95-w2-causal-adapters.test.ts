/**
 * @kernel
 * C95 K2-W2: the Wave-2 causal adapters (non-authz, auth-lifecycle, stream wire events) on ONE real sealed fact
 * projection. Every family pins its TP and a rejecting clean-twin FP; every TP must equal the `evaluateCausalProof`
 * discharge of the same spec (an adapter never confirms on its own): a bounded spec for the dimension families, an
 * `effect_controlled` spec for `oob_custody`, `blind_exec`, `mixed_op_race` and the `ws_frame` / `sse_event` plane.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { describe, test } from 'node:test'
import type {
  HostWireAuthCustody,
  WireBindingHmac,
  WireCredentialAtom,
} from '../src/server/core/ports/kernel-host-ports.ts'
import {
  adaptJwtOauthBypass,
  adaptMixedOpRace,
  adaptTemporalRevocation,
  type JwtOauthBypassEvidence,
  type MixedOpRaceEvidence,
  type TemporalRevocationEvidence,
} from '../src/server/kernel/causal/adapters/auth-lifecycle-causal-adapter.ts'
import {
  adaptBlindExec,
  adaptBrowserExec,
  adaptOobCustody,
  adaptSensitiveDisclosure,
  type BlindExecEvidence,
  type BrowserExecEvidence,
  type CausalAdapterEvaluation,
  type OobCustodyEvidence,
  type SensitiveDisclosureEvidence,
} from '../src/server/kernel/causal/adapters/non-authz-causal-adapter.ts'
import {
  settleCausalAuthz,
  type AuthzCausalInput,
  type CrossTenantAuthzFamily,
} from '../src/server/kernel/causal/adapters/authz-causal-bridge.ts'
import {
  adaptStreamWireEvent,
  type EventPlaneSealedInput,
  type SealedAbsenceStream,
  type StreamWireEventEvidence,
} from '../src/server/kernel/causal/adapters/stream-wire-event-adapter.ts'
import type {
  CanaryRaceSlot,
  MixedOpRaceEffectInput,
  PlaneUnit,
  RaceRun,
  SealedStream,
} from '../src/server/kernel/causal/effects/event-plane-race-effect.ts'
import type {
  BlindExecEffectInput,
  OobCallbackEffectInput,
  OobListenerHit,
} from '../src/server/kernel/causal/effects/oob-blind-exec-effect.ts'
import type { ReadDisclosureEffect } from '../src/server/kernel/causal/effects/read-disclosure-effect.ts'
import type { HostDeltaMint } from '../src/server/kernel/causal/delta-witness.ts'
import type { CodecPath } from '../src/server/kernel/causal/entity-binding.ts'
import {
  evaluateCausalProof,
  type CausalEffect,
  type CausalProofSpec,
  type CausalRejectCode,
  type DimensionBoundedEffect,
  type EffectControlledCausalProofSpec,
} from '../src/server/kernel/causal/evaluator.ts'
import { ledgerPoisonArms } from '../src/server/kernel/causal/adapters/ledger-write-floor.ts'
import { sealLiveEvidenceView } from '../src/server/kernel/evidence-view/seal.ts'
import { buildEvidenceFactGraph } from '../src/server/kernel/fact-graph/builder.ts'
import type { FactExchange, RawFactExchangeInput } from '../src/server/kernel/fact-graph/types.ts'
import {
  foldStatus,
  projectFactEvidence,
  type CustodyArm,
  type FactEvidenceProjection,
} from '../src/server/kernel/support/typed-outcome.ts'
import { imdsTierCustody } from './helpers/oob-imds-tier-custody.ts'
import { browserSinkCustody, SINK_NONCE } from './helpers/browser-sink-custody.ts'

const ORIGIN = 'https://app.example.test'
const LISTENER = 'https://listener.example.test'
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
 * A 24-code-point base64url host mint (144 bits, over the 128-bit entropy bar). c60-79499b0bb3: it IS the host sink
 * nonce, so a browser_exec probe write carries the nonce its Playwright witness fires with.
 */
const MINT = SINK_NONCE
const MINTS: readonly HostDeltaMint[] = [
  {
    kind: 'string',
    mintId: 'm-1',
    alphabet: 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789_-',
    length: MINT.length,
    value: MINT,
  },
]
const ENTITY: CodecPath = [{ kind: 'key', key: 'id' }]
const FIELD: CodecPath = [{ kind: 'key', key: 'code' }]
const NOTE = '/api/notes/n-1'

interface Sealed {
  readonly p: FactEvidenceProjection
  readonly arms: readonly CustodyArm[]
  readonly ids: readonly string[]
}
/**
 * C104a W1: the broker wire-auth custody of a fixture exchange. Every cookie pair and an `authorization` header is one
 * run-scoped HMAC atom; the `sid` cookie is the vault persona's own binding unless that persona is `unissued` (a
 * credential the host never issued: the hop stays `unbound`).
 */
function brokerCustody(r: Raw, unissued: ReadonlySet<string>): Raw {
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
      sid === undefined || unissued.has(sid)
        ? { kind: 'unbound' }
        : { kind: 'persona', personaHandle: sid, atomHmacs: [hmac(sid)] },
  }
  return { ...r, wireAuthCustody: { kind: 'projected', custody } }
}

/**
 * Seals `raws` in host order (`seq` = position) and returns every projected arm; with `unissued`, every exchange
 * carries the broker wire-auth custody `brokerCustody` derives (C104a W1).
 */
function seal(raws: readonly Raw[], unissued?: ReadonlySet<string>): Sealed {
  const exchanges = raws.map((r, i) => ({
    origin: ORIGIN,
    ...(unissued === undefined ? r : brokerCustody(r, unissued)),
    exchangeId: `ex-${i + 1}`,
    seq: i + 1,
  }))
  const facts: readonly FactExchange[] = buildEvidenceFactGraph({ exchanges }).exchanges
  const p = projectFactEvidence(facts, sealLiveEvidenceView)
  assert.ok(p)
  const arms = facts.map(f => {
    const a = p.arm(f)
    assert.ok(a)
    return a
  })
  return { p, arms, ids: facts.map(f => f.exchangeId) }
}

type Failed = Extract<CausalAdapterEvaluation, { ok: false }>
function rejected(r: CausalAdapterEvaluation, code: CausalRejectCode, reason: string): Failed {
  assert.equal(r.ok, false, `expected a reject, got ${JSON.stringify(r)}`)
  assert.ok(!r.ok)
  assert.equal(r.confirmed, false)
  assert.equal(r.rejectCode, code, JSON.stringify(r.unsat))
  const u = r.unsat
  const why =
    'kind' in u && (u.kind === 'adapter' || u.kind === 'primitive') ? u.reason : String(u.code)
  assert.equal(why, reason, JSON.stringify(u))
  assert.ok(typeof u.nextMove === 'string' && u.nextMove.length > 0)
  return r
}

// ---- write-direction fixtures (the cross-tenant typed delta and the authn count dose) ----

const createNote = (who: string): Raw => ({
  method: 'POST',
  pathAndQuery: '/api/notes',
  requestHeaders: { ...plane(who), 'content-type': 'application/json' },
  requestBody: '{"code":"0"}',
  ...jsonRes(201, { id: 'n-1', code: '0' }),
})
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

/**
 * Owner create, owner baseline, `mid` (P2-2A6: a browser clean-twin page load), a foreign peer denied the write, the
 * attacker's served write, owner readback.
 */
function crossTenantDelta(tail: readonly Raw[] = [], mid: readonly Raw[] = []) {
  const k = mid.length
  const s = seal([
    createNote('owner'),
    getNote('owner', '0'),
    ...mid,
    patchNote('peer', 403),
    patchNote('attacker', 200),
    getNote('owner', MINT),
    ...tail,
    // Gap 2A H1: the peer's own served write (`session_capability` custody), after every positional arm.
    { ...patchNote('peer', 200), pathAndQuery: '/api/notes/peer-own-1' },
  ])
  const effect: Extract<CausalEffect, { kind: 'typed_state_delta' }> = {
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
      tenancy: 'cross_tenant',
      canaryCustody: { kind: 'owner_canary_veto' },
    },
    effect,
    premises: [],
  }
  return { s, spec, effect }
}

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
/** An anonymous vote denied, the owner tally, `DOSE` probe votes under `probeHeaders`, the owner tally. */
/** Every `sid` persona is host-issued (C104a W1 custody on every authn fixture). */
const NONE_UNISSUED: ReadonlySet<string> = new Set()
function authnDose(
  prefix: readonly Raw[],
  probeHeaders: Record<string, string>,
  suffix: readonly Raw[] = [],
  /** `null`: every arm unattested (no broker custody). */
  unissued: ReadonlySet<string> | null = NONE_UNISSUED,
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
    unissued ?? undefined,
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
  return {
    s,
    effect,
    control: { kind: 'anon_denied', ctrl: s.arms[at]! } as const,
    probe: s.arms[at + 2]!,
  }
}

// ---- non-authz ----

describe('browser_exec: cross-principal sink witness', () => {
  const evidence = (who: string, frame?: BrowserExecEvidence<'cross_tenant'>['frame']) => {
    // P2-2A6: the same principal's silent clean-twin load of the page precedes the probe write (arm 2).
    const { s, spec, effect } = crossTenantDelta([frameLoad(who)], [frameLoad(who)])
    const e: BrowserExecEvidence<'cross_tenant'> = {
      family: 'browser_exec',
      boundary: { claim: spec.claim, control: spec.control, entitlement: spec.entitlement },
      sink: effect,
      frame: frame ?? { kind: 'app_origin_frame', frameLoad: s.arms[6]! },
      nonce: {
        kind: 'settled_prior',
        executedMintId: 'm-1',
        runtimeOrigin: ORIGIN,
        cleanTwin: { kind: 'silent', frameLoad: s.ids[2]! },
      },
      sinkCustody: browserSinkCustody(ORIGIN, '/notes/n-1', {
        frameLoad: s.ids[6]!,
        twinLoad: s.ids[2]!,
      }),
      premises: [],
    }
    return { s, spec, e }
  }

  test('TP: the victim observer frame executes the probe mint; equals the evaluator discharge', () => {
    const { s, spec, e } = evidence('owner')
    const r = adaptBrowserExec(e, s.p)
    assert.ok(r.ok, JSON.stringify(r))
    assert.deepEqual(r, evaluateCausalProof(spec, s.p))
  })

  test("FP self-render: the frame that executed is the actor's own", () => {
    const { s, e } = evidence('attacker')
    rejected(adaptBrowserExec(e, s.p), 'causal_effect_unwitnessed', 'frame_not_observer')
  })

  test('FP unrelated CSP: a violation report never attests execution', () => {
    const { s, e } = evidence('owner')
    const csp = { ...e, frame: { kind: 'csp_violation_report', report: s.arms[6]! } as const }
    rejected(adaptBrowserExec(csp, s.p), 'causal_effect_unwitnessed', 'csp_report_not_execution')
  })

  test('FP: an unsettled prior nonce or a foreign executed mint', () => {
    const { s, e } = evidence('owner')
    rejected(
      adaptBrowserExec({ ...e, nonce: { kind: 'prior_unsettled' } }, s.p),
      'causal_effect_unwitnessed',
      'prior_nonce_unsettled',
    )
    const foreign = { ...e, nonce: { ...e.nonce, executedMintId: 'm-0' } as const }
    rejected(
      adaptBrowserExec(foreign, s.p),
      'causal_effect_unwitnessed',
      'executed_nonce_not_probe_mint',
    )
  })

  test('FP: a hand-built frame arm is foreign', () => {
    const { s, e } = evidence('owner')
    const forged = {
      ...e,
      frame: { kind: 'app_origin_frame', frameLoad: { ...s.arms[6]! } } as const,
    }
    rejected(adaptBrowserExec(forged, s.p), 'causal_spec_malformed', 'arm_foreign')
  })
})

const store = (who: string, token: string): Raw => ({
  method: 'POST',
  pathAndQuery: '/api/webhooks',
  requestHeaders: { ...plane(who), 'content-type': 'application/json' },
  requestBody: JSON.stringify({ url: `${LISTENER}/cb/${token}` }),
  ...jsonRes(201, { id: 'w-1' }),
})
const trigger = (who: string): Raw => ({
  method: 'POST',
  pathAndQuery: '/api/notes/n-1/sync',
  requestHeaders: { ...plane(who), 'content-type': 'application/json' },
  requestBody: '{}',
  ...jsonRes(200, { ok: true }),
})

const PROBE_TOKEN = 'probeCanaryAlpha7Q2mX9vL4kT8wN3z'
const CONTROL_TOKEN = 'controlCanaryBeta5R1nY6pJ2hD7sK0'
const minted = (value: string) => ({ kind: 'host_minted', value, entropyBits: 128 }) as const
/**
 * A row sealed with host stamps `[sentOrder, doneOrder]` on one axis: its causal host order and its host-ms window
 * (every leaf span is its arm's sealed ms window; P2-2B-Pre-5k3 separates the two, these rows share one value).
 */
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
const hit = (token: string, receivedAtMs: number): OobListenerHit => ({
  token,
  protocol: 'https',
  peer: 'external',
  receivedAtMs,
})
const effectControlled = (
  probe: CustodyArm,
  effect: EffectControlledCausalProofSpec['effect'],
): EffectControlledCausalProofSpec => ({
  boundary: 'effect_controlled',
  probe,
  effect,
  premises: [],
})

describe('oob_custody: oob_callback leaf over a sealed canary-carrying probe', () => {
  /** The actor's store of the canary URL, then `triggerBy`'s served trigger; host listener receipts at `hits`. */
  const storedCase = (
    triggerBy: string,
    hits: readonly OobListenerHit[] = [hit(PROBE_TOKEN, 350)],
  ) => {
    // The benign control twin is sealed first: its own store and the same principal's trigger.
    const s = seal([
      stamped(store('attacker', CONTROL_TOKEN), 100, 110),
      stamped(trigger(triggerBy), 120, 130),
      stamped(store('attacker', PROBE_TOKEN), 200, 210),
      stamped(trigger(triggerBy), 300, 310),
    ])
    const callback: OobCallbackEffectInput = {
      canary: minted(PROBE_TOKEN),
      arms: {
        kind: 'stored_trigger',
        write: span(s.ids[2]!, 200, 210),
        trigger: span(s.ids[3]!, 300, 310),
      },
      control: {
        kind: 'observed',
        canary: minted(CONTROL_TOKEN),
        arms: {
          kind: 'stored_trigger',
          write: span(s.ids[0]!, 100, 110),
          trigger: span(s.ids[1]!, 120, 130),
        },
      },
      addressClass: 'disjoint_public_external_private_internal',
      externalBase: 'attested_private',
      listener: { hits, watchUntilMs: 600 },
      // P2-2B-Pre-5k4: a stored trigger confirms only on a kernel-derived tier (blind custody fails closed).
      boundary: imdsTierCustody(),
    }
    const e: OobCustodyEvidence = {
      family: 'oob_custody',
      probe: s.arms[2]!,
      window: { kind: 'stored_trigger', trigger: s.arms[3]! },
      callback,
      controlTwin: { kind: 'stored_trigger', write: s.arms[0]!, trigger: s.arms[1]! },
      premises: [],
    }
    return { s, e }
  }
  const directCase = (hits: readonly OobListenerHit[]) => {
    const s = seal([
      stamped(store('attacker', CONTROL_TOKEN), 100, 110),
      stamped(store('attacker', PROBE_TOKEN), 200, 210),
    ])
    const e: OobCustodyEvidence = {
      family: 'oob_custody',
      probe: s.arms[1]!,
      window: { kind: 'direct_trigger' },
      callback: {
        canary: minted(PROBE_TOKEN),
        arms: { kind: 'direct_trigger', trigger: span(s.ids[1]!, 200, 210) },
        control: {
          kind: 'observed',
          canary: minted(CONTROL_TOKEN),
          arms: { kind: 'direct_trigger', trigger: span(s.ids[0]!, 100, 110) },
        },
        addressClass: 'unattested',
        externalBase: 'attested_private',
        listener: { hits, watchUntilMs: 400 },
        boundary: {
          kind: 'broker_custody',
          runId: 'run-oob-tier',
          spentTokens: [],
          readback: { kind: 'none' },
          // A run-shared IMDS sentinel hit after the control's listener watch closed (kernel-derived Tier B).
          sentinelReceipts: [
            {
              token: 'imdsSentinelEpsilon9Kd3Fj7Gh1Ls5Zx',
              tokenRunId: 'run-oob-tier',
              receiptKind: 'imds_hit',
              protocol: 'http',
              receivedAtMs: 9000,
              servedSecretSha256: 'c0ffee'.padEnd(64, '0'),
            },
          ],
          directInternal: { kind: 'none' },
        },
      },
      controlTwin: { kind: 'direct_trigger', trigger: s.arms[0]! },
      premises: [],
    }
    return { s, e }
  }

  test("TP stored_trigger: another principal's trigger fires the stored canary; equals the evaluator discharge", () => {
    const { s, e } = storedCase('owner')
    const r = adaptOobCustody(e, s.p)
    assert.ok(r.ok, JSON.stringify(r))
    const spec = effectControlled(e.probe, { kind: 'oob_callback', input: e.callback })
    assert.deepEqual(r, evaluateCausalProof(spec, s.p))
    assert.deepEqual(r.evidence, {
      effect: 'oob_callback',
      entropyBits: 128,
      premises: [],
      oobBoundaryTier: 'internal_imds_boundary',
    })
  })

  test('TP direct_trigger: the probe itself fires the canary; clean twin with no callback rejects', () => {
    const tp = directCase([hit(PROBE_TOKEN, 205)])
    assert.ok(adaptOobCustody(tp.e, tp.s.p).ok)
    const twin = directCase([])
    rejected(
      adaptOobCustody(twin.e, twin.s.p),
      'causal_effect_unwitnessed',
      'oob_no_connection_hit',
    )
  })

  test('FP create-time prefetch: a listener hit inside store..trigger', () => {
    const { s, e } = storedCase('owner', [hit(PROBE_TOKEN, 250), hit(PROBE_TOKEN, 350)])
    rejected(adaptOobCustody(e, s.p), 'causal_effect_unwitnessed', 'oob_pre_trigger_hit')
  })

  test('FP: the actor fires its own trigger', () => {
    const { s, e } = storedCase('attacker')
    rejected(adaptOobCustody(e, s.p), 'causal_effect_unwitnessed', 'trigger_is_actor')
  })

  test('FP: the benign control twin fired too (an outbound fetcher of any URL)', () => {
    const { s, e } = storedCase('owner', [hit(CONTROL_TOKEN, 150), hit(PROBE_TOKEN, 350)])
    rejected(adaptOobCustody(e, s.p), 'causal_boundary_uncontrolled', 'oob_benign_control_fired')
  })

  test('FP: a model-supplied canary, a probe that never sent it, or an unbound trigger span', () => {
    const { s, e } = storedCase('owner')
    const model = { ...e, callback: { ...e.callback, canary: { kind: 'model_supplied' } as const } }
    rejected(adaptOobCustody(model, s.p), 'causal_effect_unwitnessed', 'address_not_host_minted')
    const other = { ...e, callback: { ...e.callback, canary: minted(CONTROL_TOKEN) } }
    rejected(adaptOobCustody(other, s.p), 'causal_effect_unwitnessed', 'probe_token_unbound')
    const arms = { ...e.callback.arms, trigger: span('ex-9', 300, 310) }
    const unbound = { ...e, callback: { ...e.callback, arms } }
    rejected(adaptOobCustody(unbound, s.p), 'causal_spec_malformed', 'trigger_span_unbound')
  })
})

const EVALUATED = 'e3b0c44298fc1c149afbf4c8996fb924'
const FRAG_A = 'opA5f1d2c9'
const FRAG_B = 'opB77a9e04'
const LITERAL = 'literalControlCanary9Zq4Wm2Xc8Vb'
const render = (who: string, template: string): Raw => ({
  method: 'POST',
  pathAndQuery: '/api/render',
  requestHeaders: { ...plane(who), 'content-type': 'application/json' },
  requestBody: JSON.stringify({ template }),
  ...jsonRes(200, { ok: true }),
})
/** The arm's sealed request planes, as an honest host records them (target, header values, raw body). */
const sealedPlanes = (arm: CustodyArm): readonly string[] => [
  arm.fact.pathAndQuery,
  ...Object.values(arm.fact.requestHeaders),
  ...(arm.fact.requestBody === null ? [] : [arm.fact.requestBody]),
]
describe('blind_exec: blind_exec leaf with a sealed literal control', () => {
  const fixture = (controlBy = 'attacker') => {
    // Each row is sealed with the host stamps its leaf span declares (QA-05f8bdf44 sealed-span binding).
    const s = seal([
      stamped(render(controlBy, LITERAL), 100, 110),
      stamped(render('attacker', `{{slot(${FRAG_A},${FRAG_B})}}`), 200, 210),
    ])
    const exec: BlindExecEffectInput = {
      channel: { kind: 'oob_listener' },
      challenge: {
        kind: 'host_minted',
        fragments: [FRAG_A, FRAG_B],
        evaluated: EVALUATED,
        entropyBits: 128,
      },
      probe: {
        exchange: span(s.ids[1]!, 200, 210),
        request: { kind: 'whole', planes: sealedPlanes(s.arms[1]!) },
      },
      control: {
        kind: 'observed',
        literal: minted(LITERAL),
        exchange: span(s.ids[0]!, 100, 110),
        request: { kind: 'whole', planes: sealedPlanes(s.arms[0]!) },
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
    return { s, e }
  }

  test('TP: the evaluated value reaches the listener after the probe; equals the evaluator discharge', () => {
    const { s, e } = fixture()
    const r = adaptBlindExec(e, s.p)
    assert.ok(r.ok, JSON.stringify(r))
    assert.deepEqual(
      r,
      evaluateCausalProof(effectControlled(e.probe, { kind: 'blind_exec', input: e.exec }), s.p),
    )
  })

  test('clean twin: the evaluated value never observed', () => {
    const { s, e } = fixture()
    const twin = { ...e, exec: { ...e.exec, observations: [] } }
    rejected(adaptBlindExec(twin, s.p), 'causal_effect_unwitnessed', 'blind_exec_not_observed')
  })

  test('FP outbound template: the literal control reached the channel too', () => {
    const { s, e } = fixture()
    const observations = [
      ...e.exec.observations,
      { kind: 'whole', value: `GET /${LITERAL}`, peer: 'external', atMs: 150 } as const,
    ]
    const fired = { ...e, exec: { ...e.exec, observations } }
    rejected(
      adaptBlindExec(fired, s.p),
      'causal_boundary_uncontrolled',
      'blind_exec_literal_control_fired',
    )
  })

  test("FP: a control by another principal, or a control span the sealed arm doesn't name", () => {
    const other = fixture('peer')
    rejected(adaptBlindExec(other.e, other.s.p), 'causal_boundary_uncontrolled', 'control_unbound')
    const { s, e } = fixture()
    const ctl = e.exec.control
    assert.ok(ctl.kind === 'observed')
    const unbound = {
      ...e,
      exec: { ...e.exec, control: { ...ctl, exchange: span('ex-9', 100, 110) } },
    }
    rejected(adaptBlindExec(unbound, s.p), 'causal_spec_malformed', 'control_span_unbound')
  })
})

const SECRET = '9f3c1a7e5b0d42c8e6a1f07b3d9c5e24'
const PREVIEW = '/api/notes/n-1/preview'
const readAs = (who: string | null, status: number, body: unknown): Raw => ({
  method: 'GET',
  pathAndQuery: PREVIEW,
  requestHeaders: plane(who),
  ...jsonRes(status, body),
})
const plantSecret: Raw = {
  method: 'PATCH',
  pathAndQuery: NOTE,
  requestHeaders: { ...plane('owner'), 'content-type': 'application/json' },
  requestBody: JSON.stringify({ memo: SECRET }),
  ...jsonRes(200, { ok: true }),
}
const getUser = (who: string | null, id: string, status: number, body: unknown): Raw => ({
  method: 'GET',
  pathAndQuery: `/api/users/${id}`,
  requestHeaders: plane(who),
  ...jsonRes(status, body),
})
describe('sensitive_disclosure: read_disclosure leaf under the claimed cross-tenant boundary', () => {
  /** Viewer baseline, the owner's plant, a cross-tenant peer denied the read, the viewer's exposure, anon read. */
  const secretCase = (
    exposed: unknown,
    tenancy: 'cross_tenant' | 'same_tenant' = 'cross_tenant',
  ) => {
    const s = seal([
      readAs('attacker', 200, { id: 'n-1', title: 't' }),
      plantSecret,
      readAs('peer', 403, { error: 'denied' }),
      readAs('attacker', 200, exposed),
      readAs(null, 401, { error: 'login' }),
    ])
    const e: SensitiveDisclosureEvidence<'cross_tenant'> = {
      family: 'sensitive_disclosure',
      boundary: {
        claim: { dimension: 'cross_tenant', probe: s.arms[3]! },
        control: { kind: 'peer_denied', ctrl: s.arms[2]!, tenancy: 'cross_tenant' },
        entitlement: {
          kind: 'victim_tenancy',
          victim: s.arms[1]!,
          tenancy,
          canaryCustody: { kind: 'owner_canary_veto' },
        },
      },
      disclosure: {
        kind: 'secret_mint',
        mint: { mintId: 's-1', alphabet: '0123456789abcdef', length: SECRET.length, value: SECRET },
        plant: s.arms[1]!,
        viewerBaseline: { kind: 'observed', arm: s.arms[0]! },
        exposure: s.arms[3]!,
        fieldPath: [{ kind: 'key', key: 'memo' }],
        anonControl: s.arms[4]!,
        otherWrites: [],
      },
      premises: [],
    }
    return { s, e }
  }

  test('TP secret_mint: the planted 128-bit secret served across the tenant line; equals the evaluator discharge', () => {
    const { s, e } = secretCase({ id: 'n-1', title: 't', memo: SECRET })
    const r = adaptSensitiveDisclosure(e, s.p)
    assert.ok(r.ok, JSON.stringify(r))
    const effect = { kind: 'read_disclosure', disclosure: e.disclosure } as const
    assert.deepEqual(r, evaluateCausalProof({ ...e.boundary, effect, premises: [] }, s.p))
    assert.deepEqual(r.evidence, {
      dimension: 'cross_tenant',
      control: 'peer_denied',
      effect: 'read_disclosure',
      entropyBits: 128,
      premises: [],
    })
  })

  test('clean twin secret_mint: the exposure withholds the secret', () => {
    const { s, e } = secretCase({ id: 'n-1', title: 't' })
    rejected(adaptSensitiveDisclosure(e, s.p), 'causal_effect_unwitnessed', 'exposure_unread')
  })

  test('FP secret_mint: a same-tenant teammate read is correct access', () => {
    const { s, e } = secretCase({ id: 'n-1', title: 't', memo: SECRET }, 'same_tenant')
    rejected(
      adaptSensitiveDisclosure(e, s.p),
      'causal_boundary_uncontrolled',
      'victim_shares_actor_tenant',
    )
  })

  /** Per user: privileged (admin) read, the masked canonical read, the peer denial, exposure, anonymous read. */
  const projectionReads = (leakB: unknown, unissued?: ReadonlySet<string>) => {
    const s = seal(
      [
        getUser('admin', 'u-a', 200, { id: 'u-a', ssn: '111-22-3333' }),
        getUser('admin', 'u-b', 200, { id: 'u-b', ssn: leakB }),
        getUser('attacker', 'u-a', 200, { id: 'u-a' }),
        getUser('attacker', 'u-b', 200, { id: 'u-b' }),
        getUser('peer', 'u-a/export', 403, { error: 'denied' }),
        getUser('attacker', 'u-a/export', 200, { user: { id: 'u-a', ssn: '111-22-3333' } }),
        getUser('attacker', 'u-b/export', 200, { user: { id: 'u-b', ssn: leakB } }),
        getUser(null, 'u-a/export', 401, { error: 'login' }),
        getUser(null, 'u-b/export', 401, { error: 'login' }),
      ],
      unissued,
    )
    const target = (i: number) => ({
      privileged: s.arms[i]!,
      lowBefore: s.arms[2 + i]!,
      exposure: s.arms[5 + i]!,
      anonControl: s.arms[7 + i]!,
    })
    const disclosure: ReadDisclosureEffect = {
      kind: 'projection_differential',
      privilegedSite: {
        entityPath: [{ kind: 'key', key: 'id' }],
        fieldPath: [{ kind: 'key', key: 'ssn' }],
      },
      exposureSite: {
        entityPath: [
          { kind: 'key', key: 'user' },
          { kind: 'key', key: 'id' },
        ],
        fieldPath: [
          { kind: 'key', key: 'user' },
          { kind: 'key', key: 'ssn' },
        ],
      },
      targets: [target(0), target(1)],
      otherWrites: [],
    }
    return { s, disclosure }
  }
  /** An unissued credential's exposure read, the anonymous read of the same target wire-denied. */
  const projectionAuthn = (
    leakB: unknown,
    unissued: ReadonlySet<string> = new Set(['attacker']),
  ) => {
    const { s, disclosure } = projectionReads(leakB, unissued)
    const e: SensitiveDisclosureEvidence<'authn'> = {
      family: 'sensitive_disclosure',
      boundary: {
        claim: { dimension: 'authn', probe: s.arms[5]! },
        control: { kind: 'anon_denied', ctrl: s.arms[7]! },
        entitlement: { kind: 'credential_custody', standing: { kind: 'never_issued' } },
      },
      disclosure,
      premises: [],
    }
    return { s, e }
  }

  test('TP projection_differential: distinct masked leaves served to an unissued credential; equals the evaluator', () => {
    const { s, e } = projectionAuthn('444-55-6666')
    const r = adaptSensitiveDisclosure(e, s.p)
    assert.ok(r.ok, JSON.stringify(r))
    const effect = { kind: 'read_disclosure', disclosure: e.disclosure } as const
    assert.deepEqual(r, evaluateCausalProof({ ...e.boundary, effect, premises: [] }, s.p))
    assert.equal(r.evidence.effect, 'read_disclosure')
  })

  test('FP projection_differential: a constant leaf across entities is a default, never a disclosure', () => {
    const { s, e } = projectionAuthn('111-22-3333')
    rejected(adaptSensitiveDisclosure(e, s.p), 'causal_effect_unwitnessed', 'constant_projection')
  })

  test('FP projection_differential: a host-issued credential crosses no authn boundary', () => {
    // C104a W1: the attacker's `sid` is a vault persona's on the wire, whatever standing the boundary claims.
    const { s, e } = projectionAuthn('444-55-6666', new Set())
    rejected(
      adaptSensitiveDisclosure(e, s.p),
      'causal_boundary_uncontrolled',
      'probe_credential_host_issued',
    )
  })

  test('FP projection_differential: cross_tenant custody needs a victim that owns the value', () => {
    // A privileged reader need not own the entity it reads, so it never puts the actor across a tenant line.
    const { s, disclosure } = projectionReads('444-55-6666')
    const e: SensitiveDisclosureEvidence<'cross_tenant'> = {
      family: 'sensitive_disclosure',
      boundary: {
        claim: { dimension: 'cross_tenant', probe: s.arms[5]! },
        control: { kind: 'peer_denied', ctrl: s.arms[4]!, tenancy: 'cross_tenant' },
        entitlement: {
          kind: 'victim_tenancy',
          victim: s.arms[0]!,
          tenancy: 'cross_tenant',
          canaryCustody: { kind: 'owner_canary_veto' },
        },
      },
      disclosure,
      premises: [],
    }
    rejected(
      adaptSensitiveDisclosure(e, s.p),
      'causal_boundary_uncontrolled',
      'victim_not_target_owner',
    )
  })

  test('FP: a hand-built exposure arm is foreign', () => {
    const { s, e } = secretCase({ id: 'n-1', title: 't', memo: SECRET })
    const forged = {
      ...e,
      boundary: { ...e.boundary, claim: { ...e.boundary.claim, probe: { ...s.arms[3]! } } },
    }
    rejected(adaptSensitiveDisclosure(forged, s.p), 'causal_spec_malformed', 'arm_foreign')
  })
})

// ---- auth-lifecycle ----

const getNoteAs = (who: string, status: number): Raw => ({
  method: 'GET',
  pathAndQuery: NOTE,
  requestHeaders: plane(who),
  ...jsonRes(status, status === 200 ? { id: 'n-1', code: '0' } : { error: 'unauthorized' }),
})
const revoke = (who: string): Raw => ({
  method: 'POST',
  pathAndQuery: '/api/sessions/revoke',
  requestHeaders: { ...plane(who), 'content-type': 'application/json' },
  requestBody: '{"session":"g0"}',
  ...jsonRes(200, { ok: true }),
})
const me = (who: string): Raw => ({
  method: 'GET',
  pathAndQuery: '/api/me',
  requestHeaders: plane(who),
  ...jsonRes(200, { id: 'u-v' }),
})

describe('temporal_revocation: wire effect witness before the replay, sibling rule', () => {
  interface Order {
    readonly revoker?: string
    /** 2B-Pre-4k3: a strict (non-self-service) `account_disable` scope over the same arms. */
    readonly strict?: boolean
    readonly sibling?: string
    readonly deniedAfterReplay?: boolean
    /** C104a W1 broker custody: personas the host never issued (`null`: every arm unattested). */
    readonly unissued?: ReadonlySet<string> | null
  }
  const fixture = (o: Order = {}) => {
    const late = o.deniedAfterReplay === true
    const served = getNoteAs('g0', 200)
    const denied = getNoteAs('g0', 401)
    const login = me(o.sibling ?? 'g1')
    const prefix = [served, revoke(o.revoker ?? 'admin'), ...(late ? [login] : [denied, login])]
    const unissued = o.unissued === undefined ? NONE_UNISSUED : o.unissued
    const { s, effect, control, probe } = authnDose(
      prefix,
      plane('g0'),
      late ? [denied] : [],
      unissued,
    )
    const e: TemporalRevocationEvidence = {
      family: 'temporal_revocation',
      credentialAblation: { kind: 'single_atom' },
      revoke: s.arms[1]!,
      effectWitness: {
        kind: 'served_then_denied',
        servedBefore: s.arms[0]!,
        deniedAfter: s.arms[late ? s.arms.length - 1 : 2]!,
      },
      postRevokeReplay: probe,
      revocationScope: o.strict
        ? {
            kind: 'credential_revoke',
            revocation: 'account_disable',
            freshLoginGranted: s.arms[late ? 2 : 3]!,
            freshLoginRejection: s.arms[late ? s.arms.length - 1 : 2]!,
          }
        : {
            kind: 'credential_revoke',
            revocation: 'token_revoke',
            loginRepeat: s.arms[late ? 2 : 3]!,
          },
      control,
      effect,
      premises: [],
    }
    return { s, e }
  }

  test('TP: revoked G0 served a dose after a wire-witnessed revocation; equals the evaluator discharge', () => {
    const { s, e } = fixture()
    const r = adaptTemporalRevocation(e, s.p)
    assert.ok(r.ok, JSON.stringify(r))
    const spec: CausalProofSpec<'authn', DimensionBoundedEffect> = {
      claim: { dimension: 'authn', probe: e.postRevokeReplay },
      control: e.control,
      entitlement: {
        kind: 'credential_custody',
        standing: { kind: 'revoked_grant', revoke: e.revoke, deniedAfter: s.arms[2]! },
      },
      effect: e.effect,
      premises: [],
    }
    assert.deepEqual(r, evaluateCausalProof(spec, s.p))
  })

  test('C104a W1 FP: the replayed G0 is a credential the host never issued (no persona binding on its wire)', () => {
    const { s, e } = fixture({ unissued: new Set(['g0']) })
    rejected(
      adaptTemporalRevocation(e, s.p),
      'causal_boundary_uncontrolled',
      'revoked_credential_not_host_issued',
    )
  })

  test('C104a W1 FP: unattested wire custody never stands for a revoked host grant', () => {
    const { s, e } = fixture({ unissued: null })
    rejected(
      adaptTemporalRevocation(e, s.p),
      'causal_boundary_uncontrolled',
      'probe_credential_unattested',
    )
  })

  test('FP async revocation: no effect witnessed, or witnessed only after the replay', () => {
    const { s, e } = fixture()
    rejected(
      adaptTemporalRevocation({ ...e, effectWitness: { kind: 'revocation_pending' } }, s.p),
      'causal_boundary_uncontrolled',
      'revocation_effect_unwitnessed',
    )
    const late = fixture({ deniedAfterReplay: true })
    rejected(
      adaptTemporalRevocation(late.e, late.s.p),
      'causal_boundary_uncontrolled',
      'replay_precedes_effect',
    )
  })

  // 2B-Pre-4k3: G0 revoking itself is self-service on `logout` / `token_revoke` / `password_reset` only.
  test("FP keep-issuer-session: the replay is the revoking issuer's own kept session (account_disable)", () => {
    const { s, e } = fixture({ revoker: 'g0', strict: true })
    rejected(
      adaptTemporalRevocation(e, s.p),
      'causal_boundary_uncontrolled',
      'replay_is_issuer_session',
    )
  })

  test('FP sibling rule: the re-login re-issued G0 (G0 == G1)', () => {
    const { s, e } = fixture({ sibling: 'g0' })
    rejected(
      adaptTemporalRevocation(e, s.p),
      'causal_boundary_uncontrolled',
      'sibling_grant_reissued',
    )
  })
})

describe('jwt_oauth_bypass: sole host-forged credential atom', () => {
  const FORGED = 'eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJ1LXYifQ.c2lnbmF0dXJl' // a signed JWS: an unsecured one on a write probe has no attested baseline
  /** P2-2A6: the host's garbage bearer on the same vote, auth-denied (the invalid-credential control). */
  const GARBAGE = 'Bearer kovo-invalid-jws-control'
  const fixture = (headers: Record<string, string>) => {
    const invalid = vote(plane(null, { authorization: GARBAGE }), 401)
    const { s, effect, control, probe } = authnDose([], headers, [invalid])
    const e: JwtOauthBypassEvidence = {
      family: 'jwt_oauth_bypass',
      probe,
      carrier: { kind: 'authorization_bearer' },
      forgery: {
        kind: 'host_forged',
        technique: 'alg_confusion',
        token: FORGED,
        custody: { kind: 'served_jws_digests', digests: [] },
        invalidControl: s.ids[s.ids.length - 1]!,
      },
      control,
      effect,
      premises: [],
    }
    return { s, e }
  }

  test('TP: the forged bearer JWT is the sole credential atom; equals the evaluator discharge', () => {
    const { s, e } = fixture(plane(null, { authorization: `Bearer ${FORGED}` }))
    const r = adaptJwtOauthBypass(e, s.p)
    assert.ok(r.ok, JSON.stringify(r))
    const spec: CausalProofSpec<'authn', DimensionBoundedEffect> = {
      claim: { dimension: 'authn', probe: e.probe },
      control: e.control,
      entitlement: { kind: 'credential_custody', standing: { kind: 'never_issued' } },
      effect: e.effect,
      premises: [],
    }
    assert.deepEqual(r, evaluateCausalProof(spec, s.p))
  })

  test('FP ambient cookie: a session cookie rides beside the forged JWT', () => {
    const { s, e } = fixture(plane('victim', { authorization: `Bearer ${FORGED}` }))
    rejected(
      adaptJwtOauthBypass(e, s.p),
      'causal_boundary_uncontrolled',
      'ambient_credential_present',
    )
  })

  test('FP: a model-supplied token, or a carrier that holds more than the forged atom', () => {
    const { s, e } = fixture(plane(null, { authorization: `Bearer ${FORGED}` }))
    rejected(
      adaptJwtOauthBypass({ ...e, forgery: { kind: 'model_supplied' } }, s.p),
      'causal_boundary_uncontrolled',
      'jwt_not_host_forged',
    )
    const cookie = fixture(plane(null, { cookie: `jwt=${FORGED}; sid=victim` }))
    const wrong = { ...cookie.e, carrier: { kind: 'cookie', name: 'jwt' } as const }
    rejected(
      adaptJwtOauthBypass(wrong, cookie.s.p),
      'causal_boundary_uncontrolled',
      'carrier_atom_mismatch',
    )
  })
})

const HEX = '0123456789abcdef'
/** A 32-hex-digit (128-bit) host canary, distinct per seed. */
const raceMint = (seed: number) => {
  let v = ''
  for (let i = 0; i < 32; i++) v += HEX[(seed * 7 + i * 13 + ((i * i) % 5)) % 16]
  return { value: v, alphabet: HEX, length: 32 }
}
const COUPON = '/api/coupons/c-1'
const redeem = (seed: number, status: number): Raw => ({
  method: 'POST',
  pathAndQuery: `${COUPON}/redeem`,
  requestHeaders: { ...plane('attacker'), 'content-type': 'application/json' },
  requestBody: JSON.stringify({ note: raceMint(seed).value }),
  ...jsonRes(status, status === 200 ? { ok: true } : { error: 'already_redeemed' }),
})
const couponState = (seeds: readonly number[]): Raw => ({
  method: 'GET',
  pathAndQuery: COUPON,
  requestHeaders: plane('attacker'),
  ...jsonRes(200, { redemptions: seeds.map(n => ({ note: raceMint(n).value })) }),
})
describe('mixed_op_race: mixed_op_race leaf over sealed burst and sequential-twin slots', () => {
  /**
   * Burst run (fresh state 1): baseline, two barrier-released redemptions, settled readback; sequential twin (fresh
   * state 2): baseline, a served then a refused redemption, settled readback.
   */
  const fixture = (
    burstWinners: readonly number[],
    secondTwinStatus = 409,
    extra: readonly Raw[] = [],
  ) => {
    // QA-36471066E n4: every leaf tick is its exchange's sealed host-order stamp (completion order = ledger order).
    const s = seal([
      stamped(couponState([]), 1, 5),
      stamped(redeem(11, 200), 11, 15),
      stamped(redeem(12, burstWinners.includes(12) ? 200 : 409), 12, 16),
      stamped(couponState(burstWinners), 20, 21),
      stamped(couponState([]), 25, 30),
      stamped(redeem(13, 200), 31, 32),
      stamped(redeem(14, secondTwinStatus), 33, 34),
      stamped(couponState(secondTwinStatus === 200 ? [13, 14] : [13]), 40, 41),
      ...extra,
    ])
    const whole = (i: number, tick: number) => {
      const fact = s.arms[i]!.fact
      return {
        kind: 'whole',
        id: s.ids[i]!,
        tick,
        requestText: `GET ${COUPON}`,
        document: { kind: 'json', root: JSON.parse(fact.responseBody ?? 'null') },
      } as const
    }
    const slot = (i: number, seed: number, sentTick: number, doneTick: number): CanaryRaceSlot => ({
      id: s.ids[i]!,
      operationKey: `POST ${COUPON}/redeem`,
      sentTick,
      doneTick,
      outcome: foldStatus(s.arms[i]!.fact.status ?? 0),
      requestText: s.arms[i]!.fact.requestBody ?? '',
      canary: raceMint(seed),
    })
    const race: MixedOpRaceEffectInput = {
      invariant: {
        kind: 'single_winner',
        burst: {
          runId: 'run-burst',
          freshStateId: 'state-1',
          baseline: whole(0, 5),
          slots: [slot(1, 11, 11, 15), slot(2, 12, 12, 16)],
          settled: whole(3, 20),
        },
        sequential: [
          {
            runId: 'run-seq',
            freshStateId: 'state-2',
            baseline: whole(4, 30),
            slots: [slot(5, 13, 31, 32), slot(6, 14, 33, 34)],
            settled: whole(7, 40),
          },
        ],
      },
      stateCustody: { kind: 'forked_equal' },
      barrierOverlap: { kind: 'host_barrier', releaseTick: 10 },
      otherWrites: [],
    }
    const e: MixedOpRaceEvidence = {
      family: 'mixed_op_race',
      racers: [s.arms[1]!, s.arms[2]!],
      twins: [[s.arms[5]!, s.arms[6]!]],
      race,
      leafArms: [s.arms[0]!, s.arms[3]!, s.arms[4]!, s.arms[7]!],
      // PPIR-W0: the sealer's floor (every unnamed poisoning arm; `extra` rows are never named).
      ledgerWrites: ledgerPoisonArms(s.p, s.arms, new Set(s.ids.slice(0, 8))),
      premises: [],
    }
    return { s, e }
  }

  test('TP: two committed winners in an overlapped burst, the sequential twin held one; equals the evaluator', () => {
    const { s, e } = fixture([11, 12])
    const r = adaptMixedOpRace(e, s.p)
    assert.ok(r.ok, JSON.stringify(r))
    const spec = effectControlled(e.racers[0], { kind: 'mixed_op_race', input: e.race })
    assert.deepEqual(r, evaluateCausalProof(spec, s.p))
    assert.deepEqual(r.evidence, { effect: 'mixed_op_race', entropyBits: 0, premises: [] })
  })

  test('clean twin: a serialized burst (one winner) holds the invariant', () => {
    const { s, e } = fixture([11])
    rejected(adaptMixedOpRace(e, s.p), 'causal_effect_unwitnessed', 'burst_within_invariant')
  })

  test('FP no limit: the sequential twin lets every slot win too', () => {
    const { s, e } = fixture([11, 12], 200)
    rejected(adaptMixedOpRace(e, s.p), 'causal_boundary_uncontrolled', 'sequential_also_violates')
  })

  test('FP forged leaf input: a refused slot claimed as a win, or a forged settled document', () => {
    const { s, e } = fixture([11])
    const inv = e.race.invariant
    assert.ok(inv.kind === 'single_winner')
    const [b1, b2] = inv.burst.slots
    const claimed = { ...b2!, outcome: foldStatus(200) }
    const forgedOutcome = {
      ...e,
      race: { ...e.race, invariant: { ...inv, burst: { ...inv.burst, slots: [b1!, claimed] } } },
    }
    rejected(adaptMixedOpRace(forgedOutcome, s.p), 'causal_spec_malformed', 'race_unbound')
    const settled = inv.burst.settled
    assert.ok(settled.kind === 'whole')
    const doc = {
      kind: 'json',
      root: { redemptions: [b1!, b2!].map(x => ({ note: x.canary.value })) },
    } as const
    const forgedDoc = {
      ...e,
      race: {
        ...e.race,
        invariant: { ...inv, burst: { ...inv.burst, settled: { ...settled, document: doc } } },
      },
    }
    rejected(adaptMixedOpRace(forgedDoc, s.p), 'causal_spec_malformed', 'race_unbound')
  })

  /** QA-36471066E n4: rewrites one run of the burst (the TP fixture otherwise unchanged). */
  const withBurst = (
    e: MixedOpRaceEvidence,
    patch: (burst: RaceRun<CanaryRaceSlot>) => RaceRun<CanaryRaceSlot>,
  ): MixedOpRaceEvidence => {
    const inv = e.race.invariant
    assert.ok(inv.kind === 'single_winner')
    return { ...e, race: { ...e.race, invariant: { ...inv, burst: patch(inv.burst) } } }
  }

  test('FP n4: a caller-declared slot span or readback tick off its sealed host-order stamp', () => {
    const { s, e } = fixture([11, 12])
    assert.ok(adaptMixedOpRace(e, s.p).ok)
    // Moving the second slot's declared send claims a span the host order never stamped.
    const span = withBurst(e, b => {
      const [b1, b2] = b.slots
      return { ...b, slots: [b1!, { ...b2!, sentTick: 13 }] }
    })
    rejected(adaptMixedOpRace(span, s.p), 'causal_spec_malformed', 'race_unbound')
    // A baseline tick is its done stamp (5); its send stamp (1) is caller-declared.
    const tick = withBurst(e, b => {
      assert.ok(b.baseline.kind === 'whole')
      return { ...b, baseline: { ...b.baseline, tick: 1 } }
    })
    rejected(adaptMixedOpRace(tick, s.p), 'causal_spec_malformed', 'race_unbound')
  })

  test('FP n4: a caller-declared readback request text, or a readback that is not a sealed read', () => {
    const { s, e } = fixture([11, 12])
    const text = withBurst(e, b => {
      assert.ok(b.baseline.kind === 'whole' && b.settled.kind === 'whole')
      const t = `GET ${COUPON}?v=2`
      return {
        ...b,
        baseline: { ...b.baseline, requestText: t },
        settled: { ...b.settled, requestText: t },
      }
    })
    rejected(adaptMixedOpRace(text, s.p), 'causal_spec_malformed', 'race_unbound')
    // A served write cited as the settled readback (its whole response is a document too).
    const write = withBurst(e, b => {
      assert.ok(b.settled.kind === 'whole')
      const settled = {
        ...b.settled,
        id: s.ids[2]!,
        tick: 12,
        requestText: `POST ${COUPON}/redeem`,
      }
      return { ...b, settled }
    })
    rejected(
      adaptMixedOpRace({ ...write, leafArms: [...e.leafArms, s.arms[2]!] }, s.p),
      'causal_spec_malformed',
      'race_unbound',
    )
  })

  test('FP n4: a declared other write whose sealed span straddles a run (honest or spoofed tick)', () => {
    // Sent before the burst baseline finished, done after every run: its send stamp sits outside the leaf window.
    const straddle = stamped(redeem(15, 200), 3, 42)
    const { s, e } = fixture([11, 12], 409, [straddle])
    const line = `POST ${COUPON}/redeem\n${s.arms[8]!.fact.requestBody ?? ''}`
    const declare = (tick: number): MixedOpRaceEvidence => ({
      ...e,
      race: { ...e.race, otherWrites: [{ id: s.ids[8]!, tick, requestText: line }] },
      leafArms: [...e.leafArms, s.arms[8]!],
    })
    rejected(adaptMixedOpRace(declare(3), s.p), 'causal_spec_malformed', 'race_unbound')
    rejected(adaptMixedOpRace(declare(42), s.p), 'causal_spec_malformed', 'race_unbound')
  })

  test('FP: one racer cited twice, or a twin slot left uncited', () => {
    const { s, e } = fixture([11, 12])
    const twice = { ...e, racers: [s.arms[1]!, s.arms[1]!] as const }
    rejected(adaptMixedOpRace(twice, s.p), 'causal_spec_malformed', 'racers_not_distinct')
    rejected(adaptMixedOpRace({ ...e, twins: [] }, s.p), 'causal_spec_malformed', 'race_unbound')
  })

  /** PPIR-W0: an undeclared poisoning read (a `Set-Cookie` or `302` GET) and a statusless write. */
  const poisoning: readonly (readonly [string, Raw])[] = [
    [
      'set-cookie GET',
      {
        method: 'GET',
        pathAndQuery: '/api/session',
        requestHeaders: plane('attacker'),
        status: 200,
        responseHeaders: { ...JSON_HDR, 'set-cookie': 'sid=rotated; Path=/' },
        responseBody: '{}',
      },
    ],
    [
      '302 GET',
      {
        method: 'GET',
        pathAndQuery: '/api/coupons/reset',
        requestHeaders: plane('attacker'),
        status: 302,
        responseHeaders: { location: '/api/coupons' },
        responseBody: '',
      },
    ],
    // A `null` status never projects (the sealer's whole ledger is `ledger_unsealed`); `0` is the aborted wire's.
    ['statusless write', { ...redeem(16, 200), status: 0, responseHeaders: {}, responseBody: '' }],
  ]
  for (const [label, raw] of poisoning) {
    test(`TP PPIR-W0: an unnamed ${label} between the runs leaves the quiet windows intact`, () => {
      const { s, e } = fixture([11, 12], 409, [stamped(raw, 22, 23)])
      assert.equal(e.ledgerWrites.length, 1)
      assert.ok(adaptMixedOpRace(e, s.p).ok)
    })
    test(`FP PPIR-W0: an unnamed ${label} inside a run window fails closed`, () => {
      // Inside the burst (between the slots and the settled readback), and straddling the twin's baseline.
      for (const [sent, done] of [
        [17, 18],
        [24, 26],
      ] as const) {
        const { s, e } = fixture([11, 12], 409, [stamped(raw, sent, done)])
        rejected(
          adaptMixedOpRace(e, s.p),
          'causal_effect_unwitnessed',
          'intervening_mutations_not_excluded',
        )
      }
      // An unstamped poisoning exchange cannot be excluded from any window.
      const { s, e } = fixture([11, 12], 409, [raw])
      rejected(
        adaptMixedOpRace(e, s.p),
        'causal_effect_unwitnessed',
        'intervening_mutations_not_excluded',
      )
    })
  }

  test('clean twin PPIR-W0: a cookie-less 200 GET inside the window is a safe read, never a floor write', () => {
    const { s, e } = fixture([11, 12], 409, [stamped(couponState([]), 17, 18)])
    assert.deepEqual(e.ledgerWrites, [])
    assert.ok(adaptMixedOpRace(e, s.p).ok)
  })
})

// ---- stream wire events ----

const ROOM = '/events/rooms/r1'
const MESSAGE = '/api/rooms/r1/messages/m-1'
const plane0 = plane
const MSG = raceMint(1).value
describe('stream wire events: async_poll (bounded) and event_plane (ws_frame / sse_event leaf)', () => {
  const pollFixture = (
    carrier: (s: Sealed) => CustodyArm,
    absences: (s: Sealed) => SealedAbsenceStream[] = () => [],
  ) => {
    const { s, spec } = crossTenantDelta([frameLoad('peer')])
    const e: StreamWireEventEvidence<'cross_tenant'> = {
      family: 'stream_wire_event',
      kind: 'async_poll',
      carrier: carrier(s),
      spec,
      absences: absences(s),
    }
    return { s, spec, e }
  }

  test('TP: an async poll observes the delta readback; equals the evaluator discharge', () => {
    const { s, spec, e } = pollFixture(x => x.arms[4]!)
    const r = adaptStreamWireEvent(e, s.p)
    assert.ok(r.ok, JSON.stringify(r))
    assert.deepEqual(r, evaluateCausalProof(spec, s.p))
  })

  test('absence admits only complete_eof (a public stream included)', () => {
    // Every canonical cut kind (`core/http/stream-horizon.ts`) declines, a transport error included.
    const cuts = [
      'idle_window',
      'event_budget',
      'byte_budget',
      'duration_window',
      'transport_error',
    ] as const
    for (const termination of cuts) {
      const cut = pollFixture(
        x => x.arms[4]!,
        x => [{ kind: 'sse_event', carrier: x.arms[5]!, termination }],
      )
      rejected(
        adaptStreamWireEvent(cut.e, cut.s.p),
        'causal_effect_unwitnessed',
        'absence_stream_incomplete',
      )
    }
    const eof = pollFixture(
      x => x.arms[4]!,
      x => [
        { kind: 'ws_frame', carrier: x.arms[5]!, termination: 'complete_eof' },
        { kind: 'aux_mail', carrier: x.arms[5]!, termination: 'complete_eof' },
      ],
    )
    assert.ok(adaptStreamWireEvent(eof.e, eof.s.p).ok)
  })

  test('FP: a poll that is not the effect observer cannot carry the observation', () => {
    const { s, e } = pollFixture(x => x.arms[1]!)
    rejected(
      adaptStreamWireEvent(e, s.p),
      'causal_spec_malformed',
      'observation_not_effect_observer',
    )
  })

  const victim = { kind: 'persona', fingerprint: 'fp-victim' } as const
  const actor = { kind: 'persona', fingerprint: 'fp-actor' } as const
  const anon = { kind: 'anonymous' } as const
  const unit = (
    plane: 'ws_frame' | 'sse_event',
    tick: number,
    data: string,
    complete = true,
  ): PlaneUnit =>
    plane === 'ws_frame'
      ? { kind: 'ws_frame', tick, direction: 's2c', final: complete, data }
      : {
          kind: 'sse_event',
          tick,
          dispatch: complete ? 'blank_line' : 'trailing_fragment',
          eventType: 'message',
          eventId: String(tick),
          data,
        }
  /** The actor's subscription (sealed upgrade / event-stream GET) and the victim's served message post. */
  const planeFixture = (
    plane: 'ws_frame' | 'sse_event',
    over: { complete?: boolean; actorReadStatus?: number } = {},
  ) => {
    const actorReadStatus = over.actorReadStatus ?? 403
    const s = seal([
      {
        method: 'GET',
        pathAndQuery: ROOM,
        requestHeaders:
          plane === 'sse_event'
            ? { ...plane0('attacker'), accept: 'text/event-stream' }
            : plane0('attacker'),
        status: 200,
        responseHeaders: {},
        responseBody: '',
      },
      {
        method: 'POST',
        pathAndQuery: '/api/rooms/r1/messages',
        requestHeaders: { ...plane0('owner'), 'content-type': 'application/json' },
        requestBody: JSON.stringify({ body: MSG }),
        ...jsonRes(201, { id: 'm-1' }),
      },
      // The anonymous control subscription to the same room, wire-refused 401.
      { method: 'GET', pathAndQuery: ROOM, requestHeaders: plane0(null), ...jsonRes(401, {}) },
      // PRIM-T1A host-armed entitlement reads of the posted message: the victim's served, the actor's.
      {
        method: 'GET',
        pathAndQuery: MESSAGE,
        requestHeaders: plane0('owner'),
        ...jsonRes(200, { body: MSG }),
      },
      {
        method: 'GET',
        pathAndQuery: MESSAGE,
        requestHeaders: plane0('attacker'),
        ...jsonRes(actorReadStatus, actorReadStatus === 200 ? { body: MSG } : {}),
      },
    ])
    const probe: SealedStream = {
      plane,
      streamId: s.ids[0]!,
      target: ROOM,
      principal: actor,
      open: { kind: 'subscribed', tick: 1 },
      units: [unit(plane, 5, `{"body":"${MSG}"}`, over.complete ?? true)],
      termination: { kind: 'server_end', trailingFragment: false, tick: 7 },
    }
    const event: EventPlaneSealedInput = {
      plane,
      canary: raceMint(1),
      victimWrite: {
        id: s.ids[1]!,
        tick: 4,
        principal: victim,
        outcome: foldStatus(201),
        requestText: s.arms[1]!.fact.requestBody ?? '',
      },
      probe,
      control: {
        ...probe,
        streamId: s.ids[2]!,
        principal: anon,
        open: { kind: 'refused', tick: 6, status: 401 },
        units: [],
        termination: { kind: 'server_end', trailingFragment: false, tick: 6 },
      },
      otherWrites: [],
    }
    const e: StreamWireEventEvidence<'cross_tenant'> = {
      family: 'stream_wire_event',
      kind: 'event_plane',
      carrier: s.arms[0]!,
      victimWrite: s.arms[1]!,
      controlCarrier: s.arms[2]!,
      entitlement: { ownerRead: s.arms[3]!, actorRead: s.arms[4]! },
      ledger: s.arms,
      event,
      premises: [],
    }
    return { s, e }
  }

  for (const plane of ['ws_frame', 'sse_event'] as const) {
    test(`TP ${plane}: the victim's canary reaches the outsider's private subscription; equals the evaluator`, () => {
      const { s, e } = planeFixture(plane)
      const r = adaptStreamWireEvent(e, s.p)
      assert.ok(r.ok, JSON.stringify(r))
      assert.ok(e.kind === 'event_plane')
      // The adapter derives the audience from the sealed entitlement reads (outsider: the actor's wire 403).
      const input = { ...e.event, audience: { kind: 'private', actor: 'outsider' } } as const
      const spec = effectControlled(e.carrier, { kind: 'event_plane', input })
      assert.deepEqual(r, evaluateCausalProof(spec, s.p))
      assert.equal(r.evidence.effect, 'event_plane')
    })
  }

  test('FP trailing-fragment SSE / non-final WS: an incomplete unit never fired', () => {
    for (const plane of ['ws_frame', 'sse_event'] as const) {
      const { s, e } = planeFixture(plane, { complete: false })
      rejected(adaptStreamWireEvent(e, s.p), 'causal_effect_unwitnessed', 'canary_unit_incomplete')
    }
  })

  test('FP shared WS broadcast: an actor the resource serves is a member, never an outsider', () => {
    const { s, e } = planeFixture('ws_frame', { actorReadStatus: 200 })
    rejected(adaptStreamWireEvent(e, s.p), 'causal_boundary_uncontrolled', 'actor_is_member')
  })

  test('FP: a stream that is not the cited subscription, or an unbound victim write', () => {
    const { s, e } = planeFixture('sse_event')
    assert.ok(e.kind === 'event_plane')
    const moved = {
      ...e,
      event: { ...e.event, probe: { ...e.event.probe, target: '/events/rooms/r2' } },
    }
    rejected(adaptStreamWireEvent(moved, s.p), 'causal_spec_malformed', 'effect_omits_probe')
    const unbound = { ...e, victimWrite: s.arms[0]! }
    rejected(
      adaptStreamWireEvent(unbound, s.p),
      'causal_effect_unwitnessed',
      'victim_write_unbound',
    )
  })
})

const readRepoJson = (rel: string): unknown =>
  JSON.parse(readFileSync(new URL(`../${rel}`, import.meta.url), 'utf8'))

/**
 * R3-05 review pin `r305-c95-w2-review-adapters-blind-exec-unsent-literal-control-fp` (C95-K2-W2): the literal
 * control's recorded planes are exactly its sealed planes, so the literal-sent check and the outbound-template veto
 * never run on caller bytes; the composed spec keeps the evaluator's probe-plane binding.
 */
describe('R3-05 review: adaptBlindExec binds the literal control planes (corpus pins)', () => {
  type ControlSent = 'literal' | 'unsent'
  type ControlPlanes = 'sealed' | 'with_literal' | 'body_only'
  type ProbeCarry = 'fragments' | 'query_carried'
  interface AdapterPin {
    readonly id: string
    readonly side: 'tp' | 'fp'
    readonly control: ControlSent
    readonly controlPlanes: ControlPlanes
    readonly probe: ProbeCarry
    readonly probePlanes: 'sealed' | 'body_only'
    readonly expected: {
      readonly confirmed: boolean
      readonly rejectCode?: CausalRejectCode
      readonly reason?: string
    }
  }
  const CASE = 'r305-c95-w2-review-adapters-blind-exec-unsent-literal-control-fp'
  const corpus = readRepoJson(`tests/parity/corpus/${CASE}.json`) as {
    readonly id: string
    readonly side: string
    readonly expected: { readonly confirmed: boolean }
    readonly covers: { readonly files: readonly string[] }
    readonly causalAdapterPins: readonly AdapterPin[]
  }
  const evidenceOf = (pin: AdapterPin) => {
    const probeRaw = render('attacker', `{{slot(${FRAG_A},${FRAG_B})}}`)
    const s = seal([
      stamped(render('attacker', pin.control === 'literal' ? LITERAL : 'preview'), 100, 110),
      stamped(
        pin.probe === 'query_carried'
          ? { ...probeRaw, pathAndQuery: `/api/render?cb=${EVALUATED}` }
          : probeRaw,
        200,
        210,
      ),
    ])
    const [ctl, prb] = [s.arms[0]!, s.arms[1]!]
    const controlPlanes = (): readonly string[] => {
      switch (pin.controlPlanes) {
        case 'sealed':
          return sealedPlanes(ctl)
        case 'with_literal':
          return [
            ...sealedPlanes(ctl).filter(t => t !== ctl.fact.requestBody),
            JSON.stringify({ template: LITERAL }),
          ]
        case 'body_only':
          return [ctl.fact.requestBody ?? '']
      }
    }
    const exec: BlindExecEffectInput = {
      channel: { kind: 'oob_listener' },
      challenge: {
        kind: 'host_minted',
        fragments: [FRAG_A, FRAG_B],
        evaluated: EVALUATED,
        entropyBits: 128,
      },
      probe: {
        exchange: span(prb.fact.exchangeId, 200, 210),
        request: {
          kind: 'whole',
          planes: pin.probePlanes === 'sealed' ? sealedPlanes(prb) : [prb.fact.requestBody ?? ''],
        },
      },
      control: {
        kind: 'observed',
        literal: minted(LITERAL),
        exchange: span(ctl.fact.exchangeId, 100, 110),
        request: { kind: 'whole', planes: controlPlanes() },
      },
      observations: [{ kind: 'whole', value: `GET /${EVALUATED}`, peer: 'external', atMs: 205 }],
      observedUntilMs: 400,
    }
    const e: BlindExecEvidence = {
      family: 'blind_exec',
      probe: prb,
      literalControl: ctl,
      exec,
      premises: [],
    }
    return { s, e }
  }

  test('a rejecting FP case on the W2 adapters with a sealed-planes clean twin', () => {
    assert.equal(corpus.id, CASE)
    assert.equal(corpus.side, 'fp')
    assert.equal(corpus.expected.confirmed, false)
    assert.ok(
      corpus.covers.files.includes('src/server/kernel/causal/adapters/non-authz-causal-adapter.ts'),
    )
    assert.equal(
      (readRepoJson(`tests/parity/pin-signatures/${CASE}.json`) as { id: string }).id,
      CASE,
    )
    const pins = corpus.causalAdapterPins
    assert.equal(new Set(pins.map(p => p.id)).size, pins.length)
    assert.ok(pins.some(p => p.side === 'tp' && p.expected.confirmed))
    assert.ok(pins.filter(p => p.expected.reason === 'control_planes_unsealed').length >= 2)
  })

  for (const pin of corpus.causalAdapterPins) {
    test(`${pin.side.toUpperCase()} ${pin.id}`, () => {
      const { s, e } = evidenceOf(pin)
      const r = adaptBlindExec(e, s.p)
      if (!pin.expected.confirmed) {
        rejected(r, pin.expected.rejectCode!, pin.expected.reason!)
        return
      }
      assert.ok(r.ok, JSON.stringify(r))
      const spec = effectControlled(e.probe, { kind: 'blind_exec', input: e.exec })
      assert.deepEqual(r, evaluateCausalProof(spec, s.p))
    })
  }
})

/**
 * R3-05 review pin `r305-c95-w2-review-promote-bridge-read-disclosure-unwindowed-fp` (C95-W2-PROMOTE): a read
 * disclosure the sensitive-disclosure adapter confirms never settles through an authz write family's bridge.
 */
describe('R3-05 review: the authz bridge never settles a read disclosure (corpus pins)', () => {
  type Route = 'sensitive_disclosure' | CrossTenantAuthzFamily
  interface PromotePin {
    readonly id: string
    readonly side: 'tp' | 'fp'
    readonly route: Route
    readonly expected: {
      readonly confirmed: boolean
      readonly rejectCode?: CausalRejectCode
      readonly reason?: string
    }
  }
  const CASE = 'r305-c95-w2-review-promote-bridge-read-disclosure-unwindowed-fp'
  const corpus = readRepoJson(`tests/parity/corpus/${CASE}.json`) as {
    readonly id: string
    readonly side: string
    readonly expected: { readonly confirmed: boolean }
    readonly covers: { readonly files: readonly string[] }
    readonly causalPromotePins: readonly PromotePin[]
  }
  /** Viewer baseline, the owner's 128-bit plant, a cross-tenant peer denied, the viewer's exposure, anon denied. */
  const disclosureCase = () => {
    const s = seal([
      readAs('attacker', 200, { id: 'n-1', title: 't' }),
      plantSecret,
      readAs('peer', 403, { error: 'denied' }),
      readAs('attacker', 200, { id: 'n-1', title: 't', memo: SECRET }),
      readAs(null, 401, { error: 'login' }),
    ])
    const [lowBefore, plant, peer, exposure, anon] = s.arms as [
      CustodyArm,
      CustodyArm,
      CustodyArm,
      CustodyArm,
      CustodyArm,
    ]
    const disclosure: ReadDisclosureEffect = {
      kind: 'secret_mint',
      mint: { mintId: 's-1', alphabet: '0123456789abcdef', length: SECRET.length, value: SECRET },
      plant,
      viewerBaseline: { kind: 'observed', arm: lowBefore },
      exposure,
      fieldPath: [{ kind: 'key', key: 'memo' }],
      anonControl: anon,
      otherWrites: [],
    }
    const outsider = { kind: 'peer_denied', ctrl: peer, tenancy: 'cross_tenant' } as const
    return { s, disclosure, outsider, plant, exposure, anon }
  }
  const settle = (route: Route): CausalAdapterEvaluation => {
    const { s, disclosure, outsider, plant, exposure, anon } = disclosureCase()
    if (route === 'sensitive_disclosure') {
      const e: SensitiveDisclosureEvidence<'cross_tenant'> = {
        family: 'sensitive_disclosure',
        boundary: {
          claim: { dimension: 'cross_tenant', probe: exposure },
          control: outsider,
          entitlement: {
            kind: 'victim_tenancy',
            victim: plant,
            tenancy: 'cross_tenant',
            canaryCustody: { kind: 'owner_canary_veto' },
          },
        },
        disclosure,
        premises: [],
      }
      return adaptSensitiveDisclosure(e, s.p)
    }
    const input: AuthzCausalInput = {
      dimension: 'cross_tenant',
      family: route,
      probe: exposure,
      effect: { kind: 'read_disclosure', disclosure },
      premises: [],
      ledger: s.arms,
      outsider,
      anon,
      victimTenancy: 'cross_tenant',
      canaryCustody: { kind: 'owner_canary_veto' },
      anchor: { kind: 'owner_readback' },
    }
    const { family: _family, ...settled } = settleCausalAuthz(input, s.p)
    return settled
  }

  test('a rejecting FP case on authz-causal-bridge.ts and the W2 adapters with an adapter clean twin', () => {
    assert.equal(corpus.id, CASE)
    assert.equal(corpus.side, 'fp')
    assert.equal(corpus.expected.confirmed, false)
    for (const f of [
      'authz-causal-bridge',
      'non-authz-causal-adapter',
      'auth-lifecycle-causal-adapter',
      'stream-wire-event-adapter',
    ])
      assert.ok(corpus.covers.files.includes(`src/server/kernel/causal/adapters/${f}.ts`), f)
    assert.equal(
      (readRepoJson(`tests/parity/pin-signatures/${CASE}.json`) as { id: string }).id,
      CASE,
    )
    const pins = corpus.causalPromotePins
    assert.equal(new Set(pins.map(p => p.id)).size, pins.length)
    assert.ok(
      pins.some(p => p.side === 'tp' && p.route === 'sensitive_disclosure' && p.expected.confirmed),
    )
    const fams = new Set(
      pins.filter(p => p.expected.reason === 'effect_unwindowed').map(p => p.route),
    )
    assert.deepEqual([...fams].sort(), [
      'field_scope_rls',
      'tenancy_canary',
      'tenancy_numeric_delta',
    ])
  })

  for (const pin of corpus.causalPromotePins) {
    test(`${pin.side.toUpperCase()} ${pin.id}`, () => {
      const r = settle(pin.route)
      if (pin.expected.confirmed) assert.ok(r.ok, JSON.stringify(r))
      else rejected(r, pin.expected.rejectCode!, pin.expected.reason!)
    })
  }
})
