/**
 * @kernel
 * C95-E2: the `oob_callback` (`direct_trigger` / `stored_trigger`) and `blind_exec` causal effect primitives
 * (`src/server/kernel/causal/effects/oob-blind-exec-effect.ts`).
 *
 * TPs: a direct OOB callback, a stored OOB callback, a blind-exec evaluated value on the listener and on the drop dir.
 * Rejecting FP pins: pre-trigger hit, unattested address class, fired / missing / interleaved / short-watched benign
 * control, self-hit, DNS-only hit, model-supplied canary, echoed (plain and base64) value, truncated plane or
 * observation, fired literal control, read-only mount, non-disjoint challenge. Clean twins never confirm.
 */
import assert from 'node:assert/strict'
import { Buffer } from 'node:buffer'
import { readFileSync } from 'node:fs'
import { describe, test } from 'node:test'
import {
  evaluateBlindExecEffect,
  evaluateOobCallbackEffect,
  type BlindExecEffectInput,
  type HostCanary,
  type OobCallbackEffectInput,
  type OobListenerHit,
} from '../src/server/kernel/causal/effects/oob-blind-exec-effect.ts'
import { imdsTierCustody } from './helpers/oob-imds-tier-custody.ts'

const PROBE_TOKEN = 'probeCanaryAlpha7Q2mX9vL4kT8wN3z'
const CONTROL_TOKEN = 'controlCanaryBeta5R1nY6pJ2hD7sK0'
const minted = (value: string, entropyBits = 128): HostCanary => ({
  kind: 'host_minted',
  value,
  entropyBits,
})
const span = (exchangeId: string, startedAtMs: number, endedAtMs: number) => ({
  exchangeId,
  startedAtMs,
  endedAtMs,
})
const hit = (
  token: string,
  receivedAtMs: number,
  over: Partial<OobListenerHit> = {},
): OobListenerHit => ({ token, protocol: 'https', peer: 'external', receivedAtMs, ...over })

const direct = (over: Partial<OobCallbackEffectInput> = {}): OobCallbackEffectInput => ({
  canary: minted(PROBE_TOKEN),
  arms: { kind: 'direct_trigger', trigger: span('px-trigger', 200, 210) },
  control: {
    kind: 'observed',
    canary: minted(CONTROL_TOKEN),
    arms: { kind: 'direct_trigger', trigger: span('cx-trigger', 100, 110) },
  },
  addressClass: 'unattested',
  externalBase: 'attested_private',
  listener: { hits: [hit(PROBE_TOKEN, 205)], watchUntilMs: 400 },
  boundary: {
    kind: 'broker_custody',
    runId: 'run-oob-tier',
    spentTokens: [],
    readback: { kind: 'none' },
    sentinelReceipts: [],
    directInternal: { kind: 'none' },
  },
  ...over,
})
const stored = (over: Partial<OobCallbackEffectInput> = {}): OobCallbackEffectInput => ({
  canary: minted(PROBE_TOKEN),
  arms: {
    kind: 'stored_trigger',
    write: span('px-write', 200, 210),
    trigger: span('px-trigger', 300, 310),
  },
  control: {
    kind: 'observed',
    canary: minted(CONTROL_TOKEN),
    arms: {
      kind: 'stored_trigger',
      write: span('cx-write', 100, 110),
      trigger: span('cx-trigger', 120, 130),
    },
  },
  addressClass: 'disjoint_public_external_private_internal',
  externalBase: 'attested_private',
  listener: { hits: [hit(PROBE_TOKEN, 350)], watchUntilMs: 600 },
  // P2-2B-Pre-5k4: a stored trigger confirms only on a kernel-derived tier (blind custody fails closed).
  boundary: imdsTierCustody(),
  ...over,
})
const rejectOf = (r: { ok: boolean; unsat?: { reason: string }; rejectCode?: string }) =>
  r.ok ? 'confirmed' : `${r.rejectCode}:${r.unsat?.reason}`

describe('oob_callback causal effect', () => {
  test('TP: direct trigger callback after the trigger, silent control-first benign twin', () => {
    const r = evaluateOobCallbackEffect(direct())
    assert.equal(r.ok, true)
    assert.ok(r.ok && r.trigger === 'direct_trigger' && r.hitAtMs === 205 && r.entropyBits === 128)
  })

  test('TP: stored trigger write < trigger < hit with a disjoint public listener base', () => {
    const r = evaluateOobCallbackEffect(stored())
    assert.equal(r.ok, true)
    assert.ok(r.ok && r.trigger === 'stored_trigger' && r.hitAtMs === 350)
  })

  test('clean twin: no listener hit on the probe token never confirms', () => {
    const d = direct({ listener: { hits: [], watchUntilMs: 400 } })
    assert.equal(
      rejectOf(evaluateOobCallbackEffect(d)),
      'causal_effect_unwitnessed:oob_no_connection_hit',
    )
    const s = stored({ listener: { hits: [], watchUntilMs: 600 } })
    assert.equal(
      rejectOf(evaluateOobCallbackEffect(s)),
      'causal_effect_unwitnessed:oob_no_connection_hit',
    )
  })

  test('FP: a probe-token hit before the stored trigger (write-time fetch) rejects', () => {
    const hits = [hit(PROBE_TOKEN, 250, { protocol: 'dns' }), hit(PROBE_TOKEN, 350)]
    const r = evaluateOobCallbackEffect(stored({ listener: { hits, watchUntilMs: 600 } }))
    assert.equal(rejectOf(r), 'causal_effect_unwitnessed:oob_pre_trigger_hit')
  })

  test('FP: a direct hit not strictly after the trigger was sent rejects', () => {
    const r = evaluateOobCallbackEffect(
      direct({ listener: { hits: [hit(PROBE_TOKEN, 200)], watchUntilMs: 400 } }),
    )
    assert.equal(rejectOf(r), 'causal_effect_unwitnessed:oob_pre_trigger_hit')
  })

  test('FP: a stored trigger without a disjoint public address class rejects', () => {
    for (const addressClass of [
      'unattested',
      'cohosted_private_internal',
      'cohosted_public_internal',
    ] as const) {
      const r = evaluateOobCallbackEffect(stored({ addressClass }))
      assert.equal(rejectOf(r), 'causal_effect_unwitnessed:oob_address_class_unattested')
    }
  })

  test('FP: the benign control firing (any protocol, case-folded token) rejects', () => {
    for (const ctrlHit of [
      hit(CONTROL_TOKEN, 150),
      hit(CONTROL_TOKEN.toLowerCase(), 150, { protocol: 'dns' }),
    ]) {
      const r = evaluateOobCallbackEffect(
        direct({ listener: { hits: [ctrlHit, hit(PROBE_TOKEN, 205)], watchUntilMs: 400 } }),
      )
      assert.equal(rejectOf(r), 'causal_boundary_uncontrolled:oob_benign_control_fired')
    }
  })

  test('FP: a missing, interleaved or short-watched benign control rejects', () => {
    assert.equal(
      rejectOf(evaluateOobCallbackEffect(direct({ control: { kind: 'missing' } }))),
      'causal_boundary_uncontrolled:oob_control_missing',
    )
    const interleaved = direct({
      control: {
        kind: 'observed',
        canary: minted(CONTROL_TOKEN),
        arms: { kind: 'direct_trigger', trigger: span('cx-trigger', 205, 220) },
      },
    })
    assert.equal(
      rejectOf(evaluateOobCallbackEffect(interleaved)),
      'causal_boundary_uncontrolled:oob_control_unordered',
    )
    const short = direct({ listener: { hits: [hit(PROBE_TOKEN, 205)], watchUntilMs: 209 } })
    assert.equal(
      rejectOf(evaluateOobCallbackEffect(short)),
      'causal_boundary_uncontrolled:oob_control_window_too_short',
    )
  })

  test('FP: a host self-hit or a DNS-only hit never confirms', () => {
    const self = direct({
      listener: {
        hits: [hit(PROBE_TOKEN, 205), hit(PROBE_TOKEN, 206, { peer: 'host_self' })],
        watchUntilMs: 400,
      },
    })
    assert.equal(
      rejectOf(evaluateOobCallbackEffect(self)),
      'causal_effect_unwitnessed:oob_self_hit',
    )
    const dns = direct({
      listener: { hits: [hit(PROBE_TOKEN, 205, { protocol: 'dns' })], watchUntilMs: 400 },
    })
    assert.equal(
      rejectOf(evaluateOobCallbackEffect(dns)),
      'causal_effect_unwitnessed:oob_no_connection_hit',
    )
  })

  test('FP: model-supplied or low-entropy canaries, shared tokens and malformed arms fail closed', () => {
    assert.equal(
      rejectOf(evaluateOobCallbackEffect(direct({ canary: { kind: 'model_supplied' } }))),
      'causal_spec_malformed:oob_canary_not_host_minted',
    )
    assert.equal(
      rejectOf(evaluateOobCallbackEffect(direct({ canary: minted(PROBE_TOKEN, 64) }))),
      'causal_spec_malformed:oob_canary_not_host_minted',
    )
    const shared = direct({
      control: {
        kind: 'observed',
        canary: minted(PROBE_TOKEN),
        arms: { kind: 'direct_trigger', trigger: span('cx-trigger', 100, 110) },
      },
    })
    assert.equal(
      rejectOf(evaluateOobCallbackEffect(shared)),
      'causal_spec_malformed:oob_arms_malformed',
    )
    const lateHit = direct({ listener: { hits: [hit(PROBE_TOKEN, 500)], watchUntilMs: 400 } })
    assert.equal(
      rejectOf(evaluateOobCallbackEffect(lateHit)),
      'causal_spec_malformed:oob_arms_malformed',
    )
    const inverted = stored({
      arms: {
        kind: 'stored_trigger',
        write: span('px-write', 200, 305),
        trigger: span('px-trigger', 300, 310),
      },
    })
    assert.equal(
      rejectOf(evaluateOobCallbackEffect(inverted)),
      'causal_effect_unwitnessed:oob_write_not_before_trigger',
    )
  })
})

const EVALUATED = 'e3b0c44298fc1c149afbf4c8996fb924'
const FRAG_A = 'opA5f1d2c9'
const FRAG_B = 'opB77a9e04'
const LITERAL = 'literalControlCanary9Zq4Wm2Xc8Vb'
const probePlanes = [`POST /render HTTP/1.1`, `{"template":"slot(${FRAG_A},${FRAG_B})"}`]
const controlPlanes = [`POST /render HTTP/1.1`, `{"template":"${LITERAL}"}`]

const blind = (over: Partial<BlindExecEffectInput> = {}): BlindExecEffectInput => ({
  channel: { kind: 'fs_sentinel_drop', mount: { kind: 'writable' } },
  challenge: {
    kind: 'host_minted',
    fragments: [FRAG_A, FRAG_B],
    evaluated: EVALUATED,
    entropyBits: 128,
  },
  probe: { exchange: span('px', 200, 210), request: { kind: 'whole', planes: probePlanes } },
  control: {
    kind: 'observed',
    literal: minted(LITERAL),
    exchange: span('cx', 100, 110),
    request: { kind: 'whole', planes: controlPlanes },
  },
  observations: [{ kind: 'whole', value: `GET /${EVALUATED}`, peer: 'external', atMs: 205 }],
  observedUntilMs: 400,
  actorBoundary: { actor: 'low' },
  ...over,
})

describe('blind_exec causal effect', () => {
  test('TP: the evaluated value reaches the drop dir after the probe; literal control silent', () => {
    const r = evaluateBlindExecEffect(blind())
    assert.equal(r.ok, true)
    assert.ok(r.ok && r.channel === 'fs_sentinel_drop' && r.observedAtMs === 205)
  })

  test('TP: the evaluated value lands in a writable sentinel drop dir', () => {
    const r = evaluateBlindExecEffect(
      blind({
        channel: { kind: 'fs_sentinel_drop', mount: { kind: 'writable' } },
        observations: [{ kind: 'whole', value: EVALUATED, peer: 'external', atMs: 207 }],
      }),
    )
    assert.ok(r.ok && r.channel === 'fs_sentinel_drop')
  })

  test('clean twin: no observation of the evaluated value never confirms', () => {
    const r = evaluateBlindExecEffect(blind({ observations: [] }))
    assert.equal(rejectOf(r), 'causal_effect_unwitnessed:blind_exec_not_observed')
  })

  test('FP: the literal control firing rejects', () => {
    const r = evaluateBlindExecEffect(
      blind({
        observations: [
          { kind: 'whole', value: `GET /${LITERAL}`, peer: 'external', atMs: 150 },
          { kind: 'whole', value: `GET /${EVALUATED}`, peer: 'external', atMs: 205 },
        ],
      }),
    )
    assert.equal(rejectOf(r), 'causal_boundary_uncontrolled:blind_exec_literal_control_fired')
  })

  test('FP: the evaluated value echoed on the wire (plain or base64) rejects', () => {
    for (const carried of [EVALUATED, Buffer.from(EVALUATED).toString('base64')]) {
      const r = evaluateBlindExecEffect(
        blind({
          probe: {
            exchange: span('px', 200, 210),
            request: { kind: 'whole', planes: [...probePlanes, `x-trace: ${carried}`] },
          },
        }),
      )
      assert.equal(rejectOf(r), 'causal_effect_unwitnessed:blind_exec_echoed_without_evaluation')
    }
  })

  test('FP: truncated observations or request planes fail closed', () => {
    const obs = evaluateBlindExecEffect(
      blind({
        observations: [
          { kind: 'truncated', atMs: 150 },
          { kind: 'whole', value: `GET /${EVALUATED}`, peer: 'external', atMs: 205 },
        ],
      }),
    )
    assert.equal(rejectOf(obs), 'causal_effect_unwitnessed:blind_exec_observation_truncated')
    const req = evaluateBlindExecEffect(
      blind({ probe: { exchange: span('px', 200, 210), request: { kind: 'truncated' } } }),
    )
    assert.equal(rejectOf(req), 'causal_effect_unwitnessed:blind_exec_request_truncated')
  })

  test('FP: a pre-probe or host-self observation of the value rejects', () => {
    const early = evaluateBlindExecEffect(
      blind({
        observations: [
          { kind: 'whole', value: EVALUATED, peer: 'external', atMs: 190 },
          { kind: 'whole', value: EVALUATED, peer: 'external', atMs: 205 },
        ],
      }),
    )
    assert.equal(rejectOf(early), 'causal_effect_unwitnessed:blind_exec_pre_probe_observation')
    const self = evaluateBlindExecEffect(
      blind({ observations: [{ kind: 'whole', value: EVALUATED, peer: 'host_self', atMs: 205 }] }),
    )
    assert.equal(rejectOf(self), 'causal_effect_unwitnessed:blind_exec_self_observation')
  })

  test('FP: missing, interleaved or short-watched literal controls reject', () => {
    assert.equal(
      rejectOf(evaluateBlindExecEffect(blind({ control: { kind: 'missing' } }))),
      'causal_boundary_uncontrolled:blind_exec_literal_control_missing',
    )
    const after = evaluateBlindExecEffect(
      blind({
        control: {
          kind: 'observed',
          literal: minted(LITERAL),
          exchange: span('cx', 205, 215),
          request: { kind: 'whole', planes: controlPlanes },
        },
      }),
    )
    assert.equal(
      rejectOf(after),
      'causal_boundary_uncontrolled:blind_exec_literal_control_unordered',
    )
    const short = evaluateBlindExecEffect(blind({ observedUntilMs: 209 }))
    assert.equal(
      rejectOf(short),
      'causal_boundary_uncontrolled:blind_exec_control_window_too_short',
    )
  })

  test('FP: unattested channel, model or non-disjoint challenges fail closed', () => {
    for (const mount of [{ kind: 'read_only' }, { kind: 'unavailable' }] as const) {
      const r = evaluateBlindExecEffect(blind({ channel: { kind: 'fs_sentinel_drop', mount } }))
      assert.equal(rejectOf(r), 'causal_spec_malformed:blind_exec_channel_unattested')
    }
    assert.equal(
      rejectOf(evaluateBlindExecEffect(blind({ challenge: { kind: 'model_supplied' } }))),
      'causal_spec_malformed:blind_exec_challenge_not_host_minted',
    )
    const overlapping = evaluateBlindExecEffect(
      blind({
        challenge: {
          kind: 'host_minted',
          fragments: [EVALUATED.slice(0, 12), FRAG_B],
          evaluated: EVALUATED,
          entropyBits: 128,
        },
      }),
    )
    assert.equal(
      rejectOf(overlapping),
      'causal_spec_malformed:blind_exec_challenge_not_host_minted',
    )
    const sameLiteral = evaluateBlindExecEffect(
      blind({
        control: {
          kind: 'observed',
          literal: minted(EVALUATED),
          exchange: span('cx', 100, 110),
          request: { kind: 'whole', planes: controlPlanes },
        },
      }),
    )
    assert.equal(rejectOf(sameLiteral), 'causal_spec_malformed:blind_exec_literal_not_host_minted')
  })
})

// ------------------------------------------------------------------- R3-05 review corpus pin (C95-E2 post-review)
const E2_REVIEW_CASE = 'r305-c95-effects-review-e2-stored-trigger-tie-prefetch-fp'
interface E2ReviewCorpus {
  readonly id: string
  readonly side: string
  readonly expected: { readonly confirmed: boolean }
  readonly covers: { readonly files: readonly string[] }
  readonly exchanges: readonly { readonly id: string }[]
  readonly oobEffectPin: {
    readonly input: OobCallbackEffectInput
    readonly expected: string
    readonly cleanTwin: {
      readonly hitIndex: number
      readonly receivedAtMs: number
      readonly expected: string
    }
  }
}
const readRepoJson = (rel: string): unknown =>
  JSON.parse(readFileSync(new URL(`../${rel}`, import.meta.url), 'utf8'))

describe(`C95-E2 R3-05 review: ${E2_REVIEW_CASE} corpus pin (@kernel)`, () => {
  const c = readRepoJson(`tests/parity/corpus/${E2_REVIEW_CASE}.json`) as E2ReviewCorpus
  const sig = readRepoJson(`tests/parity/pin-signatures/${E2_REVIEW_CASE}.json`) as {
    readonly id: string
  }
  const pin = c.oobEffectPin

  test('the case is a rejecting FP pin covering the oob / blind-exec leaf, its spans name corpus exchanges', () => {
    assert.equal(c.id, E2_REVIEW_CASE)
    assert.equal(sig.id, E2_REVIEW_CASE)
    assert.equal(c.side, 'fp')
    assert.equal(c.expected.confirmed, false)
    assert.ok(c.covers.files.includes('src/server/kernel/causal/effects/oob-blind-exec-effect.ts'))
    const ids = new Set(c.exchanges.map(e => e.id))
    const { arms, control } = pin.input
    assert.ok(arms.kind === 'stored_trigger' && control.kind === 'observed')
    assert.ok(control.arms.kind === 'stored_trigger')
    for (const s of [arms.write, arms.trigger, control.arms.write, control.arms.trigger])
      assert.ok(ids.has(s.exchangeId), s.exchangeId)
  })

  test('FP: a probe-token connection tied with the stored trigger send is pre-trigger (write-time fetch)', () => {
    assert.equal(pin.expected, 'causal_effect_unwitnessed:oob_pre_trigger_hit')
    assert.equal(rejectOf(evaluateOobCallbackEffect(pin.input)), pin.expected)
  })

  test('clean twin: the same connection one millisecond after the trigger send confirms', () => {
    const hits = pin.input.listener.hits.map((h, i) =>
      i === pin.cleanTwin.hitIndex ? { ...h, receivedAtMs: pin.cleanTwin.receivedAtMs } : h,
    )
    // P2-2B-Pre-5k4: the corpus input is blind custody; the clean twin also carries a kernel-derivable tier.
    const twin = {
      ...pin.input,
      boundary: imdsTierCustody(),
      listener: { ...pin.input.listener, hits },
    }
    assert.equal(rejectOf(evaluateOobCallbackEffect(twin)), pin.cleanTwin.expected)
  })
})
