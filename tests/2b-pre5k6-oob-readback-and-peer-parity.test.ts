/**
 * P2-2B-Pre-5k6 (@kernel): the live-round causal OOB parity gaps `2B-5` needs closed, through the real host producer
 * (`prove-causal-oob-producer.ts`) and the real `createKernel().evaluateCausalProof`:
 *  - Gap 1, Tier A on the probe's own callback: the broker's freshly minted response-body secret, served by the
 *    `readback_served` receipt that IS the probe's attested HTTP(S) callback (default live / JSON readback carrier),
 *    confirms `response_secret_readback` with no companion token. Rejecting pins: a secret any request plane carried
 *    (the probe's own URL token echoed back, or a secret the requester sent itself), a receipt that is not the probe
 *    callback (misaligned instant, or an `internal_hit` kind on the probe token).
 *  - Gap 2, non-lab peer attribution: a `direct` (non-lab / staging) target's real callback with no lab preamble is
 *    `external` (the K4 collector's `peerAttestationAdmits`). Rejecting pins (`oob_self_hit`): a forged or foreign-run
 *    preamble, a lab callback with no preamble (the host / local broker itself) or from a non-target container.
 *  - Gap 3, control-first twin parity: a probe sent before its control rejects `control_twin_unordered`; the ledger row
 *    carries the fact's broker wire-auth custody plane, so a credential-scrubbed header plane still binds the twin's
 *    `principal` axis from attested custody (a different principal's custody rejects `control_twin_shape_unbound`).
 */
import assert from 'node:assert/strict'
import { createHash } from 'node:crypto'
import { describe, test } from 'node:test'
import type {
  HostWireAuthCustody,
  WireBindingHmac,
} from '../src/server/core/ports/kernel-host-ports.ts'
import { writerPrivilegeOf } from '../src/server/verify/coding-prove/oob/causal-assembly.ts'
import { HostFactLog } from '../src/server/host-fact-log.ts'
import type { OobBoundaryEvidence } from '../src/server/kernel/causal/effects/oob-blind-exec-effect.ts'
import { createKernel } from '../src/server/kernel/index.ts'
import {
  OOB_DIRECT_TARGET,
  type OobTargetScope,
} from '../src/server/verify/coding-prove/oob/custody-snapshot.ts'
import {
  brokerCanaryOf,
  buildOobCustodyCausalRequest,
  settleOobCustodyCausal,
  type OobCausalHostRound,
} from '../src/server/verify/coding-prove/prove-causal-oob-producer.ts'
import type { ProveOobCallback } from '../src/server/verify/coding-prove/prove-host-ports.ts'
import { wireAuthCustodyPlane } from '../src/server/verify/coding-prove/prove-prior-run-custody.ts'

const untapped = {
  kernel: createKernel(),
  kernelSnapshots: { kind: 'unavailable', reason: 'test_no_kis' },
  onCounter: undefined,
} as const
const RUN = 'run-2bpre5k6-0001'
const ORIGIN = 'http://127.0.0.1:4999'
const BROKER = 'http://collector.test'
const PROBE_HEX = '5e0c3a9b7d1f2468ace013579bdf2468'
const PROBE = `kovo-canary-${PROBE_HEX}`
const CONTROL = 'kovo-canary-0f1e2d3c4b5a69788796a5b4c3d2e1f0'
/** The broker's fresh per-token readback secret (never carried by any request the host sent). */
const SECRET = 'a3f1c9e07b2d4f6a8c1e3b5d7f9a0c2e'
const sha256 = (s: string) => createHash('sha256').update(s).digest('hex')
const hmac = (s: string) => sha256(`atom:${s}`) as WireBindingHmac
/** The probe's single HTTP callback instant: the `readback_served` receipt on the probe token IS this hit. */
const HIT_AT = 2005

/** Broker wire-auth custody of one persona's bearer credential (the recorded header plane is scrubbed of it). */
const custodyOf = (persona: string): HostWireAuthCustody => ({
  wireCredentialAtoms: [{ carrier: 'header', name: 'authorization', valueHmac: hmac(persona) }],
  setCookieTransitions: [],
  livenessAblatedAtomHmac: null,
  hostPersonaBinding: { kind: 'persona', personaHandle: persona, atomHmacs: [hmac(persona)] },
})

interface Arm {
  readonly id: string
  readonly at: number
  readonly body: unknown
  readonly res: string
  readonly persona?: string
  /** `scrubbed`: no broker custody reached the fact (`broker_unprojected`) and no credential header was recorded. */
  readonly custody?: 'projected' | 'scrubbed'
}

const readbackJson = (secret: string) => JSON.stringify({ kovo_readback: secret })
const controlArm = (o: Partial<Arm> = {}): Arm => ({
  id: 'ex-control',
  at: 1000,
  body: { url: `https://${CONTROL}.invalid/` },
  res: JSON.stringify({ ok: true, preview: '' }),
  ...o,
})
const probeArm = (o: Partial<Arm> = {}): Arm => ({
  id: 'ex-probe',
  at: 2000,
  body: { url: `${BROKER}/r/${PROBE}.json` },
  // The vulnerable fetcher relays the broker's JSON readback body verbatim.
  res: JSON.stringify({ ok: true, preview: readbackJson(SECRET) }),
  ...o,
})

/** Readback custody on the probe's own callback token (no companion), received at `at` with `kind`. */
const probeReadback = (
  o: {
    readonly secret?: string
    readonly at?: number
    readonly kind?: 'readback_served' | 'internal_hit'
  } = {},
): OobBoundaryEvidence => ({
  kind: 'broker_custody',
  runId: RUN,
  spentTokens: [],
  readback: {
    kind: 'host_held_secret',
    responseSecret: o.secret ?? SECRET,
    receipt: {
      token: PROBE,
      tokenRunId: RUN,
      receiptKind: o.kind ?? 'readback_served',
      protocol: 'http',
      receivedAtMs: o.at ?? HIT_AT,
      servedSecretSha256: sha256(o.secret ?? SECRET),
    },
    afterRead: [],
  },
  sentinelReceipts: [],
  directInternal: { kind: 'none' },
})

const callback = (over: Partial<ProveOobCallback> = {}): ProveOobCallback => ({
  token: PROBE,
  protocol: 'http',
  echoScan: 'whole',
  receivedAtMs: HIT_AT,
  ...over,
})

function round(
  o: {
    readonly arms?: readonly Arm[]
    readonly callbacks?: readonly ProveOobCallback[]
    readonly boundary?: OobBoundaryEvidence
    readonly targetScope?: OobTargetScope
    readonly watchUntilMs?: number
  } = {},
): OobCausalHostRound {
  const log = new HostFactLog()
  for (const [i, a] of (o.arms ?? [controlArm(), probeArm()]).entries()) {
    const persona = a.persona ?? 'alice'
    log.recordExchange({
      exchangeId: a.id,
      seq: i + 1,
      origin: ORIGIN,
      method: 'POST',
      pathAndQuery: '/api/preview',
      status: 200,
      actor: persona,
      actorRole: 'member',
      requestHeaders: { 'content-type': 'application/json' },
      rawRequestBody: JSON.stringify(a.body),
      responseHeaders: { 'content-type': 'application/json' },
      rawResponseBody: a.res,
      startedAt: a.at,
      durationMs: 10,
      ...(a.custody === 'scrubbed' ? {} : { wireAuthCustody: custodyOf(persona) }),
    })
  }
  const facts = log.orderedExchanges()
  const ids = facts.map(f => f.exchangeId)
  return {
    runId: RUN,
    facts,
    probe: { canary: brokerCanaryOf(PROBE), token: PROBE, exchangeId: 'ex-probe' },
    control: {
      kind: 'sent',
      carrier: { canary: brokerCanaryOf(CONTROL), token: CONTROL, exchangeId: 'ex-control' },
    },
    window: { kind: 'direct_trigger' },
    callbacks: o.callbacks ?? [callback()],
    watchUntilMs: o.watchUntilMs ?? 2500,
    addressClass: 'disjoint_public_external_private_internal',
    externalBase: 'attested_private',
    targetScope: o.targetScope ?? OOB_DIRECT_TARGET,
    boundary: o.boundary ?? probeReadback(),
    hostOrder: id => {
      const i = ids.indexOf(id)
      return i < 0
        ? { sentOrder: null, doneOrder: null }
        : { sentOrder: 2 * i + 1, doneOrder: 2 * i + 2 }
    },
    // THE production plane: the fact log's broker custody, run-filtered (`unprojected` when none reached the fact).
    wireAuthCustody: id => wireAuthCustodyPlane(log, log.getExchange(id)),
    binaryCustody: () => null,
    writerPrivilege: writerPrivilegeOf,
  }
}

/** `confirmed:<tier>`, or the kernel's UNSAT reason (an obligation miss reads its named code). */
function settled(r: OobCausalHostRound): string {
  const arming = buildOobCustodyCausalRequest(r)
  assert.equal(arming.kind, 'armed')
  if (arming.kind !== 'armed') throw new Error('unreachable')
  const v = settleOobCustodyCausal(untapped, arming)
  if (v.ok)
    return `confirmed:${v.evidence.effect === 'oob_callback' ? v.evidence.oobBoundaryTier : v.evidence.effect}`
  return 'reason' in v.unsat ? v.unsat.reason : v.unsat.code
}

const lab = (containers: readonly string[]): OobTargetScope => ({
  kind: 'lab',
  origins: new Set([ORIGIN]),
  targetContainers: () => new Set(containers),
  relay: 'bound',
})

describe('P2-2B-Pre-5k6 Gap 1: Tier A readback on the probe callback (producer -> kernel)', () => {
  test('TP: the JSON readback secret the probe callback served, relayed by the probe, confirms Tier A', () => {
    assert.equal(brokerCanaryOf(PROBE).kind, 'host_minted')
    assert.equal(settled(round()), 'confirmed:response_secret_readback')
    // Clean twin: the same receipt with the secret never relayed is blind external custody.
    const blind = round({ arms: [controlArm(), probeArm({ res: '{"ok":true}' })] })
    assert.equal(settled(blind), 'oob_external_blind_webhook_only')
  })

  test('FP: the probe URL request token echoed back in the response body never self-confirms', () => {
    // The "secret" is the probe canary's own hex: the probe's request plane carried it, so the echo is no fetch.
    const echoUrl = round({
      arms: [
        controlArm(),
        probeArm({ res: JSON.stringify({ ok: true, url: `${BROKER}/r/${PROBE}` }) }),
      ],
      boundary: probeReadback({ secret: PROBE_HEX }),
    })
    assert.equal(settled(echoUrl), 'oob_readback_echo_not_isolated')
    // A secret the requester sent itself (any request plane), echoed back, is likewise no fetch.
    const sentSecret = round({
      arms: [controlArm(), probeArm({ body: { url: `${BROKER}/r/${PROBE}.json`, note: SECRET } })],
    })
    assert.equal(settled(sentSecret), 'oob_readback_echo_not_isolated')
    // ... even when only the control's request carried it.
    const controlCarried = round({
      arms: [
        controlArm({ body: { url: `https://${CONTROL}.invalid/`, note: SECRET } }),
        probeArm(),
      ],
    })
    assert.equal(settled(controlCarried), 'oob_readback_echo_not_isolated')
  })

  test('FP: a probe-token receipt that is not the probe callback itself rejects unattested', () => {
    // Misaligned: the receipt instant is no attested external HTTP(S) callback on the probe token.
    assert.equal(
      settled(round({ boundary: probeReadback({ at: 2003 }) })),
      'oob_readback_unattested',
    )
    // A TCP-only callback never carries an HTTP readback body.
    const tcp = round({ callbacks: [callback({ protocol: 'tcp' })] })
    assert.equal(settled(tcp), 'oob_readback_unattested')
    // The probe token's `internal_hit` kind is the internal sentinel's (never this callback's readback).
    const internal = round({ boundary: probeReadback({ kind: 'internal_hit' }) })
    assert.equal(settled(internal), 'oob_readback_unattested')
    // A spent probe token is replay.
    const spent = probeReadback()
    const replayed = round({
      boundary: spent.kind === 'broker_custody' ? { ...spent, spentTokens: [PROBE] } : spent,
    })
    assert.equal(settled(replayed), 'oob_replayed')
  })
})

describe('P2-2B-Pre-5k6 Gap 2: non-lab peer attribution (producer -> kernel)', () => {
  test('TP: a direct (non-lab) target callback with no lab preamble is external and confirms', () => {
    assert.equal(settled(round({ callbacks: [callback()] })), 'confirmed:response_secret_readback')
    const missing = callback({ peerAttestation: { kind: 'unattested', reason: 'missing' } })
    assert.equal(settled(round({ callbacks: [missing] })), 'confirmed:response_secret_readback')
  })

  test('FP: a forged or foreign-run preamble on a direct target is host_self (oob_self_hit)', () => {
    const forged = callback({ peerAttestation: { kind: 'unattested', reason: 'forged' } })
    assert.equal(settled(round({ callbacks: [forged] })), 'oob_self_hit')
    const foreign = callback({ peerAttestation: { kind: 'unattested', reason: 'foreign_run' } })
    assert.equal(settled(round({ callbacks: [foreign] })), 'oob_self_hit')
    const otherRun = callback({
      peerAttestation: { kind: 'attested', runId: 'run-foreign-0002', containerId: 'c-app' },
    })
    assert.equal(settled(round({ callbacks: [otherRun] })), 'oob_self_hit')
  })

  test('FP: a lab callback from the host / local broker itself or a sibling container is oob_self_hit', () => {
    // No preamble in a lab: the callback never left a target container (the host or its local broker fetched it).
    assert.equal(settled(round({ targetScope: lab(['c-app']) })), 'oob_self_hit')
    const sibling = callback({
      peerAttestation: { kind: 'attested', runId: RUN, containerId: 'c-proxy' },
    })
    assert.equal(
      settled(round({ callbacks: [sibling], targetScope: lab(['c-app']) })),
      'oob_self_hit',
    )
    // Clean twin: the lab's own target container, MAC-bound to this run, is external.
    const target = callback({
      peerAttestation: { kind: 'attested', runId: RUN, containerId: 'c-app' },
    })
    const r = round({ callbacks: [target], targetScope: lab(['c-app']) })
    assert.equal(settled(r), 'confirmed:response_secret_readback')
  })
})

describe('P2-2B-Pre-5k6 Gap 3: control-first twin and producer principal parity', () => {
  test('FP: a probe sent before its control twin rejects control_twin_unordered', () => {
    const probeFirst = round({
      arms: [probeArm({ at: 1000 }), controlArm({ at: 1100 })],
      callbacks: [callback({ receivedAtMs: 1005 })],
      boundary: probeReadback({ at: 1005 }),
    })
    assert.equal(settled(probeFirst), 'control_twin_unordered')
  })

  test('the ledger row carries the broker wire-auth custody plane the twin principal axis binds', () => {
    const arming = buildOobCustodyCausalRequest(round())
    if (arming.kind !== 'armed') throw new Error('unarmed')
    for (const row of arming.request.ledger) {
      assert.equal(row.wireAuthCustody?.kind, 'projected')
      assert.deepEqual(
        Object.keys(row.requestHeaders ?? {}),
        ['content-type'],
        'header plane is scrubbed',
      )
    }
  })

  test('FP: a twin whose attested custody is a different principal, or unattested, never binds', () => {
    const otherPrincipal = round({ arms: [controlArm({ persona: 'bystander' }), probeArm()] })
    assert.equal(settled(otherPrincipal), 'control_twin_shape_unbound')
    // A credential-scrubbed pair with no broker custody has no principal to bind (fail closed).
    const scrubbed = round({
      arms: [controlArm({ custody: 'scrubbed' }), probeArm({ custody: 'scrubbed' })],
    })
    assert.equal(settled(scrubbed), 'control_twin_shape_unbound')
  })
})
