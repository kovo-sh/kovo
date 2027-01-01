// @kernel
/**
 * kfix-mk-oob-imds-settle (@kernel): two `oob-boundary-tier.ts` regressions, through the real host producer
 * (`prove-causal-oob-producer.ts`) and the real `createKernel().evaluateCausalProof`:
 *  - Control-first IMDS window: `watchUntilMs` is the round-end broker drain (after the probe), so a control that
 *    completed before the probe was sent claims only its sealed pre-probe gap, extended by the probe's HTTP(S) callback
 *    latency from the control's own send. A Tier B `imds_hit` strictly after that confirms; one inside the pre-probe
 *    gap or at the control's latency-matched instant still overlaps (`oob_imds_control_overlap`).
 *  - Async `settle()` poll isolation: a post-probe poll before the `afterRead` readback that already relays the secret
 *    the probe's fetch minted is a readback, never an echo. The secret in the control response, in any pre-probe
 *    response or in any request plane still vetoes (`oob_readback_echo_not_isolated`).
 * The rejecting FP shapes are pinned in `tests/parity/corpus/r305-kfix-mk-oob-imds-settle-fp.json`.
 */
import assert from 'node:assert/strict'
import { createHash } from 'node:crypto'
import { readFileSync } from 'node:fs'
import { dirname, join, resolve } from 'node:path'
import { describe, test } from 'node:test'
import { fileURLToPath } from 'node:url'
import type {
  HostWireAuthCustody,
  WireBindingHmac,
} from '../src/server/core/ports/kernel-host-ports.ts'
import { writerPrivilegeOf } from '../src/server/verify/coding-prove/oob/causal-assembly.ts'
import { HostFactLog } from '../src/server/host-fact-log.ts'
import type { OobBoundaryEvidence } from '../src/server/kernel/causal/effects/oob-blind-exec-effect.ts'
import { createKernel } from '../src/server/kernel/index.ts'
import { OOB_DIRECT_TARGET } from '../src/server/verify/coding-prove/oob/custody-snapshot.ts'
import {
  brokerCanaryOf,
  buildOobCustodyCausalRequest,
  settleOobCustodyCausal,
  type OobCausalHostRound,
} from '../src/server/verify/coding-prove/prove-causal-oob-producer.ts'
import type { ProveOobCallback } from '../src/server/verify/coding-prove/prove-host-ports.ts'
import { wireAuthCustodyPlane } from '../src/server/verify/coding-prove/prove-prior-run-custody.ts'

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const TIER_FILE = 'src/server/kernel/causal/adapters/oob-boundary-tier.ts'
const CASE_ID = 'r305-kfix-mk-oob-imds-settle-fp'

const untapped = {
  kernel: createKernel(),
  kernelSnapshots: { kind: 'unavailable', reason: 'test_no_kis' },
  onCounter: undefined,
} as const
const RUN = 'run-kfix-imds-settle-0001'
const ORIGIN = 'http://127.0.0.1:4999'
const BROKER = 'http://collector.test'
const PROBE = 'kovo-canary-5e0c3a9b7d1f2468ace013579bdf2468'
const CONTROL = 'kovo-canary-0f1e2d3c4b5a69788796a5b4c3d2e1f0'
/** The run-shared IMDS sentinel token (distinct from both canaries). */
const IMDS = 'imdsSentinelEpsilon9Kd3Fj7Gh1Ls5Zx'
/** The broker's fresh per-token readback secret (never carried by any request the host sent). */
const SECRET = 'a3f1c9e07b2d4f6a8c1e3b5d7f9a0c2e'
const sha256 = (s: string) => createHash('sha256').update(s).digest('hex')
const hmac = (s: string) => sha256(`atom:${s}`) as WireBindingHmac
/** Broker wire-auth custody of the one persona's bearer credential (the recorded header plane is scrubbed of it). */
const custodyOf = (persona: string): HostWireAuthCustody => ({
  wireCredentialAtoms: [{ carrier: 'header', name: 'authorization', valueHmac: hmac(persona) }],
  setCookieTransitions: [],
  livenessAblatedAtomHmac: null,
  hostPersonaBinding: { kind: 'persona', personaHandle: persona, atomHmacs: [hmac(persona)] },
})
/** Round-end broker drain: strictly after the probe, as the live collector custody closes it. */
const WATCH_UNTIL = 4000

interface Arm {
  readonly id: string
  readonly at: number
  readonly path?: string
  readonly body: unknown
  readonly res: string
  /** Sealed actor and wire-auth persona (default `alice`); a stored trigger is fired by another principal. */
  readonly actor?: string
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
  res: JSON.stringify({ ok: true }),
  ...o,
})
/** A host `settle()` poll / readback GET of the probe's queued job. */
const pollArm = (id: string, at: number, res: string, path = '/api/jobs/j-1'): Arm => ({
  id,
  at,
  path,
  body: null,
  res,
})

const callback = (receivedAtMs: number): ProveOobCallback => ({
  token: PROBE,
  protocol: 'http',
  echoScan: 'whole',
  receivedAtMs,
})

/** Tier B custody: one run-shared HTTP `imds_hit` sentinel receipt at `at`, no readback. */
const imdsCustody = (at: number): OobBoundaryEvidence => ({
  kind: 'broker_custody',
  runId: RUN,
  spentTokens: [],
  readback: { kind: 'none' },
  sentinelReceipts: [
    {
      token: IMDS,
      tokenRunId: RUN,
      receiptKind: 'imds_hit',
      protocol: 'http',
      receivedAtMs: at,
      servedSecretSha256: sha256(IMDS),
    },
  ],
  directInternal: { kind: 'none' },
})

/** Tier A custody: the probe callback's own `readback_served` receipt, read back through `afterRead`. */
const readbackCustody = (at: number, afterRead: readonly string[]): OobBoundaryEvidence => ({
  kind: 'broker_custody',
  runId: RUN,
  spentTokens: [],
  readback: {
    kind: 'host_held_secret',
    responseSecret: SECRET,
    receipt: {
      token: PROBE,
      tokenRunId: RUN,
      receiptKind: 'readback_served',
      protocol: 'http',
      receivedAtMs: at,
      servedSecretSha256: sha256(SECRET),
    },
    afterRead,
  },
  sentinelReceipts: [],
  directInternal: { kind: 'none' },
})

/** Stored-trigger window: `ex-control` / `ex-probe` store the carriers that `cx-trigger` / `ex-trigger` fire. */
const STORED_WINDOW = {
  kind: 'stored_trigger',
  probeTrigger: 'ex-trigger',
  controlTrigger: 'cx-trigger',
} as const

function round(o: {
  readonly arms: readonly Arm[]
  readonly callbacks: readonly ProveOobCallback[]
  readonly boundary: OobBoundaryEvidence
  readonly window?: typeof STORED_WINDOW
}): OobCausalHostRound {
  const log = new HostFactLog()
  for (const [i, a] of o.arms.entries()) {
    const get = a.body === null
    log.recordExchange({
      exchangeId: a.id,
      seq: i + 1,
      origin: ORIGIN,
      method: get ? 'GET' : 'POST',
      pathAndQuery: a.path ?? '/api/preview',
      status: 200,
      actor: a.actor ?? 'alice',
      actorRole: 'member',
      requestHeaders: get ? { accept: 'application/json' } : { 'content-type': 'application/json' },
      ...(get ? {} : { rawRequestBody: JSON.stringify(a.body) }),
      responseHeaders: { 'content-type': 'application/json' },
      rawResponseBody: a.res,
      startedAt: a.at,
      durationMs: 10,
      wireAuthCustody: custodyOf(a.actor ?? 'alice'),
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
    window: o.window ?? { kind: 'direct_trigger' },
    callbacks: o.callbacks,
    watchUntilMs: WATCH_UNTIL,
    addressClass: 'disjoint_public_external_private_internal',
    externalBase: 'attested_private',
    targetScope: OOB_DIRECT_TARGET,
    boundary: o.boundary,
    hostOrder: id => {
      const i = ids.indexOf(id)
      return i < 0
        ? { sentOrder: null, doneOrder: null }
        : { sentOrder: 2 * i + 1, doneOrder: 2 * i + 2 }
    },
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

/** Control at 1000 (done 1010) strictly before the probe at `probeAt`; probe HTTP callback at `httpAt`. */
const imdsRound = (o: { probeAt?: number; httpAt: number; imdsAt: number }) =>
  round({
    arms: [controlArm(), probeArm({ at: o.probeAt ?? 2000 })],
    callbacks: [callback(o.httpAt)],
    boundary: imdsCustody(o.imdsAt),
  })

describe('control-first Tier B IMDS window (producer -> kernel)', () => {
  test('TP: a quiet control-first round with the IMDS hit strictly after the probe send confirms', () => {
    // Pre-probe watch closes at 1999 (latency 5 ms from the control's send is earlier): 2008 is the probe's alone.
    assert.equal(
      settled(imdsRound({ httpAt: 2005, imdsAt: 2008 })),
      'confirmed:internal_imds_boundary',
    )
    // The pre-probe gap's inclusive close is one ms before the probe send.
    assert.equal(
      settled(imdsRound({ httpAt: 2005, imdsAt: 2000 })),
      'confirmed:internal_imds_boundary',
    )
  })

  test('FP: an IMDS hit inside the control pre-probe gap overlaps the control watch', () => {
    for (const imdsAt of [1000, 1500, 1999])
      assert.equal(
        settled(imdsRound({ httpAt: 2005, imdsAt })),
        'oob_imds_control_overlap',
        String(imdsAt),
      )
  })

  test('FP: a hit at the control latency-matched instant overlaps; one ms past it is the probe', () => {
    // Probe sent 20 ms after the control; its HTTP callback took 600 ms, so the control watch spans 1000..1600.
    const at = (imdsAt: number) => settled(imdsRound({ probeAt: 1020, httpAt: 1620, imdsAt }))
    assert.equal(at(1590), 'oob_imds_control_overlap')
    assert.equal(at(1600), 'oob_imds_control_overlap')
    assert.equal(at(1601), 'confirmed:internal_imds_boundary')
  })

  test('FP: a stored trigger keeps the full control watch (a queued delivery may lag its trigger)', () => {
    // The control trigger completed long before the probe trigger, but a stored delivery is queued: an IMDS hit just
    // after the probe trigger (past the direct-trigger pre-probe close) is still one the control could have caused.
    const trigger = (id: string, at: number): Arm => ({
      id,
      at,
      path: '/api/sync',
      body: {},
      res: '{}',
      actor: 'bob',
    })
    const stored = round({
      arms: [controlArm(), trigger('cx-trigger', 1100), probeArm(), trigger('ex-trigger', 2100)],
      callbacks: [callback(2105)],
      boundary: imdsCustody(2150),
      window: STORED_WINDOW,
    })
    assert.equal(settled(stored), 'oob_imds_control_overlap')
  })
})

describe('async settle() poll isolation for Tier A readback (producer -> kernel)', () => {
  const QUEUED = JSON.stringify({ status: 'queued', job: 'j-1' })
  const DONE = JSON.stringify({ status: 'done', preview: readbackJson(SECRET) })
  const asyncRound = (extra: readonly Arm[], o: { control?: Arm; poll?: Arm } = {}) =>
    round({
      arms: [
        o.control ?? controlArm(),
        ...extra,
        probeArm({ res: QUEUED }),
        o.poll ?? pollArm('ex-poll', 2100, DONE),
        pollArm('ex-read', 2200, DONE),
      ],
      callbacks: [callback(2050)],
      boundary: readbackCustody(2050, ['ex-read']),
    })

  test('TP: a post-probe poll before afterRead already relaying the secret confirms Tier A', () => {
    assert.equal(settled(asyncRound([])), 'confirmed:response_secret_readback')
  })

  test('FP: the secret in the control response is never isolated', () => {
    const control = controlArm({ res: JSON.stringify({ ok: true, preview: readbackJson(SECRET) }) })
    assert.equal(settled(asyncRound([], { control })), 'oob_readback_echo_not_isolated')
  })

  test('FP: the secret in any response done before the probe send is never isolated', () => {
    const prior = pollArm('ex-prior', 1500, DONE, '/api/jobs/j-0')
    assert.equal(settled(asyncRound([prior])), 'oob_readback_echo_not_isolated')
  })

  test('FP: the secret in an exchange sent before but done after the probe send is never isolated', () => {
    const straddle = pollArm('ex-straddle', 1995, DONE, '/api/jobs/j-0')
    assert.equal(settled(asyncRound([straddle])), 'oob_readback_echo_not_isolated')
  })

  test('FP: the secret in any request plane (the post-probe poll included) is never isolated', () => {
    const poll = pollArm('ex-poll', 2100, DONE, `/api/jobs/j-1?s=${SECRET}`)
    assert.equal(settled(asyncRound([], { poll })), 'oob_readback_echo_not_isolated')
  })
})

describe(`${CASE_ID} parity pin`, () => {
  test('is a rejecting FP case covering the boundary tier with its stage signature', () => {
    const read = (dir: string) =>
      JSON.parse(readFileSync(join(ROOT, 'tests', 'parity', dir, `${CASE_ID}.json`), 'utf8')) as {
        readonly id: string
        readonly side?: string
        readonly expected?: { readonly confirmed: boolean }
        readonly covers?: { readonly files: readonly string[] }
        readonly signature?: string
      }
    const c = read('corpus')
    assert.equal(c.id, CASE_ID)
    assert.equal(c.side, 'fp')
    assert.equal(c.expected?.confirmed, false)
    assert.ok(c.covers?.files.includes(TIER_FILE))
    assert.equal(read('pin-signatures').id, CASE_ID)
  })
})
