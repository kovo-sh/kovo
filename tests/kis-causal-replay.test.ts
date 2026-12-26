/**
 * C95-S1E replayable causal KIS tap (<1s): every live `kernel.evaluateCausalProof` settlement recorded through
 * `evaluateCausalProofWithKis` persists a deterministic `schemaVersion: 3` capsule (via the production
 * `liveKernelKisTaps` wiring), and replaying it offline (`evaluateSnapshot`, zero network / LLM) reproduces the exact
 * verdict key; corrupted or unknown-version capsules fail closed.
 */
import assert from 'node:assert/strict'
import { withPeerSelfSuccess } from './helpers/peer-forgery-plane.ts'
import { describe, test } from 'node:test'
import type { HostDeltaMint } from '../src/server/kernel/causal/delta-witness.ts'
import { createKernel } from '../src/server/kernel/index.ts'
import type { KernelInputSnapshotInsert, KernelInputSnapshotRow } from '../src/server/store.ts'
import { liveKernelKisTaps } from '../src/server/verify/adjudicator/v11-claim-adjudicator.ts'
import { liveKisSink } from '../src/server/verify/replay/live-kis-sink.ts'
import { armCausalTenancyDelta } from '../src/server/verify/coding-prove/prove-causal-authz-settlement.ts'
import { evaluateCausalProofWithKis } from '../src/server/verify/coding-prove/causal/producer-kit.ts'
import type {
  CodingProvePersonaInfo,
  ProveHostCore,
  ProveKernelSnapshotPort,
} from '../src/server/verify/coding-prove/prove-host-core.ts'
import type { RecordedProveExchange } from '../src/server/verify/coding-prove/prove-rejection-diagnostics.ts'
import {
  newRoundExecLedgers,
  type RoundState,
} from '../src/server/verify/coding-prove/prove-round-state.ts'
import { evaluateSnapshot } from '../src/server/verify/diagnostics/counterfactual-diff.ts'
import { KIS_CAUSAL_SCHEMA_VERSION } from '../src/server/verify/replay/kis-causal-capsule.ts'
import { inlineInsertedSnapshotJson, parseKernelInputSnapshot } from './helpers/kis-inline-read.ts'
import { withKisReadBack } from './helpers/kis-read-back.ts'

const OWNER_CANARY_VETO = { kind: 'owner_canary_veto' } as const
const ORIGIN = 'https://app.example.test'
const NOTE = '/api/notes/n-41'
const MINT = '3f9a1c7e5b2d8046af1e9c3b7d5a2e8f60'
const DELTA: HostDeltaMint = {
  kind: 'string',
  mintId: 'h-mint',
  alphabet: '0123456789abcdef',
  length: MINT.length,
  value: MINT,
}
const TENANTS = new Map<string, string | null>([
  ['owner', 't-a'],
  ['attacker', 't-b'],
  ['peer', 't-c'],
  ['anonymous', null],
])
const PERSONAS: CodingProvePersonaInfo[] = [...TENANTS].map(([id, tenant]) => ({
  id,
  tenant,
  role: null,
  authenticated: id !== 'anonymous',
  routingHeaders: {},
}))

interface Step {
  readonly id: string
  readonly who: string
  readonly method: string
  readonly path: string
  readonly status: number
  readonly body?: string
  readonly response: unknown
}
function exchange(s: Step, seq: number): RecordedProveExchange {
  const headers: Record<string, string> = {
    accept: 'application/json',
    ...(s.body === undefined ? {} : { 'content-type': 'application/json' }),
    ...(s.who === 'anonymous' ? {} : { cookie: `sid=${s.who}-session-secret` }),
  }
  return {
    exchangeId: s.id,
    seq,
    origin: ORIGIN,
    method: s.method,
    path: s.path,
    pathAndQuery: s.path,
    query: {},
    rawRequestUrl: `${ORIGIN}${s.path}`,
    rawRequestHeaders: headers,
    rawRequestBody: s.body,
    requestHeaders: headers,
    requestBody: s.body,
    requestJson: s.body === undefined ? undefined : JSON.parse(s.body),
    status: s.status,
    responseHeaders: { 'content-type': 'application/json' },
    responseBody: JSON.stringify(s.response),
    responseJson: s.response,
    actorPersona: s.who,
    actorTenant: TENANTS.get(s.who) ?? null,
    actorRole: null,
    credentialFingerprint: s.who === 'anonymous' ? null : `fp-${s.who}`,
    usedHandles: [],
  }
}
const write = (id: string, who: string, status: number): Step => ({
  id,
  who,
  method: 'PATCH',
  path: NOTE,
  status,
  body: JSON.stringify({ code: MINT }),
  response: status === 200 ? { id: 'n-41', code: MINT } : { error: 'denied' },
})
const read = (id: string, code: string): Step => ({
  id,
  who: 'owner',
  method: 'GET',
  path: NOTE,
  status: 200,
  response: { id: 'n-41', code },
})
const CREATE: Step = {
  id: 'create',
  who: 'owner',
  method: 'POST',
  path: '/api/notes',
  status: 201,
  body: '{"code":"0"}',
  response: { id: 'n-41', code: '0' },
}
const SHARE: Step = {
  id: 'share',
  who: 'owner',
  method: 'POST',
  path: `${NOTE}/shares`,
  status: 201,
  body: '{"with":"attacker"}',
  response: { ok: true },
}
const TAIL = [
  write('probe', 'attacker', 200),
  read('readback', MINT),
  write('anon', 'anonymous', 401),
  write('peer', 'peer', 403),
]
/** Confirmed round; the reject round adds an owner share write inside the delta window (the kernel's poison veto). */
const CONFIRM_STEPS: readonly Step[] = [CREATE, read('baseline', '0'), ...TAIL]
const REJECT_STEPS: readonly Step[] = [CREATE, read('baseline', '0'), SHARE, ...TAIL]

/** An in-memory KIS store (the production insert contract: the store mints the row id). */
function memoryStore() {
  const rows: Array<KernelInputSnapshotRow & Pick<KernelInputSnapshotInsert, 'exchanges'>> = []
  return {
    rows,
    insertKernelInputSnapshot(r: KernelInputSnapshotInsert): KernelInputSnapshotRow {
      const row = {
        ...r,
        id: `kis-${rows.length + 1}`,
        createdAt: '2026-12-15T00:00:00.000Z',
        attemptIndex: rows.length,
      } as KernelInputSnapshotRow & Pick<KernelInputSnapshotInsert, 'exchanges'>
      rows.push(row)
      return row
    },
  }
}

/** Records one live causal settlement of `steps` through the production KIS tap; any wire send throws. */
async function recordRound(
  steps: readonly Step[],
  custody: { readonly kind: 'owner_canary_veto' | 'standalone' } = OWNER_CANARY_VETO,
) {
  const store = memoryStore()
  const taps = liveKernelKisTaps(() => liveKisSink(withKisReadBack(store), 'run-causal'), new Map())
  const kernelSnapshots: ProveKernelSnapshotPort = {
    kind: 'bound',
    ...taps,
    onDirectKernelEvaluated: () => undefined,
  }
  const core = {
    personaMap: new Map(PERSONAS.map(p => [p.id, p])),
    evidence: { kind: 'unbound' },
    kernel: createKernel(),
    kernelSnapshots,
    onCounter: () => undefined,
    sendFn: () => {
      throw new Error('replay fixture must not reach the wire')
    },
  } as unknown as ProveHostCore
  // Gap 2A H1: the third-tenant peer's own served write (`session_capability` custody) closes the round.
  const exchanges = withPeerSelfSuccess(
    steps.map((s, i) => exchange(s, i + 1)),
    ['peer'],
  )
  const state = { exchanges, ...newRoundExecLedgers() } as unknown as RoundState
  state.deltaMints.set(DELTA.mintId, DELTA)
  const at = (id: string) => exchanges.find(e => e.exchangeId === id)!
  const claim = {
    probe: at('probe'),
    create: at('create'),
    baseline: at('baseline'),
    readback: at('readback'),
  }
  const armed = await armCausalTenancyDelta(core, state, claim, custody)
  assert.ok(armed.kind === 'armed', JSON.stringify(armed))
  const live = evaluateCausalProofWithKis(core, armed.request)
  assert.equal(store.rows.length, 1)
  return { live, json: inlineInsertedSnapshotJson(store.rows[0]!), row: store.rows[0]! }
}

describe('causal KIS tap: live settlement -> schemaVersion 3 capsule -> offline replay', () => {
  test('a live confirm and a live reject each persist a deterministic schemaVersion 3 capsule', async () => {
    for (const [steps, outcome] of [
      [CONFIRM_STEPS, 'confirmed'],
      [REJECT_STEPS, 'rejected'],
    ] as const) {
      const first = await recordRound(steps)
      const second = await recordRound(steps)
      assert.equal(first.json, second.json, 'capture is byte-deterministic')
      assert.equal(first.row.oracle, 'causal_authz')
      assert.equal(first.row.outcome, outcome)
      const s = parseKernelInputSnapshot(first.json)
      assert.ok(s && s.causal !== undefined, 'parses as a causal capsule')
      assert.equal(s.schemaVersion, KIS_CAUSAL_SCHEMA_VERSION)
      assert.equal(s.claims.probe, 'probe')
      assert.ok(
        !first.json.includes('session-secret'),
        'credential headers are fingerprinted at rest',
      )
      assert.ok(first.json.includes(MINT), 'the host delta mint survives sanitization')
    }
  })

  test('replaying both capsules reproduces the exact live verdict key with zero wire / LLM calls', async () => {
    const confirm = await recordRound(CONFIRM_STEPS)
    const reject = await recordRound(REJECT_STEPS)
    assert.equal(confirm.live.ok, true, JSON.stringify(confirm.live))
    assert.equal(reject.live.ok, false)
    for (const { live, json } of [confirm, reject]) {
      const replayed = evaluateSnapshot(parseKernelInputSnapshot(json)!)
      assert.ok(replayed)
      assert.equal(replayed.confirmed, live.ok)
      assert.equal(replayed.reasonCode, live.ok ? null : live.rejectCode)
      const recorded = parseKernelInputSnapshot(json)!.verdict
      assert.deepEqual(
        { confirmed: replayed.confirmed, reasonCode: replayed.reasonCode, reason: replayed.reason },
        { confirmed: recorded.confirmed, reasonCode: recorded.reasonCode, reason: recorded.reason },
      )
    }
  })

  test('Gap 2A Blocker 2: canaryCustody round-trips losslessly and replays the live verdict per custody', async () => {
    // Post-probe controls: behind an owner canary they confirm; standalone (canary-less) they are control_after_probe.
    const veto = await recordRound(CONFIRM_STEPS)
    const standalone = await recordRound(CONFIRM_STEPS, { kind: 'standalone' })
    assert.equal(veto.live.ok, true, JSON.stringify(veto.live))
    assert.equal(standalone.live.ok, false)
    assert.match(JSON.stringify(standalone.live), /control_after_probe/)
    for (const [{ live, json }, kind] of [
      [veto, 'owner_canary_veto'],
      [standalone, 'standalone'],
    ] as const) {
      const s = parseKernelInputSnapshot(json)!
      assert.deepEqual((s.causal as { canaryCustody?: unknown }).canaryCustody, { kind })
      const replayed = evaluateSnapshot(s)!
      assert.equal(replayed.confirmed, live.ok)
      assert.equal(replayed.reasonCode, live.ok ? null : live.rejectCode)
    }
    // A capsule naming no (or an unknown) canary custody is refused whole, never defaulted to either kind.
    for (const canaryCustody of [undefined, { kind: 'either_side' }, 'standalone']) {
      const copy = JSON.parse(veto.json) as { causal: Record<string, unknown> }
      copy.causal.canaryCustody = canaryCustody
      assert.equal(
        parseKernelInputSnapshot(JSON.stringify(copy)),
        null,
        JSON.stringify(canaryCustody),
      )
    }
  })

  test('corrupted and unknown-version capsules fail closed', async () => {
    const { json } = await recordRound(CONFIRM_STEPS)
    const raw = JSON.parse(json) as Record<string, unknown>
    const variant = (patch: (v: Record<string, unknown>) => void): string => {
      const copy = JSON.parse(json) as Record<string, unknown>
      patch(copy)
      return JSON.stringify(copy)
    }
    assert.ok(parseKernelInputSnapshot(json))
    assert.equal(parseKernelInputSnapshot(JSON.stringify({ ...raw, schemaVersion: 4 })), null)
    assert.equal(parseKernelInputSnapshot(JSON.stringify({ ...raw, schemaVersion: 1 })), null)
    // CC-W1A: a v2 capsule upcasts losslessly (every field byte-identical, only the version moves) and replays the same.
    const v2 = parseKernelInputSnapshot(JSON.stringify({ ...raw, schemaVersion: 2 }))
    const v3 = parseKernelInputSnapshot(json)
    assert.ok(v2 && v3)
    assert.equal(v2.schemaVersion, KIS_CAUSAL_SCHEMA_VERSION)
    assert.deepEqual(v2, v3)
    assert.deepEqual(evaluateSnapshot(v2), evaluateSnapshot(v3))
    assert.equal(parseKernelInputSnapshot(JSON.stringify({ ...raw, causal: undefined })), null)
    assert.equal(
      parseKernelInputSnapshot(variant(v => ((v.causal as Record<string, unknown>).ledger = 'x'))),
      null,
    )
    assert.equal(
      parseKernelInputSnapshot(
        variant(v => ((v.causal as Record<string, unknown>).entityPath = [{ kind: 'key' }])),
      ),
      null,
    )
    assert.equal(
      parseKernelInputSnapshot(
        variant(v => ((v.causal as Record<string, unknown>).hostMints = [{ kind: 'nope' }])),
      ),
      null,
    )
    assert.equal(parseKernelInputSnapshot(variant(v => (v.oracle = 'tenancy_canary'))), null)
    assert.equal(parseKernelInputSnapshot(json.slice(0, -2)), null)
    assert.equal(parseKernelInputSnapshot('{"schemaVersion":2}'), null)
  })
})
