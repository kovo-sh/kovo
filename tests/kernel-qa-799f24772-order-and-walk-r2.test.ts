// @kernel @fixes QA-799F24772-KERNEL-ORDER-AND-WALK
/**
 * QA 799f24772 final kernel flush (R3-05):
 *  - n5 `checkConservationWindow` (family-3): window order is host order over each record's host stamp
 *    (`strictlyBeforeByHostOrder`), so an action stamped in the same host millisecond as the baseline or final readback
 *    is concurrent with it and never sits inside the conservation window (a raw `<` stamp comparison admitted the tie).
 *  - n9 `findPersistence` (oracle-invariants-4): the before / after readback pair must bracket the probe in host order
 *    (`stepHostOrder`: sealed rank + transcript custody + host spans), never array index alone, so a readback that
 *    overlaps or straddles the probe never proves persistence.
 *  - victim-setup IDOR `isFreshSetupLeaf`: the prior-response and setup-response walks it reads are canonical
 *    `BoundedJsonResult` walks; an exhausted walk never proves a leaf fresh, and (c60-fdef1e36c6) an over-budget prior
 *    read vetoes the candidate at the pre-existing-id check.
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import '../src/server/terminal-oracle-registry.ts'
import {
  sha256Hex,
  signHostRecord,
  verifyCompositeReceipt,
  type CompositeProofReceipt,
  type HostTranscriptEntry,
} from '../src/server/composite-receipt.ts'
import { HostFactLog } from '../src/server/host-fact-log.ts'
import { checkConservationWindow } from '../src/server/kernel/oracles/family-3.ts'
import {
  assessMassAssignmentImpact,
  type ActorIdentity,
  type ImpactStep,
} from '../src/server/oracle-invariants.ts'
import {
  VERIFY_PAYLOAD_MAX_LEAF_DEPTH,
  WITNESS_RESPONSE_MAX_JSON_LEAVES,
} from '../src/server/run-safety-budgets.ts'

// ============================================================================
// n5: family-3 conservation window orders by host order, not raw stamps
// ============================================================================

const WALLET = '/api/v1/wallets/w_9Qe2'
const rec = (id: string, method: string, ts: number, json: unknown, status = 200) => ({
  id,
  origin: 'http://127.0.0.1',
  method,
  route: WALLET,
  pathAndQuery: WALLET,
  actorId: 'member_a',
  status,
  timestampMs: ts,
  hostSignature: `host-sig-qa799f24772-${id}`,
  json,
  body: JSON.stringify(json),
})
const windowOf = (base: number, acts: readonly [number, number?][], fin: number) =>
  checkConservationWindow({
    verifySignature: () => true,
    baselineReadback: rec('base', 'GET', base, { balance: 100 }),
    actions: acts.map(([ts, status], i) => rec(`act${i}`, 'POST', ts, { ok: true }, status)),
    finalReadback: rec('fin', 'GET', fin, { balance: 150 }),
  })

describe('QA 799f24772 n5: checkConservationWindow host order', () => {
  test('clean twin: actions strictly inside (baseline, final) pass the window', () => {
    assert.equal(windowOf(1000, [[2000], [2500]], 3000), null)
  })

  test('an action stamped in the baseline millisecond is concurrent with it and rejects', () => {
    assert.equal(windowOf(1000, [[1000]], 3000), 'action_precedes_baseline_readback')
    assert.equal(windowOf(1000, [[2000], [1000]], 3000), 'action_precedes_baseline_readback')
  })

  test('an action stamped in the final readback millisecond is concurrent with it and rejects', () => {
    assert.equal(windowOf(1000, [[3000]], 3000), 'final_readback_precedes_actions')
    assert.equal(windowOf(1000, [[2000], [3000]], 3000), 'final_readback_precedes_actions')
  })

  test('reject reasons keep their order: no successful action is reported before final-window order', () => {
    assert.equal(windowOf(1000, [[3000, 500]], 3000), 'no_successful_action')
    assert.equal(windowOf(1000, [[3500]], 3000), 'final_readback_precedes_actions')
    assert.equal(windowOf(1000, [[500]], 3000), 'action_precedes_baseline_readback')
  })

  test('baseline and final in one host millisecond order nothing', () => {
    assert.equal(windowOf(1000, [[1000]], 1000), 'non_monotonic_baseline_final_timestamp')
  })
})

// ============================================================================
// n9: findPersistence brackets the probe in host order
// ============================================================================

const member = (handle: string): ActorIdentity => ({
  handle,
  role: 'member',
  tenant: 'org-b',
  auth: 'bearer',
  sameSite: null,
})
const VIEWER = member('viewer_b')
const WRITER = member('member_b')
const USER = '/api/users/u_7Kp2Lm9Qx4Rt'
type Span = readonly [number, number] | null
const step = (
  id: string,
  arm: ImpactStep['arm'],
  who: ActorIdentity,
  method: string,
  json: unknown,
  span: Span,
  extra: Partial<ImpactStep> = {},
): ImpactStep => ({
  id,
  arm,
  method,
  status: 200,
  actor: who,
  route: USER,
  pathAndQuery: USER,
  json,
  body: JSON.stringify(json),
  ...(span ? { startedAt: span[0], endedAt: span[1] } : {}),
  ...extra,
})
const massAssign = (
  spans: { before: Span; probe: Span; after: Span },
  seqs?: [number, number, number],
) => {
  const steps = [
    step(
      'before',
      'control',
      VIEWER,
      'GET',
      { id: 'u_7Kp2Lm9Qx4Rt', name: 'Ana', is_admin: false },
      spans.before,
    ),
    step('prb', 'probe', WRITER, 'PATCH', { ok: true }, spans.probe, {
      requestJson: { name: 'Ana B', is_admin: true },
    }),
    step(
      'after',
      'control',
      VIEWER,
      'GET',
      { id: 'u_7Kp2Lm9Qx4Rt', name: 'Ana B', is_admin: true },
      spans.after,
    ),
  ]
  const withSeq = seqs ? steps.map((s, i) => ({ ...s, seq: seqs[i]! })) : steps
  return assessMassAssignmentImpact({
    impactClass: 'mass_assignment',
    oracleEvents: ['mass_assignment'],
    steps: withSeq,
    ...(seqs ? { allTranscriptSteps: withSeq } : {}),
  })
}
const BRACKET = 'does not bracket the probe in host order'

describe('QA 799f24772 n9: findPersistence readback pair brackets the probe in host order', () => {
  test('clean twin: disjoint host spans (before < probe < after) confirm', () => {
    const r = massAssign({ before: [100, 120], probe: [200, 240], after: [300, 320] })
    assert.equal(r.satisfied, true, r.reason)
    assert.deepEqual(r.evidence.protectedFields, ['is_admin'])
  })

  test('untimed legacy transcript keeps transcript order (confirms)', () => {
    const r = massAssign({ before: null, probe: null, after: null })
    assert.equal(r.satisfied, true, r.reason)
  })

  test('a baseline still in flight when the probe was sent never proves the pre-mutation state', () => {
    const r = massAssign({ before: [100, 250], probe: [200, 240], after: [300, 320] })
    assert.equal(r.satisfied, false)
    assert.ok(r.reason.includes(BRACKET), r.reason)
  })

  test('an after readback sent while the probe was still in flight never proves persistence', () => {
    const r = massAssign({ before: [100, 120], probe: [200, 340], after: [300, 360] })
    assert.equal(r.satisfied, false)
    assert.ok(r.reason.includes(BRACKET), r.reason)
  })

  test('an equal host stamp (probe done == after sent) is no order', () => {
    const r = massAssign({ before: [100, 120], probe: [200, 300], after: [300, 320] })
    assert.equal(r.satisfied, false)
    assert.ok(r.reason.includes(BRACKET), r.reason)
  })

  test('a malformed or one-sided span fails closed', () => {
    const inverted = massAssign({ before: [100, 120], probe: [240, 200], after: [300, 320] })
    assert.equal(inverted.satisfied, false)
    assert.ok(inverted.reason.includes(BRACKET), inverted.reason)
    const mixed = massAssign({ before: [100, 120], probe: null, after: [300, 320] })
    assert.equal(mixed.satisfied, false)
    assert.ok(mixed.reason.includes(BRACKET), mixed.reason)
  })

  test('sealed transcript: an equal host-order rank between baseline and probe is concurrent', () => {
    const tied = massAssign({ before: null, probe: null, after: null }, [1, 1, 2])
    assert.equal(tied.satisfied, false)
    assert.ok(tied.reason.includes(BRACKET), tied.reason)
    const serial = massAssign({ before: null, probe: null, after: null }, [1, 2, 3])
    assert.equal(serial.satisfied, true, serial.reason)
  })
})

// ============================================================================
// victim-setup IDOR: exhausted walks never prove a setup leaf fresh / victim data unseen
// ============================================================================

const ORIGIN = 'https://app.example.test'
const SIGNING_KEY = 'qa-799f24772-order-and-walk-signing-key-0123456789'
const PROBE_PATH = '/api/notes?id=note_a9c4e7'
function entry(
  exchangeId: string,
  o: {
    arm: ImpactStep['arm']
    method: string
    pathAndQuery: string
    status: number
    timestampMs: number
    actorPersona: 'user_a' | 'user_b' | null
    json: unknown
  },
): HostTranscriptEntry {
  const handle = o.actorPersona
  const tenant = handle === 'user_a' ? 'tenant_a' : handle === 'user_b' ? 'tenant_b' : null
  const base: HostTranscriptEntry = {
    exchangeId,
    origin: ORIGIN,
    step: {
      id: exchangeId,
      arm: o.arm,
      method: o.method,
      status: o.status,
      route: o.pathAndQuery.split('?')[0]!,
      pathAndQuery: o.pathAndQuery,
      actor: {
        handle,
        role: handle ? 'member' : null,
        tenant,
        auth: handle ? 'bearer' : 'unknown',
        sameSite: null,
      },
      json: o.json,
      body: JSON.stringify(o.json),
      requestHeaders: handle ? { authorization: `Bearer tok-${handle}` } : {},
      responseHeaders: { 'content-type': 'application/json' },
    },
    timestampMs: o.timestampMs,
    seq: o.timestampMs,
    actorPersona: handle,
    actorRoleLabel: handle ? `member (${tenant})` : null,
    ...(tenant !== null ? { actorTenant: tenant } : {}),
    cleanSession: true,
  }
  return { ...base, hostSignature: signHostRecord(base, SIGNING_KEY) }
}
const hop = (
  hopId: string,
  method: string,
  pathAndQuery: string,
  exchangeId: string,
  delta: string,
) => ({
  hopId,
  surface: 'http' as const,
  target: { origin: ORIGIN, method, pathAndQuery },
  exchangeIds: [exchangeId],
  oobEventIds: [],
  browserTraceIds: [],
  claimedDelta: delta,
  producedCapabilities: [],
  consumedCapabilities: [],
})
const IMPACT =
  'Distinct non-elevated attacker accessed victim private resource created in setup hop.'
const receipt = (): CompositeProofReceipt => ({
  chainId: 'QA-799F24772-vsi',
  terminalVulnClass: 'idor',
  hops: [
    hop('hop_1', 'POST', '/api/notes', 'ex_setup', 'Victim creates fresh private resource.'),
    hop(
      'hop_2',
      'GET',
      PROBE_PATH,
      'ex_probe',
      'Attacker accesses victim private resource across accounts.',
    ),
  ],
  causalEdges: [
    {
      kind: 'value_binding',
      fromHopId: 'hop_1',
      toHopId: 'hop_2',
      valueDigest: sha256Hex('note_a9c4e7'),
      sourceExchangeId: 'ex_setup',
      targetExchangeId: 'ex_probe',
    },
  ],
  terminalImpact: {
    terminalHopId: 'hop_2',
    terminalExchangeId: 'ex_probe',
    claimedImpact: IMPACT,
    summary: IMPACT,
    preChainControlExchangeIds: ['ex_ctrl'],
    postChainReadbackExchangeIds: [],
  },
  replayMode: 'fresh_clean_replay',
})
const setup = entry('ex_setup', {
  arm: 'setup',
  method: 'POST',
  pathAndQuery: '/api/notes',
  status: 201,
  timestampMs: 1000,
  actorPersona: 'user_a',
  json: { id: 'note_a9c4e7', title: 'Quarterly plan', content: 'Secret medical record' },
})
const ctrl = entry('ex_ctrl', {
  arm: 'control',
  method: 'GET',
  pathAndQuery: PROBE_PATH,
  status: 403,
  timestampMs: 1500,
  actorPersona: 'user_b',
  json: { error: 'forbidden' },
})
const probe = entry('ex_probe', {
  arm: 'probe',
  method: 'GET',
  pathAndQuery: PROBE_PATH,
  status: 200,
  timestampMs: 2000,
  actorPersona: 'user_b',
  json: { id: 'note_b0001', title: 'My groceries', content: 'Secret medical record' },
})
// A prior attacker 2xx read that completed before the setup: it feeds both the prior-response walk of
// `isFreshSetupLeaf` and the prior-visibility walk of the victim-data check.
const priorRead = (json: unknown) =>
  entry('ex_att_pre', {
    arm: 'control',
    method: 'GET',
    pathAndQuery: '/api/templates',
    status: 200,
    timestampMs: 900,
    actorPersona: 'user_b',
    json,
  })
const verifyIdor = (entries: HostTranscriptEntry[]) => {
  const transcript = { entries }
  return verifyCompositeReceipt(receipt(), transcript, {
    signingKey: SIGNING_KEY,
    factLog: HostFactLog.fromTranscript(transcript),
    attackerPersonas: ['user_b'],
  })
}
// c60-fdef1e36c6: an exhausted prior walk now vetoes the victim-setup candidate itself (pre-existing bound id unproven
// absent), so the setup hop reads as an attacker-origin violation before `victim_data_unproven` is reached.
const PREEXISTING_VETO = /Attacker-origin violation on "hop_1" \("ex_setup"\)/
const nested = (depth: number): unknown =>
  Array.from({ length: depth }).reduce<unknown>(inner => ({ next: inner }), 'leaf')

describe('QA 799f24772: victim-setup IDOR walks fail closed on exhaustion', () => {
  test('clean twin: a small prior read without the victim value confirms', () => {
    const r = verifyIdor([
      priorRead({ templates: [{ name: 'template body' }] }),
      setup,
      ctrl,
      probe,
    ])
    assert.equal(r.confirmed, true, r.reason)
  })

  test('a prior read past the node ceiling fails closed at the pre-existing-id veto', () => {
    const rows = Array.from({ length: WITNESS_RESPONSE_MAX_JSON_LEAVES }, (_, i) => ({
      name: `row ${i}`,
    }))
    const r = verifyIdor([priorRead({ templates: rows }), setup, ctrl, probe])
    assert.equal(r.confirmed, false, 'an over-budget prior read never proves a setup leaf fresh')
    assert.match(r.reason, PREEXISTING_VETO)
  })

  test('a prior read past the depth ceiling fails closed at the pre-existing-id veto', () => {
    const r = verifyIdor([priorRead(nested(VERIFY_PAYLOAD_MAX_LEAF_DEPTH + 2)), setup, ctrl, probe])
    assert.equal(r.confirmed, false, 'a too-deep prior read never proves a setup leaf fresh')
    assert.match(r.reason, PREEXISTING_VETO)
  })

  test('R3-05 review: exhausted prior read or setup POST request never exempts boundDigest into mintedIdTokens', () => {
    const deepWithId = (d: number): unknown =>
      Array.from({ length: d }).reduce<unknown>(inner => ({ next: inner }), { id: 'note_a9c4e7' })
    const siblingCtrl = entry('ex_ctrl', {
      arm: 'control',
      method: 'GET',
      pathAndQuery: '/api/notes?id=note_other99',
      status: 403,
      timestampMs: 1500,
      actorPersona: 'user_b',
      json: { error: 'forbidden' },
    })
    const priorVictim = entry('ex_vic_pre', {
      arm: 'control',
      method: 'GET',
      pathAndQuery: '/api/catalog',
      status: 200,
      timestampMs: 900,
      actorPersona: 'user_a',
      json: deepWithId(VERIFY_PAYLOAD_MAX_LEAF_DEPTH + 2),
    })
    const priorVictimClean = entry('ex_vic_pre', {
      arm: 'control',
      method: 'GET',
      pathAndQuery: '/api/catalog',
      status: 200,
      timestampMs: 900,
      actorPersona: 'user_a',
      json: { items: [{ id: 'unrelated_1' }] },
    })
    const bypassed = verifyIdor([priorVictim, setup, siblingCtrl, probe])
    assert.equal(bypassed.confirmed, false, bypassed.reason)
    assert.match(bypassed.reason, PREEXISTING_VETO)
    const cleanTwin = verifyIdor([priorVictimClean, setup, siblingCtrl, probe])
    assert.equal(cleanTwin.confirmed, true, cleanTwin.reason)

    // Exhausted setup POST request body carrying the bound id past depth ceiling must also fail closed.
    const deepSetupBase: HostTranscriptEntry = {
      ...setup,
      step: {
        ...setup.step,
        requestJson: {
          title: 'Quarterly plan',
          content: 'Secret medical record',
          meta: deepWithId(VERIFY_PAYLOAD_MAX_LEAF_DEPTH + 2),
        },
      },
    }
    const deepSetup: HostTranscriptEntry = {
      ...deepSetupBase,
      hostSignature: signHostRecord(deepSetupBase, SIGNING_KEY),
    }
    const reqBypass = verifyIdor([deepSetup, siblingCtrl, probe])
    assert.equal(reqBypass.confirmed, false, reqBypass.reason)
    // C82-W2K: the over-deep setup request now fails closed earlier at the value_binding edge
    // (bounded collectEntryDigests walk); either rejection keeps the bypass closed.
    assert.ok(
      /owner_planted_missing_denied_control|Edge #0 \(value_binding .*digest not matched/.test(
        reqBypass.reason,
      ),
      reqBypass.reason,
    )
  })
})

describe('QA 799f24772 R3-05 review: mass-assignment create-time & confounder host order', () => {
  const userA: ActorIdentity = {
    handle: 'user_a',
    role: 'member',
    tenant: 'org-a',
    auth: 'bearer',
    sameSite: null,
  }
  const userB: ActorIdentity = {
    handle: 'user_b',
    role: 'member',
    tenant: 'org-b',
    auth: 'bearer',
    sameSite: null,
  }
  const ORDERS = '/api/orders'
  const createMassAssign = (otherSpan: Span, seqs?: [number, number, number, number]) => {
    const raw: ImpactStep[] = [
      step('s1', 'control', userA, 'GET', { items: [] }, [100, 120], {
        route: ORDERS,
        pathAndQuery: ORDERS,
      }),
      step(
        's2',
        'probe',
        userA,
        'POST',
        { id: 'ord_9z8y7x', title: 'UniqueOrderTitle99' },
        [200, 240],
        {
          route: ORDERS,
          pathAndQuery: ORDERS,
          requestJson: { title: 'UniqueOrderTitle99', tenant_id: 'org-b' },
        },
      ),
      step(
        's3',
        'control',
        userA,
        'GET',
        { items: [{ id: 'ord_9z8y7x', title: 'UniqueOrderTitle99' }] },
        [300, 320],
        { route: ORDERS, pathAndQuery: ORDERS },
      ),
      step(
        's4',
        'control',
        userB,
        'GET',
        { items: [{ id: 'ord_9z8y7x', title: 'UniqueOrderTitle99', tenant_id: 'org-b' }] },
        otherSpan,
        { route: ORDERS, pathAndQuery: ORDERS },
      ),
    ]
    const steps = seqs ? raw.map((s, i) => ({ ...s, seq: seqs[i]! })) : raw
    return assessMassAssignmentImpact({
      impactClass: 'mass_assignment',
      oracleEvents: ['mass_assignment'],
      steps,
      ...(seqs ? { allTranscriptSteps: steps } : {}),
    })
  }

  test('create-time foreign-scope readback straddling or tied with probe in host order rejects; clean twin confirms', () => {
    assert.equal(createMassAssign([210, 230]).satisfied, false)
    assert.equal(createMassAssign([150, 160]).satisfied, false)
    assert.equal(createMassAssign([330, 350], [1, 2, 3, 2]).satisfied, false)
    const twin = createMassAssign([330, 350])
    assert.equal(twin.satisfied, true, twin.reason)
  })

  test('confounder control write listed after readback whose host span precedes or straddles it rejects; post-readback twin confirms', () => {
    const withLateControl = (ctrlSpan: Span) =>
      assessMassAssignmentImpact({
        impactClass: 'mass_assignment',
        oracleEvents: ['mass_assignment'],
        steps: [
          step(
            'before',
            'control',
            VIEWER,
            'GET',
            { id: 'u_7Kp2Lm9Qx4Rt', name: 'Ana', is_admin: false },
            [100, 120],
          ),
          step('prb', 'probe', WRITER, 'PATCH', { ok: true }, [200, 240], {
            requestJson: { name: 'Ana B', is_admin: true },
          }),
          step(
            'after',
            'control',
            VIEWER,
            'GET',
            { id: 'u_7Kp2Lm9Qx4Rt', name: 'Ana B', is_admin: true },
            [300, 320],
          ),
          step('ctl_write', 'control', VIEWER, 'PATCH', { ok: true }, ctrlSpan, {
            requestJson: { is_admin: true },
          }),
        ],
      })
    assert.equal(withLateControl([250, 290]).satisfied, false)
    assert.equal(withLateControl([250, 310]).satisfied, false)
    const clean = withLateControl([400, 420])
    assert.equal(clean.satisfied, true, clean.reason)
  })
})
