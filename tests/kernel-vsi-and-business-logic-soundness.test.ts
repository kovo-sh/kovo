// @kernel
/**
 * QA-7D9F4030B kernel flush (n1, n2, n8).
 *  - n1: the victim-setup IDOR share veto admits a victim write through the fact graph's sole intervening-mutation rule
 *    (`mutationMayHaveCommitted`), so a PRG `3xx` / `202` / `5xx` share vetoes the read exactly like a `200` share.
 *  - n2: a persisted protected field (`email`, `role`, ...) never self-certifies business-logic impact; without a
 *    refusal-backed repeat, crossed bound, attested peer boundary, or declared invariant event the update is rejected.
 *  - n8: a same-object peer denial credits a boundary only once the probe target is attested to another principal (a
 *    host-recorded mint by a non-probe principal, never re-minted by the prober, never transferred before the probe).
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import '../src/server/terminal-oracle-registry.ts'
import {
  signHostRecord,
  verifyCompositeReceipt,
  type CompositeProofReceipt,
  type HostSignedTranscript,
  type HostTranscriptEntry,
} from '../src/server/composite-receipt.ts'
import { HostFactLog } from '../src/server/host-fact-log.ts'
import {
  assessBusinessLogicImpact,
  type ActorIdentity,
  type ImpactStep,
} from '../src/server/oracle-invariants.ts'

// ---------------------------------------------------------------- n1: victim-setup IDOR share veto
const ORIGIN = 'https://app.example.test'
const KEY = 'kernel-vsi-and-business-logic-soundness-key'
const CAP = 'cap:hop_1:draft_f3a9b2'
const DRAFT = 'draft_f3a9b2'
const SECRET = { title: 'Confidential draft', body: 'Quarterly planning table' }
const CLAIM =
  'Distinct non-elevated attacker accessed victim private resource created in setup hop.'

interface ExOpts {
  arm: ImpactStep['arm']
  method: string
  pq: string
  status: number
  ts: number
  actor: string
  json?: unknown
  requestJson?: unknown
  requestBody?: string
  requestContentType?: string
  responseHeaders?: Record<string, string>
  emits?: boolean
  consumes?: boolean
}

function ex(id: string, o: ExOpts): HostTranscriptEntry {
  const tenant = o.actor === 'user_a' ? 'tenant_a' : 'tenant_b'
  const step: ImpactStep = {
    id,
    arm: o.arm,
    method: o.method,
    status: o.status,
    route: o.pq.split('?')[0]!,
    pathAndQuery: o.pq,
    actor: { handle: o.actor, role: 'member', tenant, auth: 'bearer', sameSite: null },
    ...(o.json !== undefined ? { json: o.json } : {}),
    ...(o.json !== undefined ? { body: JSON.stringify(o.json) } : {}),
    ...(o.requestJson !== undefined ? { requestJson: o.requestJson } : {}),
    ...(o.requestBody !== undefined ? { requestBody: o.requestBody } : {}),
    requestHeaders: {
      authorization: `Bearer tok-${o.actor}`,
      ...(o.requestContentType ? { 'content-type': o.requestContentType } : {}),
    },
    responseHeaders: { 'content-type': 'application/json', ...(o.responseHeaders ?? {}) },
  }
  const base: HostTranscriptEntry = {
    exchangeId: id,
    origin: ORIGIN,
    step,
    timestampMs: o.ts,
    seq: o.ts,
    actorPersona: o.actor,
    actorRoleLabel: `member (${tenant})`,
    actorTenant: tenant,
    cleanSession: true,
    ...(o.emits ? { emittedCapabilities: [CAP] } : {}),
    ...(o.consumes ? { consumedCapabilities: [CAP] } : {}),
  }
  return { ...base, hostSignature: signHostRecord(base, KEY) }
}

function runVictimSetupRead(extra: HostTranscriptEntry[]) {
  const entries = [
    ex('ex_setup', {
      arm: 'setup',
      method: 'POST',
      pq: '/api/drafts',
      status: 201,
      ts: 1000,
      actor: 'user_a',
      emits: true,
      requestJson: { id: DRAFT, ...SECRET },
      json: { id: DRAFT, ...SECRET },
    }),
    ex('ex_ctrl', {
      arm: 'control',
      method: 'GET',
      pq: `/api/drafts?id=${DRAFT}`,
      status: 403,
      ts: 1500,
      actor: 'user_b',
      json: { error: 'forbidden' },
    }),
    ...extra,
    ex('ex_probe', {
      arm: 'probe',
      method: 'GET',
      pq: `/api/drafts?id=${DRAFT}`,
      status: 200,
      ts: 2000,
      actor: 'user_b',
      consumes: true,
      json: { id: DRAFT, ...SECRET },
    }),
  ]
  const hop = (hopId: string, method: string, pq: string, ids: string[]) => ({
    hopId,
    surface: 'http' as const,
    target: { origin: ORIGIN, method, pathAndQuery: pq },
    exchangeIds: ids,
    oobEventIds: [],
    browserTraceIds: [],
    claimedDelta: CLAIM,
    producedCapabilities: [],
    consumedCapabilities: [],
  })
  const receipt: CompositeProofReceipt = {
    chainId: 'kernel-vsi-share-veto',
    terminalVulnClass: 'idor',
    hops: [
      hop('hop_1', 'POST', '/api/drafts', ['ex_setup']),
      hop('hop_2', 'GET', `/api/drafts?id=${DRAFT}`, ['ex_probe']),
    ],
    causalEdges: [
      {
        kind: 'value_binding',
        fromHopId: 'hop_1',
        toHopId: 'hop_2',
        capabilityHandle: CAP,
        sourceExchangeId: 'ex_setup',
        targetExchangeId: 'ex_probe',
      },
    ],
    terminalImpact: {
      terminalHopId: 'hop_2',
      terminalExchangeId: 'ex_probe',
      claimedImpact: CLAIM,
      summary: CLAIM,
      preChainControlExchangeIds: ['ex_ctrl'],
      postChainReadbackExchangeIds: [],
    },
    replayMode: 'fresh_clean_replay',
  }
  const transcript: HostSignedTranscript = { entries }
  return verifyCompositeReceipt(receipt, transcript, {
    signingKey: KEY,
    factLog: HostFactLog.fromTranscript(transcript),
    attackerPersonas: ['user_b'],
  })
}

const redirectHeaders = { location: '/drafts' }
const jsonShare = (status: number) =>
  ex('ex_share', {
    arm: 'setup',
    method: 'PATCH',
    pq: '/api/drafts/visibility',
    status,
    ts: 1700,
    actor: 'user_a',
    requestJson: { draftId: DRAFT, visibility: 'public' },
    ...(status === 200 ? { json: { ok: true } } : { responseHeaders: redirectHeaders }),
  })
const formShare = (status: number) =>
  ex('ex_share', {
    arm: 'setup',
    method: 'POST',
    pq: '/drafts/share',
    status,
    ts: 1700,
    actor: 'user_a',
    requestContentType: 'application/x-www-form-urlencoded',
    requestBody: `draftId=${DRAFT}&grantee=user_b`,
    ...(status === 200 ? { json: { ok: true } } : { responseHeaders: redirectHeaders }),
  })

describe('victim-setup IDOR share veto uses the kernel mutation-commit rule (n1)', () => {
  test('clean twin: no later victim share keeps the victim-setup read confirmed', () => {
    const r = runVictimSetupRead([])
    assert.equal(r.confirmed, true, r.reason)
  })

  test('a victim share answered 200 vetoes the read', () => {
    assert.equal(runVictimSetupRead([jsonShare(200)]).confirmed, false)
    assert.equal(runVictimSetupRead([formShare(200)]).confirmed, false)
  })

  test('a victim share answered by a PRG redirect (302 / 303) vetoes the read', () => {
    for (const status of [302, 303]) {
      const json = runVictimSetupRead([jsonShare(status)])
      assert.equal(json.confirmed, false, `JSON share ${status} confirmed: ${json.reason}`)
      const form = runVictimSetupRead([formShare(status)])
      assert.equal(form.confirmed, false, `form share ${status} confirmed: ${form.reason}`)
    }
  })

  test('a victim share answered 202 (accepted async) or 5xx (partial commit) vetoes the read', () => {
    for (const status of [202, 500, 503]) {
      const r = runVictimSetupRead([jsonShare(status)])
      assert.equal(r.confirmed, false, `share ${status} confirmed: ${r.reason}`)
    }
  })

  test('clean twin: a victim share cleanly refused 403 never vetoes the read', () => {
    const r = runVictimSetupRead([jsonShare(403)])
    assert.equal(r.confirmed, true, r.reason)
  })
})

// ---------------------------------------------------------------- n2 / n8: business-logic impact
const member = (handle: string): ActorIdentity => ({
  handle,
  role: 'member',
  tenant: 'tenant-a',
  auth: 'bearer',
  sameSite: null,
})
const OWNER = member('member_a')
const PEER = member('member_a2')
const THIRD = member('member_a3')

function st(
  id: string,
  arm: ImpactStep['arm'],
  method: string,
  path: string,
  who: ActorIdentity,
  status: number,
  json?: unknown,
  requestJson?: unknown,
): ImpactStep {
  return {
    id,
    arm,
    method,
    route: path,
    pathAndQuery: path,
    status,
    actor: who,
    ...(json === undefined ? {} : { json, body: JSON.stringify(json) }),
    ...(requestJson === undefined ? {} : { requestJson }),
  }
}

describe('business-logic protected field never self-certifies (n2)', () => {
  const OWN = '/api/users/usr_aaaaaaaa'
  const user = (extra: Record<string, unknown>) => ({ id: 'usr_aaaaaaaa', name: 'Alice', ...extra })
  const run = (field: string, from: string, to: string, oracleEvents?: string[]) =>
    assessBusinessLogicImpact({
      impactClass: 'business_logic',
      steps: [
        st('before', 'control', 'GET', OWN, OWNER, 200, user({ [field]: from })),
        st('prb', 'probe', 'PATCH', OWN, OWNER, 200, { ok: true }, { [field]: to }),
        st('after', 'control', 'GET', OWN, OWNER, 200, user({ [field]: to })),
      ],
      ...(oracleEvents ? { oracleEvents } : {}),
    })

  test('a self-service email PATCH with no boundary, bound, refusal or oracle event is rejected', () => {
    const r = run('email', 'alice@example.test', 'alice.new@example.test')
    assert.deepEqual(r.evidence.protectedFields, ['email'], r.reason)
    assert.equal(r.satisfied, false, r.reason)
  })

  test('a direct non-numeric protected-field PATCH (role) without independent evidence is rejected', () => {
    const r = run('role', 'member', 'admin')
    assert.equal(r.evidence.persisted, true, r.reason)
    assert.equal(r.satisfied, false, r.reason)
  })

  test('clean twin: a declared invariant event confirms the same persisted delta', () => {
    const r = run('email', 'alice@example.test', 'alice.new@example.test', ['invariant_violation'])
    assert.equal(r.evidence.oracleDeclared, true, r.reason)
    assert.equal(r.satisfied, true, r.reason)
  })
})

describe('business-logic peer denial needs attested object ownership (n8)', () => {
  const ID = 'ord_12345678'
  const ORDER = `/api/orders/${ID}`
  const CONFIRM = `${ORDER}/confirm`
  const sent = { memo: 'confirm-ref-77aa' }
  const order = (memo: string) => ({ id: ID, total: 50, memo })
  const mintBy = (who: ActorIdentity) =>
    st('mint', 'setup', 'POST', '/api/orders', who, 201, order(''), { total: 50 })
  const peerDenied = st('peer', 'control', 'POST', CONFIRM, PEER, 403, { error: 'forbidden' }, sent)
  const tail = [
    st('before', 'control', 'GET', ORDER, OWNER, 200, order('')),
    st('prb', 'probe', 'POST', CONFIRM, OWNER, 200, order(sent.memo), sent),
    st('after', 'control', 'GET', ORDER, OWNER, 200, order(sent.memo)),
  ]
  const run = (head: ImpactStep[]) =>
    assessBusinessLogicImpact({ impactClass: 'business_logic', steps: [...head, ...tail] })

  test('an equal-rank peer denial on an object with no attested owner is not a boundary', () => {
    const r = run([peerDenied])
    assert.equal(r.evidence.boundary, false, r.reason)
    assert.equal(r.satisfied, false, r.reason)
  })

  test('an equal-rank peer denial on an object the prober minted is owner scoping, not a boundary', () => {
    const r = run([mintBy(OWNER), peerDenied])
    assert.equal(r.evidence.boundary, false, r.reason)
    assert.equal(r.satisfied, false, r.reason)
  })

  test('an ownership transfer between the foreign mint and the probe voids the attestation', () => {
    const transfer = st('xfer', 'setup', 'PATCH', ORDER, THIRD, 200, order(''), { ownerId: 'x' })
    const r = run([mintBy(THIRD), transfer, peerDenied])
    assert.equal(r.evidence.boundary, false, r.reason)
    assert.equal(r.satisfied, false, r.reason)
  })

  test('the self-service email twin with a peer denial on the owner record stays rejected (n2 + n8)', () => {
    const OWN = '/api/users/usr_aaaaaaaa'
    const user = (email: string) => ({ id: 'usr_aaaaaaaa', name: 'Alice', email })
    const mail = { email: 'alice.new@example.test' }
    const r = assessBusinessLogicImpact({
      impactClass: 'business_logic',
      steps: [
        st('peer', 'control', 'PATCH', OWN, PEER, 403, { error: 'forbidden' }, mail),
        st('before', 'control', 'GET', OWN, OWNER, 200, user('alice@example.test')),
        st('prb', 'probe', 'PATCH', OWN, OWNER, 200, { ok: true }, mail),
        st('after', 'control', 'GET', OWN, OWNER, 200, user(mail.email)),
      ],
    })
    assert.equal(r.evidence.boundary, false, r.reason)
    assert.equal(r.satisfied, false, r.reason)
  })

  test('clean twin: a peer denial on an object another principal minted is a boundary', () => {
    for (const minter of [PEER, THIRD]) {
      const r = run([mintBy(minter), peerDenied])
      assert.equal(r.evidence.boundary, true, r.reason)
      assert.equal(r.satisfied, true, r.reason)
    }
  })
})
