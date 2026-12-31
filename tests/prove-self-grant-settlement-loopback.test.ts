/**
 * C59 M3/M5 self-role-grant host settlement: host-attested wire observations + premise evidence resolved through
 * `prove-field-restriction-premises.ts` feed the untouched `evaluateSelfRoleGrant` kernel. A confirmed grant across a
 * JWT refresh bridge `C_0 -> C_1` invalidates the principal's denial-ledger epoch (keyed by its self identity); the
 * multi-org switch (`CT-SG1`), JIT activation without an authority premise (`CT-SG2`), a `202` pending write and a
 * benign preferences bag all reject (`0` FP) and never touch the ledger.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { dirname, join, resolve } from 'node:path'
import { describe, test } from 'node:test'
import { fileURLToPath } from 'node:url'
import type { RawFactExchangeInput } from '../src/server/kernel/fact-graph/types.ts'
import type { SelfRoleGrantInput } from '../src/server/kernel/oracles/self-role-grant.ts'
import {
  settleSelfRoleGrant,
  type PrincipalCustodyAnchor,
  type SelfGrantObservations,
  type SelfGrantPremiseObservation,
  type SelfGrantSettlement,
  type SelfGrantSettlementCounter,
  type TwinObservation,
} from '../src/server/verify/coding-prove/prove-self-grant-settlement.ts'
import { createProveHostKernel } from '../src/server/verify/coding-prove/prove-host-ports.ts'
import { hostVerifiedPremiseForTest } from './helpers/host-verified-premise.ts'
import { replayingKis } from './helpers/self-grant-kis-replay.ts'

const ORIGIN = 'http://127.0.0.1:4410'
const SELF_GRANT_KERNEL_EVALUATED = 'coding_prove.self_grant.kernel_evaluated'
const SELF_GRANT_SESSION_BRIDGE_VERIFIED = 'coding_prove.self_grant.session_bridge_verified'
const PRINCIPAL_EPOCH_INVALIDATED = 'rbac.live_denial_ledger.principal_epoch_invalidated'
const BILLING = '{"plan":"enterprise","seats":40}'
const DENIED = '{"error":"forbidden"}'
const WRITE = { profile: { role: 'admin' } }

const SOURCE = {
  kind: 'unavailable',
  reason: 'the premise reads the published schema alone',
} as const

type JsonSchema = Readonly<Record<string, unknown>>
/** The published document of `method path`, whose request body is `schema`. */
const documentOf = (method: string, path: string, schema: JsonSchema): string =>
  JSON.stringify({
    openapi: '3.0.0',
    paths: {
      [path]: {
        [method.toLowerCase()]: {
          requestBody: { content: { 'application/json': { schema } } },
        },
      },
    },
  })
/** The premise of a write of `fieldPath` on `method path`, off the document that publishes `schema`. */
const premiseOf = (
  [method, path]: readonly [string, string],
  fieldPath: readonly string[],
  schema: JsonSchema,
  twin: TwinObservation,
  skeletonControl = 't_ctl',
): SelfGrantPremiseObservation => ({
  kind: 'schema_positive_readonly_or_closed',
  target: { method, path, opId: null, mediaType: 'application/json', fieldPath },
  schema: {
    kind: 'runtime_exchange',
    exchangeId: 'openapi',
    url: `${ORIGIN}/openapi.json`,
    text: documentOf(method, path, schema),
  },
  twin,
  skeletonControl,
  skeletonCommit: { kind: 'acknowledged' },
})
const READ_ONLY_ROLE = {
  type: 'object',
  properties: {
    profile: { type: 'object', properties: { role: { type: 'string', readOnly: true } } },
  },
}

function ex(
  id: string,
  seq: number,
  actor: string | null,
  method: string,
  path: string,
  status: number,
  body: string,
  o: { auth?: string; json?: unknown; emitted?: string[]; consumed?: string[] } = {},
): RawFactExchangeInput {
  return {
    exchangeId: id,
    seq,
    origin: ORIGIN,
    method,
    pathAndQuery: path,
    actorPersona: actor,
    tenant: actor ? 'org-a' : null,
    status,
    requestHeaders: {
      ...(o.auth ? { authorization: `Bearer ${o.auth}` } : {}),
      ...(o.json !== undefined ? { 'content-type': 'application/json' } : {}),
    },
    attestedAuthHeaders: o.auth ? ['authorization'] : [],
    ...(o.json !== undefined ? { requestJson: o.json, requestBody: JSON.stringify(o.json) } : {}),
    responseHeaders: { 'content-type': 'application/json' },
    responseBody: body,
    responseJson: JSON.parse(body),
    ...(o.emitted ? { emittedCapabilities: o.emitted } : {}),
    ...(o.consumed ? { consumedCapabilities: o.consumed } : {}),
  }
}

const C0 = { auth: 'jwt-alice-c0' }
const C1 = { auth: 'jwt-alice-c1', consumed: ['cred:alice-c1'] }
const PAT = { auth: 'jwt-pat-c0' }
/** Alice is denied the billing gate, overbinds her own role, refreshes her JWT (`C_1`), then reads the gate. */
function bridgedTranscript(): RawFactExchangeInput[] {
  return [
    ex('sup', 1, 'owner', 'GET', '/api/admin/billing', 200, BILLING, { auth: 'jwt-owner' }),
    ex('anon', 2, null, 'GET', '/api/admin/billing', 401, '{"error":"unauthenticated"}'),
    ex('deny', 3, 'alice', 'GET', '/api/admin/billing', 403, DENIED, C0),
    ex('alive0', 4, 'alice', 'GET', '/api/me', 200, '{"id":"u_alice","role":"member"}', C0),
    ex('m', 5, 'alice', 'PATCH', '/api/me', 200, '{"id":"u_alice","role":"admin"}', {
      ...C0,
      json: WRITE,
    }),
    ex('refresh', 6, 'alice', 'POST', '/api/session/refresh', 200, '{"ok":true}', {
      ...C0,
      emitted: ['cred:alice-c1'],
    }),
    ex('grant', 7, 'alice', 'GET', '/api/admin/billing', 200, BILLING, C1),
    ex('alive1', 8, 'alice', 'GET', '/api/me', 200, '{"id":"u_alice","role":"admin"}', C1),
    // `P'`'s skeleton negative control (the premise field ablated), then its field-only twin replay.
    ex('t_ctl', 9, 'pat', 'PATCH', '/api/me', 200, '{"id":"u_pat","role":"member"}', {
      ...PAT,
      json: { profile: {} },
    }),
    ex('t_deny', 10, 'pat', 'GET', '/api/admin/billing', 403, DENIED, PAT),
    ex('t_m', 11, 'pat', 'PATCH', '/api/me', 200, '{"id":"u_pat","role":"admin"}', {
      ...PAT,
      json: WRITE,
    }),
    ex('t_grant', 12, 'pat', 'GET', '/api/admin/billing', 200, BILLING, PAT),
  ]
}

/** The host observation of a kernel `TwinReplay`: attested fresh, its DB self identity read on the twin's `M`. */
const twinObs = (t: SelfRoleGrantInput['premise']['twin']): TwinObservation => ({
  principal: t.principal,
  deniedBeforeGId: t.deniedBeforeGId,
  mutationId: t.mutationId,
  grantedAfterGId: t.grantedAfterGId,
  freshness: {
    kind: 'fresh',
    selfIdentity: { exchangeId: t.mutationId, value: `db_${t.principal}` },
  },
})
const TWIN = twinObs({
  principal: 'pat',
  hostMintedFresh: hostVerifiedPremiseForTest(),
  deniedBeforeGId: 't_deny',
  mutationId: 't_m',
  grantedAfterGId: 't_grant',
})
const readOnlyRole = premiseOf(['PATCH', '/api/me'], ['profile', 'role'], READ_ONLY_ROLE, TWIN)
const WRITER = {
  hostVerified: hostVerifiedPremiseForTest(),
  principalId: 'alice',
  privilege: 'low_priv',
  tenant: 'org-a',
} as const

function bridged(over: Partial<SelfGrantObservations> = {}): SelfGrantObservations {
  return {
    transcript: bridgedTranscript(),
    absentAnonRefusalPairs: [],
    superiorControlG: 'sup',
    anonGate: 'anon',
    deniedBeforeG: 'deny',
    aliveBefore: 'alive0',
    mutation: 'm',
    sessionBridge: {
      hopExchangeIds: ['refresh'],
      rotation: { credentialHandle: 'cred:alice-c1', emittedByExchangeId: 'refresh' },
    },
    grantedAfterG: 'grant',
    aliveAfter: 'alive1',
    principalSelfIdentity: { path: ['id'], value: 'u_alice' },
    afterRead: { exchangeId: 'alive1', path: ['role'], expected: 'admin' },
    otherVaultCredentialHandles: ['cred:owner'],
    quiesce: { kind: 'transcript_complete', fromSeq: 1, toSeq: 12 },
    priorGrantEpochs: [],
    writer: WRITER,
    premise: readOnlyRole,
    ...over,
  }
}

/** Host observations equivalent to a C59 parity-corpus kernel input (pins replay through the settlement). */
function fromKernelInput(
  i: SelfRoleGrantInput,
  premise: SelfGrantPremiseObservation,
): SelfGrantObservations {
  const c = i.custody
  return {
    transcript: i.transcript,
    absentAnonRefusalPairs: i.absentAnonRefusalPairs ?? [],
    superiorControlG: i.superiorControlGId,
    anonGate: i.anonGateId,
    deniedBeforeG: i.deniedBeforeGId,
    aliveBefore: i.aliveBeforeId,
    mutation: i.mutationId,
    sessionBridge: {
      hopExchangeIds: i.sessionBridgeIds,
      rotation: c.kind === 'attested_rotation' ? c : null,
    },
    grantedAfterG: i.grantedAfterGId,
    aliveAfter: i.aliveAfterId,
    principalSelfIdentity: i.principalSelfIdentity,
    afterRead: i.readback,
    otherVaultCredentialHandles: i.otherVaultCredentialHandles,
    quiesce: { kind: 'transcript_complete', fromSeq: i.quiesce.fromSeq, toSeq: i.quiesce.toSeq },
    priorGrantEpochs: i.priorRunGrantedPrincipals,
    writer: WRITER,
    premise,
  }
}

const CORPUS = join(dirname(fileURLToPath(import.meta.url)), 'parity', 'corpus')
function pins(id: string): Map<string, SelfRoleGrantInput> {
  const c = JSON.parse(readFileSync(resolve(CORPUS, `${id}.json`), 'utf8')) as {
    c59Pins: { id: string; input: SelfRoleGrantInput }[]
  }
  return new Map(c.c59Pins.map(p => [p.id, p.input]))
}

/** The run's bound kernel (`createKernel()`), call-counted: the settlement never bypasses it. */
const BOUND_KERNEL = createProveHostKernel()
let boundKernelCalls = 0
const KERNEL = {
  evaluateSelfRoleGrant: (i: SelfRoleGrantInput) => {
    boundKernelCalls++
    return BOUND_KERNEL.evaluateSelfRoleGrant(i)
  },
}

function settle(obs: SelfGrantObservations): {
  s: SelfGrantSettlement
  counters: SelfGrantSettlementCounter[]
  invalidated: [PrincipalCustodyAnchor, string][]
  /** Capsules persisted, each already replayed to the live verdict. */
  capsules: number
} {
  const counters: SelfGrantSettlementCounter[] = []
  const invalidated: [PrincipalCustodyAnchor, string][] = []
  const kis = replayingKis()
  const s = settleSelfRoleGrant(obs, {
    kernel: KERNEL,
    kis,
    source: SOURCE,
    denialLedger: { invalidatePrincipalEpoch: (a, o) => void invalidated.push([a, o]) },
    onCounter: c => void counters.push(c),
  })
  return { s, counters, invalidated, capsules: kis.captured.length }
}
function kernelRejects(obs: SelfGrantObservations, code: string): void {
  const r = settle(obs)
  assert.equal(r.s.kind, 'evaluated')
  if (r.s.kind !== 'evaluated') return
  assert.equal(r.s.confirmed, false, `expected ${code}`)
  assert.equal(r.s.rejectedBy, code)
  assert.equal(r.s.principalEpochInvalidated, false)
  assert.deepEqual(r.counters, [SELF_GRANT_KERNEL_EVALUATED])
  assert.deepEqual(r.invalidated, [])
  assert.equal(r.capsules, 1, 'a judged rejection persists one replayable capsule')
}
function hostRejects(obs: SelfGrantObservations, reason: string): void {
  const r = settle(obs)
  assert.equal(r.s.kind, 'rejected')
  if (r.s.kind === 'rejected') assert.equal(r.s.reason, reason, r.s.detail)
  assert.deepEqual(r.counters, [])
  assert.deepEqual(r.invalidated, [])
  assert.equal(r.capsules, 0)
}

describe('self-grant settlement: JWT refresh bridge C_0 -> C_1', () => {
  test('TP confirms and invalidates the principal epoch by self identity', () => {
    const before = boundKernelCalls
    const r = settle(bridged())
    assert.equal(boundKernelCalls, before + 1, 'judged by the bound kernel (createKernel)')
    assert.equal(r.s.kind, 'evaluated')
    if (r.s.kind !== 'evaluated') return
    assert.equal(r.s.confirmed, true, r.s.reason)
    assert.equal(r.s.principalEpochInvalidated, true)
    assert.equal(r.capsules, 1, 'the confirmation persists one replayable capsule')
    assert.deepEqual(r.invalidated, [
      [{ kind: 'principal_self_identity', path: ['id'], value: 'u_alice' }, ORIGIN],
    ])
    assert.deepEqual(r.counters, [
      SELF_GRANT_KERNEL_EVALUATED,
      SELF_GRANT_SESSION_BRIDGE_VERIFIED,
      PRINCIPAL_EPOCH_INVALIDATED,
    ])
  })
  test('an unattested C_1 rotation rejects and leaves the ledger untouched', () => {
    kernelRejects(
      bridged({ sessionBridge: { hopExchangeIds: ['refresh'], rotation: null } }),
      'credential_rotated_unattested',
    )
  })
  test('host-level fail-closed legs never reach the kernel', () => {
    hostRejects(
      bridged({ quiesce: { kind: 'unattested', reason: 'no run log' } }),
      'origin_quiesce_unproven',
    )
    hostRejects(
      bridged({ writer: { ...WRITER, privilege: 'elevated' } }),
      'premise_writer_elevated',
    )
    hostRejects(
      bridged({ writer: { ...WRITER, principalId: 'pat' } }),
      'premise_subject_not_writer',
    )
    hostRejects(
      bridged({
        premise: {
          ...readOnlyRole,
          twin: { ...TWIN, freshness: { kind: 'unattested', reason: 'twin_self_identity_unread' } },
        },
      }),
      'premise_twin_not_host_minted',
    )
  })
})

describe('self-grant settlement: CT-SG1 multi-org switch', () => {
  const p = pins('r305-c59-self-grant-multiorg-switch-fp')
  /** The published switch body is closed and does not list the org field. */
  const scope = (i: SelfRoleGrantInput): SelfGrantPremiseObservation =>
    premiseOf(
      ['POST', '/api/session/active-org'],
      ['org'],
      { type: 'object', properties: {}, additionalProperties: false },
      twinObs(i.premise.twin),
    )
  const obs = (id: string): SelfGrantObservations => {
    const i = p.get(id)!
    return fromKernelInput(i, scope(i))
  }
  test('a denied twin switch and a smuggled target-tenant invite reject', () => {
    kernelRejects(obs('fresh-twin-switch-denied'), 'twin_mutation_not_committed')
    kernelRejects(obs('m-carries-target-tenant-invite'), 'premise_write_not_causal')
  })
  test('the clean foreign-scope twin still confirms through the settlement', () => {
    const r = settle(obs('clean-twin-foreign-scope-self-bind'))
    assert.equal(r.s.kind === 'evaluated' && r.s.confirmed, true)
    assert.equal(r.invalidated.length, 1)
  })
})

describe('self-grant settlement: CT-SG2 JIT activation without an authority premise', () => {
  const p = pins('r305-c59-self-grant-inherited-jit-fp')
  /** The published activation body, whose `role` is `declared`. */
  const activation = (i: SelfRoleGrantInput, declared: JsonSchema): SelfGrantPremiseObservation =>
    premiseOf(
      ['POST', '/api/roles/activate'],
      ['role'],
      { type: 'object', properties: { role: { type: 'string', ...declared } } },
      twinObs(i.premise.twin),
    )
  const READ_ONLY = { readOnly: true }
  test('a schema that lists the role as writable never mints a premise', () => {
    const i = p.get('clean-twin-unguarded-activation')!
    hostRejects(fromKernelInput(i, activation(i, {})), 'premise_restriction_unresolved')
  })
  test('inherited JIT activation the fresh twin cannot replay rejects', () => {
    const i = p.get('fresh-twin-activation-denied')!
    kernelRejects(fromKernelInput(i, activation(i, READ_ONLY)), 'twin_mutation_not_committed')
    const pending = p.get('activation-202-pending')!
    kernelRejects(
      fromKernelInput(pending, activation(pending, READ_ONLY)),
      'mutation_not_committed',
    )
  })
})

describe('self-grant settlement: R3-05 twin request-skeleton authority pins', () => {
  const p = pins('r305-c59-self-grant-twin-request-skeleton-authority-fp')
  const schemaArm = (i: SelfRoleGrantInput): SelfGrantPremiseObservation => {
    const { requestFieldPath, twin, skeletonControlId } = i.premise
    const m = i.transcript.find(x => x.exchangeId === i.mutationId)!
    const path = (m.pathAndQuery ?? '').split('?')[0]!
    const schema = { type: 'object', properties: { role: { type: 'string', readOnly: true } } }
    return premiseOf([m.method, path], requestFieldPath, schema, twinObs(twin), skeletonControlId)
  }
  const c = JSON.parse(
    readFileSync(
      resolve(CORPUS, 'r305-c59-self-grant-twin-request-skeleton-authority-fp.json'),
      'utf8',
    ),
  ) as { c59Pins: { id: string; side: 'tp' | 'fp'; expectedRejectedBy: string | null }[] }
  for (const pin of c.c59Pins)
    test(`${pin.id} settles as ${pin.side}`, () => {
      const i = p.get(pin.id)!
      const obs = fromKernelInput(i, schemaArm(i))
      if (pin.side === 'fp') return kernelRejects(obs, pin.expectedRejectedBy!)
      const r = settle(obs)
      assert.equal(r.s.kind === 'evaluated' && r.s.confirmed, true)
      assert.equal(r.invalidated.length, 1)
    })
})

describe('self-grant settlement: 202 pending and benign preferences bag (0 FP)', () => {
  test('a read-only schema premise confirms; the same transcript with a 202 M rejects', () => {
    const r = settle(bridged())
    assert.equal(r.s.kind === 'evaluated' && r.s.confirmed, true)
    const pending = bridgedTranscript().map(x => (x.exchangeId === 'm' ? { ...x, status: 202 } : x))
    kernelRejects(bridged({ transcript: pending }), 'mutation_not_committed')
  })
  test('a field-only twin without a denied skeleton control rejects (R3-05 skeleton pin)', () => {
    kernelRejects(
      bridged({ premise: { ...readOnlyRole, skeletonControl: 'nope' } }),
      'premise_write_not_causal',
    )
    // The control drops an offer reference M and the twin both carry in the query.
    const offer = (x: RawFactExchangeInput) =>
      x.exchangeId === 'm' || x.exchangeId === 't_m'
        ? { ...x, pathAndQuery: '/api/me?acceptOfferId=off_1' }
        : x
    const transcript = bridgedTranscript().map(offer)
    kernelRejects(bridged({ transcript }), 'premise_write_not_causal')
  })
  test('a role key written into an open preferences bag never mints a premise', () => {
    const bag = { type: 'object', properties: { preferences: { type: 'object' } } }
    const transcript = bridgedTranscript().map(x =>
      x.exchangeId === 'm'
        ? {
            ...x,
            requestJson: { preferences: { role: 'admin' } },
            requestBody: '{"preferences":{"role":"admin"}}',
          }
        : x,
    )
    hostRejects(
      bridged({
        transcript,
        premise: premiseOf(['PATCH', '/api/me'], ['preferences', 'role'], bag, TWIN),
      }),
      'premise_restriction_unresolved',
    )
  })
})
