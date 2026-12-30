/**
 * DJ-VIS S3 paired pins (< 2s, $0, no network): a premise-verified `intra_tenant_rbac` write with no HTTP-readable state
 * delta (a bodyless `204` with no readback, or a markup readback that binds no record) routes to Tier 2 as a
 * `structural_block` lead, while every clean twin stays a hard drop: an unpremised self-scoped `204` (CE-9), another
 * oracle's readback code (CE-10), a prober-only PRG flash echo (CE-11), and a public `204`. Plus the non-adaptive
 * single-candidate soft-200 corroboration read (CE-6): fixed lexicographic route, one send per `(origin, member)`.
 */
import assert from 'node:assert/strict'
import { test } from 'node:test'
import { selectWireLeads, type SealedKisRow } from '../src/server/verify/leads/lead-admission.ts'
import {
  classifyKernelRejectCode,
  type RejectCodeWitness,
} from '../src/server/verify/leads/reject-lattice.ts'
import type {
  KernelInputSnapshotV1,
  KisFact,
} from '../src/server/verify/replay/kernel-input-snapshot.ts'

const ORIGIN = 'http://127.0.0.1:4410'
const CACHE = '/api/project/1/cache'
const CANARY = 'kovo_rb_s3markup0a1b2c3d4e5f6071829'
const VERIFIED_PREMISE = {
  kind: 'whitebox_guard',
  hostVerified: true,
  operationKey: `DELETE ${CACHE}`,
  requiredRole: 'admin',
  file: 'src/routes/project.ts',
  line: 12,
  symbol: 'requireAdmin',
  guardPattern: 'requireAdmin',
  scope: 'route',
}

interface FactSpec {
  readonly id: string
  readonly status: number
  readonly persona: string | null
  readonly method: string
  readonly path: string
  readonly body?: string
  readonly order: number
}
const fact = (f: FactSpec): KisFact => ({
  exchangeId: f.id,
  seq: f.order,
  sentOrder: 10 * f.order,
  doneOrder: 10 * f.order + 1,
  origin: ORIGIN,
  method: f.method,
  path: f.path,
  status: f.status,
  ...(f.body !== undefined
    ? { responseBody: f.body, responseHeaders: { 'content-type': 'text/html; charset=utf-8' } }
    : { responseBody: '' }),
  actorPersona: f.persona,
  actorTenant: f.persona ? 'tenant-a' : null,
  actorRole: f.persona === 'owner_a' ? 'admin' : f.persona ? 'member' : null,
  isAnonymous: f.persona === null,
})

function capsule(
  id: string,
  facts: readonly FactSpec[],
  o: {
    readonly reasonCode: string
    readonly oracle?: string
    readonly premise?: object | null
    readonly claims?: Record<string, unknown>
  },
): SealedKisRow {
  const snapshot = {
    schemaVersion: 1,
    oracle: o.oracle ?? 'intra_tenant_rbac',
    opId: null,
    outcome: 'rejected',
    reasonCode: o.reasonCode,
    failedStage: null,
    facts: facts.map(fact),
    personas: [],
    claims: {
      probe: facts[0]!.id,
      anonControls: facts.filter(f => f.persona === null).map(f => f.id),
      controls: [],
      transcript: null,
      ...o.claims,
    },
    canaries: [],
    policyPremise: o.premise === undefined ? VERIFIED_PREMISE : o.premise,
    verdict: {
      confirmed: false,
      reasonCode: o.reasonCode,
      rejectedBy: o.reasonCode,
      reason: o.reasonCode,
      missingFact: null,
    },
  } as unknown as KernelInputSnapshotV1
  return { id, snapshot }
}

const select = (rows: readonly SealedKisRow[]) => selectWireLeads({ rows, confirmed: [] })

/** `DELETE <path> -> 204` by a member, anonymous `-> anonStatus` on the same object. */
const bodyless204 = (id: string, path: string, reasonCode: string, anonStatus = 401) => [
  { id: `${id}-prb`, status: 204, persona: 'member_a', method: 'DELETE', path, order: 1 },
  { id: `${id}-anon`, status: anonStatus, persona: null, method: 'DELETE', path, order: 2 },
]

test('TP: premise-verified bodyless 204 RBAC write -> structural_block, admitted as a Tier 2 lead', () => {
  for (const code of ['missing_state_readback', 'missing_readback_field']) {
    const out = select([
      capsule(`kis-${code}`, bodyless204('t', CACHE, code), { reasonCode: code }),
    ])
    assert.equal(out.leads.length, 1, code)
    assert.equal(out.leads[0]!.admitClass, 'structural_block')
    assert.equal(out.leads[0]!.operationKey, 'DELETE /api/project/:id/cache')
    assert.equal(
      classifyKernelRejectCode(code, {
        kind: 'sealed_capsule',
        anonDeniedOnSameObject: true,
        oracle: 'intra_tenant_rbac_bfla',
        bodyless204WriteNoReadback: true,
        policyPremiseVerified: true,
        anonymousWriteEffect: false,
        crossPrincipalStoredExecution: false,
      }),
      'structural_block',
    )
  }
})

/** A member `POST /settings/members` write whose markup readback is read by `reader` (canary in the after page). */
function markupWrite(id: string, reader: string): SealedKisRow {
  const path = '/settings/members'
  const page = (inner: string) => `<!doctype html><html><body><ul>${inner}</ul></body></html>`
  return capsule(
    id,
    [
      { id: `${id}-prb`, status: 200, persona: 'member_a', method: 'POST', path, order: 2 },
      { id: `${id}-anon`, status: 403, persona: null, method: 'POST', path, order: 4 },
      {
        id: `${id}-before`,
        status: 200,
        persona: 'owner_a',
        method: 'GET',
        path,
        order: 1,
        body: page('<li>a</li>'),
      },
      {
        id: `${id}-after`,
        status: 200,
        persona: reader,
        method: 'GET',
        path,
        order: 3,
        body: page(`<li>a</li><li>${CANARY}</li>`),
      },
    ],
    {
      reasonCode: 'markup_readback_unbound',
      claims: {
        mode: 'write',
        before: `${id}-before`,
        after: `${id}-after`,
        mutationCanary: CANARY,
      },
    },
  )
}

test('TP: premise-verified markup_readback_unbound read back by a distinct owner -> structural_block lead', () => {
  const out = select([markupWrite('kis-markup', 'owner_a')])
  assert.equal(out.leads.length, 1, JSON.stringify(Object.fromEntries(out.drops)))
  assert.equal(out.leads[0]!.admitClass, 'structural_block')
})

test('clean twin CE-9: login-gated self-scoped 204 with no verified premise stays a hard drop', () => {
  const path = '/api/project/1/notifications'
  for (const premise of [null, { ...VERIFIED_PREMISE, hostVerified: false }]) {
    const out = select([
      capsule('kis-ce9', bodyless204('n', path, 'missing_state_readback'), {
        reasonCode: 'missing_state_readback',
        premise,
      }),
    ])
    assert.equal(out.leads.length, 0)
    assert.deepEqual(Object.fromEntries(out.drops), { reject_class_not_admissible: 1 })
  }
})

test('clean twin CE-10: another oracle readback code on a bodyless 204 keeps its default hard-drop class', () => {
  const code = 'mixed_op_race_missing_state_readback'
  const witness: RejectCodeWitness = {
    kind: 'sealed_capsule',
    anonDeniedOnSameObject: true,
    oracle: 'mixed_op_race',
    bodyless204WriteNoReadback: true,
    policyPremiseVerified: true,
    anonymousWriteEffect: false,
    crossPrincipalStoredExecution: false,
  }
  assert.equal(classifyKernelRejectCode(code, witness), 'flash_suppliable')
  assert.equal(
    classifyKernelRejectCode('missing_state_readback', { ...witness, oracle: 'tenancy_canary' }),
    'flash_suppliable',
  )
  const out = select([
    capsule('kis-ce10', bodyless204('r', CACHE, code), {
      reasonCode: code,
      oracle: 'mixed_op_race',
    }),
  ])
  assert.equal(out.leads.length, 0)
  assert.deepEqual(Object.fromEntries(out.drops), { reject_class_not_admissible: 1 })
})

test('clean twin CE-11: a prober-only PRG flash echo of the canary is a Stage E drop', () => {
  const out = select([markupWrite('kis-ce11', 'member_a')])
  assert.equal(out.leads.length, 0)
  assert.deepEqual(Object.fromEntries(out.drops), { operation_kernel_refuted: 1 })
  assert.equal(out.refutingCapsules, 1)
})

test('clean twin: a public 204 (anon served, or no anon denial) never admits', () => {
  const served = select([
    capsule('kis-pub', bodyless204('p', CACHE, 'missing_state_readback', 204), {
      reasonCode: 'missing_state_readback',
    }),
  ])
  assert.equal(served.leads.length, 0)
  const noAnon = select([
    capsule('kis-noanon', bodyless204('q', CACHE, 'missing_state_readback').slice(0, 1), {
      reasonCode: 'missing_state_readback',
    }),
  ])
  assert.equal(noAnon.leads.length, 0)
  assert.deepEqual(Object.fromEntries(noAnon.drops), { reject_class_not_admissible: 1 })
})

// ------------------------------------------------------------------------------------------------
// CE-6: non-adaptive single-candidate soft-200 corroboration
// ------------------------------------------------------------------------------------------------

const probe = { origin: ORIGIN, method: 'PUT', path: '/api/teams/t_9', actorPersona: 'member' }
