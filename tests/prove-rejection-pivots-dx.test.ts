/**
 * FCJ-W3 rejection pivots DX (<5s, `$0`, pure plus one real `head -40` process):
 *   1. `kovo-run --prove` plain text front-loads `why:` on lines 2-3 (ahead of kernel / timeline / frame / hint), the
 *      typed fact projected verbatim (`why: fact <kind> key=value ...`), and a real `head -40` keeps them;
 *   2. `kovo.diff`'s `control` arm binds the RBAC privileged control when no `privilegedControl` slot is tagged;
 *   3. typed pivot facts: `tenancy_topology_gap` (same-tenant tenancy -> `intra_tenant_rbac`, and the symmetric
 *      cross-tenant RBAC denial -> tenancy) and `missing_exchange` slot facts.
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { describe, it } from 'node:test'
import type { ProofScriptOutcome } from '../src/server/core/ports/kovo-scan-runtime.ts'
import {
  renderProveRunPlainText,
  type ProveTextView,
} from '../src/server/engine/coding-swarm/kovo-run-prove-text.ts'
import { boundPrivilegedControlOf } from '../src/server/verify/coding-prove/choreography/families/rbac.choreography.ts'
import type { RoundRejectFacts } from '../src/server/verify/coding-prove/prove-reject-facts-types.ts'
import type { RecordedProveExchange } from '../src/server/verify/coding-prove/prove-rejection-diagnostics.ts'
import { roundRoleSlotGap } from '../src/server/verify/coding-prove/prove-role-arity.ts'
import {
  standingRejectFactsOf,
  tenancyTopologyGapOf,
} from '../src/server/verify/coding-prove/prove-tenancy-reject-facts.ts'

type FactsOf<K extends RoundRejectFacts['kind']> = Extract<RoundRejectFacts, { kind: K }>

const ORIGIN = 'http://127.0.0.1:9'
let seq = 0
function ex(
  roleTag: string | undefined,
  extra: Partial<Record<keyof RecordedProveExchange, unknown>> = {},
): RecordedProveExchange {
  seq += 1
  const path = (extra.path as string | undefined) ?? '/api/items/7'
  return {
    exchangeId: `ex-${seq}`,
    seq,
    origin: ORIGIN,
    method: 'GET',
    path,
    pathAndQuery: path,
    query: {},
    rawRequestUrl: `${ORIGIN}${path}`,
    rawRequestHeaders: {},
    rawRequestBody: undefined,
    requestHeaders: {},
    requestBody: undefined,
    requestJson: undefined,
    status: 200,
    responseHeaders: { 'content-type': 'application/json' },
    responseBody: '{"ok":true}',
    responseJson: { ok: true },
    actorPersona: 'alice',
    actorTenant: 't1',
    actorRole: 'member',
    credentialFingerprint: 'fp',
    usedHandles: [],
    ...(roleTag === undefined ? {} : { roleTag }),
    ...extra,
  } as RecordedProveExchange
}

const sameTenantPivot: FactsOf<'tenancy_topology_gap'> = {
  kind: 'tenancy_topology_gap',
  pivot: { gap: 'same_tenant_not_cross_tenant', oracle: 'intra_tenant_rbac', mode: 'bfla' },
  probePersona: 'bob',
  probeTenant: 't1',
  peers: ['alice'],
}

function rejectedView(fact: RoundRejectFacts, reasonCode: string): ProveTextView {
  const outcome = {
    confirmed: false,
    oracle: 'cross_tenant_read',
    round: 1,
    reasonCode,
    failedStage: 'settlement',
    hint: Array.from({ length: 12 }, (_, i) => `host fact line ${i + 1}`).join('\n'),
    rejectionFacts: {
      witness: { kind: 'typed_fact', fact, citation: null },
      contractGaps: [],
      truncation: { truncated: false },
    },
  } as unknown as ProofScriptOutcome
  return {
    disposition: {
      origin: null,
      kind: 'not_applicable',
      reasonCode,
      operation: null,
      targetPath: null,
      oracle: 'intra_tenant_rbac',
      scope: { kind: 'operation' },
      tier1Reach: null,
    },
    outcome,
    mode: 'read',
    script: '',
    exchanges: Array.from({ length: 30 }, (_, i) => ({
      exchangeId: `ex-${i + 1}`,
      persona: 'alice',
      method: 'GET',
      path: `/api/items/${i + 1}`,
      wireRoute: `/api/items/${i + 1}`,
      status: 200,
    })),
    savedSeq: 3,
    recipe: null,
    example: null,
    repeatCount: null,
  }
}

describe('front-loaded why: / fix: in kovo-run --prove stdout', () => {
  it('lines 2-4 carry the raw typed fact and its plain diagnosis ahead of a 30-exchange timeline and 12 hint lines', () => {
    const text = renderProveRunPlainText(
      rejectedView(sameTenantPivot, 'same_tenant_not_cross_tenant'),
    )
    const lines = text.split('\n')
    assert.deepEqual(lines.slice(0, 4), [
      'REJECTED [not_applicable] same_tenant_not_cross_tenant cross_tenant_read/read r1',
      'why: stage settlement reason same_tenant_not_cross_tenant',
      'why: fact tenancy_topology_gap ' +
        'pivot={"gap":"same_tenant_not_cross_tenant","oracle":"intra_tenant_rbac","mode":"bfla"} ' +
        'probePersona=bob probeTenant=t1 peers=["alice"]',
      'diagnosis: bob and same-tenant peer (alice) share tenant t1, so cross-tenant isolation does not apply. ' +
        'Pivot immediately to intra_tenant_rbac on existing seeded records without mutating team or role membership.',
    ])
    const diagnosis = lines.flatMap((l, i) => (/^(why|fix|diagnosis): /.test(l) ? [i + 1] : []))
    assert.deepEqual(diagnosis, [2, 3, 4])
    assert.ok(lines.length > 40, 'the fixture must overflow head -40')
    const head = spawnSync('head', ['-40'], { input: text, encoding: 'utf8' })
    assert.equal(head.status, 0, head.stderr)
    assert.deepEqual(head.stdout.split('\n').slice(0, 4), lines.slice(0, 4))
  })
})

describe("kovo.diff's control arm binds the privileged control", () => {
  it('privilegedControl wins; a kovo.diff control arm stands in; nothing tagged binds nothing', () => {
    const control = ex('control', { actorPersona: 'admin' })
    const priv = ex('privilegedControl', { actorPersona: 'owner' })
    assert.equal(boundPrivilegedControlOf([control, priv]), priv)
    assert.equal(boundPrivilegedControlOf([ex('probe'), control]), control)
    assert.equal(boundPrivilegedControlOf([ex('probe'), ex(undefined)]), undefined)
  })
})

describe('typed topology / slot pivot facts', () => {
  it('tenancy same_tenant_not_cross_tenant -> intra_tenant_rbac with same-tenant peers only', () => {
    const owner = ex('victimSetup', { actorPersona: 'alice', actorTenant: 'T1' })
    const probe = ex('probe', { actorPersona: 'bob', actorTenant: 't1' })
    const anon = ex('control', { actorPersona: 'anonymous', actorTenant: null })
    const foreign = ex(undefined, { actorPersona: 'carol', actorTenant: 't2' })
    const facts = standingRejectFactsOf(
      [owner, anon, foreign, probe],
      probe,
      'same_tenant_not_cross_tenant',
      'kovo_vc_0123456789abcdef',
    )
    assert.deepEqual(facts, sameTenantPivot)
  })

  it('symmetric RBAC: a cross-tenant denial pivots to tenancy with the other-tenant personas', () => {
    const probe = ex('probe', { actorPersona: 'bob', method: 'DELETE' })
    const round = [
      ex('privilegedControl', { actorPersona: 'alice', method: 'DELETE' }),
      ex(undefined, { actorPersona: 'carol', actorTenant: 't2', status: 403 }),
      probe,
    ]
    const pivot = {
      gap: 'cross_tenant_denial_observed',
      oracle: 'cross_tenant_write',
      mode: 'delete',
    } as const
    const facts = tenancyTopologyGapOf(round, probe, pivot)
    assert.deepEqual(facts, {
      kind: 'tenancy_topology_gap',
      pivot,
      probePersona: 'bob',
      probeTenant: 't1',
      peers: ['carol'],
    })
  })

  it('missing_exchange: the open control / probe slots are named as typed facts', () => {
    const untagged = [
      ex(undefined, { actorPersona: 'alice' }),
      ex(undefined, { actorPersona: 'bob' }),
    ]
    const both = roundRoleSlotGap(['alice', 'bob'], untagged, 'role_tag', {
      control: boundPrivilegedControlOf(untagged),
      probe: undefined,
    })
    assert.ok(both)
    assert.deepEqual(both.missing, ['control', 'probe'])
    const withControl = [ex('control', { actorPersona: 'alice' }), ...untagged]
    const probeOnly = roundRoleSlotGap(['alice', 'bob'], withControl, 'role_tag', {
      control: boundPrivilegedControlOf(withControl),
      probe: undefined,
    })
    assert.deepEqual(probeOnly?.missing, ['probe'])
  })
})
