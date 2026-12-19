/**
 * FCJ-W3 rejection pivots DX (<5s, `$0`, pure plus one real `head -40` process):
 *   1. `kovo-run --prove` plain text front-loads `why:` / `fix:` on lines 2-6 (ahead of kernel / timeline / frame / hint /
 *      card) and a real `head -40` keeps them;
 *   2. `kovo.diff`'s `control` arm binds the RBAC privileged control when no `privilegedControl` slot is tagged;
 *   3. typed pivots: `tenancy_topology_gap` (same-tenant tenancy -> `intra_tenant_rbac`, and the symmetric cross-tenant
 *      RBAC denial -> tenancy), `missing_exchange` slot facts with `kovo.diff` fixes, `field_scope_claim_gap` (binary
 *      body -> `resource_scoped_rbac`), and the `bfla` `denials=0` 404-hiding note;
 *   4. every pivot `fix:` line is pure SDK v2 (parses as JS; no `kovo.http`, no `role` option, no deleted v1 alias).
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { describe, it } from 'node:test'
import type { ProofScriptOutcome } from '../src/server/core/ports/kovo-scan-runtime.ts'
import {
  renderProveRunPlainText,
  type ProveTextView,
} from '../src/server/engine/coding-swarm/kovo-run-prove-text.ts'
import { boundPrivilegedControlOf } from '../src/server/verify/coding-prove/prove-rbac-settlement.ts'
import type { RoundRejectFacts } from '../src/server/verify/coding-prove/prove-reject-facts-types.ts'
import { rejectGuidanceOf } from '../src/server/verify/coding-prove/prove-reject-guidance.ts'
import type { RecordedProveExchange } from '../src/server/verify/coding-prove/prove-rejection-diagnostics.ts'
import { roundRoleSlotGap } from '../src/server/verify/coding-prove/prove-role-arity.ts'
import {
  tenancyRejectFactsOf,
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

const DELETED_V1 =
  /\bkovo\s*\.\s*(note|adopt|burst|race|defer|get|post|put|patch|delete)\b(?![-.\w])/

/** A `fix:` line is pure SDK v2: no v1 alias, no brokered `kovo.http`, no `role` option, and code lines parse as JS. */
function assertPureV2(lines: readonly string[]): void {
  assert.ok(lines.length > 0)
  for (const l of lines) {
    assert.doesNotMatch(l, DELETED_V1, l)
    assert.doesNotMatch(l, /kovo\.http\(|\brole\s*:/, l)
    if (l.startsWith('kovo.diff('))
      assert.doesNotThrow(
        () => new Function('kovo', 'admin', 'owner', 'outsider', 'url', 'init', l),
      )
  }
}

/** The `kovo.diff` fix of a typed control / probe persona-id pair (each arm a `kovo.users.all` id lookup). */
const personaDiff = (control: string, probe: string): string =>
  `kovo.diff({ control: () => kovo.users.all.find(u => u.id === "${control}").fetch(url, init), ` +
  `probe: () => kovo.users.all.find(u => u.id === "${probe}").fetch(url, init) })`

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
    disposition: { kind: 'not_applicable', reasonCode, operationKey: null },
    outcome,
    mode: 'read',
    script: '',
    exchanges: Array.from({ length: 30 }, (_, i) => ({
      exchangeId: `ex-${i + 1}`,
      method: 'GET',
      path: `/api/items/${i + 1}`,
      status: 200,
    })),
    savedSeq: 3,
    errorCard: {
      kind: 'first_hit',
      card: 'tenancy_topology_gap',
      text: Array.from({ length: 40 }, (_, i) => `card ${i + 1}`).join('\n'),
    },
    recipe: null,
    repeatCount: null,
  }
}

describe('front-loaded why: / fix: in kovo-run --prove stdout', () => {
  it('lines 2-6 carry the diagnosis ahead of a 30-exchange timeline, 12 hint lines and a 40-line card', () => {
    const text = renderProveRunPlainText(
      rejectedView(sameTenantPivot, 'same_tenant_not_cross_tenant'),
    )
    const lines = text.split('\n')
    assert.deepEqual(lines.slice(0, 5), [
      'REJECTED [not_applicable] same_tenant_not_cross_tenant cross_tenant_read/read r1',
      'why: stage settlement reason same_tenant_not_cross_tenant',
      'why: same_tenant_not_cross_tenant probe=bob@t1 peers=[alice]',
      'fix: kovo-run --prove intra_tenant_rbac --mode bfla',
      `fix: ${personaDiff('alice', 'bob')}`,
    ])
    const diagnosis = lines.flatMap((l, i) => (/^(why|fix): /.test(l) ? [i + 1] : []))
    assert.ok(
      diagnosis.every(n => n >= 2 && n <= 6),
      `diagnosis lines ${diagnosis}`,
    )
    assert.ok(lines.length > 40, 'the fixture must overflow head -40')
    const head = spawnSync('head', ['-40'], { input: text, encoding: 'utf8' })
    assert.equal(head.status, 0, head.stderr)
    assert.deepEqual(head.stdout.split('\n').slice(0, 5), lines.slice(0, 5))
  })

  it('a bfla denials=0 premise gap keeps its 3 why + 2 fix lines inside lines 2-6', () => {
    const gap: RoundRejectFacts = {
      kind: 'role_premise_gap',
      probeMethod: 'POST',
      probePath: '/fixture-a/flags',
      probePersona: 'member',
      denialWitnessCount: 0,
      unresolved: null,
      writeDenialWitnesses: 0,
      writeDenialRoutes: [],
      autoGuardUnresolved: null,
      peerPivot: { route: 'cross_tenant_write', mode: 'write', peers: ['alice'] },
    }
    const lines = renderProveRunPlainText(rejectedView(gap, 'missing_role_restriction_premise'))
      .split('\n')
      .slice(1, 6)
    assert.deepEqual(
      lines.map(l => l.slice(0, 4)),
      ['why:', 'why:', 'why:', 'fix:', 'fix:'],
    )
    assert.ok(lines.includes('why: denials=0: check 404-hiding (forbidden served as 404)'))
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

describe('typed topology / slot / field-scope / bfla pivots', () => {
  it('tenancy same_tenant_not_cross_tenant -> intra_tenant_rbac with same-tenant peers only', () => {
    const owner = ex('victimSetup', { actorPersona: 'alice', actorTenant: 'T1' })
    const probe = ex('probe', { actorPersona: 'bob', actorTenant: 't1' })
    const anon = ex('control', { actorPersona: 'anonymous', actorTenant: null })
    const foreign = ex(undefined, { actorPersona: 'carol', actorTenant: 't2' })
    const facts = tenancyRejectFactsOf(
      [owner, anon, foreign, probe],
      {
        rejectedBy: 'same_tenant_not_cross_tenant',
        citations: undefined,
        victimSetup: owner,
        probe,
        victimTenant: 't1',
      },
      'kovo_vc_0123456789abcdef',
      () => assert.fail('a topology witness never reads the fact log'),
    )
    assert.deepEqual(facts, sameTenantPivot)
    assertPureV2(rejectGuidanceOf(sameTenantPivot).fix)
  })

  it('symmetric RBAC: a cross-tenant denial pivots to tenancy with the other-tenant personas', () => {
    const probe = ex('probe', { actorPersona: 'bob', method: 'DELETE' })
    const round = [
      ex('privilegedControl', { actorPersona: 'alice', method: 'DELETE' }),
      ex(undefined, { actorPersona: 'carol', actorTenant: 't2', status: 403 }),
      probe,
    ]
    const pivot = {
      gap: 'cross_tenant_denial_not_role_premise',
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
    const g = rejectGuidanceOf(facts)
    assert.deepEqual(g.why, ['cross_tenant_denial_not_role_premise probe=bob@t1 peers=[carol]'])
    assert.deepEqual(g.fix, [
      'kovo-run --prove cross_tenant_write --mode delete',
      personaDiff('bob', 'carol'),
    ])
    assertPureV2(g.fix)
  })

  it('missing_exchange: the open control / probe slots render kovo.diff arms', () => {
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
    const fix = rejectGuidanceOf(both).fix
    assert.deepEqual(fix, [
      'kovo.diff({ control: () => user.fetch(url, init), ... })',
      'kovo.diff({ probe: () => user.fetch(url, init), ... })',
    ])
    assert.ok(fix.every(l => l.startsWith('kovo.diff(')))
    const withControl = [ex('control', { actorPersona: 'alice' }), ...untagged]
    const probeOnly = roundRoleSlotGap(['alice', 'bob'], withControl, 'role_tag', {
      control: boundPrivilegedControlOf(withControl),
      probe: undefined,
    })
    assert.deepEqual(probeOnly?.missing, ['probe'])
  })

  it('field_scope_claim_gap: a binary body pivots to resource_scoped_rbac', () => {
    const g = rejectGuidanceOf({
      kind: 'field_scope_claim_gap',
      binarySteps: [2, 3],
      contentType: 'application/pdf',
      baselinePersona: 'tenant_a_mgr',
      probePersona: 'tenant_a.viewer-2',
    })
    assert.deepEqual(g.why, ['binary body [#2,#3] application/pdf'])
    assert.deepEqual(g.fix, [
      'kovo-run --prove intra_tenant_rbac --mode resource_scoped_rbac',
      'kovo.diff({ control: () => kovo.users.all.find(u => u.id === "tenant_a_mgr").fetch(url, init), ' +
        'probe: () => kovo.users.all.find(u => u.id === "tenant_a.viewer-2").fetch(url, init) })',
    ])
    assertPureV2(g.fix)
  })

  it('bfla role_premise_gap: the 404-hiding note rides denials=0 only', () => {
    const gap = (denialWitnessCount: number): RoundRejectFacts => ({
      kind: 'role_premise_gap',
      probeMethod: 'POST',
      probePath: '/fixture-a/flags',
      probePersona: 'member',
      denialWitnessCount,
      unresolved: null,
      writeDenialWitnesses: 0,
      writeDenialRoutes: [],
      autoGuardUnresolved: null,
      peerPivot: null,
    })
    const note = 'denials=0: check 404-hiding (forbidden served as 404)'
    assert.ok(rejectGuidanceOf(gap(0)).why.includes(note))
    assert.ok(!rejectGuidanceOf(gap(2)).why.includes(note))
  })
})
