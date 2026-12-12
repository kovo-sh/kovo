/**
 * Rung-1 (<5s, `$0`) pins for the host field-restriction premise verifier and the per-resource role-guard tuple
 * verifier: a positive runtime-bound `readOnly` / closed-object schema declaration resolves, a field merely omitted
 * from an open schema never does, self grants need a low-privilege writer on its own record, and per-resource guard
 * roles are symbol-resolved (`ProjectRole.ADMIN` never equals `OrgRole.ADMIN`) with opaque, non-English constants.
 */
import assert from 'node:assert/strict'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { after, before, describe, it } from 'node:test'
import {
  verifyCamGuardAnchor,
  type CamGuardAnchorCounter,
} from '../src/server/discovery/audit/cam-guard-anchor-verifier.ts'
import {
  CAM_RESOURCE_GUARD_LEXER_FALLBACK,
  CAM_RESOURCE_GUARD_TUPLE_EXTRACTED,
  CAM_RESOURCE_GUARD_ROLE_UNRESOLVED,
  extractResourceGuards,
  sameRoleConst,
  type CamResourceGuardCounter,
  type ResourceGuardModules,
} from '../src/server/discovery/audit/cam-resource-guard-verifier.ts'
import type { WriterAuthority } from '../src/server/kernel/oracles/protocol-state-mass-premise.ts'
import {
  resolveFieldRestrictionPremise,
  resolveSelfGrantAuthorityPremise,
  type FieldRestrictionEvidence,
  type FieldRestrictionTarget,
} from '../src/server/verify/coding-prove/prove-field-restriction-premises.ts'

const OPENAPI = {
  openapi: '3.0.3',
  servers: [{ url: 'https://app.test/api' }],
  paths: {
    '/members/{memberId}': {
      patch: {
        requestBody: {
          content: { 'application/json': { schema: { $ref: '#/components/schemas/MemberPatch' } } },
        },
      },
    },
    '/notes/{noteId}': {
      put: {
        requestBody: {
          content: { 'application/json': { schema: { $ref: '#/components/schemas/Note' } } },
        },
      },
    },
  },
  components: {
    schemas: {
      MemberPatch: {
        type: 'object',
        additionalProperties: false,
        properties: {
          displayName: { type: 'string' },
          grade: { type: 'string', readOnly: true },
        },
      },
      Note: { type: 'object', properties: { body: { type: 'string' } } },
    },
  },
}

const target = (path: string, fieldPath: string[], method = 'PATCH'): FieldRestrictionTarget => ({
  method,
  path,
  opId: null,
  fieldPath,
})

describe('field-restriction premise verifier', () => {
  let repo = ''
  before(() => {
    repo = mkdtempSync(join(tmpdir(), 'field-premise-'))
    mkdirSync(join(repo, 'docs'))
    mkdirSync(join(repo, 'src'))
    writeFileSync(join(repo, 'docs', 'openapi.json'), JSON.stringify(OPENAPI, null, 2))
    writeFileSync(
      join(repo, 'src', 'member.ts'),
      'export class Member {\n  displayName = ""\n  @Column({ update: false }) grade = "a"\n}\n',
    )
  })
  after(() => rmSync(repo, { recursive: true, force: true }))
  const mounted = () => ({ kind: 'mounted' as const, repoRoot: repo })
  const schemaEvidence: FieldRestrictionEvidence = {
    kind: 'schema_read_only',
    schema: { kind: 'repo_file', file: 'docs/openapi.json' },
  }

  it('accepts a positive readOnly declaration bound to the runtime operation', () => {
    const r = resolveFieldRestrictionPremise({
      target: target('/api/members/m-123', ['grade']),
      evidence: schemaEvidence,
      source: mounted(),
    })
    assert.equal(r.kind, 'resolved')
    assert.ok(r.kind === 'resolved' && r.premise.kind === 'schema_read_only')
    assert.equal(r.premise.declaration, 'read_only')
    assert.equal(r.premise.hostVerified, true)
    assert.deepEqual(r.premise.target, { method: 'PATCH', pathTemplate: '/api/members/{memberId}' })
    assert.equal(r.premise.schemaRef, '#/components/schemas/MemberPatch/properties/grade')
    assert.equal(r.premise.file, 'docs/openapi.json')
    const lines = JSON.stringify(OPENAPI, null, 2).split('\n')
    assert.match(lines[r.premise.line - 1]!, /"readOnly": true/)
  })

  it('accepts omission only from a closed (additionalProperties: false) object', () => {
    const r = resolveFieldRestrictionPremise({
      target: target('/api/members/m-123', ['ownerTier']),
      evidence: schemaEvidence,
      source: mounted(),
    })
    assert.ok(r.kind === 'resolved' && r.premise.kind === 'schema_read_only')
    assert.equal(r.premise.declaration, 'closed_input_omission')
  })

  it('rejects mere omission from an open schema and a declared-writable field', () => {
    const omitted = resolveFieldRestrictionPremise({
      target: target('/api/notes/n-9', ['ownerTier'], 'PUT'),
      evidence: schemaEvidence,
      source: mounted(),
    })
    assert.deepEqual(omitted.kind === 'rejected' && omitted.reason, 'schema_field_merely_omitted')
    const writable = resolveFieldRestrictionPremise({
      target: target('/api/members/m-123', ['displayName']),
      evidence: schemaEvidence,
      source: mounted(),
    })
    assert.deepEqual(writable.kind === 'rejected' && writable.reason, 'schema_field_writable')
  })

  it('rejects a schema operation that does not bind the runtime probe', () => {
    const r = resolveFieldRestrictionPremise({
      target: target('/api/members/m-123/extra', ['grade']),
      evidence: schemaEvidence,
      source: mounted(),
    })
    assert.deepEqual(r.kind === 'rejected' && r.reason, 'schema_operation_unbound')
    const wrongMethod = resolveFieldRestrictionPremise({
      target: target('/api/members/m-123', ['grade'], 'POST'),
      evidence: schemaEvidence,
      source: mounted(),
    })
    assert.deepEqual(
      wrongMethod.kind === 'rejected' && wrongMethod.reason,
      'schema_operation_unbound',
    )
  })

  it('reads a host-recorded runtime schema response and refuses repo escapes', () => {
    const r = resolveFieldRestrictionPremise({
      target: target('/api/members/m-1', ['grade']),
      evidence: {
        kind: 'schema_read_only',
        schema: {
          kind: 'runtime_exchange',
          exchangeId: 'gx-1',
          url: 'https://app.test/openapi.json',
          text: JSON.stringify(OPENAPI),
        },
      },
      source: { kind: 'unavailable', reason: 'no repo' },
    })
    assert.ok(r.kind === 'resolved' && r.premise.kind === 'schema_read_only')
    assert.equal(r.premise.file, 'https://app.test/openapi.json')
    const escape = resolveFieldRestrictionPremise({
      target: target('/api/members/m-1', ['grade']),
      evidence: {
        kind: 'schema_read_only',
        schema: { kind: 'repo_file', file: '../../etc/hosts' },
      },
      source: mounted(),
    })
    assert.equal(escape.kind, 'rejected')
  })

  it('verifies whitebox anchors by the field identifier on the anchored line', () => {
    const managed = resolveFieldRestrictionPremise({
      target: target('/api/members/m-1', ['grade']),
      evidence: {
        kind: 'whitebox_server_managed',
        marker: 'declarative_non_editable',
        bindSite: { file: 'src/member.ts', line: 1, obligationId: 'obl-1' },
        managedSite: { file: 'src/member.ts', line: 3 },
      },
      source: mounted(),
    })
    assert.ok(managed.kind === 'resolved' && managed.premise.kind === 'whitebox_server_managed')
    const wrongLine = resolveFieldRestrictionPremise({
      target: target('/api/members/m-1', ['grade']),
      evidence: {
        kind: 'whitebox_declared_restriction',
        site: { file: 'src/member.ts', line: 2 },
        restriction: 'x',
      },
      source: mounted(),
    })
    assert.deepEqual(wrongLine.kind === 'rejected' && wrongLine.reason, 'field_token_absent')
  })

  it('needs a foreign-tenant mint of another persona for cross_tenant_reference', () => {
    const mint = {
      canary: 'c7a1f0e2-4b1d-4c55-9a3e-1f2d3c4b5a69',
      ownerPersona: 'victim',
      ownerTenant: 't-victim',
      purpose: 'victim_seed' as const,
    }
    const ok = resolveFieldRestrictionPremise({
      target: target('/api/members/m-1', ['teamRef']),
      evidence: {
        kind: 'cross_tenant_reference',
        mint,
        writer: { principalId: 'attacker', tenant: 't-attacker' },
      },
      source: mounted(),
    })
    assert.equal(ok.kind, 'resolved')
    const sameTenant = resolveFieldRestrictionPremise({
      target: target('/api/members/m-1', ['teamRef']),
      evidence: {
        kind: 'cross_tenant_reference',
        mint,
        writer: { principalId: 'attacker', tenant: 't-victim' },
      },
      source: mounted(),
    })
    assert.deepEqual(sameTenant.kind === 'rejected' && sameTenant.reason, 'mint_not_foreign')
  })

  it('mints a self-grant authority premise only for a low-priv writer on its own record', () => {
    const restriction = resolveFieldRestrictionPremise({
      target: target('/api/members/m-1', ['grade']),
      evidence: schemaEvidence,
      source: mounted(),
    })
    const writer: WriterAuthority = {
      hostVerified: true,
      principalId: 'alice',
      privilege: 'low_priv',
      tenant: 't1',
    }
    for (const oracle of ['self_role_grant', 'authority_twin_mass_assign'] as const) {
      const ok = resolveSelfGrantAuthorityPremise({
        oracle,
        writer,
        subjectPrincipal: 'alice',
        restriction,
      })
      assert.ok(ok.kind === 'resolved')
      assert.equal(ok.premise.hostVerified, true)
      assert.equal(ok.premise.oracle, oracle)
    }
    const elevated = resolveSelfGrantAuthorityPremise({
      oracle: 'self_role_grant',
      writer: { ...writer, privilege: 'elevated' },
      subjectPrincipal: 'alice',
      restriction,
    })
    assert.deepEqual(elevated.kind === 'rejected' && elevated.reason, 'writer_elevated')
    const other = resolveSelfGrantAuthorityPremise({
      oracle: 'self_role_grant',
      writer,
      subjectPrincipal: 'bob',
      restriction,
    })
    assert.deepEqual(other.kind === 'rejected' && other.reason, 'subject_not_writer')
  })
})

/** In-memory module index with relative-specifier resolution (`.ts` extension probe). */
function modulesOf(files: Record<string, string>): ResourceGuardModules {
  return {
    textOf: f => files[f],
    resolveModule: (from, spec) => {
      if (!spec.startsWith('.')) return null
      const parts = from.split('/').slice(0, -1)
      for (const seg of spec.split('/'))
        if (seg === '..') parts.pop()
        else if (seg !== '.') parts.push(seg)
      const base = parts.join('/')
      return [base, `${base}.ts`].find(c => files[c] !== undefined) ?? null
    },
  }
}

describe('per-resource role-guard tuple verifier', () => {
  const ROLES = [
    "export enum ProjectRole { ADMIN = 'admin', VIEWER = 'viewer' }",
    "export enum OrgRole { ADMIN = 'admin' }",
    "export const Rang = { KAPITAN: 'k1', MATROS: 'm2' } as const",
  ].join('\n')
  const HANDLER = [
    "import { ProjectRole, OrgRole, Rang } from './roles'",
    "import { Tier } from 'external-pkg'",
    'export async function updateProject(req, res) {',
    '  const membership = await db.membership.find({ projectId: req.params.projectId, userId: req.user.id })',
    '  if (membership.role !== ProjectRole.ADMIN) {',
    '    return res.status(403).end()',
    '  }',
    '  const crew = await crewOf(req.params.shipId)',
    '  if (![Rang.KAPITAN].includes(crew.rang)) throw new Error("x")',
    '  const org = await orgMemberOf(req.params.orgId)',
    '  if (org.role !== OrgRole.ADMIN) throw new Error("o")',
    '  const seat = await seatOf(req.params.seatId)',
    '  if (seat.tier !== Tier.GOLD) throw new Error("y")',
    '}',
  ].join('\n')
  const files = { 'src/roles.ts': ROLES, 'src/handler.ts': HANDLER }
  const run = (routeParams: string[]) => {
    const counts: CamResourceGuardCounter[] = []
    const tuples = extractResourceGuards({
      file: 'src/handler.ts',
      modules: modulesOf(files),
      routeParams: new Set(routeParams),
      count: c => void counts.push(c),
    })
    return { tuples, counts }
  }

  it('extracts the resource-keyed guard with a symbol-resolved role constant and deny exit', () => {
    const { tuples } = run(['projectId', 'shipId', 'seatId', 'orgId'])
    const project = tuples.find(t => t.resourceParam === 'projectId')
    assert.ok(project)
    assert.equal(project.hasDenyExit, true)
    assert.deepEqual(project.roleConst, {
      kind: 'symbol',
      resolution: 'ast',
      declFile: 'src/roles.ts',
      owner: 'ProjectRole',
      member: 'ADMIN',
      value: 'admin',
    })
    assert.equal(project.line, 5)
  })

  it('keeps ProjectRole.ADMIN and OrgRole.ADMIN distinct despite equal values', () => {
    const { tuples } = run(['projectId', 'orgId'])
    const project = tuples.find(t => t.resourceParam === 'projectId')!.roleConst
    const org = tuples.find(t => t.resourceParam === 'orgId')!.roleConst
    assert.ok(project.kind === 'symbol' && org.kind === 'symbol')
    assert.equal(project.value, org.value)
    assert.equal(sameRoleConst(project, org), false)
    assert.equal(sameRoleConst(project, { ...org, owner: 'ProjectRole' }), true)
    assert.equal(sameRoleConst(project, { kind: 'literal', value: 'admin' }), false)
  })

  it('extracts opaque non-English role constants and drops unresolved external owners', () => {
    const { tuples, counts } = run(['projectId', 'shipId', 'seatId', 'orgId'])
    const ship = tuples.find(t => t.resourceParam === 'shipId')
    assert.ok(ship && ship.roleConst.kind === 'symbol')
    assert.equal(ship.roleConst.owner, 'Rang')
    assert.equal(ship.roleConst.member, 'KAPITAN')
    assert.equal(ship.hasDenyExit, true)
    assert.equal(
      tuples.some(t => t.resourceParam === 'seatId'),
      false,
    )
    assert.ok(counts.includes(CAM_RESOURCE_GUARD_ROLE_UNRESOLVED))
  })

  it('prefers the route-bound selection over the principal id in a multi-key lookup', () => {
    const { tuples } = run([])
    assert.equal(
      tuples.some(t => t.resourceParam === 'projectId'),
      false,
    )
  })

  it('lexer fallback emits telemetry and keeps qualified constants distinct', () => {
    const py = [
      'def update_project(request, project_id):',
      '    membership = Membership.get(project_id)',
      '    if membership.role != ProjectRole.ADMIN:',
      '        raise PermissionDenied()',
      '    other = Membership.get(project_id)',
      '    if other.role != OrgRole.ADMIN:',
      '        raise PermissionDenied()',
    ].join('\n')
    const counts: CamResourceGuardCounter[] = []
    const tuples = extractResourceGuards({
      file: 'app/views.py',
      modules: modulesOf({ 'app/views.py': py }),
      routeParams: new Set(['project_id']),
      count: c => void counts.push(c),
    })
    assert.deepEqual(counts, [CAM_RESOURCE_GUARD_LEXER_FALLBACK])
    assert.equal(tuples.length, 2)
    assert.ok(tuples.every(t => t.resourceParam === 'project_id' && t.hasDenyExit))
    assert.equal(sameRoleConst(tuples[0]!.roleConst, tuples[1]!.roleConst), false)
  })

  it('anchor verifier counts resource tuples on an entity_binding_guard rejection (telemetry only)', () => {
    const repo = mkdtempSync(join(tmpdir(), 'resource-guard-'))
    try {
      mkdirSync(join(repo, 'src'))
      writeFileSync(join(repo, 'src', 'roles.ts'), ROLES)
      writeFileSync(join(repo, 'src', 'handler.ts'), HANDLER)
      const counts: CamGuardAnchorCounter[] = []
      const v = verifyCamGuardAnchor(
        repo,
        { anchor: 'src/handler.ts:5', operationKey: 'POST /projects/:projectId' },
        { count: c => void counts.push(c) },
      )
      assert.deepEqual(v, { verified: false, reason: 'entity_binding_guard' })
      assert.ok(counts.includes(CAM_RESOURCE_GUARD_TUPLE_EXTRACTED))
    } finally {
      rmSync(repo, { recursive: true, force: true })
    }
  })
})
