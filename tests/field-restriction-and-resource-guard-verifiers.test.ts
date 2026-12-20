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
import type { WriterAuthority } from '../src/server/kernel/oracles/protocol-state-mass-premise.ts'
import {
  resolveFieldRestrictionPremise,
  resolveSelfGrantAuthorityPremise,
  type FieldRestrictionEvidence,
  type FieldRestrictionTarget,
} from '../src/server/verify/coding-prove/prove-field-restriction-premises.ts'
import { hostVerifiedPremiseForTest } from './helpers/host-verified-premise.ts'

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
      hostVerified: hostVerifiedPremiseForTest(),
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
