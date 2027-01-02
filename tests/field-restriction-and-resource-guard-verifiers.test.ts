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
import { TEST_SOURCE_REPO } from './helpers/source-repo.ts'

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

const target = (
  path: string,
  fieldPath: string[],
  method = 'PATCH',
  mediaType = 'application/json',
): FieldRestrictionTarget => ({
  method,
  path,
  opId: null,
  mediaType,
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
      source: TEST_SOURCE_REPO,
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
    const declared = resolveFieldRestrictionPremise({
      target: target('/api/members/m-1', ['grade']),
      evidence: {
        kind: 'whitebox_declared_restriction',
        site: { file: 'src/member.ts', line: 3 },
        restriction: 'x',
      },
      source: mounted(),
    })
    assert.ok(
      declared.kind === 'resolved' && declared.premise.kind === 'whitebox_declared_restriction',
    )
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

const JSON_MEDIA = 'application/json'
const FORM = 'application/x-www-form-urlencoded'
const MULTIPART = 'multipart/form-data'

describe('field-restriction premise: concrete request media type', () => {
  type Json = Record<string, unknown>
  /** Resolve `POST /settings` writing `fieldPath` as `mediaType` against one operation (`root`: extra document keys). */
  const resolveOp = (op: Json, mediaType: string, fieldPath = ['role'], root: Json = {}) =>
    resolveFieldRestrictionPremise({
      target: target('/settings', fieldPath, 'POST', mediaType),
      evidence: {
        kind: 'schema_read_only',
        schema: {
          kind: 'runtime_exchange',
          exchangeId: 'gx-1',
          url: 'https://app.test/openapi.json',
          text: JSON.stringify({ openapi: '3.0.3', ...root, paths: { '/settings': { post: op } } }),
        },
      },
      source: TEST_SOURCE_REPO,
    })
  const resolveContent = (content: Json, mediaType: string, fieldPath?: string[]) =>
    resolveOp({ requestBody: { content } }, mediaType, fieldPath)
  const outcome = (r: ReturnType<typeof resolveOp>): string => {
    if (r.kind === 'rejected') return r.reason
    assert.ok(r.premise.kind === 'schema_read_only')
    return `${r.premise.declaration} ${r.premise.schemaRef}`
  }
  const object = (properties: Json, extra: Json = {}) => ({
    schema: { type: 'object', properties, ...extra },
  })
  const restricted = object({ role: { type: 'string', readOnly: true } })
  const writable = object({ role: { type: 'string' } })
  const closed = (properties: Json) => object(properties, { additionalProperties: false })
  const CONTENT = '#/paths/~1settings/post/requestBody/content'

  it('binds the entry of the media type the probe sent', () => {
    for (const media of [JSON_MEDIA, FORM, MULTIPART, 'application/merge-patch+json'])
      assert.equal(
        outcome(resolveContent({ [media]: restricted }, media)),
        `read_only ${CONTENT}/${media.replace('/', '~1')}/schema/properties/role`,
      )
    const parameterized = { 'Application/JSON; charset=utf-8': restricted }
    assert.match(outcome(resolveContent(parameterized, JSON_MEDIA)), /^read_only /)
  })

  it('cites the bound entry when several restrict the field differently', () => {
    const content = { [JSON_MEDIA]: restricted, [FORM]: closed({ bio: {} }) }
    assert.match(outcome(resolveContent(content, FORM)), /^closed_input_omission /)
    assert.match(outcome(resolveContent(content, JSON_MEDIA)), /^read_only /)
  })

  it('rejects a media type the operation does not declare, or that the host cannot read', () => {
    for (const [declared, sent] of [
      [JSON_MEDIA, FORM],
      [FORM, JSON_MEDIA],
      [FORM, MULTIPART],
      [JSON_MEDIA, 'application/merge-patch+json'],
      [JSON_MEDIA, ''],
      [JSON_MEDIA, 'text/plain'],
      ['text/plain', 'text/plain'],
    ] as const)
      assert.equal(
        outcome(resolveContent({ [declared]: restricted }, sent)),
        'schema_media_type_unbound',
        `${declared} vs ${sent}`,
      )
  })

  it('rejects media ranges, unmodeled types and schema-less entries, alone or beside a bound one', () => {
    for (const media of ['*/*', 'application/*', 'application/xml', 'application/octet-stream']) {
      const alone = { [media]: restricted }
      assert.equal(outcome(resolveContent(alone, FORM)), 'schema_media_type_unmodeled', media)
      const beside = { [FORM]: restricted, ...alone }
      assert.equal(outcome(resolveContent(beside, FORM)), 'schema_media_type_unmodeled', media)
    }
    // A JSON suffix range still has a readable schema: it must restrict the field, but binds no concrete type.
    const range = { 'application/*+json': restricted }
    assert.equal(outcome(resolveContent(range, JSON_MEDIA)), 'schema_media_type_unbound')
    assert.match(
      outcome(resolveContent({ [JSON_MEDIA]: restricted, ...range }, JSON_MEDIA)),
      /^read_only /,
    )
    for (const sent of [JSON_MEDIA, FORM])
      assert.equal(
        outcome(resolveContent({ [JSON_MEDIA]: restricted, [FORM]: {} }, sent)),
        'schema_field_writable',
      )
  })

  it('requires every declared media type to restrict the field', () => {
    for (const sent of [JSON_MEDIA, FORM, MULTIPART]) {
      const all = { [JSON_MEDIA]: restricted, [FORM]: restricted, [MULTIPART]: restricted }
      assert.match(outcome(resolveContent(all, sent)), /^read_only /)
      for (const open of [JSON_MEDIA, FORM, MULTIPART])
        assert.equal(
          outcome(resolveContent({ ...all, [open]: writable }, sent)),
          'schema_field_writable',
          `${open} writable, ${sent} sent`,
        )
    }
  })

  it('reads form and multipart field names in any case, JSON names exactly', () => {
    for (const media of [FORM, MULTIPART]) {
      const field = (properties: Json) =>
        outcome(resolveContent({ [media]: closed(properties) }, media, ['acceptedtos']))
      assert.equal(field({ acceptedTos: { type: 'boolean' } }), 'schema_field_writable')
      assert.match(
        field({ acceptedTos: { type: 'boolean', readOnly: true } }),
        /^read_only .*\/properties\/acceptedTos$/,
      )
      assert.equal(
        field({ acceptedTos: { readOnly: true }, AcceptedTOS: { type: 'boolean' } }),
        'schema_composition_ambiguous',
      )
      assert.match(field({ bio: { type: 'string' } }), /^closed_input_omission /)
    }
    const json = { [JSON_MEDIA]: closed({ acceptedTos: { type: 'boolean' } }) }
    assert.match(
      outcome(resolveContent(json, JSON_MEDIA, ['acceptedtos'])),
      /^closed_input_omission /,
    )
  })

  it('earns no omission credit for a structured form key', () => {
    const content = { [FORM]: closed({ user: { type: 'object', properties: { role: {} } } }) }
    for (const key of ['user[role]', 'user.role', 'roles[]'])
      assert.equal(
        outcome(resolveContent(content, FORM, [key])),
        'premise_field_address_undecidable',
        key,
      )
  })

  it('follows requestBody.$ref and fails closed on a dangling one', () => {
    const op = { requestBody: { $ref: '#/components/requestBodies/Settings' } }
    const bodies = (content: Json) => ({
      components: { requestBodies: { Settings: { content } } },
    })
    assert.equal(
      outcome(resolveOp(op, FORM, ['role'], bodies({ [FORM]: restricted }))),
      'read_only #/components/requestBodies/Settings/content/application~1x-www-form-urlencoded/schema/properties/role',
    )
    assert.equal(
      outcome(resolveOp(op, FORM, ['role'], bodies({ [FORM]: writable }))),
      'schema_field_writable',
    )
    assert.equal(outcome(resolveOp(op, FORM)), 'schema_ref_unresolved')
  })

  it('Swagger 2 in: body restricts a JSON probe its consumes admits, never a form or multipart one', () => {
    const op = { parameters: [{ in: 'body', name: 'body', ...restricted }] }
    const swagger = (mediaType: string, consumes?: string[], root: Json = {}) =>
      outcome(resolveOp({ ...op, ...(consumes ? { consumes } : {}) }, mediaType, ['role'], root))
    assert.match(swagger(JSON_MEDIA), /^read_only /)
    assert.match(swagger(JSON_MEDIA, ['application/xml', JSON_MEDIA]), /^read_only /)
    assert.match(swagger(JSON_MEDIA, [JSON_MEDIA], { consumes: [FORM] }), /^read_only /)
    assert.equal(swagger(JSON_MEDIA, undefined, { consumes: [FORM] }), 'schema_request_body_absent')
    for (const media of [FORM, MULTIPART]) {
      assert.equal(swagger(media), 'schema_request_body_absent')
      assert.equal(swagger(media, [media]), 'schema_request_body_absent')
    }
  })
})
