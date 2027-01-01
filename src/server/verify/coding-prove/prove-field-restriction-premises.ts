/**
 * Host field-restriction premise verifier (`layer: verify`). Resolves host evidence into the kernel's
 * `RestrictedFieldPremise` (`authority_twin_mass_assign`) and wraps a resolved restriction plus host-attested writer
 * authority into a {@link SelfGrantAuthorityPremise} (`self_role_grant` / `authority_twin_mass_assign`). Every premise
 * is minted from host facts: a schema document the host read (mounted source repo or a host-recorded target response),
 * source anchors the host re-reads, or a host canary mint. The kernel stays the only verdict authority.
 *
 *   - `schema_read_only`: ONLY a positive declaration on the request schema of the OpenAPI / Swagger operation whose
 *     path template matches the runtime probe path: `readOnly: true` on the field (or an ancestor), or a closed object
 *     (`additionalProperties: false`) that does not list the field. A field merely absent from an open schema proves
 *     nothing and is rejected. `$ref`s resolve inside the document only; `oneOf` / `anyOf` fail closed. The operation
 *     must declare the concrete media type the probe sent, and every media type it declares must restrict the field.
 *   - `whitebox_declared_restriction`: an in-repo `file:line` anchor the host re-reads; the restricted field's leaf
 *     name (of an array element: the array's own name) must occur as a whole identifier token on the anchored line.
 *   - `cross_tenant_reference`: a host mint of a foreign-tenant object id owned by another persona.
 */
import { readFileSync, realpathSync, statSync } from 'node:fs'
import { isAbsolute, relative, resolve, sep } from 'node:path'
import type ts from 'typescript-v6'
import { isArrayIndexToken } from './prove-secondary-fk-leaves.ts'
import { compiler } from './ts-compiler.ts'
import type { JsonPath } from '../../kernel/oracles/protocol-state-helpers.ts'
import {
  templateMatches,
  type RestrictedFieldPremise,
  type WriterAuthority,
} from '../../kernel/oracles/protocol-state-mass-premise.ts'
import type { HostCanaryMintRecord } from '../../kernel/support/tenancy-types.ts'
import { isValidBaselineObjectId } from '../../kernel/oracles/tenancy-secondary-fk.ts'
import { isNamedTenant, normStr } from '../../kernel/support/tenant-identity.ts'
import type { ProveSourceRepoPort } from './prove-host-core.ts'
import { attestHostVerifiedPremise } from '../../core/host-verified-premise.ts'
import { requestMediaTypeOf } from '../inline/race-twin-request-identity.ts'

/** The runtime operation a premise must bind: the probe's host-recorded method and concrete path. */
export interface FieldRestrictionTarget {
  readonly method: string
  readonly path: string
  /** Decoded operation id of multiplexed transports; `null` for path-addressed REST / tRPC. */
  readonly opId: string | null
  /** The probe's request media type as sent (`requestMediaTypeOf`: lowercase, no parameters; `''` = none sent). */
  readonly mediaType: string
  /** DTO-relative restricted write path (the kernel's cleaned `restrictedWritePath`). */
  readonly fieldPath: JsonPath
}

/** Where the host read a schema document: the mounted source repo, or a target response it recorded itself. */
export type SchemaDocumentSource =
  | { readonly kind: 'repo_file'; readonly file: string }
  | {
      readonly kind: 'runtime_exchange'
      readonly exchangeId: string
      readonly url: string
      readonly text: string
    }

interface SourceSite {
  readonly file: string
  readonly line: number
}

export type FieldRestrictionEvidence =
  | { readonly kind: 'schema_read_only'; readonly schema: SchemaDocumentSource }
  | {
      readonly kind: 'cross_tenant_reference'
      readonly mint: HostCanaryMintRecord
      readonly writer: { readonly principalId: string; readonly tenant: string | null }
    }
  | {
      readonly kind: 'whitebox_declared_restriction'
      readonly site: SourceSite
      readonly restriction: string
    }

export type FieldRestrictionRejectReason =
  | 'field_path_invalid'
  | 'source_repo_unavailable'
  | 'source_unreadable'
  | 'source_outside_repo'
  | 'line_out_of_range'
  | 'field_token_absent'
  | 'schema_unparseable'
  | 'schema_operation_unbound'
  | 'schema_operation_ambiguous'
  | 'schema_request_body_absent'
  | 'schema_media_type_unbound'
  | 'schema_media_type_unmodeled'
  | 'schema_ref_unresolved'
  | 'schema_composition_ambiguous'
  | 'schema_field_writable'
  | 'schema_field_merely_omitted'
  | 'premise_field_address_undecidable'
  | 'restriction_undeclared'
  | 'mint_not_foreign'

export type FieldRestrictionResolution =
  | { readonly kind: 'resolved'; readonly premise: RestrictedFieldPremise }
  | {
      readonly kind: 'rejected'
      readonly reason: FieldRestrictionRejectReason
      readonly detail: string
    }

const reject = (
  reason: FieldRestrictionRejectReason,
  detail: string,
): FieldRestrictionResolution => ({ kind: 'rejected', reason, detail })

/** Resolve one piece of host evidence into a `hostVerified` restricted-field premise bound to `target`. */
export function resolveFieldRestrictionPremise(input: {
  readonly target: FieldRestrictionTarget
  readonly evidence: FieldRestrictionEvidence
  readonly source: ProveSourceRepoPort
}): FieldRestrictionResolution {
  const { target, evidence, source } = input
  const fieldPath = target.fieldPath
  if (fieldPath.length === 0 || fieldPath.some(s => typeof s !== 'string' || s.length === 0))
    return reject('field_path_invalid', 'restricted field path is empty or has an empty segment')
  const base = {
    hostVerified: attestHostVerifiedPremise('restricted_field'),
    fieldPath: [...fieldPath],
  }
  const opTarget = (pathTemplate: string) => ({
    method: target.method.toUpperCase(),
    pathTemplate,
    ...(target.opId !== null ? { opId: target.opId } : {}),
  })
  switch (evidence.kind) {
    case 'schema_read_only': {
      const doc = readSchemaDocument(evidence.schema, source)
      if ('reason' in doc) return reject(doc.reason, doc.detail)
      const hit = schemaRestriction(doc.sf, target)
      if ('reason' in hit) return reject(hit.reason, hit.detail)
      return {
        kind: 'resolved',
        premise: {
          ...base,
          kind: 'schema_read_only',
          target: opTarget(hit.pathTemplate),
          declaration: hit.declaration,
          schemaRef: hit.schemaRef,
          file: doc.file,
          line: hit.line,
        },
      }
    }
    case 'whitebox_declared_restriction': {
      const restriction = evidence.restriction.trim()
      if (!restriction) return reject('restriction_undeclared', 'restriction text is empty')
      const site = readSiteLine(evidence.site, source)
      if ('reason' in site) return reject(site.reason, site.detail)
      // Source names the array an element sits in, never the element's position.
      const leaf = fieldPath.findLast(s => !isArrayIndexToken(s))
      if (leaf === undefined || !hasIdentifierToken(site.text, leaf))
        return reject(
          'field_token_absent',
          `declared restriction line does not name field '${leaf ?? fieldPath.join('.')}'`,
        )
      return {
        kind: 'resolved',
        premise: {
          ...base,
          kind: 'whitebox_declared_restriction',
          target: opTarget(target.path),
          file: site.site.file,
          line: site.site.line,
          restriction,
        },
      }
    }
    case 'cross_tenant_reference': {
      const { mint, writer } = evidence
      const [owner, writerTenant] = [normStr(mint.ownerTenant), normStr(writer.tenant)]
      const foreign =
        (mint.purpose === 'victim_seed' || mint.purpose === 'victim_baseline_id') &&
        isValidBaselineObjectId(mint.canary) &&
        isNamedTenant(owner) &&
        isNamedTenant(writerTenant) &&
        owner !== writerTenant &&
        normStr(mint.ownerPersona).length > 0 &&
        normStr(mint.ownerPersona) !== normStr(writer.principalId)
      if (!foreign)
        return reject(
          'mint_not_foreign',
          'host mint is not a foreign-tenant object id of another persona',
        )
      return {
        kind: 'resolved',
        premise: {
          ...base,
          kind: 'cross_tenant_reference',
          target: opTarget(target.path),
          mint,
        },
      }
    }
  }
}

/** Host-attested proof that a low-privilege principal wrote a restricted authority field on its own record. */
export interface SelfGrantAuthorityPremise {
  readonly kind: 'self_grant_authority'
  readonly hostVerified: true
  readonly oracle: 'self_role_grant' | 'authority_twin_mass_assign'
  readonly writerAuthority: WriterAuthority & {
    readonly hostVerified: true
    readonly privilege: 'low_priv'
  }
  readonly restriction: RestrictedFieldPremise
}

export type SelfGrantRejectReason =
  | 'restriction_unresolved'
  | 'writer_unverified'
  | 'writer_elevated'
  | 'subject_not_writer'
  | 'restriction_not_authority'

export type SelfGrantResolution =
  | { readonly kind: 'resolved'; readonly premise: SelfGrantAuthorityPremise }
  | { readonly kind: 'rejected'; readonly reason: SelfGrantRejectReason; readonly detail: string }

/**
 * A self grant: the host-attested writer is low-privilege, the written record's subject principal (persona custody)
 * is the writer itself, and the field restriction resolved. A foreign-id reference restricts a REFERENCE, not the
 * writer's authority, so it never backs a self grant.
 */
export function resolveSelfGrantAuthorityPremise(input: {
  readonly oracle: SelfGrantAuthorityPremise['oracle']
  readonly writer: WriterAuthority
  readonly subjectPrincipal: string
  readonly restriction: FieldRestrictionResolution
}): SelfGrantResolution {
  const { oracle, writer, restriction } = input
  if (restriction.kind === 'rejected')
    return {
      kind: 'rejected',
      reason: 'restriction_unresolved',
      detail: `${restriction.reason}: ${restriction.detail}`,
    }
  if (writer.hostVerified !== true || normStr(writer.principalId).length === 0)
    return {
      kind: 'rejected',
      reason: 'writer_unverified',
      detail: 'writer authority is not host-attested',
    }
  if (writer.privilege !== 'low_priv')
    return {
      kind: 'rejected',
      reason: 'writer_elevated',
      detail: 'an elevated writer grants nothing new',
    }
  if (normStr(input.subjectPrincipal) !== normStr(writer.principalId))
    return {
      kind: 'rejected',
      reason: 'subject_not_writer',
      detail: 'written record belongs to another principal',
    }
  if (restriction.premise.kind === 'cross_tenant_reference')
    return {
      kind: 'rejected',
      reason: 'restriction_not_authority',
      detail: 'a foreign-id reference premise restricts a reference, not writer authority',
    }
  return {
    kind: 'resolved',
    premise: {
      kind: 'self_grant_authority',
      hostVerified: attestHostVerifiedPremise('self_grant_authority'),
      oracle,
      writerAuthority: {
        ...writer,
        hostVerified: attestHostVerifiedPremise('writer_authority'),
        privilege: 'low_priv',
      },
      restriction: restriction.premise,
    },
  }
}

// ---------------------------------------------------------------------------------------------------------------
// Source custody (mounted repo, realpath-contained)

type Failure = { readonly reason: FieldRestrictionRejectReason; readonly detail: string }

function readRepoFile(
  file: string,
  source: ProveSourceRepoPort,
): { file: string; text: string } | Failure {
  if (source.kind === 'unavailable')
    return { reason: 'source_repo_unavailable', detail: source.reason }
  let root: string
  let abs: string
  try {
    root = realpathSync(source.repoRoot)
    abs = realpathSync(isAbsolute(file) ? file : resolve(root, file))
  } catch (err) {
    return { reason: 'source_unreadable', detail: `${file}: ${(err as Error).message}` }
  }
  const rel = relative(root, abs)
  if (!rel || rel.startsWith(`..${sep}`) || rel === '..' || isAbsolute(rel))
    return { reason: 'source_outside_repo', detail: `${file} resolves outside the mounted repo` }
  try {
    if (!statSync(abs).isFile())
      return { reason: 'source_unreadable', detail: `${rel} is not a file` }
    return { file: rel.split(sep).join('/'), text: readFileSync(abs, 'utf8') }
  } catch (err) {
    return { reason: 'source_unreadable', detail: `${rel}: ${(err as Error).message}` }
  }
}

function readSiteLine(
  site: SourceSite,
  source: ProveSourceRepoPort,
): { site: SourceSite; text: string } | Failure {
  const read = readRepoFile(site.file, source)
  if ('reason' in read) return read
  const lines = read.text.split('\n')
  if (!Number.isInteger(site.line) || site.line < 1 || site.line > lines.length)
    return { reason: 'line_out_of_range', detail: `${read.file}:${site.line} is outside the file` }
  return { site: { file: read.file, line: site.line }, text: lines[site.line - 1]! }
}

const isIdentChar = (c: string | undefined): boolean =>
  c !== undefined &&
  ((c >= 'a' && c <= 'z') ||
    (c >= 'A' && c <= 'Z') ||
    (c >= '0' && c <= '9') ||
    c === '_' ||
    c === '$')

/** `token` occurs in `line` bounded by non-identifier characters on both sides. */
function hasIdentifierToken(line: string, token: string): boolean {
  for (let i = line.indexOf(token); i >= 0; i = line.indexOf(token, i + 1))
    if (!isIdentChar(line[i - 1]) && !isIdentChar(line[i + token.length])) return true
  return false
}

// ---------------------------------------------------------------------------------------------------------------
// Schema walk (position-aware JSON AST so the premise cites the exact declaring line)

function readSchemaDocument(
  schema: SchemaDocumentSource,
  source: ProveSourceRepoPort,
): { file: string; sf: ts.JsonSourceFile } | Failure {
  const ts = compiler()
  const read =
    schema.kind === 'repo_file'
      ? readRepoFile(schema.file, source)
      : { file: schema.url, text: schema.text }
  if ('reason' in read) return read
  const sf = ts.parseJsonText(read.file, read.text)
  const diagnostics = (sf as ts.JsonSourceFile & { parseDiagnostics?: readonly unknown[] })
    .parseDiagnostics
  const root = sf.statements[0]?.expression
  if ((diagnostics && diagnostics.length > 0) || !root || !ts.isObjectLiteralExpression(root))
    return { reason: 'schema_unparseable', detail: `${read.file} is not a JSON object document` }
  return { file: read.file, sf }
}

type JsonObj = ts.ObjectLiteralExpression

const keyOf = (p: ts.ObjectLiteralElementLike): string | null =>
  compiler().isPropertyAssignment(p) &&
  (compiler().isStringLiteral(p.name) || compiler().isIdentifier(p.name))
    ? p.name.text
    : null

function member(obj: JsonObj, key: string): ts.PropertyAssignment | undefined {
  for (const p of obj.properties) if (keyOf(p) === key) return p as ts.PropertyAssignment
  return undefined
}
const objAt = (obj: JsonObj, key: string): JsonObj | undefined => {
  const ts = compiler()
  const v = member(obj, key)?.initializer
  return v && ts.isObjectLiteralExpression(v) ? v : undefined
}
const strAt = (obj: JsonObj, key: string): string | undefined => {
  const ts = compiler()
  const v = member(obj, key)?.initializer
  return v && ts.isStringLiteral(v) ? v.text : undefined
}
const lineOf = (sf: ts.SourceFile, n: ts.Node): number =>
  sf.getLineAndCharacterOfPosition(n.getStart(sf)).line + 1
const pointerSeg = (s: string): string => s.split('~').join('~0').split('/').join('~1')

/** The document's declared base path (`basePath`, or the path of the sole `servers[].url`). */
function basePathOf(root: JsonObj): string {
  const ts = compiler()
  const swagger = strAt(root, 'basePath')
  if (swagger !== undefined) return swagger === '/' ? '' : swagger.replace(/\/+$/, '')
  const servers = member(root, 'servers')?.initializer
  if (!servers || !ts.isArrayLiteralExpression(servers) || servers.elements.length !== 1) return ''
  const only = servers.elements[0]!
  const url = ts.isObjectLiteralExpression(only) ? strAt(only, 'url') : undefined
  if (!url) return ''
  const afterScheme = url.includes('://') ? url.slice(url.indexOf('://') + 3) : url
  const slash = afterScheme.indexOf('/')
  const path = slash >= 0 ? afterScheme.slice(slash) : ''
  return path.replace(/\/+$/, '')
}

interface SchemaHit {
  readonly pathTemplate: string
  readonly declaration: 'read_only' | 'closed_input_omission'
  readonly schemaRef: string
  readonly line: number
}

function schemaRestriction(
  sf: ts.JsonSourceFile,
  target: FieldRestrictionTarget,
): SchemaHit | Failure {
  const ts = compiler()
  const root = sf.statements[0]!.expression as JsonObj
  const paths = objAt(root, 'paths')
  if (!paths) return { reason: 'schema_operation_unbound', detail: 'document declares no paths' }
  const basePath = basePathOf(root)
  const method = target.method.toLowerCase()
  const matches = paths.properties.flatMap(p => {
    const key = keyOf(p)
    if (key === null || !ts.isPropertyAssignment(p) || !ts.isObjectLiteralExpression(p.initializer))
      return []
    const template = `${basePath}${key}`
    if (!templateMatches(template, target.path)) return []
    const op = objAt(p.initializer, method)
    return op ? [{ key, template, pathItem: p.initializer, op }] : []
  })
  if (matches.length === 0)
    return {
      reason: 'schema_operation_unbound',
      detail: `no ${target.method.toUpperCase()} operation template matches the probe path`,
    }
  if (matches.length > 1)
    return {
      reason: 'schema_operation_ambiguous',
      detail: 'several operation templates match the probe path',
    }
  const { key, template, pathItem, op } = matches[0]!
  const opRef = `#/paths/${pointerSeg(key)}/${method}`
  const bodies = requestSchemas(root, op, pathItem, opRef, target.mediaType)
  if ('reason' in bodies) return bodies
  if (bodies.length === 0)
    return {
      reason: 'schema_request_body_absent',
      detail: 'operation declares no request schema for the probe media type',
    }
  let own: SchemaHit | null = null
  for (const body of bodies) {
    const hit = walkField(root, sf, body, target.fieldPath, template)
    if ('reason' in hit) return hit
    if (body.bound) own ??= hit
  }
  return own!
}

/** How a modeled request media type names its fields: JSON members exactly, form / multipart fields in any case. */
type FieldNaming = 'exact' | 'any_case'

/** The naming rule of a request media type essence; `null` = a type (or a range) the host cannot walk field by field. */
function fieldNamingOf(essence: string): FieldNaming | null {
  if (essence === 'application/x-www-form-urlencoded' || essence === 'multipart/form-data')
    return 'any_case'
  return essence.endsWith('/json') || essence.endsWith('+json') ? 'exact' : null
}

interface RequestSchema {
  readonly node: ts.Expression
  readonly ref: string
  readonly naming: FieldNaming
  /** This entry declares the probe's own media type (the others must restrict the field too, but never bind it). */
  readonly bound: boolean
}

/**
 * Every request schema of an operation, one of them bound to the concrete `mediaType` the probe sent: OpenAPI 3
 * `requestBody.content` (a server picks its parser per media type, so an entry that leaves the field open voids the
 * restriction) and, for a JSON probe only, Swagger 2 `in: body` (a form there is `in: formData`).
 */
function requestSchemas(
  root: JsonObj,
  op: JsonObj,
  pathItem: JsonObj,
  opRef: string,
  mediaType: string,
): RequestSchema[] | Failure {
  const naming = fieldNamingOf(mediaType)
  if (naming === null)
    return {
      reason: 'schema_media_type_unbound',
      detail: `the probe sent '${mediaType || 'no Content-Type'}', not a JSON, urlencoded or multipart form body`,
    }
  const out = contentSchemas(root, op, opRef, mediaType)
  if ('reason' in out) return out
  return naming === 'exact'
    ? [...out, ...swaggerBodySchemas(root, op, pathItem, opRef, mediaType)]
    : out
}

/** OpenAPI 3 `requestBody.content` entries (`[]` = none declared). */
function contentSchemas(
  root: JsonObj,
  op: JsonObj,
  opRef: string,
  mediaType: string,
): RequestSchema[] | Failure {
  const ts = compiler()
  const requestBody = member(op, 'requestBody')?.initializer
  if (!requestBody) return []
  const body = deref(root, requestBody, `${opRef}/requestBody`)
  if ('reason' in body) return body
  const out: RequestSchema[] = []
  for (const p of objAt(body.obj, 'content')?.properties ?? []) {
    const media = keyOf(p)
    if (media === null || !ts.isPropertyAssignment(p))
      return { reason: 'schema_unparseable', detail: `${body.ref}/content has a malformed entry` }
    const ref = `${body.ref}/content/${pointerSeg(media)}`
    const essence = requestMediaTypeOf({ 'content-type': media })
    const naming = fieldNamingOf(essence)
    if (naming === null)
      return {
        reason: 'schema_media_type_unmodeled',
        detail: `${ref} accepts a body the host cannot check for the field`,
      }
    const schema = ts.isObjectLiteralExpression(p.initializer)
      ? member(p.initializer, 'schema')?.initializer
      : undefined
    if (!schema)
      return {
        reason: 'schema_field_writable',
        detail: `${ref} declares no schema, so it accepts any field`,
      }
    out.push({ node: schema, ref: `${ref}/schema`, naming, bound: essence === mediaType })
  }
  if (out.length > 0 && !out.some(s => s.bound))
    return {
      reason: 'schema_media_type_unbound',
      detail: `${body.ref}/content declares no '${mediaType}' entry, the media type the probe sent`,
    }
  return out
}

/** Swagger 2 `in: body` schemas; a declared `consumes` (the operation's, else the document's) must list `mediaType`. */
function swaggerBodySchemas(
  root: JsonObj,
  op: JsonObj,
  pathItem: JsonObj,
  opRef: string,
  mediaType: string,
): RequestSchema[] {
  const ts = compiler()
  const consumes = (member(op, 'consumes') ?? member(root, 'consumes'))?.initializer
  const consumed = (el: ts.Expression): boolean =>
    ts.isStringLiteral(el) && requestMediaTypeOf({ 'content-type': el.text }) === mediaType
  if (consumes && !(ts.isArrayLiteralExpression(consumes) && consumes.elements.some(consumed)))
    return []
  const out: RequestSchema[] = []
  for (const [owner, ownerRef] of [
    [op, opRef],
    [pathItem, opRef.slice(0, opRef.lastIndexOf('/'))],
  ] as const) {
    const params = member(owner, 'parameters')?.initializer
    if (!params || !ts.isArrayLiteralExpression(params)) continue
    params.elements.forEach((el, i) => {
      if (!ts.isObjectLiteralExpression(el) || strAt(el, 'in') !== 'body') return
      const schema = member(el, 'schema')?.initializer
      const ref = `${ownerRef}/parameters/${i}/schema`
      if (schema) out.push({ node: schema, ref, naming: 'exact', bound: true })
    })
  }
  return out
}

/** Follow local `$ref` pointers to the referenced schema object (cycle-safe). */
function deref(
  root: JsonObj,
  node: ts.Expression,
  ref: string,
): { obj: JsonObj; ref: string } | Failure {
  const ts = compiler()
  const seen = new Set<string>()
  let cur: ts.Expression = node
  let curRef = ref
  for (;;) {
    if (!ts.isObjectLiteralExpression(cur))
      return { reason: 'schema_ref_unresolved', detail: `${curRef} is not a schema object` }
    const target = strAt(cur, '$ref')
    if (target === undefined) return { obj: cur, ref: curRef }
    if (!target.startsWith('#/') || seen.has(target))
      return {
        reason: 'schema_ref_unresolved',
        detail: `${curRef}: $ref ${target} is external or cyclic`,
      }
    seen.add(target)
    let at: ts.Expression = root
    for (const raw of target.slice(2).split('/')) {
      const seg = raw.split('~1').join('/').split('~0').join('~')
      const next = ts.isObjectLiteralExpression(at) ? member(at, seg)?.initializer : undefined
      if (!next)
        return { reason: 'schema_ref_unresolved', detail: `${curRef}: $ref ${target} is dangling` }
      at = next
    }
    cur = at
    curRef = target
  }
}

const isTrue = (n: ts.Expression | undefined): boolean =>
  n?.kind === compiler().SyntaxKind.TrueKeyword
const isFalse = (n: ts.Expression | undefined): boolean =>
  n?.kind === compiler().SyntaxKind.FalseKeyword

/**
 * Walk `fieldPath` down a request schema. `readOnly: true` on the field or any ancestor proves the restriction; a
 * missing field proves it only under `additionalProperties: false` on its (non-composed) parent object. Form binders
 * commonly match names in any case, so a form field is its declared case variant, and two variants are ambiguous.
 */
function walkField(
  root: JsonObj,
  sf: ts.SourceFile,
  schema: RequestSchema,
  fieldPath: JsonPath,
  pathTemplate: string,
): SchemaHit | Failure {
  const ts = compiler()
  const anyCase = schema.naming === 'any_case'
  const names = (key: string | null, seg: string): boolean =>
    key === seg || (anyCase && key?.toLowerCase() === seg.toLowerCase())
  let { node, ref } = schema
  for (let i = 0; i <= fieldPath.length; i++) {
    const d = deref(root, node, ref)
    if ('reason' in d) return d
    const readOnly = member(d.obj, 'readOnly')
    if (i > 0 && isTrue(readOnly?.initializer))
      return {
        pathTemplate,
        declaration: 'read_only',
        schemaRef: d.ref,
        line: lineOf(sf, readOnly!),
      }
    if (i === fieldPath.length)
      return { reason: 'schema_field_writable', detail: `${d.ref} declares the field writable` }
    if (member(d.obj, 'oneOf') || member(d.obj, 'anyOf'))
      return {
        reason: 'schema_composition_ambiguous',
        detail: `${d.ref} branches with oneOf/anyOf`,
      }
    const seg = fieldPath[i]!
    const index = /^\d+$/.test(seg)
    if (index) {
      const items = member(d.obj, 'items')?.initializer
      if (!items)
        return { reason: 'schema_field_merely_omitted', detail: `${d.ref} declares no items` }
      ;[node, ref] = [items, `${d.ref}/items`]
      continue
    }
    const allOf = member(d.obj, 'allOf')?.initializer
    const parts: { obj: JsonObj; ref: string }[] = [d]
    if (allOf && ts.isArrayLiteralExpression(allOf))
      for (const [k, el] of allOf.elements.entries()) {
        const part = deref(root, el, `${d.ref}/allOf/${k}`)
        if ('reason' in part) return part
        parts.push(part)
      }
    const owners = parts.flatMap(p =>
      (objAt(p.obj, 'properties')?.properties ?? []).flatMap(prop => {
        const key = keyOf(prop)
        return key !== null && names(key, seg) && ts.isPropertyAssignment(prop)
          ? [{ prop, ref: `${p.ref}/properties/${pointerSeg(key)}` }]
          : []
      }),
    )
    if (owners.length > 1)
      return {
        reason: 'schema_composition_ambiguous',
        detail: `${d.ref}: '${seg}' is declared more than once (allOf parts or case variants)`,
      }
    if (owners.length === 1) {
      ;[node, ref] = [owners[0]!.prop.initializer, owners[0]!.ref]
      continue
    }
    // `user[role]` / `user.role` may bind a nested declared field, so its literal absence proves no omission.
    if (anyCase && (seg.includes('[') || seg.includes(']') || seg.includes('.')))
      return {
        reason: 'premise_field_address_undecidable',
        detail: `${d.ref}: structured form key '${seg}' is not a declared property name`,
      }
    const closed = member(d.obj, 'additionalProperties')
    if (parts.length === 1 && isFalse(closed?.initializer))
      return {
        pathTemplate,
        declaration: 'closed_input_omission',
        schemaRef: `${d.ref}/properties/${pointerSeg(seg)}`,
        line: lineOf(sf, closed!),
      }
    return {
      reason: 'schema_field_merely_omitted',
      detail: `${d.ref} omits '${seg}' without a closed (additionalProperties: false) object declaration`,
    }
  }
  return { reason: 'schema_field_writable', detail: `${schema.ref} declares the field writable` }
}
