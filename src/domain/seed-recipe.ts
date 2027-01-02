/**
 * c57 M3 secret-free, input-pinned `seed-recipe.json` contract.
 *
 * A recipe declares HOW a local lab is seeded (personas, objects, ordered steps) and never WHAT the secrets are:
 * every credential, email, and canary is a symbolic `$ref(<kind>:<args>)` slot that the host resolves at apply time
 * (`$ref(mint:…)` through the deterministic HMAC minter, `$ref(capture:…)` / `$ref(ext:…)` / `$ref(smtp_link:…)` /
 * `$ref(origin:…)` from live apply state, `$ref(cookie:[<persona>:]<name>)` from a persona's live session cookie jar for
 * double-submit CSRF echoes). Boot env lives in `boot` (set once at `t=0` before container boot) and is
 * structurally disjoint from runtime `steps` (strict objects: a step can never carry `env`).
 *
 * Plaintext detection reuses the canonical shared redactor (`src/secret-redaction.ts`): a recipe whose residual text
 * (refs replaced by a `[ref]` placeholder) changes under `redactCredentialText` carries a plaintext credential.
 */
import { z } from 'zod'
import { isSensitiveHttpHeaderName, redactCredentialText } from '../secret-redaction.ts'
import { labClaimNamesSchema } from './lab-idp-claims.ts'
import { personaAuthKinds, personaHandle, personaPrivileges } from './persona.ts'

/** Host readback / tenancy canary marker shape (`kovo_rb_*` / `kovo_tc_*`); the single non-kernel definition. */
export const HOST_MARKER_RE = /^(?:kovo_rb_|kovo_tc_)[A-Za-z0-9_-]{16,128}$/

export const seedRecipeDriftStages = [
  'pin',
  'step',
  'whoami',
  'owner_readback',
  'shared_audience',
  'ext_capture_evicted',
  'secret_leak',
  'canary_partition',
] as const
export type SeedRecipeDriftStage = (typeof seedRecipeDriftStages)[number]

export type SeedRecipeDriftReason =
  | 'RECIPE_SCHEMA_INVALID'
  | 'RECIPE_REF_MALFORMED'
  | 'RECIPE_PLAINTEXT_SECRET_FORBIDDEN'
  | 'SHARED_OBJECT_CANARY_FORBIDDEN'
  | 'PRIVATE_CANARY_REQUIRES_TENANT_REF'
  | 'CANARY_OBJECT_UNDECLARED'
  | 'CANARY_TENANT_MISMATCH'
  | 'MINT_INPUT_INVALID'

/** Why a seed cannot be used, and where. `detail` names the reason and the path, never a secret or a body. */
export interface SeedDriftOf<Reason extends string> {
  readonly stage: SeedRecipeDriftStage
  readonly reason: Reason
  readonly path: string
  readonly detail: string
}

/** A `Result` (`src/server/core/fx/result.ts`), spelled out: this layer imports nothing of the server. */
export type SeedRecipeResult<T> =
  | { readonly ok: true; readonly value: T }
  | { readonly ok: false; readonly error: SeedDriftOf<SeedRecipeDriftReason> }

/** The failed result of a seed function. */
export function seedDrift<Reason extends string>(
  stage: SeedRecipeDriftStage,
  reason: Reason,
  path: string,
  detail: string,
): { readonly ok: false; readonly error: SeedDriftOf<Reason> } {
  return {
    ok: false,
    error: { stage, reason, path, detail: `${reason} at ${path}: ${detail}` },
  }
}
type Drifted = ReturnType<typeof seedDrift<SeedRecipeDriftReason>>

// ------------------------------------------------------------------------------------------------ symbolic refs

export type SeedMintRef =
  | { readonly kind: 'secret'; readonly handle: string }
  | { readonly kind: 'email'; readonly handle: string }
  | { readonly kind: 'canary'; readonly tenant: string; readonly slug: string }

export type SeedRef =
  | { readonly kind: 'mint'; readonly raw: string; readonly mint: SeedMintRef }
  | {
      readonly kind: 'capture' | 'ext' | 'smtp_link' | 'origin'
      readonly raw: string
      readonly path: string
    }
  /** Named cookie of a session jar: `persona: null` is the jar of the request that carries the slot. */
  | {
      readonly kind: 'cookie'
      readonly raw: string
      readonly persona: string | null
      readonly name: string
    }

const REF_RE = /\$ref\(([a-z_]+):([A-Za-z0-9_.:-]+)\)/g
const REF_ARG_RE = /^[A-Za-z0-9_.-]{1,120}$/
const REF_PLACEHOLDER = '[ref]'

function parseRef(raw: string, kind: string, body: string): SeedRef | null {
  const args = body.split(':')
  if (!args.every(a => REF_ARG_RE.test(a))) return null
  switch (kind) {
    case 'mint': {
      const [mintKind, a, b] = args
      if ((mintKind === 'secret' || mintKind === 'email') && args.length === 2 && a !== undefined)
        return { kind: 'mint', raw, mint: { kind: mintKind, handle: a } }
      if (mintKind === 'canary' && args.length === 3 && a !== undefined && b !== undefined)
        return { kind: 'mint', raw, mint: { kind: 'canary', tenant: a, slug: b } }
      return null
    }
    case 'capture':
    case 'ext':
    case 'smtp_link':
    case 'origin':
      return { kind, raw, path: body }
    case 'cookie': {
      const [a, b] = args
      if (args.length === 1 && a !== undefined) return { kind, raw, persona: null, name: a }
      if (args.length === 2 && a !== undefined && b !== undefined)
        return { kind, raw, persona: a, name: b }
      return null
    }
    default:
      return null
  }
}

/** Parses every `$ref(…)` slot in one string; `residual` replaces each slot by `[ref]`; `malformed` says what is wrong. */
function scanRefs(value: string): { refs: SeedRef[]; residual: string; malformed: string | null } {
  const refs: SeedRef[] = []
  let malformed: string | null = null
  const residual = value.replace(REF_RE, (raw: string, kind: string, body: string) => {
    const ref = parseRef(raw, kind, body)
    if (ref) refs.push(ref)
    else malformed ??= 'unknown $ref kind or arguments'
    return REF_PLACEHOLDER
  })
  if (residual.includes('$ref(')) malformed ??= 'unterminated or malformed $ref slot'
  return { refs, residual, malformed }
}

type StringVisitor = (path: string, value: string) => void

/** Visits every string (object keys and leaf values) under `node` with its JSON path. */
function forEachString(node: unknown, path: string, visit: StringVisitor): void {
  if (typeof node === 'string') return visit(path, node)
  if (Array.isArray(node))
    return node.forEach((item, i) => forEachString(item, `${path}[${i}]`, visit))
  if (node === null || typeof node !== 'object') return
  for (const [key, value] of Object.entries(node)) {
    visit(`${path}.${key}`, key)
    forEachString(value, `${path}.${key}`, visit)
  }
}

const malformedRef = (path: string, detail: string): Drifted =>
  seedDrift('secret_leak', 'RECIPE_REF_MALFORMED', path, detail)

/** Every symbolic ref under `node`, which nobody has checked yet, with the JSON path it was found at. */
export function readRecipeRefs(
  node: unknown,
  rootPath: string,
): SeedRecipeResult<Array<{ path: string; ref: SeedRef }>> {
  const value: Array<{ path: string; ref: SeedRef }> = []
  const faults: Drifted[] = []
  forEachString(node, rootPath, (path, text) => {
    const { refs, malformed } = scanRefs(text)
    if (malformed !== null) faults.push(malformedRef(path, malformed))
    for (const ref of refs) value.push({ path, ref })
  })
  return faults[0] ?? { ok: true, value }
}

/** {@link readRecipeRefs} of any subtree of a parsed recipe: {@link parseSeedRecipe} refused every malformed ref. */
export function collectRecipeRefs(
  node: unknown,
  rootPath = '$',
): Array<{ path: string; ref: SeedRef }> {
  const refs = readRecipeRefs(node, rootPath)
  if (!refs.ok) throw new Error(refs.error.detail)
  return refs.value
}

/** True when any token of any string under `node` is a raw host marker literal (`kovo_tc_…` / `kovo_rb_…`). */
export function containsHostMarkerLiteral(node: unknown): boolean {
  let hit = false
  forEachString(node, '$', (_path, value) => {
    hit ||= value.split(/[^A-Za-z0-9_-]+/).some(token => HOST_MARKER_RE.test(token))
  })
  return hit
}

// ------------------------------------------------------------------------------------------------ schema

const refToken = z.string().regex(REF_ARG_RE)
const sha256Hex = z.string().regex(/^[0-9a-f]{64}$/)
const registryImageDigest = z.string().regex(/^sha256:[0-9a-f]{64}$/)
const httpMethod = z.enum(['GET', 'HEAD', 'POST', 'PUT', 'PATCH', 'DELETE'])
const httpStatus = z.int().min(100).max(599)
const requestPath = z.string().min(1).max(4096)
const jsonPointer = z.string().regex(/^(?:\/(?:[^~/]|~[01])*)*$/)
const headerMap = z.record(
  z.string().regex(/^[!#$%&'*+\-.^_`|~0-9A-Za-z]{1,64}$/),
  z.string().max(8192),
)
const captureMap = z.record(refToken, jsonPointer)

const basePinSchema = z
  .object({
    baseTreeSha256: sha256Hex,
    composeSha256: sha256Hex,
    registryBaseImageDigests: z.record(z.string().min(1), registryImageDigest),
  })
  .strict()

/**
 * Lab-inputs pin for a recipe committed inside the repo it seeds (`<repo>/.kovo/seed-recipe.json`): it pins the lab
 * compose bytes and the registry image digests only. A whole-tree pin cannot hold there (the recipe would change the
 * very hash it pins, and so would every later source edit), so tree drift is not refused: every apply re-runs the
 * verification triad (distinct non-anonymous whoami principals, owner canary readback, shared audience) before a
 * generation is published, minting stays `HMAC(applyKey, recipeSha256, …)` (pin-independent clean-twin
 * disjointness), and the published manifest stays bound to the live boot generation.
 */
const labInputsPinSchema = z
  .object({
    scope: z.literal('lab_inputs'),
    composeSha256: sha256Hex,
    registryBaseImageDigests: z.record(z.string().min(1), registryImageDigest),
  })
  .strict()

const whoamiSchema = z
  .object({
    method: httpMethod,
    path: requestPath,
    expectStatus: httpStatus,
    principalIdCapture: z.object({ pointer: jsonPointer, capture: refToken }).strict(),
  })
  .strict()

const personaSchema = z
  .object({
    handle: personaHandle,
    roleLabel: z.string().trim().min(1).max(160),
    authKind: z.enum(personaAuthKinds),
    tenantRef: refToken.nullable(),
    privilege: z.enum(personaPrivileges).nullable(),
    whoami: whoamiSchema,
    extraHeaders: headerMap.optional(),
    /** Roles and groups the mock IdP puts in this persona's ID token and userinfo (`idpClaimNames`). */
    idpRoles: z.array(z.string().min(1)).optional(),
    idpGroups: z.array(z.string().min(1)).optional(),
  })
  .strict()

const readbackSchema = z
  .object({
    as: personaHandle,
    method: httpMethod,
    path: requestPath,
    expectStatus: httpStatus,
    expectContains: z.array(z.string().min(1)).min(1),
  })
  .strict()

const objectCore = {
  slug: refToken,
  ownerHandle: personaHandle,
  /** Finite-use declaration: how many non-consuming verifications this seeded object supports. */
  uses: z.int().positive().optional(),
  readback: readbackSchema,
}

const seedObjectSchema = z.discriminatedUnion('visibility', [
  z.object({ visibility: z.literal('private'), ...objectCore }).strict(),
  z
    .object({
      visibility: z.literal('shared'),
      audience: z.array(personaHandle).min(1),
      ...objectCore,
    })
    .strict(),
])

const stepId = refToken
const browserActionSchema = z.discriminatedUnion('op', [
  z.object({ op: z.literal('goto'), url: requestPath }).strict(),
  z.object({ op: z.literal('fill'), selector: z.string().min(1), value: z.string() }).strict(),
  z.object({ op: z.literal('click'), selector: z.string().min(1) }).strict(),
  z.object({ op: z.literal('wait_for'), selector: z.string().min(1) }).strict(),
])

const seedStepSchema = z.discriminatedUnion('kind', [
  z
    .object({ kind: z.literal('ext_mock'), id: stepId, mock: refToken, capture: captureMap })
    .strict(),
  z
    .object({
      kind: z.literal('http'),
      id: stepId,
      as: personaHandle.nullable(),
      method: httpMethod,
      path: requestPath,
      headers: headerMap.optional(),
      body: z.json().optional(),
      expectStatus: httpStatus,
      capture: captureMap.optional(),
    })
    .strict(),
  z
    .object({
      kind: z.literal('container_exec'),
      id: stepId,
      service: refToken,
      argv: z
        .array(z.string().min(1))
        .min(1)
        .refine(
          argv => argv[1] !== '-c',
          'structured argv only: interpreter `-c` command strings are forbidden',
        ),
      expectExit: z.int().min(0).max(255),
    })
    .strict(),
  z
    .object({
      kind: z.literal('browser'),
      id: stepId,
      as: personaHandle,
      actions: z.array(browserActionSchema).min(1),
    })
    .strict(),
  z
    .object({
      kind: z.literal('assert'),
      id: stepId,
      as: personaHandle.nullable(),
      method: httpMethod,
      path: requestPath,
      expectStatus: httpStatus,
      expectContains: z.array(z.string().min(1)),
    })
    .strict(),
])

const seedRecipeSchema = z
  .object({
    version: z.literal(1),
    pin: z.union([
      basePinSchema
        .extend({
          patchOverlay: z
            .object({ basePin: basePinSchema, patchDiffSha256: sha256Hex })
            .strict()
            .optional(),
        })
        .strict(),
      labInputsPinSchema,
    ]),
    boot: z
      .object({
        env: z.record(z.string().regex(/^[A-Za-z_][A-Za-z0-9_]{0,127}$/), z.string().max(8192)),
      })
      .strict(),
    personas: z.array(personaSchema).min(1),
    /** Claim names the app reads roles and groups from; absent: `roles` and `groups`. */
    idpClaimNames: labClaimNamesSchema.optional(),
    objects: z.array(seedObjectSchema),
    steps: z.array(seedStepSchema),
  })
  .strict()
  .superRefine((recipe, ctx) => {
    const handles = new Set<string>()
    const dup = (seen: Set<string>, value: string, path: Array<string | number>): void => {
      if (seen.has(value)) ctx.addIssue({ code: 'custom', path, message: `duplicate declaration` })
      seen.add(value)
    }
    recipe.personas.forEach((p, i) => dup(handles, p.handle, ['personas', i, 'handle']))
    const declared = (handle: string | null, path: Array<string | number>): void => {
      if (handle !== null && !handles.has(handle))
        ctx.addIssue({ code: 'custom', path, message: 'undeclared persona' })
    }
    const slugs = new Set<string>()
    recipe.objects.forEach((o, i) => {
      dup(slugs, o.slug, ['objects', i, 'slug'])
      declared(o.ownerHandle, ['objects', i, 'ownerHandle'])
      declared(o.readback.as, ['objects', i, 'readback', 'as'])
      if (o.visibility === 'shared')
        o.audience.forEach((h, j) => declared(h, ['objects', i, 'audience', j]))
    })
    const ids = new Set<string>()
    recipe.steps.forEach((s, i) => {
      dup(ids, s.id, ['steps', i, 'id'])
      if (s.kind === 'http' || s.kind === 'browser' || s.kind === 'assert')
        declared(s.as, ['steps', i, 'as'])
    })
  })

export type SeedRecipe = z.infer<typeof seedRecipeSchema>
export type SeedRecipePersona = SeedRecipe['personas'][number]
export type SeedRecipeObject = SeedRecipe['objects'][number]
export type SeedRecipeStep = SeedRecipe['steps'][number]

function schemaIssueStage(path: readonly PropertyKey[]): SeedRecipeDriftStage {
  const [section, , field] = path
  if (section === 'pin') return 'pin'
  if (section === 'personas') return 'whoami'
  if (section === 'objects') return field === 'audience' ? 'shared_audience' : 'owner_readback'
  return 'step'
}

/** Parses `seed-recipe.json` (strict schema + declaration closure) and enforces {@link checkRecipeSecretFree}. */
export function parseSeedRecipe(input: unknown): SeedRecipeResult<SeedRecipe> {
  const parsed = seedRecipeSchema.safeParse(input)
  if (!parsed.success) {
    const issue = parsed.error.issues[0]
    const path = issue ? issue.path : []
    const detail = `${parsed.error.issues.length} schema issue(s); first: ${issue?.message ?? 'unknown'}`
    return seedDrift(
      schemaIssueStage(path),
      'RECIPE_SCHEMA_INVALID',
      `$.${path.map(String).join('.')}`,
      detail,
    )
  }
  const secretFree = checkRecipeSecretFree(parsed.data)
  return secretFree.ok ? { ok: true, value: parsed.data } : secretFree
}

// ------------------------------------------------------------------------------------------------ secret-free gate

const SCHEME_REF_SLOT_RE = /^(?:[A-Za-z][A-Za-z0-9-]*[ \t]+)?\$ref\([a-z_]+:[A-Za-z0-9_.:-]+\)$/
const COOKIE_PAIR_REF_SLOT_RE = /^[!#$%&'*+.^_`|~0-9A-Za-z-]+=\$ref\([a-z_]+:[A-Za-z0-9_.:-]+\)$/

/** A credential-carrier header value is `[scheme ]$ref(…)` or `name=$ref(…)[; name=$ref(…)]*` — nothing literal. */
function isSymbolicCredentialSlot(value: string): boolean {
  const trimmed = value.trim()
  if (SCHEME_REF_SLOT_RE.test(trimmed)) return true
  const pairs = trimmed
    .split(';')
    .map(pair => pair.trim())
    .filter(pair => pair.length > 0)
  return pairs.length > 0 && pairs.every(pair => COOKIE_PAIR_REF_SLOT_RE.test(pair))
}

const plaintext = (path: string, detail: string): Drifted =>
  seedDrift('secret_leak', 'RECIPE_PLAINTEXT_SECRET_FORBIDDEN', path, detail)

/** Residual copy of `node`: refs become `[ref]`; validated credential-carrier header values collapse to `[ref]`. */
function residualTree(
  node: unknown,
  path: string,
  parentKey: string | null,
  faults: Drifted[],
): unknown {
  const residualOf = (value: string, at: string): string => {
    const { residual, malformed } = scanRefs(value)
    if (malformed !== null) faults.push(malformedRef(at, malformed))
    return residual
  }
  if (typeof node === 'string') return residualOf(node, path)
  if (Array.isArray(node))
    return node.map((item, i) => residualTree(item, `${path}[${i}]`, null, faults))
  if (node === null || typeof node !== 'object') return node
  const headerSlots = parentKey === 'headers' || parentKey === 'extraHeaders'
  const out: Record<string, unknown> = {}
  for (const [key, value] of Object.entries(node)) {
    const childPath = `${path}.${key}`
    if (headerSlots && typeof value === 'string' && isSensitiveHttpHeaderName(key)) {
      residualOf(value, childPath)
      if (!isSymbolicCredentialSlot(value))
        faults.push(plaintext(childPath, 'credential header must be a symbolic $ref slot'))
      out[key] = REF_PLACEHOLDER
      continue
    }
    out[key] = residualTree(value, childPath, key, faults)
  }
  return out
}

function checkResidual(node: unknown, path: string, faults: Drifted[]): void {
  if (typeof node === 'string') {
    if (redactCredentialText(node) !== node)
      faults.push(plaintext(path, 'credential-shaped literal'))
    return
  }
  if (Array.isArray(node))
    return node.forEach((item, i) => checkResidual(item, `${path}[${i}]`, faults))
  if (node === null || typeof node !== 'object') return
  for (const [key, value] of Object.entries(node)) {
    const entry = JSON.stringify({ [key]: value })
    if (typeof value === 'string' && redactCredentialText(entry) !== entry)
      faults.push(plaintext(`${path}.${key}`, 'credential-named field carries a literal value'))
    checkResidual(value, `${path}.${key}`, faults)
  }
}

/**
 * Static secret-free gate: rejects raw host marker literals, malformed / unknown `$ref` slots, non-symbolic
 * credential-carrier headers, and any literal the canonical shared redactor would scrub (JWTs, known token prefixes,
 * PEM keys, auth-scheme tokens, secret query params, credential-named fields). Only `$ref(mint|capture|ext|smtp_link|
 * origin|cookie:…)` slots may stand in for secret material. The first fault in this order is returned.
 */
export function checkRecipeSecretFree(recipe: unknown): SeedRecipeResult<void> {
  const faults: Drifted[] = []
  forEachString(recipe, '$', (path, value) => {
    if (value.split(/[^A-Za-z0-9_-]+/).some(token => HOST_MARKER_RE.test(token)))
      faults.push(plaintext(path, 'raw host marker literal; use $ref(mint:canary:<tenant>:<slug>)'))
  })
  checkResidual(residualTree(recipe, '$', null, faults), '$', faults)
  return faults[0] ?? { ok: true, value: undefined }
}
