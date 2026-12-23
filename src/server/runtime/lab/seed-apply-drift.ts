/**
 * c57 seed-apply typed drift + JSON-pointer capture primitives, shared by the `$0` applier (`seed-apply.ts`, which
 * re-exports them), the verification triad, and the lab boot seams. Drift messages name the JSON path and status,
 * never a secret or body. Like `seed-apply.ts`, this module stays free of engine and LLM-provider imports.
 */
import type { SeedRecipeDriftStage } from '../../../domain/seed-recipe.ts'
import { brandAcrossModuleCopies } from '../../core/js/module-copy-brand.ts'

export type SeedApplyDriftReason =
  | 'RECIPE_JSON_INVALID'
  | 'PIN_MISMATCH'
  | 'REF_UNRESOLVED'
  | 'ORIGIN_NOT_ALLOWED'
  | 'TRANSPORT_FAILED'
  | 'RESPONSE_BODY_OVER_CEILING'
  | 'STATUS_MISMATCH'
  | 'EXPECT_CONTAINS_MISSING'
  | 'CAPTURE_UNRESOLVED'
  | 'CAPTURE_REDEFINED'
  | 'EXT_MOCK_UNKNOWN'
  | 'EXEC_DENIED'
  | 'EXEC_SERVICE_NOT_PERMITTED'
  | 'EXEC_EXIT_MISMATCH'
  | 'BROWSER_UNAVAILABLE'
  | 'BROWSER_FAILED'
  | 'PRINCIPAL_COLLISION'
  | 'AUTH_INDISTINGUISHABLE'
  | 'READBACK_NOT_OWNER'
  | 'FINITE_USE_MUTATING_READBACK'
  | 'MANIFEST_MARKER_LEAK'
  | 'GENERATION_EXISTS'
  | 'GENERATION_MISMATCH'

/** Typed apply / verify / publish drift. Messages name the JSON path and status, never a secret or body. */
export class SeedApplyDriftError extends Error {
  static {
    brandAcrossModuleCopies(this, 'SeedApplyDriftError')
  }

  readonly code = 'SEED_RECIPE_DRIFT' as const
  readonly stage: SeedRecipeDriftStage
  readonly reason: SeedApplyDriftReason
  readonly path: string
  constructor(
    stage: SeedRecipeDriftStage,
    reason: SeedApplyDriftReason,
    path: string,
    detail: string,
  ) {
    super(`${reason} at ${path}: ${detail}`)
    this.name = 'SeedApplyDriftError'
    this.stage = stage
    this.reason = reason
    this.path = path
  }
}

export function seedDrift(
  stage: SeedRecipeDriftStage,
  reason: SeedApplyDriftReason,
  path: string,
  detail: string,
): SeedApplyDriftError {
  return new SeedApplyDriftError(stage, reason, path, detail)
}

export type JsonPointerRead = { found: true; value: unknown } | { found: false }

export function readJsonPointer(doc: unknown, pointer: string): JsonPointerRead {
  if (pointer === '') return { found: true, value: doc }
  let node: unknown = doc
  for (const token of pointer.slice(1).split('/')) {
    const key = token.replaceAll('~1', '/').replaceAll('~0', '~')
    if (node === null || typeof node !== 'object' || !Object.hasOwn(node, key))
      return { found: false }
    node = (node as Record<string, unknown>)[key]
  }
  return { found: true, value: node }
}

/** Raw response facts a JSON capture reads (structurally a `SeedResponse`): status, headers, body, sent carriers. */
interface SeedJsonResponseFacts {
  readonly status: number
  readonly headers: Readonly<Record<string, string>>
  readonly text: string
  readonly sent: { readonly cookies: readonly string[]; readonly headers: readonly string[] }
}

/**
 * Names (never values) of the auth carriers a request sent, as JSON arrays: an empty list renders `[]`, never an
 * English word a registered secret needle could collide with and scrub into a misleading carrier label.
 */
export function describeSentCarriers(sent: SeedJsonResponseFacts['sent']): string {
  return `sent cookies: ${JSON.stringify(sent.cookies)}; sent headers: ${JSON.stringify(sent.headers)}`
}

/** JSON body of a capture response; a non-JSON body drifts with its status, content type, size, and sent carriers. */
export function parseJsonBody(
  res: SeedJsonResponseFacts,
  path: string,
  stage: SeedRecipeDriftStage,
): unknown {
  try {
    return JSON.parse(res.text) as unknown
  } catch {
    const contentType = res.headers['content-type']
    const facts = [
      `HTTP ${res.status}`,
      contentType === undefined ? 'no content-type' : `content-type ${contentType}`,
      `${Buffer.byteLength(res.text, 'utf8')} bytes`,
      describeSentCarriers(res.sent),
    ]
    const detail = `response body is not JSON (${facts.join('; ')})`
    throw seedDrift(stage, 'CAPTURE_UNRESOLVED', path, detail)
  }
}

/** Scalar at `pointer`, stringified; objects / arrays / missing pointers fail closed. */
export function captureScalar(
  doc: unknown,
  pointer: string,
  path: string,
  stage: SeedRecipeDriftStage,
): string {
  const read = readJsonPointer(doc, pointer)
  if (
    read.found &&
    (typeof read.value === 'string' ||
      typeof read.value === 'number' ||
      typeof read.value === 'boolean')
  )
    return String(read.value)
  throw seedDrift(stage, 'CAPTURE_UNRESOLVED', path, `no scalar at JSON pointer ${pointer}`)
}

/** Records `name -> scalar` captures; a capture name is defined exactly once per apply. */
export function recordCaptures(
  target: Map<string, string>,
  doc: unknown,
  captures: Readonly<Record<string, string>>,
  path: string,
  stage: SeedRecipeDriftStage,
): void {
  for (const [name, pointer] of Object.entries(captures)) {
    if (target.has(name))
      throw seedDrift(stage, 'CAPTURE_REDEFINED', `${path}.capture.${name}`, 'capture name reused')
    target.set(name, captureScalar(doc, pointer, `${path}.capture.${name}`, stage))
  }
}
