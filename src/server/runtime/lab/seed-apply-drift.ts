/**
 * c57 seed-apply typed drift + JSON-pointer capture primitives, shared by the `$0` applier (`seed-apply.ts`, which
 * re-exports them), the verification triad, and the lab boot seams. Drift messages name the JSON path and status,
 * never a secret or body. Like `seed-apply.ts`, this module stays free of engine and LLM-provider imports.
 */
import {
  seedDrift,
  type SeedDriftOf,
  type SeedRecipeDriftReason,
  type SeedRecipeDriftStage,
} from '../../../domain/seed-recipe.ts'
import { isErr, ok, type Result } from '../../core/fx/result.ts'
import { brandAcrossModuleCopies } from '../../core/js/module-copy-brand.ts'

export type SeedApplyDriftReason =
  | 'RECIPE_JSON_INVALID'
  | 'PIN_MISMATCH'
  | 'REF_UNRESOLVED'
  | 'ORIGIN_NOT_ALLOWED'
  | 'HEADER_UNSENDABLE'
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

/**
 * Why a seed was not recorded, applied, verified or published. The reason says what to do: the app or its lab changed
 * (`PIN_MISMATCH`, `STATUS_MISMATCH`, `CAPTURE_UNRESOLVED`, ...: record again), the seed file is wrong (every
 * {@link SeedRecipeDriftReason}, `REF_UNRESOLVED`, `HEADER_UNSENDABLE`, ...: a person corrects it), or the app gave no
 * answer (`TRANSPORT_FAILED`: nothing is known of the seed). A stopped run is none of them: it is thrown.
 */
export type SeedDrift = SeedDriftOf<SeedRecipeDriftReason | SeedApplyDriftReason>

/**
 * A drift for a caller whose own contract is to reject. `LabRunner.startLabTarget` throws the drift of a lab's boot env;
 * the seed's lab port returns it again.
 */
export class SeedApplyDriftError extends Error {
  static {
    brandAcrossModuleCopies(this, 'SeedApplyDriftError')
  }

  readonly drift: SeedDrift
  constructor(drift: SeedDrift) {
    super(drift.detail)
    this.name = 'SeedApplyDriftError'
    this.drift = drift
  }
}

/** The value of every step, or the first drift; the steps after it do not run. */
export function everyOk<I, T>(
  items: Iterable<I>,
  step: (item: I, index: number) => Result<T, SeedDrift>,
): Result<T[], SeedDrift> {
  const values: T[] = []
  for (const item of items) {
    const done = step(item, values.length)
    if (isErr(done)) return done
    values.push(done.value)
  }
  return ok(values)
}

export type JsonPointerRead = { found: true; value: unknown } | { found: false }

/** The unescaped reference tokens of a non-empty JSON pointer. */
export const jsonPointerTokens = (pointer: string): string[] =>
  pointer
    .slice(1)
    .split('/')
    .map(token => token.replaceAll('~1', '/').replaceAll('~0', '~'))

export function readJsonPointer(doc: unknown, pointer: string): JsonPointerRead {
  if (pointer === '') return { found: true, value: doc }
  let node: unknown = doc
  for (const key of jsonPointerTokens(pointer)) {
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
): Result<unknown, SeedDrift> {
  try {
    return ok(JSON.parse(res.text) as unknown)
  } catch {
    const contentType = res.headers['content-type']
    const facts = [
      `HTTP ${res.status}`,
      contentType === undefined ? 'no content-type' : `content-type ${contentType}`,
      `${Buffer.byteLength(res.text, 'utf8')} bytes`,
      describeSentCarriers(res.sent),
    ]
    const detail = `response body is not JSON (${facts.join('; ')})`
    return seedDrift(stage, 'CAPTURE_UNRESOLVED', path, detail)
  }
}

/** Scalar at `pointer`, stringified; objects / arrays / missing pointers fail closed. */
export function captureScalar(
  doc: unknown,
  pointer: string,
  path: string,
  stage: SeedRecipeDriftStage,
): Result<string, SeedDrift> {
  const read = readJsonPointer(doc, pointer)
  if (
    read.found &&
    (typeof read.value === 'string' ||
      typeof read.value === 'number' ||
      typeof read.value === 'boolean')
  )
    return ok(String(read.value))
  return seedDrift(stage, 'CAPTURE_UNRESOLVED', path, `no scalar at JSON pointer ${pointer}`)
}

/** Records `name -> scalar` captures; a capture name is defined exactly once per apply. */
export function recordCaptures(
  target: Map<string, string>,
  doc: unknown,
  captures: Readonly<Record<string, string>>,
  path: string,
  stage: SeedRecipeDriftStage,
): Result<void, SeedDrift> {
  for (const [name, pointer] of Object.entries(captures)) {
    const at = `${path}.capture.${name}`
    if (target.has(name)) return seedDrift(stage, 'CAPTURE_REDEFINED', at, 'capture name reused')
    const scalar = captureScalar(doc, pointer, at, stage)
    if (isErr(scalar)) return scalar
    target.set(name, scalar.value)
  }
  return ok(undefined)
}
