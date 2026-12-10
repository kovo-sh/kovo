/**
 * Host intake for worker-authored `prove.injection` / `prove.differential` arguments. Worker calls go through the
 * strict canonical schemas in `prove-arg-schemas.ts` (no alias guessing, no placeholder shaping); a rejected call
 * returns a typed `invalid_prove_args` record with a 1-line message naming the canonical fields and sends no
 * request. Host-authored captured-slot arms (`expandCaptured*`) are already canonical request records and pass
 * through unchanged. A worker-chosen `expectedOutput` is carried to the handler, which rejects it fail-closed.
 */
import type { CapturedSlotOrigin } from './verify-prove-handlers-captured.ts'
import type { ProveHandlerHost } from './verify-prove-handlers-shared.ts'
import { shapeTimingDiffArgs } from './differential-arg-shaping.ts'
import {
  canonicalArmRequest,
  validateBooleanDiffArgs,
  validateInjectionArgs,
  type CanonicalBooleanDiffArgs,
  type CanonicalInjectionArgs,
  type ProveArgSchemaResult,
} from './prove-arg-schemas.ts'

export type ProveArgIntake =
  | { readonly ok: true; readonly args: Record<string, unknown> }
  | { readonly ok: false; readonly response: Record<string, unknown> }

interface ExpandedCall {
  readonly args: Record<string, unknown>
  readonly captured?: CapturedSlotOrigin
}

/** The route the rejected call named (top-level, else the first arm's `path`), so the worker sees which call failed. */
function rawEndpointOf(args: Record<string, unknown>): string {
  for (const v of [args.path, ...['control', 'probe', 'variant', 'template'].map(k => args[k])]) {
    if (typeof v === 'string') return v
    const path =
      v !== null && typeof v === 'object' ? (v as Record<string, unknown>).path : undefined
    if (typeof path === 'string') return path
  }
  return ''
}

function invalidArgsResponse(
  host: ProveHandlerHost,
  args: Record<string, unknown>,
  message: string,
  canonicalExample: string | null,
): Record<string, unknown> {
  return host.scrubRecord({
    ok: false,
    confirmed: false,
    endpoint: rawEndpointOf(args),
    evaluated: false,
    claims: [],
    code: 'invalid_prove_args',
    rejectedBy: 'invalid_prove_args',
    missingEvidence: ['canonical_prove_args'],
    reason: message,
    ...(canonicalExample !== null ? { canonicalExample } : {}),
    transcriptSummary: [],
  })
}

function fromSchema<T>(
  host: ProveHandlerHost,
  args: Record<string, unknown>,
  res: ProveArgSchemaResult<T>,
  toArgs: (canonical: T) => Record<string, unknown>,
): ProveArgIntake {
  if (!res.ok) {
    return {
      ok: false,
      response: invalidArgsResponse(host, args, res.message, res.canonicalExample),
    }
  }
  return { ok: true, args: toArgs(res.canonical) }
}

/** Drop `null` optionals so downstream `args.x ?? default` reads keep their defaults. */
const present = (rec: Record<string, unknown>): Record<string, unknown> =>
  Object.fromEntries(Object.entries(rec).filter(([, v]) => v !== null && v !== undefined))

const injectionArgsOf = (c: CanonicalInjectionArgs): Record<string, unknown> =>
  present({
    control: canonicalArmRequest(c.control),
    probe: canonicalArmRequest(c.probe),
    vulnClass: c.vulnClass,
    expressionFamily: c.expressionFamily,
    session: c.session,
    message: c.message,
  })

const booleanArgsOf = (c: CanonicalBooleanDiffArgs): Record<string, unknown> =>
  present({
    mode: 'boolean',
    control: canonicalArmRequest(c.control),
    variant: canonicalArmRequest(c.variant),
    baseline: c.baseline ? canonicalArmRequest(c.baseline) : null,
    booleanBase: c.booleanBase,
    booleanStyle: c.booleanStyle,
    rounds: c.rounds,
    minSimilarityDelta: c.minSimilarityDelta,
    minDeltaTokens: c.minDeltaTokens,
    maxSimilarity: c.maxSimilarity,
    vulnClass: c.vulnClass,
    session: c.session,
    message: c.message,
  })

/** `prove.injection` intake: strict schema for worker calls; `expectedOutput` survives only to be rejected. */
export function injectionIntake(host: ProveHandlerHost, call: ExpandedCall): ProveArgIntake {
  if (call.captured) return { ok: true, args: call.args }
  const { expectedOutput, ...schemaArgs } = call.args
  const intake = fromSchema(
    host,
    schemaArgs,
    validateInjectionArgs(schemaArgs, host.defaultOrigin),
    injectionArgsOf,
  )
  if (!intake.ok || expectedOutput === undefined) return intake
  return { ok: true, args: { ...intake.args, expectedOutput } }
}

/** `prove.differential` intake: strict boolean schema, or the timing arm shape (`shapeTimingDiffArgs`). */
export function differentialIntake(
  host: ProveHandlerHost,
  call: ExpandedCall,
  mode: 'boolean' | 'timing',
): ProveArgIntake {
  if (call.captured) return { ok: true, args: call.args }
  if (mode === 'boolean') {
    return fromSchema(
      host,
      call.args,
      validateBooleanDiffArgs(call.args, host.defaultOrigin),
      booleanArgsOf,
    )
  }
  const shaped = shapeTimingDiffArgs(call.args)
  if (!shaped.ok)
    return { ok: false, response: invalidArgsResponse(host, call.args, shaped.error, null) }
  return { ok: true, args: shaped.args }
}
