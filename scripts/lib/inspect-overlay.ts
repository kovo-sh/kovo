/**
 * `kovo inspect --overlay <path>`: an operator annotation file (`AnnotationOverlayV1`) loaded once into memory and
 * returned beside every inspect answer under a dedicated `overlay` envelope field.
 *
 * The overlay never patches, merges into, or replaces a scan fact: a query's `result` is exactly what the read-only
 * `SessionQuery` core returned, and the annotation rides next to it. The file is validated by a strict Zod schema
 * (unknown keys, a wrong `schemaVersion`, or a malformed member fail closed with a usage error) and is never written.
 */
import { readFileSync } from 'node:fs'
import { z } from 'zod'
import { sourceAnchorBasename } from '../../src/shared/inspect-view.ts'

/** One HTTP target the operator expects the run to reach (method + path-and-query, optionally on one origin). */
const ExpectedTargetV1 = z.strictObject({
  method: z.string().regex(/^[A-Z]+$/, 'an upper-case HTTP method'),
  pathAndQuery: z.string().startsWith('/'),
  origin: z.url().optional(),
  note: z.string().optional(),
})

/** The operator's label for one finding id. */
const FindingLabelV1 = z.strictObject({
  verdict: z.enum(['true_positive', 'false_positive', 'needs_review']),
  note: z.string().optional(),
})

/** One vulnerability the operator expects the run to confirm, on one or more routes. */
const ExpectedVulnerabilityV1 = z.strictObject({
  id: z.string().min(1),
  title: z.string().min(1),
  severity: z.enum(['critical', 'high', 'medium', 'low', 'info']).optional(),
  category: z.string().min(1).optional(),
  routes: z.array(ExpectedTargetV1).min(1),
  /** Source files holding the flaw: `path`, `path:line` or `path#fragment`. */
  sourceAnchors: z
    .array(
      z
        .string()
        .min(1)
        .refine(a => sourceAnchorBasename(a) !== '', 'a source file path'),
    )
    .optional(),
  matchedFindingIds: z.array(z.string().min(1)).optional(),
  note: z.string().optional(),
})

/**
 * Version 1 of the inspect annotation overlay file. It names `expectedTargets`, `expectedVulnerabilities` or both;
 * absent `expectedTargets` read as `[]`.
 */
export const AnnotationOverlayV1 = z
  .strictObject({
    schemaVersion: z.literal(1),
    label: z.string().min(1).optional(),
    expectedTargets: z.array(ExpectedTargetV1).optional(),
    expectedVulnerabilities: z
      .array(ExpectedVulnerabilityV1)
      .refine(vs => new Set(vs.map(v => v.id)).size === vs.length, 'vulnerability ids are unique')
      .optional(),
    findingLabels: z.record(z.string().min(1), FindingLabelV1).optional(),
    compareBundlePath: z.string().min(1).optional(),
  })
  .refine(a => a.expectedTargets !== undefined || a.expectedVulnerabilities !== undefined, {
    message: 'expectedTargets or expectedVulnerabilities is required',
  })
  .transform(a => ({ ...a, expectedTargets: a.expectedTargets ?? [] }))
export type AnnotationOverlayV1 = z.infer<typeof AnnotationOverlayV1>

/** The annotation in effect for one inspect process (or none). */
export type InspectOverlay =
  | { readonly kind: 'none' }
  | { readonly kind: 'annotation'; readonly path: string; readonly annotation: AnnotationOverlayV1 }

/** An inspect answer: the untouched query `result` plus the overlay envelope (never merged into `result`). */
export interface InspectEnvelope {
  readonly result: unknown
  readonly overlay: InspectOverlay
}

export class InspectUsageError extends Error {
  constructor(message: string) {
    super(message)
    this.name = 'InspectUsageError'
  }
}

/** Read and validate an overlay file once. Fails closed on unreadable JSON or any schema violation. */
export function loadInspectOverlay(path: string): InspectOverlay {
  let parsed: unknown
  try {
    parsed = JSON.parse(readFileSync(path, 'utf8'))
  } catch (error) {
    throw new InspectUsageError(
      `--overlay ${path}: ${error instanceof Error ? error.message : String(error)}`,
    )
  }
  const checked = AnnotationOverlayV1.safeParse(parsed)
  if (!checked.success) {
    throw new InspectUsageError(
      `--overlay ${path}: not an AnnotationOverlayV1\n${z.prettifyError(checked.error)}`,
    )
  }
  return { kind: 'annotation', path, annotation: checked.data }
}

/** Wrap one query result in the overlay envelope. */
export const envelopeOf = (result: unknown, overlay: InspectOverlay): InspectEnvelope => ({
  result,
  overlay,
})
