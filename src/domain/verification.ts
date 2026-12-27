/** Endpoint/param vocabularies, finding and patch statuses, inline verify feedback, and code locations. */
import { z } from 'zod'

export const endpointSources = [
  'spa_crawl',
  'js_ast',
  'openapi',
  'graphql',
  'repo_ast',
  'surface_probe',
] as const
export type EndpointSource = (typeof endpointSources)[number]

export const paramLocations = [
  'query',
  'json',
  'form',
  'path',
  'header',
  'xml',
  'graphql_var',
  'cookie',
] as const
export type ParamLocation = (typeof paramLocations)[number]

export const secondOrderCanaryStatuses = ['planted', 'surfaced', 'verified'] as const
export type SecondOrderCanaryStatus = (typeof secondOrderCanaryStatuses)[number]

export const maxInlineVerifyRetries = 2

export const httpMethods = ['GET', 'HEAD', 'OPTIONS', 'POST', 'PUT', 'PATCH', 'DELETE'] as const
export type HttpMethod = (typeof httpMethods)[number]

export const verificationTiers = [
  'runtime_confirmed',
  'static_verified',
  'baseline_confirmed',
] as const
export type VerificationTier = (typeof verificationTiers)[number]

export const findingStatuses = [
  'pending',
  'confirmed',
  'static_verified',
  'needs_review',
  'dismissed',
  'inconclusive',
] as const
export type FindingStatus = (typeof findingStatuses)[number]

export const coverageClosureStatuses = [
  'reported',
  'no_issue_found',
  'ruled_out',
  'not_applicable',
  'needs_follow_up',
] as const
export type CoverageClosureStatus = (typeof coverageClosureStatuses)[number]

export const patchProposalStatuses = [
  'draft',
  'approved',
  'rejected',
  'withheld',
  'export_blocked',
] as const
export type PatchProposalStatus = (typeof patchProposalStatuses)[number]

export const callerCompatibilities = [
  'attacker_only',
  'needs_operator_step',
  'breaks_callers',
] as const
export type CallerCompatibility = (typeof callerCompatibilities)[number]

export const dynamicRetestVerdicts = ['fixed', 'reproduced', 'inconclusive', 'skipped'] as const
export type DynamicRetestVerdict = (typeof dynamicRetestVerdicts)[number]

export const inlineVerifyFeedbackSchema = z.object({
  verdict: z.enum(['confirmed', 'static_verified', 'needs_review', 'dismissed', 'inconclusive']),
  verificationTier: z.enum(verificationTiers).optional(),
  failedStepId: z.string().optional(),
  controlPassed: z.boolean(),
  requireControlNonErrorTriggered: z.boolean().optional(),
  spaCatchallMatched: z.boolean().optional(),
  spaSimilarityScore: z.number().optional(),
  canaryTriggered: z.boolean().optional(),
  jqError: z.string().optional(),
  assertionSummary: z
    .object({
      observed: z.string(),
      expected: z.string(),
      reason: z.string().optional(),
    })
    .optional(),
  stepStatuses: z.array(
    z.object({
      id: z.string(),
      role: z.string(),
      status: z.number().int().nullable(),
      mediaType: z.string().optional(),
      bodyLen: z.number().int().nonnegative(),
    }),
  ),
  retriesRemaining: z.number().int().nonnegative(),
})
export type InlineVerifyFeedback = z.output<typeof inlineVerifyFeedbackSchema>

export const failureTaxonomyBuckets = [
  'surface_miss',
  'hypothesis_miss',
  'form_encoding_missing',
  'csrf_blocked',
  'context_reset',
  'tier_blocked',
  'trigger_miss',
  'jq_assertion_bug',
  'spa_catchall_fp',
  'replay_spec_miss',
  'budget_exhausted',
] as const
export type FailureTaxonomyBucket = (typeof failureTaxonomyBuckets)[number]

export interface BenchmarkFunnel {
  targetVulns: number
  surfaceDiscovered: number
  hypothesisFormed: number
  signalObserved: number
  specSubmitted: number
  zeroLlmConfirmed: number
}

export const codeLocationSchema = z.object({
  repo: z.string().trim().min(1).max(200),
  file: z.string().trim().min(1).max(500),
  startLine: z.number().int().min(1),
  endLine: z.number().int().min(1),
  snippet: z.string().max(4000).optional(),
  label: z.string().max(200).optional(),
})
export type CodeLocation = z.output<typeof codeLocationSchema>
