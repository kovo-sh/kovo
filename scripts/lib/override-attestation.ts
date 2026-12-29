/**
 * Reviewer trailers of the R3-05 kernel review lane (`scripts/check-kernel-review.ts`) and of the parity gate's
 * `Kernel-gate-override: <ticket> <justification>`, which must carry, in the same commit's git trailer block, a
 * `Reviewed-by: <reviewer-model-id> <case-id>` with a concrete reviewer and an FP parity corpus case.
 *
 * Also the single home of the reviewer-identity grammar (`extractModelFamily`, `isConcreteReviewerModelId`).
 */
import { PLACEHOLDER_MODEL_IDS, trailerValues } from './kernel-post-review.ts'

/**
 * Normalize a model identifier (e.g. `claude-opus-4-6`, `google/gemini-2.5-pro`, `opencode-glm-5`)
 * to its model family (`invalid` for empty/placeholder IDs). Used to flag same-family reviews in
 * the audit report; same-family fresh-session review is allowed under the Opus-first policy.
 */
export function extractModelFamily(modelId: string): string {
  const raw = modelId.trim().toLowerCase()
  if (!raw || PLACEHOLDER_MODEL_IDS.has(raw)) return 'invalid'

  if (/(?:^|[/_\-:.])(?:claude|anthropic|opus|sonnet|haiku)(?:$|[/_\-:.0-9])/.test(raw)) {
    return 'anthropic-claude'
  }
  if (/(?:^|[/_\-:.])(?:gemini|google|gemma|palm)(?:$|[/_\-:.0-9])/.test(raw)) {
    return 'google-gemini'
  }
  if (/(?:^|[/_\-:.])(?:gpt|openai|codex|chatgpt|o1|o3|o4)(?:$|[/_\-:.0-9])/.test(raw)) {
    return 'openai-gpt'
  }
  if (/(?:^|[/_\-:.])(?:glm|chatglm|zhipu|z-ai|zai)(?:$|[/_\-:.0-9])/.test(raw)) {
    return 'zhipu-glm'
  }
  if (/(?:^|[/_\-:.])deepseek(?:$|[/_\-:.0-9])/.test(raw)) {
    return 'deepseek'
  }
  if (/(?:^|[/_\-:.])(?:qwen|qwq|alibaba)(?:$|[/_\-:.0-9])/.test(raw)) {
    return 'alibaba-qwen'
  }
  if (/(?:^|[/_\-:.])(?:llama|meta-llama)(?:$|[/_\-:.0-9])/.test(raw)) {
    return 'meta-llama'
  }
  if (/(?:^|[/_\-:.])(?:mistral|mixtral|codestral)(?:$|[/_\-:.0-9])/.test(raw)) {
    return 'mistral'
  }
  if (/(?:^|[/_\-:.])(?:grok|xai|x-ai)(?:$|[/_\-:.0-9])/.test(raw)) {
    return 'xai-grok'
  }
  if (/(?:^|[/_\-:.])(?:kimi|moonshot)(?:$|[/_\-:.0-9])/.test(raw)) {
    return 'moonshot-kimi'
  }
  if (/(?:^|[/_\-:.])minimax(?:$|[/_\-:.0-9])/.test(raw)) {
    return 'minimax'
  }
  if (/(?:^|[/_\-:.])(?:human|operator)(?:$|[/_\-:.0-9])/.test(raw)) {
    return 'human'
  }

  // Fallback: strip routing prefix like `openrouter/` or `opencode/` and take leading alpha family token.
  const withoutRouter = raw.replace(/^(?:openrouter|opencode|local|api)[/:_-]+/, '')
  const seg = withoutRouter.split(/[/_\-:.]+/).find(s => /[a-z]/.test(s))
  return seg && !PLACEHOLDER_MODEL_IDS.has(seg) ? seg : 'invalid'
}

const CONCRETE_MODEL_ID_RE = /^[a-z0-9][a-z0-9._:\/@[\]-]*$/

/**
 * A reviewer model ID is concrete when it is a well-formed identifier (no template brackets or
 * prose), maps to a non-`invalid` family, and pins a version (contains a digit), e.g.
 * `claude-opus-5-5`, `google/gemini-2.5-pro`, `opencode-glm-5`. Bare family aliases (`claude`,
 * `opus`, `gemini`) and placeholders (`self`, `tbd`, `<reviewer-model-id>`) are NOT concrete.
 * Human reviewers (`human:<id>` / `operator:<id>`) are concrete without a version digit.
 */
export function isConcreteReviewerModelId(modelId: string): boolean {
  const raw = modelId.trim().toLowerCase()
  if (!CONCRETE_MODEL_ID_RE.test(raw)) return false
  const family = extractModelFamily(raw)
  if (family === 'invalid') return false
  if (family === 'human') return true
  return /[0-9]/.test(raw)
}

export interface ReviewedByTrailer {
  reviewerModelId: string
  reviewerFamily: string
  bypassCaseId: string
  raw: string
}

export function parseReviewedByTrailers(commitMessages: string): {
  parsed: ReviewedByTrailer[]
  malformed: string[]
} {
  const parsed: ReviewedByTrailer[] = []
  const malformed: string[] = []
  for (const raw of trailerValues(commitMessages, 'Reviewed-by')) {
    if (!raw) continue
    const tokens = raw.split(/\s+/).filter(Boolean)
    const reviewerModelId = (tokens[0] ?? '').replace(/[,;:]+$/, '')
    const bypassCaseId = (tokens[1] ?? '').replace(/[,;:]+$/, '')
    if (tokens.length < 2 || reviewerModelId.length < 2 || bypassCaseId.length < 2) {
      malformed.push(raw)
      continue
    }
    parsed.push({
      reviewerModelId,
      reviewerFamily: extractModelFamily(reviewerModelId),
      bypassCaseId,
      raw,
    })
  }
  return { parsed, malformed }
}

// ------------------------------------------------------------------------------------------------
// Kernel-gate-override: Reviewed-by requirement (A-9)
// ------------------------------------------------------------------------------------------------

/** Corpus side lookup for a `Reviewed-by:` case id (`null` = unknown case). */
export type CorpusSideLookup = (caseId: string) => string | null

/**
 * Why the `Reviewed-by:` git trailers of ONE commit fail to authorize its `Kernel-gate-override:` (empty array =
 * authorized): at least one trailer needs a concrete reviewer (`isConcreteReviewerModelId`) and a case id that
 * resolves to an FP parity corpus case. Prose / indented mentions are not trailers.
 */
export function gateOverrideReviewFailures(
  commitMessage: string,
  sideOf: CorpusSideLookup,
): string[] {
  const values = trailerValues(commitMessage, 'Reviewed-by')
  if (values.length === 0) {
    return [
      'Kernel-gate-override requires a "Reviewed-by: <reviewer-model-id> <fp-case-id>" trailer in the same commit',
    ]
  }
  const failures: string[] = []
  for (const raw of values) {
    const [reviewer = '', caseId = ''] = raw.split(/\s+/).map(t => t.replace(/[,;:]+$/, ''))
    if (!isConcreteReviewerModelId(reviewer)) {
      failures.push(`Reviewed-by reviewer "${reviewer || '(empty)'}" is not a concrete reviewer ID`)
      continue
    }
    const side = caseId ? sideOf(caseId) : null
    if (side !== 'fp') {
      failures.push(
        `Reviewed-by case "${caseId || '(empty)'}" is not an FP parity corpus case (side=${String(side)})`,
      )
      continue
    }
    return []
  }
  return failures
}
