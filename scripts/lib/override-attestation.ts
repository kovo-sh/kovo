/**
 * Governance-override authentication (bls-05 K-03, bls-08 A-9) for the R3-05 kernel review lane
 * (`scripts/check-kernel-review.ts`).
 *
 * - `Expedited-kernel-fix: <operator-id> <reason>` skips synchronous review ONLY when the commit whose own trailer
 *   block carries it is cryptographically signed with git `%G?` = `G` (a good signature from a key the verifying
 *   host's git trust store accepts: `gpg.ssh.allowedSignersFile` for SSH signing, the OpenPGP trust db for GPG) AND
 *   `<operator-id>` names that verified signer (`%GS` principal, or the e-mail of an OpenPGP `Name <email>` UID).
 *   The host trust store IS the operator allowlist: it lives outside the repository, so a branch cannot add itself,
 *   and worker sessions never hold operator signing keys. Unsigned / untrusted / mismatched overrides fail closed.
 * - `Kernel-gate-override: <ticket> <justification>` must carry, in the same commit's git trailer block, a
 *   `Reviewed-by: <reviewer-model-id> <case-id>` with a concrete reviewer and an FP parity corpus case.
 *
 * Also the single home of the reviewer-identity grammar (`extractModelFamily`, `isConcreteReviewerModelId`).
 */
import { gateGitRead } from './gate-git.mts'
import {
  parseExpeditedOverrideTrailer,
  PLACEHOLDER_MODEL_IDS,
  trailerValues,
  type ExpeditedOverrideTrailer,
} from './kernel-post-review.ts'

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
// Expedited-kernel-fix: signed-operator authentication (K-03)
// ------------------------------------------------------------------------------------------------

/** git `%G?` of the one acceptable status: a good signature from a key the host trust store accepts. */
export const TRUSTED_SIGNATURE_STATUS = 'G'

/** Signature facts git attests for ONE commit whose own trailer block carries `Expedited-kernel-fix:`. */
export interface ExpeditedSignatureAttestation {
  commit: string
  trailer: ExpeditedOverrideTrailer
  /** git `%G?` (`G` good+trusted; `U` good but untrusted key; `N` unsigned; `B`/`X`/`Y`/`R`/`E` bad/expired/error). */
  status: string
  /** git `%GS` signer identity (SSH allowed-signers principal, or OpenPGP `Name <email>` UID). */
  signer: string
}

export type AuthenticatedExpeditedOverride = ExpeditedOverrideTrailer & {
  commit: string
  signer: string
}

export type ExpeditedAuthOutcome =
  | { ok: true; override: AuthenticatedExpeditedOverride }
  | { ok: false; reason: string }

const FIELD_SEP = '\x1f'
const RECORD_SEP = '\x1e'

/**
 * Reads the signature attestation of every commit in `range` whose OWN git trailer block carries a well-formed
 * `Expedited-kernel-fix:` trailer. Verdict-bearing: a failed git read throws `GateGitReadError` (fail closed).
 * `log.showSignature` is forced off so verification chatter never interleaves with the formatted records.
 */
export function readExpeditedSignatureAttestations(
  rootDir: string,
  range: string,
): ExpeditedSignatureAttestation[] {
  const log = gateGitRead(rootDir, [
    '-c',
    'log.showSignature=false',
    'log',
    '--format=%H%x1f%B%x1e',
    range,
  ])
  const out: ExpeditedSignatureAttestation[] = []
  for (const record of log.split(RECORD_SEP)) {
    const sep = record.indexOf(FIELD_SEP)
    if (sep < 0) continue
    const commit = record.slice(0, sep).trim()
    const trailer = parseExpeditedOverrideTrailer(record.slice(sep + 1)).valid
    if (!commit || !trailer) continue
    const sig = gateGitRead(rootDir, [
      '-c',
      'log.showSignature=false',
      'log',
      '-1',
      '--format=%G?%x1f%GS',
      commit,
    ])
    const [status = '', signer = ''] = sig.replace(/\r?\n$/, '').split(FIELD_SEP)
    out.push({ commit, trailer, status: status.trim(), signer: signer.trim() })
  }
  return out
}

/** `<operator-id>` names the verified signer: the exact principal / UID, or the e-mail of a `Name <email>` UID. */
function signerNamesOperator(signer: string, operatorId: string): boolean {
  const want = operatorId.trim().toLowerCase()
  const have = signer.trim().toLowerCase()
  if (!want || !have) return false
  if (have === want) return true
  return /<([^<>\s]+)>$/.exec(have)?.[1] === want
}

/**
 * Accepts the expedited override only via an attestation with a trusted signature (`%G?` = `G`) whose signer is
 * the trailer's `<operator-id>`. No attestation (unsigned range, or an in-process caller without git facts),
 * an untrusted key, or a signer/operator mismatch fails closed with the reason of every rejected candidate.
 */
export function authenticateExpeditedOverride(
  attestations: readonly ExpeditedSignatureAttestation[],
): ExpeditedAuthOutcome {
  if (attestations.length === 0) {
    return {
      ok: false,
      reason:
        'no signed commit carries the "Expedited-kernel-fix:" trailer (the override must be in the trailer block of a ' +
        'commit signed by the named operator; git %G? must be "G")',
    }
  }
  const rejected: string[] = []
  for (const a of attestations) {
    const at = a.commit.slice(0, 12)
    if (a.status !== TRUSTED_SIGNATURE_STATUS) {
      rejected.push(
        `${at}: signature status "${a.status || '?'}" (need "G": a good signature from a key in the ` +
          "verifying host's git trust store, e.g. gpg.ssh.allowedSignersFile)",
      )
      continue
    }
    if (!signerNamesOperator(a.signer, a.trailer.operatorId)) {
      rejected.push(
        `${at}: signed by "${a.signer}", but the trailer names operator "${a.trailer.operatorId}"`,
      )
      continue
    }
    return { ok: true, override: { ...a.trailer, commit: a.commit, signer: a.signer } }
  }
  return { ok: false, reason: rejected.join('; ') }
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
