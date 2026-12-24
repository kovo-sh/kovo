/**
 * What the blind reviewer reads when no live effect was sealed: the one policy standard (`defenseAttorneySystemPromptOf`)
 * with the stricter rules a review without proof needs, and one case file.
 *
 *   - a board lead's case file is the operation, the class it names and its claim text(s), quoted as unverified data;
 *   - a kernel-rejected lead's case file is the SAME blinded wire projection a sealed effect is argued on
 *     (`defenseCaseDocOf`: neutral persona tokens, scrubbed bodies), so no reject code or admit class can reach it.
 */
import { assertNever } from '../../../shared/run-status.ts'
import type { NamedSecret } from '../../redact.ts'
import {
  defenseAttorneySystemPromptOf,
  defenseCaseDocOf,
  projectDefenseCaseFile,
  type AttorneyNetwork,
} from './case-file.ts'
import type { HostDraw } from './host-draw.ts'
import { spanClaimProbeOf, type SpanClaimProbe } from './span-claim-check.ts'
import type { SourceOnlyCase } from './unified-intake.ts'

const SOURCE_ONLY_RULES = `\
THIS REVIEW STARTS WITHOUT A PROVEN EFFECT. Its case file holds either a claim someone raised while reading the source
(unverified text, possibly wrong about files, lines or behavior; no HTTP exchange was recorded for it) or recorded
exchanges that show nothing beyond a status. Most such suspicions are wrong: the guard exists somewhere the person who
raised it did not look, or the code grants the access on purpose. Where the rules above speak of the exchange or its
executed branch, read the branch a request to the claimed operation executes; when the claim names no operation, find it
from the claim. EXPLICIT_RESTRICTION_VIOLATED then also requires all of these:
  - executable code shows the rule this path escapes. A handler without a guard is not a violation by itself, and neither
    a comment, a disabled annotation or middleware, a README, an API description, a test nor the claim itself
    establishes that a check is needed, however explicit it is;
  - no layer on the call path (router mount, middleware, handler, policy, ORM scope) enforces the check, and the unsafe
    branch can run in production: dead code, tests, fixtures, examples and generated files never count;
  - no executable rule grants the access. A verified capability, share or link token lookup (serving a record or summary
    when an active token matches) is itself an active authorized_by_role_or_scope grant: a bearer capability authorizes
    whoever presents the active token and needs no separate caller-identity or tenant-membership check;
  - no live request you sent to the claimed operation was refused with 401, 403 or 404 where the claim says it is open.
When any of these fails, or in doubt between a violation and anything else, choose another label:
INTENTIONALLY_OPEN_OR_UNSPECIFIED when the path is guarded, granted, intended or unrestricted, INSUFFICIENT_EVIDENCE when
the source does not settle it or part of the path is not in the repository.`

/** The system prompt of a source-only review, per network binding. */
export const sourceReviewerSystemPromptOf = (network: AttorneyNetwork): string =>
  `${defenseAttorneySystemPromptOf(network)}\n${SOURCE_ONLY_RULES}`

export interface SourceCaseContext {
  readonly secrets: readonly NamedSecret[]
  readonly draw: HostDraw
  /** The host-sanitized operator `roleLabel` of a persona handle; `null` = none declared or withheld. */
  readonly personaLabelOf: (handle: string) => string | null
}

/** What the reviewer reads, and the recorded probe the span-claim check compares it with. */
export interface ProjectedSourceCase {
  /** The reviewer's first user message. */
  readonly caseFile: string
  /** The probe of the SAME projected document (same neutral tokens); `null`: no exchange was recorded. */
  readonly probe: SpanClaimProbe | null
}

/** Project one source-only case (the wire document is built once: its tokens are fresh host draws). */
export function projectSourceCase(
  { subject, vulnClass, origin }: SourceOnlyCase,
  ctx: SourceCaseContext,
): ProjectedSourceCase {
  switch (origin.kind) {
    case 'board_lead': {
      const operation = `${subject.method} ${subject.pathTemplate}`
      const caseFile = [
        'CLAIM UNDER REVIEW (raised while reading the source; unverified)',
        `class: ${vulnClass}`,
        `operation: ${origin.routed ? operation : 'not named; find it from the claim'}`,
        `area: ${JSON.stringify(origin.area)}`,
        ...origin.claims.map(text => `claim: ${JSON.stringify(text)}`),
        '',
        'No HTTP exchange was recorded for this claim.',
      ].join('\n')
      return { caseFile, probe: null }
    }
    case 'kernel_reject': {
      const doc = defenseCaseDocOf({
        lead: origin.lead,
        snapshot: origin.snapshot,
        secrets: ctx.secrets,
        draw: ctx.draw,
        observedDenials: [],
        personaLabelOf: ctx.personaLabelOf,
      })
      return { caseFile: projectDefenseCaseFile(doc), probe: spanClaimProbeOf(doc) }
    }
    default:
      return assertNever(origin, 'SourceOnlyOrigin')
  }
}
