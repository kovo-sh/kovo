/**
 * The `verdict:` line of a rejected `--prove` diagnostic (`layer: verify`): a factual next-move category derived from the
 * closed reject lattice (`classifyKernelRejectCode`), never from reason-code text. `fix_script` is emitted ONLY when the
 * host holds concrete `fix:` lines; every other rejection names what the facts say about the target or environment.
 *
 *   - `fix_script`            the host derived concrete script corrections (the `fix:` lines)
 *   - `wrong_oracle_pivot`    the kernel's publicness veto fired, or no oracle covers the attempt's class
 *   - `retry_unchanged`       transient / host-resuppliable window (throttling, tainted window, rebindable control)
 *   - `environment_blocked`   host glue or the safety gate held the round (no kernel verdict on the target)
 *   - `target_enforced_pivot` the probe was denied (401 / 403 / 404): the target enforces this operation
 *   - `target_refuted`        an explicitly classified kernel refutation (the target behaved safely)
 *   - `evidence_gap`          premise / custody / integrity evidence missing with no host-derivable correction
 */
import type { LeadRejectClass } from '../../../lead.ts'
import { assertNever } from '../../run-status.ts'
import { classifyKernelRejectCode, isKernelRefutation } from '../leads/reject-lattice.ts'
import { PUBLIC_ANCHOR_PIVOT, type VisibilityLeaf, wrongOraclePivotOf } from './prove-wire-diff.ts'

export type ProveVerdictCategory =
  | 'fix_script'
  | 'wrong_oracle_pivot'
  | 'retry_unchanged'
  | 'environment_blocked'
  | 'target_enforced_pivot'
  | 'target_refuted'
  | 'evidence_gap'

/** Host facts the verdict is derived from (statuses and the host's own fix lines, never bodies). */
export interface ProveVerdictFacts {
  readonly reasonCode: string
  /** Concrete host-derived `fix:` lines of the rejection (empty when the host holds no correction). */
  readonly fix: readonly string[]
  /** The kernel publicness veto's anchor leaf (`victim_anchor_public_or_shared`), `null` when no veto fired. */
  readonly visibility: VisibilityLeaf | null
  /** The probe-tagged exchange of the rejecting round, if any. */
  readonly probe: { readonly status: number } | undefined
}

export interface ProveVerdict {
  readonly category: ProveVerdictCategory
  /** Rendered `verdict:` value (category first, then one clause of guidance). */
  readonly line: string
}

/** Lattice `glue` codes that are host scheduling artifacts (throttling): the same script may settle on retry. */
const TRANSIENT_GLUE_CODES: ReadonlySet<string> = new Set(['throttled_429', 'throttled_503'])

const DENIED_PROBE_STATUSES: ReadonlySet<number> = new Set([401, 403, 404])

const verdict = (category: ProveVerdictCategory, why: string): ProveVerdict => ({
  category,
  line: `${category}: ${why}`,
})

const NO_ORACLE_PIVOT = wrongOraclePivotOf('no registered oracle covers this attempt class')

function deniedOr(facts: ProveVerdictFacts, otherwise: ProveVerdict): ProveVerdict {
  const status = facts.probe?.status
  return status !== undefined && DENIED_PROBE_STATUSES.has(status)
    ? verdict(
        'target_enforced_pivot',
        `the probe was denied (${status}); the target enforces this operation, pivot to another`,
      )
    : otherwise
}

function latticeVerdict(cls: LeadRejectClass, facts: ProveVerdictFacts): ProveVerdict {
  const code = facts.reasonCode
  switch (cls) {
    case 'flash_suppliable':
      return verdict(
        'retry_unchanged',
        `${code} is host-resuppliable; re-run the same script unchanged`,
      )
    case 'glue':
      return TRANSIENT_GLUE_CODES.has(code.trim().toLowerCase())
        ? verdict('retry_unchanged', `${code} is transient; re-run the same script unchanged`)
        : verdict(
            'environment_blocked',
            `${code} is a host/environment stage, not a verdict on the target; read the hint above`,
          )
    case 'safety_blocked_destructive':
      return verdict(
        'environment_blocked',
        `${code}: the host safety gate held the probe; use a non-destructive sibling operation`,
      )
    case 'taxonomy_unclassified':
      return { category: 'wrong_oracle_pivot', line: NO_ORACLE_PIVOT }
    case 'refuted':
      if (isKernelRefutation(code)) {
        return deniedOr(
          facts,
          verdict(
            'target_refuted',
            `the kernel refuted the claim (${code}); pivot to another operation`,
          ),
        )
      }
      return deniedOr(facts, evidenceGap(code))
    case 'premise_gap':
    case 'unseedable_custody':
    case 'integrity':
      return deniedOr(facts, evidenceGap(code))
    default:
      return assertNever(cls, 'LeadRejectClass')
  }
}

const evidenceGap = (code: string): ProveVerdict =>
  verdict(
    'evidence_gap',
    `${code}: the kernel lacks evidence the host cannot derive; compare recorded vs expected/contract above`,
  )

/** Lattice-driven verdict of one rejected round (`fix_script` only with concrete `fix:` lines). */
export function proveVerdictOf(facts: ProveVerdictFacts): ProveVerdict {
  if (facts.fix.length > 0) {
    return verdict('fix_script', 'apply the corrections listed below, then re-run')
  }
  if (facts.visibility !== null)
    return { category: 'wrong_oracle_pivot', line: PUBLIC_ANCHOR_PIVOT }
  return latticeVerdict(classifyKernelRejectCode(facts.reasonCode), facts)
}
