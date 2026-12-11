/**
 * The `verdict:` line of a rejected `--prove` diagnostic (`layer: verify`): a factual next-move category derived from the
 * closed reject lattice (`classifyKernelRejectCode`), never from reason-code text. `fix_script` is emitted ONLY when the
 * host holds concrete `fix:` lines; every other rejection names what the facts say about the target or environment.
 *
 *   - `fix_script`            the host derived concrete script corrections (the `fix:` lines)
 *   - `wrong_oracle_pivot`    the kernel's publicness veto fired, or no oracle covers the attempt's class
 *   - `retry_unchanged`       transient / host-resuppliable window (throttling, tainted window, rebindable control)
 *   - `environment_blocked`   host glue or the safety gate held the round (no kernel verdict on the target), or a
 *                             run-wide grant already seats the shared persona pair (a re-anchor repeats the veto)
 *   - `target_enforced_pivot` the probe was denied (401 / 403 / 404): the target enforces this operation
 *   - `reanchor_retry`        a refutation of the proof SETUP (an effective share/grant reached the attacker in the
 *                             window): re-run with a fresh isolated principal_b canary / never-shared resource; a
 *                             RUN-WIDE grant (kernel `run-wide grant <id>`, recorded outside the round) instead pivots
 *   - `target_refuted`        an explicitly classified kernel refutation (the target behaved safely)
 *   - `evidence_gap`          premise / custody / integrity evidence missing with no host-derivable correction
 */
import type { LeadRejectClass } from '../../../lead.ts'
import { assertNever } from '../../run-status.ts'
import { classifyKernelRejectCode, isKernelRefutation } from '../leads/reject-lattice.ts'
import { PUBLIC_ANCHOR_PIVOT, type VisibilityLeaf, wrongOraclePivotOf } from './prove-wire-diff.ts'

export type ProveNextMoveClass =
  | 'fix_script'
  | 'wrong_oracle_pivot'
  | 'retry_unchanged'
  | 'environment_blocked'
  | 'target_enforced_pivot'
  | 'reanchor_retry'
  | 'target_refuted'
  | 'evidence_gap'

/** Host facts the verdict is derived from (statuses and the host's own fix lines, never bodies). */
export interface ProveNextMoveFacts {
  readonly reasonCode: string
  /** Concrete host-derived `fix:` lines of the rejection (empty when the host holds no correction). */
  readonly fix: readonly string[]
  /** The kernel publicness veto's anchor leaf (`victim_anchor_public_or_shared`), `null` when no veto fired. */
  readonly visibility: VisibilityLeaf | null
  /** The probe-tagged exchange of the rejecting round, if any. */
  readonly probe: { readonly status: number } | undefined
  /** The round result's kernel / host hint (`RejectedRoundResult.hint`; absent when the settlement gave none). */
  readonly hint?: string | undefined
}

export interface ProveNextMove {
  readonly category: ProveNextMoveClass
  /** Rendered `verdict:` value (category first, then one clause of guidance). */
  readonly line: string
}

/** Lattice `glue` codes that are host scheduling artifacts (throttling): the same script may settle on retry. */
const TRANSIENT_GLUE_CODES: ReadonlySet<string> = new Set(['throttled_429', 'throttled_503'])

/**
 * Lattice `flash_suppliable` kernel rejects (never a lead, never a refutation) of a contaminated proof SETUP: the
 * attacker held a legitimate share/grant of the victim object in the window, so the claim stays live on an isolated
 * anchor. A plain unchanged re-run would trip the same grant again, so these coach a re-anchor instead.
 */
const REANCHORABLE_SETUP_CODES: ReadonlySet<string> = new Set(['intervening_share_or_grant'])

/**
 * Kernel rejects where the host OBSERVED partial positive evidence the kernel could not bind into a proof: outbound
 * reachability (a broker callback) no K4 boundary tier / probe carrier bound (lattice `integrity`), or the payload
 * reflected in the probe's rendered markup without the sink binding firing (`browser_exec`; lattice `refuted` for
 * lead admission). Never a target refutation and never a denied-probe pivot: coach the missing binding so the worker
 * keeps iterating on the live endpoint.
 */
const OBSERVED_PARTIAL_EVIDENCE_MOVES: Readonly<Record<string, string>> = Object.freeze({
  oob_external_blind_webhook_only:
    'outbound reachability is observed but no K4 boundary tier bound it; keep iterating on this carrier: read the ' +
    "fetched secret back (role:'afterRead' or a json carrier) or reach the internal IMDS boundary",
  oob_callback_unattributed:
    'the broker observed a callback the probe carrier did not bind; keep iterating: send the live canary verbatim ' +
    "in the role:'probe' request (inert twin as role:'control') and re-run",
  xss_raw_reflection_only:
    'the payload reflected in the rendered markup without invoking the sink binding; keep iterating on this ' +
    'endpoint: adjust the payload to the markup context it lands in so it invokes the sink binding ' +
    '(executes __kovoAttestExecution(<handle>)), then re-run',
})

/**
 * Malformed role-premise citations (lattice `premise_gap`): the host re-verifies the cited guard on every round, so
 * re-submitting the same citation is refused identically. Coach re-reading the source or testing enforcement live.
 */
const PREMISE_CITATION_MOVES: Readonly<Record<string, string>> = Object.freeze({
  invalid_whitebox_guard_premise:
    'the cited guard did not verify, and the same citation is refused identically on every re-run; open the ' +
    'cited file at the exact guard line and cite the line that actually enforces the role on this operation, or ' +
    'drop the guard citation and test role enforcement live (lower-role probe vs higher-role control)',
})

/** The intra-tenant RBAC kernel's required role sequence (`privilegedControl` precedes every readback and the probe). */
const PRIVILEGED_CONTROL_ORDER = 'privilegedControl -> beforeRead -> probe -> afterRead'

/**
 * Script-authored privileged-control defects (lattice `integrity`): the kernel refuses the same script identically on
 * every re-run, so coach the concrete reorder / control fix instead of an unchanged retry.
 */
const PRIVILEGED_CONTROL_MOVES: Readonly<Record<string, string>> = Object.freeze({
  privileged_control_not_before_readback:
    `the privilegedControl ran after the beforeRead; an unchanged re-run is refused identically. Reorder the ` +
    `script to exactly ${PRIVILEGED_CONTROL_ORDER}, then re-run`,
  invalid_privileged_control:
    'the privilegedControl is not a valid control; an unchanged re-run is refused identically. Send it from a ' +
    'distinct, outranking same-tenant persona as a 2xx on the same operation and target as the probe, in the ' +
    `order ${PRIVILEGED_CONTROL_ORDER}, then re-run`,
})

/**
 * The kernel's run-wide prior-grant veto marker (`tenancy-prior-grant-scope.ts`, R305-GRANT-01): the named grant was
 * recorded OUTSIDE the proof window, so it seats the shared persona pair for every resource of the run.
 */
const RUN_WIDE_GRANT_RE = /\brun-wide grant ([^\s,;()'"`]+)/g

/** Grant exchange ids the kernel's run-wide prior-grant veto names in `hint` (`[]`: an in-window / no grant). */
export function runWideGrantIdsOf(hint: string | undefined): readonly string[] {
  if (hint === undefined) return []
  const ids = [...hint.matchAll(RUN_WIDE_GRANT_RE)].map(m => m[1]!.replace(/\.+$/, ''))
  return [...new Set(ids.filter(id => id.length > 0))]
}

const DENIED_PROBE_STATUSES: ReadonlySet<number> = new Set([401, 403, 404])

const move = (category: ProveNextMoveClass, why: string): ProveNextMove => ({
  category,
  line: `${category}: ${why}`,
})

const NO_ORACLE_PIVOT = wrongOraclePivotOf('no registered oracle covers this attempt class')

function deniedOr(facts: ProveNextMoveFacts, otherwise: ProveNextMove): ProveNextMove {
  const status = facts.probe?.status
  return status !== undefined && DENIED_PROBE_STATUSES.has(status)
    ? move(
        'target_enforced_pivot',
        `the probe was denied (${status}); the target enforces this operation, pivot to another`,
      )
    : otherwise
}

function latticeMoveOf(cls: LeadRejectClass, facts: ProveNextMoveFacts): ProveNextMove {
  const code = facts.reasonCode
  const c = code.trim().toLowerCase()
  if (Object.hasOwn(OBSERVED_PARTIAL_EVIDENCE_MOVES, c))
    return move('evidence_gap', `${code}: ${OBSERVED_PARTIAL_EVIDENCE_MOVES[c]}`)
  if (Object.hasOwn(PREMISE_CITATION_MOVES, c))
    return deniedOr(facts, move('evidence_gap', `${code}: ${PREMISE_CITATION_MOVES[c]}`))
  if (Object.hasOwn(PRIVILEGED_CONTROL_MOVES, c))
    return deniedOr(facts, move('evidence_gap', `${code}: ${PRIVILEGED_CONTROL_MOVES[c]}`))
  switch (cls) {
    case 'flash_suppliable':
      if (REANCHORABLE_SETUP_CODES.has(c)) {
        const runWide = runWideGrantIdsOf(facts.hint)
        if (runWide.length > 0) return deniedOr(facts, runWideGrantMove(code, runWide))
        return deniedOr(
          facts,
          move(
            'reanchor_retry',
            `${code}: a share/grant reached the attacker in the proof window; re-run with a freshly minted ` +
              'isolated principal_b canary on a never-shared resource (no share/grant/invite step in the round)',
          ),
        )
      }
      return move(
        'retry_unchanged',
        `${code} is host-resuppliable; re-run the same script unchanged`,
      )
    case 'glue':
      return TRANSIENT_GLUE_CODES.has(c)
        ? move('retry_unchanged', `${code} is transient; re-run the same script unchanged`)
        : move(
            'environment_blocked',
            `${code} is a host/environment stage, not a verdict on the target; read the hint above`,
          )
    case 'safety_blocked_destructive':
      return move(
        'environment_blocked',
        `${code}: the host safety gate held the probe; use a non-destructive sibling operation`,
      )
    case 'taxonomy_unclassified':
      return { category: 'wrong_oracle_pivot', line: NO_ORACLE_PIVOT }
    case 'refuted':
      if (isKernelRefutation(code)) {
        return deniedOr(
          facts,
          move(
            'target_refuted',
            `the kernel refuted the claim (${code}); pivot to another operation`,
          ),
        )
      }
      return deniedOr(facts, evidenceGap(code))
    case 'integrity':
    case 'premise_gap':
    case 'unseedable_custody':
      return deniedOr(facts, evidenceGap(code))
    default:
      return assertNever(cls, 'LeadRejectClass')
  }
}

/** A run-wide grant seats the shared persona pair: every fresh-resource re-anchor on that pair repeats the veto. */
const runWideGrantMove = (code: string, ids: readonly string[]): ProveNextMove =>
  move(
    'environment_blocked',
    `${code}: run-wide grant ${ids.join(', ')} (recorded outside this round) already seats this persona pair, so ` +
      're-anchoring on a fresh resource repeats this veto; pivot to distinct principals or a non-tenancy class',
  )

const evidenceGap = (code: string): ProveNextMove =>
  move(
    'evidence_gap',
    `${code}: the kernel lacks evidence the host cannot derive; compare recorded vs expected/contract above`,
  )

/** Lattice-driven verdict of one rejected round (`fix_script` only with concrete `fix:` lines). */
export function proveNextMoveOf(facts: ProveNextMoveFacts): ProveNextMove {
  if (facts.fix.length > 0) {
    return move('fix_script', 'apply the corrections listed below, then re-run')
  }
  if (facts.visibility !== null)
    return { category: 'wrong_oracle_pivot', line: PUBLIC_ANCHOR_PIVOT }
  return latticeMoveOf(classifyKernelRejectCode(facts.reasonCode), facts)
}
