/**
 * C98 M2a: the post-verdict disposition of one settled (non-dry-run) prove, a total projection of the shared
 * `classifyProveOutcome` obligation outcome (never a second classifier), keyed by a METHOD-EXACT operation key
 * `(method, pathTemplate, oracle)`. Only `confirmed` / `not_applicable` settle an operation; a setup gap (open,
 * script error, missing prerequisite) and a transport-transient verdict leave it owed. A `GET` verdict never keys the
 * `PATCH` on the same path, and a prove whose `opId` is not `METHOD /path` has no operation key (it settles nothing).
 * `kind` is the ONE disposition every consumer renders (the `--prove` header's `[<kind>]`, the `last_reject` fact);
 * no second class (e.g. the C96 diagnostic's own setup-gap / enforced tag) is forwarded beside it.
 */
import {
  classifyProveSettlement,
  type ProveOutcomeEvidence,
} from '../../core/coverage/prove-outcome-classifier.ts'
import { canonicalMethod } from '../../core/http/method-semantics.ts'
import type { ProofScriptInput } from '../../core/ports/kovo-scan-runtime.ts'
import { normalizePathTemplate } from '../../core/url/path-shape.ts'
import { proveReasonTokenOf } from './kovo-run-prove-text.ts'
import { assertNever } from './seam-contracts.ts'

export type ProveDispositionKind = 'confirmed' | 'not_applicable' | 'setup_gap' | 'transient'

export interface ProveDisposition {
  readonly kind: ProveDispositionKind
  /** `METHOD /path/template oracle`; `null` when the prove named no method-exact operation. */
  readonly operationKey: string | null
  /** The machine reason the verdict recorded (`classifyProveSettlement`), `null` when none. */
  readonly reasonCode: string | null
}

/** `METHOD /template oracle` from an `opId` of the exact `METHOD /path` shape, else `null` (fail closed). */
function operationKeyOf(input: Pick<ProofScriptInput, 'oracle' | 'opId'>): string | null {
  const op = input.opId?.trim()
  if (op === undefined) return null
  const space = op.indexOf(' ')
  if (space <= 0) return null
  const method = canonicalMethod(op.slice(0, space))
  const path = op.slice(space + 1).trim()
  if (!path.startsWith('/') || path.includes(' ')) return null
  return `${method} ${normalizePathTemplate(path)} ${input.oracle}`
}

/**
 * Disposition of one settled prove. `enforced_control` (the host watched the target refuse this exact actor and
 * operation) settles like `not_applicable`: the oracle's flaw does not hold on that operation.
 */
export function proveDispositionOf(
  input: Pick<ProofScriptInput, 'oracle' | 'opId'>,
  outcome: ProveOutcomeEvidence,
): ProveDisposition {
  const settlement = classifyProveSettlement(outcome)
  const kind = ((): ProveDispositionKind => {
    switch (settlement.outcome) {
      case 'confirmed':
        return 'confirmed'
      case 'not_applicable':
      case 'enforced_control':
        return 'not_applicable'
      case 'transient_error':
        return 'transient'
      case 'blocked_missing_prereq':
      case 'open':
        return 'setup_gap'
      default:
        return assertNever(settlement.outcome, 'ObligationOutcome')
    }
  })()
  return {
    kind,
    operationKey: operationKeyOf(input),
    reasonCode: settlement.reasonCode,
  }
}

/**
 * `<kind> <METHOD /path oracle | op=unkeyed> (<reason>)`: one disposition as a raw host-fact value; the reason is the
 * `--prove` header grammar's reason token (`no_reason` when the verdict recorded none).
 */
export const renderProveDisposition = (d: ProveDisposition): string =>
  `${d.kind} ${d.operationKey ?? 'op=unkeyed'} (${proveReasonTokenOf(d.reasonCode)})`
