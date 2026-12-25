/**
 * RAW_FACTS_JUSTIFICATION_MISSING: an `implement` brief whose leased (or, without a lease, referenced) files touch
 * `RAW_FACTS_SCOPE_DIRS` must carry one non-empty `Raw-Facts / Subtraction:` line. Wired into
 * scripts/check-worker-brief.mjs `lintWorkerBrief`; never waivable.
 *
 * Scope: the DAG job's `lease` plus the rows under the brief's `Lease` headings. A declared lease is authoritative, so
 * prose that merely mentions a scope dir never fails a `scripts/**`, `tests/**`, docs or pure-kernel stream. With no
 * declared lease the files a Deliverable Check `must_exist` ships and every unfenced path reference count (never a
 * `callerGlob`: it is a search scope for existing callers). Read-only modes
 * (research, review, ops) are exempt. The gate checks structure only, never the quality of the justification.
 */
import {
  isConcreteItem,
  leaseTokens,
  scanLines,
  type BriefLine,
} from './design-jam-brief-gates.mts'
import { parseDeliverableCheck } from './cutover-manifest-check.mts'
import {
  RAW_FACTS_LABEL,
  RAW_FACTS_SCOPE_DIRS,
  touchesRawFactsScope,
} from './raw-facts-justification.mts'

export const RAW_FACTS_CODE = 'RAW_FACTS_JUSTIFICATION_MISSING'

export interface RawFactsFinding {
  readonly id: typeof RAW_FACTS_CODE
  readonly line: number
  readonly matched: string
  readonly replacement: string
  readonly rationale: string
}

/** The label at the start of a line, behind optional list / quote / heading / bold markup; group 1 is the reason. */
const JUSTIFICATION_LINE =
  /^\s*(?:[-*+>]\s+|\d+[.)]\s+|#{1,6}\s+)?[*_`]{0,3}Raw-Facts\s*\/\s*Subtraction[*_`]{0,3}:(.*)$/i
/** An unfilled `<what the change deletes>` template slot. */
const TEMPLATE_SLOT = /^[\s*_`]*<[^>]*>[\s*_`.]*$/
const PATH_REFERENCE = /[\w.@~$*/-]+\/[\w.@~$*/-]*/g

const justified = (l: BriefLine): boolean => {
  const reason = l.fenced ? undefined : JUSTIFICATION_LINE.exec(l.text)?.[1]
  return reason !== undefined && !TEMPLATE_SLOT.test(reason) && isConcreteItem(reason)
}

function touchedScopePath(brief: string, lines: readonly BriefLine[], jobLease: readonly string[]) {
  const declared = [...jobLease, ...leaseTokens(lines)]
  if (declared.length > 0) return declared.find(touchesRawFactsScope)
  const check = parseDeliverableCheck(brief)
  const shipped =
    check.kind === 'present'
      ? check.manifest.must_exist.map(r => (r.kind === 'file' ? r.path : r.file))
      : []
  // A prose mention of a broad parent (`src/server/`) names no scope file: only paths inside a scope dir count.
  const referenced = lines.flatMap(l => (l.fenced ? [] : (l.text.match(PATH_REFERENCE) ?? [])))
  return [...shipped, ...referenced]
    .map(t => t.replace(/^\.\//, ''))
    .find(t => RAW_FACTS_SCOPE_DIRS.some(dir => `${t}/`.startsWith(dir)))
}

export function rawFactsFindings(
  brief: string,
  { mode, lease }: { mode: string; lease: readonly string[] },
): RawFactsFinding[] {
  if (mode !== 'implement') return []
  const lines = scanLines(brief)
  const touched = touchedScopePath(brief, lines, lease)
  if (touched === undefined || lines.some(justified)) return []
  return [
    {
      id: RAW_FACTS_CODE,
      line: 1,
      matched: `${touched} without a "${RAW_FACTS_LABEL}" line`,
      replacement:
        `one line "${RAW_FACTS_LABEL} <the host code this change deletes, or why raw host facts + LLM reasoning ` +
        'cannot solve it>"',
      rationale:
        `Bitter lesson: new host code under ${RAW_FACTS_SCOPE_DIRS.join(', ')} must subtract, or prove that raw ` +
        'host facts plus LLM reasoning are not enough.',
    },
  ]
}

/** `leaseOf` for `lintDispatchJobs`: the `lease` of the parsed DAG node that runs `job` ([] for a single job). */
export function dagLeaseOf(
  nodes: readonly unknown[] | null | undefined,
): (job: { readonly stream: string }) => readonly string[] {
  const leases = new Map<string, readonly string[]>()
  for (const n of (nodes ?? []) as ReadonlyArray<{
    job?: { stream: string } | null
    lease?: readonly string[]
  }>)
    if (n.job && n.lease) leases.set(n.job.stream, n.lease)
  return job => leases.get(job.stream) ?? []
}
