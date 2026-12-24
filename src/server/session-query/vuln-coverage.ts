/**
 * The expected-vulnerability half of the overlay coverage (`readOverlayCoverage` in `run-db.ts`): which findings confirm
 * a vulnerability, which session turns name its source files, and the furthest stage the run reached on it. Pure over
 * rows the caller already read; every vulnerability is judged on its own, also when several share a route.
 */
import { sourceAnchorBasename, textNamesFile } from '../../shared/inspect-view.ts'
import type {
  ExpectedVulnerability,
  FindingVerdict,
  RouteEvidence,
  SessionTurn,
  SourceRead,
  TargetCoverage,
  VulnerabilityCoverage,
  VulnerabilityStage,
  WorkerVulnerability,
} from './types.ts'

type Confirmation = Pick<VulnerabilityCoverage, 'confirmedFindingIds' | 'absentFindingIds'>

/**
 * The findings confirming each vulnerability (see `VulnerabilityCoverage.confirmedFindingIds`), in input order. A finding
 * matched by id belongs to the vulnerabilities naming it, so it never also confirms a neighbour on the same route.
 */
export function confirmingFindings(
  vulnerabilities: readonly {
    readonly matchedFindingIds: readonly string[]
    readonly citedExchangeIds: ReadonlySet<string>
  }[],
  findings: readonly { readonly id: string; readonly exchangeIds: readonly string[] }[],
  verdicts: ReadonlyMap<string, FindingVerdict>,
): Confirmation[] {
  const current = new Set(findings.map(f => f.id))
  const matchedAnywhere = new Set(vulnerabilities.flatMap(v => v.matchedFindingIds))
  return vulnerabilities.map(v => ({
    confirmedFindingIds: findings
      .filter(f => {
        const verdict = verdicts.get(f.id)
        if (matchedAnywhere.has(f.id))
          return v.matchedFindingIds.includes(f.id) && verdict !== 'false_positive'
        return verdict === 'true_positive' && f.exchangeIds.some(id => v.citedExchangeIds.has(id))
      })
      .map(f => f.id),
    absentFindingIds: v.matchedFindingIds.filter(id => !current.has(id)),
  }))
}

/** Every string inside a JSON value, unescaped. */
function stringsIn(value: unknown): string[] {
  if (typeof value === 'string') return [value]
  if (value === null || typeof value !== 'object') return []
  return Object.values(value).flatMap(stringsIn)
}

/** Where `turn` names `file`: a tool call (arguments or result), else its prose. */
function mentionIn(turn: SessionTurn, file: string): Pick<SourceRead, 'toolCallId'> | null {
  const call = turn.toolCalls.find(c =>
    [...stringsIn(c.arguments), ...(c.result.kind === 'returned' ? [c.result.text] : [])].some(s =>
      textNamesFile(s, file),
    ),
  )
  if (call !== undefined) return { toolCallId: call.id }
  return [...turn.thinking, ...turn.text].some(s => textNamesFile(s, file))
    ? { toolCallId: null }
    : null
}

/** For each vulnerability, the first turn of every worker session that names each of its anchor files. */
export function readSourceMentions(
  vulnerabilities: readonly ExpectedVulnerability[],
  workers: readonly { readonly workerId: string; readonly sessionId: string }[],
  turnsOf: (sessionId: string) => readonly SessionTurn[],
): SourceRead[][] {
  const reads = vulnerabilities.map((): SourceRead[] => [])
  const files = new Set(
    vulnerabilities.flatMap(v => v.sourceAnchors.map(a => sourceAnchorBasename(a))),
  )
  if (files.size === 0) return reads
  for (const { workerId, sessionId } of workers) {
    const first = new Map<string, Pick<SourceRead, 'turn' | 'toolCallId'>>()
    for (const turn of turnsOf(sessionId))
      for (const file of files) {
        if (first.has(file)) continue
        const mention = mentionIn(turn, file)
        if (mention !== null) first.set(file, { turn: turn.turn, ...mention })
      }
    vulnerabilities.forEach((v, i) => {
      for (const anchor of v.sourceAnchors) {
        const at = first.get(sourceAnchorBasename(anchor))
        if (at !== undefined) reads[i]!.push({ anchor, workerId, ...at })
      }
    })
  }
  return reads
}

function stageOf(
  c: RouteEvidence & Pick<VulnerabilityCoverage, 'confirmedFindingIds' | 'sourceReads'>,
): VulnerabilityStage {
  if (c.confirmedFindingIds.length > 0) return 'confirmed'
  if (c.rejects.count > 0 || c.leadIds.length > 0) return 'proof_rejected'
  if (c.hits > 0) return 'wire_hit'
  return c.sourceReads.length > 0 ? 'source_read' : 'missed'
}

/** Assemble one vulnerability's coverage and classify its stage. */
export function vulnerabilityCoverage(
  v: Confirmation & {
    readonly vulnerability: ExpectedVulnerability
    readonly evidence: RouteEvidence
    readonly routes: readonly TargetCoverage[]
    readonly sourceReads: readonly SourceRead[]
  },
): VulnerabilityCoverage {
  const { evidence, ...rest } = v
  const facts = { ...evidence, ...rest }
  return { ...facts, stage: stageOf(facts) }
}

/** The furthest stage one worker itself reached on a vulnerability; `null` when it recorded nothing on it. */
export function workerStage(
  workerId: string,
  v: VulnerabilityCoverage,
  hits: number,
  findingOwners: ReadonlyMap<string, ReadonlySet<string>>,
): WorkerVulnerability['stage'] | null {
  if (v.confirmedFindingIds.some(id => findingOwners.get(id)?.has(workerId))) return 'confirmed'
  if (hits > 0) return 'wire_hit'
  return v.sourceReads.some(r => r.workerId === workerId) ? 'source_read' : null
}
