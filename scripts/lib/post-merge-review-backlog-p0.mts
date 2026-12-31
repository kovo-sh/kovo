/**
 * P0s that a person or a tool filed in the coordinator's backlog (`coord-backlog.jsonl`), not a post-merge review. The
 * release check reads findings from the review ledger, so such a P0 was invisible to it (2026-12-31: a release candidate
 * passed with an open false positive that only the backlog named).
 *
 * `unfiledBacklogP0s`: the P0 rows no finding stands for. A row does not say which commits brought its defect, so nothing
 * can clear a release of it but the fix:
 *   - an unfinished row, or a done one that names no fix commit, blocks every release;
 *   - a done row that names its fix blocks each release that does not hold it (`lackingFix`).
 *
 * `filedRecords` (`check-post-merge-review.mts --file <row id> --findings <json>`) turns one row into findings of the
 * ledger, each with the commits that brought the defect; the fix of a done row closes them at once. From then on the
 * ledger alone decides which releases hold the defect without its fix. The row no longer counts, so every defect of the
 * row belongs in that one call.
 *
 * These rows never block:
 *   - track `recall`: a missed finding is lost recall, no fault of a release. The two fuzzers file their false positives
 *     there too, so those rows count all the same (`isFalsePositive`), and the check says how many others it left out;
 *   - follow-up work on findings the ledger already has (`LEDGER_REFS`).
 */
import { createHash } from 'node:crypto'
import { existsSync } from 'node:fs'
import { FP_INCIDENT_REF_PREFIX } from './c103-recall-fuzzer-triage.mts'
import { type BacklogItem, readBacklog } from './coord-backlog.mts'
import { gateGitProbe } from './gate-git.mts'
import {
  type CloseRecord,
  type FindingRecord,
  type LedgerRecord,
  UnreadableLedgerError,
} from './post-merge-review-ledger.mts'
import { type ClosedFinding, resolveCommit } from './post-merge-review-release-scope.mts'

/** The `source` of the rows scripts/post-merge-kernel-fp-fuzz.mts files. */
export const KERNEL_FP_FUZZ_SOURCE = 'post-merge-kernel-fp-fuzz'
/** The `ref` of a row whose writer read its P0 from the ledger. */
const LEDGER_REFS = [
  'post-merge-reviews:',
  'post-merge-p0-chain:',
  'post-merge-p0-repeat-patch:',
] as const

/** The review id of the findings filed from backlog row `rowId`. */
const filedReviewId = (rowId: string): string => `backlog-${rowId}`

/** A row of track `recall` that a fuzzer filed for a false positive, not for a missed finding. */
const isFalsePositive = (row: BacklogItem): boolean =>
  row.source === KERNEL_FP_FUZZ_SOURCE || row.ref?.startsWith(FP_INCIDENT_REF_PREFIX) === true

/** Why a row blocks. `fix_not_in_release` depends on the release, the others hold for every one. */
type BacklogP0Reason = 'unfinished' | 'no_fix_named' | 'fix_not_in_release'

/** One P0 only the backlog names. */
export interface BacklogP0 {
  readonly id: string
  readonly source: string
  readonly summary: string
  readonly reason: BacklogP0Reason
}
/** A done row, with the commit it names as its fix. */
type FixedRow = Omit<BacklogP0, 'reason'> & { readonly fix: string }

export interface UnfiledBacklogP0s {
  /** Block every release. */
  readonly blocking: readonly BacklogP0[]
  /** Block a release without their fix. */
  readonly fixed: readonly FixedRow[]
  /** Unfinished rows of track `recall` left out as missed findings. */
  readonly missedFindings: readonly string[]
}

/**
 * The P0 rows of the backlog `file` that no finding of `records` was filed from. A missing file or a bad line throws: it
 * must never read as a backlog without a P0.
 */
export function unfiledBacklogP0s(
  file: string,
  records: readonly LedgerRecord[],
): UnfiledBacklogP0s {
  if (!existsSync(file))
    throw new UnreadableLedgerError(
      `coordinator backlog ${file} does not exist: nothing here proves that it names no P0`,
    )
  const filed = new Set(records.flatMap(r => (r.kind === 'finding' ? [r.reviewId] : [])))
  const rows = readBacklog(file).filter(
    row =>
      row.priority === 'p0' &&
      !LEDGER_REFS.some(prefix => row.ref?.startsWith(prefix)) &&
      !filed.has(filedReviewId(row.id)),
  )
  const isMissed = (row: BacklogItem) => row.track === 'recall' && !isFalsePositive(row)
  const blocking: BacklogP0[] = []
  const fixed: FixedRow[] = []
  for (const row of rows.filter(r => !isMissed(r))) {
    const { id, source, summary, status, landedSha } = row
    if (status !== 'done') blocking.push({ id, source, summary, reason: 'unfinished' })
    else if (landedSha === undefined) blocking.push({ id, source, summary, reason: 'no_fix_named' })
    else fixed.push({ id, source, summary, fix: landedSha })
  }
  const missedFindings = rows.filter(r => isMissed(r) && r.status !== 'done').map(r => r.id)
  return { blocking, fixed, missedFindings }
}

/**
 * `row` as `judgeRelease` reads a closed finding. Its code is unknown, so only a release that holds the fix, unreverted, is
 * clear of it.
 */
export const asClosedFinding = ({ id, summary, fix }: FixedRow): ClosedFinding => ({
  ...{ id, proof: summary, file: '', edge: null, base: '', head: '' },
  ...{ landed: [], branch: null, blame: 'none', closedBy: fix, closings: [fix] },
})

const REQUIRED = ['base', 'head', 'file', 'ruleId', 'proof'] as const
const OPTIONAL = ['edge', 'branch'] as const

const isObject = (v: unknown): v is Record<string, unknown> =>
  typeof v === 'object' && v !== null && !Array.isArray(v)

/**
 * One finding of row `rowId`. `base..head` are the commits that brought the defect: `head` holds it, and a release with
 * any commit of the range is taken to hold it too.
 */
function filedFinding(root: string, rowId: string, raw: unknown, ts: string): FindingRecord {
  if (!isObject(raw)) throw new Error('a finding must be a JSON object')
  const known: readonly string[] = [...REQUIRED, ...OPTIONAL, 'line']
  const unknown = Object.keys(raw).filter(k => !known.includes(k))
  if (unknown.length > 0) throw new Error(`unknown key(s) ${unknown.join(', ')}`)
  const text = (key: (typeof REQUIRED)[number] | (typeof OPTIONAL)[number]): string => {
    const v = raw[key]
    if (typeof v !== 'string' || v.trim() === '') throw new Error(`${key} must be a text`)
    return v.trim()
  }
  const optional = (key: (typeof OPTIONAL)[number]) => (raw[key] === undefined ? null : text(key))
  const { line } = raw
  if (typeof line !== 'number' || !Number.isInteger(line) || line < 1)
    throw new Error('line must be a line number')
  const commit = (key: 'base' | 'head'): string => {
    const sha = resolveCommit(root, text(key))
    if (sha === '') throw new Error(`${key} ${text(key)} is no commit in ${root}`)
    return sha
  }
  const [base, head] = [commit('base'), commit('head')]
  if (base === head || !gateGitProbe(root, ['merge-base', '--is-ancestor', base, head]).ok)
    throw new Error(`base ${base} is not in the history before head ${head}`)
  const file = text('file')
  if (!gateGitProbe(root, ['cat-file', '-e', `${head}:${file}`]).ok)
    throw new Error(`${file} is not in ${head}`)
  const [ruleId, proof, branch] = [text('ruleId'), text('proof'), optional('branch')]
  const key = [rowId, base, head, ruleId, file, line, proof].join('\0')
  return {
    ...{ kind: 'finding', severity: 'P0', status: 'open', reviewId: filedReviewId(rowId), ts },
    id: `pmr-${createHash('sha256').update(key).digest('hex').slice(0, 12)}`,
    ...{ ruleId, file, line, edge: optional('edge'), proof, base, head },
    // `named`: whoever filed it named the branch, git was not asked.
    ...{
      branch,
      blame: branch === null ? 'none' : 'named',
      landed: branch === null ? [] : [branch],
    },
  }
}

/**
 * The findings `json` (an array) describes, for the unfiled P0 row `rowId` of the backlog, and for a done row the closes by
 * the fix it names. Throws on any doubt.
 */
export function filedRecords(
  { root, backlog, rowId, json }: Record<'root' | 'backlog' | 'rowId' | 'json', string>,
  records: readonly LedgerRecord[],
): { findings: FindingRecord[]; closes: CloseRecord[] } {
  const { blocking, fixed } = unfiledBacklogP0s(backlog, records)
  const done = fixed.find(row => row.id === rowId)
  if (!done && !blocking.some(row => row.id === rowId))
    throw new Error(
      `${rowId} is no P0 row of ${backlog} that can block a release and is not filed yet`,
    )
  const raw: unknown = JSON.parse(json)
  if (!Array.isArray(raw) || raw.length === 0)
    throw new Error('the findings must be a filled array')
  const ts = new Date().toISOString()
  const findings = raw.map((r, i) => {
    try {
      return filedFinding(root, rowId, r, ts)
    } catch (err) {
      throw new Error(`finding ${i + 1}: ${(err as Error).message}`, { cause: err })
    }
  })
  if (new Set(findings.map(f => f.id)).size < findings.length)
    throw new Error('two findings are the same')
  if (!done) return { findings, closes: [] }
  const by = resolveCommit(root, done.fix)
  if (by === '') throw new Error(`its fix ${done.fix} is no commit in ${root}`)
  const verdict = { kind: 'fix' } as const
  return { findings, closes: findings.map(({ id }) => ({ kind: 'close', id, by, verdict, ts })) }
}
