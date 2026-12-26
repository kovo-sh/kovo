/**
 * Git side of the TP-twin parity rule (`kernel-review-tp-twin.ts`) for `scripts/check-kernel-review.ts`: reads one
 * `<base>..HEAD` range from committed bytes only and judges it.
 *
 * Monitored: every confirmation-kernel file plus `MONITORED_PREFIXES`. Format- and emit-equivalent files are exempt
 * through the same proofs the review lane uses.
 *
 * Two callers, one judgement: the full review gate (`tpTwinsOfRange`) and its `--tp-twins-only` mode
 * (`checkTpTwinRepo`), which the worker self-check runs before any review trailer exists.
 *
 * Grandfathering: a range whose base predates the rule module is exempt.
 */
import { gateGitRead } from './gate-git.mts'
import { partitionEmitEquivalentKernelFiles } from './kernel-emit-equivalence.ts'
import { partitionFormatEquivalentKernelFiles } from './kernel-format-equivalence.ts'
import { catFileBlobs } from './kernel-post-review-scan.ts'
import {
  type KernelReviewRange,
  type KernelReviewRangeOptions,
  readKernelReviewRange,
  splitKernelEdits,
} from './kernel-review-range.ts'
import {
  type FileTexts,
  isTestFile,
  isTwinCaseFile,
  judgeTpTwins,
  namedTwinFiles,
  type TpTwinFindings,
} from './kernel-review-tp-twin.ts'
import { authenticateExpeditedOverride } from './override-attestation.ts'

/** A base tree without this file predates the rule. */
const RULE_MODULE = 'scripts/lib/kernel-review-tp-twin.ts'
const MONITORED_PREFIXES = [
  'src/server/kernel/',
  'src/server/verify/policy-corroboration/',
  'src/server/verify/coding-prove/',
  'src/server/verify/leads/lead-admission.ts',
] as const

/** The confirmation-kernel files a range touches, split by the review lane's own equivalence proofs. */
interface KernelEditSplit {
  readonly behavioral: readonly string[]
  /** Proved format- or emit-equivalent. */
  readonly exempt: readonly string[]
}

interface TpTwinRange {
  readonly rootDir: string
  readonly baseRef: string
  readonly changedFiles: readonly string[]
  readonly commitMessages: string
  /** Read only when the range adds a pin: the proofs are the slow part. */
  readonly kernelEdits: () => KernelEditSplit
  /** An authenticated `Expedited-kernel-fix:` override covers the range. */
  readonly expedited: boolean
}

function textsAt(rootDir: string, ref: string, files: readonly string[]): FileTexts {
  const specs = files.map(f => `${ref}:${f}`)
  const texts = catFileBlobs(rootDir, specs)
  return new Map(
    files.flatMap((file, i) => {
      const text = texts[i]
      return typeof text === 'string' ? [[file, text] as const] : []
    }),
  )
}

function behavioralFiles(r: TpTwinRange): Set<string> {
  const kernel = r.kernelEdits()
  const judged = new Set([...kernel.behavioral, ...kernel.exempt])
  const unjudged = r.changedFiles.filter(
    f => !judged.has(f) && !isTestFile(f) && MONITORED_PREFIXES.some(p => f.startsWith(p)),
  )
  const range = { rootDir: r.rootDir, baseRef: r.baseRef, headRef: 'HEAD' }
  const format = partitionFormatEquivalentKernelFiles({ ...range, kernelFiles: unjudged })
  const emit = partitionEmitEquivalentKernelFiles({ ...range, kernelFiles: format.behavioral })
  return new Set([...kernel.behavioral, ...emit.behavioral])
}

function commitFileSets(r: TpTwinRange): Array<Set<string>> {
  const args = ['log', '--no-merges', '--no-renames', '--format=%x1e', '--name-only']
  return gateGitRead(r.rootDir, [...args, `${r.baseRef}..HEAD`])
    .split('\x1e')
    .map(record => new Set(record.split('\n').filter(Boolean)))
}

function checkTpTwins(r: TpTwinRange): TpTwinFindings {
  const marker = gateGitRead(r.rootDir, ['ls-tree', '--name-only', r.baseRef, '--', RULE_MODULE])
  const caseFiles = r.changedFiles.filter(isTwinCaseFile)
  if (!marker.trim() || caseFiles.length === 0) return { violations: [], warnings: [] }
  return judgeTpTwins({
    base: textsAt(r.rootDir, r.baseRef, caseFiles),
    head: textsAt(r.rootDir, 'HEAD', caseFiles),
    named: textsAt(r.rootDir, 'HEAD', [...namedTwinFiles(r.commitMessages).values()]),
    commitMessages: r.commitMessages,
    behavioral: () => behavioralFiles(r),
    commits: commitFileSets(r),
    expedited: r.expedited,
  })
}

/** The rule over a range the review gate has read; an authenticated expedited override turns violations into warnings. */
export function tpTwinsOfRange(
  range: KernelReviewRange,
  kernelEdits: () => KernelEditSplit,
): TpTwinFindings {
  const { rootDir, baseRef, changedFiles, commitMessages, expeditedSignatures } = range
  const expedited = authenticateExpeditedOverride(expeditedSignatures).ok
  return checkTpTwins({ rootDir, baseRef, changedFiles, commitMessages, kernelEdits, expedited })
}

interface TpTwinRepoResult extends TpTwinFindings {
  readonly ok: boolean
  readonly sourceLabel: string
}

/** `check-kernel-review.ts --tp-twins-only`: this rule alone; an unknown kernel membership fails closed. */
export function checkTpTwinRepo(
  opts: KernelReviewRangeOptions & { rootDir: string },
): TpTwinRepoResult {
  const read = readKernelReviewRange(opts)
  if (read.kind === 'manifest-error') {
    const violations = [
      `${read.error.message} (kernel membership is unknown, so the rule fails closed)`,
    ]
    return { ok: false, sourceLabel: 'manifest', violations, warnings: [] }
  }
  if (read.kind === 'empty') {
    return { ok: true, sourceLabel: '0 commits ahead of base', violations: [], warnings: [] }
  }
  const { range } = read
  const findings = tpTwinsOfRange(range, () => {
    const { formatSplit, emitSplit } = splitKernelEdits({ ...range, headRef: 'HEAD' })
    return {
      behavioral: emitSplit.behavioral,
      exempt: [
        ...formatSplit.formatEquivalent,
        ...emitSplit.typeOnlyEquivalent,
        ...emitSplit.deadExportDeletion.map(d => d.file),
      ],
    }
  })
  return { ok: findings.violations.length === 0, sourceLabel: range.range, ...findings }
}

export function formatTpTwinReport(result: TpTwinRepoResult): string {
  const head = `check-kernel-review --tp-twins-only [${result.sourceLabel}]:`
  if (result.ok) return `${head} PASS`
  return [`${head} FAIL`, ...result.violations.map(v => `  - ${v}`)].join('\n')
}
