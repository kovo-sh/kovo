/**
 * Git side of the TP-twin parity rule (`kernel-review-tp-twin.ts`) for `scripts/check-kernel-review.ts`: reads one
 * `<base>..HEAD` range from committed bytes only and judges it.
 *
 * Monitored: every confirmation-kernel file plus `MONITORED_PREFIXES`. Format- and emit-equivalent files are exempt
 * through the same proofs the review lane uses.
 *
 * Grandfathering: a range whose base predates the rule module is exempt.
 */
import { gateGitRead } from './gate-git.mts'
import { partitionEmitEquivalentKernelFiles } from './kernel-emit-equivalence.ts'
import { partitionFormatEquivalentKernelFiles } from './kernel-format-equivalence.ts'
import { catFileBlobs } from './kernel-post-review-scan.ts'
import {
  type FileTexts,
  isTestFile,
  isTwinCaseFile,
  judgeTpTwins,
  namedTwinFiles,
  type TpTwinFindings,
} from './kernel-review-tp-twin.ts'

/** A base tree without this file predates the rule. */
const RULE_MODULE = 'scripts/lib/kernel-review-tp-twin.ts'
const MONITORED_PREFIXES = [
  'src/server/kernel/',
  'src/server/verify/policy-corroboration/',
  'src/server/verify/coding-prove/',
  'src/server/verify/leads/lead-admission.ts',
] as const

export interface TpTwinRange {
  readonly rootDir: string
  readonly baseRef: string
  readonly changedFiles: readonly string[]
  readonly commitMessages: string
  /** Kernel files the review lane already judged behavioral. */
  readonly behavioralKernelFiles: readonly string[]
  /** Kernel files the review lane already proved format- or emit-equivalent. */
  readonly exemptKernelFiles: readonly string[]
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
  const judged = new Set([...r.behavioralKernelFiles, ...r.exemptKernelFiles])
  const unjudged = r.changedFiles.filter(
    f => !judged.has(f) && !isTestFile(f) && MONITORED_PREFIXES.some(p => f.startsWith(p)),
  )
  const range = { rootDir: r.rootDir, baseRef: r.baseRef, headRef: 'HEAD' }
  const format = partitionFormatEquivalentKernelFiles({ ...range, kernelFiles: unjudged })
  const emit = partitionEmitEquivalentKernelFiles({ ...range, kernelFiles: format.behavioral })
  return new Set([...r.behavioralKernelFiles, ...emit.behavioral])
}

function commitFileSets(r: TpTwinRange): Array<Set<string>> {
  const args = ['log', '--no-merges', '--no-renames', '--format=%x1e', '--name-only']
  return gateGitRead(r.rootDir, [...args, `${r.baseRef}..HEAD`])
    .split('\x1e')
    .map(record => new Set(record.split('\n').filter(Boolean)))
}

export function checkTpTwins(r: TpTwinRange): TpTwinFindings {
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
