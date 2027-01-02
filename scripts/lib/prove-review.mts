/**
 * `scripts/prove-review.mts`: reviews one range and keeps only the bugs this host has proven itself.
 *
 * A review job (prove-review-job.mts) names bugs and commits one test for each. The host then runs those tests at base
 * and at head, each in a checkout of that commit plus the proof files. A `regression` must pass at base and fail at
 * head, an `old_gap` must fail at both and cost Kovo a real finding. Every other claim is dropped and counted.
 *
 * `clean` is said only of a review that was read and whose claims were all put to the test: an unreadable answer, a
 * worker that failed, a refused proof, or claims none of which is proven while one never ran are an `error`.
 */
import { randomBytes } from 'node:crypto'
import { mkdirSync, writeFileSync } from 'node:fs'
import { basename, dirname, join } from 'node:path'
import { fileURLToPath, pathToFileURL } from 'node:url'
import { gateGitProbe, gateGitRead } from './gate-git.mts'
import { assertNever } from './merge-infra-verdict.mts'
import { isKernelFile } from './post-merge-p0-kernel.mts'
import type { RunTests, TreeRun } from './post-merge-review-absence-proof-run.mts'
import {
  commitWithFiles,
  filesIn,
  type TreeFile,
  withScratchIndex,
} from './post-merge-review-absence-proof-trees.mts'
import { type Claim, parseAnswer, UnreadableAnswerError } from './prove-review-answer.mts'
import { proofPrefix } from './prove-review-brief.mts'
import type { JobBranch, RunReview } from './prove-review-job.mts'

const SCRIPTS_DIR = join(dirname(fileURLToPath(import.meta.url)), '..')
const { isProdFile } = (await import(
  pathToFileURL(join(SCRIPTS_DIR, 'opus-diff-review.mjs')).href
)) as { isProdFile(path: string): boolean }

/** A workflow publishes releases and decides what is tested, so it is reviewed as code. */
const WORKFLOW = /^\.github\/(?:workflows|actions)\/.+\.ya?ml$/
function hasProdFile(root: string, base: string, head: string): boolean {
  const args = ['diff', '--name-only', '--no-renames', '-z', base, head]
  const changed = gateGitRead(root, args).split('\0').filter(Boolean)
  return changed.some(path => isProdFile(path) || WORKFLOW.test(path))
}

/** Why a claim is not reported. `never_ran`: its test has no result at one commit or at both. */
export type DropReason = 'never_ran' | 'not_shown' | 'no_lost_finding' | 'kernel_old_gap'
export interface DroppedClaim {
  readonly claim: Claim
  readonly reason: DropReason
  readonly detail: string
}
/** `proof`: the test file in the folder the caller named. */
export type ProvenBug = Claim & { readonly proof: string }

/** `unreadable_answer`, `refused_proof`: the job's fault; `no_verdict`: a fault of a machine, or a claim left open. */
export type ProveReviewFault = 'bad_range' | 'unreadable_answer' | 'refused_proof' | 'no_verdict'

interface Counted {
  /** What was reviewed: `base` is where `head` left the base the caller named. */
  readonly base: string
  readonly head: string
  readonly dropped: number
  readonly droppedClaims: readonly DroppedClaim[]
  readonly minutes: number
}
export type ProveReviewResult =
  | ({ readonly kind: 'proven'; readonly bugs: readonly ProvenBug[] } & Counted)
  /** `reviewed: false`: the range has no production code, so no job ran. */
  | ({ readonly kind: 'clean'; readonly reviewed: boolean } & Counted)
  | {
      readonly kind: 'error'
      readonly fault: ProveReviewFault
      readonly message: string
      readonly droppedClaims: readonly DroppedClaim[]
      readonly dropped: number
      readonly minutes: number
    }

export interface ProveReviewQuestion {
  readonly root: string
  /** Any refs. */
  readonly base: string
  readonly head: string
  /** The folder for the proof tests of proven bugs; null: `<defaultProofs>/<stream>`. */
  readonly proofsDir: string | null
  readonly defaultProofs: string
}
export interface ProveReviewPorts {
  readonly review: RunReview
  readonly runTests: RunTests
  readonly env: NodeJS.ProcessEnv
  readonly now: () => number
}

class ProveReviewError extends Error {
  readonly fault: ProveReviewFault
  readonly dropped: readonly DroppedClaim[]
  constructor(fault: ProveReviewFault, message: string, dropped: readonly DroppedClaim[] = []) {
    super(message)
    this.fault = fault
    this.dropped = dropped
  }
}

function resolveRange({ root, base, head }: ProveReviewQuestion) {
  const commit = (ref: string): string => {
    const args = ['rev-parse', '--verify', '--quiet', '--end-of-options', `${ref}^{commit}`]
    const r = gateGitProbe(root, args)
    if (!r.ok) throw new ProveReviewError('bad_range', `${ref} is no commit of ${root}`)
    return r.stdout.trim()
  }
  const [from, to] = [commit(base), commit(head)]
  const fork = gateGitProbe(root, ['merge-base', from, to])
  if (!fork.ok) throw new ProveReviewError('bad_range', `${base} and ${head} share no history`)
  const start = fork.stdout.trim()
  // An empty diff, but of a change that is there: never "clean".
  if (start === to && from !== to)
    throw new ProveReviewError('bad_range', `${base} already holds ${head}: name the commit before`)
  return { base: start, head: to }
}

/** The proof files the claims name. The job may have committed nothing but new files with its own prefix. */
function proofFiles(
  root: string,
  env: NodeJS.ProcessEnv,
  { base, head, stream }: { base: string; head: string; stream: string },
  branch: JobBranch,
  claims: readonly Claim[],
) {
  if (branch.kind === 'none') return null
  const own = (path: string) =>
    path.startsWith(proofPrefix(stream)) && /^tests\/[\w.-]+\.test\.(?:ts|mjs)$/.test(path)
  const other = branch.touched.filter(path => !own(path))
  if (other.length > 0)
    throw new ProveReviewError(
      'refused_proof',
      `the review touched ${other.join(', ')}; it may only add its own proof tests`,
    )
  const named = [...new Set(claims.map(c => c.proofFile))].filter(p => branch.touched.includes(p))
  if (named.length === 0) return null // no pathspec lists the whole tree
  return withScratchIndex(root, env, git => {
    const files = filesIn(git, branch.tip, named)
    if (files.length === 0) return null
    return {
      files,
      base: commitWithFiles(git, base, files),
      head: commitWithFiles(git, head, files),
    }
  })
}

/** `why`: what stands in the way of a result; it may be there in a next run, so it is never "not shown". */
type Outcome =
  | { readonly did: 'passed' | 'failed' }
  | {
      readonly did: 'not run'
      readonly why: 'cancelled' | 'skipped' | 'todo' | 'did not load' | 'no such test'
    }
function outcomeOf(run: TreeRun, file: string, id: string): Outcome {
  if (run.broken.includes(file)) return { did: 'not run', why: 'did not load' }
  const all = run.tests.get(id) ?? []
  if (all.includes('failed')) return { did: 'failed' }
  const why = all.find(o => o !== 'passed' && o !== 'failed')
  if (why) return { did: 'not run', why }
  return all.length > 0 ? { did: 'passed' } : { did: 'not run', why: 'no such test' }
}

/** The one test `claim` names, by its whole name or by the end of it. */
function testOf(claim: Claim, runs: readonly TreeRun[]): { id: string } | { why: string } {
  const { proofFile: file, testName: name } = claim
  const ids = [...new Set(runs.flatMap(r => [...r.tests.keys()]))].filter(id =>
    id.startsWith(`${file} > `),
  )
  const whole = ids.filter(id => id === `${file} > ${name}` || id === name)
  const named = whole.length > 0 ? whole : ids.filter(id => id.endsWith(` > ${name}`))
  if (named.length === 1) return { id: named[0]! }
  const broken = runs.some(r => r.broken.includes(file)) ? `; ${file} did not load` : ''
  return {
    why: `${JSON.stringify(name)} names ${named.length || 'no'} test(s) that ran${broken}`,
  }
}

type Judged =
  | { readonly kind: 'proven' }
  | ({ readonly kind: 'dropped' } & Omit<DroppedClaim, 'claim'>)
const drop = (reason: DropReason, detail: string): Judged => ({ kind: 'dropped', reason, detail })

function judge(claim: Claim, root: string, base: TreeRun, head: TreeRun): Judged {
  const test = testOf(claim, [base, head])
  if ('why' in test) return drop('never_ran', test.why)
  const sides = [
    { at: 'base', ...outcomeOf(base, claim.proofFile, test.id) },
    { at: 'head', ...outcomeOf(head, claim.proofFile, test.id) },
  ] as const
  const [before, after] = [sides[0].did, sides[1].did]
  const did = `${test.id}: ${before} at base, ${after} at head`
  const missing = sides.flatMap(s => (s.did === 'not run' ? [`${s.why} at ${s.at}`] : []))
  if (missing.length > 0) {
    // The same proof would never load there: only another one helps, and the brief asks for it.
    const other = sides.some(s => s.did === 'not run' && s.why === 'did not load')
      ? '; a proof must load at both commits, so this one can never count'
      : ''
    return drop('never_ran', `${did} (${missing.join(', ')})${other}`)
  }
  switch (claim.kind) {
    case 'regression':
      return before === 'passed' && after === 'failed' ? { kind: 'proven' } : drop('not_shown', did)
    case 'old_gap':
      if (before !== 'failed' || after !== 'failed') return drop('not_shown', did)
      if (isKernelFile(root, claim.file))
        return drop('kernel_old_gap', `${claim.file} is a kernel file: only a regression counts`)
      return claim.lostFinding === null
        ? drop('no_lost_finding', 'an old gap that loses no finding')
        : { kind: 'proven' }
    default:
      return assertNever(claim)
  }
}

/** Runs the claimed tests at both commits and sorts the claims. */
function settle(
  root: string,
  claims: readonly Claim[],
  proofs: NonNullable<ReturnType<typeof proofFiles>> | null,
  runTests: RunTests,
) {
  const proven: Claim[] = []
  const dropped: DroppedClaim[] = []
  const has = (claim: Claim) => proofs?.files.some(f => f.path === claim.proofFile) ?? false
  const paths = proofs?.files.map(f => f.path) ?? []
  const runs = proofs && ([runTests(proofs.base, paths), runTests(proofs.head, paths)] as const)
  for (const claim of claims) {
    const judged =
      runs && has(claim)
        ? judge(claim, root, ...runs)
        : drop('never_ran', `the review committed no ${claim.proofFile}`)
    if (judged.kind === 'proven') proven.push(claim)
    else dropped.push({ claim, reason: judged.reason, detail: judged.detail })
  }
  return { proven, dropped }
}

function writeProofs(dir: string, files: readonly TreeFile[], proven: readonly Claim[]) {
  mkdirSync(dir, { recursive: true })
  return proven.map((claim): ProvenBug => {
    const proof = join(dir, basename(claim.proofFile))
    writeFileSync(proof, files.find(f => f.path === claim.proofFile)!.bytes)
    return { ...claim, proof }
  })
}

export async function proveReview(
  q: ProveReviewQuestion,
  ports: ProveReviewPorts,
): Promise<ProveReviewResult> {
  const { root } = q
  const start = ports.now()
  const minutes = () => Math.round((ports.now() - start) / 6000) / 10
  const counted = (droppedClaims: readonly DroppedClaim[]) => ({
    ...{ dropped: droppedClaims.length, droppedClaims, minutes: minutes() },
  })
  try {
    const range = resolveRange(q)
    if (!hasProdFile(root, range.base, range.head))
      return { kind: 'clean', reviewed: false, ...range, ...counted([]) }
    const stream = `prove-review-${range.head.slice(0, 8)}-${randomBytes(3).toString('hex')}`
    const { answer, branch } = await ports.review({ stream, ...range })
    const claims = parseAnswer(answer, stream)
    const proofs = proofFiles(root, ports.env, { stream, ...range }, branch, claims)
    const { proven, dropped } = settle(root, claims, proofs, ports.runTests)
    if (proofs && proven.length > 0) {
      const dir = q.proofsDir ?? join(q.defaultProofs, stream)
      const bugs = writeProofs(dir, proofs.files, proven)
      return { kind: 'proven', bugs, ...range, ...counted(dropped) }
    }
    const open = dropped.filter(d => d.reason === 'never_ran')
    if (open.length > 0) {
      const why = open.map(d => d.detail).join('; ')
      throw new ProveReviewError('no_verdict', `${open.length} claim(s) never ran: ${why}`, dropped)
    }
    return { kind: 'clean', reviewed: true, ...range, ...counted(dropped) }
  } catch (err) {
    const dropped = err instanceof ProveReviewError ? err.dropped : []
    const fault =
      err instanceof ProveReviewError
        ? err.fault
        : err instanceof UnreadableAnswerError
          ? 'unreadable_answer'
          : 'no_verdict'
    const message = err instanceof Error ? err.message : String(err)
    return { kind: 'error', fault, message, ...counted(dropped) }
  }
}
