/**
 * Proves with the tests of its fix that a closed P0 is absent from one release commit
 * (`check-post-merge-review.mts --prove-absent`), for the one case git cannot decide: `restored_by_revert`.
 *
 * `ProvenAbsence` is the only absence record `appendLedger` takes, and `proveAbsence` is the only function that makes
 * one: its brand is not exported. It gets there after `judgeRelease` gave exactly that reason, the test runs on all three
 * trees and a clear PASS of the independent review. Everything else throws `NoAbsenceProofError`.
 */
import { randomBytes } from 'node:crypto'
import { gateGitRead } from './gate-git.mts'
import {
  type AbsenceProofRecord,
  NoAbsenceProofError,
} from './post-merge-review-absence-proof-record.mts'
import {
  type AskReviewer,
  notPassed,
  reviewPrompt,
} from './post-merge-review-absence-proof-review.mts'
import type { RunTests, TreeRun } from './post-merge-review-absence-proof-run.mts'
import { proofTrees, sha256 } from './post-merge-review-absence-proof-trees.mts'
import { type FoldedFinding, foldLedger, type LedgerRead } from './post-merge-review-ledger.mts'
import { judgeRelease, resolveCommit } from './post-merge-review-release-scope.mts'

declare const proven: unique symbol
/** An absence proof this module made. A record read back from a ledger is none. */
export type ProvenAbsence = AbsenceProofRecord & { readonly [proven]: true }

export interface AbsenceQuestion {
  readonly root: string
  readonly read: LedgerRead
  readonly id: string
  /** The full sha of the release commit. */
  readonly release: string
  /** The control as the user names it: a test's names joined by ` > `, with or without its file in front. */
  readonly control: string
  /** The patch that adapts the tests to the release; null: they run as the closing commit has them. */
  readonly adaptation: Buffer | null
}
export interface AbsenceProofPorts {
  readonly runTests: RunTests
  readonly askReviewer: AskReviewer
}

/** The finding, if `restored_by_revert` is what blocks it for the release, and its present closing commit. */
function findingToProve({ root, read, id, release }: AbsenceQuestion) {
  if (read.malformed > 0)
    throw new NoAbsenceProofError(
      `${read.malformed} unparsable ledger line(s): any may be about ${id}`,
    )
  const f = foldLedger(read.records).findings.find(x => x.id === id)
  if (!f) throw new NoAbsenceProofError(`unknown finding id ${id}`)
  if (f.status !== 'closed')
    throw new NoAbsenceProofError(
      `finding ${id} is ${f.status}: only a closed one has a fix to test`,
    )
  const verdict = judgeRelease(root, release, { open: [], closed: [f] }).closed.get(id)!
  if (f.severity !== 'P0' || verdict.kind === 'excluded')
    throw new NoAbsenceProofError(`finding ${id} does not block ${release}`)
  if (verdict.reason !== 'restored_by_revert')
    throw new NoAbsenceProofError(
      `finding ${id} blocks as ${verdict.reason}, which no test can clear: ${verdict.detail}`,
    )
  const closing = resolveCommit(root, f.closedBy)
  if (!closing)
    throw new NoAbsenceProofError(`the closing commit ${f.closedBy} of ${id} is not in ${root}`)
  return { f, closing }
}

const passes = (run: TreeRun, id: string): boolean =>
  run.tests.get(id)?.every(outcome => outcome === 'passed') ?? false

/** The one test of the fix that `name` names. */
function controlOf(fix: TreeRun, files: readonly string[], name: string): string {
  const named = [...fix.tests.keys()].filter(
    id => id === name || files.some(file => id === `${file} > ${name}`),
  )
  if (named.length === 1) return named[0]!
  throw new NoAbsenceProofError(
    named.length === 0
      ? `the control ${JSON.stringify(name)} did not run on the fix`
      : `the control ${JSON.stringify(name)} names several tests: ${named.join('; ')}`,
  )
}

function mustPassControl(run: TreeRun, control: string, tree: string): void {
  if (passes(run, control)) return
  const did = run.tests.get(control)?.join(' and ') ?? 'missing'
  throw new NoAbsenceProofError(`the control did not pass on the ${tree}: ${control} (${did})`)
}

/** Every file of the release that the finding names, by its path or the end of it, with its content there. */
function namedFiles(root: string, release: string, f: FoldedFinding) {
  const words = [f.file, f.edge, f.proof]
    .flatMap(text => String(text ?? '').split(/[^\w@./-]+/))
    .map(word => word.replace(/^\.\/|\.+$/g, ''))
    .filter(word => word.includes('.'))
  const names = [...new Set(words)]
  const paths = gateGitRead(root, ['ls-tree', '-r', '--name-only', '-z', release])
    .split('\0')
    .filter(path => names.some(name => path === name || path.endsWith(`/${name}`)))
  const named = paths.map(path => ({
    path,
    text: gateGitRead(root, ['show', `${release}:${path}`]),
  }))
  return paths.includes(f.file) ? named : [{ path: f.file, text: '(not in the release)' }, ...named]
}

/** Runs the tests and the review; the proof, or a throw that says what is missing. */
export function proveAbsence(q: AbsenceQuestion, ports: AbsenceProofPorts): ProvenAbsence {
  const { root, release } = q
  const { f, closing } = findingToProve(q)
  const trees = proofTrees(root, { closing, release }, q.adaptation)
  const files = trees.files.map(t => t.path)
  const [fault, fix] = [ports.runTests(trees.fault, files), ports.runTests(trees.fix, files)]
  const tests = [...fix.tests.keys()].filter(
    id => passes(fix, id) && fault.tests.get(id)?.includes('failed'),
  )
  if (tests.length === 0)
    throw new NoAbsenceProofError(
      `no test of ${closing} fails without the fix and passes with it, so none can show the fault`,
    )
  const control = controlOf(fix, files, q.control)
  mustPassControl(fault, control, 'fault')
  mustPassControl(fix, control, 'fix')
  const there = ports.runTests(trees.release, files)
  const runsOf = (run: TreeRun, id: string) => run.tests.get(id)?.length ?? 0
  const missed = tests.filter(id => !passes(there, id) || runsOf(there, id) !== runsOf(fix, id))
  if (missed.length > 0) {
    const did = missed.map(id => `${id} is ${there.tests.get(id)?.join(' and ') ?? 'missing'}`)
    const broken = there.broken.map(file => `${file} did not load or broke outside a test`)
    throw new NoAbsenceProofError(`on the release ${[...broken, ...did].join('; ')}`)
  }
  mustPassControl(there, control, 'release')

  const reviewId = `absence-review-${randomBytes(6).toString('hex')}`
  const prompt = reviewPrompt({
    ...{ reviewId, finding: f, closing, release, trees, tests, control },
    runs: { fault, fix, release: there },
    fixDiff: gateGitRead(root, ['diff', '--no-ext-diff', '--no-color', `${closing}^1`, closing]),
    named: namedFiles(root, release, f),
    adaptation: q.adaptation?.toString('utf8') ?? null,
  })
  const commits = [trees.fault, trees.fix, trees.release]
  const answer = ports.askReviewer({ reviewId, prompt, commits })
  if (answer.kind === 'no_answer') throw new NoAbsenceProofError(`no review: ${answer.why}`)
  const problem = notPassed(answer.text, reviewId)
  if (problem !== null) throw new NoAbsenceProofError(problem)
  const record: AbsenceProofRecord = {
    ...{ kind: 'absence_proof', id: f.id, release, closing, files: trees.files },
    adaptation: q.adaptation && sha256(q.adaptation),
    ...{ tests, control, review: { id: reviewId, model: answer.model, verdict: 'PASS' } },
    ts: new Date().toISOString(),
  }
  return record as ProvenAbsence
}
