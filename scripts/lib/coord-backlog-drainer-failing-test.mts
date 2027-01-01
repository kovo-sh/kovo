/**
 * Backlog rows whose bug is already proven: the summary or ref names a local branch and a test file that differs
 * there from main. The drainer starts these first inside their lane, ships the branch tip to the worker, and asks it to
 * bring the test along. Git decides which words are a branch and its test, so no wording is required of the row.
 */
import { spawnSync } from 'node:child_process'
import type { BacklogItem } from './coord-backlog.mts'

export interface FailingTest {
  readonly branch: string
  readonly sha: string
  readonly files: readonly string[]
}

const TEST_FILE_RE = /\.test\.[cm]?[jt]sx?$/

function gitLines(repoDir: string, args: readonly string[]): string[] {
  const r = spawnSync('git', ['-C', repoDir, ...args], { encoding: 'utf8', maxBuffer: Infinity })
  if (r.status !== 0)
    throw new Error(`git ${args.join(' ')}: ${r.error?.message ?? (r.stderr.trim() || r.status)}`)
  return r.stdout.split('\n').filter(Boolean)
}

/** The lookup of one plan: branches are listed once, and git reads a branch only when a row names it. */
export function failingTestOf(repoDir: string): (item: BacklogItem) => FailingTest | null {
  let tips: ReadonlyMap<string, string> | null = null
  const changedTests = new Map<string, readonly string[]>()
  /** Two trees, not `main..tip`: a branch cut before main's history was rewritten has all of it as its own commits. */
  const changedTestsOf = (sha: string): readonly string[] => {
    const known = changedTests.get(sha)
    if (known !== undefined) return known
    const differs = ['diff-tree', '-r', '--name-only', '--diff-filter=d', 'refs/heads/main', sha]
    const files = gitLines(repoDir, differs).filter(file => TEST_FILE_RE.test(file))
    changedTests.set(sha, files)
    return files
  }
  return item => {
    tips ??= new Map(
      gitLines(repoDir, [
        'for-each-ref',
        '--format=%(refname:lstrip=2) %(objectname)',
        'refs/heads',
      ]).map(line => line.split(' ') as [string, string]),
    )
    const words = new Set(
      `${item.summary} ${item.ref ?? ''}`
        .split(/[^\w./-]+/)
        .map(word => word.replace(/[./]+$/, '')),
    )
    if (![...words].some(word => TEST_FILE_RE.test(word))) return null
    for (const branch of words) {
      const sha = tips.get(branch)
      if (sha === undefined) continue
      const files = changedTestsOf(sha).filter(
        file => words.has(file) || words.has(file.replace(/^.*\//, '')),
      )
      if (files.length) return { branch, sha, files }
    }
    return null
  }
}

/** The generated brief's request; the commit is named because a pool worker has the objects but not the branch. */
export const failingTestNote = ({ branch, sha, files }: FailingTest): string =>
  [
    '',
    '## Failing test',
    `This bug has a failing test on local branch \`${branch}\` (commit \`${sha}\`):`,
    ...files.map(file => `- \`${file}\``),
    '',
    `Bring it along: \`git checkout ${sha} -- ${files.join(' ')}\`. See it fail, make the change, and commit it passing.`,
    '',
  ].join('\n')
