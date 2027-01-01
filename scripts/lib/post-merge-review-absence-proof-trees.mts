/**
 * The three trees an absence proof runs its tests on: the parent of the closing commit (the fault), the closing commit
 * (the fix) and the release, each with the same bytes of the test files the closing commit changed. They are commits no
 * ref names, built in a scratch index: the caller's checkout, index and branches stay as they are.
 */
import { spawnSync } from 'node:child_process'
import { createHash } from 'node:crypto'
import { mkdtempSync, rmSync } from 'node:fs'
import { join } from 'node:path'
import { resolveKovoTmpDir } from './kovo-tmpdir.mjs'
import { NoAbsenceProofError } from './post-merge-review-absence-proof-record.mts'
import { OFFLOAD_IDENTITY } from './worktree-snapshot.mts'

/** A file `node --test` runs. */
const TEST_FILE_RE = /\.test\.[cm]?[jt]s$/
/** `node --test` reads its arguments as patterns: any other character could name other files. */
const PLAIN_PATH_RE = /^[\w@./-]+$/

export const sha256 = (bytes: Buffer): string => createHash('sha256').update(bytes).digest('hex')

export interface ProofTrees {
  /** Commits, by what their code is. */
  readonly fault: string
  readonly fix: string
  readonly release: string
  readonly files: readonly { readonly path: string; readonly sha256: string }[]
}

export type Git = (args: readonly string[], input?: Buffer | string) => Buffer

const gitIn =
  (root: string, env: NodeJS.ProcessEnv): Git =>
  (args, input = '') => {
    const r = spawnSync('git', args, { cwd: root, env, input, maxBuffer: Infinity })
    if (r.status === 0) return r.stdout
    const why = r.error?.message ?? (String(r.stderr).trim() || `exit ${r.status ?? r.signal}`)
    throw new NoAbsenceProofError(`git ${args[0]}: ${why}`)
  }

const entries = (out: Buffer): string[] => out.toString('utf8').split('\0').filter(Boolean)

/** `use` with a git whose index is a scratch file: it builds commits no ref names and leaves the checkout alone. */
export function withScratchIndex<T>(root: string, env: NodeJS.ProcessEnv, use: (git: Git) => T): T {
  const scratch = mkdtempSync(join(resolveKovoTmpDir(env), 'kovo-absence-index-'))
  try {
    return use(
      gitIn(root, {
        ...{ ...env, ...OFFLOAD_IDENTITY },
        ...{ GIT_INDEX_FILE: join(scratch, 'index'), GIT_LITERAL_PATHSPECS: '1' },
      }),
    )
  } finally {
    rmSync(scratch, { recursive: true, force: true })
  }
}

export interface TreeFile {
  readonly path: string
  /** Its `ls-tree` line. */
  readonly entry: string
  readonly bytes: Buffer
}

/** Those of `paths` that `source` has; each must be a regular file. */
export function filesIn(git: Git, source: string, paths: readonly string[]): TreeFile[] {
  return entries(git(['ls-tree', '-r', '-z', source, '--', ...paths])).map(entry => {
    const [meta, path] = entry.split('\t') as [string, string]
    const [mode, , blob] = meta.split(' ') as [string, string, string]
    if (!mode.startsWith('100')) throw new NoAbsenceProofError(`${path} is no regular file`)
    return { path, entry, bytes: git(['cat-file', 'blob', blob]) }
  })
}

/** A commit on top of `commit` that has `files` too. */
export function commitWithFiles(git: Git, commit: string, files: readonly TreeFile[]): string {
  git(['read-tree', commit])
  git(['update-index', '-z', '--index-info'], files.map(f => `${f.entry}\0`).join(''))
  const tree = git(['write-tree']).toString('utf8').trim()
  return git(['commit-tree', tree, '-p', commit, '-m', 'tests of a fix on another commit'])
    .toString('utf8')
    .trim()
}

/** The test files the closing commit `fix` added or changed on its first parent `fault`. */
function changedTests(git: Git, fault: string, fix: string): string[] {
  const args = ['diff-tree', '-r', '--no-renames', '--diff-filter=AM', '--name-only', '-z']
  const tests = entries(git([...args, fault, fix])).filter(path => TEST_FILE_RE.test(path))
  if (tests.length === 0)
    throw new NoAbsenceProofError(`the closing commit ${fix} changed no test file`)
  const odd = tests.filter(path => !PLAIN_PATH_RE.test(path))
  if (odd.length > 0)
    throw new NoAbsenceProofError(`node --test cannot be given exactly ${JSON.stringify(odd)}`)
  return tests
}

/** The tree of `fix` with the patch `adaptation`, which may change nothing but `tests`. */
function adaptedTree(git: Git, fix: string, tests: readonly string[], adaptation: Buffer): string {
  git(['read-tree', fix])
  git(['apply', '--cached', '-'], adaptation)
  const tree = git(['write-tree']).toString('utf8').trim()
  const touched = entries(git(['diff-tree', '-r', '--no-renames', '--name-only', '-z', fix, tree]))
  if (touched.length === 0) throw new NoAbsenceProofError('the adaptation changes nothing')
  const other = touched.filter(path => !tests.includes(path))
  if (other.length > 0)
    throw new NoAbsenceProofError(
      `the adaptation touches ${other.join(', ')}; it may touch only the test files of the closing commit`,
    )
  return tree
}

/** Where the checkout of the review has the trees it judges. */
export const REVIEW_DIR = 'absence-review'

/**
 * The commit the review session starts from: this checkout's own, which has the launcher, and below `REVIEW_DIR` the
 * whole release and, of the fault and the fix, the files in which they differ.
 */
export const reviewCommit = (root: string, trees: ProofTrees, env: NodeJS.ProcessEnv): string =>
  withScratchIndex(root, env, git => {
    git(['read-tree', 'HEAD'])
    git(['read-tree', `--prefix=${REVIEW_DIR}/release/`, trees.release])
    const raw = entries(git(['diff-tree', '-r', '-z', '--no-renames', trees.fault, trees.fix]))
    const added: string[] = []
    for (let i = 0; i < raw.length; i += 2) {
      const [faultMode, fixMode, faultBlob, fixBlob] = raw[i]!.slice(1).split(' ') as string[]
      const path = raw[i + 1]!
      const sides = [
        ['fault', faultMode, faultBlob],
        ['fix', fixMode, fixBlob],
      ] as const
      for (const [side, mode, blob] of sides)
        if (mode !== '000000') added.push(`${mode} ${blob}\t${REVIEW_DIR}/${side}/${path}\0`)
    }
    git(['update-index', '-z', '--index-info'], added.join(''))
    const tree = git(['write-tree']).toString('utf8').trim()
    return git(['commit-tree', tree, '-p', 'HEAD', '-m', 'absence proof review'])
      .toString('utf8')
      .trim()
  })

/** Builds the trees for `closing` and `release`, with the patch `adaptation` on the test files (null: none). */
export function proofTrees(
  root: string,
  { closing, release }: { readonly closing: string; readonly release: string },
  adaptation: Buffer | null,
  env: NodeJS.ProcessEnv = process.env,
): ProofTrees {
  return withScratchIndex(root, env, git => {
    const fault = git(['rev-parse', '--verify', `${closing}^1`])
      .toString('utf8')
      .trim()
    const tests = changedTests(git, fault, closing)
    const source = adaptation === null ? closing : adaptedTree(git, closing, tests, adaptation)
    const files = filesIn(git, source, tests)
    const gone = tests.filter(path => !files.some(f => f.path === path))
    if (gone.length > 0) throw new NoAbsenceProofError(`the adaptation deletes ${gone.join(', ')}`)
    const withTests = (commit: string): string => commitWithFiles(git, commit, files)
    return {
      ...{ fault: withTests(fault), fix: withTests(closing), release: withTests(release) },
      files: files.map(({ path, bytes }) => ({ path, sha256: sha256(bytes) })),
    }
  })
}
