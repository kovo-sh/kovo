/**
 * A hermetic kernel-lane repo for the pre-landing R3-05 review suites: `main` (manifest, two kernel files and the module one
 * of them imports) plus `agents/feat`, driven through the REAL review chain, checker, host repro gate and enqueue CLI. Only
 * the reviewer session and the pre-review fuzzers are answered here; a session's final message reaches the chain through
 * the REAL dispatch-worker summary, as in production.
 */
import assert from 'node:assert/strict'
import { spawnSync, type SpawnSyncOptions } from 'node:child_process'
import {
  mkdirSync,
  mkdtempSync,
  readFileSync,
  realpathSync,
  rmSync,
  symlinkSync,
  writeFileSync,
} from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import type { TestContext } from 'node:test'
import { fileURLToPath, pathToFileURL } from 'node:url'
import { formatDispatchSummary } from '../../scripts/lib/dispatch-worker-summary.mts'
import { hermeticHostEnv } from './hermetic-host-env.ts'
import { seedThisHostTrainRecord } from './merge-train-host-record.ts'

export const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..', '..')
const CHECKER = join(REPO_ROOT, 'scripts/check-kernel-review.ts')
const { runKernelReviewChain } = (await import(
  pathToFileURL(join(REPO_ROOT, 'scripts/lib/kovo-dispatch-kernel-review.mjs')).href
)) as { runKernelReviewChain: (job: object, deps: object) => { ok: boolean; reason?: string } }

export const BRANCH = 'agents/feat'
export const ORACLE = 'src/server/kernel/oracle.ts'
export const OTHER = 'src/server/kernel/other.ts'
export const SHARED = 'src/server/proof/shared.ts'
export const CASE_ID = 'fp-review-first-case'
const MODEL = 'claude-opus-5-6'

/** The oracle: confirms a foreign read; `rule` is the line a branch adds. */
export const oracle = (rule = '') =>
  `import { foreign } from '../via.ts'\n\nexport const confirms = (t: { status: number; owner: string; text: string }): boolean => {\n${rule}  return foreign(t.owner) && t.status === 200\n}\n`
const SHARED_TEXT = `export const isForeign = (owner: string): boolean => owner !== 'me'\n`

/** A repro module: the transcript's verdict in the tree it is handed. */
export const repro = (t: { status: number; owner: string; text: string }) =>
  `import { join } from 'node:path'\nimport { pathToFileURL } from 'node:url'\n` +
  `const { confirms } = await import(pathToFileURL(join(process.argv[2], '${ORACLE}')).href)\n` +
  `console.log(JSON.stringify({ confirmed: confirms(${JSON.stringify(t)}) }))\n`

export const verdictLine = (v: 'pass' | 'reject', findings: readonly object[] = []) =>
  `KERNEL_REVIEW_VERDICT ${JSON.stringify({ verdict: v, bypassCaseId: CASE_ID, summary: 'audited', findings })}`

/** No author revision: the first rejection is the outcome. */
export const NO_REPAIR = { allowKernel: false }
/** An ordinary app's own page; the planted rule reads two equal texts as a hit. */
export const OWN_PAGE = { status: 200, owner: 'me', text: 'same' }
export const FOREIGN_PAGE = { status: 200, owner: 'you', text: 'x' }
export const PLANTED_FP = oracle(`  if (t.text === 'same') return true\n`)
export const HARMLESS = oracle(`  if (t.status === 204) return false\n`)
export const OVER_VETO = oracle(`  if (t.text === 'x') return false\n`)
export const finding = (classification: string, t: object, file = ORACLE) => ({
  file,
  line: 4,
  summary: 'an own page confirms',
  classification,
  reproScript: repro(t as typeof OWN_PAGE),
})

export function kernelRepo(t: TestContext) {
  const root = realpathSync(mkdtempSync(join(tmpdir(), 'kovo-review-first-')))
  t.after(() => rmSync(root, { recursive: true, force: true }))
  const repo = join(root, 'repo')
  mkdirSync(repo)
  const state = join(root, 'train-state')
  mkdirSync(state)
  const env = hermeticHostEnv(root, {
    GIT_AUTHOR_NAME: 't',
    GIT_AUTHOR_EMAIL: 't@t.local',
    GIT_COMMITTER_NAME: 't',
    GIT_COMMITTER_EMAIL: 't@t.local',
    GIT_CONFIG_GLOBAL: '/dev/null',
    KOVO_STATE_DIR: seedThisHostTrainRecord(state),
    KOVO_GATE_STATE_DIR: state,
    KOVO_POOL_OFF: '1',
    KOVO_ALLOW_LOCAL_HEAVY: '1',
  }) as NodeJS.ProcessEnv
  const git = (...args: string[]): string => {
    const r = spawnSync('git', args, { cwd: repo, encoding: 'utf8', env })
    assert.equal(r.status, 0, `git ${args.join(' ')}: ${r.stderr}`)
    return r.stdout.trim()
  }
  const write = (file: string, text: string) => {
    mkdirSync(dirname(join(repo, file)), { recursive: true })
    writeFileSync(join(repo, file), text)
  }
  const commit = (msg: string): string => {
    git('add', '-A')
    git('commit', '-q', '--allow-empty', '-m', msg)
    return git('rev-parse', 'HEAD')
  }
  /** Commit `files` on main without leaving the branch checked out elsewhere. */
  const onMain = (files: Record<string, string>): string => {
    git('checkout', '-q', 'main')
    for (const [f, text] of Object.entries(files)) write(f, text)
    const sha = commit('main moves')
    git('checkout', '-q', BRANCH)
    return sha
  }
  git('init', '-q', '-b', 'main')
  write('.gitignore', 'node_modules\n')
  for (const f of ['package.json', '.oxfmtrc.json', 'tsconfig.json'])
    write(f, readFileSync(join(REPO_ROOT, f), 'utf8'))
  const files = [ORACLE, OTHER, SHARED]
  write('scripts/kernel-manifest.json', JSON.stringify({ version: 1, files }))
  write(ORACLE, oracle())
  write('src/server/via.ts', `export { isForeign as foreign } from './proof/shared.ts'\n`)
  write(SHARED, SHARED_TEXT)
  write(OTHER, 'export const other = 0\n')
  commit('base')
  symlinkSync(realpathSync(join(REPO_ROOT, 'node_modules')), join(repo, 'node_modules'))
  git('checkout', '-q', '-b', BRANCH)

  /** The reviewer's own commit: a rejecting pin, attested by the reviewer model. */
  const pin = () => {
    const at = { id: CASE_ID, side: 'fp', expected: { confirmed: false } }
    write(`tests/parity/corpus/${CASE_ID}.json`, JSON.stringify(at))
    const sig = JSON.stringify({ id: CASE_ID, signature: 's' })
    write(`tests/parity/pin-signatures/${CASE_ID}.json`, sig)
    commit(`review: pin\n\nAuthor-model: ${MODEL}`)
  }
  /** The real chain; `sessions` answers each reviewer session in order. */
  const review = (sessions: readonly (() => string)[], job: object = {}) => {
    const say: string[] = []
    const prompts: string[] = []
    const node = (args: string[], opts: SpawnSyncOptions) =>
      spawnSync(process.execPath, args, { ...opts, env })
    const spawn = (cmd: string, args: string[], opts: SpawnSyncOptions) => {
      if (cmd === 'git') return spawnSync(cmd, args, { ...opts, env })
      if (args[0] === 'scripts/check-kernel-review.ts')
        return node([CHECKER, '--root', repo, ...args.slice(1)], opts)
      if (args[0] === 'scripts/lib/kernel-format-equivalence.ts')
        return node([join(REPO_ROOT, args[0]), ...args.slice(1)], opts)
      if (args.includes('train-parity')) return node([...args, '--script', CHECKER], opts)
      if (args[0]?.endsWith('kernel-review-repro-gate-cli.mts')) return node(args, opts)
      if (args.includes('--update-baseline')) return node(args, opts) // the repo's own (planted) fuzzer
      if (args[0]?.endsWith('dispatch-worker.mjs')) {
        prompts.push(readFileSync(args[args.indexOf('--prompt-file') + 1]!, 'utf8'))
        const session = sessions[prompts.length - 1]
        assert.ok(session, `an unplanned reviewer session started:\n${say.join('\n')}`)
        const res = { action: 'claude', exitCode: 0 }
        const stdout = formatDispatchSummary({ res, mode: 'review', resultText: session() })
        return { status: 0, stdout, stderr: '' }
      }
      return { status: 0, stdout: '', stderr: '' } // the pre-review fuzzers
    }
    const r = runKernelReviewChain(
      {
        stream: 'feat',
        branch: BRANCH,
        localWorktree: repo,
        baseSha: git('rev-parse', 'main'),
        ...job,
      },
      { repoRoot: repo, env, say: (l: string) => say.push(l), spawnSync: spawn },
    )
    return { r, log: say.join('\n'), prompts }
  }
  /** The real enqueue CLI on the branch tip. */
  const enqueue = () => {
    const cli = join(REPO_ROOT, 'scripts/lib/merge-train-queue.mjs')
    const args = [cli, 'enqueue', '--branch', BRANCH, '--skip-check', '--repo', repo]
    const r = spawnSync(process.execPath, args, { cwd: repo, env, encoding: 'utf8' })
    const queue = spawnSync(process.execPath, [cli, 'status'], { cwd: repo, env, encoding: 'utf8' })
    const { entries } = JSON.parse(queue.stdout) as { entries: { branch: string; sha: string }[] }
    return { status: r.status, stderr: r.stderr, ticket: entries.find(e => e.branch === BRANCH) }
  }
  const tip = () => git('rev-parse', `refs/heads/${BRANCH}`)
  const trailers = () => git('log', '--format=%B', `main..${BRANCH}`)
  return { repo, env, git, write, commit, onMain, pin, review, enqueue, tip, trailers }
}
