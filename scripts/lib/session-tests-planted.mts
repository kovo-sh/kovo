/**
 * One planted fault of a list (session-tests-fault-list.mts), run by a generated test file `tests/fault-list-<n>-<m>.test.ts`
 * on a tests-only machine or in the session: take a copy of the tree, apply the patch, run the test file, restore the copy.
 *
 * The generated file always passes. What the test file did is the name of a skipped case beside it (`packOutcome`): a red
 * file would end the machine's stream (fast-test-file-stream.mts), and a caught fault is no failure of the run. A file that
 * passed with every case has no such case, so the machine's receipt proves it by the ordinary rule (`openFiles`).
 *
 * Copies: `fault-copies/` in the run dir that holds the sandbox of every file of one runner (test-run-dir.mts), so they go
 * with the run. A copy is taken by one file at a time and given back only once it is restored; one whose user was killed is
 * never used again.
 */
import { spawnSync } from 'node:child_process'
import { existsSync, mkdirSync, readFileSync, rmdirSync, symlinkSync, writeFileSync } from 'node:fs'
import { join, resolve } from 'node:path'
import { test } from 'node:test'
import {
  buildHermeticNodeTestArgs,
  buildHermeticTestEnv,
  parseTapOutput,
  prepareHermeticTestDir,
  testSandboxRoot,
} from '../runtime-profile.ts'
import { removeTestSandboxDir } from './fast-test-sandbox-cleanup.mts'
import { spawnTestChild } from './fast-test-spawn.mts'
import { type Outcome, outcomeOfTap, packOutcome } from './session-tests-fault.mts'

/** The generated test files. */
export const PLANTED_PREFIX = 'tests/fault-list-'
const DEPS = ['node_modules', 'worker/node_modules']

function git(cwd: string, args: readonly string[], input = ''): string {
  const r = spawnSync('git', ['-C', cwd, ...args], { encoding: 'utf8', input })
  if (r.status === 0) return r.stdout.trim()
  throw new Error(`git ${args[0]}: ${(r.stderr || String(r.error)).trim().split('\n')[0]}`)
}

/** A checkout of `sha` at `to`, with the objects, branches and installed packages of the checkout `from`. */
export function copyTree(from: string, to: string, sha: string): void {
  git(from, ['clone', '--quiet', '--shared', '--no-tags', '--no-checkout', '--', from, to])
  git(to, ['update-ref', '--no-deref', 'HEAD', sha])
  git(to, ['fetch', '--quiet', '--no-write-fetch-head', '--', from, '+refs/*:refs/*'])
  git(to, ['reset', '--quiet', '--hard', sha])
  writeFileSync(join(to, '.git/info/exclude'), DEPS.map(d => `/${d}\n`).join(''))
  for (const dir of DEPS)
    if (existsSync(join(from, dir)) && !existsSync(join(to, dir)))
      symlinkSync(join(from, dir), join(to, dir))
}

/** A fresh copy of the tree around us, without the generated files: a test may list tests/. Returns its commit. */
function makeCopy(from: string, to: string): string {
  copyTree(from, to, git(from, ['rev-parse', 'HEAD']))
  git(to, ['rm', '--quiet', '--ignore-unmatch', '--', `${PLANTED_PREFIX}*`])
  const who = [
    '-c',
    'user.name=kovo-session-tests',
    '-c',
    'user.email=kovo-session-tests@localhost',
  ]
  git(to, [...who, 'commit', '--quiet', '--amend', '--allow-empty', '--no-verify', '--no-edit'])
  return git(to, ['rev-parse', 'HEAD'])
}

/** Run `use` in a copy that nobody else has, and restore it. */
async function inCopy<T>(use: (copy: string) => Promise<T>): Promise<T> {
  // TMPDIR is `<run dir>/<sandbox>/t` (`buildHermeticTestEnv`; the session sets the same shape).
  const dir = resolve(process.env.TMPDIR ?? '', '../../fault-copies')
  mkdirSync(dir, { recursive: true })
  let n = 0
  const take = () => {
    try {
      mkdirSync(join(dir, `${n}.taken`))
      return true
    } catch (err) {
      if ((err as NodeJS.ErrnoException).code === 'EEXIST') return false
      throw err
    }
  }
  while (!take()) n++
  const copy = join(dir, String(n))
  if (!existsSync(copy)) writeFileSync(`${copy}.sha`, makeCopy(process.cwd(), copy))
  const sha = readFileSync(`${copy}.sha`, 'utf8')
  const result = await use(copy)
  git(copy, ['checkout', '--quiet', '--force', '--detach', sha])
  git(copy, ['clean', '-ffdxq', ...DEPS.flatMap(d => ['-e', `/${d}`])])
  rmdirSync(join(dir, `${n}.taken`))
  return result
}

/** Set by a session for the files it runs itself (session-tests-fault-list.mts): no runner stops them. */
export const NO_RUNNER_ENV = 'KOVO_FAULT_LIST_NO_RUNNER'
/**
 * A machine's runner stops a file after 55 s (run-fast-tests.sh FILE_STUCK_MS), the copy and the patch included. We stop
 * first, as a stopped file is a red one. Where no runner watches, the test file has the whole time for itself.
 */
const FILE_LIMIT_MS = 50_000 // kovo-cap: physical:FAST_TEST_FILE_STUCK_LIMIT
/** Its outer wall stop (FILE_WALL_MS) and its limit for the output of a file. */
const FILE_WALL_MS = 600_000 // kovo-cap: physical:FAST_TEST_FILE_WALL_LIMIT
const FILE_OUTPUT_BYTES = 8 * 1024 * 1024

/** Run `file` in `copy` as the fast-test runner would: one process with a sandbox of its own. */
async function runIn(copy: string, file: string): Promise<Outcome> {
  const sandbox = prepareHermeticTestDir(testSandboxRoot(join(copy, file)))
  const clean = process.cwd()
  try {
    const tap = join(sandbox, 'r.tap')
    const args = buildHermeticNodeTestArgs(file, [
      ...['--test-force-exit', `--test-reporter-destination=${tap}`],
    ])
    process.chdir(copy) // the child starts where we are
    const spentMs = process.env[NO_RUNNER_ENV] ? 0 : performance.now()
    const { err, stuck } = await spawnTestChild(process.execPath, args, {
      env: buildHermeticTestEnv(sandbox, {
        extraEnv: { KOVO_FAST_TEST_JOBS: process.env.KOVO_FAST_TEST_JOBS },
      }),
      timeoutMs: FILE_WALL_MS,
      maxOutputBytes: FILE_OUTPUT_BYTES,
      stuckMs: Math.max(1, Math.floor((FILE_LIMIT_MS - spentMs) / 1000)) * 1000,
    })
    if (err?.killed)
      return { kind: 'open', text: `still running at the ${stuck?.text ?? 'wall cap'}` }
    const text = existsSync(tap) ? readFileSync(tap, 'utf8') : ''
    const ran = outcomeOfTap(file, { ok: err === null, output: text, signal: err?.signal ?? null })
    if (ran.kind !== 'passed') return ran
    const { cases } = parseTapOutput(text)
    const count = (status: string) => cases.filter(c => c.status === status).length
    const skipped = count('skipped')
    if (count('pass') > 0 && skipped === 0) return ran
    return { kind: 'skipped', text: `${skipped} of ${cases.length} cases skipped` }
  } finally {
    process.chdir(clean)
    removeTestSandboxDir(sandbox)
  }
}

/** The whole body of a generated test file. */
export async function runPlanted(file: string, patch: string): Promise<void> {
  const ran = await inCopy(async (copy): Promise<Outcome> => {
    try {
      git(copy, ['apply', '--whitespace=nowarn', '-'], patch)
    } catch (err) {
      return { kind: 'open', text: `the patch does not apply: ${(err as Error).message}` }
    }
    if (!existsSync(join(copy, file))) return { kind: 'open', text: 'the tree has no such file' }
    return runIn(copy, file)
  }).catch((err): Outcome => ({ kind: 'open', text: `no copy of the tree: ${String(err)}` }))
  test('ran', () => {})
  if (ran.kind !== 'passed') test(packOutcome(ran), { skip: true }, () => {})
}
