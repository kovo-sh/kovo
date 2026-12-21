/**
 * Proof harness (P1 candidate 19): `resolveCommitBaseRef` in `scripts/check-contract-change.ts` routes every
 * read through the soft `gateGitProbe`, so an infrastructure fault (git refusing the checkout) or an explicit
 * `--base` that does not resolve must never read as "0 commits ahead" / "only HEAD~1..HEAD".
 *
 * Real-process runs of the actual CLI over a hermetic temp repo:
 *  1. clean twin: a resolvable `--base` with a kernel edit and no trailer FAILS (exit 1) — must keep passing.
 *  2. git refuses every read (PATH shim, "dubious ownership"): the gate must fail closed (exit 3), never PASS.
 *  3. `--base origin/main` unresolvable on a multi-commit branch whose kernel edit is in an earlier commit:
 *     the gate must not PASS by silently checking only HEAD~1..HEAD.
 */
import assert from 'node:assert/strict'
import { execFileSync, spawnSync } from 'node:child_process'
import { chmodSync, mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join, resolve } from 'node:path'
import { after, test } from 'node:test'
import { fileURLToPath } from 'node:url'

const REPO_ROOT = resolve(fileURLToPath(new URL('..', import.meta.url)))
const CHECK_CONTRACT_TS = join(REPO_ROOT, 'scripts/check-contract-change.ts')
const HERMETIC_GIT_ENV: NodeJS.ProcessEnv = {
  ...process.env,
  GIT_CONFIG_GLOBAL: '/dev/null',
  GIT_CONFIG_NOSYSTEM: '1',
  GIT_AUTHOR_NAME: 'Proof Tester',
  GIT_AUTHOR_EMAIL: 'proof@example.invalid',
  GIT_COMMITTER_NAME: 'Proof Tester',
  GIT_COMMITTER_EMAIL: 'proof@example.invalid',
  KOVO_CONTRACT_BASE: '',
}
const BOUND = { timeout: 20_000, killSignal: 'SIGKILL' } as const

const scratch = mkdtempSync(join(tmpdir(), 'kovo-cc-base-'))
after(() => rmSync(scratch, { recursive: true, force: true }))

function git(repo: string, args: string[]): string {
  return execFileSync('git', args, { cwd: repo, env: HERMETIC_GIT_ENV, encoding: 'utf8', ...BOUND })
}

function commit(repo: string, rel: string, body: string, msg: string): void {
  mkdirSync(join(repo, rel, '..'), { recursive: true })
  writeFileSync(join(repo, rel), body)
  git(repo, ['add', '-A'])
  git(repo, ['commit', '-q', '-m', msg])
}

/** main: manifest + kernel file; branch `feature`: kernel edit (no trailer), then an unrelated commit. */
function makeRepo(name: string): string {
  const repo = join(scratch, name)
  mkdirSync(repo, { recursive: true })
  git(repo, ['init', '-q', '-b', 'main'])
  const manifest = {
    version: 1,
    generator: 'scripts/gen-kernel-manifest.ts',
    files: ['src/kernel-a.ts'],
  }
  mkdirSync(join(repo, 'scripts'), { recursive: true })
  writeFileSync(
    join(repo, 'scripts/kernel-manifest.json'),
    `${JSON.stringify(manifest, null, 2)}\n`,
  )
  commit(repo, 'src/kernel-a.ts', 'export const a = 1\n', 'base')
  git(repo, ['checkout', '-q', '-b', 'feature'])
  commit(
    repo,
    'src/kernel-a.ts',
    'export const a = 2\n',
    'edit confirmation kernel without trailer',
  )
  commit(repo, 'docs/notes.md', 'unrelated\n', 'unrelated follow-up')
  return repo
}

function runCli(repo: string, base: string, env: NodeJS.ProcessEnv = HERMETIC_GIT_ENV) {
  return spawnSync(process.execPath, [CHECK_CONTRACT_TS, '--root', repo, '--base', base], {
    encoding: 'utf8',
    env,
    ...BOUND,
  })
}

test('clean twin: resolvable --base with an unauthorized kernel edit fails the parity gate', () => {
  const repo = makeRepo('twin')
  const res = runCli(repo, 'main')
  assert.equal(res.status, 1, `stdout=${res.stdout} stderr=${res.stderr}`)
  assert.match(res.stderr, /FAIL/)
})

test('git refusing every read (dubious ownership) fails closed instead of PASS 0 commits ahead', () => {
  const repo = makeRepo('refused')
  const shimDir = join(scratch, 'shim-bin')
  mkdirSync(shimDir, { recursive: true })
  const shim = join(shimDir, 'git')
  writeFileSync(
    shim,
    `#!/bin/sh\necho "fatal: detected dubious ownership in repository at '$PWD'" >&2\nexit 128\n`,
  )
  chmodSync(shim, 0o755)
  const env = { ...HERMETIC_GIT_ENV, PATH: `${shimDir}:${process.env.PATH ?? ''}` }
  const res = runCli(repo, 'main', env)
  assert.notEqual(
    res.status,
    0,
    `gate passed on an infra fault: stdout=${res.stdout} stderr=${res.stderr}`,
  )
  assert.equal(
    res.status,
    3,
    `expected GATE_GIT_READ_FAILED_EXIT: stdout=${res.stdout} stderr=${res.stderr}`,
  )
})

test('unresolvable explicit --base does not silently narrow the range to HEAD~1..HEAD', () => {
  const repo = makeRepo('unfetched')
  const res = runCli(repo, 'origin/main')
  assert.notEqual(
    res.status,
    0,
    `kernel edit in an earlier commit went unchecked: stdout=${res.stdout} stderr=${res.stderr}`,
  )
})
