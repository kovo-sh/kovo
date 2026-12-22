/**
 * QA shift-left n14: a `git merge-tree` that ends with no exit status of its own (SIGKILL / OOM, the caller's
 * timeout, ENOBUFS, a spawn failure) is no verdict, never a merge conflict with an empty file list. Only git's own
 * exit 1 is a conflict. Real process: the real pre-enqueue check (default git runner) on a temp repo, with a PATH
 * shim `git` that SIGKILLs itself on `merge-tree` and delegates every other call to the real git.
 *
 * Commit-trailer guard step (pre-enqueue-trailer-guards.mts) of the same check: its guards mirror worker-gate.sh
 * exactly (every guard names a shipped script and a label the gate registers, so a retired guard never fails every
 * enqueue closed on a missing file), and each runs base-pinned: a branch's rewritten guard never grades the branch.
 * Under a symlinked KOVO_TMPDIR the pinned guard's isMain still fires (the grader resolves its temp dir), and a guard
 * exit 0 without its PASS report line is no verdict, never a pass (real git + the real pinned-grader program).
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import {
  chmodSync,
  existsSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  rmSync,
  symlinkSync,
  writeFileSync,
} from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test, type TestContext } from 'node:test'
import { fileURLToPath } from 'node:url'
import { runPreEnqueueCheck } from '../scripts/lib/pre-enqueue-check.mts'
import { mergedCommit } from '../scripts/lib/pre-enqueue-merged-commit.mts'
import {
  COMMIT_TRAILER_GUARDS,
  runCommitTrailerGuards,
  trailerGuardPhase,
} from '../scripts/lib/pre-enqueue-trailer-guards.mts'

const REAL_GIT = spawnSync('sh', ['-c', 'command -v git'], { encoding: 'utf8' }).stdout.trim()

function fixture(t: TestContext, contentOnBranch: string) {
  const dir = mkdtempSync(join(tmpdir(), 'pre-enqueue-merge-tree-'))
  const repo = join(dir, 'repo')
  mkdirSync(repo, { recursive: true })
  const savedPath = process.env.PATH
  t.after(() => {
    process.env.PATH = savedPath
    rmSync(dir, { recursive: true, force: true })
  })
  const git = (...args: string[]) => {
    const r = spawnSync(REAL_GIT, args, { cwd: repo, encoding: 'utf8' })
    assert.equal(r.status, 0, `git ${args.join(' ')}: ${r.stderr}`)
    return r.stdout.trim()
  }
  const commit = (file: string, body: string) => {
    writeFileSync(join(repo, file), body)
    git('add', '-A')
    git('-c', 'user.name=t', '-c', 'user.email=t@t', 'commit', '-qm', file)
  }
  git('init', '-q', '-b', 'main')
  commit('a.txt', 'base\n')
  git('checkout', '-qb', 'feature')
  commit('a.txt', contentOnBranch)
  git('checkout', '-q', 'main')
  commit('a.txt', 'main moved\n')
  const sha = (ref: string) => git('rev-parse', ref)
  /** PATH shim: `git merge-tree` is SIGKILLed (no exit status), every other git call runs the real binary. */
  const killMergeTree = () => {
    const bin = join(dir, 'bin')
    mkdirSync(bin, { recursive: true })
    const shim = [
      '#!/bin/sh',
      'for a in "$@"; do [ "$a" = merge-tree ] && kill -9 $$; done',
      `exec ${REAL_GIT} "$@"`,
    ].join('\n')
    writeFileSync(join(bin, 'git'), `${shim}\n`)
    chmodSync(join(bin, 'git'), 0o755)
    process.env.PATH = `${bin}:${savedPath ?? ''}`
  }
  return { repo, sha, killMergeTree }
}

test('a killed merge-tree defers the pre-enqueue check, never a zero-file conflict', t => {
  const f = fixture(t, 'feature\n')
  f.killMergeTree()
  const r = runPreEnqueueCheck({ repoRoot: f.repo, branch: 'feature', sha: '', skip: false })
  assert.equal(r.ok, true, JSON.stringify(r))
  assert.ok(
    'skipped' in r && /^infra-inconclusive:crash /.test(String(r.skipped)),
    JSON.stringify(r),
  )
})

test("a real conflict (git's own exit 1) still names its files", t => {
  const f = fixture(t, 'feature\n')
  const git = (cwd: string, args: string[]) => {
    const r = spawnSync(REAL_GIT, ['-C', cwd, ...args], { encoding: 'utf8' })
    return { code: r.status ?? 137, stdout: r.stdout.trim(), stderr: r.stderr }
  }
  const merged = mergedCommit(git, f.repo, f.sha('main'), f.sha('feature'))
  assert.deepEqual(merged, { conflict: ['a.txt'] })
})

test('every no-status shell code (kill, timeout, spawn fault) and any other git exit is inconclusive', () => {
  for (const [code, fault] of [
    [137, 'crash'],
    [124, 'timeout'],
    [127, 'spawn'],
    [128, 'no_verdict'],
  ] as const) {
    const git = (_cwd: string, args: string[]) =>
      args[0] === 'merge-base' ? { code: 1, stdout: '' } : { code, stdout: '', stderr: 'boom' }
    const merged = mergedCommit(git, '/repo', 'a'.repeat(40), 'b'.repeat(40))
    assert.ok('inconclusive' in merged, `${code}: ${JSON.stringify(merged)}`)
    assert.equal(merged.inconclusive.fault, fault)
    assert.match(merged.inconclusive.detail, /git merge-tree .*: boom$/)
  }
})

test('a killed merge-base --is-ancestor is inconclusive, never "not an ancestor"', () => {
  const git = () => ({ code: 137, stdout: '' })
  const merged = mergedCommit(git, '/repo', 'a'.repeat(40), 'b'.repeat(40))
  assert.ok(
    'inconclusive' in merged && merged.inconclusive.fault === 'crash',
    JSON.stringify(merged),
  )
})

const ROOT = fileURLToPath(new URL('..', import.meta.url))
const workerGate = readFileSync(join(ROOT, 'scripts', 'worker-gate.sh'), 'utf8')

test('every pre-enqueue trailer guard script ships and the gate registers it under the same label', () => {
  assert.ok(COMMIT_TRAILER_GUARDS.length > 0)
  const missing = COMMIT_TRAILER_GUARDS.filter(g => !existsSync(join(ROOT, g.script)))
  assert.ok(
    !missing.length,
    `retired guard(s) still listed: ${missing.map(g => g.script).join(', ')}`,
  )
  for (const g of COMMIT_TRAILER_GUARDS) {
    assert.ok(
      workerGate.includes(`static_check "${g.label}" node ${g.script}`),
      `worker-gate.sh must run ${g.script}`,
    )
    assert.equal(trailerGuardPhase(g.reason), `static: ${g.label}`)
  }
})

test('a retired trailer guard (fix provenance) is not resurrected in pre-enqueue or the gate', () => {
  const scripts: readonly string[] = COMMIT_TRAILER_GUARDS.map(g => g.script)
  assert.ok(!scripts.includes('scripts/check-fix-provenance.ts'))
  assert.doesNotMatch(workerGate, /check-fix-provenance/)
})

/** Real git on a throwaway repo (`{ code, stdout }`, stdout trimmed: the pre-enqueue-check git port). */
const realGit = (cwd: string, args: string[]) => {
  const r = spawnSync('git', ['-c', 'user.email=t@example.invalid', '-c', 'user.name=t', ...args], {
    cwd,
    encoding: 'utf8',
  })
  return { code: r.status ?? 1, stdout: (r.stdout ?? '').trim() }
}

test("a branch that rewrites a trailer guard to exit 0 is still graded by main's guard (base-pinned)", () => {
  const root = mkdtempSync(join(tmpdir(), 'kovo-trailer-pinned-'))
  try {
    const repo = join(root, 'repo')
    mkdirSync(join(repo, 'scripts'), { recursive: true })
    const guard = COMMIT_TRAILER_GUARDS[0]!.script
    const write = (body: string) => writeFileSync(join(repo, guard), body)
    assert.equal(realGit(root, ['init', '--quiet', '-b', 'main', repo]).code, 0)
    write("console.log('  FAIL  abc123 missing Contract-Change trailer')\nprocess.exitCode = 1\n")
    assert.equal(realGit(repo, ['add', '-A']).code, 0)
    assert.equal(realGit(repo, ['commit', '--quiet', '-m', 'main guard']).code, 0)
    const main = realGit(repo, ['rev-parse', 'HEAD']).stdout
    write('process.exitCode = 0\n')
    assert.equal(realGit(repo, ['commit', '--quiet', '-am', 'branch rewrites the guard']).code, 0)
    const merged = realGit(repo, ['rev-parse', 'HEAD']).stdout
    const env = { ...process.env, KOVO_TMPDIR: join(root, 'tmp') }
    mkdirSync(env.KOVO_TMPDIR, { recursive: true })
    const r = runCommitTrailerGuards({ repoRoot: repo, main, merged }, { git: realGit, env })
    assert.ok(r.kind === 'conclusive' && r.value !== null, JSON.stringify(r))
    assert.equal(r.value.reason, COMMIT_TRAILER_GUARDS[0]!.reason)
    assert.match(r.value.firstError, /missing Contract-Change trailer/)
  } finally {
    rmSync(root, { recursive: true, force: true })
  }
})

/** The guards' pre-fix isMain idiom (unresolved argv[1]) gating a main() that prints `body`. */
const isMainGuard = (body: string) =>
  [
    "import { resolve } from 'node:path'",
    "import { pathToFileURL } from 'node:url'",
    `function main() { ${body} }`,
    'const isMain = process.argv[1] ? import.meta.url === pathToFileURL(resolve(process.argv[1])).href : false',
    'if (isMain) process.exit(main())',
    '',
  ].join('\n')

/** Commit `guards` (script -> body) on main in a throwaway repo; run the trailer step under a symlinked tmp dir. */
function runWithSymlinkedTmp(guards: Record<string, string>) {
  const root = mkdtempSync(join(tmpdir(), 'kovo-trailer-symlink-'))
  try {
    const repo = join(root, 'repo')
    mkdirSync(join(repo, 'scripts'), { recursive: true })
    assert.equal(realGit(root, ['init', '--quiet', '-b', 'main', repo]).code, 0)
    writeFileSync(join(repo, 'package.json'), '{"type":"module"}\n')
    for (const [script, body] of Object.entries(guards)) writeFileSync(join(repo, script), body)
    assert.equal(realGit(repo, ['add', '-A']).code, 0)
    assert.equal(realGit(repo, ['commit', '--quiet', '-m', 'main guards']).code, 0)
    const main = realGit(repo, ['rev-parse', 'HEAD']).stdout
    const realTmp = join(root, 'real-tmp')
    mkdirSync(realTmp)
    const linkTmp = join(root, 'link-tmp')
    symlinkSync(realTmp, linkTmp)
    const env = { ...process.env, KOVO_TMPDIR: linkTmp }
    return runCommitTrailerGuards({ repoRoot: repo, main, merged: main }, { git: realGit, env })
  } finally {
    rmSync(root, { recursive: true, force: true })
  }
}

const [contract, flip] = COMMIT_TRAILER_GUARDS

test("under a symlinked KOVO_TMPDIR the pinned guard's main() runs: its violation exit fails the branch", () => {
  const r = runWithSymlinkedTmp({
    [contract.script]: isMainGuard(
      "console.error('contract-change [main..HEAD]: FAIL (missing parity case)'); return 1",
    ),
  })
  assert.ok(r.kind === 'conclusive' && r.value !== null, JSON.stringify(r))
  assert.equal(r.value.reason, contract.reason)
  assert.match(r.value.firstError, /FAIL \(missing parity case\)/)
})

test("under a symlinked KOVO_TMPDIR a guard's printed PASS report grades as pass", () => {
  const r = runWithSymlinkedTmp({
    [contract.script]: isMainGuard(
      "console.log('contract-change [main..HEAD]: PASS (no confirmation-kernel files changed; 1ms)'); return 0",
    ),
    [flip.script]: isMainGuard(
      "console.log('check-verdict-flip [main..HEAD]: PASS (no existing parity corpus pins touched)'); return 0",
    ),
  })
  assert.deepEqual(r, { kind: 'conclusive', value: null })
})

test('a guard exit 0 that never printed its PASS report is no verdict, never a pass', () => {
  const r = runWithSymlinkedTmp({ [flip.script]: 'process.exitCode = 0\n' })
  assert.equal(r.kind, 'inconclusive', JSON.stringify(r))
  assert.match(JSON.stringify(r), /without its PASS report line/)
})
