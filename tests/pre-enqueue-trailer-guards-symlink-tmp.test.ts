// A base-pinned trailer guard under a symlinked KOVO_TMPDIR: Node realpaths the entry's import.meta.url, so a guard
// whose isMain compares it to an unresolved argv[1] used to skip main() and exit 0, which graded as pass. The pinned
// grader now resolves its temp dir (main() runs and its verdict counts), and a guard exit 0 without its PASS report
// line is no verdict, never a pass (real git + the real pinned-grader bash program on a throwaway repo, <2s).
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { mkdirSync, mkdtempSync, rmSync, symlinkSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test } from 'node:test'
import {
  COMMIT_TRAILER_GUARDS,
  runCommitTrailerGuards,
} from '../scripts/lib/pre-enqueue-trailer-guards.mts'

const realGit = (cwd: string, args: string[]) => {
  const r = spawnSync('git', ['-c', 'user.email=t@example.invalid', '-c', 'user.name=t', ...args], {
    cwd,
    encoding: 'utf8',
  })
  return { code: r.status ?? 1, stdout: (r.stdout ?? '').trim() }
}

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
