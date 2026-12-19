/**
 * Guard path-literal drift: every static repo-relative file path a governance guard names must exist on
 * disk. A stale literal (e.g. a pre-move `src/server/replay-verifier.ts`) silently disables the guard
 * for the file it was meant to protect, so this suite pins the literals and runs each guard end to end.
 */
import assert from 'node:assert/strict'
import { execFileSync, spawnSync } from 'node:child_process'
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import { test } from 'node:test'
import ts from 'typescript-v6'
import { runExhaustiveCheck } from '../scripts/check-exhaustive.ts'

const REPO_ROOT = join(import.meta.dirname, '..')
// check-fix-provenance.ts carries no hardcoded kernel list: it reads the manifest via loadKernelManifestStrict.
const GUARD_SCRIPTS = ['scripts/check-kernel-review.ts', 'scripts/check-exhaustive.ts']
const REPO_FILE_LITERAL_RE =
  /^(?:src|scripts|tests|worker|plans)\/[\w.@/-]+\.(?:ts|tsx|mjs|cjs|js|json|md|sh)$/
const CANONICAL_REPLAY_VERIFIER = 'src/server/verify/replay/replay-verifier.ts'

function repoPathLiterals(scriptRel: string): string[] {
  const text = readFileSync(join(REPO_ROOT, scriptRel), 'utf8')
  const sf = ts.createSourceFile(scriptRel, text, ts.ScriptTarget.Latest, true)
  const found = new Set<string>()
  const visit = (node: ts.Node): void => {
    if (
      (ts.isStringLiteral(node) || ts.isNoSubstitutionTemplateLiteral(node)) &&
      REPO_FILE_LITERAL_RE.test(node.text)
    ) {
      found.add(node.text)
    }
    ts.forEachChild(node, visit)
  }
  visit(sf)
  return [...found].sort()
}

function runScript(scriptRel: string, args: string[]) {
  return spawnSync(process.execPath, [join(REPO_ROOT, scriptRel), ...args], {
    cwd: REPO_ROOT,
    encoding: 'utf8',
  })
}

function git(cwd: string, args: string[]): void {
  execFileSync(
    'git',
    ['-c', 'user.name=guard-test', '-c', 'user.email=guard-test@example.invalid', ...args],
    {
      cwd,
      stdio: 'ignore',
    },
  )
}

function commitFile(repo: string, rel: string, body: string, message: string): void {
  mkdirSync(dirname(join(repo, rel)), { recursive: true })
  writeFileSync(join(repo, rel), body)
  git(repo, ['add', '-A'])
  git(repo, ['commit', '-q', '--no-verify', '-m', message])
}

function tempRepo(t: { after: (fn: () => void) => void }): string {
  const repo = mkdtempSync(join(tmpdir(), 'kovo-guard-paths-'))
  t.after(() => rmSync(repo, { recursive: true, force: true }))
  git(repo, ['init', '-q', '-b', 'main'])
  commitFile(repo, 'docs/guard-paths.md', '# notes\n', 'chore: seed docs')
  return repo
}

test('every static repo file path literal in the kernel-review and exhaustive guards exists', () => {
  for (const script of GUARD_SCRIPTS) {
    const literals = repoPathLiterals(script)
    assert.ok(literals.length > 0, `${script}: expected static repo path literals`)
    const missing = literals.filter(p => !existsSync(join(REPO_ROOT, p)))
    assert.deepEqual(
      missing,
      [],
      `${script} references paths that do not exist (stale guard drift)`,
    )
    assert.ok(
      literals.includes(CANONICAL_REPLAY_VERIFIER),
      `${script} must name the canonical replay verifier`,
    )
  }
})

test('every tests/**/*.test.ts literal in docs/reverify-v5.sh exists (a deleted suite fails --full)', () => {
  const text = readFileSync(join(REPO_ROOT, 'docs/reverify-v5.sh'), 'utf8')
  const literals = [...new Set(text.match(/\btests\/[\w./-]+\.test\.ts\b/g) ?? [])].sort()
  assert.ok(literals.length > 0, 'docs/reverify-v5.sh: expected tests/*.test.ts literals')
  const missing = literals.filter(p => !existsSync(join(REPO_ROOT, p)))
  assert.deepEqual(missing, [], 'docs/reverify-v5.sh runs suites that no longer exist')
})

test('check-exhaustive guards every default union from an existing canonical source and fails closed on drift', () => {
  const cli = runScript('scripts/check-exhaustive.ts', ['--json'])
  assert.equal(cli.status, 0, cli.stderr)
  const report = JSON.parse(cli.stdout) as {
    ok: boolean
    guardSourceErrors: unknown[]
    guardedUnions: { name: string }[]
  }
  assert.equal(report.ok, true)
  assert.deepEqual(report.guardSourceErrors, [])
  const names = report.guardedUnions.map(u => u.name)
  for (const name of ['ReplayVerdict', 'RetestVerdict', 'RunStatusCategory'])
    assert.ok(names.includes(name), name)

  const empty = mkdtempSync(join(tmpdir(), 'kovo-guard-paths-empty-'))
  try {
    const drifted = runExhaustiveCheck({ rootDir: empty, scanDirs: [] })
    assert.equal(
      drifted.ok,
      false,
      'missing guard sources must fail closed, not silently drop the guard',
    )
    assert.ok(
      drifted.guardSourceErrors.some(
        e => e.sourceFile === CANONICAL_REPLAY_VERIFIER && e.reason === 'missing_source_file',
      ),
    )
  } finally {
    rmSync(empty, { recursive: true, force: true })
  }
})

test('check-fix-provenance fixture repos inherit the authoritative kernel manifest (no hardcoded fallback set)', t => {
  const repo = tempRepo(t)
  commitFile(repo, 'src/server/helper.ts', 'export const n = 1\n', 'chore: tidy helper')
  const clean = runScript('scripts/check-fix-provenance.ts', ['--root', repo, '--base', 'HEAD~1'])
  assert.equal(clean.status, 0, `${clean.stdout}\n${clean.stderr}`)

  const manifest = JSON.parse(
    readFileSync(join(REPO_ROOT, 'scripts/kernel-manifest.json'), 'utf8'),
  ) as {
    files: string[]
  }
  const kernelFile = manifest.files[0]!
  commitFile(repo, kernelFile, 'export const v = 1\n', 'fix: tweak kernel verdict')
  const kernel = runScript('scripts/check-fix-provenance.ts', [
    '--root',
    repo,
    '--base',
    'HEAD~1',
    '--json',
  ])
  assert.equal(kernel.status, 1, kernel.stdout)
  const report = JSON.parse(kernel.stdout) as {
    kernelSource: string
    kernelFileCount: number
    commits: { kernelFilesTouched: string[] }[]
  }
  assert.equal(report.kernelSource, 'tooling')
  assert.equal(report.kernelFileCount, manifest.files.length)
  assert.deepEqual(report.commits[0]?.kernelFilesTouched, [kernelFile])
})

test('check-kernel-review runs cleanly on a non-kernel diff against a canonical-path manifest', t => {
  const repo = tempRepo(t)
  commitFile(
    repo,
    'scripts/kernel-manifest.json',
    `${JSON.stringify({ version: 1, files: [CANONICAL_REPLAY_VERIFIER] })}\n`,
    'chore: seed manifest',
  )
  commitFile(repo, CANONICAL_REPLAY_VERIFIER, 'export const v = 1\n', 'chore: seed kernel file')
  commitFile(repo, 'src/server/helper.ts', 'export const n = 1\n', 'chore: tidy helper')
  const res = runScript('scripts/check-kernel-review.ts', [
    '--root',
    repo,
    '--base',
    'HEAD~1',
    '--json',
  ])
  assert.equal(res.status, 0, `${res.stdout}\n${res.stderr}`)
  const report = JSON.parse(res.stdout) as {
    ok: boolean
    required: boolean
    kernelFilesTouched: string[]
  }
  assert.equal(report.ok, true)
  assert.equal(report.required, false)
  assert.deepEqual(report.kernelFilesTouched, [])
})
