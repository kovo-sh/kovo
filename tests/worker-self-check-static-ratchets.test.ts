/**
 * worker-self-check step 6 (real process): `scripts/worker-self-check.sh` spawned in a loopback git repo runs the
 * pre-enqueue static ratchets through `scripts/lib/pre-enqueue-static-ratchets.mts` + `scripts/run-static-checks.ts`
 * (both the real files), over the fixture's own `scripts/worker-gate.sh --print-static-checks` registry. A clean
 * branch passes the step; a branch whose changed file trips the fixture ratchet exits non-zero with the ratchet's own
 * output. The unrelated steps (oxfmt, tsc, test selection, kernel parity) are PATH-free stubs that pass.
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import {
  chmodSync,
  copyFileSync,
  mkdirSync,
  mkdtempSync,
  rmSync,
  symlinkSync,
  writeFileSync,
} from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { describe, test, type TestContext } from 'node:test'

const REPO_ROOT = resolve(import.meta.dirname, '..')
const GIT_ENV = {
  GIT_AUTHOR_NAME: 't',
  GIT_AUTHOR_EMAIL: 't@example.invalid',
  GIT_COMMITTER_NAME: 't',
  GIT_COMMITTER_EMAIL: 't@example.invalid',
}

const FIXTURE_GATE = `#!/usr/bin/env bash
[[ "$1" == --print-static-checks ]] || exit 2
printf 'fixture forbidden-marker ratchet\\tnode\\tscripts/check-fixture.mjs\\t--base\\t%s\\n' "\${KOVO_GATE_BASE_REF-main}"
`
const FIXTURE_CHECK = `import { execFileSync } from 'node:child_process'
import { readFileSync } from 'node:fs'
const base = process.argv[process.argv.indexOf('--base') + 1]
const files = execFileSync('git', ['diff', '--name-only', '--diff-filter=d', base + '...HEAD'], { encoding: 'utf8' })
  .split('\\n').filter(Boolean)
const bad = files.filter(f => readFileSync(f, 'utf8').includes('FORBIDDEN_MARKER'))
for (const f of bad) console.log('check-fixture: ' + f + ': FORBIDDEN_MARKER grew (ratchet)')
process.exit(bad.length ? 1 : 0)
`

function write(root: string, rel: string, text: string, mode?: number) {
  mkdirSync(dirname(join(root, rel)), { recursive: true })
  writeFileSync(join(root, rel), text)
  if (mode !== undefined) chmodSync(join(root, rel), mode)
}

function git(cwd: string, args: string[]) {
  const r = spawnSync('git', args, { cwd, encoding: 'utf8', env: { ...process.env, ...GIT_ENV } })
  assert.equal(r.status, 0, `git ${args.join(' ')}: ${r.stderr}`)
}

/** A loopback repo on `main` + branch `agents/x` whose one commit adds `src/feature.txt` with `body`. */
function fixture(t: TestContext, body: string): string {
  const root = mkdtempSync(join(tmpdir(), 'kovo-self-check-ratchets-'))
  t.after(() => rmSync(root, { recursive: true, force: true }))
  mkdirSync(join(root, 'scripts/lib'), { recursive: true })
  copyFileSync(
    join(REPO_ROOT, 'scripts/worker-self-check.sh'),
    join(root, 'scripts/worker-self-check.sh'),
  )
  for (const rel of [
    'scripts/lib/prefer-mise-node.sh',
    'scripts/lib/node-runtime-pin.mts',
    'scripts/lib/pre-enqueue-static-ratchets.mts',
    'scripts/run-static-checks.ts',
  ])
    symlinkSync(join(REPO_ROOT, rel), join(root, rel))
  write(root, 'scripts/worker-gate.sh', FIXTURE_GATE, 0o755)
  write(root, 'scripts/check-fixture.mjs', FIXTURE_CHECK)
  write(root, 'scripts/check-oxfmt-changed.mjs', 'process.exit(0)\n')
  write(root, 'node_modules/typescript/bin/tsc', 'process.exit(0)\n')
  write(
    root,
    'scripts/lib/preflight-test-select.ts',
    'console.log(JSON.stringify({ mode: "scoped", selectedTests: [], deferredTests: [] }))\n',
  )
  write(root, 'scripts/kernel-manifest.json', '{"files":[]}\n')
  write(root, 'scripts/self-check-kernel-parity.sh', 'cat >/dev/null\n', 0o755)
  write(root, '.gitignore', 'node_modules/\n.kovo/\n')
  git(root, ['init', '-q', '-b', 'main'])
  git(root, ['add', '-A'])
  git(root, ['commit', '-qm', 'base'])
  git(root, ['checkout', '-qb', 'agents/x'])
  write(root, 'src/feature.txt', body)
  git(root, ['add', '-A'])
  git(root, ['commit', '-qm', 'feature'])
  return root
}

function selfCheck(root: string) {
  const { NODE_TEST_CONTEXT: _parent, KOVO_GATE_BASE_REF: _base, ...env } = process.env
  return spawnSync('bash', ['scripts/worker-self-check.sh', '--base', 'main'], {
    cwd: root,
    encoding: 'utf8',
    env: { ...env, ...GIT_ENV, KOVO_GATE_NO_MEMO: '1', TMPDIR: root },
    timeout: 30_000,
  })
}

describe('worker-self-check.sh runs the pre-enqueue static ratchets', () => {
  test('a clean changed file passes the static-ratchet step', t => {
    const r = selfCheck(fixture(t, 'plain feature\n'))
    const out = r.stdout + r.stderr
    assert.equal(r.status, 0, out)
    assert.match(out, /== self-check: static ratchets \(pre-enqueue registry\)/)
    assert.match(out, /static ratchets: PASS \(1 run/)
    assert.match(out, /worker-self-check: OK/)
  })

  test('a changed file violating a ratchet fails the self-check with the ratchet output', t => {
    const r = selfCheck(fixture(t, 'uses FORBIDDEN_MARKER\n'))
    const out = r.stdout + r.stderr
    assert.equal(r.status, 1, out)
    assert.match(
      out,
      /static ratchets: FAILED: fixture forbidden-marker ratchet: check-fixture: src\/feature\.txt/,
    )
    assert.match(out, /worker-self-check: FAILED: static ratchets \(exit 1\)/)
    assert.match(out, /worker-self-check: FAILED in/)
  })
})
