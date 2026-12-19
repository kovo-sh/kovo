// Content-addressed (tree, base) check memo of the pre-enqueue check: the real `pre-enqueue-check.mts tree` CLI
// (spawned end to end once, then through its in-process entry `runPreEnqueueTreeCli`) runs a fixture compiler and a
// fixture static check that count their own invocations, so a memo hit is observable as "the command did not run
// again". The memo lives in a per-test directory (`KOVO_GATE_MEMO_DIR`), never in the operator's
// `~/.cache/kovo-gate-memo`.
import { after, describe, it } from 'node:test'
import assert from 'node:assert/strict'
import { execFileSync, spawnSync } from 'node:child_process'
import {
  copyFileSync,
  existsSync,
  mkdirSync,
  mkdtempSync,
  readdirSync,
  readFileSync,
  rmSync,
  symlinkSync,
  writeFileSync,
} from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'
import { runPreEnqueueTreeCli } from '../scripts/lib/pre-enqueue-check.mts'
import { openGateMemo } from '../scripts/lib/pre-enqueue-tree-attestation.mts'

const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const CLI = join(REPO_ROOT, 'scripts', 'lib', 'pre-enqueue-check.mts')
const { NODE_TEST_CONTEXT: _parent, KOVO_GATE_NO_MEMO: _noMemo, ...BASE_ENV } = process.env

const root = mkdtempSync(join(tmpdir(), 'kovo-tree-memo-'))
after(() => rmSync(root, { recursive: true, force: true }))
const repo = join(root, 'repo')
const memoDir = join(root, 'memo')
const counters = join(root, 'counters')
mkdirSync(counters, { recursive: true })
const ENV = {
  ...BASE_ENV,
  KOVO_GATE_MEMO_DIR: memoDir,
  MEMO_COUNTER_DIR: counters,
  KOVO_NO_TSC_CACHE: '1',
  KOVO_PRE_ENQUEUE_STATIC_CHECKS: '1',
  KOVO_PRE_ENQUEUE_RUN_TESTS: '0',
}

/** worker-gate.sh stand-in: one registry check; `--print-plan` has no answer (no docs lane). */
const GATE_STUB =
  '#!/usr/bin/env bash\n[[ "$1 $2" == "--print-static-checks --with-unwired" ]] || exit 2\n' +
  "printf 'fixture memo check\\tnode\\tscripts/check-fixture.mjs\\n'\n"
const count = (name: string) =>
  "appendFileSync(join(process.env.MEMO_COUNTER_DIR, '" + name + "'), 'run\\n')\n"
const STATIC_CHECK =
  "import { appendFileSync, existsSync } from 'node:fs'\nimport { join, resolve } from 'node:path'\n" +
  "import { fileURLToPath } from 'node:url'\nexport function main() {\n" +
  count('static.log') +
  "  if (!existsSync('src/static-error.txt')) return 0\n" +
  "  process.stdout.write('check-fixture: FAIL static-error\\n')\n  return 1\n}\n" +
  'if (resolve(process.argv[1] ?? "") === fileURLToPath(import.meta.url)) process.exitCode = main()\n'
const FAKE_TSC =
  "const { appendFileSync, existsSync } = require('node:fs')\nconst { join } = require('node:path')\n" +
  count('tsc.log') +
  "if (existsSync('src/tsc-error.ts')) {\n" +
  "  process.stdout.write('src/tsc-error.ts(1,7): error TS2322: fixture type error\\n')\n" +
  '  process.exit(2)\n}\n'

const git = (...args: string[]) =>
  execFileSync('git', ['-C', repo, '-c', 'user.name=t', '-c', 'user.email=t@localhost', ...args], {
    encoding: 'utf8',
  }).trim()
function commit(files: Record<string, string>): string {
  for (const [p, body] of Object.entries(files)) {
    mkdirSync(dirname(join(repo, p)), { recursive: true })
    writeFileSync(join(repo, p), body)
  }
  git('add', '-A')
  git('commit', '-q', '-m', 'work')
  return git('rev-parse', 'HEAD')
}
function branchTip(name: string, files: Record<string, string>): string {
  git('checkout', '-q', '-b', name, 'main')
  const sha = commit(files)
  git('checkout', '-q', 'main')
  return sha
}

mkdirSync(join(repo, 'scripts', 'lib'), { recursive: true })
for (const rel of [
  'scripts/run-static-checks.ts',
  'scripts/lib/merge-infra-verdict.mts',
  'scripts/lib/static-check-specs.mts',
  'scripts/lib/static-typescript-hook.mts',
])
  copyFileSync(join(REPO_ROOT, rel), join(repo, rel))
// Untracked dependency tree: the runner's parser + the fixture compiler (the memo ignores untracked files).
mkdirSync(join(repo, 'node_modules', 'typescript', 'bin'), { recursive: true })
symlinkSync(
  join(REPO_ROOT, 'node_modules', 'typescript-v6'),
  join(repo, 'node_modules', 'typescript-v6'),
)
writeFileSync(join(repo, 'node_modules', 'typescript', 'bin', 'tsc'), FAKE_TSC)
writeFileSync(
  join(repo, 'node_modules', 'typescript', 'package.json'),
  '{"name":"typescript","version":"0.0.0-fixture"}\n',
)
git('init', '-q', '-b', 'main')
commit({
  '.gitignore': '/node_modules\n',
  'tsconfig.json': '{"compilerOptions":{"strict":true},"include":["src"]}\n',
  'scripts/worker-gate.sh': GATE_STUB,
  'scripts/check-fixture.mjs': STATIC_CHECK,
  'src/a.ts': 'export const a = 0\n',
})
const MAIN = commit({ 'src/b.ts': 'export const b = 0\n' })
const TIP_A = branchTip('agents/memo-a', { 'src/a.ts': 'export const a = 1\n' })
const TIP_A2 = branchTip('agents/memo-a2', { 'src/a.ts': 'export const a = 2\n' })
const TIP_TSC_FAIL = branchTip('agents/memo-tsc-fail', { 'src/tsc-error.ts': 'export {}\n' })
const TIP_STATIC_FAIL = branchTip('agents/memo-static-fail', { 'src/static-error.txt': 'x\n' })
const treeOf = (sha: string) => git('rev-parse', `${sha}^{tree}`)

const runs = (name: string) => {
  const file = join(counters, name)
  return existsSync(file) ? readFileSync(file, 'utf8').split('\n').filter(Boolean).length : 0
}
const counts = () => ({ tsc: runs('tsc.log'), static: runs('static.log') })

/**
 * The tree check on a checkout of `tip` (already containing `main`, so `tip` is the merged commit). `cli: true`
 * spawns the real `pre-enqueue-check.mts tree` CLI end to end; otherwise the CLI's own entry
 * (`runPreEnqueueTreeCli`, same argv / cwd / env) runs in-process, capturing its stdout line and its stderr
 * (`PRE_ENQUEUE_MEMO_*` telemetry) the way the spawned process reports them.
 */
function runTree(
  tip: string,
  opts: { main?: string; env?: Record<string, string>; cli?: boolean } = {},
) {
  git('checkout', '-q', '--detach', tip)
  const argv = ['tree', '--main', opts.main ?? MAIN, '--tip', tip]
  const env = { ...ENV, ...opts.env }
  const r = opts.cli
    ? spawnSync(process.execPath, [CLI, ...argv], {
        cwd: repo,
        env,
        encoding: 'utf8',
        timeout: 60_000,
      })
    : inProcessTree(argv, env)
  const line = r.stdout.split('\n').find(l => l.startsWith('PRE_ENQUEUE_RESULT '))
  assert.ok(line, `no verdict (exit ${r.status}): ${r.stdout}\n${r.stderr}`)
  const result = JSON.parse(line.slice('PRE_ENQUEUE_RESULT '.length)) as Record<string, unknown>
  return { status: r.status, stderr: r.stderr, result }
}
function inProcessTree(argv: string[], env: Record<string, string | undefined>) {
  const lines: string[] = []
  let stderr = ''
  const write = process.stderr.write
  process.stderr.write = ((chunk: string | Uint8Array) => {
    stderr += typeof chunk === 'string' ? chunk : Buffer.from(chunk).toString('utf8')
    return true
  }) as typeof process.stderr.write
  try {
    const status = runPreEnqueueTreeCli(argv, { cwd: repo, env, out: l => lines.push(l) })
    return { status, stdout: lines.map(l => `${l}\n`).join(''), stderr }
  } finally {
    process.stderr.write = write
  }
}
const memoEntries = () =>
  existsSync(memoDir)
    ? readdirSync(memoDir)
        .filter(f => f.endsWith('.json'))
        .map(f => ({
          file: join(memoDir, f),
          ...JSON.parse(readFileSync(join(memoDir, f), 'utf8')),
        }))
    : []
const delta = (before: ReturnType<typeof counts>) => {
  const now = counts()
  return { tsc: now.tsc - before.tsc, static: now.static - before.static }
}

describe('pre-enqueue (treeSHA, baseSHA) check memo (real tree CLI)', () => {
  it('an exact (tree, base) PASS hit skips re-running tsc and the static check', () => {
    let before = counts()
    const first = runTree(TIP_A, { cli: true })
    assert.equal(first.status, 0, first.stderr)
    assert.equal(first.result.ok, true)
    assert.equal(first.result.tsc, 'ok')
    assert.deepEqual(delta(before), { tsc: 1, static: 1 })
    assert.doesNotMatch(first.stderr, /PRE_ENQUEUE_MEMO_HIT/)
    const kinds = memoEntries().map(e => `${e.key.kind}@${e.key.tree}@${e.key.base}`)
    assert.ok(kinds.includes(`tsc@${treeOf(TIP_A)}@${MAIN}`), kinds.join(' '))

    before = counts()
    const second = runTree(TIP_A)
    assert.equal(second.status, 0, second.stderr)
    assert.equal(second.result.ok, true)
    assert.equal(second.result.tsc, 'memo-hit')
    assert.deepEqual(delta(before), { tsc: 0, static: 0 }, 'neither command re-ran')
    const short = treeOf(TIP_A).slice(0, 12)
    assert.match(second.stderr, new RegExp(`^PRE_ENQUEUE_MEMO_HIT check=tsc tree=${short} `, 'm'))
    assert.match(second.stderr, /^PRE_ENQUEUE_MEMO_HIT check=static:check-fixture:[0-9a-f]{12} /m)
  })

  it('FAIL verdicts are never cached: a failing tsc or static check re-runs every time', () => {
    let before = counts()
    for (let i = 0; i < 2; i++) {
      const r = runTree(TIP_TSC_FAIL)
      assert.equal(r.status, 1, r.stderr)
      assert.equal(r.result.reason, 'tsc')
      assert.doesNotMatch(r.stderr, /PRE_ENQUEUE_MEMO_HIT/)
    }
    assert.equal(delta(before).tsc, 2)
    before = counts()
    for (let i = 0; i < 2; i++) {
      const r = runTree(TIP_STATIC_FAIL)
      assert.equal(r.status, 1, r.stderr)
      assert.equal(r.result.reason, 'static')
      assert.match(String(r.result.firstError), /check-fixture: FAIL static-error/)
    }
    assert.deepEqual(delta(before), { tsc: 2, static: 2 }, 'a failed check memoizes nothing')
    const failed = new Set([treeOf(TIP_TSC_FAIL), treeOf(TIP_STATIC_FAIL)])
    assert.deepEqual(
      memoEntries().filter(e => failed.has(e.key.tree)),
      [],
    )
  })

  it('openGateMemo: per-kind keys, no memo for a dirty checkout or under KOVO_GATE_NO_MEMO=1', () => {
    git('checkout', '-q', '--detach', TIP_A2)
    const memo = openGateMemo(repo, MAIN, ENV)
    assert.ok(memo)
    assert.equal(memo.tree, treeOf(TIP_A2))
    assert.equal(memo.hit('fixture-kind'), false)
    memo.pass('fixture-kind')
    assert.equal(memo.hit('fixture-kind'), true)
    assert.equal(memo.hit('fixture-other-kind'), false, 'a PASS covers exactly one check kind')
    assert.equal(openGateMemo(repo, MAIN, { ...ENV, KOVO_GATE_NO_MEMO: '1' }), null)
    assert.equal(openGateMemo(repo, 'refs/heads/absent', ENV), null)
    writeFileSync(join(repo, 'src', 'a.ts'), 'export const a = 3\n')
    try {
      assert.equal(openGateMemo(repo, MAIN, ENV), null, 'a modified checkout is not its tree')
    } finally {
      git('checkout', '-q', '--', 'src/a.ts')
    }
  })
})
