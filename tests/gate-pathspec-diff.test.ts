/**
 * Pathspec diffing for the governance gates (`check-contract-change`, `check-verdict-flip`).
 *
 * The gates list changed paths first and read unified diffs only for the paths they inspect, so a large
 * cleanup outside those paths (here a 17 MiB doc) can no longer overflow the 16 MiB git stdout ceiling and
 * fail the gate with ENOBUFS. Protected edits in the same commit are still judged; an oversized PROTECTED
 * diff still fails closed (exit 3), never as "no edits". Real-process: spawns both CLIs on a loopback repo.
 */
import assert from 'node:assert/strict'
import { execFileSync, spawnSync } from 'node:child_process'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import { test } from 'node:test'
import { GATE_GIT_MAX_BUFFER_BYTES, GATE_GIT_READ_FAILED_EXIT } from '../scripts/lib/gate-git.mts'

const ROOT = join(import.meta.dirname, '..')
const CONTRACT = join(ROOT, 'scripts/check-contract-change.ts')
const VERDICT = join(ROOT, 'scripts/check-verdict-flip.ts')
const TUNABLE = 'src/server/probe-budgets.ts'
const CORPUS = 'tests/parity/corpus/probe-case.json'
/** One file whose diff alone exceeds the git stdout ceiling. */
const OVERSIZED = `${'a'.repeat(1023)}\n`.repeat(
  Math.ceil((GATE_GIT_MAX_BUFFER_BYTES + 1024 * 1024) / 1024),
)

function makeRepo(t: { after: (fn: () => void) => void }) {
  const repo = mkdtempSync(join(tmpdir(), 'gate-pathspec-'))
  t.after(() => rmSync(repo, { recursive: true, force: true }))
  const git = (...args: string[]) =>
    execFileSync('git', args, {
      cwd: repo,
      encoding: 'utf8',
      stdio: ['ignore', 'pipe', 'pipe'],
    }).trim()
  const write = (rel: string, content: string) => {
    mkdirSync(dirname(join(repo, rel)), { recursive: true })
    writeFileSync(join(repo, rel), content)
  }
  const commit = (message: string) => {
    git('add', '-A')
    git('commit', '-q', '-m', message)
    return git('rev-parse', 'HEAD')
  }
  git('init', '-q', '-b', 'main')
  git('config', 'user.email', 'gate-pathspec@example.invalid')
  git('config', 'user.name', 'Gate Pathspec Tester')
  git('config', 'commit.gpgsign', 'false')
  write(
    'scripts/kernel-manifest.json',
    `${JSON.stringify({ version: 1, generator: 'scripts/gen-kernel-manifest.ts', files: ['src/server/kernel/oracle.ts'] })}\n`,
  )
  write('src/server/kernel/oracle.ts', 'export const oracle = (x: number): boolean => x > 1\n')
  write(TUNABLE, 'export const PROBE_MAX_MS = 100\n')
  write(
    CORPUS,
    `${JSON.stringify({ id: 'probe-case', side: 'tp', expected: { confirmed: true } }, null, 2)}\n`,
  )
  return { repo, git, write, commit, base: commit('base') }
}

function runGate(script: string, repo: string, base: string) {
  const res = spawnSync(process.execPath, [script, '--root', repo, '--base', base, '--json'], {
    encoding: 'utf8',
    maxBuffer: 64 * 1024 * 1024,
  })
  return { status: res.status, stdout: res.stdout, stderr: res.stderr }
}

test('a >16 MiB non-protected diff no longer overflows: protected edits in the same commit are still judged', t => {
  const r = makeRepo(t)
  r.write('docs/huge-cleanup.txt', OVERSIZED)
  r.write(TUNABLE, 'export const PROBE_MAX_MS = 200\n')
  r.write(
    CORPUS,
    `${JSON.stringify({ id: 'probe-case', side: 'tp', expected: { confirmed: false } }, null, 2)}\n`,
  )
  r.commit('chore: large docs cleanup with a tunable and a verdict edit')

  const contract = runGate(CONTRACT, r.repo, r.base)
  assert.equal(contract.status, 1, contract.stderr)
  const contractJson = JSON.parse(contract.stdout) as {
    committed: { hits: Array<{ id: string; file: string }> }
  }
  assert.deepEqual(
    contractJson.committed.hits.map(h => [h.id, h.file]),
    [['PROBE_MAX_MS', TUNABLE]],
  )

  const verdict = runGate(VERDICT, r.repo, r.base)
  assert.equal(verdict.status, 1, verdict.stderr)
  const verdictJson = JSON.parse(verdict.stdout) as {
    totalHits: number
    commits: Array<{ hits: Array<{ file: string }> }>
  }
  assert.ok(verdictJson.totalHits > 0)
  assert.ok(verdictJson.commits[0]!.hits.every(h => h.file === CORPUS))
})

test('an oversized PROTECTED diff still fails closed with the git-read exit code (never an empty diff)', t => {
  const r = makeRepo(t)
  r.write('src/server/huge-table.ts', OVERSIZED)
  r.write('tests/huge-probe.test.ts', OVERSIZED)
  r.commit('chore: oversized protected files')

  const contract = runGate(CONTRACT, r.repo, r.base)
  assert.equal(contract.status, GATE_GIT_READ_FAILED_EXIT, contract.stderr)
  assert.match(contract.stderr, /GATE_GIT_MAX_BUFFER_BYTES/)

  const verdict = runGate(VERDICT, r.repo, r.base)
  assert.equal(verdict.status, GATE_GIT_READ_FAILED_EXIT, verdict.stderr)
  assert.match(verdict.stderr, /GATE_GIT_MAX_BUFFER_BYTES/)
})
