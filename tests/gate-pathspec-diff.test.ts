/**
 * Name-status diffing for the governance gates (`check-contract-change`, `check-verdict-flip`).
 *
 * `check-contract-change` decides from `git diff --name-status` alone; `check-verdict-flip` reads unified diffs
 * only for modified/deleted `tests/*.test.ts` suites (`readProtectedPathspecDiff`), so a large cleanup (here two
 * 17 MiB files) can never overflow the 16 MiB git stdout ceiling. A failed git read still fails closed (exit 3),
 * never as "no edits". Real-process: spawns both CLIs on a loopback repo.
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
const KERNEL = 'src/server/kernel/oracle.ts'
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
    `${JSON.stringify({ version: 1, generator: 'scripts/gen-kernel-manifest.ts', files: [KERNEL] })}\n`,
  )
  write(KERNEL, 'export const oracle = (x: number): boolean => x > 1\n')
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

test('a >16 MiB commit never overflows either gate: both judge from name-status alone', t => {
  const r = makeRepo(t)
  r.write('docs/huge-cleanup.txt', OVERSIZED)
  r.write('src/server/huge-table.ts', OVERSIZED)
  r.write(KERNEL, 'export const oracle = (x: number): boolean => x > 2\n')
  r.write(
    CORPUS,
    `${JSON.stringify({ id: 'probe-case', side: 'tp', expected: { confirmed: false } }, null, 2)}\n`,
  )
  r.commit('chore: large cleanup with a kernel and a verdict edit')

  const contract = runGate(CONTRACT, r.repo, r.base)
  assert.equal(contract.status, 0, contract.stderr)
  const contractJson = JSON.parse(contract.stdout) as {
    committed: { parity: { kernelFilesTouched: string[]; corpusFilesTouched: string[] } }
  }
  assert.deepEqual(contractJson.committed.parity.kernelFilesTouched, [KERNEL])
  assert.deepEqual(contractJson.committed.parity.corpusFilesTouched, [CORPUS])

  const verdict = runGate(VERDICT, r.repo, r.base)
  assert.equal(verdict.status, 1, verdict.stderr)
  const verdictJson = JSON.parse(verdict.stdout) as { touchedCorpusFiles: string[] }
  assert.deepEqual(verdictJson.touchedCorpusFiles, [CORPUS])
})

test('an unreadable base tree fails closed with the git-read exit code (never an empty diff)', t => {
  const r = makeRepo(t)
  r.write(KERNEL, 'export const oracle = (x: number): boolean => x > 3\n')
  r.commit('fix: kernel edit')
  const tree = r.git('rev-parse', `${r.base}^{tree}`)
  rmSync(join(r.repo, '.git/objects', tree.slice(0, 2), tree.slice(2)))

  const contract = runGate(CONTRACT, r.repo, r.base)
  assert.equal(contract.status, GATE_GIT_READ_FAILED_EXIT, contract.stderr)
  assert.match(contract.stderr, /git read failed: git diff --name-status/)
})
