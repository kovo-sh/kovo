/**
 * SMART-TRIAGE empty re-gate: after the triage model ejects a culprit, the rest can compose to an EMPTY group (every
 * rest member conflicts on base, the train's regen setup faults, or the rest is a NOOP). test() then returns a bare
 * `{ group: [], pass: false }` with no `outcome`; its members are already settled. The run must finish with those
 * verdicts (rest CONFLICT_DEFERRED, culprit GATE_FAILED on its own solo gate) instead of dying in settleFail on
 * `res.outcome.kind`.
 * Hermetic: real temp git repo + real runMergeBatch; injected fake model + fake gate. No network, no real LLM.
 */
import { test } from 'node:test'
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath, pathToFileURL } from 'node:url'

const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const mb = await import(pathToFileURL(join(REPO_ROOT, 'scripts', 'merge-batch.mjs')).href)

const GIT_ENV = {
  ...process.env,
  GIT_AUTHOR_NAME: 'triage-test',
  GIT_AUTHOR_EMAIL: 'triage@test.local',
  GIT_COMMITTER_NAME: 'triage-test',
  GIT_COMMITTER_EMAIL: 'triage@test.local',
  GIT_CONFIG_GLOBAL: '/dev/null',
  GIT_CONFIG_NOSYSTEM: '1',
}
const FAILING = 'tests/shared.test.ts'

test('an empty smart-triage re-gate (rest conflicts on base) settles instead of crashing the run', async t => {
  const repo = mkdtempSync(join(tmpdir(), 'kovo-triage-empty-repo-'))
  const stateDir = mkdtempSync(join(tmpdir(), 'kovo-triage-empty-state-'))
  t.after(() => {
    rmSync(repo, { recursive: true, force: true })
    rmSync(stateDir, { recursive: true, force: true })
  })
  const git = (...args: string[]) => {
    const r = spawnSync('git', args, { cwd: repo, encoding: 'utf8', env: GIT_ENV })
    assert.equal(r.status, 0, `git ${args.join(' ')}: ${r.stderr}`)
    return r.stdout.trim()
  }
  const commit = (files: Record<string, string>, msg: string) => {
    for (const [f, text] of Object.entries(files)) {
      mkdirSync(dirname(join(repo, f)), { recursive: true })
      writeFileSync(join(repo, f), text)
    }
    git('add', '-A')
    git('commit', '-q', '-m', msg)
  }
  git('init', '-q', '-b', 'main')
  commit({ 'src/lib.ts': 'export const v = 1\n', [FAILING]: 'import "../src/lib.ts"\n' }, 'root')
  // `rest` edits the line main later edits too: it conflicts with main on its own.
  git('checkout', '-q', '-b', 'rest')
  commit({ 'src/lib.ts': 'export const v = 2\n' }, 'rest')
  git('checkout', '-q', 'main')
  commit({ 'src/lib.ts': 'export const v = 3\n' }, 'main moves')
  // `culprit` merges main + rest with a resolution: composed first, `rest` rides along as its ancestor.
  git('checkout', '-q', '-b', 'culprit', 'main')
  spawnSync('git', ['merge', '-q', '--no-edit', 'rest'], { cwd: repo, env: GIT_ENV })
  commit(
    { 'src/lib.ts': 'export const v = 4\n', 'culprit.md': 'culprit\n' },
    'culprit resolves rest',
  )
  git('checkout', '-q', 'main')

  const gated: string[][] = []
  const gate = async ({ branches }: { branches: string[] }) => {
    gated.push(branches)
    const logPath = join(stateDir, `gate-${gated.length}.log`)
    writeFileSync(logPath, `FAIL ${FAILING}\n  AssertionError: expected 1 got 2\n`)
    return { ok: false, logPath }
  }
  const model = async () => ({
    ok: true,
    text: JSON.stringify({
      members: [
        {
          branch: 'culprit',
          verdict: 'culprit',
          confidence: 'high',
          evidence: `${FAILING} fails on culprit`,
        },
        { branch: 'rest', verdict: 'safe', confidence: 'high', evidence: '' },
      ],
    }),
  })
  const realWrite = process.stderr.write
  process.stderr.write = (() => true) as typeof process.stderr.write
  let s
  try {
    s = await mb.runMergeBatch(
      {
        repo,
        branches: ['culprit', 'rest'],
        base: 'main',
        remoteGate: 'off',
        stateDir,
        opusReview: false,
      },
      {
        gate,
        kernelReview: () => ({ ok: true }),
        skipSync: true,
        rerunOnBase: async () => ({ kind: 'conclusive', value: {} }),
        rerunChecksOnBase: async () => ({ kind: 'conclusive', value: { failing: new Map() } }),
        smartTriageModel: model,
      },
    )
  } finally {
    process.stderr.write = realWrite
  }
  type Row = { branch: string; status: string }
  const status = (b: string) => s.results.find((r: Row) => r.branch === b)?.status
  // The empty rest re-gate never reaches the gate; the culprit then gates on its own (a verdict from a gate it rode).
  assert.deepEqual(
    gated,
    [['culprit', 'rest'], ['culprit']],
    'the empty rest re-gate never reaches the gate',
  )
  assert.deepEqual(s.merged, [])
  assert.equal(status('culprit'), 'GATE_FAILED')
  assert.equal(status('rest'), 'CONFLICT_DEFERRED')
})
