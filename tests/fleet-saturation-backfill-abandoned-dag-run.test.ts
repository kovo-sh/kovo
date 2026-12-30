/**
 * QA bug-hunt f20736389 P1: the fleet-saturation backfill pass read `<state>/dag-runs/*` with its own copy of the
 * descriptor read and threw on any unreadable run dir, so one abandoned folder (no meta.json, dispatcher gone) made
 * every backfill pass exit 1. Through the shared `readDagRuns` reader an abandoned folder is skipped, while a folder
 * whose recorded owner is still alive keeps failing the pass closed (it may hide a busy lease).
 *
 * Real process: the actual script end to end (`--dry-run`), with a stub `--repo-dir` (pool status on stdout, a
 * `src/server` with one two-wordlist file, a kernel manifest) and a temp `--state-dir`.
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test, type TestContext } from 'node:test'

const SCRIPT = new URL('../scripts/fleet-saturation-backfill.mts', import.meta.url).pathname

/** A pid that named a process a moment ago and names none now. */
const deadPid = (): number =>
  Number(
    spawnSync(process.execPath, ['-e', 'console.log(process.pid)'], { encoding: 'utf8' }).stdout,
  )
const runId = (pid: number) => `20261221T120000-${pid}-ab12`

function fixture(t: TestContext): { repo: string; state: string; runs: string } {
  const root = mkdtempSync(join(tmpdir(), 'kovo-backfill-dag-run-'))
  t.after(() => rmSync(root, { recursive: true, force: true }))
  const repo = join(root, 'repo')
  mkdirSync(join(repo, 'scripts'), { recursive: true })
  writeFileSync(
    join(repo, 'scripts', 'pool-scheduler.mjs'),
    "process.stdout.write(JSON.stringify({ nodes: [{ name: 'n1', online: true, headroom: { effectiveFreeRatio: 0.9 } }] }))\n",
  )
  mkdirSync(join(repo, 'src', 'server', 'core'), { recursive: true })
  writeFileSync(
    join(repo, 'src', 'server', 'core', 'words.ts'),
    "export const A = new Set(['a', 'b'])\nexport const B = new Set(['c', 'd'])\n",
  )
  writeFileSync(
    join(repo, 'scripts', 'kernel-manifest.json'),
    JSON.stringify({ files: ['src/server/kernel/k.ts'] }),
  )
  const state = join(root, 'state')
  const runs = join(state, 'dag-runs')
  mkdirSync(runs, { recursive: true })
  return { repo, state, runs }
}

function backfill(f: { repo: string; state: string }) {
  // A registry whose `local` is open: the counts are made here, whatever registry the test host has.
  const env = { ...process.env, KOVO_COMPUTE_POOL: JSON.stringify({ nodes: ['local'] }) }
  delete (env as NodeJS.ProcessEnv).KOVO_STATE_DIR
  const argv = [SCRIPT, '--dry-run', '--json', '--state-dir', f.state, '--repo-dir', f.repo]
  return spawnSync(process.execPath, argv, { encoding: 'utf8', env })
}

test('an abandoned DAG-run folder (no meta.json, owner dead) is skipped: the pass completes', t => {
  const f = fixture(t)
  mkdirSync(join(f.runs, runId(deadPid())))
  const r = backfill(f)
  assert.equal(r.status, 0, r.stderr)
  const out = JSON.parse(r.stdout) as { dryRun: boolean; seeded: { file: string; count: number }[] }
  assert.equal(out.dryRun, true)
  // The candidates come from the live scan of `--repo-dir`.
  assert.deepEqual(
    out.seeded.map(s => [s.file, s.count]),
    [['src/server/core/words.ts', 2]],
  )
})

test('a garbled DAG-run folder whose recorded owner is alive still fails the pass closed', t => {
  const f = fixture(t)
  const id = runId(process.pid) // this test process: alive throughout the spawned pass
  mkdirSync(join(f.runs, id))
  writeFileSync(join(f.runs, id, 'meta.json'), '{"version":1,')
  const r = backfill(f)
  assert.notEqual(r.status, 0, r.stdout)
  assert.match(r.stderr, new RegExp(`${id}: unreadable meta\\.json`))
})
