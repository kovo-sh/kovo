/**
 * Real `scripts/recall-canary.mjs` runs that reuse a `--run-id`: a stub foundry race stands in for the live one and an
 * `ssh` shim on PATH runs the remote commands. Only what this run's own race wrote may certify it.
 */
import assert from 'node:assert/strict'
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import { describe, test, type TestContext } from 'node:test'
import { fileURLToPath } from 'node:url'
import { spawnAsync } from './helpers/spawn-async.ts'

const REPO_ROOT = fileURLToPath(new URL('..', import.meta.url))
const CANARY = join(REPO_ROOT, 'scripts', 'recall-canary.mjs')
const TARGET = 'app-a'
const ENGINE = 'coding-swarm-coordinator'
const RUN_ID = 'canary-reused-0001'

const cell = (target: string, role: string, confirmedCount: number) => ({
  engineId: ENGINE,
  target,
  role,
  failed: false,
  result: { confirmedCount, spendUsd: 0.01 },
})
const PASSING_RACE = JSON.stringify({
  verdict: 'WINNER',
  violations: [],
  records: [cell(TARGET, 'vuln', 1), cell(`${TARGET}-clean`, 'twin', 0)],
})

/** `fresh` writes a passing scorecard + transcripts, `none` writes nothing, `backdated` restores an old scorecard. */
const RACE_STUB = `
import { appendFileSync, mkdirSync, utimesSync, writeFileSync } from 'node:fs'
import { join } from 'node:path'
import { DatabaseSync as Db } from 'node:sqlite'
const argv = process.argv.slice(2)
const val = f => argv[argv.indexOf(f) + 1]
if (argv.includes('--help')) {
  console.log('--cell-timeout-sec --record-cassettes --playback-cassettes')
  process.exit(0)
}
appendFileSync(join(import.meta.dirname, 'raced.log'), 'raced\\n')
if (process.env.STUB_RACE === 'none') process.exit(0)
writeFileSync(val('--out'), ${JSON.stringify(PASSING_RACE)})
const old = new Date('2020-01-01')
if (process.env.STUB_RACE === 'backdated') utimesSync(val('--out'), old, old)
const slot = join(process.env.HOME, '.cache/kovo/arena-cluster', val('--run-id'), 'transcripts/slot-1')
const call = { type: 'toolCall', id: 'c1', name: 'bash', arguments: { command: 'kovo-run --prove p.ts' } }
for (const target of val('--targets').split(',')) {
  const dir = join(slot, val('--engines') + '_' + target, 'agent-sessions')
  mkdirSync(dir, { recursive: true })
  const db = new Db(join(dir, 's.sqlite'))
  db.exec('CREATE TABLE entries (record TEXT)')
  const record = JSON.stringify({ model: [{ role: 'assistant', content: [call] }] })
  db.prepare('INSERT INTO entries VALUES (?)').run(record)
  db.close()
}
`

function bench(t: TestContext) {
  const home = mkdtempSync(join(tmpdir(), 'recall-canary-stale-'))
  t.after(() => rmSync(home, { recursive: true, force: true }))
  const scripts = join(home, 'foundry', 'scripts')
  const bin = join(home, 'bin')
  const cassettes = join(home, 'recorded')
  for (const d of [scripts, bin, cassettes]) mkdirSync(d, { recursive: true })
  writeFileSync(join(scripts, 'arena-cluster-race.mjs'), RACE_STUB)
  writeFileSync(join(bin, 'ssh'), '#!/bin/sh\nfor a; do :; done\nexec sh -c "$a"\n', {
    mode: 0o755,
  })
  const env: NodeJS.ProcessEnv = {
    ...process.env,
    HOME: home,
    PATH: `${bin}:${process.env.PATH}`,
    KOVO_TMPDIR: join(home, 'tmp'),
  }
  for (const k of ['KOVO_SSH_BIN', 'NODE_TEST_CONTEXT']) delete env[k]
  const out = join(home, 'canary.json')
  /** Playback skips the live provider preflight; everything after it is the same path as a live run. */
  const run = async (race: 'fresh' | 'none' | 'backdated', host = 'local') => {
    const args = ['--target', TARGET, '--run-id', RUN_ID, '--host', host, '--out', out]
    const r = await spawnAsync(
      t,
      process.execPath,
      [
        CANARY,
        ...args,
        '--foundry-dir',
        dirname(scripts),
        '--remote-repo',
        REPO_ROOT,
        '--playback-cassettes',
        cassettes,
      ],
      { cwd: REPO_ROOT, signal: t.signal, env: { ...env, STUB_RACE: race } },
    )
    assert.ok(existsSync(out), r.stderr)
    const report = JSON.parse(readFileSync(out, 'utf8'))
    const reasons = report.failures.map((f: { reason: string }) => f.reason)
    return { status: r.status, stderr: r.stderr, report, reasons }
  }
  const raced = () => {
    const log = join(scripts, 'raced.log')
    return existsSync(log) ? readFileSync(log, 'utf8').trim().split('\n').length : 0
  }
  return {
    run,
    raced,
    racePath: join(home, '.cache/kovo/canaries', RUN_ID, 'race.json'),
    racedRunDir: join(home, '.cache/kovo/arena-cluster', RUN_ID),
  }
}

function plant(path: string, body: string): void {
  mkdirSync(dirname(path), { recursive: true })
  writeFileSync(path, body)
}

describe('recall-canary reused --run-id', { concurrency: true }, () => {
  test('a fresh run certifies, and racing its id again is refused with its evidence intact', async t => {
    const b = bench(t)
    const first = await b.run('fresh')
    assert.deepEqual(first.reasons, [], first.stderr)
    assert.equal(first.report.verdict, 'PASS')
    assert.equal(first.status, 0)

    const again = await b.run('none')
    assert.equal(again.status, 1)
    assert.equal(again.report.verdict, 'FAIL')
    assert.deepEqual([...new Set(again.reasons)], ['stale_run_artifacts'])
    assert.equal(b.raced(), 1)
    assert.equal(readFileSync(b.racePath, 'utf8'), PASSING_RACE)
  })

  test('a planted passing race.json alone never certifies', async t => {
    const b = bench(t)
    plant(b.racePath, PASSING_RACE)
    const r = await b.run('none')
    assert.equal(r.status, 1)
    assert.deepEqual(r.reasons, ['stale_run_artifacts'])
    assert.equal(b.raced(), 0)
  })

  for (const host of ['local', 'kovo-worker-1'])
    test(`transcripts left on the raced machine (--host ${host}) refuse the run`, async t => {
      const b = bench(t)
      plant(join(b.racedRunDir, 'transcripts/slot-1/old/agent-sessions/s.sqlite'), '')
      const r = await b.run('fresh', host)
      assert.equal(r.status, 1)
      assert.deepEqual(r.reasons, ['stale_run_artifacts'], r.stderr)
      assert.equal(b.raced(), 0)
    })

  test('a fresh remote run certifies', async t => {
    const r = await bench(t).run('fresh', 'kovo-worker-1')
    assert.deepEqual(r.reasons, [], r.stderr)
    assert.equal(r.status, 0)
  })

  test('a race without a scorecard fails, and its claim keeps the id from being raced again', async t => {
    const b = bench(t)
    assert.deepEqual((await b.run('none')).reasons, ['race_failed'])
    assert.deepEqual((await b.run('fresh')).reasons, ['stale_run_artifacts'])
    assert.equal(b.raced(), 1)
  })

  test('a scorecard older than the race that should have written it is stale', async t => {
    const r = await bench(t).run('backdated')
    assert.equal(r.status, 1)
    assert.deepEqual(r.reasons, ['stale_run_artifacts'])
    assert.deepEqual(r.report.rows, [])
  })
})
