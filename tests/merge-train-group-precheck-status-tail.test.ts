/**
 * `merge-queue-daemon --status` reads only the tail of the append-only group-precheck.jsonl ledger
 * (scripts/lib/merge-train-group-precheck.mts `readGroupPrecheckStatus`): a partial first row of the tail is skipped,
 * never counted malformed; a tail that does not reach back to the window start reports `truncatedBytes`.
 */
import { test, type TestContext } from 'node:test'
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { mkdtempSync, rmSync, statSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath, pathToFileURL } from 'node:url'

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const gp = await import(
  pathToFileURL(join(ROOT, 'scripts', 'lib', 'merge-train-group-precheck.mts')).href
)
const DAEMON = join(ROOT, 'scripts', 'merge-queue-daemon.mjs')
const HOUR = 3_600_000

const row = (atMs: number, outcome: string, unplaced = 0) =>
  JSON.stringify({
    at: new Date(atMs).toISOString(),
    outcome,
    members: 1,
    owners: [`agents/${'o'.repeat(40)}`], // ~150 B rows: a few thousand of them pass the tail
    checks: 'tsc',
    secs: null,
    unplaced,
  })

function ledger(t: TestContext, rows: string[]): { dir: string; queue: string; file: string } {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-group-precheck-tail-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const file = join(dir, 'group-precheck.jsonl')
  writeFileSync(file, `${rows.join('\n')}\n`)
  return { dir, queue: join(dir, 'merge-train-queue.json'), file }
}

test('a large ledger: only the window rows of the tail count; old rows and the cut first row never do', t => {
  const now = Date.parse('2026-06-02T00:00:00Z')
  const since = now - 24 * HOUR
  const old = Array.from({ length: 20_000 }, (_, i) => row(since - HOUR - i, 'kept'))
  const recent = [row(since + HOUR, 'unplaced', 3), row(since + 2 * HOUR, 'clean')]
  const { queue, file } = ledger(t, [...old, ...recent])
  assert.ok(statSync(file).size > 1024 * 1024, 'the ledger is larger than the tail')
  const s = gp.readGroupPrecheckStatus(queue, since, now)
  assert.equal(s.malformed, 0, 'the partial first row of the tail is skipped, not malformed')
  assert.deepEqual(s.outcomes, { clean: 1, ejected: 0, kept: 0, unplaced: 1 })
  assert.equal(s.truncatedBytes, 0, 'the tail reaches back past the window start')
  assert.deepEqual(
    s.unplacedPerHour.map((h: { unplaced: number }) => h.unplaced),
    [3, 0],
  )
})

test('a tail that is all inside the window reports the skipped bytes on the status line', t => {
  const now = Date.parse('2026-06-02T00:00:00Z')
  const since = now - 24 * HOUR
  const rows = Array.from({ length: 20_000 }, (_, i) => row(since + 1000 + i, 'clean'))
  const { queue } = ledger(t, rows)
  const s = gp.readGroupPrecheckStatus(queue, since, now)
  assert.equal(s.malformed, 0)
  assert.ok(s.truncatedBytes > 0)
  assert.ok(s.outcomes.clean > 0 && s.outcomes.clean < rows.length)
  assert.match(
    gp.groupPrecheckStatusLine(s),
    new RegExp(`window_truncated_bytes=${s.truncatedBytes}$`),
  )
})

test('merge-queue-daemon --status (real process) reads a large ledger tail', t => {
  const now = Date.now()
  const old = Array.from({ length: 20_000 }, (_, i) => row(now - 30 * HOUR - i, 'kept'))
  const { dir } = ledger(t, [...old, row(now - HOUR, 'unplaced', 2)])
  const repo = join(dir, 'repo')
  const env: NodeJS.ProcessEnv = {
    ...Object.fromEntries(
      Object.entries(process.env).filter(([k]) => !/^(?:_?KOVO_|GIT_)/.test(k)),
    ),
    KOVO_STATE_DIR: dir,
    KOVO_GATE_STATE_DIR: dir,
    KOVO_TMPDIR: join(dir, 'tmp'),
    KOVO_POOL_LEASES_PATH: join(dir, 'pool-leases.json'),
    GIT_CONFIG_GLOBAL: '/dev/null',
    GIT_CONFIG_NOSYSTEM: '1',
  }
  const init = spawnSync('git', ['init', '-q', '-b', 'main', repo], { env, encoding: 'utf8' })
  assert.equal(init.status, 0, init.stderr)
  const r = spawnSync(process.execPath, [DAEMON, '--status', '--repo', repo], {
    cwd: repo,
    env,
    encoding: 'utf8',
  })
  assert.equal(r.status, 0, `${r.stdout}\n${r.stderr}`)
  assert.match(r.stdout, /group_precheck_24h: .* outcomes clean=0 ejected=0 kept=0 unplaced=1$/m)
})
