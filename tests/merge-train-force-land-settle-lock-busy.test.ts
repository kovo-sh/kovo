/**
 * QA f79484f9e P1 (forceLandCli, prosecutor-promoted): `markLanded` throwing QUEUE_LOCK_BUSY after main is pushed
 * must never escape the landing or leave the ticket re-landable. The settle runs inside the publisher's `onLanded`;
 * a busy flock there is `FORCE_LAND_SETTLE_DEFERRED` (exit 0, ledger row + bus event still written), and re-running
 * the real CLI with the lock free reconciles the ticket `landed` at the pushed tip (`FORCE_LAND_RECONCILED`), never a
 * second landing. Hermetic: temp repo + bare origin, temp queue / gate state dirs; in-process CLI with an injected
 * busy `markLanded` (a real held flock waits LOCK_WAIT_SEC), then the real spawned CLI.
 */
import { test } from 'node:test'
import assert from 'node:assert/strict'
import { existsSync, readFileSync, writeFileSync } from 'node:fs'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath, pathToFileURL } from 'node:url'
import { buildTip } from '../scripts/lib/merge-batch-build-tip.mts'
import { forceLandCli, readForceLandRows } from '../scripts/lib/merge-train-force-land.mts'
import { forceLandFixture } from './helpers/force-land-fixture.ts'

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
// Full ticket rows (`landedSha`, ...) beyond the typed `.d.mts` surface.
const { QUEUE_LOCK_BUSY, readQueue } = await import(
  pathToFileURL(join(ROOT, 'scripts', 'lib', 'merge-train-queue-store.mts')).href
)
const { trainPush } = await import(
  pathToFileURL(join(ROOT, 'scripts', 'lib', 'merge-train-git-facts.mts')).href
)

const BRANCH = 'agents/tool'

test('a busy queue lock at settle time defers the settle; a re-run reconciles it landed', async t => {
  const s = forceLandFixture(t)
  const sha = s.head(BRANCH, { 'scripts/tool.mts': 'export const a = 2\n' })
  const ticket = {
    branch: BRANCH,
    sha,
    state: 'failed',
    status: 'GATE_FAILED',
    logPath: s.redLog,
    failure: { logPath: s.redLog, failedTests: ['tests/sometimes-red.test.ts'] },
  }
  const q = { schema: 'kovo.merge-train-queue/v1', updatedAt: null, entries: [ticket] }
  writeFileSync(s.queueFile, `${JSON.stringify(q, null, 2)}\n`)
  const saved = { gate: process.env.KOVO_GATE_STATE_DIR, state: process.env.KOVO_STATE_DIR }
  process.env.KOVO_GATE_STATE_DIR = s.stateDir
  process.env.KOVO_STATE_DIR = s.queueDir
  const lines: string[] = []
  const write = process.stderr.write.bind(process.stderr)
  process.stderr.write = ((chunk: string | Uint8Array) => (
    lines.push(String(chunk)),
    true
  )) as never
  let settles = 0
  let code: number
  try {
    code = await forceLandCli(
      { branch: BRANCH, by: 'oncall', reason: 'r', repo: s.repo },
      {
        queueFile: s.queueFile,
        queueDir: s.queueDir,
        readQueue,
        markLanded: () => {
          settles++
          throw Object.assign(new Error('merge-train queue lock busy for 15s'), {
            code: QUEUE_LOCK_BUSY,
          })
        },
        push: trainPush,
        loadBuildTip: async () => buildTip,
      },
    )
  } finally {
    process.stderr.write = write
    process.env.KOVO_GATE_STATE_DIR = saved.gate
    process.env.KOVO_STATE_DIR = saved.state
    if (saved.gate === undefined) delete process.env.KOVO_GATE_STATE_DIR
    if (saved.state === undefined) delete process.env.KOVO_STATE_DIR
  }
  const err = lines.join('')
  assert.equal(code, 0, err)
  assert.equal(settles, 1)
  assert.equal(s.git(s.origin, 'rev-parse', 'main'), sha, 'the landing was pushed')
  assert.match(err, /FORCE_LAND_SETTLE_DEFERRED branch=agents\/tool .*lock busy/)
  assert.match(err, /FORCE_LANDED branch=agents\/tool/)
  assert.equal(readForceLandRows(s.stateDir).rows.length, 1, 'ledgered after the landing')
  assert.ok(existsSync(join(s.queueDir, 'main-landings.jsonl')), 'announced')
  const stuck = readQueue(s.queueFile).entries[0]
  assert.deepEqual(
    [stuck.state, stuck.landedSha],
    ['failed', undefined],
    'settle deferred, not lost',
  )

  // The lock is free again: the real CLI reconciles the pushed landing, it never lands a second time.
  const r = s.cli(BRANCH)
  assert.equal(r.status, 0, r.stderr)
  assert.match(r.stderr, /FORCE_LAND_RECONCILED branch=agents\/tool/)
  assert.doesNotMatch(r.stderr, /FORCE_LANDED/)
  const e = JSON.parse(readFileSync(s.queueFile, 'utf8')).entries[0]
  assert.deepEqual([e.state, e.landedSha], ['landed', sha])
  assert.equal(readForceLandRows(s.stateDir).rows.length, 1, 'one landing, one row')
})
