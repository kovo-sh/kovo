/**
 * Force-land beside a running merge-train consumer: a landing push that outlives the queue-lock wait must not cost the
 * consumer its gate verdict. Force-land runs its whole landing (push included) under the queue flock and takes no merge
 * lock; every other queue writer gives up on that flock after 15 s, while a landing push may take 120 s.
 *
 * Real: the spawned `merge-train-queue.mjs force-land`, its push into a bare origin whose pre-receive hook is slow, the
 * consumer's `runSpeculativeBatches`, and its claim / settle / release writes. Injected: the consumer's gate verdict
 * (one assertion failure). Time runs 30x faster for the consumer's lock waits only: a PATH `flock` divides the `-w`
 * it is given, so a 15 s wait takes 0.5 s and the 2 s push stands for a 60 s one.
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { chmodSync, existsSync, mkdirSync, readFileSync, writeFileSync } from 'node:fs'
import { dirname, join } from 'node:path'
import { test, type TestContext } from 'node:test'
import { setTimeout as delay } from 'node:timers/promises'
import {
  claimableTickets,
  criticalClaimable,
  dequeueReadyBatch,
} from '../scripts/lib/merge-train-queue.mjs'
import { applyBatchResults, releaseClaims } from '../scripts/lib/merge-train-settlement.mts'
import {
  type QueueClaim,
  type SpeculativeIo,
  runSpeculativeBatches,
} from '../scripts/lib/merge-train-speculative.mts'
import { QUEUE_CLI } from './helpers/force-land-fixture.ts'
import { FORCE_LAND_BRANCH, failedTicket } from './helpers/force-land-in-process.ts'
import { type SpawnAsyncResult, spawnAsync } from './helpers/spawn-async.ts'

const GATED = 'agents/gated'
const TIME_SCALE = 30
const FAILED_TEST = 'tests/tool.test.ts'

function script(file: string, body: string) {
  writeFileSync(file, `#!/usr/bin/env bash\n${body}\n`)
  chmodSync(file, 0o755)
}

/** One consumer cycle whose gate verdict arrives while a force-land's push into origin is running for `pushSec`. */
async function settleDuringPush(t: TestContext, pushSec: number) {
  const s = failedTicket(t, { 'scripts/tool.mts': 'export const a = 2\n' })
  const gatedSha = s.head(GATED, { 'tests/tool.test.ts': 'throw new Error("red")\n' })
  const root = dirname(s.repo)
  const doc = JSON.parse(readFileSync(s.queueFile, 'utf8'))
  const at = new Date().toISOString()
  doc.entries.push({
    ...{ branch: GATED, sha: gatedSha, state: 'queued', priority: 'normal', nonKernel: true },
    ...{ preEnqueue: { kind: 'verified' }, attempts: 0, infraFaults: 0 },
    ...{ enqueuedAt: at, updatedAt: at },
  })
  writeFileSync(s.queueFile, JSON.stringify(doc))

  const pushing = join(root, 'pushing')
  script(
    join(s.origin, 'hooks', 'pre-receive'),
    `cat >/dev/null; : >'${pushing}'; sleep ${pushSec}`,
  )
  const bin = join(root, 'bin')
  mkdirSync(bin)
  const flock = spawnSync('bash', ['-c', 'command -v flock'], { encoding: 'utf8' }).stdout.trim()
  script(
    join(bin, 'flock'),
    `if [ "$1" = -w ]; then w=$(awk "BEGIN{print $2/${TIME_SCALE}}"); shift 2; set -- -w "$w" "$@"; fi\n` +
      `exec '${flock}' "$@"`,
  )
  const path = process.env.PATH
  t.after(() => void (process.env.PATH = path))
  process.env.PATH = `${bin}:${path}`

  const logs: string[] = []
  const gateLog = join(s.stateDir, 'gated.log')
  writeFileSync(gateLog, `  FAIL ${FAILED_TEST} (1 unlisted / 1 cases, 12ms) — boom\n`)
  let forceLand: Promise<SpawnAsyncResult> | null = null
  const startForceLand = () => {
    const args = ['force-land', '--repo', s.repo, '--branch', FORCE_LAND_BRANCH, '--by', 'oncall']
    return spawnAsync(t, process.execPath, [QUEUE_CLI, ...args, '--reason', 'r'], {
      ...{ cwd: s.repo, env: s.env, signal: t.signal },
    })
  }
  const env = s.env
  const file = s.queueFile
  const io: SpeculativeIo = {
    // The head's gate is running when the operator force-lands; its red verdict comes while that push is in flight.
    runMergeBatch: async () => {
      forceLand = startForceLand()
      let over = false
      void forceLand.then(() => (over = true))
      while (!existsSync(pushing) && !over) await delay(5)
      return {
        ...{ base: 'main', baseSha: s.base, gateCalls: 1, landings: 0, elapsedMs: 0 },
        ...{ merged: [], failed: [GATED] },
        results: [
          {
            ...{ branch: GATED, status: 'GATE_FAILED', sha: gatedSha },
            ...{ outcome: 'violation', logPath: gateLog },
          },
        ],
      }
    },
    gate: async () => ({ ok: false }),
    selectMember: async () => ({ kind: 'unavailable', reason: 'loopback rig' }),
    buildTip: (_repo, onSha, branches) => ({ tip: onSha, included: branches }),
    revParse: () => s.base,
    treeOf: (_repo, sha) => sha,
    queue: {
      dequeueReadyBatch: o =>
        dequeueReadyBatch({ ...o, file, env, soloSlots: 4, max: 1 } as never) as QueueClaim[],
      claimableTickets: () => claimableTickets(file) as never,
      fitsNextBatch: () => true,
      criticalClaimable: (_f, scope) => criticalClaimable(file, scope),
      batchPassRate: () => ({ p: 0.9, samples: 10 }),
      releaseClaims: claims => releaseClaims(claims, { file }),
      applyBatchResults: (claims, rows, o) =>
        applyBatchResults(claims, rows as never, { ...o, file }),
    },
    redLockPath: join(s.stateDir, 'main-red.lock'),
    codeFreshness: { check: () => ({ stale: false }) } as SpeculativeIo['codeFreshness'],
    recordCriticalLane: () => {},
    pollMs: 5,
    log: line => void logs.push(line),
  }
  const fault = await runSpeculativeBatches({ repo: s.repo, base: 'main' }, {}, { file }, io).then(
    () => null,
    (err: unknown) => String(err),
  )
  assert.ok(forceLand, 'the consumer claimed and gated its ticket')
  const landed = await (forceLand as Promise<SpawnAsyncResult>)
  assert.equal(landed.status, 0, landed.stderr)
  assert.match(landed.stderr, /FORCE_LANDED branch=agents\/tool/)
  assert.equal(s.git(s.origin, 'rev-parse', 'main'), s.sha, 'the force-land reached origin')
  const entries: { branch: string; state: string; failure?: { logPath?: string } | null }[] =
    JSON.parse(readFileSync(file, 'utf8')).entries
  const ticket = entries.find(e => e.branch === GATED)
  const cleanupFaults = logs.filter(l => l.startsWith('HEAD_PASS_CLEANUP_FAILED'))
  return {
    got: { fault, cleanupFaults, state: ticket?.state, verdictLog: ticket?.failure?.logPath },
    kept: { fault: null, cleanupFaults: [], state: 'failed', verdictLog: gateLog },
  }
}

test('a consumer settles its gate verdict beside a quick force-land push', async t => {
  const { got, kept } = await settleDuringPush(t, 0)
  assert.deepEqual(got, kept)
})

test('a force-land push slower than the queue-lock wait never costs a consumer its gate verdict', async t => {
  const { got, kept } = await settleDuringPush(t, 2)
  assert.deepEqual(got, kept)
})
