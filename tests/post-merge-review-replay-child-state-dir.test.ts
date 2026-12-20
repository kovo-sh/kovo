/**
 * pmr-24a82a95e673: `check-post-merge-review.mts --replay-errors --state-dir X` claims a `kernel-<id>` review in X's
 * ledger, and the kernel child (kernel-post-merge-review.mts) reads and writes its ledger at the `gate` location of
 * its env (`resolveStateDir(env)`). The kernel replay must hand X on through that env (KOVO_GATE_STATE_DIR = X), so
 * the child finds the claim and ledgers its outcome in X, even when the replaying shell's own gate dir differs.
 * Spawn is injected (no reviewer, pool or network); the kernel preflight reads a `systemctl` PATH shim.
 */
import assert from 'node:assert/strict'
import type { spawn } from 'node:child_process'
import { EventEmitter } from 'node:events'
import { chmodSync, existsSync, mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { delimiter, join } from 'node:path'
import { test } from 'node:test'
import { main } from '../scripts/check-post-merge-review.mts'
import {
  type LedgerRecord,
  appendLedger,
  foldLedger,
  ledgerPath,
  readLedger,
  resolveStateDir,
} from '../scripts/lib/post-merge-review-ledger.mts'

const [BASE, HEAD, PENDING] = ['a', 'b', 'c'].map(c => c.repeat(40)) as [string, string, string]
const KERNEL_ID = 'kernel-r305-sd'
const STRIP_ENV = [
  'ANTHROPIC_API_KEY',
  'ANTHROPIC_AUTH_TOKEN',
  'CLAUDE_CODE_OAUTH_TOKEN',
  'CLAUDE_CODE_USE_BEDROCK',
  'CLAUDE_CODE_USE_VERTEX',
  'CLAUDE_CODE_USE_FOUNDRY',
  'CLAUDE_CONFIG_DIR',
  'KOVO_COMPUTE_POOL',
  'KOVO_CYBER_ENV_FILE',
  'KOVO_OPUS_REVIEW_LOCAL',
  'KOVO_REVIEW_QUEUE_FILE',
  'NODE_TEST_CONTEXT',
]

test('a kernel replay with an explicit --state-dir ledgers the child outcome in that dir, not the env gate dir', async t => {
  const dir = mkdtempSync(join(tmpdir(), 'pmr-replay-sd-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const envGate = join(dir, 'env-gate')
  const explicit = join(dir, 'explicit-state')
  const bin = join(dir, 'bin')
  for (const d of [envGate, explicit, bin]) mkdirSync(d, { recursive: true })
  const shim = (name: string, body: string) => {
    writeFileSync(join(bin, name), `#!/bin/sh\n${body}\n`)
    chmodSync(join(bin, name), 0o755)
  }
  shim('systemctl', `printf 'LoadState=loaded\\nEnvironment=PATH=${bin}\\n'`)
  shim('claude', 'exit 0')
  const env: NodeJS.ProcessEnv = { ...process.env }
  for (const k of STRIP_ENV) delete env[k]
  Object.assign(env, {
    PATH: `${bin}${delimiter}${process.env.PATH ?? ''}`,
    HOME: dir,
    KOVO_STATE_DIR: join(dir, 'state'),
    KOVO_GATE_STATE_DIR: envGate,
    // Presence only: the route check never reads the value.
    ANTHROPIC_API_KEY: 'presence-only',
  })
  const range = { reviewId: KERNEL_ID, base: BASE, head: HEAD, landed: [PENDING] }
  const ts = '2026-12-20T09:00:00.000Z'
  const seeded: LedgerRecord[] = [
    { kind: 'review_started', ...range, ts, backstopSec: 60, reviewer: null },
    {
      ...{ kind: 'review_error', ...range, ts, reason: 'orphaned' },
      ...{ errorClass: 'review_orphaned', gateFailures: [] },
    },
  ]
  appendLedger(ledgerPath(explicit), seeded)

  const childEnvs: NodeJS.ProcessEnv[] = []
  const spawnChild = ((_cmd: string, _args: string[], opts: { env: NodeJS.ProcessEnv }) => {
    childEnvs.push(opts.env)
    // The real kernel child ledgers its terminal row at resolveStateDir(its env).
    appendLedger(ledgerPath(resolveStateDir(opts.env)), [
      {
        ...{ kind: 'review_error', ...range, ts: new Date().toISOString() },
        ...{ reason: 'pool fuzz infra fault', errorClass: 'review_failed', gateFailures: [] },
      },
    ])
    const child = Object.assign(new EventEmitter(), { unref: () => {}, pid: 4242 })
    setImmediate(() => child.emit('close', 1, null))
    return child
  }) as unknown as typeof spawn
  const scopeProbe = () => ({
    env: {},
    run: () => ({ status: 1, stdout: '', stderr: '' }),
    platform: 'darwin' as const,
  })
  const queue = join(dir, 'train-queue.json')
  const argv = ['--replay-errors', '--state-dir', explicit, '--queue', queue, '--concurrency', '1']
  await main(argv, env, { spawnChild, scopeProbe })

  assert.equal(childEnvs.length, 1)
  assert.equal(resolveStateDir(childEnvs[0]), explicit, 'the child resolves the replay --state-dir')
  assert.ok(!existsSync(ledgerPath(envGate)), 'nothing ledgered in the env gate dir')
  const rv = foldLedger(readLedger(ledgerPath(explicit)).records).reviews.find(
    r => r.reviewId === KERNEL_ID,
  )
  assert.equal(rv?.errorClass, 'review_failed', 'the child outcome lands in the claimed ledger')
  assert.doesNotMatch(rv?.reason ?? '', /REPLAY_CHILD_NO_OUTCOME/)
})
