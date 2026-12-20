/**
 * The pool approval preflight pins KOVO_CONTRACT_BASE to the gate base: the node's job script exports it as the review
 * HEAD, and worker-gate prefers it for contract-change / verdict-flip (base === HEAD skips both). Real `bash` runs the
 * exact node-side command against a stand-in worker-gate.sh that echoes the bases it sees.
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test } from 'node:test'
import { poolPreflightCommand } from '../scripts/lib/kernel-review-pool-preflight.mts'

const BASE = 'b'.repeat(40)
const HEAD = 'h'.repeat(40)

test('the pool preflight command runs the gate with KOVO_CONTRACT_BASE = the gate base, never the head', t => {
  const dir = mkdtempSync(join(tmpdir(), 'pool-preflight-base-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  mkdirSync(join(dir, 'scripts'))
  writeFileSync(
    join(dir, 'scripts', 'worker-gate.sh'),
    'echo "gate=$KOVO_GATE_BASE_REF contract=$KOVO_CONTRACT_BASE args=$*"\n',
  )
  const r = spawnSync('bash', ['-c', poolPreflightCommand(BASE, 5_000)], {
    cwd: dir,
    encoding: 'utf8',
    // The node job script's export (scripts/pool-scheduler.mjs): KOVO_CONTRACT_BASE=$BASE_SHA = the review head.
    env: { ...process.env, KOVO_CONTRACT_BASE: HEAD, KOVO_GATE_BASE_REF: HEAD },
  })
  assert.equal(r.status, 0, r.stderr)
  assert.equal(r.stdout.trim(), `gate=${BASE} contract=${BASE} args=--preflight`)
})
