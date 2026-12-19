/**
 * The dispatch-worker velocity preamble states the honest self-check runtime (~60-90s + a 600000ms tool timeout), the
 * repo's only test runner (`node --test`, never vitest), the INCONCLUSIVE hand-off, the coordinator-owned checks a
 * worker must not re-run, and a sim-gate step that is conditional on sim / kernel-prop / chaos / kernel paths.
 */
import { test } from 'node:test'
import assert from 'node:assert/strict'
import { buildVelocityPreamble } from '../scripts/lib/dispatch-velocity-preamble.mts'

const preamble = (hasSelfCheck: boolean) =>
  buildVelocityPreamble({
    worktree: '/wt',
    readFile: p => {
      if (hasSelfCheck && p.endsWith('scripts/worker-self-check.sh')) return '#!/usr/bin/env bash\n'
      throw new Error(`ENOENT ${p}`)
    },
  }).text

test('self-check checkout: honest runtime, node --test only, INCONCLUSIVE hand-off, coordinator-owned checks', () => {
  const text = preamble(true)
  assert.doesNotMatch(text, /~15s/)
  assert.match(text, /worker-self-check\.sh --fix` takes ~60-90s: run it with Bash `timeout: 600000`/)
  assert.match(text, /This repo uses `node --test <file>` \(NEVER `npx vitest run`\)/)
  assert.deepEqual(text.match(/vitest/g), ['vitest'], 'vitest appears only in the NEVER rule')
  assert.match(text, /final `INCONCLUSIVE` line \(static ratchets exit 75 = no verdict, deferred to the merge gate\)/)
  for (const check of ['check-contract-change', 'check-kis-flips', 'check-kernel-review'])
    assert.match(text, new RegExp(`coordinator-owned \`--base main\` checks \\(.*\`${check}\``))
})

test('sim-gate is conditional on sim / kernel-prop / chaos / kernel paths in both checkout shapes', () => {
  for (const text of [preamble(true), preamble(false)]) {
    assert.match(
      text,
      /\+ `bash scripts\/sim-gate\.sh` ONLY when the diff touches `tests\/sim\/`, `tests\/kernel-prop\/`, `tests\/chaos\/`/,
    )
    assert.doesNotMatch(text, /\+ `bash scripts\/sim-gate\.sh`\./, 'never an unconditional sim-gate step')
  }
})
