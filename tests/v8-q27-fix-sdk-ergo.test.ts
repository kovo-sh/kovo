/**
 * v8 Queue #27 — documented recipe accuracy in `agent-prompts.ts` (Defect #3 from #391).
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { dirname, join, resolve } from 'node:path'
import test from 'node:test'
import { fileURLToPath } from 'node:url'
import { loadRepoMoveLedger, resolveCanonicalPath } from '../scripts/lib/path-aliases.ts'

const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')

test('agent-prompts recipes use valid derived-secret kinds and object-form prove_composite', () => {
  const prompts = readFileSync(join(REPO_ROOT, resolveCanonicalPath('src/server/agent-prompts.ts', loadRepoMoveLedger(REPO_ROOT))), 'utf8')
  // Invalid 'signing_material' must not appear in agent prompts.
  assert.equal(prompts.includes('signing_material'), false, 'agent-prompts.ts must not reference invalid kind signing_material')
  assert.equal(prompts.includes('prove_composite(replayMode='), false, 'agent-prompts.ts must pass object to prove_composite')
  // Real-repo v8 contamination scan: asserted once in tests/v8-contamination.test.ts and by scripts/check-v8-contamination.ts (worker-gate + CI).
})
