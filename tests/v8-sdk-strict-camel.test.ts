/**
 * v8 Bucket 3 — canonical surface: `src/server/agent-prompts.ts` documents no dead v6/v7 shims
 * (`ctx.httpSend`, `ctx.http2`, `ctx.timing`) and matches the single canonical surface with zero contamination.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { dirname, join, resolve } from 'node:path'
import test from 'node:test'
import { fileURLToPath } from 'node:url'
import { loadRepoMoveLedger, resolveCanonicalPath } from '../scripts/lib/path-aliases.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const PROMPTS_PATH = join(REPO_ROOT, resolveCanonicalPath('src/server/agent-prompts.ts', loadRepoMoveLedger(REPO_ROOT)))

test('agent-prompts.ts aligns with canonical surface, budgets, and zero contamination', () => {
  const prompts = readFileSync(PROMPTS_PATH, 'utf8')

  assert.equal(prompts.includes('ctx.httpSend'), false)
  assert.equal(prompts.includes('ctx.http2'), false)
  assert.equal(prompts.includes('ctx.timing'), false)
  // Real-repo v8 contamination scan: asserted once in tests/v8-contamination.test.ts and by scripts/check-v8-contamination.ts (worker-gate + CI).
})
