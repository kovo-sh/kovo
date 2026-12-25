/**
 * Audit sign-off tracking follows the resolved model: every dispatch alias that runs claude-opus-5-6 enters the
 * unverified-audit ledger, and no other model does. `MODEL_MAP` (kovo-dispatch.mjs) is the source of truth, so
 * re-pinning or adding an alias there without updating the ledger's resolution fails here.
 */
import assert from 'node:assert/strict'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join, resolve } from 'node:path'
import { type TestContext, describe, test } from 'node:test'
import { pathToFileURL } from 'node:url'
import { recordAuditDeliveries } from '../scripts/lib/kovo-dispatch-signoff.mts'
import { main } from '../scripts/pending-signoffs.mts'

const OPUS56 = 'claude-opus-5-6'
const DISPATCH = resolve(import.meta.dirname, '..', 'scripts', 'kovo-dispatch.mjs')
const { MODEL_MAP, resolveModel } = (await import(pathToFileURL(DISPATCH).href)) as {
  MODEL_MAP: Record<string, { expectedModel: string }>
  resolveModel(model: string): { expectedModel: string }
}

/** Deliver one clean research row on `model`; return the models the ledger CLI then lists as unverified. */
function trackedModels(t: TestContext, model: string, mode = 'research'): string[] {
  const dir = mkdtempSync(join(tmpdir(), 'opus56-audit-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const env = { HOME: dir, KOVO_PENDING_SIGNOFFS_PATH: join(dir, 'pending-signoffs.jsonl') }
  const said: string[] = []
  recordAuditDeliveries([{ stream: 'a', mode, model, exit: 0, out: join(dir, 'a.md') }], {
    env,
    say: l => said.push(l),
  })
  let stdout = ''
  const code = main(['overdue', '--minutes', '0', '--json'], {
    env,
    cwd: dir,
    now: () => new Date(Date.now() + 60_000).toISOString(),
    stdout: { write: (s: string) => (stdout += s) },
    stderr: { write: (s: string) => said.push(s) },
  })
  assert.ok(!said.some(l => l.includes('FAILED')), `exit ${code}: ${said.join('\n')}`)
  const rows = JSON.parse(stdout) as { reason: string; record: { model: string } }[]
  assert.ok(rows.every(r => r.reason === 'audit_unverified'))
  return rows.map(r => r.record.model)
}

describe('Opus 5.6 audit sign-off tracks the resolved model', () => {
  for (const alias of ['opus', 'opus-cyber', 'opus-56', 'opus-cyber-56'])
    test(`${alias} research is an unverified audit`, t => {
      assert.equal(resolveModel(alias).expectedModel, OPUS56)
      assert.deepEqual(trackedModels(t, alias), [alias])
      assert.deepEqual(trackedModels(t, alias, 'implement'), [])
    })

  test('the pinned model id is tracked too', t => {
    assert.deepEqual(trackedModels(t, OPUS56), [OPUS56])
  })

  for (const control of ['fable', 'fable-cyber', 'neon', 'gemini-4-neon', 'astra', 'sol-fast'])
    test(`${control} research is never tracked`, t => {
      assert.notEqual(resolveModel(control).expectedModel, OPUS56)
      assert.deepEqual(trackedModels(t, control), [])
    })

  test('every MODEL_MAP alias is tracked exactly when it resolves to Opus 5.6', t => {
    for (const [alias, { expectedModel }] of Object.entries(MODEL_MAP))
      assert.deepEqual(trackedModels(t, alias), expectedModel === OPUS56 ? [alias] : [], alias)
  })
})
