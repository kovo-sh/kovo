/**
 * A Claude CLI update re-pointed the `opus` alias at a newer model, so every plain Opus worker launched with
 * `--model opus` stopped at once on model-mismatch:init. dispatch-worker must launch Claude with the full expected
 * model id, never the alias.
 */
import assert from 'node:assert/strict'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test } from 'node:test'

const { buildPlan, DEFAULT_EXPECTED_MODEL, parseArgs } = (await import(
  new URL('../scripts/dispatch-worker.mjs', import.meta.url).href
)) as {
  buildPlan: (
    opts: unknown,
    deps: { worktree: string; prompt: string; opencodeAvailable: boolean },
  ) => { action: string; args: string[] }
  DEFAULT_EXPECTED_MODEL: string
  parseArgs: (argv: string[]) => unknown
}

test('plain opus launches claude with the full expected model id, not the alias', t => {
  const worktree = mkdtempSync(join(tmpdir(), 'dw-model-pin-'))
  t.after(() => rmSync(worktree, { recursive: true, force: true }))
  const opts = parseArgs([
    '--mode',
    'implement',
    '--model',
    'opus',
    '--worktree',
    worktree,
    '--prompt',
    'x',
  ])
  const plan = buildPlan(opts, { worktree, prompt: 'x', opencodeAvailable: false })
  assert.equal(plan.action, 'spawn-claude')
  assert.equal(plan.args[plan.args.indexOf('--model') + 1], DEFAULT_EXPECTED_MODEL)
  assert.equal(plan.args.includes('opus'), false)
})
