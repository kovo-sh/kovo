/**
 * Architecture Wave 3 Proposal C1 — Verification Stack Tightening & `agent-session.ts` Decomposition.
 *
 * Verifies (zero Docker, synthetic fixtures only):
 *  1. Prompt/instruction/guidance builders live in `src/server/agent-prompts.ts` and are not
 *     duplicated in `agent-session.ts` (no brittle hard-coded LOC pin here).
 *  2. Full re-export identity parity between `agent-prompts.ts` and `agent-session.ts` (zero
 *     broken external imports).
 */
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { test } from 'node:test'
import { fileURLToPath } from 'node:url'

import * as agentPrompts from '../src/server/runtime/agent/agent-prompts.ts'
import * as agentSession from '../src/server/runtime/agent/agent-session.ts'
import { scanSourceTreeForContamination } from '../scripts/check-v8-contamination.ts'
import { EMPTY_MOVE_LEDGER, loadRepoMoveLedger, resolveCanonicalPath } from '../scripts/lib/path-aliases.ts'
import { cacheDelta } from './helpers/static-check-cache-delta.ts'

const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')

// This suite only pins the structural prompt-builder ownership split (never a LOC ceiling).
test('C1.1: agent-prompts.ts owns prompt builders and agent-session.ts does not duplicate them', () => {
  const sessionSource = readFileSync(join(REPO_ROOT, resolveCanonicalPath('src/server/agent-session.ts', loadRepoMoveLedger(REPO_ROOT))), 'utf8')
  const promptsSource = readFileSync(join(REPO_ROOT, resolveCanonicalPath('src/server/agent-prompts.ts', loadRepoMoveLedger(REPO_ROOT))), 'utf8')

  for (const decl of [
    'export const coordinatorInstructions',
    'export function coordinatorPrompt(',
  ]) {
    assert.ok(promptsSource.includes(decl), `agent-prompts.ts must own ${decl}`)
    assert.ok(!sessionSource.includes(decl), `agent-session.ts must not duplicate ${decl}`)
  }
})

test('C1.2: agent-session.ts maintains strict re-export identity parity with agent-prompts.ts', () => {
  const sharedSymbols = [
    'coordinatorPrompt',
  ] as const

  for (const name of sharedSymbols) {
    assert.ok(name in agentPrompts, `agent-prompts.ts missing ${name}`)
    assert.ok(name in agentSession, `agent-session.ts missing re-export ${name}`)
    assert.equal(
      (agentSession as Record<string, unknown>)[name],
      (agentPrompts as Record<string, unknown>)[name],
      `agent-session.ts must re-export ${name} directly from agent-prompts.ts`,
    )
  }
})

test('C1.5: the source tree has zero v8 contamination', () => {
  const scan = scanSourceTreeForContamination(REPO_ROOT)
  assert.equal(scan.ok, true, `v8 contamination hits: ${JSON.stringify(scan.hits)}`)
})

test('C1.5: a cached contamination scan still reports the hit, and a changed file is scanned again', async t => {
  const root = mkdtempSync(join(tmpdir(), 'v8-contamination-cache-'))
  t.after(() => rmSync(root, { recursive: true, force: true }))
  mkdirSync(join(root, 'src/server'), { recursive: true })
  const put = (name: string, text: string) =>
    writeFileSync(join(root, 'src/server', name), `${text}// ${randomUUID()}\n`)
  put('bad.ts', "const a = 'shipforge'\n")
  put('clean.ts', 'const b = 1\n')
  const check = () => cacheDelta(() => scanSourceTreeForContamination(root, { moveLedger: EMPTY_MOVE_LEDGER }))

  const first = await check()
  assert.deepEqual([first.hits, first.misses], [0, 2])
  assert.deepEqual(first.result.hits.map(h => `${h.file}:${h.line} ${h.token}`), ['src/server/bad.ts:1 shipforge'])
  const second = await check()
  assert.deepEqual([second.hits, second.misses], [2, 0])
  assert.deepEqual(second.result.hits, first.result.hits)

  put('clean.ts', "const b = 'paygrid'\n")
  const edited = await check()
  assert.deepEqual([edited.hits, edited.misses], [1, 1])
  assert.deepEqual(edited.result.hits.map(h => h.token), ['shipforge', 'paygrid'])
})
