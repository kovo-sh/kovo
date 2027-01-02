/**
 * Architecture Wave 3 Proposal C1 — Verification Stack Tightening & `agent-session.ts` Decomposition.
 *
 * Verifies (zero Docker, synthetic fixtures only):
 *  1. Prompt/instruction/guidance builders live in `src/server/agent-prompts.ts` and are not
 *     duplicated in `agent-session.ts` (no brittle hard-coded LOC pin here).
 *  2. Full re-export identity parity between `agent-prompts.ts` and `agent-session.ts` (zero
 *     broken external imports).
 *  3. Static source scans (v8 contamination, exhaustive switches, handle teardown) report a violation from the per-file
 *     findings cache too, and scan only a changed file again.
 */
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { test, type TestContext } from 'node:test'
import { fileURLToPath } from 'node:url'

import * as agentPrompts from '../src/server/runtime/agent/agent-prompts.ts'
import * as agentSession from '../src/server/runtime/agent/agent-session.ts'
import { runExhaustiveCheck } from '../scripts/check-exhaustive.ts'
import { evaluateHandleTeardown } from '../scripts/check-handle-teardown.ts'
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

/** A temp tree whose every file text holds a fresh id, so its first scan always misses the machine's shared store. */
function tree(t: TestContext): (rel: string, text: string) => string {
  const root = mkdtempSync(join(tmpdir(), 'cached-scans-'))
  t.after(() => rmSync(root, { recursive: true, force: true }))
  return (rel, text) => {
    mkdirSync(dirname(join(root, rel)), { recursive: true })
    writeFileSync(join(root, rel), `${text}// ${randomUUID()}\n`)
    return root
  }
}

test('C1.5: a cached contamination scan still reports the hit, and a changed file is scanned again', async t => {
  const put = tree(t)
  put('src/server/bad.ts', "const a = 'shipforge'\n")
  const root = put('src/server/clean.ts', 'const b = 1\n')
  const check = () => cacheDelta(() => scanSourceTreeForContamination(root, { moveLedger: EMPTY_MOVE_LEDGER }))

  const first = await check()
  assert.deepEqual([first.hits, first.misses], [0, 2])
  assert.deepEqual(first.result.hits.map(h => `${h.file}:${h.line} ${h.token}`), ['src/server/bad.ts:1 shipforge'])
  const second = await check()
  assert.deepEqual([second.hits, second.misses], [2, 0])
  assert.deepEqual(second.result.hits, first.result.hits)

  put('src/server/clean.ts', "const b = 'paygrid'\n")
  const edited = await check()
  assert.deepEqual([edited.hits, edited.misses], [1, 1])
  assert.deepEqual(edited.result.hits.map(h => h.token), ['shipforge', 'paygrid'])
})

test('check-exhaustive: cached violation, re-scan of a changed file, and of every file when a union changes', async t => {
  const put = tree(t)
  const partial =
    "export const f = (s: string) => { switch (s) { case 'on': return 1; case 'off': return 0 } }\n"
  put('src/clean.ts', 'export const x = 1\n')
  const rootDir = put('src/bad.ts', partial)
  const check = (...members: string[]) =>
    cacheDelta(() =>
      runExhaustiveCheck({
        rootDir,
        unions: [{ name: 'Power', sourceFile: 'src/power.ts', members }],
      }),
    )

  const first = await check('on', 'off', 'idle')
  assert.deepEqual([first.hits, first.misses], [0, 2])
  assert.deepEqual(
    first.result.violations.map(v => [v.file, v.missingMembers]),
    [['src/bad.ts', ['idle']]],
  )
  const second = await check('on', 'off', 'idle')
  assert.deepEqual([second.hits, second.misses], [2, 0])
  assert.deepEqual(second.result.violations, first.result.violations)

  put('src/clean.ts', partial)
  const edited = await check('on', 'off', 'idle')
  assert.deepEqual([edited.hits, edited.misses], [1, 1])
  assert.deepEqual(
    edited.result.violations.map(v => v.file),
    ['src/bad.ts', 'src/clean.ts'],
  )

  const wider = await check('on', 'off', 'idle', 'broken')
  assert.deepEqual([wider.hits, wider.misses], [0, 2])
  assert.deepEqual(wider.result.violations[0]!.missingMembers, ['idle', 'broken'])
})

test('check-handle-teardown: cached violation, re-scan of a changed file, baseline read fresh', async t => {
  const put = tree(t)
  const leak = 'setInterval(() => {}, 1000)\n'
  put('tests/clean.ts', 'export const x = 1\n')
  const rootDir = put('tests/leak.ts', leak)
  const check = (timers: Record<string, number>) =>
    cacheDelta(() =>
      evaluateHandleTeardown(
        rootDir,
        { 'HT-SERVER': {}, 'HT-SPAWN': {}, 'HT-TIMER': timers },
        EMPTY_MOVE_LEDGER,
      ),
    )

  const first = await check({})
  assert.deepEqual([first.hits, first.misses], [0, 2])
  assert.deepEqual(
    first.result.violations.map(v => v.lines),
    [['tests/leak.ts:1  setInterval(() => {}, 1000)']],
  )
  const second = await check({})
  assert.deepEqual([second.hits, second.misses], [2, 0])
  assert.deepEqual(second.result.violations, first.result.violations)
  assert.equal((await check({ 'tests/leak.ts': 1 })).result.ok, true)

  put('tests/clean.ts', leak)
  const edited = await check({})
  assert.deepEqual([edited.hits, edited.misses], [1, 1])
  assert.deepEqual(
    edited.result.violations.map(v => v.group),
    [['tests/clean.ts'], ['tests/leak.ts']],
  )
})
