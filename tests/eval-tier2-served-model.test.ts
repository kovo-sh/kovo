/**
 * Rung 1 (`<5s`, `$0`, no Docker, no real model): `scripts/eval-tier2-stratified-live.mts` records which provider, profile and
 * model answered each trial. The real script runs as a process over a loopback model whose first profile runs out of quota in
 * the middle of the first conversation; what it recorded must outlive its deleted `work/` folder.
 */
import { statedAs } from './helpers/stated-verdict.ts'
import assert from 'node:assert/strict'
import { existsSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test, type TestContext } from 'node:test'
import type { LiveReport } from '../scripts/eval-tier2-stratified-live.mts'
import { promptAwarePolicy } from '../scripts/lib/synth-llm/policies.ts'
import { createSynthLlmServer, DEFAULT_SYNTH_SESSION } from '../scripts/lib/synth-llm/server.ts'
import {
  censusOf,
  decodeRecordedReplies,
  loadScreenCases,
} from '../scripts/lib/tier2-stratified-census.mts'
import type { ServedModel } from '../scripts/lib/tier2-served-models.mts'
import type { Trial } from '../scripts/lib/tier2-stratified-report.mts'
import { Store } from '../src/server/store.ts'
import { KEY, LOCKED, OTHER, presetOperator } from './helpers/model-preset-operator.ts'
import { spawnAsync } from './helpers/spawn-async.ts'

const ROOT = join(import.meta.dirname, '..')
const SCRIPT = join(ROOT, 'scripts/eval-tier2-stratified-live.mts')
const CASES = loadScreenCases(null)
  .filter(c => c.stratum === 'g4_open')
  .slice(0, 2)

const script = (t: TestContext, ...args: string[]) =>
  spawnAsync(t, process.execPath, [SCRIPT, ...args], {
    cwd: ROOT,
    env: { ...process.env, KOVO_ALLOW_LOCAL_MODEL: '1', KOVO_CREDENTIALS_DIR: undefined },
    signal: t.signal,
  })

function scratch(t: TestContext): string {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-served-model-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  return dir
}

/** The ids the operator store holds of the profile that calls `model`. */
function servedModelOf(dataDir: string, model: string): ServedModel {
  const store = new Store(dataDir, { autoRecover: false })
  try {
    const row = store.modelProfileRows.list().find(r => r.model === model)
    assert.ok(row)
    return { providerId: String(row.providerId), profileId: row.id, model }
  } finally {
    store.close()
  }
}

test('each trial names every model that served it, in order, after a change of provider', async t => {
  const dir = scratch(t)
  const verdict = { reasoning: 'Restricted.', ...statedAs('open'), citations: [] }
  let askedOther = 0
  const server = await createSynthLlmServer({
    seed: 'served-model',
    policy: promptAwarePolicy(({ body }) => {
      // The first profile answers one turn without a verdict, then refuses every request for good.
      if ((body as { model?: unknown }).model === OTHER) {
        const text = { kind: 'text', text: 'Still reading.' } as const
        return ++askedOther === 1 ? text : { ...text, faults: { http: { kind: 'http_429_quota' } } }
      }
      return { kind: 'tool_calls', calls: [{ name: 'submit_verdict', arguments: verdict }] }
    }),
  })
  t.after(() => server.close())
  const { dataDir } = await presetOperator(dir, server.baseUrlFor(DEFAULT_SYNTH_SESSION))
  const out = join(dir, 'out')
  const ran = await script(
    t,
    ...['--live', '--model-preset', 'other', '--concurrency', '1', '--data-dir', dataDir],
    ...['--cases', CASES.map(c => c.item.id).join(','), '--out-dir', out],
  )
  assert.equal(ran.status, 1, `a partial corpus is never a pass\n${ran.stderr}`)
  assert.ok(askedOther > 1, 'the first profile was asked again and refused')
  assert.equal(existsSync(join(out, 'work')), false)

  const [first, second] = [OTHER, LOCKED].map(model => servedModelOf(dataDir, model))
  const jsonl = readFileSync(join(out, 'trials.jsonl'), 'utf8')
  const trials = jsonl
    .trim()
    .split('\n')
    .map(line => JSON.parse(line) as Trial & { served: unknown })
  assert.deepEqual(
    trials.map(({ outcome, served }) => [outcome, served]),
    [
      ['acquitted', [first, second]],
      ['acquitted', [second]],
    ],
  )
  const reportJson = readFileSync(join(out, 'report.json'), 'utf8')
  const counts = [
    { ...first, trials: 1 },
    { ...second, trials: 2 },
  ]
  const { served } = JSON.parse(reportJson) as LiveReport
  assert.deepEqual(served, { combinations: counts, servedByNone: 0 })
  for (const written of [jsonl, reportJson, readFileSync(join(out, 'summary.md'), 'utf8')])
    assert.ok(!written.includes(KEY))

  const { replies } = censusOf(CASES, decodeRecordedReplies(jsonl))
  assert.deepEqual(replies?.served, { combinations: counts, servedByNone: 0, notRecorded: 0 })
})

test('--census says "not recorded" for the trials of an older file, and refuses a malformed record', async t => {
  const file = join(scratch(t), 'trials.jsonl')
  const [old, unserved] = CASES.map(({ key }) => ({ key, arm: 'basis_enum', reply: null }))
  const jsonl = [old, { ...unserved, served: [] }].map(trial => JSON.stringify(trial)).join('\n')
  const { replies } = censusOf(CASES, decodeRecordedReplies(jsonl))
  assert.deepEqual(replies?.served, { combinations: [], servedByNone: 1, notRecorded: 1 })

  writeFileSync(file, `${jsonl}\n`)
  const ran = await script(t, '--census', '--trials', file)
  assert.equal(ran.status, 0, ran.stderr)
  assert.match(ran.stdout, /served by: no model 1, not recorded 1/)

  for (const served of [null, 'p', [{ profileId: 'p' }], [null]])
    assert.throws(
      () => decodeRecordedReplies(JSON.stringify({ ...old, served })),
      /trials line 1: a malformed served field/,
    )
})
