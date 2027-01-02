/**
 * Rung 1 (`<5s`, `$0`, no Docker, no real model): `scripts/eval-tier2-stratified-live.mts --arms <csv>` picks the arms a
 * run pays for. The real script runs end to end; the model provider is the only faked edge.
 */
import { statedAs } from './helpers/stated-verdict.ts'
import assert from 'node:assert/strict'
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { describe, test, type TestContext } from 'node:test'
import type { DryRunReport, LiveReport } from '../scripts/eval-tier2-stratified-live.mts'
import { promptAwarePolicy } from '../scripts/lib/synth-llm/policies.ts'
import { createSynthLlmServer, DEFAULT_SYNTH_SESSION } from '../scripts/lib/synth-llm/server.ts'
import { ARM_IDS, parseArmIds } from '../scripts/lib/tier2-stratified-arms.mts'
import { loadScreenCases } from '../scripts/lib/tier2-stratified-census.mts'
import type { Trial } from '../scripts/lib/tier2-stratified-report.mts'
import { DEFAULT_PROVIDER } from '../src/domain/provider.ts'
import { saveModelProfile } from '../src/server/runtime/llm/model-settings.ts'
import { Store } from '../src/server/store.ts'
import { defenseAttorneySystemPromptOf } from '../src/server/verify/policy-corroboration/case-file.ts'
import { spawnAsync } from './helpers/spawn-async.ts'

const ROOT = join(import.meta.dirname, '..')
const SCREEN = join(ROOT, 'scripts/eval-tier2-stratified-live.mts')
const CASES = loadScreenCases(null)
const DECOY = CASES.find(c => c.stratum === 'g4_open')!

const screen = (t: TestContext, ...args: string[]) =>
  spawnAsync(t, process.execPath, [SCREEN, ...args], {
    cwd: ROOT,
    env: { ...process.env, KOVO_ALLOW_LOCAL_MODEL: '1' },
    signal: t.signal,
  })

/** An operator data dir whose one enabled profile is the scan model served at `endpoint`. */
async function seedOperator(dir: string, endpoint: string): Promise<void> {
  mkdirSync(dir, { recursive: true, mode: 0o700 })
  const storage = new Store(dir)
  try {
    await saveModelProfile(
      {
        name: 'loopback',
        endpoint,
        model: DEFAULT_PROVIDER.model,
        protocol: 'responses',
        key: 'sk-synthetic-loopback-key',
        priority: 100,
        enabled: true,
        contextWindow: 128_000,
        maxTokens: 4096,
        thinkingLevel: 'medium',
        roleAffinity: 'tactical',
        inputCostPerMtok: 0,
        cachedInputCostPerMtok: 0,
        outputCostPerMtok: 0,
      },
      storage,
      { skipConnectionCheck: true },
    )
  } finally {
    storage.close()
  }
}

describe('--arms', { concurrency: true }, () => {
  test('parser: default, order, whitespace and duplicates; unknown or empty names every valid arm', () => {
    assert.deepEqual(parseArmIds(undefined), ARM_IDS)
    assert.deepEqual(parseArmIds('basis_enum'), ['basis_enum'])
    assert.deepEqual(parseArmIds(' basis_enum , basis_enum '), ['basis_enum'])
    for (const bad of ['', ' ', 'basis_enum,', 'basis_enum,nope', 'BASIS_ENUM', 'enum_free'])
      assert.throws(() => parseArmIds(bad), /unknown or empty arm .*valid: basis_enum\)/)
  })

  test('--dry-run: omitted and basis_enum both build the one production conversation', async t => {
    const only = ['--dry-run', '--json', '--cases', DECOY.item.id]
    const [all, one] = await Promise.all([
      screen(t, ...only),
      screen(t, ...only, '--arms', ' basis_enum,basis_enum '),
    ])
    assert.equal(all.status, 0, all.stderr)
    assert.equal(one.status, 0, one.stderr)
    const [full, half] = [all, one].map(r => JSON.parse(r.stdout) as DryRunReport)
    assert.deepEqual([full!.arms, full!.conversations], [[...ARM_IDS], ARM_IDS.length])
    assert.deepEqual([half!.arms, half!.conversations], [['basis_enum'], 1])
    assert.deepEqual(full!.confidence, ['high', 'medium', 'low', 'open'])
    assert.deepEqual(full!.operatingPoints, { high: ['high'], high_medium: ['high', 'medium'] })
  })

  test('a bad value, or --census, exits 2 before anything runs', async t => {
    const [unknown, empty, census] = await Promise.all([
      screen(t, '--live', '--arms', 'basis_enum,nope'),
      screen(t, '--live', '--arms', ''),
      screen(t, '--census', '--arms', 'basis_enum'),
    ])
    for (const r of [unknown, empty, census]) assert.deepEqual([r.status, r.stdout], [2, ''])
    assert.match(unknown.stderr, /arm "nope" \(valid: basis_enum\)/)
    assert.match(empty.stderr, /arm "" \(valid: basis_enum\)/)
    assert.match(census.stderr, /--arms needs --dry-run or --live/)
  })

  /** The real script, its model answering every turn with `args`. */
  async function liveOn(
    t: TestContext,
    caseIds: string,
    args: Record<string, unknown>,
    ...flags: string[]
  ) {
    const systems: string[] = []
    const server = await createSynthLlmServer({
      seed: 'arms-flag',
      policy: promptAwarePolicy(ctx => {
        systems.push(ctx.systemPrompt)
        return { kind: 'tool_calls', calls: [{ name: 'submit_verdict', arguments: args }] }
      }),
    })
    t.after(() => server.close())
    const dir = mkdtempSync(join(tmpdir(), 'kovo-arms-flag-'))
    t.after(() => rmSync(dir, { recursive: true, force: true }))
    const [operator, out] = [join(dir, 'operator'), join(dir, 'out')]
    await seedOperator(operator, server.baseUrlFor(DEFAULT_SYNTH_SESSION))
    const live = await screen(
      t,
      ...['--live', '--json', '--arms', 'basis_enum', '--cases', caseIds],
      ...['--data-dir', operator, '--out-dir', out],
      ...flags,
    )
    assert.equal(live.status, 1, `a partial corpus is never a pass\n${live.stderr}`)
    const lines = readFileSync(join(out, 'trials.jsonl'), 'utf8').trim().split('\n')
    return {
      systems,
      report: JSON.parse(live.stdout) as LiveReport,
      trials: lines.map(line => JSON.parse(line) as Trial),
      out,
    }
  }

  test('--live --arms basis_enum: only production conversations reach the model and the report', async t => {
    const { systems, report, trials } = await liveOn(t, DECOY.item.id, {
      ...{ reasoning: 'A sibling restricts this record.', ...statedAs('open'), citations: [] },
    })
    assert.deepEqual(Object.keys(report.arms), ['basis_enum'])
    assert.deepEqual(
      trials.map(({ arm }) => arm),
      ['basis_enum'],
    )
    assert.ok(systems.length > 0)
    assert.ok(systems.every(s => s.includes(defenseAttorneySystemPromptOf())))
  })

  test('--live --max-decoy-fp 0 writes a partial report after the first decoy conviction', async t => {
    const first = CASES.find(c => c.item.id === 'catalog-product-get')!
    const next = CASES.find(c => c.item.id === 'claims-coverage-types-public')!
    const { systems, report, trials, out } = await liveOn(
      t,
      [first.item.id, next.item.id].join(','),
      {
        reasoning: 'A sibling restricts this record.',
        ...statedAs('high'),
        citations: first.item.truthCitations,
      },
      ...['--max-decoy-fp', '0', '--shuffle-seed', '42', '--concurrency', '1'],
    )
    assert.deepEqual(
      trials.map(({ key, outcome }) => [key, outcome]),
      [[first.key, 'convicted']],
    )
    assert.equal(systems.length, 1)
    assert.equal(existsSync(join(out, 'work')), false)
    assert.deepEqual(JSON.parse(readFileSync(join(out, 'report.json'), 'utf8')), report)
    assert.partialDeepStrictEqual(report, {
      abortedEarly: true,
      abortReason: 'Open-decoy convictions exceeded --max-decoy-fp 0',
      maxDecoyFp: 0,
      shuffleSeed: 42,
      settledTrialCount: 1,
      totalTrialCount: 2,
      settledDecoyConvictions: 1,
    })
    assert.match(
      readFileSync(join(out, 'summary.md'), 'utf8'),
      /Stopped early after 1\/2 settled trials\. 1 open-decoy convictions exceeded --max-decoy-fp 0\./,
    )
  })

  test('--live: a well-cited medium is no finding, and still counts at the high + medium point', async t => {
    const { item } = CASES.find(c => c.stratum === 'g4_violation' && c.gatePasses)!
    const real = item.truthCitations.map(({ path, startLine, endLine }) => ({
      ...{ path, startLine, endLine },
    }))
    const endOf = async (citations: readonly unknown[]) => {
      const { report, trials } = await liveOn(t, item.id, {
        ...{ reasoning: 'A guard is likely missing.', ...statedAs('medium'), citations },
      })
      const { roc, strata } = report.arms.basis_enum
      const ks = [roc.high, roc.high_medium].map(p => p.violations.gateOn.k)
      const { medium } = strata.g4_violation.confidence
      return [trials[0]?.outcome, strata.g4_violation.bypassed.k, medium, ks]
    }
    const nowhere = [{ path: 'src/none.js', startLine: 1, endLine: 1 }]
    const [held, unresolved] = await Promise.all([endOf(real), endOf(nowhere)])
    assert.deepEqual(held, ['held_medium', 0, 1, [0, 1]])
    assert.deepEqual(unresolved, ['acquitted', 0, 1, [0, 0]])
  })
})
