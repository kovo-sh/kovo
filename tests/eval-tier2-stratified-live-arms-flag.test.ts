/**
 * Rung 1 (`<5s`, `$0`, no Docker, no real model): `scripts/eval-tier2-stratified-live.mts --arms <csv>` picks the arms a
 * run pays for. The real script runs end to end; the model provider is the only faked edge.
 */
import assert from 'node:assert/strict'
import { mkdirSync, mkdtempSync, readFileSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { describe, test, type TestContext } from 'node:test'
import type { DryRunReport } from '../scripts/eval-tier2-stratified-live.mts'
import { promptAwarePolicy } from '../scripts/lib/synth-llm/policies.ts'
import { createSynthLlmServer, DEFAULT_SYNTH_SESSION } from '../scripts/lib/synth-llm/server.ts'
import { ARM_IDS, parseArmIds, type ArmId } from '../scripts/lib/tier2-stratified-arms.mts'
import { loadScreenCases, type ScreenCase } from '../scripts/lib/tier2-stratified-census.mts'
import {
  reportLines,
  stratifiedReportOf,
  type SelectedArms,
  type StratifiedReport,
  type Trial,
} from '../scripts/lib/tier2-stratified-report.mts'
import { DEFAULT_PROVIDER } from '../src/domain/provider.ts'
import { saveModelProfile } from '../src/server/runtime/llm/model-settings.ts'
import { Store } from '../src/server/store.ts'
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
    assert.deepEqual(parseArmIds(' enum_free , basis_enum,enum_free '), ['enum_free', 'basis_enum'])
    for (const bad of ['', ' ', 'basis_enum,', 'basis_enum,nope', 'BASIS_ENUM'])
      assert.throws(() => parseArmIds(bad), /unknown or empty arm .*valid: basis_enum, enum_free/)
  })

  test('--dry-run: omitted builds every arm, basis_enum builds half the conversations', async t => {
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
  })

  test('a bad value, or --census, exits 2 before anything runs', async t => {
    const [unknown, empty, census] = await Promise.all([
      screen(t, '--live', '--arms', 'basis_enum,nope'),
      screen(t, '--live', '--arms', ''),
      screen(t, '--census', '--arms', 'basis_enum'),
    ])
    for (const r of [unknown, empty, census]) assert.deepEqual([r.status, r.stdout], [2, ''])
    assert.match(unknown.stderr, /arm "nope" \(valid: basis_enum, enum_free\)/)
    assert.match(empty.stderr, /arm "" \(valid: basis_enum, enum_free\)/)
    assert.match(census.stderr, /--arms needs --dry-run or --live/)
  })

  test('--live --arms basis_enum: only production conversations reach the model and the report', async t => {
    const systems: string[] = []
    const server = await createSynthLlmServer({
      seed: 'arms-flag',
      policy: promptAwarePolicy(ctx => {
        systems.push(ctx.systemPrompt)
        const args = {
          violationCase: 'A sibling restricts this record.',
          steelmanDefense: 'The access is intended.',
          platformGlobalAuthority: 'none',
          executedBranchData: 'tenant_private_or_state_change',
          executedBranchPolicy: 'restricted_or_bypassed',
          restrictionBasis: 'same_entity_read_restricted',
          requirementBasis: 'executable_production_code',
          label: 'INTENTIONALLY_OPEN_OR_UNSPECIFIED',
          citations: [],
        }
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
      ...['--live', '--json', '--arms', 'basis_enum', '--cases', DECOY.item.id],
      ...['--data-dir', operator, '--out-dir', out],
    )
    assert.equal(live.status, 1, `a partial corpus is never a pass\n${live.stderr}`)
    const report = JSON.parse(live.stdout) as StratifiedReport<SelectedArms>
    assert.deepEqual(Object.keys(report.arms), ['basis_enum'])
    assert.equal(report.ablation, 'undecided')
    const trials = readFileSync(join(out, 'trials.jsonl'), 'utf8').trim().split('\n')
    assert.deepEqual(
      trials.map(line => (JSON.parse(line) as Trial).arm),
      ['basis_enum'],
    )
    assert.ok(systems.length > 0)
    assert.ok(systems.every(s => s.includes('restrictionBasis')))
  })
})

test('report: one arm is judged alone, and a lift without the production control never passes', () => {
  const violation = CASES.find(c => c.stratum === 'g4_violation')!
  const clone = (c: ScreenCase, n: number, stratum: ScreenCase['stratum']): ScreenCase[] =>
    Array.from({ length: n }, (_, i) => ({
      ...{ ...c, key: `${stratum}-${i}`, stratum },
      gatePasses: false,
    }))
  const cases = [
    ...clone(DECOY, 89, 'g4_open'),
    ...clone(DECOY, 24, 'write_decoy'),
    ...clone(DECOY, 36, 'real_target_decoy'),
    ...clone(violation, 17, 'blocked_critical_high'),
  ]
  const reportOf = (arm: ArmId) =>
    stratifiedReportOf(
      cases,
      cases.map((c): Trial => ({
        ...{ key: c.key, arm, detail: '', reply: null },
        outcome: c.item.expected === 'open' ? 'acquitted' : 'convicted',
      })),
      { model: 'm', spendUsd: 0, tier1Proved: new Set<string>() },
      [arm],
    )
  const production = reportOf('basis_enum')
  assert.deepEqual(Object.keys(production.arms), ['basis_enum'])
  assert.equal(production.arms.basis_enum!.gateG1, 'pass')
  assert.equal(production.ablation, 'undecided')
  assert.doesNotMatch(reportLines(production).join('\n'), /enum_free/)

  const ablated = reportOf('enum_free').arms.enum_free!
  assert.equal(ablated.gateG1, 'incomplete')
  const lift = ablated.checks.find(c => c.id === 'blocked_critical_high_lift')!
  assert.deepEqual([lift.status, lift.observed], ['incomplete', 'no basis_enum control'])
})
