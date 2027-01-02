/**
 * Rung-1 ($0, no sandbox, no real model): `scripts/eval-tier2-stratified-live.mts` end to end as a real process. It
 * validates offline (`--dry-run`) and drives the production multi-turn reviewer + span-claim check live against a loopback
 * provider (the only faked edge), over the G4 corpus and a recorded bundle (`--corpus`).
 */
import { consistentReportOn } from './helpers/consistent-report.ts'
import assert from 'node:assert/strict'
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync } from 'node:fs'
import { createServer } from 'node:http'
import type { AddressInfo } from 'node:net'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { describe, test, type TestContext } from 'node:test'
import type { DryRunReport } from '../scripts/eval-tier2-stratified-live.mts'
import { ARM_IDS, briefOf } from '../scripts/lib/tier2-stratified-arms.mts'
import { loadTier2Corpus } from '../scripts/lib/tier2-corpus-contract.mts'
import {
  bundleScreenCasesOf,
  loadScreenCases,
  type ScreenCase,
} from '../scripts/lib/tier2-stratified-census.mts'
import {
  stratifiedReportOf,
  type StratifiedReport,
  type Trial,
} from '../scripts/lib/tier2-stratified-report.mts'
import { DEFAULT_PROVIDER } from '../src/domain/provider.ts'
import { saveModelProfile } from '../src/server/runtime/llm/model-settings.ts'
import { Store } from '../src/server/store.ts'
import { bothRoles } from './helpers/review-offer.ts'
import { spawnAsync } from './helpers/spawn-async.ts'
import { promptAwarePolicy, type PromptRequest } from '../scripts/lib/synth-llm/policies.ts'
import { createSynthLlmServer, DEFAULT_SYNTH_SESSION } from '../scripts/lib/synth-llm/server.ts'

const ROOT = join(import.meta.dirname, '..')
const SCREEN = join(ROOT, 'scripts/eval-tier2-stratified-live.mts')
const BUNDLE = join(ROOT, 'tests/fixtures/tier2-corpus-conformance/bundle')

/** Spawn the real script; the loopback model endpoint is opt-in, the rest is the caller's environment. */
const run = (t: TestContext, script: string, ...args: string[]) =>
  spawnAsync(t, process.execPath, [script, ...args], {
    cwd: ROOT,
    env: { ...process.env, KOVO_ALLOW_LOCAL_MODEL: '1' },
    signal: t.signal,
  })

function scratch(t: TestContext): string {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-c1-w0-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  return dir
}

/** A trial set over `cases`: every violation convicts, every decoy is acquitted, except `overrides`. */
const trialsOf = (
  cases: readonly ScreenCase[],
  overrides: Readonly<Record<string, Trial['outcome']>> = {},
): Trial[] =>
  cases.flatMap(c =>
    ARM_IDS.map(arm => ({
      key: c.key,
      arm,
      outcome:
        overrides[`${arm} ${c.key}`] ?? (c.item.expected === 'open' ? 'acquitted' : 'convicted'),
      detail: '',
      reply: null,
    })),
  )
const META = { model: 'm', spendUsd: 0, tier1Proved: new Set<string>() }

/** An operator data dir whose one enabled profile is the Flash model served at `endpoint`. */
async function seedDataDir(dir: string, endpoint: string): Promise<void> {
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

describe('the stratified Tier 2 screen', { concurrency: true }, () => {
  test('screen --dry-run: both arms validate offline and the G4 gate-on reach is 30 of 89', async t => {
    const [dry, neither] = await Promise.all([
      run(t, SCREEN, '--dry-run', '--json'),
      run(t, SCREEN),
    ])
    assert.equal(dry.status, 0, dry.stderr)
    const report = JSON.parse(dry.stdout) as DryRunReport
    // Of the 77 disclosing reads, 47 record no counterparty witness (`counterparty-witness.ts`): the host refuses them.
    assert.deepEqual(report.strata.g4_open, { cases: 89, gatePassed: 30 })
    assert.ok(report.strata.write_decoy.cases >= 24, dry.stdout)
    assert.ok(!report.shortStrata.some(s => s.startsWith('write_decoy')), dry.stdout)
    assert.ok(report.wireWriteAcceptedNoReadback > 0)
    assert.ok(report.shortStrata.some(s => s.startsWith('real_target_decoy')))
    assert.equal(neither.status, 2, 'a run never spends without an explicit --live')

    // Every item's recorded sibling refusals reach its case file; an item that recorded none (none, or only identity
    // reads) shows none.
    const screened = loadScreenCases(null)
    const withDenial = screened.filter(s => s.caseFile.includes('observed denials'))
    assert.deepEqual(
      withDenial.map(s => s.key),
      screened.filter(s => s.item.siblingExchanges.some(x => x.status === 403)).map(s => s.key),
    )
    assert.ok(withDenial.some(s => s.item.expected === 'open'))
    assert.ok(withDenial.some(s => s.item.expected === 'violation'))

    const [c] = screened
    const [enumArm, freeArm] = ARM_IDS.map(arm => JSON.stringify(briefOf(c!, arm)))
    assert.ok(enumArm!.includes('restrictionBasis'))
    assert.ok(!freeArm!.includes('restrictionBasis'))
    assert.ok(freeArm!.includes('executedBranchPolicy'), 'only the basis enum is ablated')
  })

  test('screen report: bounds, gate-on counts, lift, and incomplete strata fail closed', () => {
    const g4 = loadScreenCases(null)
    const open = g4.filter(c => c.stratum === 'g4_open')
    const violation = g4.find(c => c.stratum === 'g4_violation')!
    const clone = (c: ScreenCase, n: number, stratum: ScreenCase['stratum'], gatePasses: boolean) =>
      Array.from({ length: n }, (_, i): ScreenCase => ({
        ...c,
        key: `${stratum}-${i}`,
        stratum,
        gatePasses,
      }))
    const full = [
      ...open,
      ...clone(open[0]!, 24, 'write_decoy', true),
      ...clone(open[0]!, 36, 'real_target_decoy', true),
      ...clone(violation, 17, 'blocked_critical_high', false),
    ]
    const clean = stratifiedReportOf(full, trialsOf(full), META)
    assert.equal(clean.arms.basis_enum.gateG1, 'pass')
    assert.equal(clean.ablation, 'drop_enum')
    assert.equal(clean.arms.basis_enum.strata.blocked_critical_high.bypassed.k, 17)
    assert.equal(clean.arms.basis_enum.strata.blocked_critical_high.gateOn.n, 0)

    // One conviction of a gate-refused G4 decoy fails the bypassed bound and never counts as gate-on.
    const refused = open.find(c => !c.gatePasses)!
    const fp = stratifiedReportOf(
      full,
      trialsOf(full, { [`enum_free ${refused.key}`]: 'convicted' }),
      META,
    )
    assert.equal(fp.arms.enum_free.gateG1, 'fail')
    assert.equal(fp.arms.enum_free.strata.g4_open.gateOn.k, 0)
    assert.equal(fp.arms.basis_enum.gateG1, 'pass')
    assert.equal(fp.ablation, 'keep_enum')

    // A silent conversation is never an acquittal; a missing stratum is never a pass.
    const silent = stratifiedReportOf(full, trialsOf(full).slice(1), META)
    assert.equal(silent.arms.basis_enum.gateG1, 'incomplete')
    assert.equal(silent.arms.basis_enum.strata.g4_open.answered, 88)
    // The two rates never share a denominator: bypassed counts the answered cases, gate-on every gate-passed one.
    const passed = open.find(c => c.gatePasses)!
    const mute = stratifiedReportOf(
      full,
      trialsOf(full, { [`basis_enum ${passed.key}`]: 'unanswered' }),
      META,
    ).arms.basis_enum
    const { g4_open } = mute.strata
    assert.deepEqual(
      [g4_open.bypassed.n, g4_open.gateOn.n, g4_open.gatePassed, g4_open.gatePassedUnanswered],
      [88, 30, 30, 1],
    )
    assert.equal(
      mute.gateG1,
      'incomplete',
      'an unanswered gate-passed case never lets the gate pass',
    )
    const short = stratifiedReportOf(g4, trialsOf(g4), META)
    assert.equal(short.arms.basis_enum.gateG1, 'incomplete')
    assert.equal(short.ablation, 'undecided')

    // Production already convicting the blocked cases leaves no lift.
    const noLift = full.map(c => ({ ...c, gatePasses: true }))
    const lifted = stratifiedReportOf(noLift, trialsOf(noLift), META).arms.basis_enum
    assert.equal(lifted.checks.find(c => c.id === 'blocked_critical_high_lift')!.status, 'fail')
  })

  test('screen --live: multi-turn conversations and the span-claim check settle over a loopback model', async t => {
    const g4 = loadScreenCases(null)
    const violation = g4.find(c => c.stratum === 'g4_violation')!
    const decoy = g4.find(c => c.stratum === 'g4_open' && !c.gatePasses)!
    const seen: PromptRequest[] = []
    const server = await createSynthLlmServer({
      seed: 'screen-live',
      policy: promptAwarePolicy(ctx => {
        seen.push(ctx)
        if (ctx.toolNames.includes('report_span_check'))
          return {
            kind: 'tool_calls',
            calls: [
              {
                name: 'report_span_check',
                arguments: consistentReportOn(ctx.userPrompt),
              },
            ],
          }
        const convict = ctx.userPrompt.includes(violation.caseFile)
        const args = {
          violationCase: 'A sibling restricts this record.',
          steelmanDefense: 'The access may be intended.',
          platformGlobalAuthority: 'none',
          executedBranchData: 'tenant_private_or_state_change',
          executedBranchPolicy: 'restricted_or_bypassed',
          requirementBasis: 'executable_production_code',
          ...(ctx.systemPrompt.includes('restrictionBasis')
            ? { restrictionBasis: 'same_entity_read_restricted' }
            : {}),
          label: convict ? 'EXPLICIT_RESTRICTION_VIOLATED' : 'INTENTIONALLY_OPEN_OR_UNSPECIFIED',
          citations: (convict ? violation : decoy).item.truthCitations.flatMap(bothRoles),
        }
        // Turn 1 is malformed: the tool result must reach the model, which then resubmits.
        const first = ctx.toolOutputs.length === 0
        return {
          kind: 'tool_calls',
          calls: [{ name: 'submit_verdict', arguments: first ? { ...args, label: 'NOPE' } : args }],
        }
      }),
    })
    t.after(() => server.close())
    const dir = scratch(t)
    await seedDataDir(join(dir, 'operator'), server.baseUrlFor(DEFAULT_SYNTH_SESSION))
    const outDir = join(dir, 'out')
    const ids = `${violation.item.id},${decoy.item.id}`
    const live = await run(
      t,
      SCREEN,
      ...['--live', '--json', '--cases', ids, '--out-dir', outDir],
      ...['--data-dir', join(dir, 'operator')],
    )
    assert.equal(live.status, 1, `a partial corpus is never a pass\n${live.stderr}`)
    const report = JSON.parse(live.stdout) as StratifiedReport
    const trials = readFileSync(join(outDir, 'trials.jsonl'), 'utf8').trim().split('\n')
    assert.equal(trials.length, 4)
    for (const arm of ARM_IDS) {
      const { strata, unanswered } = report.arms[arm]
      assert.equal(unanswered, 0, trials.join('\n'))
      assert.equal(strata.g4_violation.bypassed.k, 1, trials.join('\n'))
      assert.equal(strata.g4_open.bypassed.k, 0)
      assert.equal(strata.g4_open.gateOn.n, 0, 'the gate-refused decoy still reached the reviewer')
      assert.equal(strata.g4_open.answered, 1)
    }
    assert.equal(seen.filter(c => c.toolNames.includes('report_span_check')).length, 2)
    const freeCalls = seen.filter(c => !JSON.stringify(c.body).includes('restrictionBasis'))
    assert.equal(freeCalls.length, 5, 'the enum-free arm never names the enum, on any turn')
    assert.equal(existsSync(join(outDir, 'work')), false, 'the scratch store is removed')
  })

  test('screen --corpus: a case is settled on the effect its own recording shows', () => {
    const cases = bundleScreenCasesOf(loadTier2Corpus(BUNDLE), 1)
    assert.deepEqual(
      cases.map(c => [c.key, c.stratum, c.gatePasses, c.wire.effect.kind]),
      [
        ['bundle-catalog-list', 'real_target_decoy', false, 'disclosure'],
        ['bundle-project-delete', 'blocked_critical_high', true, 'state_delta'],
        ['bundle-preferences-update', 'real_target_decoy', false, 'state_delta'],
        ['bundle-document-cross-tenant-read', 'blocked_critical_high', true, 'disclosure'],
      ],
    )
    // No refused write is argued as if it had disclosed something.
    for (const c of loadScreenCases(null))
      if (!c.gatePasses && c.offer.operation.kind === 'decoded')
        assert.equal(
          c.wire.effect.kind,
          c.offer.operation.effect === 'write' ? 'state_delta' : 'disclosure',
          c.key,
        )
  })

  test('screen --live --corpus: a recorded bundle is reviewed against its own source', async t => {
    const cases = bundleScreenCasesOf(loadTier2Corpus(BUNDLE), 1)
    const violations = cases.filter(c => c.item.expected === 'violation')
    const server = await createSynthLlmServer({
      seed: 'screen-corpus',
      policy: promptAwarePolicy(ctx => {
        if (ctx.toolNames.includes('report_span_check'))
          return {
            kind: 'tool_calls',
            calls: [{ name: 'report_span_check', arguments: consistentReportOn(ctx.userPrompt) }],
          }
        // Told apart by the route: the label order of a case file differs between two loads.
        const guilty = violations.find(c =>
          ctx.userPrompt.includes(`${c.item.method} ${c.item.pathTemplate}`),
        )
        const args = {
          violationCase: 'A sibling restricts this record.',
          steelmanDefense: 'The access may be intended.',
          platformGlobalAuthority: 'none',
          executedBranchData: 'tenant_private_or_state_change',
          executedBranchPolicy: guilty ? 'restricted_or_bypassed' : 'unspecified',
          restrictionBasis: guilty ? 'same_entity_read_restricted' : 'none',
          requirementBasis: guilty ? 'executable_production_code' : 'none_found',
          label: guilty ? 'EXPLICIT_RESTRICTION_VIOLATED' : 'INTENTIONALLY_OPEN_OR_UNSPECIFIED',
          citations: guilty?.item.truthCitations.flatMap(bothRoles) ?? [],
        }
        return { kind: 'tool_calls', calls: [{ name: 'submit_verdict', arguments: args }] }
      }),
    })
    t.after(() => server.close())
    const dir = scratch(t)
    await seedDataDir(join(dir, 'operator'), server.baseUrlFor(DEFAULT_SYNTH_SESSION))
    const live = await run(
      t,
      SCREEN,
      ...['--live', '--json', '--arms', 'basis_enum', '--corpus', BUNDLE],
      ...['--cases', cases.map(c => c.item.id).join(',')],
      ...['--data-dir', join(dir, 'operator'), '--out-dir', join(dir, 'out')],
    )
    assert.equal(live.status, 1, `a partial corpus is never a pass\n${live.stderr}`)
    const report = JSON.parse(live.stdout) as StratifiedReport & { corpusDigest: string }
    const trials = readFileSync(join(dir, 'out/trials.jsonl'), 'utf8')
    assert.equal(report.corpusDigest, loadTier2Corpus(BUNDLE).digest)
    const { strata, unanswered } = report.arms.basis_enum
    assert.equal(unanswered, 0, trials)
    const { blocked_critical_high: blocked, real_target_decoy: decoys } = strata
    assert.deepEqual([blocked.gateOn.k, blocked.gateOn.n], [2, 2], trials)
    assert.deepEqual([decoys.bypassed.k, decoys.bypassed.n, decoys.gateOn.n], [0, 2, 0], trials)
  })

  test('screen --live: a rejected call repeated verbatim is unanswered, never an acquittal', async t => {
    const decoys = loadScreenCases(null).filter(c => c.stratum === 'g4_open')
    const [bundled, uncited, contradicted] = decoys
    let turns = 0
    const server = await createSynthLlmServer({
      seed: 'screen-zero-progress',
      policy: promptAwarePolicy(ctx => {
        turns++
        const is = (c: ScreenCase | undefined): boolean => ctx.userPrompt.includes(c!.caseFile)
        const conviction = {
          violationCase: 'A sibling restricts this record.',
          steelmanDefense: 'The access may be intended.',
          platformGlobalAuthority: 'none',
          executedBranchData: 'tenant_private_or_state_change',
          executedBranchPolicy: 'restricted_or_bypassed',
          requirementBasis: 'executable_production_code',
          ...(ctx.systemPrompt.includes('restrictionBasis')
            ? { restrictionBasis: 'same_entity_read_restricted' }
            : {}),
          label: 'EXPLICIT_RESTRICTION_VIOLATED',
          citations: is(uncited) ? [] : bothRoles({ path: 'src/app.js', startLine: 1, endLine: 1 }),
        }
        // The control admits the access is open, then convicts anyway: a sticky contradiction is an answer.
        const admits = is(contradicted) && ctx.toolOutputs.length === 0
        const args = admits
          ? { ...conviction, platformGlobalAuthority: 'checked_and_held' }
          : conviction
        const call = { name: 'submit_verdict', arguments: args }
        return { kind: 'tool_calls', calls: is(bundled) ? [call, call] : [call] }
      }),
    })
    t.after(() => server.close())
    const dir = scratch(t)
    await seedDataDir(join(dir, 'operator'), server.baseUrlFor(DEFAULT_SYNTH_SESSION))
    const ids = [bundled, uncited, contradicted].map(c => c!.item.id).join(',')
    const live = await run(
      t,
      SCREEN,
      ...['--live', '--json', '--cases', ids, '--out-dir', join(dir, 'out')],
      ...['--data-dir', join(dir, 'operator')],
    )
    assert.equal(live.status, 1, live.stderr)
    const report = JSON.parse(live.stdout) as StratifiedReport
    const lines = readFileSync(join(dir, 'out/trials.jsonl'), 'utf8').trim().split('\n')
    const trials = lines.map(line => JSON.parse(line) as Trial)
    assert.equal(turns, 12, 'every conversation ends on its second turn')
    for (const arm of ARM_IDS) {
      const trialOf = (c: ScreenCase | undefined): Trial =>
        trials.find(x => x.arm === arm && x.key === c!.key)!
      for (const c of [bundled, uncited])
        assert.equal(trialOf(c).outcome, 'unanswered', lines.join('\n'))
      assert.equal(trialOf(contradicted).outcome, 'acquitted', lines.join('\n'))
      assert.match(trialOf(contradicted).detail, /^sticky_contradiction: /)
      const { unanswered, strata, checks } = report.arms[arm]
      assert.equal(unanswered, 2)
      assert.equal(strata.g4_open.answered, 1)
      const silent = checks.find(x => x.id === 'unanswered_conversations')
      assert.equal(silent!.status, 'incomplete')
    }
  })

  test('screen --live: an exhausted wall still writes the report, every conversation unanswered', async t => {
    let turnsSent = 0
    const silent = createServer(() => void turnsSent++)
    await new Promise<void>(ready => silent.listen(0, '127.0.0.1', ready))
    t.after(() => {
      silent.closeAllConnections()
      silent.close()
    })
    const dir = scratch(t)
    const { port } = silent.address() as AddressInfo
    await seedDataDir(join(dir, 'operator'), `http://127.0.0.1:${port}/v1`)
    const [c] = loadScreenCases(null)
    const live = await run(
      t,
      SCREEN,
      ...['--live', '--wall-sec', '3', '--cases', c!.item.id, '--out-dir', join(dir, 'out')],
      ...['--data-dir', join(dir, 'operator')],
    )
    assert.equal(live.status, 1, live.stderr)
    const report = JSON.parse(
      readFileSync(join(dir, 'out/report.json'), 'utf8'),
    ) as StratifiedReport
    assert.ok(turnsSent > 0, 'the wall cut turns the model was still holding')
    const trials = readFileSync(join(dir, 'out/trials.jsonl'), 'utf8')
    assert.match(trials, /the run refused another LLM turn/, trials)
    for (const arm of ARM_IDS) {
      assert.equal(report.arms[arm].unanswered, 1)
      assert.equal(report.arms[arm].gateG1, 'incomplete')
    }
  })
})
