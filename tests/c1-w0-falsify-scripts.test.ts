/**
 * Rung-1 ($0, no Docker, no real model): the Wave-0 falsifier scripts end to end as real processes.
 *   - `scripts/eval-unified-3tier-census.mts` partitions traces recorded in a REAL run store into the four buckets;
 *   - `scripts/eval-tier2-stratified-live.mts` validates offline (`--dry-run`) and drives the production
 *     multi-turn reviewer + span-claim check live against a loopback provider (the only faked edge).
 */
import { consistentReportOn } from './helpers/consistent-report.ts'
import assert from 'node:assert/strict'
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { createServer } from 'node:http'
import type { AddressInfo } from 'node:net'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { describe, test, type TestContext } from 'node:test'
import {
  CENSUS_MANIFEST_SCHEMA,
  type CensusReport,
  type CensusRow,
  censusReportOf,
  decodeCensusManifest,
} from '../scripts/eval-unified-3tier-census.mts'
import type { DryRunReport } from '../scripts/eval-tier2-stratified-live.mts'
import { ARM_IDS, briefOf } from '../scripts/lib/tier2-stratified-arms.mts'
import { loadScreenCases, type ScreenCase } from '../scripts/lib/tier2-stratified-census.mts'
import {
  stratifiedReportOf,
  type StratifiedReport,
  type Trial,
} from '../scripts/lib/tier2-stratified-report.mts'
import { DEFAULT_PROVIDER } from '../src/domain/provider.ts'
import { saveModelProfile } from '../src/server/runtime/llm/model-settings.ts'
import { Store } from '../src/server/store.ts'
import { saveKernelInputSnapshot } from '../src/server/verify/replay/kernel-input-snapshot.ts'
import { bothRoles } from './helpers/review-offer.ts'
import { tenancySnapshot } from './helpers/tenancy-kis-fixture.ts'
import { spawnAsync } from './helpers/spawn-async.ts'
import { withEnv } from './helpers/with-env.ts'
import { promptAwarePolicy, type PromptRequest } from '../scripts/lib/synth-llm/policies.ts'
import { createSynthLlmServer, DEFAULT_SYNTH_SESSION } from '../scripts/lib/synth-llm/server.ts'
import { setupApprovedRun } from './v4-tier-helpers.ts'

const ROOT = join(import.meta.dirname, '..')
const CENSUS = join(ROOT, 'scripts/eval-unified-3tier-census.mts')
const SCREEN = join(ROOT, 'scripts/eval-tier2-stratified-live.mts')
const ORIGIN = 'http://127.0.0.1:4410'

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

type Row = readonly [
  persona: string | null,
  method: string,
  path: string,
  status: number,
  response?: unknown,
  request?: unknown,
]

/** One recorded run store: every bucket's operation, as raw broker rows (no capsule) plus one sealed capsule. */
async function recordRun(dir: string): Promise<void> {
  const env = withEnv({ KOVO_ALLOW_LOCAL_LAB: '1' })
  const storage = new Store(dir)
  try {
    const persona = (handle: string, tenantRef: string, privilege: 'owner' | 'member') => ({
      handle,
      roleLabel: privilege,
      tenantRef,
      privilege,
      authKind: 'bearer' as const,
      secret: `synthetic-${handle}`,
    })
    const { run: created } = await setupApprovedRun(storage, {
      seeds: [ORIGIN],
      personas: [
        persona('owner_a', 't-a', 'owner'),
        persona('member_a', 't-a', 'member'),
        persona('owner_b', 't-b', 'owner'),
      ],
    })
    const current = storage.run(created.id)
    const worker = storage.makeWorker(
      current,
      'investigation',
      current.candidates[0]!,
      'worker-1',
      'Work',
    )
    const rows: readonly Row[] = [
      // Host bug: tenant B's object, deleted by tenant A's member, gone on B's own readback.
      ['owner_b', 'GET', '/projects/901', 200, { id: 901, name: 'b' }],
      ['member_a', 'DELETE', '/projects/901', 204],
      ['owner_b', 'GET', '/projects/901', 404, { error: 'gone' }],
      // Effect without a restriction fact: a same-tenant member's write the owner reads back.
      ['owner_a', 'GET', '/items/42', 200, { id: 42, title: 'old' }],
      ['member_a', 'PUT', '/items/42', 200, { ok: true }, { title: 'changed-by-member' }],
      ['owner_a', 'GET', '/items/42', 200, { id: 42, title: 'changed-by-member' }],
      // A silent no-op 200: only an unrelated clock moved.
      ['owner_a', 'GET', '/notes/7', 200, { id: 7, text: 'old', readAt: 't1' }],
      ['member_a', 'PATCH', '/notes/7', 200, { ok: true }, { text: 'ignored' }],
      ['owner_a', 'GET', '/notes/7', 200, { id: 7, text: 'old', readAt: 't2' }],
      // An ambiguous delta: another served write sits between the two reads.
      ['owner_a', 'GET', '/tasks/5', 200, { id: 5, state: 'open' }],
      ['member_a', 'PATCH', '/tasks/5', 200, { ok: true }, { state: 'done' }],
      ['owner_a', 'PATCH', '/tasks/5', 200, { ok: true }, { state: 'done' }],
      ['owner_a', 'GET', '/tasks/5', 200, { id: 5, state: 'done' }],
      // A public object, and a read whose only 2xx belongs to its owner.
      [null, 'GET', '/pages/3', 200, { id: 3, body: 'public' }],
      ['member_a', 'GET', '/pages/3', 200, { id: 3, body: 'public' }],
      ['owner_a', 'GET', '/salaries/8', 200, { id: 8, amount: 100 }],
      ['member_a', 'GET', '/salaries/8', 403, { error: 'forbidden' }],
    ]
    for (const [personaHandle, method, path, status, response, request] of rows) {
      const { id } = storage.recordExchange({
        runId: created.id,
        assignmentId: worker.id,
        scopeRevision: 1,
        origin: ORIGIN,
        finalOrigin: ORIGIN,
        redirectOrigins: [],
        method,
        pathAndQuery: path,
        personaHandle,
        status,
        mediaType: 'application/json',
        reqHeaders: request === undefined ? {} : { 'content-type': 'application/json' },
        respHeaders: { 'content-type': 'application/json' },
        body: response === undefined ? '' : JSON.stringify(response),
        extent: 'whole',
        durationMs: 1,
      })
      storage.findingsRepo.listRunBrokerOriginRows(created.id) // flush the queued row
      if (request !== undefined)
        storage.recordExchangeRequestBody(created.id, id, JSON.stringify(request))
    }
    // Rejected live by an earlier kernel; today's kernel confirms the capsule.
    const saved = saveKernelInputSnapshot(
      storage,
      { ...tenancySnapshot(), outcome: 'rejected', reasonCode: 'retired_reject_code' },
      { runId: created.id },
    )
    assert.ok(saved.saved)
  } finally {
    storage.close()
    env[Symbol.dispose]()
  }
}

const TRACES = [
  ['fixed', 'GET /api/items/{id}', 'T1_already_fixed', 'capsule'],
  ['foreign-delete', 'DELETE /projects/:id', 'T1_host_bug', 'broker_reconstruction'],
  ['member-put', 'PUT /items/:id', 'T1_wire_unprovable_effect_observed', 'broker_reconstruction'],
  ['noop-patch', 'PATCH /notes/:id', 'T1_wire_unprovable_unobserved', 'broker_reconstruction'],
  ['raced-patch', 'PATCH /tasks/:id', 'T1_wire_unprovable_unobserved', 'broker_reconstruction'],
  ['public-read', 'GET /pages/:id', 'T1_wire_unprovable_unobserved', 'broker_reconstruction'],
  ['denied-read', 'GET /salaries/:id', 'T1_wire_unprovable_unobserved', 'broker_reconstruction'],
  ['never-sent', 'DELETE /items/:id', 'T1_wire_unprovable_unobserved', 'none'],
] as const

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

describe('Wave-0 falsifier scripts', { concurrency: true }, () => {
  test('census: a recorded store partitions into all four buckets, deterministically', async t => {
    const dir = scratch(t)
    await recordRun(join(dir, 'app-a'))
    const traces = TRACES.map(([id, operation]) => ({
      id,
      run: 'app-a',
      severity: 'high',
      operation,
      actor: id === 'fixed' ? 'anonymous' : 'member_a',
    }))
    const manifest = join(dir, 'census-manifest.json')
    writeFileSync(manifest, JSON.stringify({ schema: CENSUS_MANIFEST_SCHEMA, traces }))
    const out = join(dir, 'census.json')
    const [first, second] = await Promise.all([
      run(t, CENSUS, '--traces', dir, '--out', out),
      run(t, CENSUS, '--traces', dir, '--manifest', manifest, '--json'),
    ])
    assert.equal(first.status, 0, first.stderr)
    assert.equal(second.status, 0, second.stderr)
    const report = JSON.parse(second.stdout) as CensusReport
    assert.deepEqual(
      report.rows.map(r => [r.id, r.bucket, r.source]),
      TRACES.map(([id, , bucket, source]) => [id, bucket, source]),
      second.stdout,
    )
    assert.equal(
      Object.values(report.buckets).reduce((a, b) => a + b, 0),
      TRACES.length,
    )
    assert.deepEqual(report.gateG0, { required: 5, effectObserved: 1, decision: 'no_go' })
    assert.deepEqual(JSON.parse(first.stdout.trim().split('\n').at(-1)!), report)
    assert.deepEqual(JSON.parse(readFileSync(out, 'utf8')), report)
    assert.match(first.stdout, /Gate G0: NO_GO/)
  })

  test('census: G0 opens at five effect-observed traces; bad input is exit 2, never a partial census', async t => {
    const row = (i: number): CensusRow => ({
      id: `t${i}`,
      severity: 'critical',
      operation: 'PUT /items/:id',
      bucket: 'T1_wire_unprovable_effect_observed',
      source: 'broker_reconstruction',
      evidence: 'state_delta',
      capsules: 0,
      unreadableCapsules: 0,
      reconstructedProbes: 1,
    })
    assert.equal(censusReportOf([1, 2, 3, 4].map(row)).gateG0.decision, 'no_go')
    assert.equal(censusReportOf([1, 2, 3, 4, 5].map(row)).gateG0.decision, 'go')
    const trace = { id: 'a', run: 'r', severity: 'high', operation: 'GET /a/:id', actor: 'm' }
    const decode = (traces: unknown) =>
      decodeCensusManifest({ schema: CENSUS_MANIFEST_SCHEMA, traces })
    assert.equal(decode([trace]).length, 1)
    assert.throws(() => decode([]), /no traces/)
    assert.throws(() => decode([trace, trace]), /unique/)
    assert.throws(() => decode([{ ...trace, severity: 'low' }]), /critical \| high/)
    assert.throws(() => decode([{ ...trace, actor: '' }]), /actor/)
    const [help, missing] = await Promise.all([
      run(t, CENSUS, '--help'),
      run(t, CENSUS, '--traces', scratch(t)),
    ])
    assert.equal(help.status, 0)
    assert.match(help.stdout, /--manifest/)
    assert.equal(missing.status, 2)
    assert.match(missing.stderr, /no manifest/)
    assert.equal(missing.stdout, '')
  })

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
