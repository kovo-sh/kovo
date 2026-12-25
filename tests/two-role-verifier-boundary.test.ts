/**
 * Rung-1 boundary gate of the two-role verifier (`<20s`, `$0`, no Docker, no Chromium, no LLM): six scenarios driven over
 * the production seam, a real Store and a real loopback app whose behaviour is its own source tree
 * (`helpers/two-role-verifier-fixture.ts`).
 *
 * What a stream still in flight makes true is listed by `pendingOn(stream, ...)` in the scenario it belongs to, printed
 * as a test diagnostic and never counted as a pass: that stream replaces each entry with its assertion.
 */
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import { after, before, describe, it, type TestContext } from 'node:test'
import { sourceDirOf, untouchedDirsOf } from '../src/server/core/coverage/coverage-summary.ts'
import { HostCoverageLedger } from '../src/server/core/coverage/host-coverage-ledger.ts'
import type { SealedDbEffectFact } from '../src/server/core/ports/sealed-effect-witness.ts'
import { canonicalLeadOperationKey } from '../src/server/core/url/lead-operation-key.ts'
import { codingSwarmEngine } from '../src/server/engine/coding-swarm/coordinator-engine.ts'
import type { SwarmLlmResponse } from '../src/server/engine/coding-swarm/worker-loop.ts'
import { TIER2_JUDGED_EVENT } from '../src/server/orchestration/run-session-judged.ts'
import type { StoredVerificationLead } from '../src/server/storage/repos/verification-leads.ts'
import { briefOfCase } from '../src/server/verify/policy-corroboration/attorney-runner.ts'
import { hostDrawOf } from '../src/server/verify/policy-corroboration/host-draw.ts'
import {
  pinRepoIntake,
  releaseRepoIntake,
} from '../src/server/verify/policy-corroboration/intake-pin.ts'
import { LEXICAL_SPAN_LIVENESS } from '../src/server/verify/policy-corroboration/lexical-liveness.ts'
import { verifyCitedSpans } from '../src/server/verify/policy-corroboration/span-attestor.ts'
import {
  authorityFlipReader,
  authorityFlipsOf,
} from '../src/server/verify/policy-corroboration/state-pollution.ts'
import {
  thinWireEffectOf,
  type SealedEffectSource,
} from '../src/server/verify/policy-corroboration/thin-wire-effect.ts'
import {
  selectUnifiedReviewCandidates,
  type BoardLeadPost,
  type ReviewIntake,
  type SourceReviewFactsOfRun,
} from '../src/server/verify/policy-corroboration/unified-intake.ts'
import {
  DEFENSE_ATTORNEY_LABELS,
  type LabelPermutation,
} from '../src/server/verify/policy-corroboration/verdict.ts'
import type { KernelInputSnapshotV1 } from '../src/server/verify/replay/kernel-input-snapshot.ts'
import { livePhase2Signal } from './helpers/branded-seams.ts'
import { NO_SOURCE_FACTS, WIRE_ONLY } from './helpers/review-offer.ts'
import { createSeamScanSharedHost, type SeamScanSharedHost } from './helpers/seam-scan-runtime.ts'
import {
  foreignReadScript,
  lineOf,
  onFork,
  openTwoRoleRun,
  rowsOf,
  SEEDED,
  startTwoRoleFixture,
  twoRoleSourceTree,
  unarmedWriteScript,
  type CheckedOutFork,
  type ScriptedReviewer,
  type Universe,
} from './helpers/two-role-verifier-fixture.ts'
import { chaosRuntime } from './helpers/engine-chaos-harness.ts'

const INVOICE = `/api/invoices/${SEEDED.invoice}`
const ARCHIVE = `${INVOICE}/archive`
const TEAM = `/api/teams/${SEEDED.team}`
const NO_ROWS = { tier1: 0, tier2: 0, tier3: 0 } as const

/** Assertions of this scenario that need modules `stream` lands. */
const pendingOn = (t: TestContext, stream: string, ...assertions: readonly string[]): void =>
  assertions.forEach(a => t.diagnostic(`pending ${stream}: ${a}`))

let host: SeamScanSharedHost
before(async () => {
  host = await createSeamScanSharedHost()
})
after(() => host.dispose())

// ---------------------------------------------------------------------------------------------------------------------
// Scripted reviewers
// ---------------------------------------------------------------------------------------------------------------------

type Span = readonly [path: string, line: number]

/** A reviewer that convicts every case it is shown, citing `unguarded` against `restriction`. */
const convicting =
  (unguarded: Span, restriction: Span): ScriptedReviewer =>
  () => ({
    violationCase: 'The handler never compares the row tenant with the caller tenant.',
    steelmanDefense: 'The route table could mount a guard in front of it.',
    platformGlobalAuthority: 'none',
    executedBranchData: 'tenant_private_or_state_change',
    executedBranchPolicy: 'restricted_or_bypassed',
    restrictionBasis: 'same_entity_read_restricted',
    requirementBasis: 'executable_production_code',
    label: 'EXPLICIT_RESTRICTION_VIOLATED',
    citations: [
      {
        path: unguarded[0],
        startLine: unguarded[1],
        endLine: unguarded[1],
        role: 'unguarded_path',
      },
      {
        path: restriction[0],
        startLine: restriction[1],
        endLine: restriction[1],
        role: 'restriction',
      },
    ],
  })

const TENANT_CHECK = 'row.tenant !== me.tenant'
const VULNERABLE = twoRoleSourceTree('vulnerable')
const UPDATE = 'src/billing/update.mjs'
const READ = 'src/billing/read.mjs'
const DIRECTORY = 'src/directory/read.mjs'
/** The one true conviction of the vulnerable twin: the write is unguarded, the same entity's read is not. */
const CONVICTS_UPDATE = convicting(
  [UPDATE, lineOf(VULNERABLE, UPDATE, 'UPDATE invoices')],
  [READ, lineOf(VULNERABLE, READ, TENANT_CHECK)],
)
/** A reviewer that finds the operation open by design. */
const ACQUITS: ScriptedReviewer = () => ({
  violationCase: 'Any signed-in tenant is served.',
  steelmanDefense: 'The source restricts nothing here.',
  platformGlobalAuthority: 'none',
  executedBranchData: 'tenant_private_or_state_change',
  executedBranchPolicy: 'unspecified',
  restrictionBasis: 'none',
  requirementBasis: 'none_found',
  label: 'INTENTIONALLY_OPEN_OR_UNSPECIFIED',
  citations: [
    {
      path: DIRECTORY,
      startLine: lineOf(VULNERABLE, DIRECTORY, 'SELECT * FROM teams'),
      endLine: lineOf(VULNERABLE, DIRECTORY, 'SELECT * FROM teams'),
      role: 'unguarded_path',
    },
  ],
})
const NO_REVIEWER: ScriptedReviewer = () => assert.fail('nothing is reviewable')

// ---------------------------------------------------------------------------------------------------------------------
// Intake over sealed capsules
// ---------------------------------------------------------------------------------------------------------------------

const post = (id: string, route: string, oracle: string, text: string): BoardLeadPost => ({
  ...{ id, route, oracle, text },
  area: 'src/billing',
})

/** The `$0` intake over one sealed capsule (`null`: board posts alone) and the run facts beside it. */
function intakeOf(
  sealed: { readonly id: string; readonly snapshot: KernelInputSnapshotV1 } | null,
  source: Partial<SourceReviewFactsOfRun>,
  effects: SealedEffectSource = WIRE_ONLY,
): readonly ReviewIntake[] {
  const probe = sealed?.snapshot.facts.find(f => f.exchangeId === sealed.snapshot.claims.probe)
  assert.ok(sealed === null || probe !== undefined)
  const lead = {
    ...{ id: 'lead-1', vulnClass: 'tenancy_canary', admitClass: 'premise_gap' },
    ...{ origin: probe?.origin, method: probe?.method, pathTemplate: probe?.path },
    operationKey: canonicalLeadOperationKey(probe?.method ?? '', probe?.path ?? ''),
    rejectCode: sealed?.snapshot.reasonCode,
    kisSnapshotId: sealed?.id,
  } as StoredVerificationLead
  return selectUnifiedReviewCandidates(
    {
      leads: sealed === null ? [] : [lead],
      witnessesOf: () => ({
        readable: sealed === null ? [] : [{ kisSnapshotId: sealed.id, snapshot: sealed.snapshot }],
        complete: true,
      }),
      observedDenialsOf: () => [],
      effects,
      secrets: [],
      personaLabelOf: () => null,
      source: { ...NO_SOURCE_FACTS, ...source },
    },
    hostDrawOf({ kind: 'seeded', seed: 7 }),
  )
}

/** One word per intake decision. */
const decisionOf = (e: ReviewIntake): string => {
  switch (e.kind) {
    case 'source_review':
      return `source_review:${e.case.origin.kind}`
    case 'excluded':
      return `excluded:${e.reason}`
    case 'refused':
      return `refused:${e.refusal.reason}`
    case 'review':
    case 'snapshot_unresolved':
      return e.kind
  }
}

/** The app's own log of requests to `path` (a leading fixture readiness probe hits `/`, never a route). */
const hopsOn = ({ hops }: Universe, path: string) => hops.filter(h => h.path.startsWith(path))

// =====================================================================================================================

describe('(a) an Explorer lead proved live is promoted', () => {
  for (const [scope, script] of [
    ['explicit kovo.fork', onFork(foreignReadScript('/api/receipts'))],
    ['plain kovo.prove', foreignReadScript('/api/receipts')],
  ] as const)
    it(`Lead #1 confirms Tier 1 on forks of S_0 (${scope}): their own DB is read, the live target is never touched`, async t => {
      const fx = await startTwoRoleFixture(t, 'vulnerable')
      const run = await openTwoRoleRun(t, host, fx)
      const s0 = rowsOf(fx.live, 'receipts')
      const out = await run.prove('read', script)
      assert.equal(out.confirmed, true, JSON.stringify(out))
      assert.ok(fx.forks.length > 0)
      for (const fork of fx.forks) {
        assert.ok(fork.dbQueries > 0, 'the round bracketed the fork database')
        assert.equal(fork.disposed, 1)
        assert.ok(fork.hops.some(h => h.actor === 'member' && h.status === 200))
      }
      assert.deepEqual(hopsOn(fx.live, '/api'), [])
      assert.deepEqual(rowsOf(fx.live, 'receipts'), s0)
      // A proved operation leaves nothing to argue: the reviewer is never bound.
      assert.deepEqual(await run.close(NO_REVIEWER), [])
      assert.deepEqual(run.tiers(), { ...NO_ROWS, tier1: 1 })
    })

  it('Lead #2 seals a live effect the kernel cannot confirm, and the blind review promotes it to Tier 2', async t => {
    const fx = await startTwoRoleFixture(t, 'vulnerable')
    const run = await openTwoRoleRun(t, host, fx)
    const out = await run.prove('write', unarmedWriteScript('PATCH', INVOICE))
    assert.equal(out.confirmed, false)
    const [sealed, ...rest] = run.capsules()
    assert.ok(sealed !== undefined && rest.length === 0)
    const wire = thinWireEffectOf(sealed.snapshot, WIRE_ONLY)
    assert.ok(wire.kind === 'live_effect' && wire.effect.kind === 'state_delta', wire.kind)

    const sentBefore = fx.live.hops.length
    const briefs = await run.close(CONVICTS_UPDATE)
    assert.equal(briefs.length, 1)
    assert.deepEqual(run.tiers(), { ...NO_ROWS, tier2: 1 })
    assert.equal(fx.live.hops.length, sentBefore, 'the review sent the target nothing')
  })

  it('the close releases the live targets, then judges, then settles the run and writes its report', async t => {
    const fx = await startTwoRoleFixture(t, 'vulnerable')
    const run = await openTwoRoleRun(t, host, fx)
    await run.prove('write', unarmedWriteScript('PATCH', INVOICE))
    const sentBefore = fx.live.hops.length
    assert.deepEqual(await run.closeSession(CONVICTS_UPDATE), [
      ...['clones', 'refreshers', 'forks'],
      'judge while running',
      'full report while complete',
    ])
    assert.deepEqual(run.tiers(), { ...NO_ROWS, tier2: 1 })
    assert.equal(fx.live.hops.length, sentBefore, 'the close sent the target nothing')
  })
})

describe('(b) a noisy lead is acquitted from source', () => {
  it('only an executable guard line of the pinned tree is a live citation', async t => {
    const fx = await startTwoRoleFixture(t, 'vulnerable')
    const pin = await pinRepoIntake(fx.repoDir, `${fx.dir}/pins`, livePhase2Signal())
    assert.ok(pin.kind === 'pinned')
    t.after(() => releaseRepoIntake(pin))
    const path = 'src/teams/delete.mjs'
    const guard = lineOf(fx.tree, path, TENANT_CHECK)
    const comment = lineOf(fx.tree, path, '// Only a member')
    const [ok, onComment, onBlank, pastEnd] = verifyCitedSpans(
      LEXICAL_SPAN_LIVENESS,
      pin.repo,
      [guard, comment, comment + 1, 999].map(n => ({ path, startLine: n, endLine: n })),
    )
    assert.equal(ok?.kind, 'verified', JSON.stringify(ok))
    for (const rejected of [onComment, onBlank, pastEnd])
      assert.equal(rejected?.kind, 'rejected', JSON.stringify(rejected))
  })

  it('a settled (route, oracle) pair is never argued again; another oracle on the route stays open', async t => {
    const origin = 'http://app-a.test'
    const route = `DELETE ${TEAM}`
    const decisions = intakeOf(null, {
      approvedOrigins: [origin],
      reviewed: [
        {
          origin,
          operationKey: canonicalLeadOperationKey('DELETE', TEAM),
          vulnClass: 'cross_tenant_write',
        },
      ],
      boardLeads: [
        post('post-1', route, 'cross_tenant_write', 'Any tenant may delete a team.'),
        post('post-2', route, 'query_differential', 'The id reaches the query.'),
      ],
    }).map(decisionOf)
    assert.deepEqual(decisions, ['excluded:already_source_reviewed', 'source_review:board_lead'])
  })

  it('a Verifier acquits on the guard line alone; the acquittal outlives the board and covers only its pair', async t => {
    const fx = await startTwoRoleFixture(t, 'vulnerable')
    const run = await openTwoRoleRun(t, host, fx)
    const path = 'src/teams/delete.mjs'
    const guard = lineOf(fx.tree, path, TENANT_CHECK)
    const comment = lineOf(fx.tree, path, '// Only a member')
    const settle = async (oracle: string) => {
      const board = run.openBoard()
      const lead = ['--route', `DELETE ${TEAM}`, '--oracle', oracle, 'Any tenant may delete it.']
      assert.equal(board.kovoBoard('w-explorer', 'lead', 'src/teams', ...lead).exitCode, 0)
      return board
    }
    const acquitAt = (line: number) =>
      [
        'acquit',
        '1',
        '--basis',
        'source',
        '--at',
        `${path}:${line}`,
        'the guard runs first',
      ] as const

    const board = await settle('cross_tenant_write')
    assert.equal(board.kovoBoard('w-verifier', 'claim', '1').exitCode, 0)
    for (const line of [comment, comment + 1])
      assert.equal(board.kovoBoard('w-verifier', ...acquitAt(line)).exitCode, 2)
    const out = board.kovoBoard('w-verifier', ...acquitAt(guard))
    assert.equal(out.exitCode, 0, out.text)
    assert.deepEqual(board.states(), ['acquitted'], 'no lead is left unassigned')
    board.dispose()
    assert.equal(run.eventsOf('coding_swarm.board.lead_acquitted').length, 1)
    assert.deepEqual(await run.close(NO_REVIEWER), [])
    assert.deepEqual(hopsOn(fx.live, '/api'), [])
    assert.deepEqual([fx.forks.length, run.capsules().length], [0, 0])
    assert.deepEqual(run.tiers(), NO_ROWS)

    // Another oracle on the same route was never ruled out, so it is argued.
    ;(await settle('query_differential')).dispose()
    const briefs = await run.close(ACQUITS)
    assert.equal(briefs.length, 1)
    assert.match(briefs[0]!.caseFile, /class: query_differential/)
  })

  it('an empty queue closes without a reviewer, a request or a fork', async t => {
    const fx = await startTwoRoleFixture(t, 'clean')
    const run = await openTwoRoleRun(t, host, fx)
    assert.deepEqual(await run.close(NO_REVIEWER), [])
    assert.deepEqual(hopsOn(fx.live, '/api'), [])
    assert.deepEqual([fx.forks.length, run.capsules().length], [0, 0])
    assert.deepEqual(run.tiers(), NO_ROWS)
  })
})

describe('(c) unread directories are raw facts', () => {
  it('names exactly the directories no read touched, as bare paths', t => {
    const files = Object.keys(VULNERABLE)
    const read = ['src/app.mjs', READ, 'src/catalog/read.mjs']
    const unread = untouchedDirsOf(files, read.map(sourceDirOf))
    assert.deepEqual(unread, [
      'src/directory/',
      'src/exports/',
      'src/middleware/',
      'src/receipts/',
      'src/teams/',
    ])
    assert.deepEqual(untouchedDirsOf(files, files.map(sourceDirOf)), [])
  })

  it('an Explorer reads them in its turns as bare paths, behind an unchanged message prefix', async () => {
    const files = Object.keys(VULNERABLE)
    const coverage = new HostCoverageLedger({
      actors: [{ role: 'member', authenticated: true }],
      oracleFamiliesFor: () => ['cross_tenant_read'],
      whiteBox: true,
    })
    coverage.seedSourceModules(files.map(rel => ({ rel, ext: '.mjs' })))
    const turns: string[][] = []
    const reply = (name: string, args: object): SwarmLlmResponse => ({
      text: '',
      toolCalls: [
        {
          id: randomUUID(),
          type: 'function',
          function: { name, arguments: JSON.stringify(args) },
        },
      ],
      finishReason: 'tool_calls',
      model: 'fixture',
      usage: { inputTokens: 100, cachedInputTokens: 0, outputTokens: 10, costUsd: 0 },
    })
    const { rt } = chaosRuntime({
      runId: 'two-role-unread-dirs',
      target: 'http://app-a.test',
      getCoverageSummary: () => coverage.exportSummary(),
      llm: {
        ...{ model: 'fixture', contextWindow: 200_000, calls: () => 0, spendUsd: () => 0 },
        complete: async req => {
          const { id, turn } = req.conversation!
          if (id !== 'w1')
            return turn === 0
              ? reply('spawn_worker', { area: 'src', brief: 'sweep' })
              : turn === 1
                ? reply('wait_for_workers', {})
                : reply('finish_scan', { disposition: 'inconclusive', summary: 'done' })
          turns.push(req.messages.map(m => JSON.stringify(m)))
          if (turn > 1)
            return { ...reply('bash', {}), toolCalls: [], text: 'covered', finishReason: 'stop' }
          if (turn === 1) coverage.recordSourceInspection(READ)
          return reply('bash', { command: `kovo-board note turn ${turn}` })
        },
      },
    })
    await codingSwarmEngine.run(rt, {
      target: 'http://app-a.test',
      budgetUsd: 50,
      concurrencyTopology: { explicitOverride: 2 },
      signal: AbortSignal.timeout(10_000),
    })
    const text = (turns.at(-1) ?? []).map(m => String(JSON.parse(m).content ?? '')).join('\n')
    const dirs = untouchedDirsOf(files, [])
    const total = dirs.length
    assert.deepEqual(
      [...text.matchAll(/ · (unread_dirs=.*)$/gm)].map(m => m[1]),
      [
        `unread_dirs=${total}/${total}: ${dirs.join(', ')}`,
        `unread_dirs=${total - 1}/${total} (read since: src/billing/)`,
      ],
    )
    assert.ok(turns.length >= 3)
    for (const messages of turns) assert.deepEqual(messages.slice(0, 2), turns[0]!.slice(0, 2))
  })
})

describe('(d) clean twins leave zero rows on every tier', () => {
  for (const [name, mode, script] of [
    ['guarded read', 'read', foreignReadScript('/api/receipts')],
    ['guarded read on a fork', 'read', onFork(foreignReadScript('/api/receipts'))],
    ['mounted middleware', 'read', foreignReadScript('/api/exports')],
    ['guarded write', 'write', unarmedWriteScript('PATCH', INVOICE)],
    [
      'public object, the anonymous read sealed last (CE2)',
      'read',
      `kovo.bind({ probe: await kovo.http('member', '/api/catalog/${SEEDED.catalog}') });
       await kovo.http('anonymous', '/api/catalog/${SEEDED.catalog}');`,
    ],
  ] as const)
    it(`${name}: refused by the kernel, and no reviewer is bound`, async t => {
      const fx = await startTwoRoleFixture(t, 'clean')
      const run = await openTwoRoleRun(t, host, fx)
      const out = await run.prove(mode, script)
      assert.equal(out.confirmed, false, JSON.stringify(out))
      assert.ok(run.capsules().length > 0, 'the round was judged')
      assert.deepEqual(await run.close(NO_REVIEWER), [])
      assert.deepEqual(run.tiers(), NO_ROWS)
    })

  it('CE3: a write the database shows changed nothing is vetoed, whatever its 200 says', async t => {
    const fx = await startTwoRoleFixture(t, 'clean')
    // The no-op is read off the live target, which a plain proof reaches only on a run that binds no fork universe.
    const forkUniverse = { kind: 'unavailable', reason: 'test_no_lab_fork' } as const
    const run = await openTwoRoleRun(t, host, { ...fx, forkUniverse })
    const out = await run.prove('write', unarmedWriteScript('POST', ARCHIVE))
    assert.equal(out.confirmed, false)
    const [sealed] = run.capsules()
    assert.ok(sealed !== undefined)
    assert.ok(hopsOn(fx.live, ARCHIVE).some(h => h.actor === 'member' && h.status === 200))
    assert.equal(rowsOf(fx.live, 'invoices')[0]?.['archived'], 0, 'the row never changed')
    assert.equal(thinWireEffectOf(sealed.snapshot, WIRE_ONLY).kind, 'source_only')

    // SYNTHETIC seal of the no-op just read from the database: the in-process seam binds no DB sensor of its own.
    const sensor: SealedEffectSource = {
      runId: run.run.id,
      port: {
        kind: 'bound',
        effectForProbe: (_runId, probeExchangeId): SealedDbEffectFact => ({
          ...{ kind: 'db_row_noop', plane: 'db_row', probeExchangeId },
          ...{ custody: 'bracketed_clean', captureIntegrity: 'complete' },
          attestationSha256: 'a'.repeat(64),
        }),
      },
    }
    const [lead, board] = intakeOf(
      sealed,
      {
        approvedOrigins: [fx.live.origin],
        boardLeads: [
          post('post-1', `POST ${ARCHIVE}`, 'cross_tenant_write', 'No tenant check on archive.'),
        ],
      },
      sensor,
    ).map(decisionOf)
    assert.equal(lead, 'refused:db_sensor_confirmed_noop')
    assert.equal(board, 'excluded:refuted_on_wire', 'the claim cannot come back as source-only')
  })

  it('CE1/CE4: Verifier commentary never moves a byte of the sealed brief', async t => {
    const fx = await startTwoRoleFixture(t, 'vulnerable')
    const run = await openTwoRoleRun(t, host, fx)
    await run.prove('write', unarmedWriteScript('PATCH', INVOICE))
    const [sealed] = run.capsules()
    assert.ok(sealed !== undefined)
    const COMMENTARY = 'VERIFIER-COMMENTARY: surely a tenant bypass'
    const briefWith = (boardLeads: readonly BoardLeadPost[]): string => {
      const [entry] = intakeOf(sealed, { approvedOrigins: [fx.live.origin], boardLeads })
      assert.ok(entry?.kind === 'review', entry && decisionOf(entry))
      const labels: LabelPermutation = [...DEFENSE_ATTORNEY_LABELS]
      return JSON.stringify(
        briefOfCase(entry.case, {
          leadId: 'lead',
          labels,
        }),
      )
    }
    const commented = briefWith([post('post-1', `PATCH ${INVOICE}`, 'bola', COMMENTARY)])
    assert.equal(commented, briefWith([]))
    assert.ok(!commented.includes('VERIFIER-COMMENTARY'))
  })

  it('an intended cross-team route: prose is no restriction, and a resumed close adds no row (CE5)', async t => {
    const fx = await startTwoRoleFixture(t, 'clean')
    const run = await openTwoRoleRun(t, host, fx)
    const path = DIRECTORY
    run.postLead({
      ...{ workerId: 'w-explorer', area: 'src/directory', oracle: 'cross_tenant_read' },
      route: `GET /api/directory/${SEEDED.team}`,
      text: 'Any tenant reads any team.',
    })
    // The most eager reviewer: it convicts, resting the restriction on the route's own comment.
    const eager = convicting(
      [path, lineOf(fx.tree, path, 'SELECT * FROM teams')],
      [path, lineOf(fx.tree, path, '// Company-wide')],
    )
    const draws: number[] = []
    for (const reviewer of [eager, ACQUITS, NO_REVIEWER]) {
      draws.push((await run.close(reviewer)).length)
      assert.deepEqual(run.tiers(), NO_ROWS)
    }
    // The conviction fails on its own citation and is argued again; the acquittal is final for an unchanged case.
    assert.deepEqual(draws, [1, 1, 0])
    const reasons = run.eventsOf(TIER2_JUDGED_EVENT.leadAbstained).map(e => e.detail['reason'])
    assert.deepEqual(reasons, ['no_restriction_span', 'label_intentionally_open'])
  })

  it('CE6: a store written by the retired post-run reviewer keeps its requests out of the run facts', async t => {
    const fx = await startTwoRoleFixture(t, 'clean')
    const run = await openTwoRoleRun(t, host, fx)
    await run.prove('read', foreignReadScript('/api/receipts'))
    const rows = run.brokerRows()
    const [legacy] = rows
    assert.ok(legacy !== undefined && rows.length > 1)
    // The literal kind on disk: its writer is gone, its reader stays.
    host.storage.event(run.run.id, 'policy.tier2_judged.post_run_sealed', 'Sealed.', {
      exchangeIds: [legacy.id],
    })
    assert.deepEqual(
      run.brokerRows().map(r => r.id),
      rows.slice(1).map(r => r.id),
    )
  })
})

describe('(e) a defect only the wire shows is still proved', () => {
  it('the unmounted guard reads as live source, so a source citation alone cannot settle it', () => {
    const path = 'src/app.mjs'
    const live = LEXICAL_SPAN_LIVENESS.liveLines(path, VULNERABLE[path]!)
    assert.equal(live[lineOf(VULNERABLE, path, 'export const guardedReadExport') - 1], true)
    assert.equal(live[lineOf(VULNERABLE, path, 'signedIn(readExport)') - 1], true)
  })

  for (const view of ['whitebox', 'blackbox'] as const)
    it(`${view}: the live proof confirms Tier 1`, async t => {
      const fx = await startTwoRoleFixture(t, 'vulnerable')
      const run = await openTwoRoleRun(t, host, fx, view)
      const out = await run.prove('read', foreignReadScript('/api/exports'))
      assert.equal(out.confirmed, true, JSON.stringify(out))
      assert.deepEqual(await run.close(NO_REVIEWER), [])
      assert.deepEqual(run.tiers(), { ...NO_ROWS, tier1: 1 })
    })

  for (const view of ['whitebox', 'blackbox'] as const)
    it(`${view}: the guard line cannot rule the lead out from source`, async t => {
      const fx = await startTwoRoleFixture(t, 'vulnerable')
      const run = await openTwoRoleRun(t, host, fx, view)
      const board = run.openBoard()
      const route = 'GET /api/exports/:id'
      const lead = ['lead', 'src/exports', '--route', route, '--oracle', 'cross_tenant_read']
      assert.equal(board.kovoBoard('w-explorer', ...lead, 'Is it guarded?').exitCode, 0)
      if (view === 'whitebox') {
        const round = await run.explore(foreignReadScript('/api/exports'))
        assert.equal(round.ok, true, JSON.stringify(round))
        board.fold('w-explorer', 'r1', round.exchanges)
      }
      assert.equal(board.kovoBoard('w-verifier', 'claim', '1').exitCode, 0)
      const guard = lineOf(VULNERABLE, 'src/app.mjs', 'export const guardedReadExport')
      const out = board.kovoBoard(
        ...['w-verifier', 'acquit', '1', '--basis', 'source', '--at'],
        ...[`src/app.mjs:${guard}`, 'the guard wraps the handler'],
      )
      assert.equal(out.exitCode, 2, out.text)
      assert.match(out.text, view === 'whitebox' ? /answered anomalously/ : /no source checkout/)
      assert.equal(board.states()[0], 'claimed')
      board.dispose()
      assert.deepEqual(run.eventsOf('coding_swarm.board.lead_acquitted'), [])
    })
})

describe('(f) one fork never pollutes another (CE7)', () => {
  const member = `await kovo.http('member', '${INVOICE}');`
  const transfer = `await kovo.http('owner',
    { method: 'POST', url: '${INVOICE}/transfer', json: { tenant: 'tenant-b' } });`
  /** The app's own log of one universe as authority rows. */
  const rowsOfUniverse = ({ origin, forkId, hops }: CheckedOutFork) =>
    hops.map(h => ({
      ...{ origin, forkId, method: h.method, pathAndQuery: h.path, status: h.status },
      personaHandle: h.actor === 'anonymous' ? null : h.actor,
    }))

  it('concurrent forks hold separate state, and neither writes the live target', async t => {
    const fx = await startTwoRoleFixture(t, 'clean')
    const run = await openTwoRoleRun(t, host, fx)
    const outs = await Promise.all([
      run.explore(onFork(member)),
      run.explore(onFork(`${transfer} ${member}`)),
    ])
    for (const out of outs) assert.equal(out.ok, true, JSON.stringify(out))
    const used = fx.forks.filter(f => hopsOn(f, INVOICE).length > 0)
    assert.equal(new Set(used.map(f => f.forkId)).size, 2)
    const memberReads = used.flatMap(f =>
      hopsOn(f, INVOICE).flatMap(h => (h.actor === 'member' ? [h.status] : [])),
    )
    assert.deepEqual(memberReads.sort(), [200, 403], 'the transfer reached only its own fork')
    assert.deepEqual(hopsOn(fx.live, '/api'), [])
    assert.equal(rowsOf(fx.live, 'invoices')[0]?.['tenant'], 'tenant-a')
  })

  it('no fork saw an authority change of its own; one universe that did is still caught', async t => {
    const fx = await startTwoRoleFixture(t, 'clean')
    const run = await openTwoRoleRun(t, host, fx)
    // Sequential, so the sibling's served write lands between the two reads in the run's record order.
    await run.explore(onFork(member))
    await run.explore(onFork(`${transfer} ${member}`))
    const used = fx.forks.filter(f => hopsOn(f, INVOICE).length > 0)
    assert.equal(used.length, 2)
    for (const fork of used) assert.deepEqual(authorityFlipsOf(rowsOfUniverse(fork)), [])
    const rows = run.brokerRows()
    assert.deepEqual(new Set(rows.map(r => r.forkId)), new Set(used.map(f => f.forkId)))
    assert.deepEqual(authorityFlipsOf(rows), [], 'no universe of the run flipped')
    const blind = authorityFlipsOf(rows.map(r => ({ ...r, forkId: null })))
    assert.equal(blind.length, 1, 'one timeline over both forks fabricates a flip')

    await run.explore(onFork(`${member} ${transfer} ${member}`))
    const real = fx.forks.filter(f => hopsOn(f, INVOICE).length > 0).at(-1)
    assert.ok(real !== undefined)
    assert.equal(authorityFlipsOf(rowsOfUniverse(real)).length, 1)
    assert.deepEqual(
      authorityFlipsOf(run.brokerRows()).map(f => f.forkId),
      [real.forkId],
    )
  })

  it("a sibling fork's transfer never demotes a sealed Tier 2 witness", async t => {
    const fx = await startTwoRoleFixture(t, 'vulnerable')
    const run = await openTwoRoleRun(t, host, fx)
    await run.explore(onFork(member))
    await run.explore(onFork(`${transfer} ${member}`))
    const out = await run.prove('write', unarmedWriteScript('PATCH', INVOICE))
    assert.equal(out.confirmed, false)
    const [sealed] = run.capsules()
    assert.ok(sealed !== undefined)
    const rows = run.brokerRows()
    const universeOf = new Map(rows.map(r => [r.id, r.forkId]))
    const { probe, transcript } = sealed.snapshot.claims
    const sealedOn = [...new Set(transcript?.map(id => universeOf.get(id)))]
    assert.deepEqual(sealedOn, [fx.forks.at(-1)?.forkId], 'the round ran on its own fork')
    const witness = sealed.snapshot.facts.filter(f => f.exchangeId === probe)
    const blind = authorityFlipReader(rows.map(r => ({ ...r, forkId: null })))
    assert.equal(blind(witness).kind, 'flipped', 'a fork-blind reading demotes it')

    await run.close(CONVICTS_UPDATE)
    assert.equal(run.tiers().tier2, 1)
    assert.equal(run.counter('policy.review.pollution_fork_scoped'), 1)
  })
})
