/**
 * Rung-1 (<5s, no Docker, no network, no LLM): P40 S2 C1.
 *
 * (a) A scan Phase 1 stopped on its deadline still runs Phase 2: the real `closeRunSession` over a composed run session,
 *     the real `Store` (its sealed capsule settles one open `verification_leads` row at close), a real git intake and the
 *     production coordinator (`startPostLoopReview` -> `startTier2JudgedPass`). Only the attorney (the external model
 *     edge) is scripted. The deadline is the CLI's own mechanism: a wake-armed `RunHardStop` caps the session deadline.
 *     An operator cancel before the deadline, and a superseded session, still skip Phase 2.
 * (b) A grant recorded elsewhere in the run pollutes a sealed round only when it touches the round's actor or object; one
 *     inside the round's own window always does.
 */
import { SCRIPTED_SPAN_CLAIMS } from '../scripts/lib/scripted-span-claims.mts'
import assert from 'node:assert/strict'
import { execFileSync } from 'node:child_process'
import { randomUUID } from 'node:crypto'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { describe, test, type TestContext } from 'node:test'
import { composeRun } from '../src/server/app/compose/compose-run.ts'
import { PersonaAuthManager } from '../src/server/boundary/auth/persona-auth.ts'
import { BROKER_CUT_MARK_HEADER } from '../src/server/core/http/stream-horizon.ts'
import { RequestBroker } from '../src/server/boundary/transport/broker.ts'
import { CanaryBroker } from '../src/server/boundary/transport/canary-broker.ts'
import {
  closeRunSession,
  startPostLoopReview,
} from '../src/server/orchestration/run-session-close.ts'
import {
  startTier2JudgedPass,
  TIER2_JUDGED_EVENT,
  type Tier2AttorneyBinder,
} from '../src/server/orchestration/run-session-judged.ts'
import { createLlmTurnSource } from '../src/server/orchestration/run-session-turn-sources.ts'
import { openRunSession, type RunSession } from '../src/server/orchestration/run-session.ts'
import { projectReposDir } from '../src/server/remediation/github-repo-sync-api.ts'
import { RunContext } from '../src/server/run-context.ts'
import { disposeRunScope } from '../src/server/run-disposers.ts'
import { Store } from '../src/server/store.ts'
import type { AttorneyPort } from '../src/server/verify/policy-corroboration/attorney-runner.ts'
import {
  NO_RUN_AUTHORITY,
  SEALED_GRANT_BEFORE_PROBE,
} from '../src/server/verify/policy-corroboration/state-pollution.ts'
import {
  saveKernelInputSnapshot,
  type KernelInputSnapshotV1,
  type KisFact,
} from '../src/server/verify/replay/kernel-input-snapshot.ts'
import { grantFactOf } from './helpers/earlier-grants.ts'
import { ORIGIN, strippedSnapshotRow } from './helpers/review-lead-premise-fixture.ts'
import { withEnv } from './helpers/with-env.ts'
import { setupApprovedRun } from './v4-tier-helpers.ts'
import { placeRun } from './helpers/place-run.ts'

// ---------------------------------------------------------------------------------------------------------------------
// (a) Phase 2 on a deadline stop
// ---------------------------------------------------------------------------------------------------------------------

interface Scan {
  readonly storage: Store
  readonly runId: string
  readonly session: RunSession
  readonly stopRunTask: AbortController
}

/** A composed run session over a committed project repo and one sealed capsule (settled into a lead at close). */
async function scan(t: TestContext, deadline: 'passed' | 'ahead'): Promise<Scan> {
  const env = withEnv({ KOVO_ALLOW_LOCAL_LAB: '1' })
  const dir = mkdtempSync(join(tmpdir(), 'kovo-p40-s2-'))
  const storage = new Store(dir)
  const { runId } = await setupApprovedRun(storage, { seeds: [ORIGIN] })
  const broker = new RequestBroker({
    transport: async () => Promise.reject(new Error('no network')),
  })
  t.after(async () => {
    await broker.closeTransport()
    disposeRunScope(runId)
    storage.close()
    rmSync(dir, { recursive: true, force: true })
    env[Symbol.dispose]()
  })
  const repo = join(projectReposDir(storage.directory, storage.run(runId).projectId), 'acme', 'app')
  mkdirSync(join(repo, 'src'), { recursive: true })
  writeFileSync(join(repo, 'src/keys.js'), 'export const rotate = (req, res) => res.json({})\n')
  const git = (...args: string[]) =>
    execFileSync(
      'git',
      ['-C', repo, '-c', 'user.email=qa@kovo.test', '-c', 'user.name=qa', ...args],
      { stdio: 'ignore' },
    )
  git('init', '-q')
  git('add', '.')
  git('commit', '-qm', 'fixture')
  assert.ok(
    saveKernelInputSnapshot(storage, JSON.parse(strippedSnapshotRow().snapshotJson), { runId })
      .saved,
  )
  placeRun(storage, runId, { status: 'running', phase: 'investigation' })
  const stopRunTask = new AbortController()
  const now = Date.now()
  const graph = composeRun(
    {
      storage,
      broker,
      personaAuth: new PersonaAuthManager(),
      canaryBroker: new CanaryBroker({ storage }),
      profiles: [],
      signal: stopRunTask.signal,
      maxDurationMs: 60_000,
      permitted: () => true,
      // The CLI's wake-armed outer stop: the session deadline is capped at `hardStopMs - wrapReserveMs`.
      ...(deadline === 'passed' ? { hardStop: { hardStopMs: now, wrapReserveMs: 1_000 } } : {}),
    },
    storage.run(runId),
  )
  const session = openRunSession(graph, storage.run(runId), createLlmTurnSource())
  assert.ok(session.repoDir !== null, 'the project repo is mounted')
  assert.equal(session.graph.runtime.wallNow() >= session.deadlineMs, deadline === 'passed')
  return { storage, runId, session, stopRunTask }
}

/** The scripted attorney (the external model edge): abstains on every case; records the signal it was bound under. */
function attorney(): { binder: Tier2AttorneyBinder; bound: AbortSignal[] } {
  const bound: AbortSignal[] = []
  const port: AttorneyPort = {
    spanClaims: SCRIPTED_SPAN_CLAIMS,
    argue: async () => ({ kind: 'no_verdict', detail: 'scripted abstain' }),
  }
  const binder: Tier2AttorneyBinder = input => {
    bound.push(input.signal)
    return {
      kind: 'bound',
      model: 'scripted',
      port,
      close: async () => undefined,
      spendUsd: () => 0,
    }
  }
  return { binder, bound }
}

/** `closeRunSession` exactly as the session's `dispose` calls it when no turn source settled the run. */
function closeUnsettled(s: Scan, binder: Tier2AttorneyBinder): Promise<void> | null {
  return closeRunSession(
    s.session,
    {
      workerStatus: 'failed',
      workerOutcome: 'Run session ended before its turn source settled it.',
      turnsUsed: 0,
      runStatus: null,
      partialReport: true,
      threatModel: null,
      sweep: null,
    },
    () => undefined,
    null,
    (session, leads, parent, released) =>
      startPostLoopReview(
        session,
        leads,
        (rs, plan, intake, wall) => startTier2JudgedPass(rs, plan, intake, wall, binder),
        parent,
        released,
      ),
  )
}

const tier2Kinds = (s: Scan): string[] =>
  s.storage
    .eventsAfter(s.runId, 0)
    .map(e => e.kind)
    .filter(
      k =>
        k.startsWith('policy.tier2_judged.') &&
        !k.startsWith(`${TIER2_JUDGED_EVENT.leadAbstained}`),
    )

/** The CLI's own stop past its poll deadline (`scripts/cli.ts`): the run row leaves `running`, the run task aborts. */
function stopRun(s: Scan): void {
  s.storage.command({ requestId: randomUUID(), runId: s.runId, action: 'stop' })
  s.stopRunTask.abort(new Error('run stopped'))
  assert.equal(s.storage.run(s.runId).status, 'stopped')
}

describe('(a) Phase 2 runs when Phase 1 stopped on its deadline', () => {
  test('deadline stop with an open persisted lead: started + settled under its own wall signal', async t => {
    const s = await scan(t, 'passed')
    stopRun(s)
    const { binder, bound } = attorney()
    const pending = closeUnsettled(s, binder)
    assert.ok(pending !== null, 'the close waits for Phase 2')
    await pending
    const leads = s.storage.listVerificationLeadsForRun(s.runId)
    assert.ok(leads.length > 0, 'the close settled the sealed capsule into an open lead')
    assert.deepEqual(tier2Kinds(s), [TIER2_JUDGED_EVENT.started, TIER2_JUDGED_EVENT.settled])
    assert.equal(bound.length, 1)
    assert.equal(bound[0]!.aborted, true, 'the pass wall ends with the pass')
    const started = s.storage
      .eventsAfter(s.runId, 0)
      .find(e => e.kind === TIER2_JUDGED_EVENT.started)!
    assert.ok(Number(started.detail['maxWallMs']) <= 1_800_000)
    assert.equal(s.session.graph.signal.aborted, true, 'Phase 1 signal was already aborted')
    const failed = s.storage
      .eventsAfter(s.runId, 0)
      .filter(e => e.kind === 'seam.close.step_failed')
    assert.deepEqual(failed, [])
    assert.equal(s.storage.run(s.runId).status, 'stopped', 'Phase 2 never settles the run row')
  })

  test('deadline passed while the session still owns the run (dispose path): Phase 2 still runs', async t => {
    const s = await scan(t, 'passed')
    const { binder } = attorney()
    await closeUnsettled(s, binder)
    assert.deepEqual(tier2Kinds(s), [TIER2_JUDGED_EVENT.started, TIER2_JUDGED_EVENT.settled])
  })

  test('operator cancel before the deadline skips Phase 2 cleanly', async t => {
    const s = await scan(t, 'ahead')
    stopRun(s)
    const { binder, bound } = attorney()
    assert.equal(closeUnsettled(s, binder), null, 'the close tears down synchronously')
    assert.deepEqual(tier2Kinds(s), [])
    assert.equal(bound.length, 0)
    assert.ok(s.storage.eventsAfter(s.runId, 0).some(e => e.kind === 'seam.session.closed'))
  })

  test('a run already disposed when the close starts: no review, teardown still lands', async t => {
    const s = await scan(t, 'passed')
    s.storage.command({ requestId: randomUUID(), runId: s.runId, action: 'stop' })
    const context = new RunContext({ runId: s.runId })
    await context.drainAndDispose()
    s.stopRunTask.abort(context.signal.reason)
    const { binder, bound } = attorney()
    await closeUnsettled(s, binder)
    assert.equal(bound.length, 0, 'no attorney is bound on disposed resources')
    const kinds = s.storage.eventsAfter(s.runId, 0).map(e => e.kind)
    assert.ok(kinds.includes('seam.close.review_cut_short'))
    assert.ok(kinds.includes('seam.session.closed'))
  })

  test('an abort that is no run disposal (kill switch, supersede) ends a running deadline review', async t => {
    const s = await scan(t, 'passed')
    const { binder, bound } = attorney()
    const pending = closeUnsettled(s, binder)
    assert.ok(pending !== null)
    s.stopRunTask.abort(new Error('superseded'))
    await pending
    assert.equal(bound.length, 0)
    const kinds = s.storage.eventsAfter(s.runId, 0).map(e => e.kind)
    assert.ok(kinds.includes('seam.close.review_cut_short'))
    assert.ok(kinds.includes('seam.session.closed'))
  })

  test('a superseded session past its deadline never reviews the successor run', async t => {
    const s = await scan(t, 'passed')
    const run = s.storage.run(s.runId)
    s.storage.updateRun(s.runId, { goalRevision: run.goalRevision + 1 })
    s.stopRunTask.abort(new Error('superseded'))
    const { binder, bound } = attorney()
    assert.equal(closeUnsettled(s, binder), null)
    assert.deepEqual(tier2Kinds(s), [])
    assert.equal(bound.length, 0)
  })
})

// ---------------------------------------------------------------------------------------------------------------------
// (b) A run-wide grant pollutes only the round it touches
// ---------------------------------------------------------------------------------------------------------------------

const APP = 'http://127.0.0.1:4420'

function kx(
  exchangeId: string,
  who: string,
  method: string,
  path: string,
  status: number,
  body?: unknown,
  extra: Partial<KisFact> = {},
): KisFact {
  return {
    exchangeId,
    seq: null,
    origin: APP,
    method,
    path,
    requestHeaders: {},
    status,
    actorPersona: who,
    actorTenant: null,
    ...(body === undefined ? {} : { responseBody: JSON.stringify(body), responseJson: body }),
    ...extra,
  }
}

/** A sealed round: `member_a` served project 7, `member_a2` refused it; `grant` landed in its window or earlier in the run. */
function roundWith(grant: KisFact, landed: 'in_window' | 'run_wide'): KernelInputSnapshotV1 {
  const reasonCode = 'missing_role_restriction_premise'
  return {
    schemaVersion: 1,
    oracle: 'intra_tenant_rbac',
    opId: null,
    outcome: 'rejected',
    reasonCode,
    failedStage: null,
    facts: [
      kx('probe', 'member_a', 'GET', '/api/projects/7', 200, { id: 7 }),
      kx('peer', 'member_a2', 'GET', '/api/projects/7', 403),
      grant,
    ],
    personas: [],
    claims: {
      probe: 'probe',
      anonControls: [],
      controls: ['peer'],
      transcript: null,
      ...(landed === 'run_wide' ? { priorRunGrants: [grant.exchangeId] } : {}),
    },
    canaries: [],
    policyPremise: null,
    verdict: { confirmed: false, reasonCode, rejectedBy: reasonCode, reason: reasonCode },
  }
}

const share = (
  id: string,
  who: string,
  path: string,
  body: unknown,
  extra: Partial<KisFact> = {},
) =>
  kx(id, who, 'POST', path, 201, body, {
    requestBody: body,
    isShareOrGrantMutation: true,
    ...extra,
  })
const codeOf = (s: KernelInputSnapshotV1) => grantFactOf(s, NO_RUN_AUTHORITY)?.code ?? null

describe('(b) sealed_grant_before_probe stays scoped to what a grant touches', () => {
  test('a grant on another object and another principal pollutes only the round whose window it landed in', () => {
    const unrelated = share('g', 'owner_b', '/api/notes/1/shares', { to: 'member_b' })
    assert.equal(codeOf(roundWith(unrelated, 'in_window')), SEALED_GRANT_BEFORE_PROBE)
    assert.equal(codeOf(roundWith(unrelated, 'run_wide')), null)
  })

  test('an unrelated non-grant write pollutes nothing', () => {
    const sent = { requestBody: { title: 't' } }
    const note = kx('w', 'owner_b', 'POST', '/api/notes', 201, { id: 9 }, sent)
    for (const landed of ['in_window', 'run_wide'] as const)
      assert.equal(codeOf(roundWith(note, landed)), null, landed)
  })

  test('a run-wide grant touching the actor or the object still abstains', () => {
    const cases: ReadonlyArray<readonly [string, KisFact]> = [
      [
        'names the probed object',
        share('g', 'owner_a', '/api/projects/7/shares', { to: 'member_c' }),
      ],
      ['names the actor', share('g', 'owner_b', '/api/teams/3/members', { member: 'member_a' })],
    ]
    for (const [name, grant] of cases)
      assert.equal(codeOf(roundWith(grant, 'run_wide')), SEALED_GRANT_BEFORE_PROBE, name)
    const joined = share('g', 'member_a', '/api/teams/3/join', { team: 3 })
    const cut = share(
      'g',
      'owner_b',
      '/api/teams/3/members',
      { to: 'member_c' },
      {
        responseHeaders: { [BROKER_CUT_MARK_HEADER]: '1' },
      },
    )
    for (const grant of [joined, cut])
      assert.equal(codeOf(roundWith(grant, 'in_window')), SEALED_GRANT_BEFORE_PROBE, grant.path)
  })
})
