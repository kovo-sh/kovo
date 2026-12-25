/**
 * Rung-1 (<5s, no Docker, no network, no LLM): the run close reconciles `verification_leads` with its own selection and
 * hands exactly those rows to the post-loop review.
 *
 * Every close is the real `closeRunSession` over a composed run session, the real `Store`, sealed capsules and a git
 * intake; only the attorney (the external model edge) is scripted.
 */
import { SCRIPTED_SPAN_CLAIMS } from '../scripts/lib/scripted-span-claims.mts'
import assert from 'node:assert/strict'
import { execFileSync } from 'node:child_process'
import { randomUUID } from 'node:crypto'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test, type TestContext } from 'node:test'
import {
  LEGACY_ALTERNATE_WITNESSES_KEY,
  storedWitnessSnapshotIds,
  WITNESS_REFS_EVIDENCE_KEY,
} from '../src/lead.ts'
import { composeRun } from '../src/server/app/compose/compose-run.ts'
import { PersonaAuthManager } from '../src/server/boundary/auth/persona-auth.ts'
import { RequestBroker } from '../src/server/boundary/transport/broker.ts'
import { CanaryBroker } from '../src/server/boundary/transport/canary-broker.ts'
import {
  closeRunSession,
  startPostLoopReview,
} from '../src/server/orchestration/run-session-close.ts'
import {
  startTier2JudgedPass,
  TIER2_JUDGED_EVENT,
} from '../src/server/orchestration/run-session-judged.ts'
import { createLlmTurnSource } from '../src/server/orchestration/run-session-turn-sources.ts'
import { openRunSession } from '../src/server/orchestration/run-session.ts'
import { projectReposDir } from '../src/server/remediation/github-repo-sync-api.ts'
import { disposeRunScope } from '../src/server/run-disposers.ts'
import { Store } from '../src/server/store.ts'
import type {
  AttorneyBrief,
  AttorneyInvocation,
} from '../src/server/verify/policy-corroboration/attorney-runner.ts'
import {
  saveKernelInputSnapshot,
  type KernelInputSnapshotV1,
} from '../src/server/verify/replay/kernel-input-snapshot.ts'
import { kx, ORIGIN, ROTATE, strippedSnapshotRow } from './helpers/review-lead-premise-fixture.ts'
import { withEnv } from './helpers/with-env.ts'
import { setupApprovedRun } from './v4-tier-helpers.ts'

const REVOKE = '/api/orgs/org-a/api-keys/revoke'

const stripped = (): KernelInputSnapshotV1 => JSON.parse(strippedSnapshotRow().snapshotJson)
const onPath = (s: KernelInputSnapshotV1, path: string): KernelInputSnapshotV1 => ({
  ...s,
  facts: s.facts.map(f => (f.path === ROTATE ? { ...f, path } : f)),
})
/** The same rejected attempt probed by another persona: a distinct witness of the same lead. */
const probedBy = (s: KernelInputSnapshotV1, persona: string): KernelInputSnapshotV1 => ({
  ...s,
  facts: s.facts.map(f =>
    f.exchangeId === s.claims.probe ? { ...f, exchangeId: 'prb-2', actorPersona: persona } : f,
  ),
  claims: { ...s.claims, probe: 'prb-2' },
})
/** A later attempt that recorded an anonymous serve of the very object: it is public. */
const provenPublic = (s: KernelInputSnapshotV1): KernelInputSnapshotV1 => ({
  ...s,
  facts: [
    ...s.facts,
    kx('anon-served', 20, 'POST', ROTATE, null, 200, { id: 'k1', label: 'public key label' }),
  ] as KernelInputSnapshotV1['facts'],
})

type Argue = (brief: AttorneyBrief, signal: AbortSignal) => Promise<AttorneyInvocation>
type RunStatus = Parameters<typeof closeRunSession>[1]['runStatus']

const ACQUITS: AttorneyInvocation = {
  kind: 'submitted',
  args: {
    violationCase: 'Any signed-in member is served.',
    steelmanDefense: 'The operation may be open to every member.',
    platformGlobalAuthority: 'none',
    executedBranchData: 'tenant_private_or_state_change',
    executedBranchPolicy: 'unspecified',
    restrictionBasis: 'none',
    requirementBasis: 'none_found',
    label: 'INTENTIONALLY_OPEN_OR_UNSPECIFIED',
    citations: [{ path: 'src/keys.js', startLine: 1, endLine: 1, role: 'unguarded_path' }],
  },
}

async function scan(t: TestContext) {
  const env = withEnv({ KOVO_ALLOW_LOCAL_LAB: '1' })
  const dir = mkdtempSync(join(tmpdir(), 'kovo-clead-reconcile-'))
  const storage = new Store(dir)
  const { runId } = await setupApprovedRun(storage, { seeds: [ORIGIN] })
  const broker = new RequestBroker({ transport: async () => assert.fail('no network') })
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
  const identity = ['-c', 'user.email=qa@kovo.test', '-c', 'user.name=qa']
  for (const args of [
    ['init', '-q'],
    ['add', '.'],
    ['commit', '-qm', 'fixture'],
  ])
    execFileSync('git', ['-C', repo, ...identity, ...args], { stdio: 'ignore' })

  const open = (deadline: 'ahead' | 'passed' = 'ahead') => {
    storage.updateRun(runId, { status: 'running', phase: 'investigation' })
    const graph = composeRun(
      {
        storage,
        broker,
        personaAuth: new PersonaAuthManager(),
        canaryBroker: new CanaryBroker({ storage }),
        profiles: [],
        signal: new AbortController().signal,
        maxDurationMs: 60_000,
        permitted: () => true,
        ...(deadline === 'passed'
          ? { hardStop: { hardStopMs: Date.now(), wrapReserveMs: 1_000 } }
          : {}),
      },
      storage.run(runId),
    )
    return openRunSession(graph, storage.run(runId), createLlmTurnSource())
  }
  /** Closes `session`; returns the lead ids argued, and the close's own `v9.lead.settled` detail (`null`: none). */
  const close = async (
    session: ReturnType<typeof open>,
    runStatus: RunStatus,
    argue: Argue = async () => ({ kind: 'failed', detail: 'scripted abstain' }),
  ) => {
    const argued: string[] = []
    const cursor = storage.eventsAfter(runId, 0).length
    await closeRunSession(
      session,
      {
        ...{ workerStatus: 'complete', workerOutcome: 'done', turnsUsed: 1 },
        ...{ partialReport: true, runStatus, threatModel: null, sweep: null },
      },
      () => undefined,
      null,
      (s, leads, parent) =>
        startPostLoopReview(
          s,
          leads,
          (rs, plan, intake, wall) =>
            startTier2JudgedPass(rs, plan, intake, wall, () => ({
              kind: 'bound',
              model: 'scripted',
              port: {
                spanClaims: SCRIPTED_SPAN_CLAIMS,
                argue: (brief, signal) => {
                  argued.push(brief.leadId)
                  return argue(brief, signal)
                },
              },
              close: async () => undefined,
              spendUsd: () => 0,
            })),
          parent,
        ),
    )
    const events = storage.eventsAfter(runId, 0).slice(cursor)
    assert.deepEqual(
      events.filter(e => e.kind === 'seam.close.step_failed').map(e => e.detail),
      [],
    )
    return { argued, settled: events.find(e => e.kind === 'v9.lead.settled')?.detail ?? null }
  }
  const seal = (s: KernelInputSnapshotV1): string => {
    const saved = saveKernelInputSnapshot(storage, s, { runId })
    assert.ok(saved.saved)
    return saved.row.id
  }
  const leads = () => storage.listVerificationLeadsForRun(runId, { includeSuperseded: true })
  const abstained = () =>
    storage.eventsAfter(runId, 0).filter(e => e.kind === TIER2_JUDGED_EVENT.leadAbstained)
  return { storage, runId, open, close, seal, leads, abstained }
}

test('a budget pause persists leads unreviewed; the resumed close retracts the one proven public', async t => {
  const s = await scan(t)
  s.seal(stripped())
  s.seal(onPath(stripped(), REVOKE))
  const paused = await s.close(s.open(), 'budget_paused')
  assert.deepEqual(paused.argued, [], 'a budget pause has no Phase 2')
  const [decoy, kept] = [ROTATE, REVOKE].map(path =>
    s.leads().find(l => l.operationKey === `POST ${path}`)!,
  )
  assert.ok(decoy && kept)

  s.seal(provenPublic(stripped()))
  const resumed = await s.close(s.open(), 'complete')
  assert.deepEqual(resumed.argued, [kept.id], 'TP twin: the other lead is argued under its own id')
  assert.equal(resumed.settled?.['retracted'], 1)
  assert.deepEqual(
    s.leads().map(l => l.id),
    [kept.id],
  )
})

test('operator triage survives a close: dismissed is never argued, reverify_requested keeps its id', async t => {
  const s = await scan(t)
  s.seal(stripped())
  s.seal(onPath(stripped(), REVOKE))
  await s.close(s.open(), 'budget_paused')
  const [rotate, revoke] = [ROTATE, REVOKE].map(
    path => s.leads().find(l => l.operationKey === `POST ${path}`)!.id,
  )
  s.storage.setVerificationLeadDisposition(s.runId, rotate!, 'reverify_requested')
  s.storage.setVerificationLeadDisposition(s.runId, revoke!, 'dismissed')
  assert.deepEqual((await s.close(s.open(), 'budget_paused')).argued, [])
  const acquitted = await s.close(s.open(), 'complete', async () => ACQUITS)
  assert.deepEqual(acquitted.argued, [rotate])
  const again = await s.close(s.open(), 'complete', async () => ACQUITS)
  assert.deepEqual(again.argued, [rotate], 'a re-verify request bypasses the cached acquittal')
  // Newer evidence refutes the re-verify request: the operator's row stays, and is not argued.
  s.seal(provenPublic(stripped()))
  assert.deepEqual((await s.close(s.open(), 'complete')).argued, [])
  assert.deepEqual(
    new Map(s.leads().map(l => [l.id, l.operatorDisposition])),
    new Map([
      [rotate, 'reverify_requested'],
      [revoke, 'dismissed'],
    ]),
  )
})

test('an alternate witness a later session adds is persisted with its own provenance', async t => {
  const s = await scan(t)
  const own = s.seal(stripped())
  await s.close(s.open(), 'budget_paused')
  const [first] = s.leads()
  const alternate = s.seal(probedBy(stripped(), 'editor_a'))
  await s.close(s.open(), 'budget_paused')
  const [second] = s.leads()
  assert.equal(second!.id, first!.id)
  assert.equal(second!.attemptCount, 2)
  assert.deepEqual(storedWitnessSnapshotIds(second!.evidence), [own, alternate])
  const refs = second!.evidence[WITNESS_REFS_EVIDENCE_KEY] as Record<string, unknown>[]
  for (const ref of refs)
    assert.deepEqual([ref['kind'], ref['admitClass']], ['sealed', first!.admitClass])
  await s.close(s.open(), 'budget_paused')
  assert.deepEqual(s.leads(), [second], 'an unchanged close writes nothing')
})

test('only a session standing on the run settles its leads', async t => {
  const stopped = async (deadline: 'ahead' | 'passed') => {
    const s = await scan(t)
    s.seal(stripped())
    const session = s.open(deadline)
    s.storage.command({ requestId: randomUUID(), runId: s.runId, action: 'stop' })
    const { argued, settled } = await s.close(session, null)
    return { argued: argued.length, settled: settled !== null }
  }
  assert.deepEqual(await stopped('passed'), { argued: 1, settled: true })
  assert.deepEqual(await stopped('ahead'), { argued: 0, settled: false })
})

test('an unreadable capsule argues nothing and erases nothing', async t => {
  const s = await scan(t)
  s.seal(stripped())
  await s.close(s.open(), 'budget_paused')
  const before = s.leads()
  assert.equal(before.length, 1)
  const broken = s.seal(onPath(stripped(), REVOKE))
  s.storage.client
    .prepare('UPDATE kernel_input_snapshots SET snapshot_json = ? WHERE id = ?')
    .run('{not json', broken)
  const { argued, settled } = await s.close(s.open(), 'complete')
  assert.deepEqual([argued, settled?.['unreadableSnapshots'], settled?.['retracted']], [[], 1, 0])
  assert.deepEqual(s.leads(), before)
})

test('a resumed session hydrates earlier confirmations: capsules keep their opId and oracle', async t => {
  const s = await scan(t)
  assert.deepEqual(s.open().confirmedOperations.operations(), [])
  const gql = stripped()
  const opId = 'gql:mutation:rotateKey'
  const query = 'mutation rotateKey { rotateKey { id } }'
  s.seal({
    ...gql,
    outcome: 'confirmed',
    facts: gql.facts.map(f =>
      f.path === ROTATE
        ? { ...f, path: '/graphql', requestBody: { query, operationName: 'rotateKey' } }
        : f,
    ),
  } as KernelInputSnapshotV1)
  s.seal(onPath(stripped(), REVOKE))
  const superseded = s.storage.upsertVerificationLead({
    ...{ runId: s.runId, origin: ORIGIN, method: 'GET', pathTemplate: '/api/files/:id' },
    ...{ operationKey: 'GET /api/files/:id', vulnClass: 'bola', oracle: 'bola' },
  })
  s.storage.client
    .prepare('UPDATE verification_leads SET superseded_by_finding_id = ? WHERE id = ?')
    .run('finding-1', superseded.id)
  const session = s.open()
  const operations = session.confirmedOperations.operations()
  assert.deepEqual(
    operations.map(o => [o.operationKey, o.scope.kind, o.vulnClass]),
    [
      [`POST /graphql#${opId}`, 'oracle', 'access_control'],
      ['GET /api/files/:id', 'any_oracle', null],
    ],
    'a rejected capsule confirms nothing',
  )
  assert.equal(session.graph.trace.get('seam.lead.confirmed_observed'), 2)
})

test('an acquittal is durable while a sibling still argues, and is recorded once', async t => {
  const s = await scan(t)
  s.seal(stripped())
  s.seal(onPath(stripped(), REVOKE))
  let durableMidPass = 0
  let calls = 0
  const { argued } = await s.close(s.open(), 'complete', async (_brief, signal) => {
    calls += 1
    if (calls === 1) return ACQUITS
    while (s.abstained().length === 0 && !signal.aborted)
      await new Promise(resolve => setImmediate(resolve))
    durableMidPass = s.abstained().filter(e => e.detail['acquittalKey'] !== null).length
    return { kind: 'failed', detail: 'scripted fault' }
  })
  assert.equal(argued.length, 2)
  assert.equal(durableMidPass, 1)
  assert.deepEqual(new Set(s.abstained().map(e => e.detail['leadId'])), new Set(argued))
  assert.equal(s.abstained().length, 2)
  // The resumed close argues only the case that was never acquitted.
  assert.deepEqual((await s.close(s.open(), 'complete')).argued, [argued[1]])
})

test('witness evidence decodes typed and legacy rows, and refuses a malformed one', () => {
  const ref = {
    ...{ kind: 'sealed', kisSnapshotId: 'k1', admitClass: 'premise_gap' },
    ...{ rejectCode: 'missing_victim_canary', missingFact: null },
  }
  const typed = (refs: unknown) => storedWitnessSnapshotIds({ [WITNESS_REFS_EVIDENCE_KEY]: refs })
  assert.deepEqual(typed([ref, { ...ref, kisSnapshotId: 'k2' }]), ['k1', 'k2'])
  assert.deepEqual(typed([{ kind: 'explore', probeExchangeId: 'x', denialExchangeIds: [] }]), [])
  assert.equal(typed([ref, { ...ref, admitClass: 'refuted' }]), null)
  assert.deepEqual(storedWitnessSnapshotIds({ [LEGACY_ALTERNATE_WITNESSES_KEY]: ['k2'] }), ['k2'])
  assert.deepEqual(storedWitnessSnapshotIds({}), [])
  assert.equal(storedWitnessSnapshotIds({ [LEGACY_ALTERNATE_WITNESSES_KEY]: [7] }), null)
})
