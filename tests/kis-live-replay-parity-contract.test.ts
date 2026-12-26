/**
 * Every capsule the live KIS tap persists is read back out of the run store and replayed at once. A real `Store` behind the
 * production seam port, tap, sanitizer, reader and untouched kernel; broken states are planted in the stored row or in
 * the verdict the tap is handed.
 */
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { describe, it, type TestContext } from 'node:test'
import {
  ContractViolationError,
  createContractScope,
  withContractScope,
} from '../src/server/core/contracts/index.ts'
import { seamKernelSnapshotPort } from '../src/server/engine/coding-swarm/seam-role-witness-port.ts'
import {
  evaluateTenancyCanary,
  type TenancyCanaryExchange,
  type TenancyCanaryInput,
  type TenancyCanaryVerdict,
} from '../src/server/kernel/index.ts'
import { Store } from '../src/server/store.ts'
import { sealHostBindingLedger } from '../src/server/verify/coding-prove/prove-binding-ledger.ts'
import { runGrantIsolationCustodyOf } from '../src/server/verify/coding-prove/prove-prior-run-custody.ts'
import { promiseHooksActive } from '../src/server/verify/coding-prove/prove-realm-microtasks.ts'
import {
  captureTenancyCanarySnapshot,
  sanitizeKernelInputSnapshot,
  type KernelInputSnapshotV1,
} from '../src/server/verify/replay/kernel-input-snapshot.ts'
import {
  checkKisParity,
  kisParityOf,
  type KisParity,
} from '../src/server/verify/replay/kis-live-parity.ts'
import { createTestExecutionSeam } from './helpers/seam-test-factory.ts'
import { captureKernelDirectSnapshot } from '../src/server/verify/replay/kis-host-gap-capsule.ts'

const PARITY = 'verify.kis.live_replay_parity'
const NEVER_GAINS = 'verify.kis.rejected_never_flips_confirmed_on_sanitize'
const CANARY = 'kovo_tc_4d2b8e6a0c9f1e3b5a7d9c2e4f6a8b0d'
const NO_LEDGER = sealHostBindingLedger({
  kind: 'replay',
  recorded: { entries: [], refusals: [], principals: [] },
})
const NO_CUSTODY = runGrantIsolationCustodyOf(undefined, '')

const enforce = () => createContractScope({ kind: 'enforce', expectDiagnostics: [] })

/** A cross-tenant read the kernel confirms (`leaks`) or rejects; `pad` pushes bodies out of the inline capsule. */
function tenancyInput(probeId: string, leaks: boolean, pad = ''): TenancyCanaryInput {
  const fact = (
    exchangeId: string,
    seq: number,
    actorPersona: string | null,
    actorTenant: string | null,
    status: number,
  ): TenancyCanaryExchange => ({
    exchangeId,
    seq,
    origin: 'https://catalog.example.test',
    method: 'GET',
    path: '/items/demo',
    status,
    actorPersona,
    actorTenant,
    responseHeaders: { 'content-type': 'application/json' },
    responseBody: JSON.stringify(
      status === 200
        ? { id: 'demo', tenant_id: 'tenant-a', marker: CANARY, pad }
        : { denied: true },
    ),
  })
  const setup = fact('setup', 1, 'owner-a', 'tenant-a', 200)
  const anon = fact('anon', 3, null, null, 401)
  return {
    mode: 'read',
    victimCanary: CANARY,
    hostMintLedger: [
      {
        canary: CANARY,
        ownerPersona: 'owner-a',
        ownerTenant: 'tenant-a',
        purpose: 'victim_seed',
        mintedInExchangeId: 'setup',
      },
    ],
    victimSetupExchange: setup,
    probeExchange: fact(probeId, 2, 'member-b', 'tenant-b', leaks ? 200 : 403),
    anonExchanges: [anon],
    transcript: [anon],
    priorRunGrants: [],
  }
}

/** The production seam port over a real run store, whose reads and writes `faults` may break. */
function seamOver(
  t: TestContext,
  faults: { readonly stored?: (json: string) => string; readonly dropBodies?: boolean } = {},
) {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-kis-parity-'))
  const store = new Store(dir)
  t.after(() => {
    store.close()
    rmSync(dir, { recursive: true, force: true })
  })
  const project = store.createProject({
    requestId: randomUUID(),
    name: 'app-a',
    seeds: ['https://app-a.example.test'],
    environment: 'public',
  })
  const { id: runId } = store.createRun({
    requestId: randomUUID(),
    projectId: project.id,
    goal: 'KIS parity',
    sourceMode: 'public',
    capabilityTier: 1,
    budgetUsd: 1,
    budgetRequests: 0,
    maxRpsPerOrigin: 1,
    workerConcurrency: 1,
    workerMaxTurns: 1,
  })
  const events: string[] = []
  const { stored = json => json, dropBodies = false } = faults
  const storage = {
    insertKernelInputSnapshot: (row: Parameters<Store['insertKernelInputSnapshot']>[0]) =>
      store.insertKernelInputSnapshot({ ...row, snapshotJson: stored(row.snapshotJson) }),
    readKisExchange: (id: string, sha256: string) =>
      dropBodies ? null : store.readKisExchange(id, sha256),
    event: (_runId: string | null, kind: string) => void events.push(kind),
    run: (id: string) => store.run(id),
  }
  const seam = createTestExecutionSeam({
    storage,
    swarmRuntime: {
      personas: new Map(),
      persistSwarmLead: () => assert.fail('the KIS tap never persists a swarm lead'),
    },
  })
  const counters = new Map<string, number>()
  const bump = (name: string) => void counters.set(name, (counters.get(name) ?? 0) + 1)
  const kis = seamKernelSnapshotPort(seam, runId, bump, 1024 * 1024)
  assert.ok(kis.port.kind === 'bound')
  const { port } = kis
  return {
    kis,
    events,
    count: (name: string) => counters.get(`kis.${name}`) ?? 0,
    rows: () => store.listKernelInputSnapshots(runId),
    settle: (
      input: TenancyCanaryInput,
      verdict: TenancyCanaryVerdict = evaluateTenancyCanary(input),
    ) => port.onTenancyCanaryEvaluated(input, verdict, NO_LEDGER, NO_CUSTODY),
  }
}

describe('live KIS replay parity', () => {
  it('replays confirmed and rejected capsules from the store, with no trip and no promise hook', async t => {
    const scope = enforce()
    await withContractScope(scope, async () => {
      const s = seamOver(t)
      s.settle(tenancyInput('leak', true))
      s.settle(tenancyInput('large', true, 'x y '.repeat(4096))) // its bodies live in `kis_exchanges`
      s.settle(tenancyInput('denied', false))
      assert.deepEqual(
        s.rows().map(r => r.outcome),
        ['confirmed', 'confirmed', 'rejected'],
      )
      assert.deepEqual([s.count('parity.evaluated'), s.count('parity.match')], [3, 3])
      assert.equal(await promiseHooksActive(), false)
    })
    scope.assertClean()
  })

  it('a confirmation lost in storage is recorded; the finding keeps its linked capsule', t => {
    const scope = enforce()
    const s = seamOver(t, {
      stored: json => json.replaceAll('"actorPersona":"member-b"', '"actorPersona":"owner-a"'),
    })
    withContractScope(scope, () => s.settle(tenancyInput('leak', true)))
    assert.deepEqual(
      scope.trips().map(({ first }) => [first.id, first.severity]),
      [[PARITY, 'diagnostic']],
    )
    assert.equal(s.count('parity.diverged'), 1)
    assert.equal(s.kis.linkage.linkOf('leak').kind, 'linked')
    assert.ok(!s.events.includes('v11.kis.persist_failed'), 'the row did persist')
  })

  it('an unreadable row trips for a confirmation, never for a rejection', t => {
    const large = 'x y '.repeat(4096)
    for (const leaks of [true, false]) {
      const scope = enforce()
      const s = seamOver(t, { dropBodies: true })
      withContractScope(scope, () => s.settle(tenancyInput('probe', leaks, large)))
      assert.equal(s.count('parity.unreadable'), 1)
      assert.equal(s.count('snapshot_probe_unreadable'), 1)
      assert.deepEqual(
        scope.trips().map(({ first }) => first.id),
        leaks ? [PARITY] : [],
      )
    }
  })

  it('a rejection whose saved copy confirms throws out of the persist path, after the row was reported', t => {
    const scope = enforce()
    const s = seamOver(t)
    const input = tenancyInput('leak', true)
    const denied = evaluateTenancyCanary(tenancyInput('denied', false))
    assert.equal(denied.confirmed, false)
    withContractScope(scope, () =>
      assert.throws(
        () => s.settle(input, denied),
        (err: unknown) =>
          err instanceof ContractViolationError && String(err.violation.id) === NEVER_GAINS,
      ),
    )
    assert.throws(() => scope.assertClean(), new RegExp(NEVER_GAINS))
    assert.equal(s.rows().length, 1)
    assert.equal(s.count('parity.diverged'), 1)
  })
})

describe('kisParityOf', () => {
  const capture = (input: TenancyCanaryInput): KernelInputSnapshotV1 =>
    captureTenancyCanarySnapshot(input, evaluateTenancyCanary(input))
  const read = (snapshot: KernelInputSnapshotV1) =>
    ({ ok: true, snapshot, storage: 'v3_content_addressed' }) as const
  const lost = (s: KernelInputSnapshotV1): KernelInputSnapshotV1 =>
    ({ ...s, canaries: [] }) as KernelInputSnapshotV1
  const live = capture(tenancyInput('leak', true))

  /** `parity` trips nothing. */
  const quiet = (parity: KisParity): void => {
    const scope = enforce()
    withContractScope(scope, () => checkKisParity(live, parity))
    scope.assertClean()
  }

  it('compares a sanitized capsule with its live verdict', () => {
    assert.deepEqual(kisParityOf(live, read(sanitizeKernelInputSnapshot(live))), { kind: 'match' })
    assert.deepEqual(kisParityOf(live, read(lost(live))), {
      kind: 'diverged',
      direction: 'lost_confirmation',
    })
  })

  it('a withheld attestation or binary body explains a lost confirmation, and only that', () => {
    const attested = {
      ...live,
      runGrantCustody: {
        wireAuthCustody: { kind: 'unattested', reason: 'test' },
        proberIdentity: { kind: 'attested', persona: 'member-b', identities: ['member-b'] },
      },
    } as KernelInputSnapshotV1
    const redacted = {
      ...lost(attested),
      runGrantCustody: {
        wireAuthCustody: { kind: 'unattested', reason: 'test' },
        proberIdentity: { kind: 'unattested', persona: 'member-b', reason: 'identity_redacted' },
      },
    } as KernelInputSnapshotV1
    const withheld = kisParityOf(attested, read(redacted))
    assert.deepEqual(withheld, { kind: 'not_comparable', why: 'attestation_withheld' })
    quiet(withheld)

    const binary = (bodyBase64: string, s: KernelInputSnapshotV1) =>
      ({
        ...s,
        facts: s.facts.map(f => ({
          ...f,
          responseBinary: { bodyBase64, truncated: bodyBase64 === '' },
        })),
      }) as KernelInputSnapshotV1
    const clipped = kisParityOf(binary('AAAA', live), read(binary('', lost(live))))
    assert.deepEqual(clipped, { kind: 'not_comparable', why: 'clipped' })
    quiet(clipped)

    const rejectedLive = { ...binary('AAAA', live), verdict: { ...live.verdict, confirmed: false } }
    assert.deepEqual(kisParityOf(rejectedLive as KernelInputSnapshotV1, read(live)), {
      kind: 'diverged',
      direction: 'gained_confirmation',
    })
  })

  it('a codec-less kernel round has nothing to compare', () => {
    const { oracle, facts, claims, canaries } = live
    const round = captureKernelDirectSnapshot({
      ...{ oracle, facts, claims, canaries },
      ...{ reasonCode: 'some_reject', reason: 'rejected', missingFact: null },
    })
    const parity = kisParityOf(round, read(round))
    assert.deepEqual(parity, { kind: 'not_comparable', why: 'kernel_direct' })
    quiet(parity)
  })
})
