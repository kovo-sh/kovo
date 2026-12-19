/**
 * `PersonaSeedCustody` through the production in-process seam (C103 M2 / E5): a declared `db_planted` persona is
 * vaulted by `createInProcessExecutionSeam` -> `createProjectPersona` with its markers + `plantedRows` sidecar, and the
 * planted-row pk reaches the untouched tenancy kernel through the seam's grant (`ResolvedPersona.plantedRows`).
 *   a. the vault sidecar holds the declared row (`readPersonaPlantedRowsFile`); an `unseeded` persona has none;
 *   b. a malformed `db_planted` custody (a row naming no declared marker) fails the cell setup, leaving no rows;
 *   c. vulnerable loopback twin: another tenant's member reads the owner's planted pk under its OWN attested tenant
 *      prefix (the C101 tenant-scope swap), the HTML page carries no id; CC-W1D (Verdict-flip): a seed-planted pk is no
 *      wire custody, so nothing binds and 0 confirmations persist;
 *   d. clean twin (tenant-enforced): strict 0 persisted confirmations, the outer `reasonCode` a kernel rejection;
 *   e. a fresh `createKernel()` judging the twin's real wire rejects `victim_object_binding_missing` with or without the
 *      sidecar's vault-read `{ table, pk }` (the row is never object custody).
 */
import assert from 'node:assert/strict'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { after, describe, it, type TestContext } from 'node:test'
import {
  createInProcessExecutionSeam,
  type InProcessExecutionSeamOptions,
  type InProcessServices,
} from '../src/server/app/in-process-execution-seam.ts'
import { runCell } from '../src/server/app/run-cell.ts'
import { PersonaAuthManager } from '../src/server/boundary/auth/persona-auth.ts'
import { readPersonaPlantedRowsFile } from '../src/server/boundary/custody/persona-planted-rows.ts'
import { RequestBroker } from '../src/server/boundary/transport/broker.ts'
import { CanaryBroker } from '../src/server/boundary/transport/canary-broker.ts'
import { kovoCredentialsDir } from '../src/server/core/config/kovo-paths.ts'
import { createKernel } from '../src/server/kernel/index.ts'
import type {
  HostCanaryMintRecord,
  TenancyCanaryExchange,
} from '../src/server/kernel/support/tenancy-types.ts'
import type {
  KovoEngine,
  ProofScriptInput,
  ProofScriptOutcome,
} from '../src/server/core/ports/kovo-scan-runtime.ts'
import { saveModelProfile } from '../src/server/runtime/llm/model-settings.ts'
import { Store } from '../src/server/store.ts'
import { listenDisposable } from './helpers/disposable.ts'
import {
  plantedRowSeamFixture,
  type PlantedRowSeamFixture,
  type PlantedRowTwin,
} from './helpers/seam-planted-row-factory.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'
process.env.KOVO_ALLOW_LOCAL_MODEL = '1'
process.env.KOVO_SCA_TRIVY = 'off'

const INERT_PROFILE = {
  name: 'Planted-Row-Inert',
  endpoint: 'http://127.0.0.1:9/v1',
  model: 'kovo-planted-row-inert',
  protocol: 'responses' as const,
  key: 'sk-planted-row-inert-000000000000000',
  priority: 100,
  enabled: true,
  contextWindow: 128_000,
  maxTokens: 4096,
  thinkingLevel: 'medium' as const,
  roleAffinity: 'tactical' as const,
  inputCostPerMtok: 0,
  cachedInputCostPerMtok: 0,
  outputCostPerMtok: 0,
}

const cleanups: Array<() => void> = []
after(() => {
  for (const fn of cleanups.reverse()) fn()
})

type Listen = Pick<TestContext, 'after'>

async function listen(t: Listen, fx: PlantedRowSeamFixture, twin: PlantedRowTwin) {
  return (await listenDisposable(t, fx.handler(twin))).origin
}

async function cellStore(): Promise<{ storage: Store; services: InProcessServices }> {
  const dir = mkdtempSync(join(tmpdir(), 'seam-planted-row-'))
  const storage = new Store(dir)
  cleanups.push(() => {
    storage.close()
    rmSync(dir, { recursive: true, force: true })
  })
  await saveModelProfile(INERT_PROFILE, storage, { skipConnectionCheck: true })
  const canaryBroker = new CanaryBroker({ storage })
  const broker = new RequestBroker({
    storage,
    canaryBroker,
    resolve: async () => [{ address: '127.0.0.1', family: 4 }],
  })
  return { storage, services: { broker, personaAuth: new PersonaAuthManager(), canaryBroker } }
}

function cellOptions(
  storage: Store,
  services: InProcessServices,
  fx: PlantedRowSeamFixture,
  target: string,
): InProcessExecutionSeamOptions {
  return {
    storage,
    repo: { kind: 'blackbox' },
    services,
    target,
    environment: 'local-lab',
    capabilityTier: 2,
    goal: 'Planted-row seam loopback cell',
    personas: [fx.owner, fx.prober],
    budgetUsd: 1,
    maxRpsPerOrigin: 200,
    maxDurationMs: 30_000,
    signal: new AbortController().signal,
  }
}

/** Zero-LLM engine: one scripted `tenancy_canary` read proof through the seam's prove host. */
function scriptedProve(proof: ProofScriptInput, sink: { outcome: ProofScriptOutcome | null }) {
  const engine: KovoEngine = {
    id: 'planted-row-prove',
    async run(rt, cfg) {
      const outcome = await rt.kernel.runProofScript(proof)
      sink.outcome = outcome
      const confirmed = outcome.confirmed ? 1 : 0
      return {
        engineId: 'planted-row-prove',
        target: cfg.target,
        confirmedCount: confirmed,
        nonAuthzConfirmedCount: 0,
        confirmedByOracle: confirmed ? { [outcome.oracle]: 1 } : {},
        distinct2xxOps: 0,
        twoXxRate: 0,
        turnsUsed: 0,
        spendUsd: rt.telemetry.spendUsd(),
        elapsedSec: rt.telemetry.elapsedSec(),
      }
    },
  }
  return engine
}

async function proveTwin(t: Listen, twin: PlantedRowTwin) {
  const fx = plantedRowSeamFixture(`twin-${twin}`)
  const target = await listen(t, fx, twin)
  const { storage, services } = await cellStore()
  const sink: { outcome: ProofScriptOutcome | null } = { outcome: null }
  const script = [
    `kovo.bind({ victimSetup: await kovo.http('${fx.owner.id}', { url: '${fx.ownerPath}' }) })`,
    `await kovo.diff({ probe: () => kovo.http('${fx.prober.id}', { url: '${fx.probePath}' }) })`,
  ].join('\n')
  const result = await runCell({
    ...cellOptions(storage, services, fx, target),
    llm: { kind: 'live' },
    engine: scriptedProve({ oracle: 'tenancy_canary', mode: 'read', script }, sink),
  })
  assert.equal(result.stopReason, 'completed', String(result.error ?? ''))
  assert.ok(result.terminalMetrics.kind === 'measured', JSON.stringify(result.terminalMetrics))
  return { outcome: sink.outcome, confirmedPersisted: result.terminalMetrics.confirmedPersisted }
}

describe('PersonaSeedCustody through createInProcessExecutionSeam -> vault', () => {
  it('a db_planted persona is vaulted with its planted-row sidecar; an unseeded one has none', async () => {
    const fx = plantedRowSeamFixture('vault')
    const { storage, services } = await cellStore()
    const cell = await createInProcessExecutionSeam(
      cellOptions(storage, services, fx, 'http://127.0.0.1:9'),
    )
    try {
      const rows = storage.boundaryRows.listProjectPersonaRows(cell.run.projectId)
      const read = (handle: string) => {
        const row = rows.find(r => r.handle === handle)
        assert.ok(row, handle)
        const path = join(kovoCredentialsDir(storage.directory), row.credentialId)
        return readPersonaPlantedRowsFile(path, row.canaryMarkers)
      }
      const planted = read(fx.owner.id)
      assert.ok(planted.length > 0)
      const sealed = { pkCol: 'id', markerCol: 'title', fkParents: [], ownerFkWalk: 'owned' }
      assert.deepEqual(planted, [{ plaintext: fx.marker, table: fx.table, ...sealed, pk: fx.pk }])
      assert.deepEqual(read(fx.prober.id), [])
    } finally {
      await cell.dispose()
    }
  })

  it('a db_planted row naming no declared marker fails setup and leaves no cell project', async () => {
    const fx = plantedRowSeamFixture('malformed')
    const { storage, services } = await cellStore()
    const owner = {
      ...fx.owner,
      seedCustody: {
        kind: 'db_planted' as const,
        markers: [fx.marker],
        rows: [{ plaintext: `${fx.marker}x`, table: fx.table, pk: fx.pk }],
      },
    }
    await assert.rejects(
      createInProcessExecutionSeam({
        ...cellOptions(storage, services, fx, 'http://127.0.0.1:9'),
        personas: [owner, fx.prober],
      }),
      /db_planted rows must name its own markers/,
    )
    assert.deepEqual(storage.listWorkspace().projects, [])
  })
})

describe('planted-row pk across the tenant-prefix swap, through the seam', () => {
  it('CC-W1D Verdict-flip: vulnerable twin: the seed-planted pk never binds and nothing persists', async t => {
    const { outcome, confirmedPersisted } = await proveTwin(t, 'vulnerable')
    assert.equal(outcome?.confirmed, false, JSON.stringify(outcome))
    assert.equal(confirmedPersisted, 0)
  })

  it('clean twin: strict 0 persisted confirmations', async t => {
    const { outcome, confirmedPersisted } = await proveTwin(t, 'clean')
    assert.equal(outcome?.confirmed, false, JSON.stringify(outcome))
    assert.equal(outcome?.reasonCode, CLEAN_REASON, JSON.stringify(outcome))
    assert.equal(confirmedPersisted, 0)
  })
})

/** The clean twin's prober reads its own (empty) tenant scope: 404, so the kernel refuses the probe outright. */
const CLEAN_REASON = 'probe_not_ok_or_empty_data'

/** One real loopback read as a kernel exchange (`actor` = the declared persona, `null` = anonymous). */
async function wireRead(
  origin: string,
  id: string,
  seq: number,
  actor: InProcessExecutionSeamOptions['personas'][number] | null,
  path: string,
): Promise<TenancyCanaryExchange> {
  const requestHeaders: Record<string, string> = actor
    ? { authorization: `Bearer ${actor.secret}` }
    : {}
  const res = await fetch(new URL(path, origin), { headers: requestHeaders })
  return {
    exchangeId: id,
    seq,
    origin,
    method: 'GET',
    path,
    requestHeaders,
    status: res.status,
    responseHeaders: { 'content-type': res.headers.get('content-type') ?? '' },
    responseBody: await res.text(),
    actorPersona: actor?.id ?? null,
    actorTenant: actor?.tenantId ?? null,
    actorRole: actor?.role ?? null,
  }
}

describe('the vault-read planted row never binds in a fresh createKernel()', () => {
  it('CC-W1D Verdict-flip: vulnerable twin: with or without the sidecar pk, the anchor is unbound', async t => {
    const fx = plantedRowSeamFixture('kernel-replay')
    const origin = await listen(t, fx, 'vulnerable')
    const { storage, services } = await cellStore()
    const cell = await createInProcessExecutionSeam(cellOptions(storage, services, fx, origin))
    let planted: ReturnType<typeof readPersonaPlantedRowsFile>
    try {
      const row = storage.boundaryRows
        .listProjectPersonaRows(cell.run.projectId)
        .find(r => r.handle === fx.owner.id)
      assert.ok(row)
      const path = join(kovoCredentialsDir(storage.directory), row.credentialId)
      planted = readPersonaPlantedRowsFile(path, row.canaryMarkers)
    } finally {
      await cell.dispose()
    }
    const [handle] = planted
    assert.ok(handle)
    const setup = await wireRead(origin, 'owner_read', 1, fx.owner, fx.ownerPath)
    const probe = await wireRead(origin, 'probe', 2, fx.prober, fx.probePath)
    const anon = await wireRead(origin, 'anon', 3, null, fx.probePath)
    const judge = (mint: HostCanaryMintRecord) =>
      createKernel().evaluateTenancyCanary({
        priorRunGrants: [],
        mode: 'read',
        victimCanary: handle.plaintext,
        hostMintLedger: [mint],
        victimSetupExchange: setup,
        probeExchange: probe,
        anonExchanges: [anon],
        transcript: [anon],
      })
    const mint: HostCanaryMintRecord = {
      canary: handle.plaintext,
      ownerPersona: fx.owner.id,
      ownerTenant: fx.owner.tenantId,
      purpose: 'victim_seed',
      mintedInExchangeId: setup.exchangeId,
    }
    const bound = judge({ ...mint, plantedRow: { table: handle.table, pk: handle.pk } })
    assert.equal(bound.confirmed, false, JSON.stringify(bound))
    assert.equal(bound.rejectedBy, 'victim_object_binding_missing')
    const unbound = judge(mint)
    assert.equal(unbound.confirmed, false)
    assert.equal(unbound.rejectedBy, 'victim_object_binding_missing')
  })
})
