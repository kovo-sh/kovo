import assert from 'node:assert/strict'
import test from 'node:test'
import {
  evaluateTenancyCanary,
  type TenancyCanaryExchange,
  type TenancyCanaryInput,
} from '../src/server/kernel/index.ts'
import type { V9Option7ExecutionSeam } from '../src/server/engine/index.ts'
import type { KernelInputSnapshotInsert, KernelInputSnapshotRow } from '../src/server/store.ts'
import * as roleWitnessPort from '../src/server/engine/coding-swarm/seam-role-witness-port.ts'
import { KIS_RUN_STORAGE_CEILING_BYTES } from '../src/server/run-safety-budgets.ts'
import { sealHostBindingLedger } from '../src/server/verify/coding-prove/prove-binding-ledger.ts'
import { runGrantIsolationCustodyOf } from '../src/server/verify/coding-prove/prove-prior-run-custody.ts'
/** PGI E5: the run-grant custody a run with no bound fact log hands the KIS tap (unattested vault + identity). */
const NO_RUN_GRANT_CUSTODY = runGrantIsolationCustodyOf(undefined, '')

/** A tenancy evaluation with no binding claims (the tap still carries a sealed, empty ledger). */
const NO_BINDING_LEDGER = sealHostBindingLedger({
  kind: 'replay',
  recorded: { entries: [], refusals: [], principals: [] },
})

const CANARY = 'kovo_tc_4d2b8e6a0c9f1e3b5a7d9c2e4f6a8b0d'

/** One tenancy-canary kernel input whose decisive probe exchange is `probeId`. */
function tenancyInput(probeId: string): TenancyCanaryInput {
  const fact = (
    exchangeId: string,
    seq: number,
    persona: string | null,
    tenant: string | null,
    status: number,
  ): TenancyCanaryExchange => ({
    exchangeId,
    seq,
    origin: 'https://catalog.example.test',
    method: 'GET',
    path: '/items/demo',
    status,
    actorPersona: persona,
    actorTenant: tenant,
    responseHeaders: { 'content-type': 'application/json' },
    responseBody: JSON.stringify(
      status === 200 ? { id: 'demo', tenant_id: 'tenant-a', marker: CANARY } : { denied: true },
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
    probeExchange: fact(probeId, 2, 'member-b', 'tenant-b', 403),
    anonExchanges: [anon],
    transcript: [anon],
    priorRunGrants: [],
  }
}

/** A seam whose run store records KIS rows, counters and events in memory. */
function memorySeam() {
  const rows: KernelInputSnapshotRow[] = []
  const counters = new Map<string, number>()
  const events: string[] = []
  const storage = {
    insertKernelInputSnapshot: (insert: KernelInputSnapshotInsert): KernelInputSnapshotRow => {
      const row = {
        ...insert,
        id: `kis-${rows.length}`,
        attemptIndex: rows.length,
        createdAt: '2026-12-14T00:00:00Z',
      }
      rows.push(row)
      return row
    },
    event: (_runId: string, kind: string) => void events.push(kind),
  }
  const seam = {
    storage,
    swarmRuntime: { personas: new Map() },
    onEvent: (kind: string) => void events.push(kind),
  } as unknown as V9Option7ExecutionSeam
  const bump = (name: string) => void counters.set(name, (counters.get(name) ?? 0) + 1)
  return { seam, rows, counters, events, bump }
}

test('the KIS per-run storage ceiling is the one registered physical budget (512 MiB)', () => {
  assert.equal(KIS_RUN_STORAGE_CEILING_BYTES, 512 * 1024 * 1024)
  assert.equal(
    Object.hasOwn(roleWitnessPort, 'KIS_RUN_STORAGE_CEILING_BYTES'),
    false,
    'the seam port no longer defines a second, unregistered ceiling',
  )
})

test('linkOf names a ceiling clip distinctly from a plain capture gap', () => {
  const open = memorySeam()
  const roomy = roleWitnessPort.seamKernelSnapshotPort(open.seam, 'run', open.bump, 1024 * 1024)
  assert.equal(roomy.port.kind, 'bound')
  if (roomy.port.kind !== 'bound') return
  const input = tenancyInput('probe-open')
  roomy.port.onTenancyCanaryEvaluated(
    input,
    evaluateTenancyCanary(input),
    NO_BINDING_LEDGER,
    NO_RUN_GRANT_CUSTODY,
  )
  assert.equal(roomy.linkage.linkOf('probe-open').kind, 'linked')
  assert.deepEqual(roomy.linkage.linkOf('unseen'), {
    kind: 'uncaptured',
    reason: 'no_snapshot_for_probe',
  })
  assert.deepEqual(roomy.linkage.linkOf(null), { kind: 'uncaptured', reason: 'no_decisive_probe' })

  const tight = memorySeam()
  const clip = roleWitnessPort.seamKernelSnapshotPort(tight.seam, 'run', tight.bump, 1)
  assert.equal(clip.port.kind, 'bound')
  if (clip.port.kind !== 'bound') return
  assert.deepEqual(
    clip.linkage.linkOf('not-yet'),
    { kind: 'uncaptured', reason: 'no_snapshot_for_probe' },
    'before any clip an unlinked probe is a plain capture gap',
  )
  for (const probe of ['kept', 'clipped']) {
    const i = tenancyInput(probe)
    clip.port.onTenancyCanaryEvaluated(
      i,
      evaluateTenancyCanary(i),
      NO_BINDING_LEDGER,
      NO_RUN_GRANT_CUSTODY,
    )
  }
  assert.equal(tight.rows.length, 1)
  assert.equal(clip.linkage.linkOf('kept').kind, 'linked', 'a pre-clip capsule stays linked')
  assert.deepEqual(clip.linkage.linkOf('clipped'), {
    kind: 'uncaptured',
    reason: 'storage_ceiling_clipped',
  })
  assert.deepEqual(clip.linkage.linkOf(null), { kind: 'uncaptured', reason: 'no_decisive_probe' })
  assert.equal(tight.counters.get('kis.run_storage_ceiling_clipped'), 1)
  assert.equal(tight.events.filter(k => k === 'kis.run_storage_ceiling_clipped').length, 1)
})
