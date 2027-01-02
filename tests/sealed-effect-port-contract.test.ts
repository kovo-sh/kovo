/**
 * The DB / OS sensor port contract against the real SQLite `Store`: which sealed facts upgrade or veto a wire witness
 * (and which never may), that no second copy of a fact is stored, and the `seam.lead.*` counters of a settlement.
 */
import assert from 'node:assert/strict'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import test, { type TestContext } from 'node:test'
import { createSeamTrace } from '../src/server/core/ports/run-graph.ts'
import {
  settleDbEffect,
  type SealedDbEffectFact,
  type SealedDbEffectPort,
  type SealedEffectWitness,
} from '../src/server/core/ports/sealed-effect-witness.ts'
import { settleRunSessionLeads } from '../src/server/orchestration/run-session-leads.ts'
import { Store } from '../src/server/store.ts'
import {
  saveKernelInputSnapshot,
  type KernelInputSnapshotV1,
} from '../src/server/verify/replay/kernel-input-snapshot.ts'
import { ORIGIN, strippedSnapshotRow } from './helpers/review-lead-premise-fixture.ts'
import { withEnv } from './helpers/with-env.ts'
import { setupApprovedRun } from './v4-tier-helpers.ts'
import { evidenceOf } from './helpers/lead-witness.ts'

const PROBE = 'probe-1'
type Mutation = Extract<SealedDbEffectFact, { kind: 'db_row_mutation' }>
type Noop = Extract<SealedDbEffectFact, { kind: 'db_row_noop' }>

const mutation = (over: Partial<Mutation> = {}): Mutation => ({
  kind: 'db_row_mutation',
  probeExchangeId: PROBE,
  plane: 'db_row',
  custody: 'bracketed_clean',
  captureIntegrity: 'complete',
  attestationSha256: 'a'.repeat(64),
  table: 'items',
  rowKeyDigest: 'd'.repeat(64),
  changedColumns: ['title', 'updated_at'],
  ...over,
})
const noop = (over: Partial<Noop> = {}): Noop => ({
  kind: 'db_row_noop',
  probeExchangeId: PROBE,
  plane: 'db_row',
  custody: 'bracketed_clean',
  captureIntegrity: 'complete',
  attestationSha256: 'b'.repeat(64),
  ...over,
})
const bound = (fact: SealedDbEffectFact | null = null): SealedDbEffectPort => ({
  kind: 'bound',
  effectForProbe: () => fact,
})

const served: SealedEffectWitness = { kind: 'served_only', probeExchangeId: PROBE, status: 204 }
const delta: SealedEffectWitness = {
  kind: 'state_delta',
  probeExchangeId: PROBE,
  plane: 'http_readback',
  changed: ['title'],
}
const disclosure: SealedEffectWitness = {
  kind: 'disclosure',
  probeExchangeId: PROBE,
  bearing: { kind: 'principal', mint: 'counterparty' },
  carrier: { kind: 'decoded_leaves', leafCount: 3 },
}
const WITNESSES = [served, delta, disclosure]
const INDECISIVE = [
  { custody: 'window_intruded' },
  { captureIntegrity: 'truncated' },
  { custody: 'window_intruded', captureIntegrity: 'truncated' },
  { probeExchangeId: 'another-probe' },
] as const

test('a clean, complete mutation upgrades served_only only', () => {
  assert.deepEqual(settleDbEffect(bound(mutation()), 'run', served), {
    kind: 'stands',
    witness: {
      kind: 'state_delta',
      probeExchangeId: PROBE,
      plane: 'db_row',
      changed: ['title', 'updated_at'],
    },
    bearing: 'upgraded',
  })
  for (const witness of [delta, disclosure])
    assert.deepEqual(settleDbEffect(bound(mutation()), 'run', witness), {
      kind: 'stands',
      witness,
      bearing: 'fact_not_decisive',
    })
})

test('a clean, complete no-op vetoes a write claim and never a disclosure', () => {
  for (const witness of [served, delta])
    assert.deepEqual(settleDbEffect(bound(noop()), 'run', witness), {
      kind: 'veto',
      reason: 'db_sensor_confirmed_noop',
      probeExchangeId: PROBE,
      attestationSha256: 'b'.repeat(64),
    })
  assert.deepEqual(settleDbEffect(bound(noop()), 'run', disclosure), {
    kind: 'stands',
    witness: disclosure,
    bearing: 'fact_not_decisive',
  })
})

test('an intruded, truncated or foreign-probe fact neither upgrades nor vetoes, and says so', () => {
  for (const over of INDECISIVE)
    for (const fact of [mutation(over), noop(over)])
      for (const witness of WITNESSES)
        assert.deepEqual(settleDbEffect(bound(fact), 'run', witness), {
          kind: 'stands',
          witness,
          bearing: 'fact_unattested',
        })
})

test('wire_only and a bound port without a fact leave every witness unchanged', () => {
  for (const witness of WITNESSES) {
    assert.deepEqual(settleDbEffect({ kind: 'wire_only' }, 'run', witness), {
      kind: 'stands',
      witness,
      bearing: 'wire_only',
    })
    assert.deepEqual(settleDbEffect(bound(), 'run', witness), {
      kind: 'stands',
      witness,
      bearing: 'no_fact',
    })
  }
})

test('the sensor plane is the row bracket alone, at compile time', () => {
  // @ts-expect-error no sensor writes another plane
  const other = mutation({ plane: 'os_runtime' })
  assert.equal(other.kind, 'db_row_mutation')
})

async function approvedRun(t: TestContext) {
  const env = withEnv({ KOVO_ALLOW_LOCAL_LAB: '1' })
  const dir = mkdtempSync(join(tmpdir(), 'kovo-sealed-effect-'))
  const storage = new Store(dir)
  t.after(() => {
    storage.close()
    rmSync(dir, { recursive: true, force: true })
    env[Symbol.dispose]()
  })
  const { run } = await setupApprovedRun(storage, { seeds: [ORIGIN] })
  return { storage, run }
}

test('the run store keeps no second copy of a DB effect: the capsule that sealed its bracket is the one record', async t => {
  const { storage } = await approvedRun(t)
  assert.equal('sealedEffectFacts' in storage, false)
  const table = storage.client
    .prepare("SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'sealed_effect_facts'")
    .get()
  assert.equal(table, undefined)
})

test('lead settlement counts evaluated / admitted, and unreadable only for a damaged capsule', async t => {
  const { storage, run } = await approvedRun(t)
  const snapshot = JSON.parse(strippedSnapshotRow().snapshotJson) as KernelInputSnapshotV1
  assert.ok(saveKernelInputSnapshot(storage, snapshot, { runId: run.id }).saved)
  const settle = () => {
    const trace = createSeamTrace()
    settleRunSessionLeads({ storage, trace }, run, evidenceOf({ storage, trace }, run.id))
    return (['evaluated', 'admitted', 'unreadable'] as const).map(c => trace.get(`seam.lead.${c}`))
  }
  assert.deepEqual(settle(), [1, 1, 0])
  storage.client.exec("UPDATE kernel_input_snapshots SET snapshot_json = '{}'")
  assert.deepEqual(settle(), [0, 0, 1])
})
