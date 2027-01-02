import assert from 'node:assert/strict'
import test, { type TestContext } from 'node:test'
import { eq } from 'drizzle-orm'
import { mintEvaluationId } from '../src/server/verify/coding-prove/prove-evaluation-identity.ts'
import { type TenancyCanaryExchange, type TenancyCanaryInput } from '../src/server/kernel/index.ts'
import { kisExchanges } from '../src/server/storage/schema.ts'
import * as roleWitnessPort from '../src/server/engine/coding-swarm/seam-role-witness-port.ts'
import { KIS_RUN_STORAGE_CEILING_BYTES } from '../src/server/run-safety-budgets.ts'
import { runGrantIsolationCustodyOf } from '../src/server/verify/coding-prove/prove-prior-run-custody.ts'
import { realScanSeam } from './helpers/real-scan-seam.ts'
import { judgeRecordedTenancy } from './helpers/recorded-tenancy-round.ts'
/** PGI E5: the run-grant custody a run with no bound fact log hands the KIS tap (unattested vault + identity). */
const NO_RUN_GRANT_CUSTODY = runGrantIsolationCustodyOf(undefined, '')
const NO_IDENTITIES = new Map<string, readonly string[]>()

const CANARY = 'kovo_tc_4d2b8e6a0c9f1e3b5a7d9c2e4f6a8b0d'

/** One tenancy-canary kernel input whose decisive probe exchange is `probeId` (its denial body carries `pad`). */
function tenancyInput(probeId: string, pad = ''): TenancyCanaryInput {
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
      status === 200
        ? { id: 'demo', tenant_id: 'tenant-a', marker: CANARY }
        : { denied: true, pad },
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

/** The seam of a run, and what its store kept of the capsules: rows, externalized bodies and events. */
function storedSeam(t: TestContext) {
  const { seam, run, stored } = realScanSeam(t, { origins: ['https://catalog.example.test'] })
  const { store } = stored
  const counters = new Map<string, number>()
  return {
    ...{ seam, counters, runId: run.id },
    rows: () => store.listKernelInputSnapshots(run.id),
    bodies: () => store.db.select().from(kisExchanges).where(eq(kisExchanges.runId, run.id)).all(),
    events: () => stored.events().map(({ kind }) => kind),
    bump: (name: string) => void counters.set(name, (counters.get(name) ?? 0) + 1),
  }
}

const bytesOf = ({ rows, bodies }: ReturnType<typeof storedSeam>): number =>
  [...rows().map(r => r.snapshotJson), ...bodies().map(b => b.body)].reduce(
    (n, text) => n + Buffer.byteLength(text, 'utf8'),
    0,
  )

/** The full persisted bytes (post-CAS snapshot JSON + its distinct externalized bodies) one capsule writes. */
async function persistedBytesOf(t: TestContext, input: TenancyCanaryInput): Promise<number> {
  const scratch = storedSeam(t)
  const kis = roleWitnessPort.seamKernelSnapshotPort(
    scratch.seam,
    scratch.runId,
    scratch.bump,
    1024 * 1024 * 1024,
  )
  assert.equal(kis.port.kind, 'bound')
  if (kis.port.kind !== 'bound') return 0
  kis.port.onTenancyCanaryEvaluated(
    input,
    judgeRecordedTenancy(input),
    NO_RUN_GRANT_CUSTODY,
    NO_IDENTITIES,
    mintEvaluationId(),
  )
  await kis.close()
  assert.equal(scratch.rows().length, 1)
  return bytesOf(scratch)
}

test('the KIS per-run storage ceiling is the one registered physical budget (512 MiB)', () => {
  assert.equal(KIS_RUN_STORAGE_CEILING_BYTES, 512 * 1024 * 1024)
  assert.equal(
    Object.hasOwn(roleWitnessPort, 'KIS_RUN_STORAGE_CEILING_BYTES'),
    false,
    'the seam port no longer defines a second, unregistered ceiling',
  )
})

test('linkOf names a ceiling clip distinctly from a plain capture gap', async t => {
  const open = storedSeam(t)
  const roomy = roleWitnessPort.seamKernelSnapshotPort(
    open.seam,
    open.runId,
    open.bump,
    1024 * 1024,
  )
  assert.equal(roomy.port.kind, 'bound')
  if (roomy.port.kind !== 'bound') return
  const input = tenancyInput('probe-open')
  roomy.port.onTenancyCanaryEvaluated(
    input,
    judgeRecordedTenancy(input),
    NO_RUN_GRANT_CUSTODY,
    NO_IDENTITIES,
    mintEvaluationId(),
  )
  await roomy.close()
  assert.equal(
    roomy.linkage.linkOf('probe-open', judgeRecordedTenancy(input).confirmed, []).kind,
    'linked',
  )
  assert.deepEqual(roomy.linkage.linkOf('unseen', false, []), {
    kind: 'uncaptured',
    reason: 'no_snapshot_for_probe',
  })
  assert.deepEqual(roomy.linkage.linkOf(null, false, []), {
    kind: 'uncaptured',
    reason: 'no_decisive_probe',
  })

  // A ceiling that admits exactly the first capsule's full persisted bytes: the second never overshoots it.
  const tight = storedSeam(t)
  const clip = roleWitnessPort.seamKernelSnapshotPort(
    tight.seam,
    tight.runId,
    tight.bump,
    await persistedBytesOf(t, tenancyInput('kept')),
  )
  assert.equal(clip.port.kind, 'bound')
  if (clip.port.kind !== 'bound') return
  assert.deepEqual(
    clip.linkage.linkOf('not-yet', false, []),
    { kind: 'uncaptured', reason: 'no_snapshot_for_probe' },
    'before any clip an unlinked probe is a plain capture gap',
  )
  for (const probe of ['kept', 'clipped']) {
    const i = tenancyInput(probe)
    clip.port.onTenancyCanaryEvaluated(
      i,
      judgeRecordedTenancy(i),
      NO_RUN_GRANT_CUSTODY,
      NO_IDENTITIES,
      mintEvaluationId(),
    )
  }
  await clip.close()
  assert.equal(tight.rows().length, 1)
  assert.equal(
    clip.linkage.linkOf('kept', judgeRecordedTenancy(tenancyInput('kept')).confirmed, []).kind,
    'linked',
    'a pre-clip capsule stays linked',
  )
  assert.deepEqual(clip.linkage.linkOf('clipped', false, []), {
    kind: 'uncaptured',
    reason: 'storage_ceiling_clipped',
  })
  assert.deepEqual(clip.linkage.linkOf(null, false, []), {
    kind: 'uncaptured',
    reason: 'no_decisive_probe',
  })
  assert.equal(tight.counters.get('kis.run_storage_ceiling_clipped'), 1)
  assert.equal(tight.events().filter(k => k === 'kis.run_storage_ceiling_clipped').length, 1)
})

test("the run ceiling admits a capsule's externalized bodies before writing: no capsule overshoots it", async t => {
  // A large distinct externalized body: a compact post-CAS snapshot_json under the 4 MiB per-capsule JSON cap, whose
  // full persisted bytes still exceed the run's remaining budget.
  const big = tenancyInput('big', 'x'.repeat(8 * 1024 * 1024))
  const small = tenancyInput('small')
  const ceiling = (await persistedBytesOf(t, small)) + 1024 * 1024
  assert.ok((await persistedBytesOf(t, big)) > ceiling)
  const run = storedSeam(t)
  const kis = roleWitnessPort.seamKernelSnapshotPort(run.seam, run.runId, run.bump, ceiling)
  assert.equal(kis.port.kind, 'bound')
  if (kis.port.kind !== 'bound') return
  for (const input of [big, small]) {
    kis.port.onTenancyCanaryEvaluated(
      input,
      judgeRecordedTenancy(input),
      NO_RUN_GRANT_CUSTODY,
      NO_IDENTITIES,
      mintEvaluationId(),
    )
  }
  await kis.close()
  // The over-budget capsule is refused whole (no row, no body); the run's later capsule that fits still persists.
  assert.equal(run.rows().length, 1)
  assert.equal(run.bodies().length, 0)
  const persisted = bytesOf(run)
  assert.ok(persisted <= ceiling, `persisted ${persisted} B <= ceiling ${ceiling} B`)
  assert.deepEqual(kis.linkage.linkOf('big', false, []), {
    kind: 'uncaptured',
    reason: 'storage_ceiling_clipped',
  })
  assert.equal(
    kis.linkage.linkOf('small', judgeRecordedTenancy(tenancyInput('small')).confirmed, []).kind,
    'linked',
  )
  assert.equal(run.counters.get('kis.run_storage_ceiling_clipped'), 1)
  assert.equal(run.events().filter(k => k === 'kis.run_storage_ceiling_clipped').length, 1)
})
