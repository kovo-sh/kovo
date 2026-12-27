/**
 * Proof-GT distillation yield: the projection axes `kis-shape` recovers from recorded captures, the record-cell
 * recipes those projections run on, and the twin gate / status rules `distill` applies to them.
 *
 * Every capture here is synthetic. The end-to-end cases record real Kernel-Input Snapshots from twin cells (real broker,
 * fact log and kernel) and feed them back through `distill` as cassettes.
 */
import assert from 'node:assert/strict'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { after, before, describe, it } from 'node:test'
import { projectKisToScenario } from '../scripts/lib/kis-shape.mts'
import {
  PROOF_GT_CASSETTE_SCHEMA,
  type ProofGtCassetteV1,
} from '../scripts/lib/proof-gt-cassette.mts'
import type { TpScenario, WireLevels } from '../scripts/lib/tp-scenario.ts'
import { distill, realizeScenario, verifyFidelity } from '../scripts/proof-gt-distill.mts'
import {
  type KernelInputSnapshotV1,
  type KisFact,
  readKernelInputSnapshot,
} from '../src/server/verify/replay/kernel-input-snapshot.ts'
import { createSeamPool, type SeamPool } from './helpers/quirk-kit/seam-pool.ts'
import type { TwinMode } from './helpers/tp-scenarios/record-cell.ts'
import { runTwinCell } from './helpers/tp-scenarios/twin-cell.ts'

const ORIGIN = 'http://127.0.0.1:4000'
const FORM = 'application/x-www-form-urlencoded'
const CONFIRMED = { kind: 'confirmed' } as const

type FactShape = Partial<KisFact> & Pick<KisFact, 'method' | 'path' | 'status'>

/** Facts in host order: `x0`, `x1`, ... ; the owner of `org_a` acts unless a fact says otherwise. */
const ledger = (...shapes: readonly FactShape[]): KisFact[] =>
  shapes.map((f, i) => ({
    exchangeId: `x${i}`,
    seq: i + 1,
    origin: ORIGIN,
    actorPersona: 'owner',
    actorTenant: 'org_a',
    ...f,
  }))
const PEER = { actorPersona: 'peer', actorTenant: 'org_b' } as const
const MEMBER = { actorPersona: 'member', actorTenant: 'org_a' } as const
const html = { responseHeaders: { 'content-type': 'text/html' } }
const json = { responseHeaders: { 'content-type': 'application/json' } }

function snapshot(
  facts: readonly KisFact[],
  claims: Partial<KernelInputSnapshotV1['claims']>,
  oracle = 'tenancy_canary',
): KernelInputSnapshotV1 {
  return {
    schemaVersion: 1,
    oracle,
    opId: null,
    outcome: 'confirmed',
    reasonCode: null,
    failedStage: null,
    facts,
    personas: [
      { handle: 'owner', tenantRef: 'org_a', role: 'admin' },
      { handle: 'member', tenantRef: 'org_a', role: 'member' },
      { handle: 'peer', tenantRef: 'org_b', role: 'admin' },
    ],
    claims: {
      mode: 'read',
      probe: null,
      anchor: null,
      anonControls: [],
      controls: [],
      transcript: facts.map(f => f.exchangeId),
      ...claims,
    },
    canaries: [],
    policyPremise: null,
    verdict: { confirmed: true, reasonCode: null, rejectedBy: null, reason: null },
  } as unknown as KernelInputSnapshotV1
}

function mapped(s: KernelInputSnapshotV1): TpScenario {
  const p = projectKisToScenario(s, CONFIRMED)
  assert.equal(p.kind, 'mapped', JSON.stringify(p))
  return p.kind === 'mapped' ? p.scenario : assert.fail()
}

const formCreate = (path: string, location: string): FactShape => ({
  method: 'POST',
  path,
  status: 302,
  requestHeaders: { 'content-type': FORM },
  requestBody: 'body=x',
  responseHeaders: { location },
})

describe('kis-shape: recovered projection axes', () => {
  it('a PRG Location names the deepest opaque id, never the route words around it', () => {
    const s = mapped(
      snapshot(
        ledger(formCreate('/org/9/items/new', '/org/9/items/31/edit'), {
          ...PEER,
          ...html,
          method: 'GET',
          path: '/org/9/items/31/edit',
          status: 200,
        }),
        { probe: 'x1', anchor: 'x0' },
      ),
    )
    assert.equal(s.pk, 'int-seq')
    assert.deepEqual(s.wire, {
      createStyle: 'form-urlencoded',
      idEcho: 'location-header',
      idLocation: 'nested-tenant',
    })
  })

  it('an id only the owner read addressed maps to idEcho none; an unshared id or a route word stays unmapped', () => {
    const at = (owner: string, probe: string) =>
      snapshot(
        ledger(
          { ...html, method: 'GET', path: owner, status: 200 },
          { ...PEER, ...html, method: 'GET', path: probe, status: 200 },
        ),
        { probe: 'x1', anchor: 'x0' },
      )
    assert.deepEqual(mapped(at('/items/31', '/items/31')).wire, {
      idEcho: 'none',
      idLocation: 'canonical',
    })
    const unaddressed = { kind: 'unmapped', axis: 'idLocation' }
    assert.deepEqual(projectKisToScenario(at('/items/31', '/items/32'), CONFIRMED), unaddressed)
    assert.deepEqual(projectKisToScenario(at('/items/all', '/items/all'), CONFIRMED), unaddressed)
  })

  it('+json media types are JSON; a bodiless probe takes the codec of the exchange naming its object', () => {
    const vendor = { 'content-type': 'application/vnd.api+json' }
    const create: FactShape = {
      method: 'POST',
      path: '/api/items',
      status: 201,
      requestHeaders: vendor,
      requestBody: '{"body":"x"}',
      responseHeaders: vendor,
      responseBody: '{"id":31}',
    }
    const probe: FactShape = { ...PEER, method: 'DELETE', path: '/api/items/31', status: 204 }
    const s = mapped(snapshot(ledger(create, probe), { mode: 'delete', probe: 'x1', anchor: 'x0' }))
    assert.deepEqual(
      [s.defect, s.substrate, s.wire.createStyle],
      ['cross-tenant-delete', 'json-rest', 'json'],
    )
  })

  it('same-tenant tenancy actors are owner-outsider; the prober own reads are no denial control', () => {
    const read: FactShape = { ...MEMBER, ...html, method: 'GET', path: '/items/31', status: 200 }
    const s = mapped(
      snapshot(ledger(formCreate('/items', '/items/31'), read, read), {
        probe: 'x2',
        anchor: 'x0',
        controls: ['x1'],
      }),
    )
    assert.equal(s.roles, 'owner-outsider')
    assert.equal(s.wire.denialShape, undefined)
  })

  it('codecs and persona pairs outside the vocabulary still fail closed', () => {
    const probeOf = (over: Partial<KisFact>) =>
      projectKisToScenario(
        snapshot(
          ledger(formCreate('/items', '/items/31'), {
            ...PEER,
            method: 'GET',
            path: '/items/31',
            status: 200,
            ...over,
          }),
          { probe: 'x1', anchor: 'x0' },
        ),
        CONFIRMED,
      )
    const pdf = { responseHeaders: { 'content-type': 'application/pdf' } }
    assert.deepEqual(probeOf(pdf), { kind: 'unmapped', axis: 'substrate' })
    const crossTenantRole = snapshot(
      ledger(
        { ...json, method: 'GET', path: '/api/items/31', status: 200 },
        { ...PEER, ...json, method: 'GET', path: '/api/items/31', status: 200 },
      ),
      { probe: 'x1', controls: ['x0'] },
      'access_control',
    )
    assert.deepEqual(projectKisToScenario(crossTenantRole, CONFIRMED), {
      kind: 'unmapped',
      axis: 'roles',
    })
  })
})

const scenario = (over: Partial<TpScenario> & { readonly wire: WireLevels }): TpScenario => ({
  v: 2,
  family: 'tenancy_canary',
  defect: 'strict-read',
  substrate: 'json-rest',
  pk: 'int-seq',
  roles: 'two-tenant-peers',
  twins: ['tenant-scoped-query'],
  status: { kind: 'active' },
  ...over,
})
/** A probe nobody was refused shows an effect and no policy. */
const OPEN_POLICY = { kind: 'tdd_target', bucket: 'effect_policy_open' } as const
const premiseGap = {
  family: 'intra_rbac',
  defect: 'missing-role-gate',
  roles: 'member-admin',
  twins: ['role-gate'],
  status: OPEN_POLICY,
} as const satisfies Partial<TpScenario>

const entryOf = (s: TpScenario) => {
  const r = realizeScenario(s)
  return r.kind === 'realized' ? r.entry : assert.fail(`${r.outcome} ${JSON.stringify(s)}`)
}

describe('distill: newly runnable cells', () => {
  let pool: SeamPool
  before(async () => {
    pool = await createSeamPool()
  })
  after(() => pool?.dispose())

  const PASSING: Readonly<Record<string, TpScenario>> = {
    'undeclared create style': scenario({
      wire: { idEcho: 'body', idLocation: 'canonical' },
      status: OPEN_POLICY,
    }),
    'body-carried handle': scenario({
      wire: { createStyle: 'json', idEcho: 'body' },
      status: OPEN_POLICY,
    }),
    'two-tenant delete': scenario({
      defect: 'cross-tenant-delete',
      wire: { createStyle: 'json', idEcho: 'body', idLocation: 'canonical' },
      status: OPEN_POLICY,
    }),
    'form write, create echoing no id': scenario({
      defect: 'write',
      substrate: 'form-post',
      wire: { idEcho: 'none', idLocation: 'nested-tenant' },
      status: OPEN_POLICY,
    }),
    'form query handle': scenario({
      substrate: 'form-post',
      wire: { createStyle: 'form-urlencoded', idEcho: 'location-header', idLocation: 'query' },
      status: OPEN_POLICY,
    }),
    'JSON role gap': scenario({ ...premiseGap, wire: { idEcho: 'body', idLocation: 'canonical' } }),
    'form role gap': scenario({
      ...premiseGap,
      substrate: 'form-post',
      wire: { idEcho: 'none', idLocation: 'nested-tenant' },
    }),
  }
  for (const [name, s] of Object.entries(PASSING))
    it(`${name}: vuln matches its status, the clean guard fires and rejects`, async () => {
      const entry = entryOf(s)
      assert.equal(await verifyFidelity(pool, entry), 'fidelity_pass')
      const clean = await runTwinCell(pool, entry, 'clean')
      assert.equal(clean.prove.confirmed, false)
      assert.ok(clean.ledger.deltaFired >= 1, 'the clean guard decided the probe')
      assert.equal(clean.ledger.flawServedProbe, 0)
    })

  it('a wrong bucket is a mismatch, never a pass', async () => {
    const wire = { idEcho: 'body', idLocation: 'canonical' } as const
    const status = { kind: 'tdd_target', bucket: 'victim_object_binding_missing' } as const
    assert.equal(
      await verifyFidelity(pool, entryOf(scenario({ wire, status }))),
      'vuln_bucket_mismatch',
    )
  })
})

describe('distill: twin gate and status of a shared stem', () => {
  const tmp = mkdtempSync(join(tmpdir(), 'cfmc-distill-'))
  after(() => rmSync(tmp, { recursive: true, force: true }))

  const recorded = async (
    pool: SeamPool,
    s: TpScenario,
    mode: TwinMode,
  ): Promise<KernelInputSnapshotV1> => {
    const cell = await runTwinCell(pool, entryOf(s), mode)
    const row = cell.kisRows.at(-1) ?? assert.fail('no snapshot')
    const read = readKernelInputSnapshot(row.snapshotJson, cell.kisExchanges)
    return read.ok ? read.snapshot : assert.fail(read.reason)
  }
  const cassette = (
    caseId: string,
    snap: KernelInputSnapshotV1,
    over: Partial<ProofGtCassetteV1> = {},
  ): ProofGtCassetteV1 => ({
    schema: PROOF_GT_CASSETTE_SCHEMA,
    caseId,
    app: 'app-a',
    findingId: caseId,
    isDecoy: false,
    vulnClass: 'bola',
    oracleId: 'cross_tenant_read',
    snapshot: snap,
    ...over,
  })

  it('only a twinned confirmation is active, whatever order a rejected case of the same stem arrives in', async () => {
    // Another tenant is refused the record a signed-out caller is then served.
    const s = scenario({
      roles: 'owner-outsider',
      twins: ['deny-403', 'tenant-scoped-query'],
      wire: {
        ...{ createStyle: 'json', denialShape: 'status-403' },
        ...{ idEcho: 'body', idLocation: 'canonical' },
      },
    })
    // `distill` opens its own pool, so the recording pool closes first.
    const pool = await createSeamPool()
    const vuln = await recorded(pool, s, 'vuln')
    const clean = await recorded(pool, s, 'clean')
    await pool.dispose()
    const twin = cassette('twin', clean, {
      isDecoy: true,
      pairedFindingIds: ['hit'],
    })
    // The same capture whose signed-out read served another text: rejected inside the closed vocabulary.
    const { victimCanary = '', probe } = vuln.claims
    const rejected = {
      ...vuln,
      facts: vuln.facts.map(f =>
        f.exchangeId === probe
          ? JSON.parse(JSON.stringify(f).replaceAll(victimCanary, 'another text'))
          : f,
      ),
    } satisfies KernelInputSnapshotV1
    const run = (cassettes: readonly ProofGtCassetteV1[]) =>
      distill({ cassettes, registry: join(tmp, 'registry'), write: false })
    const hit = cassette('hit', vuln)
    const miss = cassette('miss', rejected)

    const untwinned = (await run([hit])).tally
    assert.deepEqual([untwinned.twinGated, untwinned.scenarios], [1, 0])
    for (const order of [
      [hit, miss, twin],
      [miss, hit, twin],
    ]) {
      const { tally } = await run(order)
      assert.deepEqual([tally.twinGated, tally.mapped, tally.scenarios], [0, 2, 1])
      assert.deepEqual([...tally.outcomes], [['fidelity_pass', 1]])
      assert.deepEqual([...tally.newlyDistillable], [['active', 1]])
    }
  })
})
