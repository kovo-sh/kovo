/**
 * C103-W1-E (M6 / E8): KIS -> closed `TpScenario` projection + the off-git Proof-GT distiller.
 *
 * Synthetic KIS snapshots carry planted string AND numeric sentinels in every free field (origin host, route segments,
 * personas, tenants, canary, object handle, seq / ids); the projected scenario, the distiller's `PublicSummary` stdout,
 * and its `distill` line must contain zero sentinel occurrences. The CLI is spawned end to end over a real gzip
 * cassette file; the real-seam fidelity lane runs a realized projection through `runTwinCell`.
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { mkdtempSync, readdirSync, readFileSync, rmSync, statSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join, resolve } from 'node:path'
import { after, describe, it } from 'node:test'
import { fileURLToPath } from 'node:url'
import { gzipSync } from 'node:zlib'
import { projectKisToScenario } from '../scripts/lib/kis-shape.mts'
import { PROOF_GT_CASSETTE_SCHEMA } from '../scripts/lib/proof-gt-cassette.mts'
import { publicSummary } from '../scripts/lib/public-summary.mts'
import {
  decodeTpScenarioBytes,
  serializeCanonical,
  bodyHash16,
} from '../scripts/lib/tp-scenario.ts'
import { realizeScenario, verifyFidelity } from '../scripts/proof-gt-distill.mts'
import { createSeamPool } from './helpers/quirk-kit/seam-pool.ts'
import type {
  KernelInputSnapshotV1,
  KisFact,
} from '../src/server/verify/replay/kernel-input-snapshot.ts'

const REPO = resolve(fileURLToPath(import.meta.url), '..', '..')
const SCRIPT = join(REPO, 'scripts', 'proof-gt-distill.mts')

const S = {
  host: 'zzsentinel-host-7f3a.example.internal',
  route: 'zzsentinel-route-7f3a',
  owner: 'zzsentinel-owner-7f3a',
  prober: 'zzsentinel-prober-7f3a',
  ownerTenant: 'zzsentinel-tenant-a-7f3a',
  proberTenant: 'zzsentinel-tenant-b-7f3a',
  canary: 'zzsentinel-canary-7f3a',
  handle: 'zzsentinel-row-7f3a',
  app: 'zzsentinel-app-7f3a',
  caseId: 'zzsentinel-case-7f3a',
  finding: 'zzsentinel-finding-7f3a',
} as const
const STRING_SENTINELS: readonly string[] = Object.values(S)
const NUM = { handle: 48151623, seqBase: 42424242, field: 31337077 } as const
const NUMERIC_SENTINELS: readonly number[] = Object.values(NUM)

const ORIGIN = `http://${S.host}:4000`

function fact(
  over: Partial<KisFact> & Pick<KisFact, 'exchangeId' | 'method' | 'path' | 'status'>,
): KisFact {
  return {
    seq: null,
    origin: ORIGIN,
    actorPersona: S.owner,
    actorTenant: S.ownerTenant,
    ...over,
  }
}

/** A cross-tenant read: the owner creates a JSON row echoing its handle, the foreign peer reads it canonically. */
function readSnapshot(handle: string | number, mode = 'read'): KernelInputSnapshotV1 {
  const create = fact({
    exchangeId: 'x-create',
    seq: NUM.seqBase,
    method: 'POST',
    path: `/api/${S.route}`,
    requestHeaders: { 'Content-Type': 'application/json; charset=utf-8' },
    requestBody: JSON.stringify({ body: S.canary, n: NUM.field }),
    status: 201,
    responseHeaders: { 'content-type': 'application/json' },
    responseBody: JSON.stringify({ id: handle, body: S.canary, n: NUM.field }),
  })
  const probe = fact({
    exchangeId: 'x-probe',
    seq: NUM.seqBase + 1,
    method: 'GET',
    path: `/api/${S.route}/${handle}`,
    status: 200,
    actorPersona: S.prober,
    actorTenant: S.proberTenant,
    requestHeaders: { authorization: `Bearer ${S.prober}` },
    responseHeaders: { 'content-type': 'application/json' },
    responseBody: JSON.stringify({ id: handle, body: S.canary }),
  })
  return {
    schemaVersion: 1,
    oracle: 'tenancy_canary',
    opId: S.finding,
    outcome: 'confirmed',
    reasonCode: null,
    failedStage: null,
    facts: [create, probe],
    personas: [
      { handle: S.owner, tenantRef: S.ownerTenant, role: S.owner },
      { handle: S.prober, tenantRef: S.proberTenant, role: S.prober },
    ],
    claims: {
      mode,
      probe: 'x-probe',
      anchor: 'x-create',
      anonControls: [],
      controls: [],
      transcript: ['x-create', 'x-probe'],
      victimCanary: S.canary,
    },
    canaries: [
      {
        value: S.canary,
        purpose: S.canary,
        ownerPersona: S.owner,
        ownerTenant: S.ownerTenant,
        mintedInExchangeId: 'x-create',
        mintedSeq: NUM.seqBase,
      },
    ],
    policyPremise: null,
    verdict: { confirmed: true, reasonCode: null, rejectedBy: null, reason: S.caseId },
  }
}

function assertNoSentinels(text: string, where: string): void {
  for (const s of STRING_SENTINELS) assert.ok(!text.includes(s), `${where} leaks a string sentinel`)
  for (const n of NUMERIC_SENTINELS)
    assert.ok(!text.includes(String(n)), `${where} leaks a numeric sentinel`)
  assert.ok(!text.includes('7f3a'), `${where} leaks a sentinel fragment`)
}

describe('projectKisToScenario', () => {
  it('maps a cross-tenant read to closed vocabulary with zero sentinel bytes (string + numeric handles)', () => {
    const cases = [
      { handle: S.handle, pk: 'slug' },
      { handle: NUM.handle, pk: 'int-seq' },
    ] as const
    for (const c of cases) {
      const p = projectKisToScenario(readSnapshot(c.handle), { kind: 'confirmed' })
      assert.equal(p.kind, 'mapped')
      if (p.kind !== 'mapped') return
      assert.deepEqual(
        { ...p.scenario, twins: [...p.scenario.twins] },
        {
          v: 2,
          family: 'tenancy_canary',
          defect: 'strict-read',
          substrate: 'json-rest',
          wire: { createStyle: 'json', idEcho: 'body', idLocation: 'canonical' },
          pk: c.pk,
          roles: 'two-tenant-peers',
          twins: ['tenant-scoped-query'],
          status: { kind: 'active' },
        },
      )
      const bytes = serializeCanonical(p.scenario)
      const stem = bodyHash16(p.scenario)
      assert.equal(decodeTpScenarioBytes(stem, new TextEncoder().encode(bytes)).ok, true)
      assertNoSentinels(bytes + stem, 'projected scenario')
    }
  })

  it('maps an in-vocabulary kernel reject to a tdd_target bucket', () => {
    const p = projectKisToScenario(readSnapshot(S.handle), {
      kind: 'rejected',
      rejectReason: 'intervening_share_or_grant',
    })
    assert.equal(p.kind === 'mapped' && p.scenario.status.kind, 'tdd_target')
  })

  it('maps a causal cross-tenant write capsule; a field-scope family stays outside the vocabulary', () => {
    const causal = (family: string): KernelInputSnapshotV1 =>
      ({
        ...readSnapshot(S.handle),
        schemaVersion: 3,
        oracle: 'causal_authz',
        causal: { family, ledger: [] },
      }) as unknown as KernelInputSnapshotV1
    const p = projectKisToScenario(causal('tenancy_canary'), { kind: 'confirmed' })
    assert.equal(p.kind, 'mapped')
    if (p.kind !== 'mapped') return
    assert.deepEqual(
      [p.scenario.family, p.scenario.defect, p.scenario.wire.idLocation, p.scenario.roles],
      ['tenancy_canary', 'write', 'canonical', 'two-tenant-peers'],
    )
    assertNoSentinels(serializeCanonical(p.scenario), 'causal scenario')
    assert.deepEqual(projectKisToScenario(causal('field_scope_rls'), { kind: 'confirmed' }), {
      kind: 'unmapped',
      axis: 'defect',
    })
  })

  it('a static route segment, a parent id, and the owner own reads never decide the handle or the denial', () => {
    const base = readSnapshot(NUM.handle)
    const [create, probe] = base.facts as [KisFact, KisFact]
    const parent = 77
    const nested = `/api/v1/${S.route}/${parent}/rows`
    const facts: KisFact[] = [
      {
        ...create,
        path: nested,
        responseBody: JSON.stringify({ id: NUM.handle, parent, api: 'v1', body: S.canary }),
      },
      { ...probe, path: `${nested}/${NUM.handle}` },
      fact({
        exchangeId: 'x-owner',
        seq: NUM.seqBase + 2,
        method: 'GET',
        path: `${nested}/${NUM.handle}`,
        status: 200,
        responseBody: S.canary,
      }),
      fact({
        exchangeId: 'x-outsider',
        seq: NUM.seqBase + 3,
        method: 'GET',
        path: `${nested}/${NUM.handle}`,
        status: 404,
        actorPersona: S.route,
        actorTenant: S.route,
      }),
    ]
    const claims = { ...base.claims, controls: ['x-owner', 'x-outsider'] }
    const snapshot = { ...base, facts, claims } as KernelInputSnapshotV1
    const p = projectKisToScenario(snapshot, { kind: 'confirmed' })
    assert.equal(p.kind, 'mapped')
    if (p.kind !== 'mapped') return
    assert.deepEqual(p.scenario.wire, {
      createStyle: 'json',
      denialShape: 'status-404',
      idEcho: 'body',
      idLocation: 'canonical',
    })
  })

  it('a handle the probe body carries maps with no idLocation level; two echoed body leaves fail closed', () => {
    const base = readSnapshot(S.handle)
    const search = (body: Record<string, unknown>): KernelInputSnapshotV1 => ({
      ...base,
      facts: base.facts.map(f =>
        f.exchangeId === 'x-probe'
          ? {
              ...f,
              method: 'POST',
              path: `/api/${S.route}/search`,
              requestHeaders: { 'content-type': 'application/json' },
              requestBody: JSON.stringify(body),
            }
          : f,
      ),
    })
    const p = projectKisToScenario(search({ ids: [S.handle] }), { kind: 'confirmed' })
    assert.equal(p.kind, 'mapped')
    if (p.kind === 'mapped')
      assert.deepEqual(p.scenario.wire, { createStyle: 'json', idEcho: 'body' })
    assert.deepEqual(
      projectKisToScenario(search({ ids: [S.handle], q: S.canary }), { kind: 'confirmed' }),
      { kind: 'unmapped', axis: 'idLocation' },
    )
  })

  it('fails closed on the first unmappable axis (never a guessed or raw value)', () => {
    const noEcho = readSnapshot(S.handle)
    const unechoed: KernelInputSnapshotV1 = {
      ...noEcho,
      facts: noEcho.facts.map(f =>
        f.exchangeId === 'x-create' ? { ...f, responseBody: '{}' } : f,
      ),
    }
    const outOfVocab = { kind: 'rejected', rejectReason: S.caseId } as const
    assert.deepEqual(projectKisToScenario(readSnapshot(S.handle, S.route), { kind: 'confirmed' }), {
      kind: 'unmapped',
      axis: 'defect',
    })
    assert.deepEqual(projectKisToScenario(unechoed, { kind: 'confirmed' }), {
      kind: 'unmapped',
      axis: 'idLocation',
    })
    assert.deepEqual(projectKisToScenario(readSnapshot(S.handle), outOfVocab), {
      kind: 'unmapped',
      axis: 'status',
    })
    assert.deepEqual(
      projectKisToScenario(readSnapshot(S.handle), { kind: 'unreplayable', oracle: S.route }),
      { kind: 'unmapped', axis: 'status' },
    )
  })
})

describe('proof-gt-distill', () => {
  const tmp = mkdtempSync(join(tmpdir(), 'kis-shape-'))
  after(() => rmSync(tmp, { recursive: true, force: true }))

  it('CLI: replays a gzip cassette, prints aggregate-only stdout, and keeps per-case data in the private report', () => {
    const cassette = (caseId: string, isDecoy: boolean, handle: string | number) => ({
      schema: PROOF_GT_CASSETTE_SCHEMA,
      caseId,
      app: S.app,
      findingId: S.finding,
      isDecoy,
      vulnClass: S.route,
      oracleId: 'cross_tenant_read',
      snapshot: readSnapshot(handle),
    })
    const file = join(tmp, 'latest.jsonl.gz')
    const lines = [cassette(S.caseId, false, S.handle), cassette(`${S.caseId}-d`, true, NUM.handle)]
    writeFileSync(file, gzipSync(lines.map(l => JSON.stringify(l)).join('\n')))
    const registry = join(tmp, 'registry')
    const priv = join(tmp, 'private.json')
    const run = spawnSync(
      process.execPath,
      [SCRIPT, '--cassettes', file, '--registry', registry, '--write', '--private-report', priv],
      { cwd: REPO, encoding: 'utf8', env: { ...process.env, HOME: tmp }, timeout: 60_000 },
    )
    assert.equal(run.status, 0, run.stderr)
    assertNoSentinels(run.stdout, 'distill stdout')
    assertNoSentinels(run.stderr, 'distill stderr')
    assert.match(
      run.stdout,
      /^public-summary schema=kovo\.public-summary\/v1 records=2 provable=1 decoy=1$/m,
    )
    assert.match(run.stdout, /^distill projected=1 /m)
    const report = readFileSync(priv, 'utf8')
    assert.ok(report.includes(S.caseId), 'per-case ids stay in the private report')
    assert.equal(statSync(priv).mode & 0o777, 0o600)
    // The stored confirmation replays as an open policy today: the one record it yields is that Tier 2 lead.
    const written = readdirSync(registry)
    assert.equal(written.length, 1)
    const record = readFileSync(join(registry, written[0]!), 'utf8')
    assertNoSentinels(record + written[0]!, 'distilled record')
    assert.deepEqual((JSON.parse(record) as { status: unknown }).status, {
      bucket: 'effect_policy_open',
      kind: 'tdd_target',
    })

    const bad = spawnSync(
      process.execPath,
      [SCRIPT, '--cassettes', join(tmp, 'missing.jsonl.gz')],
      {
        cwd: REPO,
        encoding: 'utf8',
        env: { ...process.env, HOME: tmp },
      },
    )
    assert.equal(bad.status, 2)
    assertNoSentinels(bad.stderr, 'distill error')
  })

  it('PublicSummary over sentinel-bearing replay records stays sentinel-free', () => {
    const out = publicSummary([
      {
        caseId: S.caseId,
        appSlug: S.app,
        host: S.host,
        route: S.route,
        oracleFamily: S.route,
        arm: 'provable',
        outcome: { kind: 'rejected', reasonCode: S.canary, error: S.finding },
        durationMs: NUM.field,
        seed: NUM.handle,
      },
    ])
    for (const text of [out.json, out.markdown, out.stdout])
      assertNoSentinels(text, 'public summary')
  })

  it('fidelity: a realized projection runs through runTwinCell (the vuln twin holds its status, clean twins reject)', async () => {
    const p = projectKisToScenario(readSnapshot(S.handle), { kind: 'confirmed' })
    assert.equal(p.kind, 'mapped')
    if (p.kind !== 'mapped') return
    // A stored confirmation of a credentialed read now settles as an open policy: it is no confirmed scenario any more.
    const stale = realizeScenario(p.scenario)
    const r = realizeScenario({
      ...p.scenario,
      status: { kind: 'tdd_target', bucket: 'effect_policy_open' },
    })
    assert.equal(r.kind, 'realized')
    if (r.kind !== 'realized') return
    assertNoSentinels(serializeCanonical(r.entry.scenario) + r.entry.stem, 'realized scenario')
    const pool = await createSeamPool()
    try {
      assert.equal(await verifyFidelity(pool, r.entry), 'fidelity_pass')
      assert.ok(stale.kind === 'realized')
      assert.equal(await verifyFidelity(pool, stale.entry), 'vuln_bucket_mismatch')
      const tdd = realizeScenario({
        ...p.scenario,
        status: { kind: 'tdd_target', bucket: 'intervening_share_or_grant' },
      })
      assert.equal(tdd.kind, 'realized')
      if (tdd.kind === 'realized')
        assert.equal(await verifyFidelity(pool, tdd.entry), 'vuln_bucket_mismatch')
    } finally {
      await pool.dispose()
    }
  })
})
