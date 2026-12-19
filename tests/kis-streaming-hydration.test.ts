/**
 * Run-close KIS hydration memory pins (< 5s, $0, no network, no LLM):
 *   1. the streaming `createWireLeadAccumulator` is the one selector path: it retains only each row's scalar projection
 *      (a capsule mutated / released right after `add` selects identically to `selectWireLeads` on pristine rows),
 *      including `(op, actorPersona, path)` refutation scoping and anonymous controls;
 *   2. `Store.createKisExchangeReader` runs SQLite `.get()` at most once per `(runId, sha256)` across many duplicate
 *      references within and across capsules, and `settleRunSessionLeads` streams through it (then disposes it);
 *   3. the Tier 2 Judged pass hydrates ONLY its leads' snapshots (zero reads for an unreferenced run capsule);
 *   4. the seam KIS tap reads `claims.probe` without hydrating the capsule's `facts` (also through a `subtree` claims).
 */
import assert from 'node:assert/strict'
import { execFileSync } from 'node:child_process'
import { randomUUID } from 'node:crypto'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test, type TestContext } from 'node:test'
import { newRun } from '../src/domain.ts'
import { createSeamTrace } from '../src/server/core/ports/run-graph.ts'
import * as roleWitnessPort from '../src/server/engine/coding-swarm/seam-role-witness-port.ts'
import type { V9Option7ExecutionSeam } from '../src/server/engine/index.ts'
import {
  evaluateTenancyCanary,
  type TenancyCanaryExchange,
  type TenancyCanaryInput,
} from '../src/server/kernel/index.ts'
import {
  startTier2JudgedPass,
  type Tier2JudgedSession,
} from '../src/server/orchestration/run-session-judged.ts'
import { settleRunSessionLeads } from '../src/server/orchestration/run-session-leads.ts'
import type { StoredVerificationLead } from '../src/server/storage/repos/verification-leads.ts'
import {
  Store,
  type KernelInputSnapshotInsert,
  type KernelInputSnapshotRow,
  type KisExchangeBlob,
  type KisExchangeReader,
} from '../src/server/store.ts'
import type { AttorneyPort } from '../src/server/verify/policy-corroboration/attorney-runner.ts'
import { pinRepoIntake } from '../src/server/verify/policy-corroboration/span-attestor.ts'
import { sealHostBindingLedger } from '../src/server/verify/coding-prove/prove-binding-ledger.ts'
import {
  createConfirmedOperationLedger,
  createWireLeadAccumulator,
  selectWireLeads,
  type SealedKisRow,
} from '../src/server/verify/leads/lead-admission.ts'
import {
  readKernelInputSnapshot,
  saveKernelInputSnapshot,
  type KernelInputSnapshotV1,
  type KisFact,
} from '../src/server/verify/replay/kernel-input-snapshot.ts'
import { kisInsertExchangeResolver } from '../src/server/verify/replay/kis-v3-store-codec.ts'
import { parseKernelInputSnapshot } from './helpers/kis-inline-read.ts'
import { strippedSnapshotRow } from './helpers/review-lead-premise-fixture.ts'

// ---------------------------------------------------------------------------------------------- 1. accumulator parity

const ORIGIN = 'http://127.0.0.1:4410/'
const ROTATE = '/api/orgs/42/api-keys/rotate'
const ABSENT = 'missing_role_restriction_premise'

type Spec = { id: string; status: number; persona: string | null; path?: string }
const fact = (f: Spec, seq: number): KisFact =>
  ({
    exchangeId: f.id,
    seq,
    origin: ORIGIN,
    method: 'POST',
    path: f.path ?? ROTATE,
    status: f.status,
    actorPersona: f.persona,
    actorTenant: f.persona ? 'tenant-a' : null,
    isAnonymous: f.persona === null,
  }) as KisFact

function row(
  id: string,
  facts: readonly Spec[],
  opts: { reasonCode?: string; outcome?: 'confirmed' | 'rejected'; anon?: string[] } = {},
): SealedKisRow {
  const outcome = opts.outcome ?? 'rejected'
  const reasonCode = outcome === 'confirmed' ? null : (opts.reasonCode ?? ABSENT)
  const snapshot = {
    schemaVersion: 1,
    oracle: 'intra_tenant_rbac',
    opId: null,
    outcome,
    reasonCode,
    failedStage: null,
    facts: facts.map(fact),
    personas: [],
    claims: { probe: facts[0]!.id, anonControls: opts.anon ?? [], controls: [], transcript: null },
    canaries: [],
    policyPremise: null,
    verdict: { confirmed: outcome === 'confirmed', reasonCode, rejectedBy: reasonCode, missingFact: 'm' },
  } as unknown as KernelInputSnapshotV1
  return { id, snapshot }
}

const admissible = (id: string, path = ROTATE, persona = 'member_a', reasonCode = ABSENT) =>
  row(
    id,
    [
      { id: `${id}-prb`, status: 200, persona, path },
      { id: `${id}-owner`, status: 200, persona: 'owner_a', path },
      { id: `${id}-anon`, status: 401, persona: null, path },
    ],
    { anon: [`${id}-anon`], reasonCode },
  )

test('1. the streaming accumulator selects bit-exactly like selectWireLeads while retaining no capsule facts', () => {
  const scenarios: Array<{ rows: () => SealedKisRow[]; max: number; drops: Record<string, number> }> = [
    { rows: () => [admissible('a'), admissible('b')], max: 16, drops: { duplicate_operation: 1 } },
    // Refutation scope: the same persona on the same concrete path suppresses; another object never does.
    {
      rows: () => [admissible('r', ROTATE, 'member_a', 'same_principal'), admissible('a')],
      max: 16,
      drops: { reject_class_not_admissible: 1, operation_kernel_refuted: 1 },
    },
    {
      rows: () => [admissible('s', ROTATE.replace('42', '43'), 'member_a', 'same_principal'), admissible('a')],
      max: 16,
      drops: { reject_class_not_admissible: 1 },
    },
    {
      rows: () => [admissible('v', ROTATE, 'viewer_a', 'same_principal'), admissible('a')],
      max: 16,
      drops: { reject_class_not_admissible: 1 },
    },
    // Anonymous control arm serving 2xx anywhere on the operation: a public route never admits.
    {
      rows: () => [
        row('p', [{ id: 'p-prb', status: 200, persona: 'owner_a' }, { id: 'p-anon', status: 200, persona: null }], {
          anon: ['p-anon'],
          reasonCode: 'throttled_429',
        }),
        admissible('a'),
      ],
      max: 16,
      drops: { reject_class_not_admissible: 1, operation_anon_2xx: 1 },
    },
    {
      rows: () => [
        row('k', [{ id: 'k-prb', status: 200, persona: 'member_a', path: '/api/orgs/7/api-keys/rotate' }], {
          outcome: 'confirmed',
        }),
        admissible('a'),
        admissible('u', '/api/orgs/42/users'),
        admissible('w', '/api/orgs/42/webhooks'),
      ],
      max: 1,
      drops: { operation_already_confirmed: 1, tier2_budget_exhausted: 1 },
    },
  ]
  for (const [i, sc] of scenarios.entries()) {
    const want = selectWireLeads({ rows: sc.rows(), confirmed: [], maxLeads: sc.max })
    assert.deepEqual(Object.fromEntries(want.drops), sc.drops, `scenario ${i}`)
    const acc = createWireLeadAccumulator()
    for (const r of sc.rows()) {
      acc.add(r)
      // The caller releases the hydrated capsule right after `add`: nothing the selector reads may still point at it.
      const s = r.snapshot as { facts: KisFact[]; claims: { probe: string; anonControls: string[] } }
      s.facts.length = 0
      s.claims.probe = 'released'
      s.claims.anonControls.length = 0
    }
    const got = acc.select([], sc.max)
    assert.deepEqual(got.leads, want.leads, `scenario ${i}`)
    assert.deepEqual([...got.drops], [...want.drops], `scenario ${i}`)
    assert.equal(got.refutingCapsules, want.refutingCapsules, `scenario ${i}`)
  }
})

// --------------------------------------------------------------------------------- 2. pass-scoped exchange reader

const SHARED_BODY = JSON.stringify({ shared: 'x'.repeat(6000) })
const uniqueBody = (tag: string) => JSON.stringify({ unique: tag, pad: 'y'.repeat(6000) })

/** The premise-stripped fixture capsule with one body shared by every capsule and one body unique to `tag`. */
function bulkySnapshot(tag: string): KernelInputSnapshotV1 {
  const base = parseKernelInputSnapshot(strippedSnapshotRow().snapshotJson)
  assert.ok(base)
  const probe = base.claims.probe
  return {
    ...base,
    facts: base.facts.map(f =>
      f.exchangeId === probe
        ? { ...f, responseBody: SHARED_BODY }
        : f.exchangeId === base.claims.before
          ? { ...f, responseBody: uniqueBody(tag) }
          : f,
    ),
  }
}

function storeHarness(t: TestContext) {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-kis-stream-'))
  const store = new Store(join(dir, 'data'))
  t.after(() => {
    store.close()
    rmSync(dir, { recursive: true, force: true })
  })
  const project = store.createProject({
    requestId: randomUUID(),
    name: 'kis-stream',
    seeds: ['https://app-a.example'],
    environment: 'public',
  })
  const runId = store.createRun(
    newRun.parse({ requestId: randomUUID(), projectId: project.id, goal: 'kis-stream', capabilityTier: 2 }),
  ).id
  return { store, runId }
}

/** Counts every `.get(runId, sha256)` on the `kis_exchanges` body statement, by digest. */
function spyExchangeGets(store: Store): Map<string, number> {
  const gets = new Map<string, number>()
  const prepare = store.client.prepare.bind(store.client)
  Object.assign(store.client, {
    prepare: (sql: string) => {
      const stmt = prepare(sql)
      if (!sql.startsWith('SELECT body FROM kis_exchanges')) return stmt
      const get = stmt.get.bind(stmt)
      return Object.assign(stmt, {
        get: (runId: string, sha: string) => {
          gets.set(sha, (gets.get(sha) ?? 0) + 1)
          return get(runId, sha)
        },
      })
    },
  })
  return gets
}

test('2. the pass-scoped reader fetches each digest once; settlement streams through it and disposes it', t => {
  const { store, runId } = storeHarness(t)
  for (const tag of ['a', 'b', 'c', 'd', 'e']) {
    const saved = saveKernelInputSnapshot(store, bulkySnapshot(tag), { runId })
    assert.ok(saved.saved)
  }
  // The legacy per-reference resolver: how many lookups full hydration of every capsule cites.
  let references = 0
  for (const r of store.listKernelInputSnapshots(runId)) {
    const read = readKernelInputSnapshot(r.snapshotJson, sha => {
      references += 1
      return store.readKisExchange(runId, sha)
    })
    assert.ok(read.ok)
  }
  const gets = spyExchangeGets(store)
  const reader = store.createKisExchangeReader(runId)
  for (let pass = 0; pass < 3; pass++)
    for (const r of store.listKernelInputSnapshots(runId))
      assert.ok(readKernelInputSnapshot(r.snapshotJson, reader.read).ok)
  assert.ok(gets.size > 0)
  assert.ok([...gets.values()].every(n => n === 1), 'one SQLite get per (runId, sha256)')
  assert.ok(gets.size < references, `${gets.size} unique digests vs ${references} cited references`)
  reader.dispose()
  assert.throws(() => reader.read([...gets.keys()][0]!), /after dispose/)

  gets.clear()
  const disposed: KisExchangeReader[] = []
  const createReader = store.createKisExchangeReader.bind(store)
  Object.assign(store, {
    createKisExchangeReader: (id: string): KisExchangeReader => {
      const r = createReader(id)
      return { read: r.read, dispose: () => void (disposed.push(r), r.dispose()) }
    },
  })
  const graph = { storage: store, trace: createSeamTrace() }
  const res = settleRunSessionLeads(graph, { id: runId }, createConfirmedOperationLedger(), 4)
  assert.deepEqual([res.evaluated, res.admitted, res.unreadableSnapshots], [5, 1, 0])
  assert.ok([...gets.values()].every(n => n === 1), 'settlement fetches each digest once')
  assert.equal(disposed.length, 1, 'the settlement reader is disposed when the pass completes')
})

// ------------------------------------------------------------------------ 3. Judged pass: admitted leads only

const KEYS_JS = "export function rotateKeys(req, res) {\n  return res.json(rotate(req.params.org))\n}\n"

function pinnedRepo(t: TestContext) {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-kis-stream-repo-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const root = join(dir, 'repo')
  mkdirSync(join(root, 'src'), { recursive: true })
  writeFileSync(join(root, 'src/keys.js'), KEYS_JS)
  const git = (...args: string[]) =>
    execFileSync('git', ['-C', root, '-c', 'user.email=qa@kovo.test', '-c', 'user.name=qa', ...args], {
      stdio: 'ignore',
    })
  git('init', '-q')
  git('add', '.')
  git('commit', '-qm', 'fixture')
  const pin = pinRepoIntake(root, join(dir, 'pins'))
  assert.equal(pin.kind, 'pinned')
  return { dir: root, repo: (pin as Extract<typeof pin, { kind: 'pinned' }>).repo }
}

test('3. the Judged pass hydrates only its leads snapshots (zero reads for an unreferenced capsule)', async t => {
  const { dir, repo } = pinnedRepo(t)
  const persisted: Array<{ id: string; insert: KernelInputSnapshotInsert }> = []
  const capture = (id: string, tag: string) =>
    saveKernelInputSnapshot(
      {
        insertKernelInputSnapshot: insert => {
          persisted.push({ id, insert })
          return { ...insert, id, attemptIndex: persisted.length, createdAt: '2026-12-19T00:00:00Z' }
        },
      },
      bulkySnapshot(tag),
      { runId: 'run-j' },
    )
  capture('kis-lead', 'lead')
  capture('kis-other', 'other')
  const blobs = new Map(persisted.flatMap(p => p.insert.exchanges.map(e => [e.sha256, e.body] as const)))
  const digestsOf = (id: string) => new Set(persisted.find(p => p.id === id)!.insert.exchanges.map(e => e.sha256))
  const leadDigests = digestsOf('kis-lead')
  const otherOnly = [...digestsOf('kis-other')].filter(d => !leadDigests.has(d))
  assert.ok(otherOnly.length > 0, 'the unreferenced capsule cites bodies of its own')

  const reads: string[] = []
  let disposed = 0
  const argued: string[] = []
  const storage = {
    event: () => undefined,
    listVerificationLeadsForRun: () => [
      { id: 'lead-1', method: 'post', pathTemplate: '/api/orgs/{id}/api-keys/rotate', kisSnapshotId: 'kis-lead' },
    ] as unknown as StoredVerificationLead[],
    listKernelInputSnapshots: () =>
      persisted.map(p => ({ id: p.id, snapshotJson: p.insert.snapshotJson }) as KernelInputSnapshotRow),
    createKisExchangeReader: (): KisExchangeReader => ({
      read: sha => (reads.push(sha), blobs.get(sha) ?? null),
      dispose: () => void (disposed += 1),
    }),
    recordPolicyCorroboratedAssessment: () => undefined,
  }
  const session = {
    run: { id: 'run-j' },
    assignment: { id: 'w-tier2' },
    repoDir: dir,
    repoIntake: { kind: 'pinned', repo },
    secrets: [],
    turnSource: 'llm',
    routes: [],
    maxDurationMs: 60_000,
    graph: { storage, signal: new AbortController().signal, backend: {}, profiles: [] },
  } as unknown as Tier2JudgedSession
  const attorney: AttorneyPort = {
    argue: brief => {
      argued.push(brief.leadId)
      return Promise.resolve({ kind: 'text_only' } as unknown as Awaited<ReturnType<AttorneyPort['argue']>>)
    },
  }
  const pending = startTier2JudgedPass(session, () => ({
    kind: 'bound',
    port: attorney,
    close: async () => undefined,
    spendUsd: () => 0,
  }))
  assert.ok(pending !== null)
  await pending
  assert.deepEqual(argued, ['lead-1'], 'the lead snapshot hydrated into a brief')
  assert.ok(reads.length > 0)
  assert.ok(reads.every(sha => leadDigests.has(sha)), 'only the lead capsule bodies were read')
  assert.equal(disposed, 1, 'the pass reader is disposed when the pass ends')
})

// ------------------------------------------------------------------------- 4. seam tap: claims.probe only

const NO_BINDING_LEDGER = sealHostBindingLedger({
  kind: 'replay',
  recorded: { entries: [], refusals: [], principals: [] },
})
const CANARY = 'kovo_tc_4d2b8e6a0c9f1e3b5a7d9c2e4f6a8b0d'

function tenancyInput(probeId: string, anonCount: number): TenancyCanaryInput {
  const fx = (exchangeId: string, seq: number, persona: string | null, status: number): TenancyCanaryExchange => ({
    exchangeId,
    seq,
    origin: 'https://app-a.example',
    method: 'GET',
    path: '/items/demo',
    status,
    actorPersona: persona,
    actorTenant: persona === null ? null : persona === 'owner-a' ? 'tenant-a' : 'tenant-b',
    responseHeaders: { 'content-type': 'application/json' },
    responseBody: JSON.stringify({ id: 'demo', marker: CANARY, pad: 'z'.repeat(6000), seq }),
  })
  const anons = Array.from({ length: anonCount }, (_, i) => fx(`anon-exchange-${i}`, 10 + i, null, 401))
  return {
    mode: 'read',
    victimCanary: CANARY,
    hostMintLedger: [
      { canary: CANARY, ownerPersona: 'owner-a', ownerTenant: 'tenant-a', purpose: 'victim_seed', mintedInExchangeId: 'setup' },
    ],
    victimSetupExchange: fx('setup', 1, 'owner-a', 200),
    probeExchange: fx(probeId, 2, 'member-b', 403),
    anonExchanges: anons,
    transcript: anons,
    priorRunGrants: [],
  }
}

test('4. the seam KIS tap reads claims.probe without hydrating facts (inline and subtree claims)', () => {
  // 170 anon ids: each id list stays under the 4 KiB inline bound, so `claims` itself becomes one `subtree` ref.
  for (const anonCount of [1, 170]) {
    const rows: Array<{ row: KernelInputSnapshotRow; kept: KisExchangeBlob[] }> = []
    const counters = new Map<string, number>()
    const storage = {
      insertKernelInputSnapshot: (insert: KernelInputSnapshotInsert): KernelInputSnapshotRow => {
        const row = { ...insert, id: `kis-${rows.length}`, attemptIndex: rows.length, createdAt: '2026-12-19T00:00:00Z' }
        // Strip every body except what `claims` itself cites: a full hydration of `facts` would now fail closed.
        const claimsRef = JSON.stringify((JSON.parse(insert.snapshotJson) as { claims: unknown }).claims)
        const kept = insert.exchanges.filter(e => claimsRef.includes(e.sha256))
        ;(insert.exchanges as KisExchangeBlob[]).splice(0, insert.exchanges.length, ...kept)
        rows.push({ row, kept })
        return row
      },
      event: () => undefined,
    }
    const seam = {
      storage,
      swarmRuntime: { personas: new Map() },
      onEvent: () => undefined,
    } as unknown as V9Option7ExecutionSeam
    const bump = (n: string) => void counters.set(n, (counters.get(n) ?? 0) + 1)
    const tap = roleWitnessPort.seamKernelSnapshotPort(seam, 'run', bump, 64 * 1024 * 1024)
    assert.equal(tap.port.kind, 'bound')
    if (tap.port.kind !== 'bound') return
    const input = tenancyInput('probe-x', anonCount)
    tap.port.onTenancyCanaryEvaluated(input, evaluateTenancyCanary(input), NO_BINDING_LEDGER)
    assert.equal(rows.length, 1)
    const [{ row, kept }] = rows as [(typeof rows)[number]]
    const claims = (JSON.parse(row.snapshotJson) as { claims: { $kis?: string } }).claims
    assert.equal(claims.$kis === 'subtree', anonCount > 1, `claims externalized iff large (${anonCount})`)
    assert.equal(
      readKernelInputSnapshot(row.snapshotJson, kisInsertExchangeResolver(kept)).ok,
      false,
      'facts bodies are unavailable, so a full hydration fails closed',
    )
    assert.equal(counters.get('kis.snapshot_probe_unreadable'), undefined)
    assert.deepEqual(tap.linkage.linkOf('probe-x'), { kind: 'linked', kisId: row.id })
  }
})
