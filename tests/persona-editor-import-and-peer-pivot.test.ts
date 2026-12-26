/**
 * Rung-1 (<5s) pins for the persona-file `editor` import seam and the RBAC peer-write pivot hint:
 *   - a `--persona <handle:file>` JSON file declaring `privilege: 'editor'` keeps `editor` end to end (file parse ->
 *     `cliPersonaCreateInput` -> stored vault persona -> resolved run persona), exactly like a `@bundle` entry; an
 *     undeclared tier fails closed (in-process and via the real `cli.ts`) instead of a role-label alias fold;
 *   - an `owner_does_not_outrank_probe` RBAC miss between equal-rank same-tenant peers (the kernel's `assessPeerTier`)
 *     names the tenancy write / delete peer-isolation route, while the verdict stays rejected (advisory text only);
 *   - C62 H1: an exact `editor` / `editor` pair is a mid-tier peer and pivots too (the tenancy kernel then demands the
 *     monotone same-object denial witness, pinned in `kernel-peer-midtier-monotone-witness.test.ts`);
 *   - clean twins never carry the pivot: an editor beside a member, and a shared object both peers may write (no
 *     denial witness), still reject without it (the tenancy kernel's own `shared_tenant_resource` control is pinned in
 *     `prove-peer-isolation-wiring.test.ts`).
 */
import assert from 'node:assert/strict'
import { markerMintForTest } from './helpers/rbac-marker-mint.ts'
import { spawnSync } from 'node:child_process'
import { randomUUID } from 'node:crypto'
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join, resolve } from 'node:path'
import { describe, it, test, type TestContext } from 'node:test'
import { cliPersonaCreateInput, loadPersonaSpecs } from '../scripts/lib/cli-persona-file.ts'
import { PRODUCTION_NODE_FLAGS } from '../scripts/runtime-profile.ts'
import { createProjectPersona, resolveRunPersonas } from '../src/server/boundary/custody/vault.ts'
import {
  LiveRoleDenialLedger,
  type LiveRoleDenialExchange,
} from '../src/server/engine/live-role-denial-ledger.ts'
import { Store } from '../src/server/store.ts'
import { createProveHostKernel } from '../src/server/verify/coding-prove/prove-host-ports.ts'
import { settleProveIntraTenantRbac } from './helpers/judged-settlement.ts'
import { peerWritePivotOf } from '../src/server/verify/coding-prove/choreography/families/rbac.choreography.ts'
import type { RecordedProveExchange } from '../src/server/verify/coding-prove/prove-rejection-diagnostics.ts'
import { createRoleWitnessPort } from '../src/server/engine/coding-swarm/seam-role-witness-port.ts'
import {
  NO_ARM_IDENTITY,
  NO_SMALL_DOMAIN_K6,
  NO_WIRE_AUTH_CUSTODY,
} from './helpers/prove-host-test-ports.ts'
import { custodyStamps } from './helpers/live-denial-sequential.ts'

const REPO_ROOT = resolve(import.meta.dirname, '..')
const ORIGIN = 'http://127.0.0.1:9'
/** Persona-file origins pass the CLI's public-origin validation (no local-lab loopback). */
const FILE_ORIGIN = 'https://app.editor-import.example'
const TENANT = 'tenant-a'
const MARK = 'kovo_rb_4d2b8f6a0c1e3a5b7d9f2e4c6a8b0d1f'
const ENTITY = '/api/notes/nt-73'

function tmp(t: TestContext): string {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-editor-import-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  return dir
}

function writeJson(t: TestContext, body: unknown): string {
  const file = join(tmp(t), 'p.json')
  writeFileSync(file, JSON.stringify(body), { mode: 0o600 })
  return file
}

const editorFile = (privilege: unknown) => ({
  authKind: 'bearer',
  secret: 'tok-editor-file-0123456789',
  tenantRef: TENANT,
  privilege,
})

describe('persona-file import keeps the declared editor tier', () => {
  it('round-trips editor through file parse, vault create and run persona resolve', t => {
    const [parsed] = loadPersonaSpecs(`teacher:${writeJson(t, editorFile('editor'))}`, [
      FILE_ORIGIN,
    ])
    assert.equal(parsed?.privilege, 'editor')
    const storage = new Store(tmp(t))
    t.after(() => storage.close())
    const { id: projectId } = storage.createProject({
      requestId: randomUUID(),
      name: 'editor import',
      seeds: [FILE_ORIGIN],
      environment: 'public',
    })
    const input = cliPersonaCreateInput(parsed!, projectId)
    assert.equal(input.privilege, 'editor')
    const created = createProjectPersona(storage, input, parsed!.headers)
    const stored = resolveRunPersonas(storage, projectId, [created.id]).get('teacher')
    assert.equal(stored?.privilege, 'editor', 'never collapsed into member')
  })

  it('a bundle entry and a single file parse editor identically; undeclared stays null', t => {
    const bundle = writeJson(t, {
      version: 1,
      personas: [{ handle: 'teacher', originAllowlist: [FILE_ORIGIN], ...editorFile('editor') }],
    })
    assert.equal(loadPersonaSpecs(`@${bundle}`, [FILE_ORIGIN])[0]?.privilege, 'editor')
    const none = loadPersonaSpecs(`t:${writeJson(t, editorFile(null))}`, [FILE_ORIGIN])[0]
    assert.equal(none?.privilege, null)
  })

  it('an undeclared tier fails closed naming the accepted tiers (no alias fold)', t => {
    assert.throws(
      () => loadPersonaSpecs(`t:${writeJson(t, editorFile('administrator'))}`, [FILE_ORIGIN]),
      /"privilege" must be one of viewer, member, editor, admin, owner or null/,
    )
  })
})

test('real cli.ts: an undeclared persona-file privilege exits 1 before any scan', t => {
  const file = writeJson(t, editorFile('Editor of things'))
  const res = spawnSync(
    process.execPath,
    [
      ...PRODUCTION_NODE_FLAGS,
      'scripts/cli.ts',
      'scan',
      '--origin',
      FILE_ORIGIN,
      '--persona',
      `t:${file}`,
    ],
    { cwd: REPO_ROOT, encoding: 'utf8', timeout: 20_000 },
  )
  assert.equal(res.status, 1, res.stderr)
  assert.match(res.stderr, /"privilege" must be one of viewer, member, editor, admin, owner/)
  assert.ok(!res.stderr.includes('tok-editor-file'), 'stderr carries no credential bytes')
})

const personas = [
  { id: 'alice', tenant: TENANT, role: 'member' },
  { id: 'bob', tenant: TENANT, role: 'member' },
  { id: 'teacher', tenant: TENANT, role: 'editor' },
  { id: 'teacher2', tenant: TENANT, role: 'editor' },
]
const infoOf = (p: string) => personas.find(x => x.id === p) ?? { id: p, tenant: null, role: null }

/** Live ledger: `owner` reads the entity 2xx; `other` gets `otherStatus` there (403 = a denial witness). */
function ledgerOf(owner: string, other: string, otherStatus: number): LiveRoleDenialLedger {
  const ledger = new LiveRoleDenialLedger({ custodyOf: k => [`${k}@example.test`] })
  const live = (id: string, who: string, o: Partial<LiveRoleDenialExchange>): void =>
    void ledger.recordExchange({
      dispatchedAfter: ledger.dispatchOrder(),
      exchangeId: id,
      origin: ORIGIN,
      method: 'GET',
      pathAndQuery: ENTITY,
      status: 200,
      credKey: who,
      tenant: TENANT,
      requestHeaders: { accept: 'application/json' },
      responseHeaders: { 'content-type': 'application/json' },
      responseBody: JSON.stringify({ id: 'nt-73', title: 'groceries' }),
      attestedAuthHeaders: ['cookie'],
      ...custodyStamps({ sessionGeneration: `gen-${who}` }),
      ...o,
    })
  live('w-own', owner, {})
  live('w-other', other, {
    status: otherStatus,
    ...(otherStatus === 403 ? { responseBody: JSON.stringify({ error: 'forbidden' }) } : {}),
  })
  live('w-alive', other, {
    pathAndQuery: '/api/me',
    responseBody: JSON.stringify({ id: `usr-${other}`, email: `${other}@example.test` }),
  })
  return ledger
}

function ex(
  exchangeId: string,
  seq: number,
  actorPersona: string,
  method: string,
  status: number,
  responseJson: unknown,
  extra: { roleTag?: string; body?: unknown } = {},
): RecordedProveExchange {
  const anon = actorPersona === 'anonymous'
  const requestBody = extra.body === undefined ? undefined : JSON.stringify(extra.body)
  const path = `${ENTITY}/body`
  return {
    exchangeId,
    seq,
    origin: ORIGIN,
    method,
    path,
    pathAndQuery: path,
    query: {},
    rawRequestUrl: path,
    rawRequestHeaders: {},
    rawRequestBody: requestBody,
    requestHeaders: { accept: 'application/json' },
    requestBody,
    requestJson: extra.body,
    status,
    responseHeaders: { 'content-type': 'application/json' },
    responseBody: JSON.stringify(responseJson),
    responseJson,
    actorPersona,
    actorTenant: anon ? null : TENANT,
    actorRole: anon ? null : infoOf(actorPersona).role,
    credentialFingerprint: anon ? null : `fp-${actorPersona}`,
    usedHandles: [],
    ...(extra.roleTag ? { roleTag: extra.roleTag } : {}),
  } as RecordedProveExchange
}

/** `control` write, before read, `probe` write carrying the marker, anon control, after read. */
function round(control: string, probe: string): RecordedProveExchange[] {
  const write = (id: string, seq: number, who: string, status: number, v: string, tag?: string) =>
    ex(id, seq, who, 'POST', status, status === 200 ? { text: v } : { error: 'no' }, {
      body: { text: v },
      ...(tag ? { roleTag: tag } : {}),
    })
  return [
    write('priv', 1, control, 200, 'control-set', 'privilegedControl'),
    ex('before', 2, control, 'GET', 200, { text: 'control-set' }, { roleTag: 'beforeRead' }),
    write('probe', 3, probe, 200, MARK, 'probe'),
    write('anon', 4, 'anonymous', 401, 'anon'),
    ex('after', 5, control, 'GET', 200, { text: MARK }, { roleTag: 'afterRead' }),
  ]
}

async function settle(ledger: LiveRoleDenialLedger, exchanges: RecordedProveExchange[]) {
  const counters: string[] = []
  const out = await settleProveIntraTenantRbac(
    {
      kernel: createProveHostKernel(),
      personas,
      personaInfoOf: infoOf,
      credentialFingerprintOf: p => `fp-${p}`,
      roleWitnesses: createRoleWitnessPort(ledger),
      ensureAnonControl: async () => undefined,
      kernelSnapshots: { kind: 'unavailable', reason: 'test_no_kis' },
      onCounter: name => void counters.push(name),
      hostOrder: () => ({ sentOrder: null, doneOrder: null }),
      factLogSeqOf: () => null,
      memberAlive: { kind: 'unavailable', reason: 'test_no_alive_seam' },
      smallDomainK6: NO_SMALL_DOMAIN_K6,
      wireAuthCustodyOf: NO_WIRE_AUTH_CUSTODY,
      armIdentityOf: NO_ARM_IDENTITY,
      originQuiesce: () => ({ kind: 'single_worker_transcript', reason: 'test_no_fact_log' }),
    },
    exchanges,
    { oracle: 'intra_tenant_rbac', script: '' },
    undefined,
    markerMintForTest(MARK),
    [],
  )
  return { out, counters }
}

describe('owner_does_not_outrank_probe typed peer-write pivot', () => {
  it('equal-rank member peers: rejected, the typed pivot names the tenancy write peer-isolation route', async () => {
    const { out, counters } = await settle(ledgerOf('alice', 'bob', 403), round('alice', 'bob'))
    assert.equal(out.confirmed, false, `${out.reasonCode}: ${out.hint}`)
    assert.equal(out.reasonCode, 'missing_role_restriction_premise')
    assert.match(String(out.hint), /unresolved=owner_does_not_outrank_probe/)
    assert.deepEqual(out.facts?.kind === 'role_premise_gap' ? out.facts.peerPivot : null, {
      route: 'cross_tenant_write',
      mode: 'write',
      peers: ['alice'],
    })
    assert.ok(counters.includes('coding_prove.rbac.peer_write_pivot'))
  })

  it('C62 H1: an exact editor pair is a mid-tier peer, so it pivots (still rejected; tenancy demands the witness)', async () => {
    const { out } = await settle(ledgerOf('teacher2', 'teacher', 403), round('teacher2', 'teacher'))
    assert.equal(out.confirmed, false)
    assert.match(String(out.hint), /unresolved=owner_does_not_outrank_probe/)
    assert.deepEqual(out.facts?.kind === 'role_premise_gap' ? out.facts.peerPivot : null, {
      route: 'cross_tenant_write',
      mode: 'write',
      peers: ['teacher2'],
    })
  })

  it('clean twin: an editor beside a member is no peer pair, so no pivot (still rejected)', () => {
    const put = { method: 'PUT', actorPersona: 'teacher', isReadOperation: false }
    assert.equal(peerWritePivotOf(put, ['alice'], TENANT, infoOf), null)
  })

  it('clean twin: a shared object both peers may use (no denial witness) still rejects; the pivot is advisory', async () => {
    const { out } = await settle(ledgerOf('alice', 'bob', 200), round('alice', 'bob'))
    assert.equal(out.confirmed, false, `${out.reasonCode}: ${out.hint}`)
    assert.equal(out.reasonCode, 'missing_role_restriction_premise')
    assert.doesNotMatch(String(out.hint), /unresolved=owner_does_not_outrank_probe/)
  })

  it('a DELETE probe pivots to mode delete; cross-tenant and non-peer pairs never pivot', () => {
    const del = { method: 'DELETE', actorPersona: 'bob', isReadOperation: false }
    const peers = ['alice', 'bob', null]
    const pivot = peerWritePivotOf(del, peers, TENANT, infoOf)
    assert.deepEqual(
      [pivot?.route, pivot?.mode, pivot?.peers],
      ['cross_tenant_write', 'delete', ['alice']],
    )
    assert.equal(peerWritePivotOf(del, peers, 'tenant-b', infoOf), null)
    assert.equal(peerWritePivotOf(del, ['teacher'], TENANT, infoOf), null)
  })
})
