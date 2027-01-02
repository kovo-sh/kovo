/**
 * Rung-1 (<5s) pins for the declared mid-tier `editor` privilege (`viewer < member < editor < admin < owner`):
 *   - persona import keeps `privilege: 'editor'` verbatim (never rejected, never collapsed into `member`);
 *   - the typed classifier, the custody principal and the core role ladder all rank a declared `editor` (an app's
 *     teacher / leader role) strictly above `member` / `viewer` and strictly below `admin` / `owner`;
 *   - equal declared ranks (`editor` vs `editor`, `member` vs `member`) never order a pair, so the prove host's RBAC
 *     settlement refuses to confirm (0 FP) while an `editor`-over-`member` vulnerable twin still confirms.
 */
import assert from 'node:assert/strict'
import { markerMintForTest } from './helpers/rbac-marker-mint.ts'
import { describe, it } from 'node:test'
import { personaPrivilegeSchema, personaPrivileges } from '../src/domain/persona.ts'
import { resolvePrivilegeClass } from '../src/server/boundary/custody/principal.ts'
import {
  createPersonaRankPort,
  isPrivilegedRole,
  rankRole,
  type PersonaDenialWitness,
} from '../src/server/core/auth/persona-rank.ts'
import {
  LiveRoleDenialLedger,
  type LiveRoleDenialExchange,
} from '../src/server/engine/live-role-denial-ledger.ts'
import {
  classifyPersonaMetadata,
  rankPersonasLowestPrivFirst,
} from '../src/server/persona-privilege.ts'
import { createProveHostKernel } from '../src/server/verify/coding-prove/prove-host-ports.ts'
import { settleProveIntraTenantRbac } from './helpers/judged-settlement.ts'
import type { RecordedProveExchange } from '../src/server/verify/coding-prove/prove-rejection-diagnostics.ts'
import { createRoleWitnessPort } from '../src/server/engine/coding-swarm/seam-role-witness-port.ts'
import {
  NO_ARM_IDENTITY,
  NO_SMALL_DOMAIN_K6,
  NO_WIRE_AUTH_CUSTODY,
  preRoundFactLogTestSeq,
  sequentialRoundHostOrder,
} from './helpers/prove-host-test-ports.ts'
import { custodyStamps } from './helpers/live-denial-sequential.ts'
import { sentHeadersOf } from '../src/server/boundary/transport/broker-outbound-request-plane.ts'

const ORIGIN = 'http://127.0.0.1:9'
const TENANT = 'tenant-a'
const MARK = 'kovo_rb_7c1e3a5b9d2f4e6a8c0b1d3f5a7c9e2b'
const ENTITY = '/api/courses/crs-41'
const LADDER = ['viewer', 'member', 'editor', 'admin', 'owner'] as const

describe('declared editor privilege: persona import and typed classification', () => {
  it('persona import keeps editor verbatim in strictly ascending enum order', () => {
    assert.deepEqual([...personaPrivileges], [...LADDER])
    assert.equal(personaPrivilegeSchema.parse('editor'), 'editor')
  })

  it('classifier ranks editor strictly between member and admin/owner, typed and non-elevated', () => {
    const cls = (privilege: string) =>
      classifyPersonaMetadata({ handle: `p-${privilege}`, privilege, tenantRef: TENANT })
    const editor = cls('editor')
    assert.equal(editor.typed, true)
    assert.equal(editor.elevated, false)
    assert.equal(editor.multiTenant, false)
    assert.ok(editor.rank > cls('member').rank && cls('member').rank > cls('viewer').rank)
    assert.ok(editor.rank < cls('admin').rank && editor.rank < cls('owner').rank)
    assert.equal(cls('editor').rank, editor.rank, 'equal declared ranks stay equal')
  })

  it('free-text role labels never confer the editor rung (no label wordlist)', () => {
    const labelled = classifyPersonaMetadata({
      handle: 'teacher',
      roleLabel: 'editor',
      tenantRef: TENANT,
    })
    assert.equal(labelled.typed, false)
    assert.notEqual(
      labelled.rank,
      classifyPersonaMetadata({ handle: 't', privilege: 'editor' }).rank,
    )
  })

  it('lowest-privilege-first ordering puts the declared member before an earlier-configured editor', () => {
    const personas = [
      { handle: 'teacher', roleLabel: 'Teacher', privilege: 'editor' },
      { handle: 'student', roleLabel: 'Student', privilege: 'member' },
      { handle: 'principal', roleLabel: 'Principal', privilege: 'admin' },
    ]
    const order = rankPersonasLowestPrivFirst(personas, p => p).map(e => e.item.handle)
    assert.deepEqual(order, ['student', 'teacher', 'principal'])
  })

  it('custody principal class keeps editor between member and admin', () => {
    const rankOf = (privilege: (typeof LADDER)[number]) =>
      resolvePrivilegeClass(`p-${privilege}`, privilege, privilege, TENANT)
    const editor = rankOf('editor')
    assert.equal(editor.elevated, false)
    assert.ok(editor.rank > rankOf('member').rank && editor.rank < rankOf('admin').rank)
  })
})

const witness = (owner: string, member: string, path: string): PersonaDenialWitness => ({
  tenant: TENANT,
  origin: ORIGIN,
  method: 'PATCH',
  pathAndQuery: path,
  ownerExchange: { persona: owner },
  memberExchange: { persona: member },
})

describe('core role ladder: editor is a privileged mid tier', () => {
  it('rankRole orders viewer < member < editor < admin < owner', () => {
    const ranks = LADDER.map(r => rankRole(r))
    for (let i = 1; i < ranks.length; i++) assert.ok(ranks[i]! > ranks[i - 1]!, LADDER[i])
    assert.equal(isPrivilegedRole('editor'), true)
    assert.equal(isPrivilegedRole('member'), false)
  })

  it('a witnessed editor outranks a member; admin/owner outrank the editor; equal ranks never order', () => {
    const roles: Record<string, string> = {
      teacher: 'editor',
      teacher2: 'editor',
      student: 'member',
      student2: 'member',
      principal: 'admin',
      founder: 'owner',
    }
    const port = createPersonaRankPort({
      vetoWitnesses: [],
      rawRoleOf: () => null,
      roleOf: p => roles[p] ?? null,
      witnesses: [
        witness('teacher', 'student', '/api/a'),
        witness('principal', 'teacher', '/api/b'),
        witness('founder', 'teacher', '/api/c'),
        // Equal declared ranks: one-sided witnesses still never order the pair.
        witness('teacher2', 'teacher', '/api/e'),
        witness('student2', 'student', '/api/f'),
      ],
    })
    assert.equal(port.outranks('teacher', 'student', TENANT), true)
    assert.equal(port.outranks('principal', 'teacher', TENANT), true)
    assert.equal(port.outranks('founder', 'teacher', TENANT), true)
    const inverted = createPersonaRankPort({
      vetoWitnesses: [],
      rawRoleOf: () => null,
      roleOf: p => roles[p] ?? null,
      witnesses: [witness('teacher', 'principal', '/api/d')],
    })
    assert.equal(inverted.outranks('teacher', 'principal', TENANT), false, 'declared veto')
    assert.equal(port.outranks('teacher2', 'teacher', TENANT), false, 'editor vs editor')
    assert.equal(port.outranks('student2', 'student', TENANT), false, 'member vs member')
  })
})

const personas = [
  { id: 'teacher', tenant: TENANT, role: 'editor' },
  { id: 'teacher2', tenant: TENANT, role: 'editor' },
  { id: 'student', tenant: TENANT, role: 'member' },
]
const roleOf = (p: string): string | null => personas.find(x => x.id === p)?.role ?? null

/** Live ledger where `owner` was allowed on the entity and `denied` got 403 (then proved alive). */
function ledgerOf(owner: string, denied: string): LiveRoleDenialLedger {
  const ledger = new LiveRoleDenialLedger({})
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
      requestHeaders: sentHeadersOf({ accept: 'application/json' }),
      responseHeaders: { 'content-type': 'application/json' },
      responseBody: JSON.stringify({ id: 'crs-41', name: 'algebra' }),
      attestedAuthHeaders: ['cookie'],
      ...custodyStamps({ sessionGeneration: `gen-${who}` }),
      ...o,
    })
  live('w-own', owner, {})
  live('w-den', denied, { status: 403, responseBody: JSON.stringify({ error: 'forbidden' }) })
  live('w-alive', denied, {
    pathAndQuery: '/api/me',
    responseBody: JSON.stringify({ id: `usr-${denied}`, email: `${denied}@example.test` }),
  })
  return ledger
}

const ex = (
  exchangeId: string,
  seq: number,
  actorPersona: string,
  method: string,
  path: string,
  status: number,
  responseJson: unknown,
  extra: { roleTag?: string; body?: unknown } = {},
): RecordedProveExchange => {
  const anon = actorPersona === 'anonymous'
  const requestBody = extra.body === undefined ? undefined : JSON.stringify(extra.body)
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
    actorRole: anon ? null : roleOf(actorPersona),
    credentialFingerprint: anon ? null : `fp-${actorPersona}`,
    usedHandles: [],
    ...(extra.roleTag ? { roleTag: extra.roleTag } : {}),
  } as RecordedProveExchange
}

/** `control` privileged write, before read, `probe` write carrying the marker, anon control, after read. */
function round(control: string, probe: string): RecordedProveExchange[] {
  const path = `${ENTITY}/settings`
  const write = (id: string, seq: number, who: string, status: number, v: string, tag?: string) =>
    ex(id, seq, who, 'POST', path, status, status === 200 ? { motd: v } : { error: 'no' }, {
      body: { motd: v },
      ...(tag ? { roleTag: tag } : {}),
    })
  return [
    write('priv', 1, control, 200, 'control-set', 'privilegedControl'),
    ex('before', 2, control, 'GET', path, 200, { motd: 'control-set' }, { roleTag: 'beforeRead' }),
    write('probe', 3, probe, 200, MARK, 'probe'),
    write('anon', 4, 'anonymous', 401, 'anon'),
    ex('after', 5, control, 'GET', path, 200, { motd: MARK }, { roleTag: 'afterRead' }),
  ]
}

async function settle(ledger: LiveRoleDenialLedger, exchanges: RecordedProveExchange[]) {
  return settleProveIntraTenantRbac(
    {
      kernel: createProveHostKernel(),
      personas,
      personaInfoOf: p => personas.find(x => x.id === p) ?? { id: p, tenant: null, role: null },
      roleWitnesses: createRoleWitnessPort(ledger),
      ensureAnonControl: async () => undefined,
      kernelSnapshots: { kind: 'unavailable', reason: 'test_no_kis' },
      onCounter: () => undefined,
      hostOrder: sequentialRoundHostOrder(() => exchanges),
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
}

describe('RBAC settlement over the editor tier (live ledger -> prove host -> kernel)', () => {
  it('re-pinned: a member probe write under an editor (teacher) control settles open', async () => {
    const out = await settle(ledgerOf('teacher', 'student'), round('teacher', 'student'))
    assert.equal(out.confirmed, false, `${out.reasonCode}: ${out.hint}`)
    assert.equal(out.reasonCode, 'effect_policy_open')
    assert.ok(out.facts?.kind === 'role_premise_gap' && out.facts.peerPivot === null)
  })

  it('rejecting FP pin: editor vs editor never confirms even with a one-sided witness', async () => {
    const out = await settle(ledgerOf('teacher2', 'teacher'), round('teacher2', 'teacher'))
    assert.equal(out.confirmed, false, `${out.reasonCode}: ${out.hint}`)
    assert.ok(out.facts?.kind === 'role_premise_gap' && out.facts.peerPivot !== null)
  })
})
