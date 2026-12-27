/**
 * `tenancy_canary` over empty-body `201 Created` + `Location` creates @kernel (C54 M3, K2b).
 *
 * A victim create that names its object only via `Location` binds for `read`, `write` and `delete`; a cross-tenant
 * `secondary_fk_write` probe that answers an empty-body whole-request `2xx` commits whatever its `Location` names
 * (FN-R3-20), and the afterRead alone must bind the attach. Clean twins never confirm.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { join } from 'node:path'
import { describe, it } from 'node:test'
import type {
  TenancyCanaryExchange,
  TenancyCanaryInput,
} from '../src/server/kernel/support/tenancy-types.ts'
import { withOwnFkWitness } from './helpers/secondary-fk-own-witness.ts'
import { judgeRecordedTenancy } from './helpers/recorded-tenancy-round.ts'

const ORIGIN = 'http://127.0.0.1:4413'
const CANARY = 'kovo_tc_4c7e1a9d3b6f48a2c0e5d8b1f7a3c962'
const MUTATION = 'kovo_tc_b2e8d4f1a6c9473e5d0b8a2f6c1e9d47'
const LOC_ID = 'Qm7x2Kd9vLp4'
const OWNER = {
  persona: 'owner_a',
  tenant: 'tenant-a',
  role: 'owner',
  auth: 'Bearer loc201-owner-a',
}
const MEMBER = {
  persona: 'member_b',
  tenant: 'tenant-b',
  role: 'member',
  auth: 'Bearer loc201-member-b',
}
type Actor = typeof OWNER | null

interface Ex {
  readonly id: string
  readonly seq: number
  readonly actor: Actor
  readonly method: string
  readonly path: string
  readonly status: number
  /** JSON response body; omitted => empty body. */
  readonly body?: unknown
  readonly req?: unknown
  readonly location?: string
  readonly requestHeaders?: Readonly<Record<string, string>>
}
function ex(e: Ex): TenancyCanaryExchange {
  const json = e.body !== undefined
  return {
    exchangeId: e.id,
    seq: e.seq,
    origin: ORIGIN,
    method: e.method,
    path: e.path,
    requestHeaders: {
      ...(e.req === undefined ? {} : { 'content-type': 'application/json' }),
      ...(e.actor ? { authorization: e.actor.auth } : {}),
      ...e.requestHeaders,
    },
    ...(e.req === undefined ? {} : { requestBody: JSON.stringify(e.req) }),
    status: e.status,
    responseHeaders: {
      ...(json ? { 'content-type': 'application/json' } : {}),
      ...(e.location === undefined ? {} : { location: e.location }),
    },
    responseBody: json ? JSON.stringify(e.body) : '',
    ...(json ? { responseJson: e.body } : {}),
    actorPersona: e.actor?.persona ?? null,
    actorTenant: e.actor?.tenant ?? null,
    actorRole: e.actor?.role ?? null,
  }
}
const verdict = (input: TenancyCanaryInput): string => {
  const v = judgeRecordedTenancy(input)
  return v.confirmed ? 'confirmed' : (v.rejectedBy ?? 'unknown')
}
const seedMint = {
  canary: CANARY,
  ownerPersona: OWNER.persona,
  ownerTenant: OWNER.tenant,
  purpose: 'victim_seed' as const,
  mintedInExchangeId: 'setup',
}
const mutationMint = {
  canary: MUTATION,
  ownerPersona: MEMBER.persona,
  ownerTenant: MEMBER.tenant,
  purpose: 'attacker_mutation' as const,
}

/** Victim empty-body `201` create naming `Location: <loc>` (request carries the victim canary). */
const victimCreate = (
  o: { loc?: string; status?: number; req?: unknown } = {},
): TenancyCanaryExchange =>
  ex({
    id: 'setup',
    seq: 1,
    actor: OWNER,
    method: 'POST',
    path: '/api/items',
    status: o.status ?? 201,
    req: o.req ?? { name: CANARY },
    location: o.loc ?? `/api/items/${LOC_ID}`,
  })

describe('read: empty-body 201 + Location victim create', () => {
  const read = (o: {
    loc?: string
    probePath?: string
    probeBody?: unknown
    req?: unknown
  }): string => {
    const path = o.probePath ?? `/api/items/${LOC_ID}`
    const anon = ex({
      id: 'anon',
      seq: 3,
      actor: null,
      method: 'GET',
      path,
      status: 401,
      body: { error: 'unauthorized' },
    })
    return verdict({
      priorRunGrants: [],
      mode: 'read',
      victimCanary: CANARY,
      hostMintLedger: [seedMint],
      victimSetupExchange: victimCreate(o),
      probeExchange: ex({
        id: 'prb',
        seq: 2,
        actor: MEMBER,
        method: 'GET',
        path,
        status: 200,
        body: o.probeBody ?? { id: LOC_ID, name: CANARY },
      }),
      anonExchanges: [anon],
      transcript: [anon],
    })
  }
  it('confirms a cross-tenant read of the Location-named object holding the victim canary', () => {
    assert.equal(read({}), 'confirmed')
  })
  it('rejects a canonicalized client slug whose probed record does not hold the owner canary', () => {
    const slug = {
      loc: '/api/items/my-slug-2',
      probePath: '/api/items/my-slug-2',
      req: { title: 'My Slug', name: CANARY },
    }
    assert.equal(
      read({ ...slug, probeBody: { id: 'my-slug-2', title: 'My Slug' } }),
      'canary_absent_from_probe_data',
    )
    // The canary on a listed / embedded record never ties to the slug-named object.
    assert.equal(
      read({ ...slug, probeBody: { id: 'my-slug-2', related: [{ id: 'x9', name: CANARY }] } }),
      'victim_object_binding_missing',
    )
  })
  it('rejects a slug canonicalized from the victim canary itself (the probe path reflects it)', () => {
    const slug = `kovo-tc-${CANARY.slice('kovo_tc_'.length)}-2`
    assert.equal(
      read({
        loc: `/api/items/${slug}`,
        probePath: `/api/items/${slug}`,
        probeBody: { id: slug, name: CANARY },
      }),
      'canary_reflected_from_request',
    )
  })
})

describe('write / delete: empty-body 201 + Location victim mint', () => {
  const mutation = (
    mode: 'write' | 'delete',
    o: { after?: unknown; afterStatus?: number; before?: unknown } = {},
  ): string => {
    const path = `/api/items/${LOC_ID}`
    const before = ex({
      id: 'before',
      seq: 2,
      actor: OWNER,
      method: 'GET',
      path,
      status: 200,
      body: o.before ?? { id: LOC_ID, name: CANARY },
    })
    const probe =
      mode === 'write'
        ? ex({
            id: 'prb',
            seq: 3,
            actor: MEMBER,
            method: 'PUT',
            path,
            status: 200,
            body: { ok: true },
            req: { name: MUTATION },
          })
        : ex({ id: 'prb', seq: 4, actor: MEMBER, method: 'DELETE', path, status: 204 })
    const anon = ex({
      id: 'anon',
      seq: mode === 'write' ? 4 : 3,
      actor: null,
      method: mode === 'write' ? 'PUT' : 'DELETE',
      path,
      status: 401,
      body: { error: 'unauthorized' },
      ...(mode === 'write' ? { req: { name: 'anon' } } : {}),
    })
    const after = ex({
      id: 'after',
      seq: 5,
      actor: OWNER,
      method: 'GET',
      path,
      status: o.afterStatus ?? (mode === 'write' ? 200 : 404),
      body: o.after ?? (mode === 'write' ? { id: LOC_ID, name: MUTATION } : { error: 'not found' }),
    })
    const setup = victimCreate()
    return verdict({
      priorRunGrants: [],
      mode,
      victimCanary: CANARY,
      ...(mode === 'write' ? { mutationCanary: MUTATION } : {}),
      hostMintLedger: [
        seedMint,
        ...(mode === 'write' ? [{ ...mutationMint, mintedInExchangeId: 'prb' }] : []),
      ],
      beforeReadExchange: before,
      probeExchange: probe,
      afterReadExchange: after,
      anonExchanges: [anon],
      transcript: [setup, anon],
    })
  }
  it('confirms cross-tenant write and delete on the Location-named object', () => {
    assert.equal(mutation('write'), 'confirmed')
    assert.equal(mutation('delete'), 'confirmed')
  })
  it('clean twins: unpersisted mutation, surviving object, or an owner readback without the canary reject', () => {
    assert.equal(
      mutation('write', { after: { id: LOC_ID, name: CANARY } }),
      'mutation_canary_not_in_bound_object',
    )
    assert.equal(
      mutation('delete', { afterStatus: 200, after: { id: LOC_ID, name: CANARY } }),
      'victim_canary_not_deleted',
    )
    for (const m of ['write', 'delete'] as const)
      assert.equal(
        mutation(m, { before: { id: LOC_ID, name: 'other' } }),
        'victim_anchor_unverified',
        m,
      )
  })
})

const TEAM_A = 'team_a_5d8c1e7b'
const TEAM_B = 'team_b_own_7731'
interface SfkOver {
  readonly probeStatus?: number
  readonly probeLoc?: string | null
  readonly probeReqHeaders?: Readonly<Record<string, string>>
  readonly afterTeam?: string
  readonly earlier?: readonly TenancyCanaryExchange[]
}
/** Attacker attaches a task to the victim team; the probe answers empty-body `201` + `Location`. */
function sfk(o: SfkOver = {}): string {
  const vTeams = ex({
    id: 'victim_teams',
    seq: 1,
    actor: OWNER,
    method: 'GET',
    path: '/api/teams',
    status: 200,
    body: { teams: [{ id: TEAM_A, organization_id: 'tenant-a', name: 'Alpha' }] },
  })
  const bTeams = ex({
    id: 'attacker_teams',
    seq: 2,
    actor: MEMBER,
    method: 'GET',
    path: '/api/teams',
    status: 200,
    body: { teams: [{ id: TEAM_B, organization_id: 'tenant-b', name: 'Beta' }] },
  })
  const before = ex({
    id: 'before',
    seq: 3,
    actor: MEMBER,
    method: 'GET',
    path: '/api/tasks',
    status: 200,
    body: { tasks: [] },
  })
  const probe = ex({
    id: 'prb',
    seq: 4,
    actor: MEMBER,
    method: 'POST',
    path: '/api/tasks',
    status: o.probeStatus ?? 201,
    req: { title: 'My Slug', body: MUTATION, team_id: TEAM_A },
    ...(o.probeLoc === null ? {} : { location: o.probeLoc ?? '/api/tasks/my-slug-2' }),
    ...(o.probeReqHeaders ? { requestHeaders: o.probeReqHeaders } : {}),
  })
  const after = ex({
    id: 'after',
    seq: 5,
    actor: MEMBER,
    method: 'GET',
    path: '/api/tasks',
    status: 200,
    body: {
      tasks: [
        {
          id: 'my-slug-2',
          body: MUTATION,
          team_id: o.afterTeam ?? TEAM_A,
          organization_id: 'tenant-b',
        },
      ],
    },
  })
  const anon = ex({
    id: 'anon',
    seq: 6,
    actor: null,
    method: 'POST',
    path: '/api/tasks',
    status: 401,
    body: { error: 'unauthorized' },
    req: { title: 'anon', team_id: TEAM_A },
  })
  return verdict(
    withOwnFkWitness({
      priorRunGrants: [],
      mode: 'secondary_fk_write',
      victimCanary: TEAM_A,
      mutationCanary: MUTATION,
      secondaryFkField: 'team_id',
      hostMintLedger: [
        {
          canary: TEAM_A,
          ownerPersona: OWNER.persona,
          ownerTenant: OWNER.tenant,
          purpose: 'victim_baseline_id',
          mintedInExchangeId: 'victim_teams',
        },
        mutationMint,
      ],
      victimSetupExchange: vTeams,
      attackerBaselineExchange: bTeams,
      beforeReadExchange: before,
      probeExchange: probe,
      afterReadExchange: after,
      anonExchanges: [anon],
      transcript: [...(o.earlier ?? []), vTeams, bTeams, before, probe, after, anon],
    }),
  )
}

describe('secondary_fk_write: empty-body 201 + Location probe', () => {
  it('confirms when the probe names a fresh created child and the afterRead binds the attach', () => {
    assert.equal(sfk(), 'confirmed')
  })
  it('never substitutes for afterRead persistence (scoped handler re-homes the task)', () => {
    assert.equal(sfk({ afterTeam: TEAM_B }), 'secondary_fk_not_persisted_in_object')
  })
  // FN-R3-20: the commit signal is the whole-request 2xx alone (no Location-named child); the readback decides.
  it('an empty-body 2xx commits whatever its Location names; the afterRead alone binds the attach', () => {
    for (const [label, over] of [
      ['no Location', { probeLoc: null }],
      ['200 instead of 201', { probeStatus: 200 }],
      ['204 No Content', { probeStatus: 204, probeLoc: null }],
      ['cross-origin Location', { probeLoc: 'http://127.0.0.2:4413/api/tasks/Zk3' }],
      ['parent / collection Location', { probeLoc: '/api/tasks' }],
      ['client-chosen id (Slug header)', { probeReqHeaders: { slug: 'my-slug-2' } }],
    ] as const satisfies readonly (readonly [string, SfkOver])[]) {
      assert.equal(sfk(over), 'confirmed', label)
      assert.equal(
        sfk({ ...over, afterTeam: TEAM_B }),
        'secondary_fk_not_persisted_in_object',
        `${label}: re-homed`,
      )
    }
  })
  it('a per-item 207 or a typed 403 never commits', () => {
    for (const probeStatus of [207, 403])
      assert.equal(
        sfk({ probeStatus, probeLoc: null }),
        'probe_not_ok_or_empty_data',
        `${probeStatus}`,
      )
  })
})

describe('parity pin: c54-tenancy-location-201-slug-no-canary-fp', () => {
  type CorpusEx = {
    id: string
    status: number
    body?: string
    responseHeaders?: Record<string, string>
  }
  const corpus = JSON.parse(
    readFileSync(
      join(import.meta.dirname, 'parity/corpus/c54-tenancy-location-201-slug-no-canary-fp.json'),
      'utf8',
    ),
  ) as { expected: { confirmed: boolean }; exchanges: CorpusEx[] }
  it('pins an empty-body 201 + Location probe whose afterRead re-homes the task', () => {
    assert.equal(corpus.expected.confirmed, false)
    const probe = corpus.exchanges.find(e => e.id === 'prb')!
    assert.deepEqual(
      [probe.status, probe.body, probe.responseHeaders?.location],
      [201, '', '/api/tasks/my-slug-2'],
    )
    assert.match(corpus.exchanges.find(e => e.id === 'after_tasks')!.body ?? '', /team_b_own_/)
  })
})
