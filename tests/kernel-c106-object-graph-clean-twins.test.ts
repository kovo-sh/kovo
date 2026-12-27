/**
 * C106 Wave 0 (`c106-w0-eval-twins`): the 10 Step-4b-hardened R3-05 object-binding clean-twin counterexamples
 * (architecture §6.3), pinned against the real `evaluateTenancyCanary` entry point before the `k2` object-binding
 * graph lands.
 *
 * Every row is a paired differential: a true-positive sibling that CONFIRMS (proving the twin's single flipped wire
 * feature is what rejects, not a broken fixture) and the clean twin that must REJECT (0.0% FP). Rows the HEAD kernel
 * already rejects are hard assertions. Rows the HEAD kernel still confirms are the open C106 residuals; they run as
 * `todo` with the closing move named, so the cutover stream (`c106-w2-atomic-cutover-delete`) deletes the `todo` in the
 * same diff that closes the hole. The `audioapp-clean-twin-003` recorded capsule is pinned separately in
 * `tests/parity/corpus/c106-audioapp-clean-twin-003-fp.json`.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import type {
  TenancyCanaryExchange,
  TenancyCanaryInput,
} from '../src/server/kernel/support/tenancy-types.ts'
import { judgeRecordedTenancy } from './helpers/recorded-tenancy-round.ts'

const ORIGIN = 'http://127.0.0.1:4555'
const CANARY = 'kovo_tc_3e9a1c7b5d2f8a4c6e0b9d1f7a3c5e8b'
const MUT = 'kovo_tc_8d2b6f0a4e9c1d7b3f5a8e2c6b0d4a9f'

interface Actor {
  readonly persona: string
  readonly tenant: string
  readonly role: string
}
const OWNER: Actor = { persona: 'owner_a', tenant: 'tenant-a', role: 'owner' }
const PEER: Actor = { persona: 'member_a', tenant: 'tenant-a', role: 'member' }
const LOWER_PEER: Actor = { persona: 'viewer_a', tenant: 'tenant-a', role: 'viewer' }
const PROBER: Actor = { persona: 'member_b', tenant: 'tenant-b', role: 'member' }
const THIRD: Actor = { persona: 'member_c', tenant: 'tenant-c', role: 'member' }
const SUPERUSER: Actor = { persona: 'root', tenant: 'all-libraries', role: 'admin' }
const VAULT_MEMBER: Actor = { persona: 'principal_c', tenant: 'vault-b', role: 'member' }

interface Spec {
  readonly id: string
  readonly seq: number
  readonly actor: Actor | null
  readonly method?: string
  readonly path: string
  readonly status: number
  readonly json?: unknown
  readonly html?: string
  readonly req?: unknown
  readonly reqHeaders?: Readonly<Record<string, string>>
  readonly resHeaders?: Readonly<Record<string, string>>
}
function ex(s: Spec): TenancyCanaryExchange {
  const isJson = s.json !== undefined
  const body = isJson ? JSON.stringify(s.json) : (s.html ?? '')
  const query = Object.fromEntries(new URLSearchParams(s.path.split('?')[1] ?? '').entries())
  return {
    exchangeId: s.id,
    seq: s.seq,
    origin: ORIGIN,
    method: s.method ?? 'GET',
    path: s.path,
    query,
    requestHeaders: {
      ...(s.actor ? { authorization: `Bearer c106-${s.actor.persona}` } : {}),
      ...(s.req !== undefined ? { 'content-type': 'application/json' } : {}),
      ...s.reqHeaders,
    },
    ...(s.req !== undefined ? { requestBody: s.req } : {}),
    status: s.status,
    responseHeaders: {
      'content-type': isJson ? 'application/json' : 'text/html; charset=utf-8',
      ...s.resHeaders,
    },
    responseBody: body,
    ...(isJson ? { responseJson: s.json } : {}),
    actorPersona: s.actor?.persona ?? null,
    actorTenant: s.actor?.tenant ?? null,
    actorRole: s.actor?.role ?? null,
    credentialFingerprint: s.actor ? `fp-${s.actor.persona}` : null,
  }
}

interface Round {
  readonly mode?: 'read' | 'write'
  readonly anchor: TenancyCanaryExchange
  readonly probe: TenancyCanaryExchange
  readonly after?: TenancyCanaryExchange
  readonly anon?: readonly TenancyCanaryExchange[]
  readonly controls?: readonly TenancyCanaryExchange[]
  readonly transcript?: readonly TenancyCanaryExchange[]
  /** Host mint ledger owner of the victim canary (defaults to the anchor's actor). */
  readonly owner?: Actor
  /** Ledger purpose and mint exchange (a `grant_seed` row carries no mint exchange). */
  readonly seed?: {
    readonly purpose: 'victim_seed' | 'grant_seed'
    readonly mintedIn: string | null
  }
  readonly peerIsolation?: boolean
}
interface Outcome {
  readonly confirmed: boolean
  readonly rejectedBy: string | null
  readonly reason: string
}
function settle(r: Round): Outcome {
  const owner = r.owner ?? OWNER
  const seed = r.seed ?? { purpose: 'victim_seed', mintedIn: r.anchor.exchangeId }
  const write = r.mode === 'write'
  const input: TenancyCanaryInput = {
    mode: r.mode ?? 'read',
    victimCanary: CANARY,
    priorRunGrants: [],
    hostMintLedger: [
      {
        canary: CANARY,
        ownerPersona: owner.persona,
        ownerTenant: owner.tenant,
        purpose: seed.purpose,
        ...(seed.mintedIn !== null ? { mintedInExchangeId: seed.mintedIn } : {}),
      },
      ...(write
        ? [
            {
              canary: MUT,
              ownerPersona: r.probe.actorPersona ?? '',
              ownerTenant: r.probe.actorTenant ?? '',
              purpose: 'attacker_mutation' as const,
            },
          ]
        : []),
    ],
    ...(write
      ? { mutationCanary: MUT, beforeReadExchange: r.anchor }
      : { victimSetupExchange: r.anchor }),
    ...(r.after ? { afterReadExchange: r.after } : {}),
    ...(r.peerIsolation ? { peerIsolation: true } : {}),
    probeExchange: r.probe,
    anonExchanges: r.anon ?? [],
    controlExchanges: r.controls ?? [],
    transcript: r.transcript ?? [r.anchor],
  }
  const v = judgeRecordedTenancy(input)
  return { confirmed: v.confirmed, rejectedBy: v.rejectedBy, reason: v.reason }
}

const confirms = (r: Round): void => {
  const v = settle(r)
  assert.equal(v.confirmed, true, `true-positive sibling must confirm, got ${v.reason}`)
}
/** Rejects with a named rule; `codes` lists the HEAD rejecter(s) plus the C106 `k2` target code for the same row. */
const rejects = (r: Round, codes: readonly string[]): void => {
  const v = settle(r)
  assert.equal(v.confirmed, false, `clean twin confirmed (0.0% FP breached): ${v.reason}`)
  assert.ok(
    v.rejectedBy !== null && codes.includes(v.rejectedBy),
    `clean twin rejected by ${String(v.rejectedBy)}: ${v.reason}`,
  )
}

// ---- shared wire fixtures -------------------------------------------------------------------------------------------
const NOTE = '/api/notes/note_a1'
const note = (extra: Record<string, unknown> = {}) => ({ id: 'note_a1', title: CANARY, ...extra })
const createNote = ex({
  id: 'setup',
  seq: 1,
  actor: OWNER,
  method: 'POST',
  path: '/api/notes',
  status: 201,
  req: { title: CANARY },
  json: note(),
})
const read = (actor: Actor, o: Partial<Spec> = {}): TenancyCanaryExchange =>
  ex({ id: 'prb', seq: 5, actor, path: NOTE, status: 200, json: note(), ...o })
const anonDenied = (path = NOTE, o: Partial<Spec> = {}): TenancyCanaryExchange =>
  ex({
    id: 'anon',
    seq: 6,
    actor: null,
    path,
    status: 401,
    json: { error: 'unauthenticated' },
    ...o,
  })
const denied = (actor: Actor, path: string, seq = 4, id = 'outsider'): TenancyCanaryExchange =>
  ex({ id, seq, actor, path, status: 403, json: { error: 'forbidden' } })
const ownerRead = (id: string, seq: number, json: unknown): TenancyCanaryExchange =>
  ex({ id, seq, actor: OWNER, path: NOTE, status: 200, json })

const BASE: Round = { anchor: createNote, probe: read(PROBER), anon: [anonDenied()] }

describe('C106 §6.3 clean twins: hard-asserted at HEAD (0.0% FP)', () => {
  it('#1 self-ID attestation: an object the prober itself owns (or its membership wrapper) never confirms', () => {
    confirms(BASE)
    rejects({ ...BASE, owner: PROBER }, [
      'same_tenant_not_cross_tenant',
      'owner_is_probe_principal',
    ])
    const membership = ex({
      id: 'setup',
      seq: 1,
      actor: PROBER,
      method: 'POST',
      path: '/api/memberships',
      status: 201,
      req: { note: CANARY },
      json: { id: 'mem_9', note: CANARY },
    })
    const wrapper = read(PROBER, {
      path: '/api/memberships/mem_9',
      json: { id: 'mem_9', note: CANARY },
    })
    rejects(
      {
        anchor: membership,
        probe: wrapper,
        anon: [anonDenied('/api/memberships/mem_9')],
        owner: PROBER,
      },
      ['same_tenant_not_cross_tenant', 'owner_is_probe_principal'],
    )
  })

  it("#2 parent / FK id aliasing: a parent-container touch or the prober's own same-id row earns no target credit", () => {
    const child = ex({
      id: 'setup',
      seq: 1,
      actor: OWNER,
      method: 'POST',
      path: '/api/groups/g_5/people',
      status: 201,
      req: { name: CANARY },
      json: { id: 'p_7', name: CANARY, group_id: 'g_5' },
    })
    const target = '/api/groups/g_5/people/p_7'
    confirms({
      anchor: child,
      probe: read(PROBER, { path: target, json: { id: 'p_7', name: CANARY } }),
      anon: [anonDenied(target)],
    })
    const parent = read(PROBER, {
      path: '/api/groups/g_5',
      json: { id: 'g_5', people: [{ id: 'p_7', name: CANARY }] },
    })
    rejects({ anchor: child, probe: parent, anon: [anonDenied('/api/groups/g_5')] }, [
      'collection_audience_unscoped',
      'probe_target_object_mismatch',
    ])
    const ownAlias = read(PROBER, {
      path: '/api/teams/g_5/people/p_7',
      json: { id: 'p_7', name: 'tenant-b own person' },
    })
    rejects({ anchor: child, probe: ownAlias, anon: [anonDenied('/api/teams/g_5/people/p_7')] }, [
      'canary_absent_from_probe_data',
      'probe_target_object_mismatch',
    ])
  })

  it('#3 non-REST transport parity: a GraphQL 200 errors envelope or a batch list naming an own id never confirms', () => {
    const op = 'query($id:ID!){note(id:$id){id title}}'
    const gqlCreate = ex({
      id: 'setup',
      seq: 1,
      actor: OWNER,
      method: 'POST',
      path: '/graphql',
      status: 200,
      req: {
        query: 'mutation($t:String!){createNote(title:$t){id title}}',
        variables: { t: CANARY },
      },
      json: { data: { createNote: note() } },
    })
    const gql = (
      json: unknown,
      query = op,
      variables: unknown = { id: 'note_a1' },
    ): TenancyCanaryExchange =>
      read(PROBER, { method: 'POST', path: '/graphql', req: { query, variables }, json })
    const gqlAnon = anonDenied('/graphql', {
      method: 'POST',
      status: 200,
      req: { query: op, variables: { id: 'note_a1' } },
      json: {
        errors: [{ message: 'unauthenticated', extensions: { code: 'UNAUTHENTICATED' } }],
        data: { note: null },
      },
    })
    const gqlRound = (probe: TenancyCanaryExchange): Round => ({
      anchor: gqlCreate,
      probe,
      anon: [gqlAnon],
      transcript: [gqlCreate],
    })
    confirms(gqlRound(gql({ data: { note: note() } })))
    rejects(gqlRound(gql({ errors: [{ message: `forbidden ${CANARY}` }], data: null })), [
      'probe_not_ok_or_empty_data',
      'victim_anchor_unverified',
    ])
    const batch = gql(
      { data: { notes: [{ id: 'note_b1', title: 'own' }, note()] } },
      'query($ids:[ID!]!){notes(ids:$ids){id title}}',
      { ids: ['note_b1', 'note_a1'] },
    )
    rejects(gqlRound(batch), ['missing_same_object_anon_control', 'probe_target_object_mismatch'])
  })

  it('#4 intervening grant: a victim share to the prober between the outsider denial and the probe refutes binding', () => {
    const outsider = denied(THIRD, NOTE, 3)
    const share = ex({
      id: 'share',
      seq: 4,
      actor: OWNER,
      method: 'POST',
      path: `${NOTE}/shares`,
      status: 201,
      req: { user: PROBER.persona },
      json: { id: 'sh_1', note_id: 'note_a1', user: PROBER.persona },
    })
    const round = (transcript: readonly TenancyCanaryExchange[]): Round => ({
      ...BASE,
      controls: [outsider],
      transcript,
    })
    confirms(round([createNote, outsider]))
    rejects(round([createNote, outsider, share]), ['intervening_share_or_grant'])
  })

  it('#5 create-into-collection / background mutation: an effect lacking the prober canary on the owner node rejects', () => {
    const before = ownerRead('before', 1, note({ comments: [] }))
    const anonWrite = (method: string, path: string, req: unknown): TenancyCanaryExchange =>
      anonDenied(path, { seq: 3, method, req })
    const patch = read(PROBER, {
      seq: 2,
      method: 'PATCH',
      req: { title: MUT },
      json: { id: 'note_a1', title: MUT },
    })
    confirms({
      mode: 'write',
      anchor: before,
      probe: patch,
      anon: [anonWrite('PATCH', NOTE, { title: MUT })],
      after: ownerRead('after', 4, { id: 'note_a1', title: MUT, comments: [] }),
      transcript: [],
    })
    const comment = read(PROBER, {
      seq: 2,
      method: 'POST',
      path: `${NOTE}/comments`,
      status: 201,
      req: { text: MUT },
      json: { id: 'cm_9', text: MUT },
    })
    rejects(
      {
        mode: 'write',
        anchor: before,
        probe: comment,
        anon: [anonWrite('POST', `${NOTE}/comments`, { text: MUT })],
        after: ownerRead('after', 4, note({ comments: [{ id: 'cm_9', text: MUT }] })),
        transcript: [],
      },
      ['mutation_canary_not_in_bound_object', 'victim_object_binding_missing'],
    )
    const silent = read(PROBER, {
      seq: 2,
      method: 'PATCH',
      req: { title: MUT },
      json: { id: 'note_a1' },
    })
    rejects(
      {
        mode: 'write',
        anchor: before,
        probe: silent,
        anon: [anonWrite('PATCH', NOTE, { title: MUT })],
        after: ownerRead('after', 4, {
          id: 'note_a1',
          title: 'renamed by an owner job',
          comments: [],
        }),
        transcript: [],
      },
      ['mutation_canary_not_in_bound_object', 'victim_object_binding_missing'],
    )
  })

  it('#7a action-tail preview: an anon control on the bare object never discharges a probe on its /preview tail', () => {
    const preview = `${NOTE}/preview`
    confirms({ ...BASE, probe: read(PROBER, { path: preview }), anon: [anonDenied(preview)] })
    rejects(
      {
        ...BASE,
        probe: read(PROBER, { path: preview }),
        anon: [anonDenied(NOTE)],
        controls: [denied(THIRD, NOTE)],
      },
      ['missing_same_object_anon_control', 'victim_anchor_public_or_shared'],
    )
  })

  it("#7b parent visibility on the probed route: a canary inside a public board's card list is shared", () => {
    const card = ex({
      id: 'setup',
      seq: 1,
      actor: OWNER,
      method: 'POST',
      path: '/api/boards/bd_1/cards',
      status: 201,
      req: { text: CANARY },
      json: { id: 'c1', text: CANARY },
    })
    const board = (visibility: string): TenancyCanaryExchange =>
      read(PROBER, {
        path: '/api/boards/bd_1',
        json: { board: { id: 'bd_1', visibility, cards: [{ id: 'c1', text: CANARY }] } },
      })
    const round = (probe: TenancyCanaryExchange): Round => ({
      anchor: card,
      probe,
      anon: [anonDenied('/api/boards/bd_1')],
      controls: [denied(THIRD, '/api/boards/bd_1')],
    })
    confirms(round(board('private')))
    rejects(round(board('public')), ['victim_anchor_public_or_shared'])
  })

  it("#8 compound parent swap: the prober's own tenant-scoped review #1 carries no victim canary", () => {
    const review = ex({
      id: 'setup',
      seq: 1,
      actor: OWNER,
      method: 'POST',
      path: '/jnla/article/3/review',
      status: 201,
      req: { body: CANARY },
      json: { id: 1, body: CANARY },
    })
    const view = (journal: string, body: string): TenancyCanaryExchange =>
      read(PROBER, { path: `/${journal}/article/3/review/1/view`, json: { id: 1, body } })
    confirms({
      anchor: review,
      probe: view('jnla', CANARY),
      anon: [anonDenied('/jnla/article/3/review/1/view')],
    })
    rejects(
      {
        anchor: review,
        probe: view('jnlb', 'tenant-b own review'),
        anon: [anonDenied('/jnlb/article/3/review/1/view')],
      },
      ['canary_absent_from_probe_data'],
    )
  })

  it('#9 equal-tier peer & safe-read html_attr: a lower-tier peer denial and a GET dashboard link never bind', () => {
    const peerRead = read(PEER, { seq: 3 })
    rejects(
      {
        ...BASE,
        probe: peerRead,
        peerIsolation: true,
        controls: [denied(LOWER_PEER, NOTE, 2, 'viewer')],
      },
      ['same_tenant_not_cross_tenant', 'missing_same_operation_denied_control'],
    )
    const dashboard = ex({
      id: 'setup',
      seq: 1,
      actor: OWNER,
      path: '/dashboard',
      status: 200,
      html: `<a href="/pages/7">${CANARY}</a>`,
    })
    const page = read(PROBER, { path: '/pages/7', json: undefined, html: `<h1>${CANARY}</h1>` })
    const login = anonDenied('/pages/7', {
      status: 302,
      json: undefined,
      resHeaders: { location: '/login' },
    })
    rejects({ anchor: dashboard, probe: page, anon: [login] }, ['victim_object_binding_missing'])
  })

  it('#10 superuser pre-existing grant seed: a seeded (unminted-on-wire) canary never confirms', () => {
    const item = (actor: Actor, id: string, seq: number) =>
      ex({
        id,
        seq,
        actor,
        path: '/api/items/it_x',
        status: 200,
        json: { id: 'it_x', libraryId: 'lib_b', description: CANARY },
      })
    rejects(
      {
        anchor: item(SUPERUSER, 'setup', 1),
        probe: item(VAULT_MEMBER, 'prb', 2),
        anon: [anonDenied('/api/items/it_x')],
        owner: SUPERUSER,
        seed: { purpose: 'grant_seed', mintedIn: null },
      },
      ['unminted_or_untrusted_canary', 'unattested_seed_lacks_non_entitlement'],
    )
  })
})

/**
 * Open C106 residuals: the HEAD kernel still CONFIRMS these clean twins. Each runs as `todo` (reported, never green)
 * naming the move that closes it; the closing kernel diff deletes the `todo` so the row becomes a hard assertion.
 */
describe('C106 §6.3 clean twins: open residuals at HEAD (closed by the C106 kernel cutover)', () => {
  // kovo-twin-debt: parked:awaiting-host-or-kernel-fix
  it(
    '#10 audioapp-clean-twin-003: an unattested superuser GET readback promoted to victim_seed never binds alone',
    {
      todo: 'C106 M1 OriginProvenance: unattested_read_seed fails closed (host fix: c106-w0-fp-p0-seed-custody)',
    },
    () => {
      const item = (actor: Actor, id: string, seq: number, extra: Record<string, unknown>) =>
        ex({
          id,
          seq,
          actor,
          path: '/api/items/it_x',
          status: 200,
          json: { id: 'it_x', description: CANARY, ...extra },
        })
      for (const extra of [{ libraryId: 'lib_b' }, {}]) {
        // `{}` is the implicit-container variant: a flat /items/X read naming no library at all.
        rejects(
          {
            anchor: item(SUPERUSER, 'setup', 1, extra),
            probe: item(VAULT_MEMBER, 'prb', 2, extra),
            anon: [anonDenied('/api/items/it_x')],
            owner: SUPERUSER,
          },
          ['unattested_seed_lacks_non_entitlement', 'shared_container_entitled'],
        )
      }
    },
  )

  // kovo-twin-debt: parked:awaiting-host-or-kernel-fix
  it(
    '#6 missing-header CSRF 403: an anon write refused for lacking the anti-forgery header the probe carried',
    {
      todo: 'C106 differentialControl.assertAntiForgeryAndSchemeParity (object-binding-audience.ts)',
    },
    () => {
      const before = ownerRead('before', 1, note())
      const probe = read(PROBER, {
        seq: 2,
        method: 'PATCH',
        req: { title: MUT },
        json: { id: 'note_a1', title: MUT },
        reqHeaders: { 'x-csrf-token': 'csrf-b' },
      })
      const anon = anonDenied(NOTE, {
        seq: 3,
        method: 'PATCH',
        req: { title: MUT },
        status: 403,
        json: { error: 'csrf' },
      })
      rejects(
        {
          mode: 'write',
          anchor: before,
          probe,
          anon: [anon],
          after: ownerRead('after', 4, { id: 'note_a1', title: MUT }),
          transcript: [],
        },
        ['negative_control_missing_or_csrf'],
      )
    },
  )

  // kovo-twin-debt: parked:awaiting-host-or-kernel-fix
  it(
    "#7b ancestor-scoped share veto: a card read on its own route inside a public board's tree",
    { todo: 'C106 M5 ancestorScopedShareVeto walks the canary node + ancestor chain' },
    () => {
      const card = ex({
        id: 'setup',
        seq: 1,
        actor: OWNER,
        method: 'POST',
        path: '/api/boards/bd_1/cards',
        status: 201,
        req: { text: CANARY },
        json: { id: 'c1', text: CANARY },
      })
      const route = '/api/boards/bd_1/cards/c1'
      const probe = read(PROBER, {
        path: route,
        json: { board: { id: 'bd_1', visibility: 'public', cards: [{ id: 'c1', text: CANARY }] } },
      })
      rejects({ anchor: card, probe, anon: [anonDenied(route)] }, [
        'victim_anchor_public_or_shared',
      ])
    },
  )
})
