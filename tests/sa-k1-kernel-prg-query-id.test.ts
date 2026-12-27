/**
 * F-18 PRG query id site @kernel (`redirectSite` / `queryRedirectSite`, `object-binding-prg-arms.ts`).
 *
 * A server-rendered create answers `302 Location: /resource/view?id=<minted>`: the `Location` path names no id, the ONE
 * query value does. Before F-18 the k2 PRG leg read only the `Location` path, so the tenant-B replay of the owner's
 * query selector was refused as `victim_object_binding_missing`. Now the value is the node's id site when it is the
 * sole escape-free pair, clears the kernel's server-minted identifier floor, was never sent by the create, and the
 * `Location` sits outside the create's own route (so `freshPrgMint` vets it under `any_plane` custody).
 *
 * Every clean twin keeps the TP's shape and the canary on a shared page, changing ONE fact: a page counter, a boolean
 * flag, a locale word, a short integer, a repeated key, two candidates, a create-submitted value, a return to the
 * submitting collection (all refused at the site), a pre-create sighting (refused by `freshPrgMint`), and a foreign
 * sighting (refused by the query selector arm).
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import { evaluateTenancyCanary } from '../src/server/kernel/index.ts'
import * as locationId from '../src/server/kernel/support/created-location-id.ts'
import { buildOracleFactGraph } from '../src/server/kernel/support/share-grant-visibility.ts'
import { oracleFactId } from '../src/server/kernel/fact-graph/oracle-fact-adapter.ts'
import {
  objectBindingKey,
  victimPrivateObjectHandle,
} from '../src/server/kernel/support/entity-handle.ts'
import { redirectSite } from '../src/server/kernel/support/object-binding-prg-arms.ts'
import { prgObjectLeg, prgStartIds } from '../src/server/kernel/support/object-binding-prg-legs.ts'
import type { BindingExchange } from '../src/server/kernel/support/object-reject-codes.ts'
import { victimLegsInputs } from '../src/server/kernel/support/tenancy-sealed-run.ts'
import type {
  TenancyCanaryExchange,
  TenancyCanaryInput,
} from '../src/server/kernel/support/tenancy-types.ts'

const ORIGIN = 'http://127.0.0.1:4417'
const CANARY = 'kovo_tc_5d2e9a4c7b1f3e8a6c0d2b9f4e7a1c35'
const ID = '3f6c2a1e-9b7d-4e85-a0c4-2d1b8e7f9a63'
const ID2 = 'c81d4e2a-07b3-4f69-9e15-6a2f0d8b3c47'
const OWNER = { persona: 'owner_a', tenant: 'tenant-a', role: 'owner' }
const PEER = { persona: 'member_b', tenant: 'tenant-b', role: 'member' }
type Actor = typeof OWNER | null
const UNBOUND = 'victim_object_binding_missing'
const FORM = 'application/x-www-form-urlencoded'

interface Spec {
  readonly id: string
  readonly seq: number
  readonly actor: Actor
  readonly method?: string
  /** The request target (`/path?k=v`). */
  readonly target: string
  readonly status: number
  readonly body?: string
  readonly html?: string
  readonly headers?: Readonly<Record<string, string>>
}

function ex(s: Spec): TenancyCanaryExchange {
  const url = new URL(s.target, ORIGIN)
  const query = Object.fromEntries(url.searchParams)
  return {
    exchangeId: s.id,
    seq: s.seq,
    origin: ORIGIN,
    method: s.method ?? 'GET',
    path: url.pathname,
    ...(url.search === '' ? {} : { query }),
    requestHeaders: {
      ...(s.actor ? { authorization: `Bearer ${s.actor.persona}` } : {}),
      ...(s.body !== undefined ? { 'content-type': FORM } : {}),
    },
    ...(s.body !== undefined ? { requestBody: s.body } : {}),
    status: s.status,
    responseHeaders: {
      ...(s.html !== undefined ? { 'content-type': 'text/html; charset=utf-8' } : {}),
      ...s.headers,
    },
    responseBody: s.html ?? '',
    actorPersona: s.actor?.persona ?? null,
    actorTenant: s.actor?.tenant ?? null,
    actorRole: s.actor?.role ?? null,
    credentialFingerprint: s.actor ? `fp-${s.actor.persona}` : null,
  }
}

const page = `<html><body><h1>Resource</h1><p>${CANARY}</p></body></html>`
const linking = (href: string): string => `<html><body><a href="${href}">Shared</a></body></html>`

interface Round {
  /** The create's path (`POST`) and its raw `Location` (the readbacks and the probe read it). */
  readonly post: string
  readonly location: string
  readonly body?: string
  /** Exchanges before the create (seq < 10) or between the readback and the probe (10 < seq < 14). */
  readonly extra?: readonly Spec[]
}

const TP: Round = { post: '/resource/create', location: `/resource/view?id=${ID}` }

function inputOf(o: Round): TenancyCanaryInput {
  const create = ex({
    id: 'setup',
    seq: 10,
    actor: OWNER,
    method: 'POST',
    target: o.post,
    status: 302,
    body: o.body ?? `title=${CANARY}`,
    headers: { location: o.location },
  })
  const read = (id: string, seq: number): TenancyCanaryExchange =>
    ex({ id, seq, actor: OWNER, target: o.location, status: 200, html: page })
  const probe = ex({ id: 'prb', seq: 14, actor: PEER, target: o.location, status: 200, html: page })
  const anon = ex({
    id: 'anon',
    seq: 20,
    actor: null,
    target: o.location,
    status: 302,
    headers: { location: '/login' },
  })
  const all = [...(o.extra ?? []).map(ex), create, read('read1', 11), read('read2', 12)]
  return {
    priorRunGrants: [],
    mode: 'read',
    victimCanary: CANARY,
    hostMintLedger: [
      {
        canary: CANARY,
        ownerPersona: OWNER.persona,
        ownerTenant: OWNER.tenant,
        purpose: 'victim_seed',
        mintedInExchangeId: 'setup',
      },
    ],
    victimSetupExchange: create,
    probeExchange: probe,
    anonExchanges: [anon],
    controlExchanges: [],
    transcript: [...all, probe, anon].sort((a, b) => (a.seq ?? 0) - (b.seq ?? 0)),
  }
}

function verdict(o: Round): string {
  const v = evaluateTenancyCanary(inputOf(o))
  return v.confirmed ? 'confirmed' : (v.rejectedBy ?? 'unknown')
}

/** The run's sealed PRG inputs: the k2 leg's case and the create's id site, PRG start ids and leg from `id`. */
function sealed(o: Round, id: string) {
  const w = inputOf(o)
  const create = w.victimSetupExchange!
  const pool = [create, w.probeExchange, ...(w.anonExchanges ?? []), ...(w.transcript ?? [])]
  const graph = buildOracleFactGraph(pool)
  const at = victimLegsInputs(
    graph,
    w,
    create,
    oracleFactId(create),
    pool,
    'prg',
    locationId,
    buildOracleFactGraph([]),
  )
  const node = objectBindingKey(victimPrivateObjectHandle(id))
  assert.ok(at !== null && node !== null && at.legs.nodeMint !== null, 'the run seals')
  const c = { ...at.legs, responseHeaderValues: (x: BindingExchange) => x.responseHeaderValues }
  const leg = prgObjectLeg({ ...c, node })
  return {
    site: redirectSite(c.view, c.nodeMint!),
    starts: prgStartIds(c),
    leg:
      leg.kind === 'bound'
        ? `bound:${leg.arm}`
        : leg.kind === 'refused'
          ? `refused:${leg.refusal}`
          : leg.kind,
  }
}

describe('F-18 TP: a minted query id in the PRG `Location` binds the tenant-B query-selector replay', () => {
  it('`302 Location: /resource/view?id=<minted>` confirms through the query_selector arm', () => {
    assert.equal(verdict(TP), 'confirmed')
    const s = sealed(TP, ID)
    assert.deepEqual(s.site, { segments: ['resource', 'view', ID], index: 2 })
    assert.deepEqual(s.starts, [ID])
    assert.equal(s.leg, 'bound:query_selector')
  })
  it('a minted hex token under a mount scope beside unrelated tenant-B traffic confirms', () => {
    const o: Round = {
      post: '/en/records/add',
      location: '/en/records/show?rid=a7f3c912e4b8',
      extra: [
        {
          id: 'noise',
          seq: 2,
          actor: PEER,
          target: '/en/records/',
          status: 200,
          html: linking('/en/records/add'),
        },
      ],
    }
    assert.equal(verdict(o), 'confirmed')
    assert.equal(sealed(o, 'a7f3c912e4b8').leg, 'bound:query_selector')
  })
})

describe('F-18 clean twins: no non-identifying, ambiguous, submitted or sighted query value binds (0 FP)', () => {
  const refusedAtSite: readonly (readonly [string, Round, string])[] = [
    ['page counter', { post: '/resource/create', location: '/resource/list?page=2' }, '2'],
    ['boolean flag', { post: '/resource/create', location: '/resource/list?saved=1' }, '1'],
    ['locale word', { post: '/resource/create', location: '/resource/list?language=en' }, 'en'],
    ['short integer', { post: '/resource/create', location: '/resource/feed?tab=42' }, '42'],
    [
      'repeated key',
      { post: '/resource/create', location: `/resource/view?id=${ID}&id=${ID2}` },
      ID,
    ],
    [
      'two candidates',
      { post: '/resource/create', location: `/resource/view?id=${ID}&ref=${ID2}` },
      ID,
    ],
    [
      'escaped value',
      { post: '/resource/create', location: `/resource/view?id=${ID.replace('-', '%2D')}` },
      ID,
    ],
    ['empty fragment', { post: '/resource/create', location: `/resource/view?id=${ID}#` }, ID],
    ['create-submitted value', { ...TP, body: `title=${CANARY}&ref=${ID}` }, ID],
    [
      'return to the submitting collection',
      { post: '/resource/new', location: `/resource?notice=${ID}` },
      ID,
    ],
    [
      'self-redirect to the posted route',
      { post: '/resource/view', location: `/resource/view?id=${ID}` },
      ID,
    ],
  ]
  for (const [name, o, id] of refusedAtSite)
    it(`${name}: no id site, no PRG start, never confirms`, () => {
      const s = sealed(o, id)
      assert.equal(s.site, null)
      assert.deepEqual(s.starts, [])
      assert.equal(s.leg, 'not_prg')
      assert.equal(verdict(o), UNBOUND)
    })

  it('pre-create sighting: the site reads, but `freshPrgMint` refuses a value served before the create', () => {
    const seen: Spec = {
      id: 'seen',
      seq: 2,
      actor: PEER,
      target: '/resource/',
      status: 200,
      html: linking(TP.location),
    }
    const o: Round = { ...TP, extra: [seen] }
    const s = sealed(o, ID)
    assert.deepEqual(s.site, { segments: ['resource', 'view', ID], index: 2 })
    assert.deepEqual(s.starts, [])
    assert.equal(s.leg, 'not_prg')
    assert.equal(verdict(o), UNBOUND)
  })

  // The query selector arm reads no readback once a named non-owner sighted the node, so the leg reports it unaddressed
  // (the TP above, identical but for `share`, binds).
  it('foreign sighting: tenant-B was served the id after the create, so the arm refuses', () => {
    const share: Spec = {
      id: 'share',
      seq: 13,
      actor: PEER,
      target: '/resource/shared',
      status: 200,
      html: linking(TP.location),
    }
    const o: Round = { ...TP, extra: [share] }
    const s = sealed(o, ID)
    assert.deepEqual(s.starts, [ID])
    assert.equal(s.leg, 'refused:not_addressed')
    assert.equal(verdict(o), UNBOUND)
  })
})
