/**
 * @kernel
 * SEVEN-LINK-RECALL-KERNEL Slice 1: five zero-FP recall unlocks, each a confirming TP beside its rejecting clean twins.
 * Every rejecting input is a pin of a `tests/parity/corpus/r305-seven-link-s1-*-fp.json` case (`sevenLinkPins`):
 *   - K1 (`tenancy-secondary-fk-readback.ts` `smallIntFkResponseShown`): a small-int FK id leaks on its whole-token
 *     response plane (`{"team_id":3}`, a decoded `"3"`), never as a raw substring (`1420` never shows `42`); a
 *     cut body always may show it.
 *   - K2 (`object-binding-bracket.ts` `bracketFreshId`): one fresh member id plus its per-row action links that every
 *     older row already carried (`/items/<id>/edit`); never two fresh rows, an unrelated path, or a capability tail.
 *   - K4 (`read-disclosure-effect.ts` `writeLanded`): a conforming empty `204` lands a plant; never a `202`, a `204`
 *     carrying bytes, or a `204` the readback never witnesses persisting (and a public readback stays a reject).
 *   - K8 (`small-domain-diff.ts` `strippedEntityParent`): a JSON body leaving out the key-only entity parent (`data`)
 *     binds the field at its exact relative path only.
 *   - K10 (`missing-authentication-unauth-tokens.ts` `unissuedCapabilityGap`): a pre-id path prefix the owner's landed
 *     write carried before any response served it, and an outsider's `2xx` carried, is route vocabulary; a share prefix,
 *     a prefix served before the owner wrote under it, a post-id read key or a query token is never exempt.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { describe, test } from 'node:test'
import {
  evaluateReadDisclosureEffect,
  type HostSecretMint,
  type ReadDisclosureEffect,
  type ReadDisclosureEffectResult,
} from '../src/server/kernel/causal/effects/read-disclosure-effect.ts'
import type { CodecPath } from '../src/server/kernel/causal/entity-binding.ts'
import {
  evaluateSmallDomainTransition,
  type SmallDomainTransitionWitness,
} from '../src/server/kernel/causal/transition-value.ts'
import { sealLiveEvidenceView } from '../src/server/kernel/evidence-view/seal.ts'
import { oracleFactId } from '../src/server/kernel/fact-graph/oracle-fact-adapter.ts'
import { buildEvidenceFactGraph } from '../src/server/kernel/fact-graph/builder.ts'
import type { FactExchange, RawFactExchangeInput } from '../src/server/kernel/fact-graph/types.ts'
import { evaluateTenancyCanary } from '../src/server/kernel/index.ts'
import { unissuedCapabilityGap } from '../src/server/kernel/oracles/missing-authentication-unauth-tokens.ts'
import { smallIntFkResponseShown } from '../src/server/kernel/oracles/tenancy-secondary-fk-readback.ts'
import { buildOracleFactGraph } from '../src/server/kernel/support/share-grant-visibility.ts'
import {
  objectBindingKey,
  victimPrivateObjectHandle,
} from '../src/server/kernel/support/entity-handle.ts'
import { hostTenantHandle } from '../src/server/kernel/support/entity-handle.ts'
import { foldRequestHeaders } from '../src/server/kernel/support/object-address-planes.ts'
import { bracketFreshId } from '../src/server/kernel/support/object-binding-bracket.ts'
import { sealedResponseHeaderValues } from '../src/server/kernel/support/object-reject-codes.ts'
import type { BindingExchange } from '../src/server/kernel/support/object-reject-codes.ts'
import type {
  TenancyCanaryExchange,
  TenancyCanaryInput,
} from '../src/server/kernel/support/tenancy-types.ts'
import { projectFactEvidence } from '../src/server/kernel/support/typed-outcome.ts'
import type { AttestedExchangeRef } from '../src/shared/brands.ts'
import { withOwnFkWitness } from './helpers/secondary-fk-own-witness.ts'

interface Pinned<P> {
  readonly id: string
  readonly side: string
  readonly expected: { readonly confirmed: boolean }
  readonly sevenLinkPins: readonly P[]
}
const corpus = <P>(item: string): Pinned<P> => {
  const c = JSON.parse(
    readFileSync(
      new URL(`./parity/corpus/r305-seven-link-s1-${item}-fp.json`, import.meta.url),
      'utf8',
    ),
  ) as Pinned<P>
  assert.equal(c.id, `r305-seven-link-s1-${item}-fp`)
  assert.equal(c.side, 'fp')
  assert.equal(c.expected.confirmed, false)
  assert.ok(c.sevenLinkPins.length > 0, `${c.id}: no pins`)
  return c
}

// ------------------------------------------------------------------------------------------------ K1 small-int FK
/** The confirming 1-change TP twin of an existing small-int FK pin (its anon control is the plane K1 reads). */
const SFK = JSON.parse(
  readFileSync(
    new URL('./parity/corpus/r305-sfk-small-int-401-dead-session-fp.json', import.meta.url),
    'utf8',
  ),
) as {
  readonly personas: readonly {
    handle: string
    role: string
    tenant: string
    headerValue: string
  }[]
  readonly exchanges: readonly {
    id: string
    method: string
    pathAndQuery: string
    persona: string | null
    requestJson?: unknown
    status: number
    body: string
  }[]
  readonly mintedIntReplay: {
    readonly victimCanary: string
    readonly mutationCanary: string
    readonly secondaryFkField: string
    readonly anchor: string
    readonly attackerBaseline: string
    readonly before: string
    readonly after: string
    readonly probe: string
    readonly anon: readonly string[]
  }
}
const SFK_ORIGIN = 'http://127.0.0.1:4411'

interface AnonControl {
  readonly status: number
  readonly body: string
  readonly truncated?: boolean
}
interface K1Pin {
  readonly id: string
  readonly anon: AnonControl
  readonly expected: { readonly confirmed: false; readonly rejectedBy: string }
}

/** The TP twin (the prober's own read moved after its denial) with the anonymous control replaced by `anon`. */
function sfkInput(anon: AnonControl | null): TenancyCanaryInput {
  const spec = SFK.mintedIntReplay
  const xs = SFK.exchanges.filter(e => e.id !== 'attacker_own_team_read')
  const moved = SFK.exchanges.find(e => e.id === 'attacker_own_team_read')!
  const at = xs.findIndex(e => e.id === 'attacker_team_denied')
  const ordered = [...xs.slice(0, at + 1), moved, ...xs.slice(at + 1)]
  const all = ordered.map((e, i): TenancyCanaryExchange => {
    const p = SFK.personas.find(x => x.handle === e.persona)
    const isAnon = anon !== null && spec.anon.includes(e.id)
    const body = isAnon ? anon.body : e.body
    return {
      exchangeId: e.id,
      seq: i + 1,
      origin: SFK_ORIGIN,
      method: e.method,
      path: e.pathAndQuery,
      query: {},
      requestHeaders: {
        ...(p ? { authorization: p.headerValue } : {}),
        ...(e.requestJson !== undefined ? { 'content-type': 'application/json' } : {}),
      },
      ...(e.requestJson !== undefined ? { requestBody: e.requestJson } : {}),
      status: isAnon ? anon.status : e.status,
      responseHeaders: {
        'content-type': 'application/json',
        ...(isAnon && anon.truncated === true ? { 'x-kovo-truncated': '1' } : {}),
      },
      responseBody: body,
      responseJson: JSON.parse(body) as unknown,
      actorPersona: p?.handle ?? null,
      actorTenant: p?.tenant ?? null,
      actorRole: p?.role ?? null,
    }
  })
  const get = (id: string): TenancyCanaryExchange => all.find(y => y.exchangeId === id)!
  const anchor = get(spec.anchor),
    probe = get(spec.probe)
  const victim = SFK.personas.find(p => p.handle === anchor.actorPersona)!
  const roles = new Set([spec.anchor, spec.attackerBaseline, spec.before, spec.after, spec.probe])
  return withOwnFkWitness({
    mode: 'secondary_fk_write',
    victimCanary: spec.victimCanary,
    mutationCanary: spec.mutationCanary,
    secondaryFkField: spec.secondaryFkField,
    hostMintLedger: [
      {
        canary: spec.victimCanary,
        ownerPersona: victim.handle,
        ownerTenant: victim.tenant,
        purpose: 'victim_baseline_id',
        mintedInExchangeId: anchor.exchangeId,
      },
      {
        canary: spec.mutationCanary,
        ownerPersona: probe.actorPersona!,
        ownerTenant: probe.actorTenant!,
        purpose: 'attacker_mutation',
      },
    ],
    victimSetupExchange: anchor,
    attackerBaselineExchange: get(spec.attackerBaseline),
    beforeReadExchange: get(spec.before),
    probeExchange: probe,
    afterReadExchange: get(spec.after),
    anonExchanges: all.filter(x => spec.anon.includes(x.exchangeId)),
    controlExchanges: [],
    transcript: all.filter(x => !roles.has(x.exchangeId)),
    priorRunGrants: [],
  })
}

type Raw = Omit<RawFactExchangeInput, 'exchangeId' | 'seq'>
const ORIGIN = 'https://app.example.test'
const JSON_HDR = { 'content-type': 'application/json' }

/** Seals `raws` in host order and returns the projection's view and its facts. */
function seal(raws: readonly Raw[]) {
  const exchanges = raws.map((r, i) => ({
    origin: ORIGIN,
    ...r,
    exchangeId: `ex-${i + 1}`,
    seq: i + 1,
  }))
  const facts: readonly FactExchange[] = buildEvidenceFactGraph({ exchanges }).exchanges
  const p = projectFactEvidence(facts, sealLiveEvidenceView)
  assert.ok(p)
  return { p, facts }
}
const shown = (body: string, id: string, headers: Record<string, string> = JSON_HDR): boolean => {
  const { p, facts } = seal([
    {
      method: 'GET',
      pathAndQuery: '/api/tasks',
      requestHeaders: { accept: 'application/json' },
      status: 403,
      responseHeaders: headers,
      responseBody: body,
    },
  ])
  return smallIntFkResponseShown(p.view, facts[0]!, id)
}

describe('K1: small-int FK whole-token response plane (@kernel)', () => {
  const k1 = corpus<K1Pin>('k1-small-int-fk')

  test('the reader shows the id as a whole JSON numeral and as a decoded JSON string leaf', () => {
    assert.equal(shown('{"team_id":3}', '3'), true)
    assert.equal(shown('{"team":"\\u0033"}', '3'), true)
    assert.equal(shown('{"\\u0033":true}', '3'), true)
    assert.equal(shown('{"team":{"id":3}}', '3'), true)
  })

  test('the reader never reads a status code, a colour or a year as the id (the substring scan did)', () => {
    assert.equal(shown('{"statusCode":403,"message":"Forbidden"}', '3'), false)
    assert.equal(shown('{"color":"#333","year":2023,"ratio":0.3}', '3'), false)
    assert.equal(shown('{"error":"authentication_required","code":1420}', '42'), false)
  })

  test('the reader fails closed on a cut body', () => {
    assert.equal(
      shown('{"error":"forbidden"}', '3', { ...JSON_HDR, 'x-kovo-truncated': '1' }),
      true,
    )
  })

  test('TP: the twin confirms with the stock anon refusal and with one whose code merely holds the digits', () => {
    assert.equal(evaluateTenancyCanary(sfkInput(null)).confirmed, true)
    const digits = sfkInput({
      status: 401,
      body: '{"error":"authentication_required","code":1420}',
    })
    const v = evaluateTenancyCanary(digits)
    assert.equal(v.confirmed, true, `${v.rejectedBy ?? ''} ${v.reason}`)
  })

  for (const pin of k1.sevenLinkPins)
    test(`FP ${pin.id}`, () => {
      const v = evaluateTenancyCanary(sfkInput(pin.anon))
      assert.equal(v.confirmed, pin.expected.confirmed, v.reason)
      assert.equal(v.rejectedBy, pin.expected.rejectedBy, v.reason)
    })
})

// -------------------------------------------------------------------------------------------- K2 creation bracket
const B_ORIGIN = 'http://127.0.0.1:4655'
const B_CANARY = 'kovo_k2_bracket_7d41c9'
/** One list row: its member id, its text, and the extra links the row carries. */
type Row = readonly [id: string, text: string, links: readonly string[]]
const page = (rows: readonly Row[]): string =>
  `<html><body><ul>${rows
    .map(
      ([id, t, links]) =>
        `<li><a href="/items/${id}">${t}</a>${links.map(h => `<a href="${h}">go</a>`).join('')}</li>`,
    )
    .join('')}</ul></body></html>`

interface K2Pin {
  readonly id: string
  readonly l0: readonly Row[]
  readonly l1: readonly Row[]
  readonly expected: { readonly confirmed: false; readonly freshId: null }
}

/** `bracketFreshId` over a sealed `L0` / mint / `L1` of one owner (the mint types the canary on the collection). */
function freshId(l0: readonly Row[], l1: readonly Row[]): string | null {
  const arms = [
    { id: 'l0', method: 'GET', target: '/items', response: page(l0) },
    { id: 'mint', method: 'POST', target: `/items?title=${B_CANARY}`, response: undefined },
    { id: 'l1', method: 'GET', target: '/items', response: page(l1) },
  ]
  const headers = { authorization: 'Bearer alice-credential' }
  const view = sealLiveEvidenceView(
    arms.map((a, i) => ({
      exchangeId: a.id,
      epoch: { id: 'epoch-k2' },
      seq: i + 1,
      sent: 100 * i + 1,
      done: 100 * i + 9,
      target: a.target,
      status: a.response === undefined ? 201 : 200,
      responseBody:
        a.response === undefined
          ? { kind: 'absent' as const }
          : {
              kind: 'raw_wire' as const,
              text: a.response,
              wireBytes: Buffer.byteLength(a.response),
              declaredBytes: null,
              captureTruncated: false,
            },
      request: {
        origin: B_ORIGIN,
        method: a.method,
        headers,
        attestedAuthHeaders: ['authorization'],
        body: null,
      },
      wire: {
        requestHeaders: Object.entries(headers),
        responseHeaders: [['content-type', 'text/html'] as const],
      },
    })),
  )
  const row = (id: string): BindingExchange => {
    const ref = view.ref(id)
    assert.ok(!('kind' in ref), `${id} sealed`)
    const a = arms.find(x => x.id === id)!
    return {
      ref: ref as AttestedExchangeRef,
      principal: 'alice',
      credentialFingerprint: 'alice',
      tenant: hostTenantHandle('tenant-a'),
      roleTier: { kind: 'host_attested', tier: 'member' },
      origin: B_ORIGIN,
      generation: 'current',
      responseHeaderValues: sealedResponseHeaderValues(view, ref as AttestedExchangeRef, [
        'content-type',
      ]),
      request: {
        method: a.method,
        target: a.target,
        headers: foldRequestHeaders(headers),
        attestedAuthHeaders: ['authorization'],
        body: null,
      },
    }
  }
  return bracketFreshId(view, row('l0'), row('mint'), row('l1'))
}

describe('K2: path-only fresh member sub-links on the creation bracket (@kernel)', () => {
  const k2 = corpus<K2Pin>('k2-bracket-sub-link')
  const OLD: Row = ['itm1a7', 'old row', ['/items/itm1a7/edit', '/items/itm1a7/comments/new']]
  const NEW: Row = ['itm3x9', B_CANARY, ['/items/itm3x9/edit', '/items/itm3x9/comments/new']]

  test('TP: a new row carrying the per-row action links every older row carried binds its one id', () => {
    assert.equal(freshId([OLD], [OLD, NEW]), objectBindingKey(victimPrivateObjectHandle('itm3x9')))
  })

  test('TP: a bare new row (no sub-links) still binds exactly as before K2', () => {
    assert.equal(
      freshId(
        [['itm1a7', 'old row', []]],
        [
          ['itm1a7', 'old row', []],
          ['itm3x9', B_CANARY, []],
        ],
      ),
      'itm3x9',
    )
  })

  for (const pin of k2.sevenLinkPins)
    test(`FP ${pin.id}`, () => assert.equal(freshId(pin.l0, pin.l1), pin.expected.freshId))
})

// --------------------------------------------------------------------------------------------- K4 empty 204 plant
const HEX = '0123456789abcdef'
const SECRET = '9f3c1a7e5b0d42c8e6a1f07b3d9c5e24'
const MINT: HostSecretMint = { mintId: 's-1', alphabet: HEX, length: SECRET.length, value: SECRET }
const NOTE = '/api/notes/n-1'
const PREVIEW = '/api/notes/n-1/preview'
const SECRET_FIELD: CodecPath = [{ kind: 'key', key: 'memo' }]
const who = (w: string | null): Record<string, string> => ({
  accept: 'application/json',
  origin: ORIGIN,
  ...(w === null ? {} : { cookie: `sid=${w}` }),
})
const readOf = (w: string | null, status: number, body: unknown): Raw => ({
  method: 'GET',
  pathAndQuery: PREVIEW,
  requestHeaders: who(w),
  status,
  responseHeaders: JSON_HDR,
  responseBody: JSON.stringify(body),
})

interface K4Pin {
  readonly id: string
  readonly plant: { readonly status: number; readonly body: string }
  readonly exposureShowsSecret: boolean
  readonly anonShowsSecret: boolean
  readonly expected: { readonly confirmed: false; readonly reason: string }
}

/** Viewer baseline, the owner's PATCH plant answered `status` / `body`, the viewer's readback, an anonymous read. */
function plantCase(pin: Omit<K4Pin, 'id' | 'expected'>): ReadDisclosureEffectResult {
  const memo = (show: boolean) => (show ? { id: 'n-1', memo: SECRET } : { id: 'n-1', title: 't' })
  const { p } = seal([
    readOf('viewer', 200, { id: 'n-1', title: 't' }),
    {
      method: 'PATCH',
      pathAndQuery: NOTE,
      requestHeaders: { ...who('owner'), 'content-type': 'application/json' },
      requestBody: JSON.stringify({ memo: SECRET }),
      status: pin.plant.status,
      responseHeaders: pin.plant.body === '' ? {} : JSON_HDR,
      responseBody: pin.plant.body,
    },
    readOf('viewer', 200, memo(pin.exposureShowsSecret)),
    pin.anonShowsSecret ? readOf(null, 200, memo(true)) : readOf(null, 401, { error: 'login' }),
  ])
  const arms = p.facts.map(f => p.arm(f)!)
  const effect: ReadDisclosureEffect = {
    kind: 'secret_mint',
    mint: MINT,
    plant: arms[1]!,
    viewerBaseline: { kind: 'observed', arm: arms[0]! },
    exposure: arms[2]!,
    fieldPath: SECRET_FIELD,
    anonControl: arms[3]!,
    otherWrites: [],
  }
  return evaluateReadDisclosureEffect(p, arms[2]!, effect)
}
const why = (r: ReadDisclosureEffectResult): string =>
  r.ok ? 'confirmed' : 'code' in r.unsat ? r.unsat.code : r.unsat.reason

describe('K4: a conforming empty 204 lands a secret_mint plant (@kernel)', () => {
  const k4 = corpus<K4Pin>('k4-no-content-plant')

  test('TP: an empty 204 plant whose readback serves the secret to another principal confirms', () => {
    const r = plantCase({
      plant: { status: 204, body: '' },
      exposureShowsSecret: true,
      anonShowsSecret: false,
    })
    assert.deepEqual(r, { ok: true, mode: 'secret_mint', entropyBits: 128, disclosures: 1 })
  })

  for (const pin of k4.sevenLinkPins)
    test(`FP ${pin.id}`, () => assert.equal(why(plantCase(pin)), pin.expected.reason))
})

// ------------------------------------------------------------------------------------- K8 JSON entity parent strip
type Item = Record<string, unknown>
const ENTITY = {
  id: 'it-1',
  title: 'quarterly',
  archived: false,
  parent: { id: 'p-1', archived: false },
}

interface K8Scenario {
  readonly fieldPath: readonly string[]
  readonly before: Item
  readonly after: Item
  readonly intentText: string
  readonly intentPath: readonly string[]
  readonly persisted?: boolean
}
interface K8Pin {
  readonly id: string
  readonly scenario: K8Scenario
  readonly expected: { readonly confirmed: false; readonly outcome: string }
}

const keys = (path: readonly string[]): CodecPath => path.map(key => ({ kind: 'key', key }))
const servedData = (item: Item) =>
  ({
    kind: 'served',
    url: '/api/items/it-1',
    document: { kind: 'json', root: { data: { ...ENTITY, ...item } } },
  }) as const

function transition(s: K8Scenario): string {
  const w: SmallDomainTransitionWitness = {
    createResponse: { kind: 'json', root: { data: ENTITY } },
    entityPath: keys(['data', 'id']),
    target: { kind: 'field', fieldPath: keys(s.fieldPath), domain: { kind: 'boolean' } },
    ownerBefore: servedData(s.before),
    stability: { kind: 'single_read' },
    ownerAfter: servedData(s.after),
    postReads: s.persisted === true ? [servedData(s.after)] : [],
    intent: {
      kind: 'body_text',
      codec: { kind: 'json' },
      text: s.intentText,
      path: keys(s.intentPath),
    },
    submission: {
      origin: ORIGIN,
      method: 'PATCH',
      pathAndQuery: '/api/items/it-1',
      actorIds: ['usr-actor'],
    },
  }
  const r = evaluateSmallDomainTransition(w)
  return r.ok ? 'confirmed' : r.reject
}

describe('K8: a JSON body leaving out the key-only entity parent binds at its relative path (@kernel)', () => {
  const k8 = corpus<K8Pin>('k8-entity-parent')

  test('TP: {"archived":true} flips data.archived', () => {
    const r = transition({
      fieldPath: ['data', 'archived'],
      before: {},
      after: { archived: true },
      intentText: '{"archived":true}',
      intentPath: ['archived'],
    })
    assert.equal(r, 'confirmed')
  })

  test('TP: a key-aligned multi-field body re-rooted under data binds every changed position', () => {
    const r = transition({
      fieldPath: ['data', 'archived'],
      before: { archived_by: null },
      after: { archived: true, archived_by: 'usr-9' },
      intentText: '{"archived":true,"archived_by":"usr-9"}',
      intentPath: ['archived'],
      persisted: true,
    })
    assert.equal(r, 'confirmed')
  })

  for (const pin of k8.sevenLinkPins)
    test(`FP ${pin.id}`, () => assert.equal(transition(pin.scenario), pin.expected.outcome))
})

// ------------------------------------------------------------------------------- K10 pre-id shared route prefix
interface Hop {
  readonly id: string
  readonly who: 'owner' | 'outsider' | 'anon'
  readonly method: string
  readonly path: string
  readonly status: number
  readonly body: unknown
  readonly origin?: string
}
interface K10Pin {
  readonly id: string
  readonly probe: string
  readonly others: readonly Hop[]
  readonly expected: { readonly confirmed: false; readonly gap: true }
}

const T_ORIGIN = 'http://127.0.0.1:4720'
const TENANTS = { owner: 'tenant-a', outsider: 'tenant-b', anon: null } as const
const exOf = (h: Hop, seq: number): TenancyCanaryExchange => ({
  exchangeId: h.id,
  seq,
  origin: h.origin ?? T_ORIGIN,
  method: h.method,
  path: h.path,
  query: {},
  requestHeaders: h.who === 'anon' ? {} : { authorization: `Bearer ${h.who}-credential` },
  status: h.status,
  responseHeaders: { 'content-type': 'application/json' },
  responseBody: JSON.stringify(h.body),
  responseJson: h.body,
  actorPersona: h.who === 'anon' ? null : h.who,
  actorTenant: TENANTS[h.who],
  actorRole: h.who === 'anon' ? null : 'member',
})
const SLUG = 'wsp7f3k9q2m'
const ME: Hop = {
  id: 'me',
  who: 'owner',
  method: 'GET',
  path: '/api/me',
  status: 200,
  body: { workspace: SLUG },
}
const SETUP: Hop = {
  id: 'setup',
  who: 'owner',
  method: 'POST',
  path: `/api/w/${SLUG}/documents`,
  status: 201,
  body: { id: '42', title: 'kovo canary doc' },
}
/**
 * The owner's own landed write under the workspace prefix, then its profile read serving the slug (so the slug is
 * "served", but only after the owner already wrote under it: client-held route vocabulary, never an issued key).
 */
const OWNER_SETUP: readonly Hop[] = [SETUP, ME]
const OUTSIDER_2XX: Hop = {
  id: 'out-list',
  who: 'outsider',
  method: 'GET',
  path: `/api/w/${SLUG}/documents`,
  status: 200,
  body: { documents: [] },
}
const OUTSIDER_403: Hop = {
  id: 'out-403',
  who: 'outsider',
  method: 'GET',
  path: `/api/w/${SLUG}/documents/42`,
  status: 403,
  body: { error: 'forbidden' },
}

function gap(probe: string, others: readonly Hop[]): boolean {
  const probeEx = exOf(
    { id: 'prb', who: 'anon', method: 'GET', path: probe, status: 200, body: {} },
    99,
  )
  const probeFact = buildOracleFactGraph([probeEx]).exchangesById.get(oracleFactId(probeEx))
  assert.ok(probeFact)
  return unissuedCapabilityGap(probeFact, { text: '' }, others.map(exOf), '42', 'tenant-a')
}

describe('K10: a pre-id path prefix the owner wrote under and an outsider was served on is route vocabulary (@kernel)', () => {
  const k10 = corpus<K10Pin>('k10-shared-prefix')

  test('TP: the issued workspace slug before the id is exempt once both witnesses carry it', () => {
    assert.equal(
      gap(`/api/w/${SLUG}/documents/42`, [...OWNER_SETUP, OUTSIDER_2XX, OUTSIDER_403]),
      false,
    )
  })

  test('clean twin: without the outsider 2xx the served slug stays an issued capability', () => {
    assert.equal(gap(`/api/w/${SLUG}/documents/42`, [...OWNER_SETUP, OUTSIDER_403]), true)
  })

  test('clean twin: a slug served before the owner first wrote under it stays an issued capability', () => {
    assert.equal(gap(`/api/w/${SLUG}/documents/42`, [ME, SETUP, OUTSIDER_2XX, OUTSIDER_403]), true)
  })

  for (const pin of k10.sevenLinkPins)
    test(`FP ${pin.id}`, () => assert.equal(gap(pin.probe, pin.others), pin.expected.gap))
})
