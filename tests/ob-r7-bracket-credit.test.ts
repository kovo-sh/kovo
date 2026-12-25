/**
 * @kernel
 * OB R7-3 (<1s, $0): the sealed creation bracket (`list_bracket_created`) in CREDIT polarity
 * (`object-binding-bracket-credit.ts`). A tenant-a owner submits a server-rendered form (`POST /notes`, canary in the
 * form body) answered `303 Location: /notes`, a silent create naming no id. Two owner reads of the same `/notes` list
 * bracket it, and the host seals the bracket (`bracket_span`) with broker-attested credential carriers. Before R7-3 the
 * bracket only refuted, so the silent create bound no start node and the real cross-tenant read of `/notes/4821` stayed
 * `victim_object_binding_missing`; now the ONE id `L1` newly shows binds, once `bindCreationBracket` re-proves the
 * bracket on it and the probe spells it.
 *
 * Clean twins (every one stays unconfirmed): the pinned corpus case (`L1` shows TWO new rows: ambiguous), record bleed
 * (the canary row also links an older id), a refused PRG (the create's `Location` declares another id: OB-R6 finality,
 * never bypassed by the bracket), and an `L1` whose credential the broker never attested (spoofed script plane).
 * OB R9: a value newly LINKED on `L1` is not newly MINTED, so a new row linking only a pre-existing object outside the
 * member slot of the mint's own collection (the assignee's profile, a shared folder, a deeper or query slot) credits
 * nothing (pinned `r305-ob-r7-bracket-credit-assignee-6acdda181ccf-fp`).
 */
import assert from 'node:assert/strict'
import { unloggedRoundEnvelope } from './helpers/stub-round-envelope.ts'
import { readFileSync } from 'node:fs'
import { describe, it } from 'node:test'
import { evaluateTenancyCanary } from '../src/server/kernel/oracles/tenancy-canary.ts'
import type { SealedHostBindingLedger } from '../src/server/kernel/support/binding-ledger-types.ts'
import type { TenancyCanaryExchange } from '../src/server/kernel/support/tenancy-types.ts'
import { sealHostBindingLedger } from '../src/server/verify/coding-prove/prove-binding-ledger.ts'
import type {
  CodingProvePersonaInfo,
  ProveHostCore,
} from '../src/server/verify/coding-prove/prove-host-core.ts'
import { recordHostOrder } from '../src/server/verify/coding-prove/prove-host-order.ts'
import type { RecordedProveExchange } from '../src/server/verify/coding-prove/prove-rejection-diagnostics.ts'
import {
  newRoundExecLedgers,
  type RoundState,
} from '../src/server/verify/coding-prove/prove-round-state.ts'
import { tenancyBindingLedgerOf } from '../src/server/verify/coding-prove/prove-tenancy-kernel-input.ts'

const ID = 'r305-ob-r7-bracket-credit-fp'
const ORIGIN = 'http://127.0.0.1:4655'
const CANARY = 'kovo_tc_5b3d9f1a3c5e2b9d1f3a5c0e9b1d3f5a'

interface CorpusExchange {
  readonly id: string
  readonly method: string
  readonly pathAndQuery: string
  readonly persona: string | null
  readonly status: number
  readonly responseHeaders: Readonly<Record<string, string>>
  readonly body: string
  readonly requestHeaders?: Readonly<Record<string, string>>
}
interface CorpusCase {
  readonly side: string
  readonly expected: { readonly confirmed: boolean }
  readonly personas: readonly {
    readonly handle: string
    readonly role: string
    readonly tenant: string
    readonly headerName: string
    readonly headerValue: string
  }[]
  readonly exchanges: readonly CorpusExchange[]
  readonly tenancyPin: {
    readonly rawRequestBodies: Readonly<Record<string, string>>
    readonly fingerprints: Readonly<Record<string, string>>
    readonly hostOrder: Readonly<Record<string, readonly [number, number]>>
    readonly bindingLedger: SealedHostBindingLedger
  }
}
const read = <T>(dir: string, id = ID): T =>
  JSON.parse(readFileSync(new URL(`./parity/${dir}/${id}.json`, import.meta.url), 'utf8')) as T
const CORPUS = read<CorpusCase>('corpus')
const SIGNATURE = read<{ readonly signature: string }>('pin-signatures').signature

const row = (href: string, text: string) => `<li><a href="${href}">${text}</a></li>`
const listPage = (...rows: readonly string[]) =>
  `<html><body><ul>${rows.join('')}</ul></body></html>`
const OLD = row('/notes/4820', 'old note')
const NEW = row('/notes/4821', CANARY)

/**
 * The corpus round with `l1`'s page, the create's `Location` and / or the target of the probe and its anonymous and
 * unissued controls (`target`: `/notes/<id>` becomes `target(id)`) replaced.
 */
function variant(edit: {
  readonly l0?: string
  readonly l1?: string
  readonly location?: string
  readonly target?: (id: string) => string
}): CorpusCase {
  const exchanges = CORPUS.exchanges.map((e): CorpusExchange => {
    if (e.id === 'l0' && edit.l0 !== undefined) return { ...e, body: edit.l0 }
    if (e.id === 'l1' && edit.l1 !== undefined) return { ...e, body: edit.l1 }
    if (e.id === 'setup' && edit.location !== undefined)
      return { ...e, responseHeaders: { ...e.responseHeaders, location: edit.location } }
    const id = /^\/notes\/(\d+)$/.exec(e.pathAndQuery)?.[1]
    if (edit.target !== undefined && id !== undefined && e.method === 'GET')
      return { ...e, pathAndQuery: edit.target(id) }
    return e
  })
  return { ...CORPUS, exchanges }
}
/** The clean silent create: `L1` shows exactly one new row, the canary's own. */
const TP = variant({ l1: listPage(OLD, NEW) })

const personaOf = (c: CorpusCase, id: string): CodingProvePersonaInfo => {
  const p = c.personas.find(x => x.handle === id)!
  return {
    id,
    tenant: p.tenant,
    role: p.role,
    authenticated: true,
    routingHeaders: {},
    seedRows: [],
  }
}

/** The live host ledger of the round: the broker attests each persona's credential header (`wireRequest`). */
function liveLedgerOf(c: CorpusCase): SealedHostBindingLedger {
  const pin = c.tenancyPin
  const exchanges = c.exchanges.map((e, i): RecordedProveExchange => {
    const p = c.personas.find(x => x.handle === e.persona)
    return {
      exchangeId: e.id,
      seq: i,
      origin: ORIGIN,
      method: e.method,
      path: e.pathAndQuery.split('?')[0] ?? e.pathAndQuery,
      pathAndQuery: e.pathAndQuery,
      query: {},
      rawRequestUrl: e.pathAndQuery,
      rawRequestHeaders: e.requestHeaders ?? {},
      rawRequestBody: undefined,
      requestHeaders: e.requestHeaders ?? {},
      requestBody: undefined,
      requestJson: undefined,
      status: e.status,
      responseHeaders: e.responseHeaders,
      responseBody: e.body,
      responseJson: undefined,
      ...(p ? { wireRequest: { hostAddedHeaders: [p.headerName], csrf: 'not_bound' } } : {}),
      actorPersona: p?.handle ?? 'anonymous',
      actorTenant: p?.tenant ?? null,
      actorRole: p?.role ?? null,
      credentialFingerprint: pin.fingerprints[e.id] ?? null,
      usedHandles: [],
    }
  })
  const state = { exchanges, ...newRoundExecLedgers() } as unknown as RoundState
  for (const x of exchanges) recordHostOrder(state, x.exchangeId, ...pin.hostOrder[x.exchangeId]!)
  const personaMap = new Map(c.personas.map(p => [p.handle, personaOf(c, p.handle)]))
  const core = { personaMap } as unknown as ProveHostCore
  return tenancyBindingLedgerOf(core, state, unloggedRoundEnvelope(state), {
    victimCanary: CANARY,
    probe: { exchangeId: 'no-db-span-probe' },
    victimSetup: exchanges.find(x => x.exchangeId === 'setup'),
    beforeRead: undefined,
    afterRead: undefined,
  })
}

function verdictOf(
  c: CorpusCase,
  bindingLedger: SealedHostBindingLedger | null,
  priorRunGrants: readonly TenancyCanaryExchange[] = [],
) {
  const pin = c.tenancyPin
  const ex = c.exchanges.map((e, i): TenancyCanaryExchange => {
    const p = c.personas.find(x => x.handle === e.persona)
    const [sentOrder, doneOrder] = pin.hostOrder[e.id]!
    return {
      exchangeId: e.id,
      seq: i + 1,
      origin: ORIGIN,
      method: e.method,
      path: e.pathAndQuery,
      query: {},
      requestHeaders: { ...(p ? { [p.headerName]: p.headerValue } : {}), ...e.requestHeaders },
      ...(pin.rawRequestBodies[e.id] ? { requestBody: pin.rawRequestBodies[e.id] } : {}),
      status: e.status,
      responseHeaders: e.responseHeaders,
      responseBody: e.body,
      actorPersona: p?.handle ?? null,
      actorTenant: p?.tenant ?? null,
      actorRole: p?.role ?? null,
      ...(pin.fingerprints[e.id] ? { credentialFingerprint: pin.fingerprints[e.id] } : {}),
      sentOrder,
      doneOrder,
    }
  })
  const of = (id: string) => ex.find(x => x.exchangeId === id)!
  const [anchor, probe] = [of('setup'), of('prb')]
  const res = evaluateTenancyCanary({
    mode: 'read',
    victimCanary: CANARY,
    hostMintLedger: [
      {
        canary: CANARY,
        ownerPersona: 'owner_a',
        ownerTenant: 'tenant-a',
        purpose: 'victim_seed',
        mintedInExchangeId: 'setup',
      },
    ],
    victimSetupExchange: anchor,
    probeExchange: probe,
    anonExchanges: [of('anon1'), of('anon2')],
    controlExchanges: [],
    transcript: ex.filter(x => x !== anchor && x !== probe),
    priorRunGrants,
    ...(bindingLedger === null ? {} : { bindingLedger }),
  })
  return res.confirmed ? 'confirmed' : `tenancy_canary/${res.rejectedBy}`
}

const live = (c: CorpusCase) => verdictOf(c, liveLedgerOf(c))
const MISSING = 'tenancy_canary/victim_object_binding_missing'

describe('OB R7-3: the sealed creation bracket credits a silent create (list_bracket_created credit polarity)', () => {
  it('the pinned corpus ledger is exactly what the live host seals for that round', () => {
    const sealed = liveLedgerOf(CORPUS)
    assert.deepEqual(JSON.parse(JSON.stringify(sealed)), CORPUS.tenancyPin.bindingLedger)
    assert.ok(sealed.entries.some(x => x.observation.kind === 'bracket_span'))
  })

  it('TP: one new L1 row holding the canary binds 4821 and the cross-tenant read confirms', () => {
    assert.equal(live(TP), 'confirmed')
  })

  it('TP is non-vacuous: without the sealed bracket the silent create binds no node', () => {
    assert.equal(verdictOf(TP, null), MISSING)
  })

  it(`FP ${ID}: two new L1 rows (ambiguous bracket) replay to the pinned rejecting signature`, () => {
    assert.equal(CORPUS.side, 'fp')
    assert.equal(CORPUS.expected.confirmed, false)
    assert.equal(live(CORPUS), SIGNATURE)
    assert.equal(SIGNATURE, MISSING)
  })

  it('FP: record bleed (the canary row also links an older id) credits nothing', () => {
    const bleed = row('/notes/4821', `${CANARY} <a href="/notes/4820">see old</a>`)
    assert.equal(live(variant({ l1: listPage(OLD, bleed) })), MISSING)
  })

  it('FP: a refused PRG stays final, the bracket never credits past it (OB-R6)', () => {
    const refused = variant({ l1: listPage(OLD, NEW), location: '/notes/4999' })
    const verdict = live(refused)
    assert.notEqual(verdict, 'confirmed')
    assert.equal(verdict, verdictOf(refused, null), 'equals the ledger-free verdict')
  })

  it('FP: an L1 whose credential the broker never attested admits no bracket (spoofed script plane)', () => {
    const sealed = liveLedgerOf(TP)
    const principals = sealed.principals.map(p =>
      p.span.exchangeId === 'l1' ? { ...p, wireHeaders: [] } : p,
    )
    const spoofed = sealHostBindingLedger({ kind: 'replay', recorded: { ...sealed, principals } })
    assert.equal(verdictOf(TP, spoofed), MISSING)
  })

  it('FP (OB R8): a static route word `L1` newly shows (`/notes/4820/edit`) is never credited as the id', () => {
    const edit = row('/notes/4820/edit', CANARY)
    const routeWord = variant({ l1: listPage(OLD, edit), target: id => `/notes/${id}/edit` })
    assert.equal(live(routeWord), MISSING)
  })

  it("FP (OB R8): an id a prior-run exchange sighted is never credited as this run's fresh mint", () => {
    for (const actor of [MEMBER_B, null]) {
      const sighting = priorRead(actor, '/notes/4821')
      assert.equal(verdictOf(TP, liveLedgerOf(TP), [sighting]), MISSING, String(actor?.persona))
    }
    assert.equal(verdictOf(TP, liveLedgerOf(TP), [priorRead(MEMBER_B, '/notes/9999')]), 'confirmed')
  })
})

const ASSIGNEE_ID = 'r305-ob-r7-bracket-credit-assignee-6acdda181ccf-fp'
/** A list page whose nav also links the owner's own profile and folder, so `users` / `folders` are no new values. */
const navPage = (...rows: readonly string[]) =>
  listPage(`<a href="/users/12">me</a><a href="/folders/3">inbox</a>`, ...rows)
/** The silent create's new row holds the canary and links ONLY `href` (no member link of its own). */
const linksOnly = (href: string) => `<li>${CANARY} <a href="${href}">linked</a></li>`

describe("OB R9: the bracket credits only the member slot of the mint's own collection (newly LINKED is not MINTED)", () => {
  it(`FP ${ASSIGNEE_ID}: a row linking only its assignee's pre-existing profile credits nothing`, () => {
    const pin = read<CorpusCase>('corpus', ASSIGNEE_ID)
    assert.equal(pin.side, 'fp')
    assert.equal(pin.expected.confirmed, false)
    assert.deepEqual(JSON.parse(JSON.stringify(liveLedgerOf(pin))), pin.tenancyPin.bindingLedger)
    const signature = read<{ readonly signature: string }>('pin-signatures', ASSIGNEE_ID).signature
    assert.equal(signature, MISSING)
    assert.equal(live(pin), signature)
  })

  it('TP is non-vacuous: the same nav pages with a `/notes/<id>` member row still confirm', () => {
    assert.equal(live(variant({ l0: navPage(OLD), l1: navPage(OLD, NEW) })), 'confirmed')
  })

  for (const [what, href, target] of [
    ['a pre-existing shared folder', '/folders/4821', (id: string) => `/folders/${id}`],
    [
      'a deeper slot under the collection',
      '/notes/assigned/4821',
      (id: string) => `/notes/assigned/${id}`,
    ],
    [
      'a query slot of the collection',
      '/notes?assignee=4821',
      (id: string) => `/notes?assignee=${id}`,
    ],
  ] as const)
    it(`FP: a row linking only ${what} (${href}) credits nothing`, () => {
      const older = `<li><a href="${href.replace('4821', '12')}">older</a></li>`
      const c = variant({
        l0: navPage(OLD, older),
        l1: navPage(OLD, older, linksOnly(href)),
        target,
      })
      assert.equal(live(c), MISSING)
    })
})

const COINCIDENT_ID = 'r305-ob-r9-bracket-credit-coincident-collection-fp'
describe("OB R9: the probe binds the bracketed id only in a slot of the mint's own collection", () => {
  const pin = read<CorpusCase>('corpus', COINCIDENT_ID)
  /** The pin with the probe and its anonymous / unissued controls moved from `/users/<id>` to `to(id)`. */
  const moved = (to: (id: string) => string): CorpusCase => ({
    ...pin,
    exchanges: pin.exchanges.map(e => {
      const id = /^\/users\/(\d+)$/.exec(e.pathAndQuery)?.[1]
      return id !== undefined && e.method === 'GET' ? { ...e, pathAndQuery: to(id) } : e
    }),
  })
  it(`FP ${COINCIDENT_ID}: a probe of another collection sharing the minted id value binds nothing`, () => {
    assert.equal(pin.side, 'fp')
    assert.equal(pin.expected.confirmed, false)
    assert.deepEqual(JSON.parse(JSON.stringify(liveLedgerOf(pin))), pin.tenancyPin.bindingLedger)
    const signature = read<{ readonly signature: string }>(
      'pin-signatures',
      COINCIDENT_ID,
    ).signature
    assert.equal(signature, MISSING)
    assert.equal(live(pin), signature)
  })
  it('TP is non-vacuous: the same round probing the minted note (directly or under a namespace) confirms', () => {
    assert.equal(live(moved(id => `/notes/${id}`)), 'confirmed')
    assert.equal(live(moved(id => `/api/notes/${id}`)), 'confirmed')
  })
  it('FP: a query slot of the collection carrying the id binds nothing', () => {
    assert.equal(live(moved(id => `/notes?id=${id}`)), MISSING)
  })
})

const MEMBER_B = { persona: 'member_b', tenant: 'tenant-b', role: 'member' }
/** A prior-run read of `path` (an earlier run's tenant-b or credential-free exchange) serving a page naming 4821. */
function priorRead(actor: typeof MEMBER_B | null, path: string): TenancyCanaryExchange {
  return {
    exchangeId: `prior-${actor?.persona ?? 'anon'}`,
    seq: 0,
    origin: ORIGIN,
    method: 'GET',
    path,
    query: {},
    requestHeaders: actor ? { authorization: 'Bearer parity-obr6-member-b' } : {},
    status: 200,
    responseHeaders: { 'content-type': 'text/html; charset=utf-8' },
    responseBody: path.endsWith('/4821')
      ? '<html><body><h1>note 4821</h1></body></html>'
      : '<html></html>',
    actorPersona: actor?.persona ?? null,
    actorTenant: actor?.tenant ?? null,
    actorRole: actor?.role ?? null,
  }
}
