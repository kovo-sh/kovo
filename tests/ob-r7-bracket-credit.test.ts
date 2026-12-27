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
import type { SealedHostBindingLedger } from '../src/server/kernel/support/binding-ledger-types.ts'
import type { TenancyCanaryExchange } from '../src/server/kernel/support/tenancy-types.ts'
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
import { judgeRecordedTenancy } from './helpers/recorded-tenancy-round.ts'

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
  const res = judgeRecordedTenancy({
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
  })
  return res.confirmed ? 'confirmed' : `authz_effect/${res.rejectedBy}`
}
const MISSING = 'tenancy_canary/victim_object_binding_missing'

describe('OB R7-3: the sealed creation bracket credits a silent create (list_bracket_created credit polarity)', () => {

  it('TP is non-vacuous: without the sealed bracket the silent create binds no node', () => {
    assert.equal(verdictOf(TP, null), 'authz_effect/effect_policy_open')
  })
})

const ASSIGNEE_ID = 'r305-ob-r7-bracket-credit-assignee-6acdda181ccf-fp'
/** A list page whose nav also links the owner's own profile and folder, so `users` / `folders` are no new values. */
const navPage = (...rows: readonly string[]) =>
  listPage(`<a href="/users/12">me</a><a href="/folders/3">inbox</a>`, ...rows)
/** The silent create's new row holds the canary and links ONLY `href` (no member link of its own). */
const linksOnly = (href: string) => `<li>${CANARY} <a href="${href}">linked</a></li>`

const COINCIDENT_ID = 'r305-ob-r9-bracket-credit-coincident-collection-fp'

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
