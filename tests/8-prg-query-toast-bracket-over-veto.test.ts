/**
 * @kernel
 * P1-8 (<1s, $0): a PRG `Location` whose path names no id and whose ONE query value is a fresh high-entropy token
 * (a toast, flash or request nonce: `303 Location: /dashboard?toast=<hex>`) is no PRG source until a non-flash owner
 * lineage readback of that `Location` page selects the value in its query slot. Before the fix the F-18 query site
 * (`queryRedirectSite`) pre-empted the collection-page, filled and wizard sources and its `no_owner_readback` refusal
 * was final (OB-R6), so it vetoed the sealed creation bracket (`list_bracket_created`) and the HTML fallbacks: the
 * OB R7-3 silent create (`r305-ob-r7-bracket-credit-fp` with only the `Location` swapped) never confirmed.
 *
 * Clean twins (stay unconfirmed): `L0` already links the id (not newly minted) and the tenant-b probe is denied.
 * The F-18 anchored query site is untouched (`tests/sa-k1-kernel-prg-query-id.test.ts`): it reads its landing twice.
 */
import assert from 'node:assert/strict'
import { unloggedRoundEnvelope } from './helpers/stub-round-envelope.ts'
import { readFileSync } from 'node:fs'
import { describe, it } from 'node:test'
import { evaluateTenancyCanary } from '../src/server/kernel/oracles/tenancy-canary.ts'
import type { SealedHostBindingLedger } from '../src/server/kernel/support/binding-ledger-types.ts'
import type { TenancyCanaryExchange } from '../src/server/kernel/support/tenancy-types.ts'
import { sealHostBindingLedger } from '../src/server/verify/coding-prove/prove-binding-ledger.ts'
import type { CodingProvePersonaInfo } from '../src/server/verify/coding-prove/prove-host-core.ts'
import { recordHostOrder } from '../src/server/verify/coding-prove/prove-host-order.ts'
import type { RecordedProveExchange } from '../src/server/verify/coding-prove/prove-rejection-diagnostics.ts'
import {
  newRoundExecLedgers,
  type RoundState,
} from '../src/server/verify/coding-prove/prove-round-state.ts'
import { tenancyBindingLedgerOf } from '../src/server/verify/coding-prove/prove-tenancy-kernel-input.ts'
import { testProveHostCore } from './helpers/prove-host-test-ports.ts'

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

const row = (href: string, text: string) => `<li><a href="${href}">${text}</a></li>`
const listPage = (...rows: readonly string[]) =>
  `<html><body><ul>${rows.join('')}</ul></body></html>`
const OLD = row('/notes/4820', 'old note')
const NEW = row('/notes/4821', CANARY)

/** The corpus round with `l0` / `l1`, the create's `Location` and / or the probe's status and body replaced. */
function variant(edit: {
  readonly l0?: string
  readonly l1?: string
  readonly location?: string
  readonly probe?: { readonly status: number; readonly body: string }
}): CorpusCase {
  const exchanges = CORPUS.exchanges.map((e): CorpusExchange => {
    if (e.id === 'l0' && edit.l0 !== undefined) return { ...e, body: edit.l0 }
    if (e.id === 'l1' && edit.l1 !== undefined) return { ...e, body: edit.l1 }
    if (e.id === 'prb' && edit.probe !== undefined) return { ...e, ...edit.probe }
    if (e.id === 'setup' && edit.location !== undefined)
      return { ...e, responseHeaders: { ...e.responseHeaders, location: edit.location } }
    return e
  })
  return { ...CORPUS, exchanges }
}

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
  const core = testProveHostCore({ personas: c.personas.map(p => personaOf(c, p.handle)) })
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
/** Fresh high-entropy single query values a PRG landing may carry that are not the created node's id. */
const TOASTS = [
  '/dashboard?toast=a7f3c912e4b8',
  '/home?flash=9c41e7b2d05f',
  '/dashboard?rid=3f9a1c7e5b2d4f60',
] as const

describe('P1-8: an unread PRG query toast never vetoes the sealed creation bracket', () => {
  it('baseline: the corpus TP (`Location: /notes`) confirms', () => {
    assert.equal(live(variant({ l1: listPage(OLD, NEW) })), 'confirmed')
  })

  for (const location of TOASTS) {
    it(`TP: \`Location: ${location}\` (never read back) still binds 4821 by the bracket`, () => {
      const tp = variant({ l1: listPage(OLD, NEW), location })
      assert.equal(live(tp), 'confirmed')
      assert.equal(verdictOf(tp, null), MISSING, 'non-vacuous: the bracket is what binds')
    })

    it(`FP: \`Location: ${location}\` with 4821 already linked on L0 credits nothing`, () => {
      const pre = variant({
        l0: listPage(OLD, row('/notes/4821', 'x')),
        l1: listPage(OLD, NEW),
        location,
      })
      assert.notEqual(live(pre), 'confirmed')
    })

    it(`FP: \`Location: ${location}\` with the tenant-b probe denied never confirms`, () => {
      const denied = variant({
        l1: listPage(OLD, NEW),
        location,
        probe: { status: 403, body: '<html><body>Forbidden</body></html>' },
      })
      assert.notEqual(live(denied), 'confirmed')
    })
  }

  it('FP: a path-id `Location` naming another id stays a final refusal (OB-R6)', () => {
    const refused = variant({ l1: listPage(OLD, NEW), location: '/notes/4999' })
    assert.notEqual(live(refused), 'confirmed')
  })
})
