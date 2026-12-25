/**
 * @kernel
 * OB R5 / R6 (<1s, $0): the kernel's consumption of the sealed ledger's `principals` custody, the live `prober_scope`
 * (Primitive 3) producer, and the end-to-end Primitive 2 chain (`bracket_span` -> `list_bracket_created`).
 *
 * A ledger observation names its owner in host custody space, so it crosses into the kernel only through the sealed
 * custody of every exchange it cites (owner, kernel row, credential fingerprint). A probe ancestor slot spelling the
 * prober's own tenant is a `prober_scope` claim; the victim's tenant never is.
 *
 * OB R6 (pmr-26d5f52a1e25 closed end to end): the host seals an owner create's list creation bracket with each cited
 * exchange's broker-attested credential carriers (`wireHeaders` from the broker's `wireRequest`, never the script's
 * `rawRequestHeaders`); the kernel admits the bracket only when `L0` / `L1` sent one broker-attested credential, and the
 * tenancy graph replays the node from that `list_bracket_created` origin in refutation polarity.
 */
import assert from 'node:assert/strict'
import { unloggedRoundEnvelope } from './helpers/stub-round-envelope.ts'
import { readFileSync } from 'node:fs'
import { describe, it } from 'node:test'
import { evaluateTenancyCanary } from '../src/server/kernel/oracles/tenancy-canary.ts'
import { sealLiveEvidenceView } from '../src/server/kernel/evidence-view/seal.ts'
import type { SealedHostBindingLedger } from '../src/server/kernel/support/binding-ledger-types.ts'
import {
  hostTenantHandle,
  objectBindingKey,
  victimPrivateObjectHandle,
} from '../src/server/kernel/support/entity-handle.ts'
import { foldRequestHeaders } from '../src/server/kernel/support/object-address-planes.ts'
import { ledgerBracketOrigin } from '../src/server/kernel/support/object-binding-bracket.ts'
import {
  resolveObjectBindingLegs,
  selectBoundObjectLeg,
} from '../src/server/kernel/support/object-binding-legs.ts'
import type { ObjectBindingLegsCase } from '../src/server/kernel/support/object-binding-legs.ts'
import { sealedResponseHeaderValues } from '../src/server/kernel/support/object-binding-types.ts'
import type { BindingExchange } from '../src/server/kernel/support/object-binding-types.ts'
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
import type { AttestedExchangeRef, AttestedObjectId } from '../src/shared/brands.ts'
import { testProveHostCore } from './helpers/prove-host-test-ports.ts'

const ORIGIN = 'http://127.0.0.1:4655'
const CANARY = 'kovo_obr5_bracket_5e8a1c'
const ALICE_HOST = 'alice\u0000tenant-a'

const page = (rows: readonly (readonly [string, string])[]) =>
  `<html><body><ul>${rows.map(([id, t]) => `<li><a href="/items/${id}">${t}</a></li>`).join('')}</ul></body></html>`
const L0_PAGE = page([['itm1a7', 'old row']])
const L1_PAGE = page([
  ['itm1a7', 'old row'],
  ['itm3x9', CANARY],
])

// ---------------------------------------------------------------------------------------------------------------- host

interface Hop {
  readonly id: string
  readonly method: string
  readonly target: string
  readonly persona?: string
  readonly response?: string
  readonly status?: number
  readonly fp?: string | null
  /** Broker-attested host-added header names (`wireRequest`); `null` = an unattested hop. */
  readonly added?: readonly string[] | null
}

const TENANT: Readonly<Record<string, string>> = { alice: 'tenant-a', bob: 'tenant-b' }

function exchangeOf(h: Hop, i: number): RecordedProveExchange {
  const persona = h.persona ?? 'alice'
  return {
    exchangeId: h.id,
    seq: i,
    origin: ORIGIN,
    method: h.method,
    path: h.target.split('?')[0] ?? h.target,
    pathAndQuery: h.target,
    query: {},
    rawRequestUrl: h.target,
    rawRequestHeaders: { authorization: `Bearer ${persona}-credential` },
    rawRequestBody: undefined,
    requestHeaders: {},
    requestBody: undefined,
    requestJson: undefined,
    status: h.status ?? 200,
    responseHeaders: { 'content-type': 'text/html' },
    responseBody: h.response ?? '',
    responseJson: undefined,
    actorPersona: persona,
    actorTenant: TENANT[persona] ?? null,
    actorRole: 'member',
    credentialFingerprint: h.fp === undefined ? `fp-${persona}` : h.fp,
    ...(h.added === null
      ? {}
      : { wireRequest: { hostAddedHeaders: h.added ?? ['authorization'], csrf: 'not_bound' } }),
    usedHandles: [],
  }
}

const personaOf = (id: string): CodingProvePersonaInfo => ({
  id,
  tenant: TENANT[id] ?? null,
  role: 'member',
  authenticated: true,
  routingHeaders: {},
  seedRows: [],
})

const HOST_L0: Hop = { id: 'l0', method: 'GET', target: '/items', response: L0_PAGE }
const HOST_MINT: Hop = {
  id: 'mint',
  method: 'POST',
  target: `/items?title=${CANARY}`,
  status: 201,
}
const HOST_L1: Hop = { id: 'l1', method: 'GET', target: '/items', response: L1_PAGE }

function hostLedger(hops: readonly Hop[]) {
  const exchanges = hops.map(exchangeOf)
  const state = { exchanges, ...newRoundExecLedgers() } as unknown as RoundState
  exchanges.forEach((x, i) => recordHostOrder(state, x.exchangeId, 10 * i + 1, 10 * i + 2))
  const core = testProveHostCore({ personas: ['alice', 'bob'].map(personaOf) })
  return tenancyBindingLedgerOf(core, state, unloggedRoundEnvelope(state), {
    victimCanary: CANARY,
    probe: { exchangeId: 'no-db-span-probe' },
    victimSetup: exchanges[1],
    beforeRead: undefined,
    afterRead: undefined,
  })
}

const HOST_PROBE: Hop = { id: 'prb', method: 'GET', target: '/items/itm3x9', persona: 'bob' }

describe('host: live bracket_span producer with broker-attested wireHeaders (OB R6)', () => {
  it('tenancyBindingLedgerOf seals the owner create and its tightest owner list bracket', () => {
    const sealed = hostLedger([HOST_L0, HOST_MINT, HOST_L1, HOST_PROBE])
    assert.deepEqual(
      sealed.entries.map(x => x.observation),
      [
        { kind: 'owner_create', owner: ALICE_HOST, create: 'mint' },
        {
          kind: 'bracket_span',
          listBefore: 'l0',
          create: 'mint',
          listAfter: 'l1',
          owner: ALICE_HOST,
        },
      ],
    )
  })

  it('wireHeaders come from the broker attestation, never the script-authored raw request headers', () => {
    const sealed = hostLedger([HOST_L0, HOST_MINT, HOST_L1, HOST_PROBE])
    assert.equal(sealed.principals.length, 3)
    for (const p of sealed.principals) {
      assert.deepEqual(
        p.wireHeaders.map(h => h.name),
        ['authorization'],
      )
      const [line] = p.wireHeaders
      assert.ok(line?.value.startsWith('kovo-credential:wire:'), 'a host credential stamp')
      assert.ok(!JSON.stringify(p.wireHeaders).includes('alice-credential'), 'no script value')
    }
  })

  it('an unattested hop (no broker wireRequest) seals no wireHeaders; a non-credential host header is dropped', () => {
    const l1 = { ...HOST_L1, added: null }
    const sealed = hostLedger([{ ...HOST_L0, added: ['user-agent'] }, HOST_MINT, l1, HOST_PROBE])
    const wire = (id: string) => sealed.principals.find(p => p.span.exchangeId === id)?.wireHeaders
    assert.deepEqual(wire('l0'), [])
    assert.deepEqual(wire('l1'), [])
    assert.equal(wire('mint')?.length, 1)
  })

  it('a list read that already shows the canary before the create brackets nothing', () => {
    const sealed = hostLedger([{ ...HOST_L0, response: L1_PAGE }, HOST_MINT, HOST_L1, HOST_PROBE])
    assert.deepEqual(
      sealed.entries.filter(x => x.observation.kind === 'bracket_span'),
      [],
    )
  })
})

// -------------------------------------------------------------------------------------------------------------- kernel

interface Arm {
  readonly id: string
  readonly who: 'alice' | 'mallory'
  readonly method: string
  readonly target: string
  readonly status: number
  readonly response?: string
}

const credentialOf = (who: Arm['who']) => `Bearer ${who}-credential`

function sealed(arms: readonly Arm[]) {
  const headersOf = (a: Arm) => ({ authorization: credentialOf(a.who) })
  const view = sealLiveEvidenceView(
    arms.map((a, i) => ({
      exchangeId: a.id,
      epoch: { id: 'epoch-obr5' },
      seq: i + 1,
      sent: 100 * i + 1,
      done: 100 * i + 9,
      target: a.target,
      status: a.status,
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
        origin: ORIGIN,
        method: a.method,
        headers: headersOf(a),
        attestedAuthHeaders: ['authorization'],
        body: null,
      },
      wire: {
        requestHeaders: Object.entries(headersOf(a)),
        responseHeaders: [['content-type', 'text/html'] as const],
      },
    })),
  )
  const ref = (id: string): AttestedExchangeRef => {
    const r = view.ref(id)
    assert.ok(!('kind' in r), `${id} sealed`)
    return r as AttestedExchangeRef
  }
  const ledger: BindingExchange[] = arms.map(a => ({
    ref: ref(a.id),
    principal: a.who,
    credentialFingerprint: a.who,
    tenant: hostTenantHandle(a.who === 'alice' ? 'tenant-a' : 'tenant-m'),
    roleTier: { kind: 'host_attested', tier: 'member' },
    origin: ORIGIN,
    generation: 'current' as const,
    responseHeaderValues: sealedResponseHeaderValues(view, ref(a.id), ['content-type']),
    request: {
      method: a.method,
      target: a.target,
      headers: foldRequestHeaders(headersOf(a)),
      attestedAuthHeaders: ['authorization'],
      body: null,
    },
  }))
  const row = (id: string): BindingExchange => ledger.find(x => x.ref === ref(id))!
  return { view, ledger, ref, row }
}

const key = (id: string): AttestedObjectId => objectBindingKey(victimPrivateObjectHandle(id))!

const STAMP = 'kovo-credential:wire:alice'
type WireLines = SealedHostBindingLedger['principals'][number]['wireHeaders']

function bracketLedger(
  custody: readonly string[],
  wire: Readonly<Record<string, WireLines>> = {},
  spans = 1,
): SealedHostBindingLedger {
  const span = {
    observation: {
      kind: 'bracket_span' as const,
      owner: ALICE_HOST,
      listBefore: 'l0',
      create: 'mint',
      listAfter: 'l1',
    },
    anchor: { exchangeId: 'l1', sentOrder: 201, doneOrder: 209 },
  }
  return {
    entries: Array.from({ length: spans }, () => span),
    refusals: [],
    principals: custody.map((exchangeId, i) => ({
      span: { exchangeId, sentOrder: 100 * i + 1, doneOrder: 100 * i + 9 },
      principal: ALICE_HOST,
      roleTier: 'member',
      wireHeaders: wire[exchangeId] ?? [{ name: 'Authorization', value: STAMP }],
      credentialFingerprint: 'alice',
    })),
  }
}

const OWNED: readonly string[] = ['l0', 'mint', 'l1']

const K_L0: Arm = {
  id: 'l0',
  who: 'alice',
  method: 'GET',
  target: '/items',
  status: 200,
  response: L0_PAGE,
}
const K_MINT: Arm = {
  id: 'mint',
  who: 'alice',
  method: 'POST',
  target: `/items?title=${CANARY}`,
  status: 201,
}
const K_L1: Arm = {
  id: 'l1',
  who: 'alice',
  method: 'GET',
  target: '/items',
  status: 200,
  response: L1_PAGE,
}
const probe = (target: string): Arm => ({
  id: 'prb',
  who: 'mallory',
  method: 'GET',
  target,
  status: 200,
})

function caseOf(
  arms: readonly Arm[],
  bindingLedger: SealedHostBindingLedger | null,
  shows: readonly string[] = ['l1', 'mint'],
): ObjectBindingLegsCase {
  const s = sealed(arms)
  return {
    view: s.view,
    ledger: s.ledger,
    probe: s.row('prb'),
    owner: 'alice',
    node: key('itm3x9'),
    nodeMint: s.row('mint'),
    shows: shows.map(s.row),
    canary: CANARY,
    bindingLedger:
      bindingLedger === null ? { kind: 'absent' } : { kind: 'sealed', ledger: bindingLedger },
    refOf: id => (arms.some(a => a.id === id) ? s.ref(id) : null),
    priorRun: { kind: 'none' },
    prg: { kind: 'read', baseline: null, witnessCanaries: [] },
  }
}

const legOf = (c: ObjectBindingLegsCase) => {
  const leg = selectBoundObjectLeg(c)
  return leg.kind === 'selected' ? leg.leg : `vetoed:${leg.veto}`
}

const BRACKET: readonly Arm[] = [K_L0, K_MINT, K_L1, probe('/items/itm3x9')]

describe('kernel: ledgerBracketOrigin admits a bracket only on one broker-attested credential (OB R6)', () => {
  const originOf = (l: SealedHostBindingLedger | null) => {
    const c = caseOf(BRACKET, l)
    return ledgerBracketOrigin(c, c.nodeMint!, c.node)
  }

  it("a fully custodied bracket on one broker-attested credential is the node's list_bracket_created origin", () => {
    const s = sealed(BRACKET)
    assert.deepEqual(originOf(bracketLedger(OWNED)), {
      kind: 'list_bracket_created',
      listBefore: s.ref('l0'),
      mintRef: s.ref('mint'),
      listAfter: s.ref('l1'),
      mintedId: key('itm3x9'),
    })
  })

  it('the selector still names no bracket mint leg: the origin feeds the graph only', () => {
    assert.equal(legOf(caseOf(BRACKET, bracketLedger(OWNED))), 'shown_record')
  })

  it('a spoofed credential the broker never attested (script-plane header) admits no bracket', () => {
    const unattested = { l1: [{ name: 'x-request-id', value: 'r-1' }] }
    assert.equal(originOf(bracketLedger(OWNED, unattested)), null)
    const unrecorded = { l0: [] }
    assert.equal(originOf(bracketLedger(OWNED, unrecorded)), null)
    // The broker attested a cookie on both reads, but the rows also send an `authorization` the broker never added.
    const cookie = [{ name: 'cookie', value: STAMP }]
    assert.equal(originOf(bracketLedger(OWNED, { l0: cookie, l1: cookie })), null)
  })

  it('L0 / L1 on different broker-attested credential values, or a blank one, admit no bracket', () => {
    const rotated = { l1: [{ name: 'authorization', value: 'kovo-credential:wire:other' }] }
    assert.equal(originOf(bracketLedger(OWNED, rotated)), null)
    const blank = {
      l0: [{ name: 'authorization', value: ' ' }],
      l1: [{ name: 'authorization', value: ' ' }],
    }
    assert.equal(originOf(bracketLedger(OWNED, blank)), null)
  })

  it('no ledger, a missing custody record, or two brackets on the mint (ambiguous) admit no origin', () => {
    assert.equal(originOf(null), null)
    assert.equal(originOf(bracketLedger(['l0', 'mint'])), null)
    assert.equal(originOf(bracketLedger(OWNED, {}, 2)), null)
  })
})

// ------------------------------------------------------------------------------------------------- end to end (host -> kernel)

interface CorpusExchange {
  readonly id: string
  readonly method: string
  readonly pathAndQuery: string
  readonly persona: string | null
  readonly status: number
  readonly responseHeaders: Record<string, string>
  readonly body: string
  readonly requestHeaders?: Record<string, string>
  readonly arm: string
}
interface CorpusPersona {
  readonly handle: string
  readonly role: string
  readonly tenant: string
  readonly headerName: string
  readonly headerValue: string
}
interface CorpusCase {
  readonly exchanges: readonly CorpusExchange[]
  readonly personas: readonly CorpusPersona[]
  readonly tenancyPin: {
    readonly rawRequestBodies: Record<string, string>
    readonly fingerprints: Record<string, string>
    readonly hostOrder: Record<string, readonly [number, number]>
    readonly bindingLedger: SealedHostBindingLedger
  }
}

const corpusCase = (side: 'tp' | 'fp'): CorpusCase =>
  JSON.parse(readFileSync(`tests/parity/corpus/r305-ob-r6-bracket-span-${side}.json`, 'utf8'))
const E2E_CANARY = 'kovo_tc_5b3d9f1a3c5e2b9d1f3a5c0e9b1d3f5a'

/** The live host ledger of the corpus round: the broker attests each persona's credential header (`wireRequest`). */
function liveLedgerOf(c: CorpusCase): SealedHostBindingLedger {
  const pin = c.tenancyPin
  const exchanges = c.exchanges.map((e, i): RecordedProveExchange => {
    const p = c.personas.find(x => x.handle === e.persona)
    return {
      ...exchangeOf({ id: e.id, method: e.method, target: e.pathAndQuery, status: e.status }, i),
      rawRequestHeaders: e.requestHeaders ?? {},
      requestHeaders: e.requestHeaders ?? {},
      responseHeaders: e.responseHeaders,
      responseBody: e.body,
      ...(p ? { wireRequest: { hostAddedHeaders: [p.headerName], csrf: 'not_bound' } } : {}),
      actorPersona: p?.handle ?? 'anonymous',
      actorTenant: p?.tenant ?? null,
      actorRole: p?.role ?? null,
      credentialFingerprint: pin.fingerprints[e.id] ?? null,
    }
  })
  const state = { exchanges, ...newRoundExecLedgers() } as unknown as RoundState
  for (const x of exchanges) recordHostOrder(state, x.exchangeId, ...pin.hostOrder[x.exchangeId]!)
  const personas = c.personas.map(p => ({ ...personaOf(p.handle), tenant: p.tenant, role: p.role }))
  const core = testProveHostCore({ personas })
  const setup = exchanges.find(x => x.exchangeId === 'setup')
  const hops = {
    victimCanary: E2E_CANARY,
    probe: { exchangeId: 'no-db-span-probe' },
    victimSetup: setup,
    beforeRead: undefined,
    afterRead: undefined,
  }
  return tenancyBindingLedgerOf(core, state, unloggedRoundEnvelope(state), hops)
}

function verdictOf(c: CorpusCase, bindingLedger: SealedHostBindingLedger | null) {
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
  const anchor = of('setup')
  const probe = of('prb')
  return evaluateTenancyCanary({
    mode: 'read',
    victimCanary: E2E_CANARY,
    hostMintLedger: [
      {
        canary: E2E_CANARY,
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
    priorRunGrants: [],
    ...(bindingLedger === null ? {} : { bindingLedger }),
  })
}

describe('end to end: host bracket_span -> kernel list_bracket_created graph replay (OB R6)', () => {
  const [tp, fp] = [corpusCase('tp'), corpusCase('fp')]

  it('the pinned corpus ledgers are exactly what the live host seals for those rounds', () => {
    for (const c of [tp, fp]) {
      const live = liveLedgerOf(c)
      assert.deepEqual(JSON.parse(JSON.stringify(live)), c.tenancyPin.bindingLedger)
      assert.ok(live.entries.some(x => x.observation.kind === 'bracket_span'))
    }
  })

  it('FP: the bracket-origin replay refutes a per-tenant integer collision with its specific code', () => {
    const res = verdictOf(fp, liveLedgerOf(fp))
    assert.equal(res.confirmed, false)
    assert.equal(res.rejectedBy, 'baseline_object_in_attacker_collection')
    assert.match(res.reason, /object-binding graph: prober tenant was served the same integer id/)
  })

  it('FP is non-vacuous: without the sealed bracket the wire_created replay leaves the 303 mint unjudged', () => {
    assert.equal(verdictOf(fp, null).confirmed, true)
  })

  it('FP: an L1 whose credential the broker never attested admits no bracket (spoofed script plane)', () => {
    const live = liveLedgerOf(fp)
    const principals = live.principals.map(p =>
      p.span.exchangeId === 'l1' ? { ...p, wireHeaders: [] } : p,
    )
    const spoofed = sealHostBindingLedger({ kind: 'replay', recorded: { ...live, principals } })
    assert.equal(verdictOf(fp, spoofed).confirmed, true, 'equals the ledger-free verdict')
  })

  it('TP: every bracket leg holds and no refuting graph code fires, so the cross-tenant read stays confirmed', () => {
    const res = verdictOf(tp, liveLedgerOf(tp))
    assert.equal(res.confirmed, true, res.reason)
  })
})

describe('kernel: ledger owner crosswalk on the containment and ledger_created legs', () => {
  const containment = (principal: string): SealedHostBindingLedger => ({
    entries: [
      {
        observation: {
          kind: 'containment_edge',
          owner: ALICE_HOST,
          container: 'org',
          containerId: 'org5q',
          child: 'mint',
        },
        anchor: { exchangeId: 'mint', sentOrder: 101, doneOrder: 109 },
      },
    ],
    refusals: [],
    principals: ['org', 'mint'].map((exchangeId, i) => ({
      span: { exchangeId, sentOrder: 100 * i + 1, doneOrder: 100 * i + 9 },
      principal,
      roleTier: 'member',
      wireHeaders: [{ name: 'authorization', value: credentialOf('alice') }],
      credentialFingerprint: 'alice',
    })),
  })
  const ORG: Arm = {
    id: 'org',
    who: 'alice',
    method: 'POST',
    target: '/orgs',
    status: 201,
    response: '{"id":"org5q"}',
  }
  const MINT: Arm = {
    id: 'mint',
    who: 'alice',
    method: 'POST',
    target: '/orgs/org5q/items',
    status: 201,
  }
  const arms = [ORG, MINT, probe('/items/itm3x9')]
  const legsCase = (l: SealedHostBindingLedger) => caseOf(arms, l, ['mint'])

  it('chains the node through an edge whose sealed custody is the observation owner', () => {
    const claims = resolveObjectBindingLegs(legsCase(containment(ALICE_HOST)))
    assert.deepEqual(
      claims.map(c => c.kind),
      ['contained_in'],
    )
  })

  it('an edge whose sealed custody names another host principal never chains (fail closed)', () => {
    assert.deepEqual(resolveObjectBindingLegs(legsCase(containment('bob\u0000tenant-b'))), [])
  })
})

describe('kernel: prober_scope claim from host tenant custody (Primitive 3)', () => {
  const ITEM: Arm = {
    id: 'mint',
    who: 'alice',
    method: 'POST',
    target: '/items',
    status: 201,
    response: JSON.stringify({ id: 'itm3x9', text: CANARY }),
  }
  const claimsOf = (target: string) =>
    resolveObjectBindingLegs(caseOf([ITEM, probe(target)], null, ['mint']))

  it('a probe ancestor slot spelling the prober’s own tenant is claimed as prober_scope', () => {
    assert.deepEqual(claimsOf('/orgs/tenant-m/items/itm3x9'), [
      { kind: 'prober_scope', tenant: hostTenantHandle('tenant-m') },
    ])
  })

  it('the victim’s tenant, a non-ancestor slot, or no tenant slot is never a prober_scope', () => {
    assert.deepEqual(claimsOf('/orgs/tenant-a/items/itm3x9'), [])
    assert.deepEqual(claimsOf('/items/itm3x9/orgs/tenant-m'), [])
    assert.deepEqual(claimsOf('/items/itm3x9'), [])
  })
})
