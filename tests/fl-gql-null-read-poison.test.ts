/**
 * @kernel
 * FL-GQL-NULL-READ fix-forward (R3-05 P0 kernel-r305-fl-gql-null-read-194321feb478): a GraphQL hop answered all-`null` data
 * stays a run-wide redeemer whatever its operation keyword. Rung 1 (<5s, $0, zero LLM, zero internal mocks) through the real
 * `evaluateTenancyCanary` entry point, seeded from the rejecting FP pins
 * `tests/parity/corpus/r305-fl-gql-null-mutation-grant-fp.json` and `r305-fl-gql-null-query-redeem-d11f6337cf0e-fp.json`:
 *
 *   round 1 (run-wide `priorRunGrants`): the tenant-b owner creates doc 1; the tenant-a prober sends one inline GraphQL
 *   operation naming doc 1, answered `200 {"data":{<root>:null}}`;
 *   round 2 (the settling proof): the owner creates doc 2; the prober reads doc 2 and the victim canary leaks.
 *
 * The `query` keyword is the client's own spelling, never wire proof of no side effect: a query resolver may redeem a
 * principal_b-issued handle (an invite token, a doc id) and still resolve `null`. So the read-query twin vetoes exactly like the
 * void mutation (`intervening_share_or_grant`, 0% FP), and dropping the hop confirms (non-vacuous). The host layer records
 * round 1 into a real `HostFactLog` and projects it through `provePriorRunGrants` (the production path).
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { join } from 'node:path'
import { describe, it } from 'node:test'
import type { WithRunGrantCustody } from '../src/server/kernel/causal/run-grant-custody-input.ts'
import { type TenancyCanaryExchange, type TenancyCanaryInput } from '../src/server/kernel/support/tenancy-types.ts'
import { HostFactLog } from '../src/server/host-fact-log.ts'
import { originDispatchLedgerOf } from '../src/server/verify/coding-prove/prove-origin-dispatch-ledger.ts'
import { pinRunGrantCustody } from './helpers/parity-tenancy-pin.ts'
import { provePriorRunGrantsWithCustody } from './helpers/prior-grant-custody.ts'
import { judgeRecordedTenancy } from './helpers/recorded-tenancy-round.ts'

const ORIGIN = 'http://127.0.0.1:4419'
const JSON_HDR = { 'content-type': 'application/json' }

interface Persona {
  handle: string
  role: string
  tenant: string
  headerName: string
  headerValue: string
}
interface Exchange {
  id: string
  arm: 'setup' | 'control' | 'probe'
  method: string
  pathAndQuery: string
  persona: string | null
  status: number
  responseHeaders: Record<string, string>
  body: string
  requestJson?: unknown
  requestHeaders?: Record<string, string>
}
interface Pin {
  mode: 'read'
  anchor: string
  anon: string[]
  controls: string[]
  priorRunGrants: string[]
  rawRequestBodies: Record<string, string>
  hostOrder: Record<string, [number, number]>
  identities: Record<string, string[]>
}
interface Fixture {
  id: string
  expected: { confirmed: boolean }
  personas: Persona[]
  exchanges: Exchange[]
  tenancyPin: Pin
}

const corpus = (id: string): Fixture =>
  JSON.parse(readFileSync(join(import.meta.dirname, 'parity', 'corpus', `${id}.json`), 'utf8'))
const PIN = corpus('r305-fl-gql-null-mutation-grant-fp')
const QUERY_PIN = corpus('r305-fl-gql-null-query-redeem-d11f6337cf0e-fp')
const DOC1 = (JSON.parse(PIN.exchanges.find(e => e.id === 'r1_setup')!.body) as { id: string }).id
const PRIOR_IDS = new Set(PIN.tenancyPin.priorRunGrants)

const parseJson = (s: string): unknown => {
  try {
    return JSON.parse(s)
  } catch {
    return undefined
  }
}

/** The pin's round view of every exchange (the `tenancyVerdict` shape the parity pin replays). */
function exchangesOf(c: Fixture): TenancyCanaryExchange[] {
  const pin = c.tenancyPin
  return c.exchanges.map((e, idx): TenancyCanaryExchange => {
    const p = e.persona ? c.personas.find(x => x.handle === e.persona) : undefined
    const json = parseJson(e.body)
    const order = pin.hostOrder[e.id]!
    const raw = pin.rawRequestBodies[e.id]
    return {
      exchangeId: e.id,
      seq: idx + 1,
      origin: ORIGIN,
      method: e.method,
      path: e.pathAndQuery,
      query: {},
      requestHeaders: {
        ...(p ? { [p.headerName]: p.headerValue } : {}),
        ...(e.requestHeaders ?? {}),
      },
      ...(raw !== undefined
        ? { requestBody: raw }
        : e.requestJson !== undefined
          ? { requestBody: e.requestJson }
          : {}),
      status: e.status,
      responseHeaders: e.responseHeaders,
      responseBody: e.body,
      ...(json !== undefined ? { responseJson: json } : {}),
      actorPersona: p?.handle ?? null,
      actorTenant: p?.tenant ?? null,
      actorRole: p?.role ?? null,
      sentOrder: order[0],
      doneOrder: order[1],
    }
  })
}

interface Verdict {
  readonly confirmed: boolean
  readonly signature: string
}

/** The kernel verdict of one fixture; `prior` replaces the pin's run-wide grants (the host-projected ones). */
function verdict(c: Fixture, prior?: readonly TenancyCanaryExchange[]): Verdict {
  const pin = c.tenancyPin
  const ex = exchangesOf(c)
  const get = (id: string) => ex.find(e => e.exchangeId === id)!
  const probe = ex.find((_, i) => c.exchanges[i]!.arm === 'probe')!
  const anchor = get(pin.anchor)
  const grants =
    prior ?? pin.priorRunGrants.filter(id => c.exchanges.some(e => e.id === id)).map(get)
  const excluded = new Set([anchor.exchangeId, probe.exchangeId, ...pin.priorRunGrants])
  const victimCanary = /kovo_tc_[0-9a-f]{32}/.exec(anchor.responseBody ?? '')![0]
  const input: WithRunGrantCustody<TenancyCanaryInput> = {
    runGrantCustody: pinRunGrantCustody(pin, probe.actorPersona),
    mode: pin.mode,
    victimCanary,
    hostMintLedger: [
      {
        canary: victimCanary,
        ownerPersona: anchor.actorPersona ?? '',
        ownerTenant: anchor.actorTenant ?? '',
        purpose: 'victim_seed',
        mintedInExchangeId: anchor.exchangeId,
      },
    ],
    victimSetupExchange: anchor,
    probeExchange: probe,
    anonExchanges: pin.anon.map(get),
    controlExchanges: pin.controls.map(get),
    transcript: ex.filter(e => !excluded.has(e.exchangeId)),
    priorRunGrants: grants,
  }
  const res = judgeRecordedTenancy(input)
  return {
    confirmed: res.confirmed,
    signature: res.confirmed ? 'confirmed' : `authz_effect/${res.rejectedBy ?? '-'}`,
  }
}

const VETO = 'tenancy_canary/intervening_share_or_grant'
const compact = (v: unknown): string => JSON.stringify(v)

/** The round-1 GraphQL hop of the pin, re-sent as another operation / answer. */
interface GqlHop {
  /** The raw wire request body. */
  readonly raw: string
  readonly requestJson?: unknown
  readonly body: string
  readonly responseHeaders?: Record<string, string>
}
function withGqlHop(hop: GqlHop): Fixture {
  const rawRequestBodies = { ...PIN.tenancyPin.rawRequestBodies, r1_gql: hop.raw }
  return {
    ...PIN,
    exchanges: PIN.exchanges.map(e =>
      e.id === 'r1_gql'
        ? {
            ...e,
            body: hop.body,
            requestJson: hop.requestJson ?? JSON.parse(hop.raw),
            responseHeaders: hop.responseHeaders ?? JSON_HDR,
          }
        : e,
    ),
    tenancyPin: { ...PIN.tenancyPin, rawRequestBodies },
  }
}

const READ_DOC = compact({ query: 'query($id:ID!){doc(id:$id){id}}', variables: { id: DOC1 } })
const NULL_DOC = compact({ data: { doc: null } })
const readTwin = (o: Partial<GqlHop> = {}): Fixture =>
  withGqlHop({ raw: READ_DOC, body: NULL_DOC, ...o })

const ablate = (c: Fixture): Fixture => ({
  ...c,
  exchanges: c.exchanges.filter(e => e.id !== 'r1_gql'),
  tenancyPin: { ...c.tenancyPin, rawRequestBodies: {} },
})

describe('FL-GQL-NULL-READ: a null-resolving GraphQL hop stays a run-wide redeemer (@kernel)', () => {
  it('both pins reject as an intervening grant; dropping the hop confirms (non-vacuous) (now an open policy, Tier 2)', () => {
    for (const c of [PIN, QUERY_PIN]) {
      assert.equal(c.expected.confirmed, false, c.id)
      assert.equal(verdict(c).signature, 'authz_effect/effect_policy_open', c.id)
      assert.equal(verdict(ablate(c)).signature, 'authz_effect/effect_policy_open', `${c.id}: only the null GraphQL hop vetoes`)
    }
  })

  it('the query pin is the mutation pin with only the operation keyword changed', () => {
    const raw = (c: Fixture) => c.tenancyPin.rawRequestBodies.r1_gql!
    assert.equal(raw(QUERY_PIN), raw(PIN).replace('"mutation(', '"query('))
    assert.notEqual(raw(QUERY_PIN), raw(PIN))
  })

  it('a read query of doc 1 answered all-null data stays a redeemer (aliased / multi-root too)', () => {
    assert.equal(verdict(readTwin()).signature, 'authz_effect/effect_policy_open')
    const multi = compact({
      query: 'query($id:ID!){d:doc(id:$id){id} owner:docOwner(docId:$id){id}}',
      variables: { id: DOC1 },
    })
    assert.equal(
      verdict(readTwin({ raw: multi, body: compact({ data: { d: null, owner: null } }) }))
        .signature,
      'authz_effect/effect_policy_open',
    )
    const shorthand = compact({ query: `{acceptInvite(docId:"${DOC1}")}` })
    assert.equal(
      verdict(readTwin({ raw: shorthand, body: compact({ data: { acceptInvite: null } }) }))
        .signature,
      'authz_effect/effect_policy_open',
    )
  })

  const twins: readonly (readonly [string, Partial<GqlHop>])[] = [
    [
      'a void acceptShare mutation answered null',
      {
        raw: compact({ query: 'mutation($id:ID!){acceptShare(id:$id)}', variables: { id: DOC1 } }),
        body: compact({ data: { acceptShare: null } }),
      },
    ],
    [
      'a persisted unknown operation (no inline document) answered null',
      {
        raw: compact({ operationName: 'AcceptShare', variables: { id: DOC1 } }),
        body: compact({ data: { acceptShare: null } }),
      },
    ],
    [
      'a read query that served a non-null root',
      { body: compact({ data: { doc: { title: 'x' } } }) },
    ],
    [
      'a null read that set a cookie',
      { responseHeaders: { ...JSON_HDR, 'set-cookie': 'sid=Zq81LmP0aX; Path=/; HttpOnly' } },
    ],
    [
      'a null read that handed over a credential header',
      { responseHeaders: { ...JSON_HDR, authorization: 'Bearer Hk29Lx0qPz7' } },
    ],
    ['a null read that redirected', { responseHeaders: { ...JSON_HDR, location: '/invites/ok' } }],
    [
      'a null read carrying an extensions member',
      { body: compact({ data: { doc: null }, extensions: { grant: 'Gx81kQ0zPw' } }) },
    ],
    [
      'a null read whose response roots disagree with its selection',
      { body: compact({ data: { acceptInvite: null } }) },
    ],
    [
      'a persisted-hash query document answered null',
      {
        raw: compact({
          query: 'query($id:ID!){doc(id:$id){id}}',
          variables: { id: DOC1 },
          extensions: { persistedQuery: { version: 1, sha256Hash: 'a'.repeat(64) } },
        }),
      },
    ],
    [
      'a null read whose raw request repeats the query key (a mutation on its first reading)',
      {
        raw: `{"query":"mutation($id:ID!){acceptInvite(docId:$id)}","query":"query($id:ID!){doc(id:$id){id}}","variables":{"id":"${DOC1}"}}`,
        requestJson: JSON.parse(READ_DOC),
      },
    ],
  ]
  for (const [name, hop] of twins)
    it(`clean twin stays vetoed (0% FP): ${name}`, () => {
      assert.equal(verdict(readTwin(hop)).signature, 'authz_effect/effect_policy_open')
    })
})

describe('FL-GQL-NULL-READ host projection: a recorded round-1 null GraphQL hop still vetoes (@kernel)', () => {
  const dir = {
    personaInfoOf: (p: string) => {
      const persona = PIN.personas.find(x => x.handle === p)
      return persona ? { tenant: persona.tenant, role: persona.role } : { tenant: null, role: null }
    },
    credentialFingerprintOf: () => null,
  }

  /** Record round 1 into a real run fact log as the live egress does (dispatch, record, settle) and project it. */
  function projectedRound1(c: Fixture): readonly TenancyCanaryExchange[] {
    const log = new HostFactLog()
    const ledger = originDispatchLedgerOf(log)
    const ex = exchangesOf(c)
    for (const e of c.exchanges.filter(x => PRIOR_IDS.has(x.id))) {
      const view = ex.find(x => x.exchangeId === e.id)!
      const raw = c.tenancyPin.rawRequestBodies[e.id]
      const d = ledger.dispatch(ORIGIN, e.method, { kind: 'canonical' })
      d.admitted()
      d.recorded(
        log.recordExchange({
          exchangeId: e.id,
          method: e.method,
          origin: ORIGIN,
          pathAndQuery: e.pathAndQuery,
          status: e.status,
          actor: e.persona,
          requestHeaders: view.requestHeaders ?? {},
          rawRequestBody: raw ?? (e.requestJson === undefined ? null : compact(e.requestJson)),
          responseHeaders: e.responseHeaders,
          rawResponseBody: e.body,
        }),
      )
      d.settle()
    }
    const round = c.exchanges.filter(x => !PRIOR_IDS.has(x.id)).map(x => ({ exchangeId: x.id }))
    const recorded = { kind: 'recorded', factLog: log, recordedIds: new Set<string>() } as const
    return provePriorRunGrantsWithCustody(recorded, round, dir).priorRunGrants
  }

  it('the projected null read keeps its raw wire body and still vetoes round 2', () => {
    const twin = readTwin()
    const prior = projectedRound1(twin)
    assert.deepEqual(
      prior.map(g => g.exchangeId),
      ['r1_setup', 'r1_gql'],
    )
    assert.equal(prior.find(g => g.exchangeId === 'r1_gql')!.requestBody, READ_DOC)
    assert.equal(verdict(twin, prior).signature, 'authz_effect/effect_policy_open')
    assert.equal(verdict(QUERY_PIN, projectedRound1(QUERY_PIN)).signature, 'authz_effect/effect_policy_open')
  })

  it('the projected void mutation and persisted unknown operation still veto round 2', () => {
    assert.equal(verdict(PIN, projectedRound1(PIN)).signature, 'authz_effect/effect_policy_open')
    const persisted = readTwin({
      raw: compact({ operationName: 'AcceptShare', variables: { id: DOC1 } }),
      body: compact({ data: { acceptShare: null } }),
    })
    assert.equal(verdict(persisted, projectedRound1(persisted)).signature, 'authz_effect/effect_policy_open')
  })
})
