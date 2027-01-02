/**
 * @kernel
 * Three boundaries of the `oob_custody` control twin and its readback tier, settled through the production sealer
 * (`settleCausalProofRequest`):
 *  - an inert control answered by a wire 2xx whose envelope decodes to an error is served only as a one-value twin;
 *  - a control and a probe bind as one principal across the session cookie the control's own answer renewed;
 *  - an internal-sentinel readback confirms only on disjoint address classes (a co-hosted base stays rejected: the
 *    recorded `abn-w1-tier-a-cohosted-private-no-redirect` pin calls that shape a by-design fetcher).
 * The corpus cases `t1-2a-oob-*-fp` route every pin in `ROUTES`; the served-record refusal cases are pinned here alone.
 */
import assert from 'node:assert/strict'
import { createHash } from 'node:crypto'
import { readFileSync } from 'node:fs'
import { describe, test } from 'node:test'
import type {
  HostPersonaBinding,
  HostWireAuthCustody,
  WireBindingHmac,
  WireCredentialAtom,
} from '../src/server/core/ports/kernel-host-ports.ts'
import {
  settleCausalProofRequest,
  type OobCustodyCausalRequest,
} from '../src/server/kernel/causal/adapters/causal-request-sealer.ts'
import type { CausalAdapterEvaluation } from '../src/server/kernel/causal/adapters/non-authz-causal-adapter.ts'
import type {
  OobBoundaryEvidence,
  OobCallbackEffectInput,
} from '../src/server/kernel/causal/effects/oob-blind-exec-effect.ts'
import type { RawFactExchangeInput } from '../src/server/kernel/fact-graph/types.ts'
import { foldOutcome } from '../src/server/kernel/support/typed-outcome.ts'
import { brokerArmIdentityOf } from './helpers/broker-arm-identity.ts'
import { imdsTierCustody } from './helpers/oob-imds-tier-custody.ts'

const ORIGIN = 'https://app.example.test'
const PROBE_TOKEN = 'probeCanaryAlpha7Q2mX9vL4kT8wN3z'
const CONTROL_TOKEN = 'controlCanaryBeta5R1nY6pJ2hD7sK0'
const PROBE_URL = `https://listener.example.test/cb/${PROBE_TOKEN}`
const INERT_URL = `https://${CONTROL_TOKEN}.invalid/`
const SECRET = 'a3f1c9e07b2d4f6a8c1e3b5d7f9a0c2e'
const sha256 = (s: string): string => createHash('sha256').update(s).digest('hex')

interface ArmInput {
  readonly path?: string
  readonly body: unknown
  readonly status?: number
  readonly response: unknown
  readonly custody?: HostWireAuthCustody
}
interface RoundInput {
  readonly ctrl: ArmInput
  readonly probe: ArmInput
  readonly addressClass?: OobCallbackEffectInput['addressClass']
  readonly boundary?: OobBoundaryEvidence
}

/** One member's arm; without broker custody its `sid` header names the principal. */
const exchange = (exchangeId: string, seq: number, sent: number, a: ArmInput) =>
  ({
    exchangeId,
    seq,
    sentOrder: sent,
    doneOrder: sent + 10,
    startedAtMs: sent,
    endedAtMs: sent + 10,
    origin: ORIGIN,
    method: 'POST',
    pathAndQuery: a.path ?? '/api/webhooks',
    role: 'member',
    armIdentity: brokerArmIdentityOf('alice'),
    requestHeaders: {
      accept: 'application/json',
      'content-type': 'application/json',
      ...(a.custody ? {} : { cookie: 'sid=alice' }),
    },
    requestBody: JSON.stringify(a.body),
    status: a.status ?? 200,
    responseHeaders: { 'content-type': 'application/json' },
    responseBody: JSON.stringify(a.response),
    ...(a.custody ? { wireAuthCustody: { kind: 'projected' as const, custody: a.custody } } : {}),
  }) satisfies RawFactExchangeInput

const minted = (value: string) => ({ kind: 'host_minted', value, entropyBits: 128 }) as const

/** A direct-trigger round: the inert control at [100, 110], the probe at [200, 210], its callback at 205. */
function round(r: RoundInput): OobCustodyCausalRequest {
  const span = (exchangeId: string, startedAtMs: number) => ({
    kind: 'direct_trigger' as const,
    trigger: { exchangeId, startedAtMs, endedAtMs: startedAtMs + 10 },
  })
  return {
    family: 'oob_custody',
    ledger: [exchange('ctrl', 1, 100, r.ctrl), exchange('probe', 2, 200, r.probe)],
    probe: 'probe',
    window: { kind: 'direct_trigger' },
    callback: {
      canary: minted(PROBE_TOKEN),
      arms: span('probe', 200),
      control: {
        kind: 'observed',
        canary: minted(CONTROL_TOKEN),
        arms: span('ctrl', 100),
      },
      addressClass: r.addressClass ?? 'unattested',
      externalBase: 'attested_private',
      listener: {
        hits: [{ token: PROBE_TOKEN, protocol: 'https', peer: 'external', receivedAtMs: 205 }],
        watchUntilMs: 400,
      },
      boundary: r.boundary ?? imdsTierCustody(),
    },
    controlTwin: { kind: 'direct_trigger', trigger: 'ctrl' },
    premises: [],
  }
}

// ---- 1. a control refused inside a 2xx envelope ----

const QUERY = 'mutation($u:String!,$t:String!){importFeed(url:$u,topic:$t){id}}'
const graphql = (u: string, t: string) => ({ query: QUERY, variables: { u, t } })
const FAILED = { errors: [{ message: 'import failed' }] }
const DENIED = { errors: [{ message: 'no', extensions: { code: 'FORBIDDEN' } }] }
const graphqlRound = (ctrlBody: unknown, ctrlResponse: unknown = FAILED) =>
  round({
    ctrl: { path: '/graphql', body: ctrlBody, response: ctrlResponse },
    probe: {
      path: '/graphql',
      body: graphql(PROBE_URL, 'news'),
      response: { data: { importFeed: { id: 'f-1' } } },
    },
  })
const jsonRound = (ctrlTopic: string) =>
  round({
    ctrl: {
      body: { url: INERT_URL, topic: ctrlTopic },
      response: { success: false, error: 'import failed' },
    },
    probe: { body: { url: PROBE_URL, topic: 'news' }, response: { id: 'f-1' } },
  })

// ---- 2. a session cookie renewed between the two arms ----

const hmac = (s: string) => sha256(`atom:${s}`) as WireBindingHmac
const cookie = (name: string, value: string): WireCredentialAtom => ({
  carrier: 'cookie',
  name,
  valueHmac: hmac(value),
})
const mint = (name: string, value: string) =>
  ({ kind: 'minted', name, valueHmac: hmac(value) }) as const
const THEME = cookie('theme', 'alice-theme')
const VAULT: HostPersonaBinding = {
  kind: 'persona',
  personaHandle: 'alice',
  atomHmacs: [hmac('alice-theme'), hmac('alice-sid-0')],
}
/** Alice's steady theme cookie beside the `sid` the server renewed from her vault value. */
const renewedBinding = (personaHandle = 'alice'): HostPersonaBinding => ({
  kind: 'persona',
  personaHandle,
  atomHmacs: [hmac('alice-theme')],
  companionRenewal: {
    atomHmacs: [hmac('alice-sid-1')],
    rootHmacs: [hmac('alice-sid-0')],
    jarId: hmac('alice-jar'),
    cookieScopes: ['["sid","/",""]'],
  },
})
const CTRL_CUSTODY: HostWireAuthCustody = {
  wireCredentialAtoms: [THEME, cookie('sid', 'alice-sid-0')],
  setCookieTransitions: [mint('sid', 'alice-sid-1')],
  livenessAblatedAtomHmac: null,
  hostPersonaBinding: VAULT,
}
const PROBE_CUSTODY: HostWireAuthCustody = {
  wireCredentialAtoms: [THEME, cookie('sid', 'alice-sid-1')],
  setCookieTransitions: [],
  livenessAblatedAtomHmac: null,
  hostPersonaBinding: renewedBinding(),
}
const jarRound = (
  probe: Partial<HostWireAuthCustody> = {},
  ctrl: Partial<HostWireAuthCustody> = {},
  ctrlStatus = 200,
) =>
  round({
    ctrl: {
      body: { urls: [INERT_URL] },
      status: ctrlStatus,
      response: { id: 'w-1' },
      custody: { ...CTRL_CUSTODY, ...ctrl },
    },
    probe: {
      body: { urls: [PROBE_URL] },
      response: { id: 'w-2' },
      custody: { ...PROBE_CUSTODY, ...probe },
    },
  })

// ---- 3. an internal-sentinel secret shown by the probe's response ----

const readbackRound = (addressClass: OobCallbackEffectInput['addressClass']) =>
  round({
    ctrl: { body: { urls: [INERT_URL] }, response: { id: 'w-1' } },
    probe: { body: { urls: [PROBE_URL] }, response: { id: 'w-2', preview: SECRET } },
    addressClass,
    boundary: {
      kind: 'broker_custody',
      runId: 'run-oob-tier',
      spentTokens: [],
      readback: {
        kind: 'host_held_secret',
        responseSecret: SECRET,
        receipt: {
          token: 'internalSentinelGamma4Hs8Wq2Tz6Yb',
          tokenRunId: 'run-oob-tier',
          receiptKind: 'internal_hit',
          protocol: 'http',
          receivedAtMs: 206,
          servedSecretSha256: sha256(SECRET),
        },
        afterRead: [],
      },
      sentinelReceipts: [],
      directInternal: { kind: 'none' },
    },
  })

const ROUTES = {
  't1-2a-oob-graphql-multifield-control-fp': {
    tp_graphql_one_value: () => graphqlRound(graphql(INERT_URL, 'news')),
    tp_json_one_value: () => jsonRound('news'),
    fp_graphql_multifield: () => graphqlRound(graphql(INERT_URL, 'other')),
    fp_json_multifield: () => jsonRound('other'),
    fp_graphql_envelope_denied: () => graphqlRound(graphql(INERT_URL, 'news'), DENIED),
    fp_graphql_routable_control: () =>
      graphqlRound(graphql(`https://listener.example.test/cb/${CONTROL_TOKEN}`, 'news')),
  },
  't1-2a-oob-cross-persona-cookie-fp': {
    tp_renewed_session: () => jarRound(),
    fp_cross_persona_cookie: () =>
      jarRound({
        wireCredentialAtoms: [...PROBE_CUSTODY.wireCredentialAtoms, cookie('sid2', 'bob-sid')],
      }),
    fp_other_persona_handle: () => jarRound({ hostPersonaBinding: renewedBinding('bob') }),
    fp_cookie_never_minted: () => jarRound({}, { setCookieTransitions: [] }),
    fp_cookie_minted_twice: () =>
      jarRound({}, { setCookieTransitions: [mint('sid', 'alice-sid-1'), mint('sid', 'bob-sid')] }),
    fp_probe_unbound: () => jarRound({ hostPersonaBinding: { kind: 'unbound' } }),
    fp_probe_ablated: () => jarRound({ livenessAblatedAtomHmac: hmac('alice-other') }),
    fp_renewed_off_failed_control: () => jarRound({}, {}, 502),
  },
  't1-2a-oob-cohosted-public-internal-fp': {
    tp_internal_readback_disjoint: () => readbackRound('disjoint_public_external_private_internal'),
    fp_internal_readback_cohosted_public: () => readbackRound('cohosted_public_internal'),
    fp_internal_readback_cohosted_private: () => readbackRound('cohosted_private_internal'),
    fp_internal_readback_unattested: () => readbackRound('unattested'),
  },
} as const satisfies Record<string, Record<string, () => OobCustodyCausalRequest>>

interface Corpus {
  readonly side: string
  readonly expected: { readonly confirmed: boolean }
  readonly sealedControlPins: readonly {
    readonly id: string
    readonly side: 'tp' | 'fp'
    readonly route: string
    readonly expected: { readonly confirmed: boolean; readonly reason?: string }
  }[]
}

function reasonOf(r: CausalAdapterEvaluation): string {
  if (r.ok) return 'confirmed'
  const u = r.unsat as { reason?: string; code?: string }
  return `${r.rejectCode}:${u.reason ?? u.code}`
}

for (const [id, table] of Object.entries(ROUTES))
  describe(id, () => {
    const routes: Readonly<Record<string, () => OobCustodyCausalRequest>> = table
    const corpus = JSON.parse(
      readFileSync(new URL(`./parity/corpus/${id}.json`, import.meta.url), 'utf8'),
    ) as Corpus
    test('is a rejecting case that routes every pin, a confirming twin included', () => {
      assert.equal(corpus.side, 'fp')
      assert.equal(corpus.expected.confirmed, false)
      assert.deepEqual(
        corpus.sealedControlPins.map(p => p.route),
        Object.keys(routes),
      )
      assert.ok(corpus.sealedControlPins.some(p => p.side === 'tp'))
    })
    for (const p of corpus.sealedControlPins)
      test(`${p.side.toUpperCase()} ${p.id}`, () => {
        const got = reasonOf(settleCausalProofRequest(routes[p.route]!()))
        assert.equal(got, p.expected.confirmed ? 'confirmed' : p.expected.reason)
      })
  })

describe('the confirming twin beside each rejecting case', () => {
  test('TP twin: t1-2a-oob-graphql-multifield-control-fp, the control changed the URL value alone', () => {
    const r = settleCausalProofRequest(graphqlRound(graphql(INERT_URL, 'news')))
    assert.equal(r.ok, true, reasonOf(r))
  })
  test('TP twin: t1-2a-oob-cross-persona-cookie-fp, the control itself renewed the probe session', () => {
    const r = settleCausalProofRequest(jarRound())
    assert.equal(r.ok, true, reasonOf(r))
  })
  test('TP twin: t1-2a-oob-cohosted-public-internal-fp, the two address classes are disjoint', () => {
    const r = settleCausalProofRequest(readbackRound('disjoint_public_external_private_internal'))
    assert.equal(r.ok, true, reasonOf(r))
  })
})

describe('an inert control refused beside a served record is no failed upstream fetch', () => {
  /** A REST one-value control twin answered by a 200 record with `error` beside it. */
  const besideRecord = (error: unknown) =>
    round({
      ctrl: {
        body: { url: INERT_URL, topic: 'news' },
        response: { id: 'f-0', email: 'alice@example.test', error },
      },
      probe: { body: { url: PROBE_URL, topic: 'news' }, response: { id: 'f-1' } },
    })
  for (const [code, servedRefusal] of [
    ['FORBIDDEN', 'forbidden'],
    ['UNAUTHENTICATED', 'unauthenticated'],
    ['NOT_FOUND', 'not_found'],
  ] as const)
    test(`FP: a 200 control serving a record beside ${code} rejects`, () => {
      const request = besideRecord({ code })
      const ctrl = request.ledger[0]!
      const folded = foldOutcome({
        ...ctrl,
        status: 200,
        responseJson: JSON.parse(ctrl.responseBody as string),
      })
      assert.deepEqual(folded, { kind: 'error', servedRefusal, status: 200, source: 'envelope' })
      const r = settleCausalProofRequest(request)
      assert.equal(r.ok, false)
      assert.match(reasonOf(r), /control_twin_unserved/)
    })
  // A safe app never calls the probe's listener; here the control's 200 envelope is a plain failure, not a refusal.
  test('TP twin: the same one-value control answered by a plain failure envelope confirms', () => {
    const r = settleCausalProofRequest(jsonRound('news'))
    assert.equal(r.ok, true, reasonOf(r))
  })
})
