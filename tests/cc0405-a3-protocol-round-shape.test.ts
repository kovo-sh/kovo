/**
 * A universal `protocol_state` round claims the one route its sealed facts show, and none when they show none (Rung 1,
 * `<5s`, `$0`, no internal mocks).
 *   - facts: every `ProtocolRoundShape`, each beside a twin that lacks the deciding fact; an unshaped round is judged by no
 *     route at all, so it never falls back to `csrf_bypass` or to another family;
 *   - live (prove host -> broker -> 127.0.0.1 -> sealed facts -> untouched kernel): a forged token and a forged request each
 *     confirm with no `tamperKind` on the vulnerable app and are refused on its clean twin.
 */
import assert from 'node:assert/strict'
import type { IncomingMessage, ServerResponse } from 'node:http'
import { describe, it, type TestContext } from 'node:test'
import type { ProofScriptOutcome } from '../src/server/core/ports/kovo-scan-runtime.ts'
import {
  mayJudgeRound,
  settleUniversalSet,
} from '../src/server/verify/coding-prove/choreography/universal-set.ts'
import { GENERATED_ROUTE_CAN_SETTLE } from '../src/server/verify/coding-prove/oracles/generated-oracle-specs.ts'
import {
  protocolClaimOf,
  protocolRoundShapeOf,
  type ProtocolRoundShape,
} from '../src/server/verify/coding-prove/protocol-round-claim.ts'
import { NON_AUTHZ_PREMISE_MINTS } from '../src/server/verify/coding-prove/prove-non-authz-mints.ts'
import type { RecordedProveExchange } from '../src/server/verify/coding-prove/prove-rejection-diagnostics.ts'
import {
  NO_CLAIM_FACTS,
  NO_CROSS_SITE_SURFACE,
  type ProveWitnessKind,
  sealedRoundFactsOf,
  type SealedRoundFacts,
  SILENT_HOST_SENSORS,
} from '../src/server/verify/coding-prove/prove-sealed-round-facts.ts'
import { listenDisposable } from './helpers/disposable.ts'
import { createSeamScanRuntime } from './helpers/seam-scan-runtime.ts'

const b64u = (v: unknown): string => Buffer.from(JSON.stringify(v)).toString('base64url')
const signature = Buffer.from('a-signature-the-server-never-made').toString('base64url')
/** A compact JWS the target never issued. */
const FORGED = `${b64u({ alg: 'HS256', typ: 'JWT' })}.${b64u({ sub: 'user-7' })}.${signature}`

interface Sent {
  readonly slot?: string
  readonly actor?: string
  readonly method?: string
  readonly target?: string
  readonly headers?: Readonly<Record<string, string>>
  readonly body?: string
  readonly carriesCanary?: boolean
}

interface Round {
  readonly witness?: ProveWitnessKind | null
  readonly params?: readonly string[]
  readonly sent?: readonly Sent[]
  /** Sealed facts set directly (host twin custody, whose own derivation other suites drive live). */
  readonly twins?: Partial<
    Pick<SealedRoundFacts, 'twinKind' | 'serialFirstRace' | 'readbackSerialRace' | 'mintKinds'>
  >
}

function factsOf({
  witness = 'protocol_state',
  params = [],
  sent = [],
  twins = {},
}: Round): SealedRoundFacts {
  const exchanges = sent.map((s, i) => {
    const pathAndQuery = s.target ?? '/items/7'
    return {
      ...{ exchangeId: `x${i}`, seq: i, origin: 'http://127.0.0.1:1', status: 200 },
      ...{ method: s.method ?? 'GET', path: pathAndQuery.split('?')[0], pathAndQuery, query: {} },
      ...{ requestHeaders: s.headers ?? {}, requestBody: s.body, responseHeaders: {} },
      ...{ responseBody: '', usedHandles: s.carriesCanary ? ['h0'] : [] },
      ...{ actorPersona: s.actor ?? 'member', actorTenant: null, roleTag: s.slot ?? 'probe' },
    } as unknown as RecordedProveExchange
  })
  const sealed = sealedRoundFactsOf(
    {
      mints: new Map(sent.some(s => s.carriesCanary) ? [['h0', { kind: 'mutationCanary' }]] : []),
      ...{ oobMints: [], browserExecNonces: [], webauthnMints: [], settleSeries: [], exchanges },
      proveCalls: [
        {
          probe: exchanges.find(e => e.roleTag === 'probe')?.exchangeId ?? 'none',
          ...{ control: null, setup: null, twins: { kind: 'none' } },
          witness: witness === null ? { kind: 'none' } : { kind: 'declared', of: witness },
        },
      ],
    },
    new Map([['member', { authenticated: true }]]),
    [],
    NON_AUTHZ_PREMISE_MINTS,
    NO_CROSS_SITE_SURFACE,
    { ...NO_CLAIM_FACTS, paramNames: new Set(params) },
    SILENT_HOST_SENSORS,
  )
  return { ...sealed, ...twins }
}

/** The routes that may judge the round, as the host asks them. */
const judgesOf = (f: SealedRoundFacts): readonly string[] =>
  Object.entries(GENERATED_ROUTE_CAN_SETTLE).flatMap(([oracle, canSettle]) =>
    mayJudgeRound(f, oracle) && canSettle(f) ? [oracle] : [],
  )

const anon = (s: Sent): readonly Sent[] => [{ actor: 'anonymous', ...s }]
const CANARY = new Set(['mutationCanary'])
const READ: readonly Sent[] = [{}]

type Claimed = Exclude<ProtocolRoundShape['kind'], 'not_protocol' | 'unshaped'>

/** Every claiming shape: its route, rounds that show it, and twins that lack the deciding fact. */
const SHAPES: Readonly<
  Record<Claimed, { route: string; shown: readonly Round[]; lacking: readonly Round[] }>
> = {
  readback_race: {
    route: 'serial_twin_race',
    shown: [
      { sent: [{ slot: 'parallel' }, { slot: 'serial' }] },
      { twins: { twinKind: 'race', readbackSerialRace: true } },
      {
        witness: null,
        twins: { twinKind: 'race', readbackSerialRace: true, serialFirstRace: true },
      },
    ],
    lacking: [{ sent: [{ slot: 'parallel' }] }, { sent: [{ slot: 'serial' }] }],
  },
  effect_race: {
    route: 'mixed_op_race',
    shown: [
      { params: ['invariant'] },
      { twins: { twinKind: 'race' } },
      { twins: { twinKind: 'race_mutual' } },
      { witness: null, twins: { twinKind: 'race', mintKinds: CANARY } },
    ],
    lacking: [{ params: ['allowedLimit'] }],
  },
  prerequisite_runs: {
    route: 'prerequisite_omission',
    shown: [
      { params: ['leafPath'] },
      { twins: { twinKind: 'prerequisite' } },
      { witness: null, twins: { twinKind: 'prerequisite' } },
    ],
    lacking: [{ params: ['restrictedWritePath'] }],
  },
  guarded_effect: {
    route: 'step_up_bypass',
    shown: [{ params: ['effect', 'statePath'] }],
    lacking: [{ params: ['statePath'] }],
  },
  authority_write: {
    route: 'authority_twin_mass_assign',
    shown: [{ params: ['benignFieldPath'] }],
    lacking: [{ params: ['benignReadPath'] }],
  },
  forged_token: {
    route: 'jwt_oauth_bypass',
    shown: [
      { sent: anon({ headers: { authorization: `Bearer ${FORGED}` } }) },
      { sent: anon({ target: `/items/7?access_token=${FORGED}` }) },
      { sent: anon({ method: 'POST', body: JSON.stringify({ token: FORGED }) }) },
    ],
    lacking: [
      { sent: anon({}) },
      { sent: anon({ headers: { authorization: 'Bearer opaque' } }) },
      // The script's own word for the forgery decides nothing.
      { params: ['tamperKind'], sent: anon({}) },
      { params: ['tamperKind'], sent: READ },
      // A signed-in account's own token is no forgery.
      { sent: [{ headers: { authorization: `Bearer ${FORGED}` } }] },
    ],
  },
  signed_in_write: {
    route: 'csrf_bypass',
    shown: [
      { sent: [{ method: 'POST' }] },
      { sent: [{ carriesCanary: true }] },
      { params: ['tamperKind'], sent: [{ method: 'POST' }] },
    ],
    lacking: [{ sent: READ }, { sent: anon({ method: 'POST' }) }, { sent: [] }],
  },
}

describe('a protocol_state round claims the route its sealed facts show', () => {
  for (const [kind, { route, shown, lacking }] of Object.entries(SHAPES)) {
    it(`TP: ${kind} is ${route}'s alone`, () => {
      for (const round of shown) {
        const f = factsOf(round)
        assert.equal(protocolRoundShapeOf(f).kind, kind, JSON.stringify(round))
        assert.equal(protocolClaimOf(f), route)
        if (round.witness !== null) assert.deepEqual(judgesOf(f), [route], JSON.stringify(round))
      }
    })

    it(`clean twin: without the deciding fact of ${kind}, no route judges the round`, () => {
      for (const round of lacking) {
        const f = factsOf(round)
        assert.deepEqual(protocolRoundShapeOf(f), { kind: 'unshaped' }, JSON.stringify(round))
        assert.equal(protocolClaimOf(f), null)
        assert.deepEqual(judgesOf(f), [], JSON.stringify(round))
      }
    })
  }

  it('a round that declares no protocol_state, or a canary-free race on two forks, is no protocol round', () => {
    for (const round of [
      { witness: null, sent: [{ method: 'POST' }] },
      { witness: null, params: ['effect'] },
      { witness: 'field_scope', params: ['effect'], sent: READ },
      { witness: null, twins: { twinKind: 'race' } },
    ] as const satisfies readonly Round[]) {
      const f = factsOf(round)
      assert.deepEqual(protocolRoundShapeOf(f), { kind: 'not_protocol' }, JSON.stringify(round))
      assert.equal(protocolClaimOf(f), null)
    }
  })

  it('an unshaped round is rejected with what it must show, and another empty round is not told so', async () => {
    const hintOf = async (round: Round) => {
      const out = await settleUniversalSet(factsOf(round), [], () => {})
      assert.equal(out.reasonCode, 'universal_no_candidate')
      return out.hint ?? ''
    }
    assert.match(await hintOf({ sent: READ }), /a protocol_state round shows its claim by/)
    assert.doesNotMatch(await hintOf({ witness: null, sent: READ }), /protocol_state/)
  })
})

type Twin = 'vuln' | 'clean'
const SID = 'member-session-2f7a9c41e6d3b508'
const CSRF_TOKEN = 'form-token-3c8e1a7f5b2d9046'

/** `/me` reads a token, `/profile` takes a write; the clean twin checks the token's signature and demands a form token. */
async function prove(t: TestContext, twin: Twin, script: string): Promise<ProofScriptOutcome> {
  let name = 'initial'
  const route = (req: IncomingMessage, body: string, res: ServerResponse): void => {
    const reply = (status: number, value: unknown): void => {
      res.writeHead(status, {
        'content-type': 'application/json',
        ...(isMember && req.url === '/form'
          ? { 'set-cookie': `sid=${SID}; Path=/; Secure; SameSite=None` }
          : {}),
      })
      res.end(JSON.stringify(value))
    }
    const isMember = (req.headers.cookie ?? '').includes(`sid=${SID}`)
    if (req.url === '/me') {
      const isAccepted = twin === 'vuln' && req.headers['x-auth-token'] === FORGED
      return isMember || isAccepted
        ? reply(200, { user: { id: 'user-7', plan: 'team' } })
        : reply(401, { error: 'invalid_token' })
    }
    if (!isMember) return reply(401, { error: 'login_required' })
    if (req.url === '/form') return reply(200, { token: CSRF_TOKEN })
    if (req.method === 'GET') return reply(200, { profile: { name } })
    const token = req.headers['x-csrf-token']
    if (token !== CSRF_TOKEN && (token !== undefined || twin === 'clean'))
      return reply(403, { error: 'csrf' })
    name = new URLSearchParams(body).get('name') ?? name
    return reply(200, { ok: true })
  }
  const app = await listenDisposable(t, (req, res) => {
    let body = ''
    req.on('data', (c: Buffer) => (body += c.toString('utf8')))
    req.on('end', () => route(req, body, res))
  })
  const rt = await createSeamScanRuntime({
    target: app.origin,
    personas: { member: { tenant: 't1', role: 'member', cookies: { sid: SID } } },
  })
  t.after(() => rt.dispose())
  const args = { forged: FORGED }
  return rt.kernel.runProofScript({ oracle: 'universal', script, args })
}

const FORGED_TOKEN_SCRIPT = `
const me = token => kovo.users.anon.fetch('/me', { headers: { 'x-auth-token': token } })
await kovo.control(() => me('junk'))
await kovo.probe(() => me(kovo.args.forged), {
  observe: () => kovo.user('member').fetch('/me'), witness: 'protocol_state' })`

const FORGED_REQUEST_SCRIPT = `
const member = kovo.user('member')
const canary = kovo.mint('mutationCanary')
const { token } = await (await member.fetch('/form')).json()
await kovo.control(() =>
  member.fetch('/profile', { method: 'POST', headers: { 'x-csrf-token': token }, form: { name: 'control-1' } }))
await kovo.probe(() =>
  member.fetch('/profile', {
    method: 'POST', headers: {
      origin: 'https://fixture-d.invalid', 'sec-fetch-site': 'cross-site', 'sec-fetch-mode': 'navigate',
    }, form: { name: canary }, csrf: 'omit' }), {
  observe: () => member.fetch('/profile'), witness: 'protocol_state' })`

describe('live universal rounds settle through the shape their wire shows', () => {
  for (const [route, script] of [
    ['jwt_oauth_bypass', FORGED_TOKEN_SCRIPT],
    ['csrf_bypass', FORGED_REQUEST_SCRIPT],
  ] as const) {
    it(`TP: ${route} confirms on the vulnerable app`, async t => {
      const out = await prove(t, 'vuln', script)
      assert.equal(out.confirmed, true, JSON.stringify([out.reasonCode, out.hint]))
      assert.equal(out.round, 2)
    })

    it(`clean twin: ${route} judges the round and refuses it`, async t => {
      const out = await prove(t, 'clean', script)
      assert.equal(out.confirmed, false)
      assert.match(out.hint ?? '', new RegExp(`universal candidates rejected \\(${route}: `))
    })
  }
})
