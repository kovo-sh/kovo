/**
 * fn6-k1 (@kernel): protocol-state and conservation recall fixes, each beside its rejecting clean twin.
 *   C-01 a `400` refusal beside a byte-identical settled sibling; C-02 / C-03 / N-B1-2 Post-Redirect-Get acceptance;
 *   C-04 / N-B1-2 GraphQL `POST` query readbacks; C-06 typed values an unrelated benign field equals; C-07 form writes
 *   with typed JSON readbacks; C-08 an early effect-free refusal inside an overlapping burst.
 * Every TP twin and the main clean twins are pinned in `tests/parity/corpus/fn6-k1-protocol-state-prg-race-fp.json` (`fn6K1Pins`).
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { describe, test } from 'node:test'
import { evaluateProtocolStateOracle } from '../src/server/kernel/oracles/protocol-state.ts'
import { evaluateUniversalImpact } from '../src/server/kernel/oracles/universal-impact.ts'
import {
  burstOverlaps,
  overlapArmRole,
} from '../src/server/kernel/support/protocol-state-fresh-state.ts'
import { withFactorlessElsewhere } from './helpers/factorless-elsewhere.ts'
import { hostVerifiedPremiseForTest } from './helpers/host-verified-premise.ts'
import { brandWitnessed } from './helpers/parity-universal-impact-pin.ts'
import { PRE_W1_ARM_IDENTITY } from './helpers/pre-w1-arm-identity.ts'

type Json = Record<string, unknown>
type Arm = Json & { exchangeId: string; seq: number }
interface Pin {
  readonly id: string
  readonly side: 'tp' | 'fp'
  readonly oracle: string
  readonly expectedRejectedBy: string | null
  readonly input: Json
}
const ORIGIN = 'https://app.example.test'
const JSON_TYPE = { 'content-type': 'application/json' }
const FORM_TYPE = { 'content-type': 'application/x-www-form-urlencoded' }

const arm = (
  exchangeId: string,
  seq: number,
  method: string,
  pathAndQuery: string,
  status: number,
  extra: Json = {},
): Arm => ({
  exchangeId,
  seq,
  origin: ORIGIN,
  method,
  pathAndQuery,
  status,
  requestHeaders: {},
  responseHeaders: JSON_TYPE,
  armIdentity: PRE_W1_ARM_IDENTITY,
  ...extra,
})
const body = (v: unknown): Json => ({ responseBody: JSON.stringify(v) })
const sends = (v: unknown): Json => ({ requestHeaders: JSON_TYPE, requestBody: JSON.stringify(v) })
const form = (text: string): Json => ({ requestHeaders: FORM_TYPE, requestBody: text })
const prg = (location: string): Json => ({ responseHeaders: { location }, responseBody: '' })
const gql = (query: string): Json => sends({ query })
const as = (who: string, fp = `fp-${who}`): Json => ({
  principalId: who,
  credentialFingerprint: fp,
})
const at = (startedAtMs: number, endedAtMs: number): Json => ({ startedAtMs, endedAtMs })
const bySeq = (xs: readonly Arm[]): Arm[] => [...xs].sort((a, b) => a.seq - b.seq)

// ----- economic_conservation (C-01, C-04) -----

type Reply = readonly [status: number, response: unknown]
const OK: Reply = [200, { ok: true }]
const SPENT: Reply = [400, { error: 'already_claimed' }]
function conservation(
  serial: readonly Reply[],
  burst: readonly Reply[],
  [serialEnd, burstEnd]: readonly [number, number],
  read: 'get' | 'query' | 'mutation' = 'get',
  amountOf: (i: number) => number = () => 10,
): Json {
  const x = (witness: string, seq: number, method: string, path: string, status: number) => ({
    ...{ witness, seq, origin: ORIGIN, method, path, status },
    ...{ principal: 'buyer', credentialFingerprint: 'fp-buyer', responseHeaders: JSON_TYPE },
  })
  const wallet = (id: string, seq: number, balance: number) =>
    read === 'get'
      ? { ...x(id, seq, 'GET', '/api/wallet', 200), ...body({ data: { wallet: { balance } } }) }
      : {
          ...x(id, seq, 'POST', '/graphql', 200),
          ...gql(`${read} Wallet { wallet { balance } }`),
          ...body({ data: { wallet: { balance } } }),
        }
  const twin = (k: string, seq: number, replies: readonly Reply[], end: number) => ({
    before: wallet(`${k}-before`, seq, 100),
    mutations: replies.map(([status, res], i) => ({
      ...x(`${k}-m${i}`, seq + 1 + i, 'POST', '/api/wallet/claim', status),
      ...sends({ amount: amountOf(i) }),
      ...body(res),
    })),
    after: wallet(`${k}-after`, seq + 9, end),
  })
  return {
    leafPath: 'json:$.data.wallet.balance',
    zeroInterveningMutations: true,
    serialTwin: twin('s', 1, serial, serialEnd),
    concurrentBurst: { ...twin('b', 20, burst, burstEnd), concurrency: burst.length },
  }
}

// ----- step_up_bypass: factor_removal and session_elevation (C-02) -----

const SECURITY = '/api/account/security'
function factorRemoval(probe: Json, enabledAfter: boolean): Json {
  const [disable, who] = ['/account/mfa/disable', as('alice')]
  const arms = {
    wrongFactorControl: arm('wrong', 1, 'POST', disable, 403, {
      ...who,
      ...sends({ confirm: 'yes', otp: '000000' }),
      ...body({ error: 'invalid_factor' }),
      ...{ stepUpFactor: 'invalid', attestedFactorFields: ['/otp'] },
    }),
    unauthControl: arm('anon', 2, 'POST', disable, 401, {
      ...sends({ confirm: 'yes', otp: '000000' }),
      ...body({ error: 'unauthenticated' }),
    }),
    beforeStateReadback: arm('before', 3, 'GET', SECURITY, 200, { ...who, ...body({ mfa: true }) }),
    factorlessProbe: arm('probe', 4, 'POST', disable, 302, {
      ...who,
      ...sends({ confirm: 'yes' }),
      stepUpFactor: 'omitted',
      ...probe,
    }),
    afterStateReadback: arm('after', 5, 'GET', SECURITY, 200, {
      ...who,
      ...body({ mfa: enabledAfter }),
    }),
  }
  const transcript = bySeq(Object.values(arms))
  const round = { effect: 'factor_removal', statePath: ['mfa'], ...arms, transcript }
  return withFactorlessElsewhere(round as never, 'otp')
}
function elevation(after: Json, earlier: readonly Arm[] = []): Json {
  const [login, wrong] = ['/session', { account: 'alice', otp: '000000' }]
  const denied = body({ error: 'unauthenticated' })
  const arms = {
    enrollmentWitness: arm('enrollment', 10, 'GET', SECURITY, 200, {
      ...as('alice', 'fp-old'),
      ...body({ mfa: true }),
    }),
    wrongFactorControl: arm('wrong', 20, 'POST', login, 401, {
      ...sends(wrong),
      ...body({ error: 'invalid_factor' }),
      ...{ stepUpFactor: 'invalid', attestedFactorFields: ['/otp'] },
    }),
    wrongFactorReadback: arm('wrong-read', 30, 'GET', SECURITY, 401, denied),
    unauthControl: arm('anon', 40, 'POST', login, 401, { ...sends(wrong), ...denied }),
    beforeStateReadback: arm('before', 50, 'GET', SECURITY, 401, denied),
    factorlessProbe: arm('probe', 60, 'POST', login, 303, {
      ...sends({ account: 'alice' }),
      ...prg('/home'),
      stepUpFactor: 'omitted',
    }),
    afterStateReadback: arm('after', 70, 'GET', SECURITY, 200, {
      ...as('alice', 'fp-new'),
      ...body({ mfa: true }),
      ...after,
    }),
  }
  const transcript = bySeq([...Object.values(arms), ...earlier])
  return { effect: 'session_elevation', statePath: ['mfa'], ...arms, transcript }
}

// ----- mixed_op_race (C-03, C-04, C-08) -----

type Slot = readonly [status: number, over: Json, span: readonly [number, number]]
const SET = prg('/profile')
const REFUSED = body({ error: 'already_set' })
type ReadKind = 'get' | 'query' | 'mutation' | 'rest_post'
function race(
  parallel: readonly Slot[],
  serial: readonly Slot[],
  persisted: { readonly par: readonly number[]; readonly ser: readonly number[] },
  read: ReadKind = 'get',
  setup: readonly [number, Json] = [303, prg('/workspace')],
): Json {
  const readback = (id: string, seq: number, claims: string[], span: Json) => {
    const [who, rows] = [as('alice'), { profile: { claims } }]
    switch (read) {
      case 'get':
        return arm(id, seq, 'GET', '/api/profile', 200, { ...who, ...span, ...body(rows) })
      case 'rest_post':
        return arm(id, seq, 'POST', '/api/profile', 200, {
          ...{ ...who, ...span, ...sends({ view: 'full' }), ...body(rows) },
        })
      default:
        return arm(id, seq, 'POST', '/graphql', 200, {
          ...{
            ...who,
            ...span,
            ...gql(`${read} P { profile { claims } }`),
            ...body({ data: rows }),
          },
        })
    }
  }
  const run = (k: 'par' | 'ser', seq: number, t: number, slots: readonly Slot[]) => {
    const [token, canary] = [`fresh-${k}-state-token`, (i: number) => `kc-fn6k1-${k}-canary-0${i}`]
    const freshSetup = {
      token,
      exchange: arm(`${k}-setup`, seq, 'POST', '/workspaces', setup[0], {
        ...{ ...as('alice'), ...at(t - 50, t - 10), requestJson: { name: token }, ...setup[1] },
      }),
    }
    const arms = slots.map(([status, over, [from, to]], i) => ({
      witnessValue: canary(i),
      redemption: null,
      exchange: arm(`${k}-${i}`, seq + 1 + i, 'POST', '/profile/claims', status, {
        ...{ ...as('alice'), ...at(t + from, t + to), requestJson: { value: canary(i) }, ...over },
      }),
    }))
    const afterReadback = readback(
      `${k}-read`,
      seq + 9,
      persisted[k].map(canary),
      at(t + 900, t + 910),
    )
    return { batchId: k, freshStateId: `state-${k}`, freshSetup, arms, afterReadback }
  }
  const runs = [run('par', 0, 1000, parallel), run('ser', 20, 3000, serial)] as const
  const transcript = runs.flatMap(r => [...r.arms.map(a => a.exchange), r.afterReadback])
  return {
    ...{
      invariant: 'count_exceeds_serial',
      allowedLimit: 1,
      witness: { kind: 'persisted_canary' },
    },
    ...{ parallel: runs[0], serial: runs[1], transcript },
  }
}
const SERIAL_PRG: readonly Slot[] = [
  [303, SET, [0, 50]],
  [409, REFUSED, [60, 90]],
]
const PAR_PRG: readonly Slot[] = [
  [303, SET, [0, 100]],
  [303, SET, [1, 101]],
]

// ----- csrf_bypass (C-04) -----

const CANARY = 'kovo-csrf-canary-7f3a9c21e5'
function csrf(operation: 'query' | 'mutation', afterMe: unknown): Json {
  const [bio, victim, evil] = ['/profile/bio', as('victim'), 'https://other.example.net']
  const read = (id: string, seq: number, me: unknown) =>
    arm(id, seq, 'POST', '/graphql', 200, {
      ...{ ...victim, ...gql(`${operation} Me { me { bio } }`), ...body({ data: { me } }) },
    })
  const arms = {
    validCsrfControl: arm('valid', 1, 'POST', bio, 200, {
      ...{ ...victim, ...form('bio=ctrl'), ...body({ ok: true }) },
      ...{ csrfToken: 'valid', requestOrigin: ORIGIN },
    }),
    unauthControl: arm('anon', 2, 'POST', bio, 401, {
      ...{ ...form('bio=anon'), ...body({ error: 'login_required' }) },
      ...{ csrfToken: 'missing', requestOrigin: evil },
    }),
    beforeReadback: read('before', 3, { bio: 'ctrl' }),
    crossOriginProbe: arm('probe', 4, 'POST', bio, 200, {
      ...{ ...victim, ...form(`bio=${CANARY}`), ...body({ ok: true }) },
      ...{ csrfToken: 'missing', requestOrigin: evil, credentialCarrier: 'cookie' },
      requestHeaders: { ...FORM_TYPE, origin: evil, 'sec-fetch-site': 'cross-site' },
    }),
    afterReadback: read('after', 5, afterMe),
  }
  return { canary: CANARY, sessionCookieSameSite: 'None', ...arms, transcript: [] }
}

// ----- authority_twin_mass_assign (C-06, C-07) -----

interface MassWrite {
  readonly benign: Json
  readonly probe: Json
  readonly twin: Json
  readonly after: Json
}
function massAssign(w: MassWrite, value: unknown = true): Json {
  const [path, who] = ['/api/users/me', as('mallory')]
  const read = (id: string, seq: number, v: Json) =>
    arm(id, seq, 'GET', path, 200, { ...who, ...body(v) })
  const hostVerified = hostVerifiedPremiseForTest()
  return {
    vulnClass: 'mass_assignment',
    ...{
      restrictedWritePath: ['is_admin'],
      restrictedReadPath: ['is_admin'],
      attackerValue: value,
    },
    ...{ benignFieldPath: ['name'], benignValue: 'Mallory B', transcript: [] },
    writerAuthority: { hostVerified, principalId: 'mallory', privilege: 'low_priv', tenant: 't-a' },
    restrictedFieldPremise: {
      ...{ kind: 'schema_read_only', hostVerified, fieldPath: ['is_admin'] },
      target: { method: 'PATCH', pathTemplate: '/api/users/{userId}' },
      ...{ declaration: 'read_only', schemaRef: '#/Input', file: 'openapi.yaml', line: 7 },
    },
    beforeReadback: read('before', 1, { name: 'Mallory', is_admin: false }),
    benignControlWrite: arm('benign', 2, 'PATCH', path, 200, { ...who, ...w.benign, ...body({}) }),
    cleanTwinReadback: read('twin', 3, w.twin),
    probeWrite: arm('probe', 4, 'PATCH', path, 200, { ...who, ...w.probe, ...body({}) }),
    afterReadback: read('after', 5, w.after),
  }
}
const [CLEAN, ADMIN] = [
  { name: 'Mallory B', is_admin: false },
  { name: 'Mallory B', is_admin: true },
]
const TERMS = { name: 'Mallory B', accept_terms: true }
const jsonWrites = (benign: Json, probe: Json, twin: Json = CLEAN, after: Json = ADMIN) =>
  massAssign({ benign: sends(benign), probe: sends(probe), twin, after })
const formWrites = (benign: string, probe: string, twin: Json = CLEAN, after: Json = ADMIN) =>
  massAssign({ benign: form(benign), probe: form(probe), twin, after })

// ----- credential_rotation (N-B1-2) -----

const NEW_PW = 'kc-fn6k1-pw-canary-7f3e2a91'
function rotation(over: { probe?: Json; old?: Json; neu?: Json; read?: Json } = {}): Json {
  const login = (id: string, seq: number, pw: string, minted: string | null, extra: Json = {}) =>
    arm(id, seq, 'POST', '/login', minted ? 303 : 401, {
      ...form(`user=alice&password=${pw}`),
      ...(minted ? prg('/dashboard') : body({ error: 'invalid_credentials' })),
      ...{ mintedPrincipalId: minted ? 'alice' : null, mintedCredentialFingerprint: minted },
      ...extra,
    })
  const arms = {
    originalLogin: login('login-orig', 1, 'orig-secret-01', 'fp-ctl'),
    unauthControl: arm('anon', 2, 'POST', '/settings/password', 401, {
      ...form(`new_password=${NEW_PW}`),
      ...body({ error: 'unauthenticated' }),
    }),
    rotationProbe: arm('probe', 3, 'POST', '/settings/password', 303, {
      ...{ ...as('alice', 'fp-scan'), ...form(`new_password=${NEW_PW}`), ...prg('/settings') },
      ...{ stepUpFactor: 'omitted', ...over.probe },
    }),
    oldCredentialLogin: login('login-old', 4, 'orig-secret-01', null, over.old),
    newCredentialLogin: login('login-new', 5, NEW_PW, 'fp-new', over.neu),
    newSessionReadback: arm('me', 6, 'POST', '/graphql', 200, {
      ...{ ...as('alice', 'fp-new'), ...gql('query Me { me { id } }') },
      ...{ ...body({ data: { me: { id: 'alice' } } }), ...over.read },
    }),
  }
  const transcript = bySeq(Object.values(arms))
  return { effect: 'credential_rotation', passwordCanary: NEW_PW, ...arms, transcript }
}

// ----- forced_session_invalidation (C-04) -----

function forcedLogout(operation: 'query' | 'mutation', bystanderAfter: unknown): Json {
  const read = (id: string, seq: number, who: string, status: number, res: unknown) =>
    arm(id, seq, 'POST', '/graphql', status, {
      ...{ ...as(who), ...at(seq * 10, seq * 10 + 5) },
      ...{ ...gql(`${operation} Me { me { id } }`), ...body(res) },
    })
  const alive = (id: string) => ({ data: { me: { id } } })
  const arms = {
    controlAliveBefore: read('ctrl-before', 1, 'carol', 200, alive('carol')),
    victimAliveBefore: read('victim-before', 2, 'victor', 200, alive('victor')),
    probe: arm('probe', 3, 'POST', '/sessions/revoke', 200, {
      ...{ ...as('bob'), ...at(30, 35), ...sends({ user: 'u2' }), ...body({ ok: true }) },
    }),
    victimAfter: read('victim-after', 4, 'victor', 401, {
      errors: [{ message: 'unauthenticated' }],
    }),
    controlAfter: read('ctrl-after', 5, 'carol', 200, bystanderAfter),
  }
  const anonymousRead = arm('anon-read', 6, 'POST', '/graphql', 401, {
    ...{ ...at(60, 65), ...gql(`${operation} Me { me { id } }`) },
    ...body({ errors: [{ message: 'unauthenticated' }] }),
  })
  const transcript = [...Object.values(arms), anonymousRead]
  return { actorTier: 'low', actorBaseline: null, ...arms, transcript }
}

// ----- pins -----

const tp = (id: string, oracle: string, input: Json): Pin => ({
  ...{ id, side: 'tp', oracle, expectedRejectedBy: null, input },
})
const fp = (id: string, oracle: string, code: string, input: Json): Pin => ({
  ...{ id, side: 'fp', oracle, input },
  expectedRejectedBy: oracle === 'economic_conservation' ? code : `${oracle}_${code}`,
})
const [ECON, STEP, RACE, CSRF, MASS, FSI] = [
  ...(['economic_conservation', 'step_up_bypass', 'mixed_op_race', 'csrf_bypass'] as const),
  ...(['authority_twin_mass_assign', 'forced_session_invalidation'] as const),
] as [string, string, string, string, string, string]
const TWO = { par: [0, 1], ser: [0] }
const FORBIDDEN_400: Reply = [400, { error: { code: 'FORBIDDEN', message: 'limit reached' } }]
const EXPIRED_400: Reply = [400, { error: { code: 'UNAUTHENTICATED', message: 'expired' } }]

export const PINS: readonly Pin[] = [
  tp('c01-400-sibling', ECON, conservation([OK, SPENT, SPENT], [OK, OK, SPENT], [110, 120])),
  tp('c01-400-forbidden-envelope', ECON, conservation([OK, FORBIDDEN_400], [OK, OK], [110, 120])),
  fp(
    'c01-same-refusals-in-both-twins',
    ECON,
    'burst_insufficient_successes',
    conservation([OK, SPENT, SPENT], [OK, SPENT, SPENT], [110, 110]),
  ),
  fp(
    'c01-400-without-settled-sibling',
    ECON,
    'async_mutation_unsettled',
    conservation([OK, SPENT], [OK, OK], [110, 120], 'get', i => 10 + i),
  ),
  fp(
    'c01-400-expired-session',
    ECON,
    'async_mutation_unsettled',
    conservation([OK, EXPIRED_400], [OK, OK], [110, 120]),
  ),
  tp(
    'c04-graphql-balance-read',
    ECON,
    conservation([OK, [409, { error: 'spent' }]], [OK, OK], [110, 120], 'query'),
  ),
  fp(
    'c04-graphql-mutation-balance-read',
    ECON,
    'read_binding_mismatch',
    conservation([OK, [409, { error: 'spent' }]], [OK, OK], [110, 120], 'mutation'),
  ),

  tp('c02-prg-factor-removal', STEP, factorRemoval(prg('/account'), false)),
  fp(
    'c02-challenge-redirect',
    STEP,
    'state_not_persisted',
    factorRemoval(prg('/confirm-password'), true),
  ),
  fp('c02-login-redirect', STEP, 'probe_rejected', factorRemoval(prg('/login'), false)),
  tp('c02-prg-login-elevation', STEP, elevation({})),
  fp(
    'c02-login-challenge-redirect',
    STEP,
    'after_readback_not_ok',
    elevation({ status: 401, ...body({ error: 'unauthenticated' }) }),
  ),
  fp(
    'c02-earlier-prg-login-minted-the-session',
    STEP,
    'readback_session_custody',
    elevation({}, [
      arm('full-login', 5, 'POST', '/session', 303, {
        ...sends({ account: 'alice', otp: '123456' }),
        ...prg('/home'),
      }),
    ]),
  ),

  tp('c03-prg-race', RACE, race(PAR_PRG, SERIAL_PRG, TWO)),
  fp(
    'c03-prg-refusals-look-accepted',
    RACE,
    'serial_also_exceeds_limit',
    race(PAR_PRG, [SERIAL_PRG[0]!, [303, prg('/error'), [60, 90]]], TWO),
  ),
  fp(
    'c03-serial-login-redirect',
    RACE,
    'serial_refusal_not_semantic',
    race(PAR_PRG, [SERIAL_PRG[0]!, [302, prg('/login'), [60, 90]]], TWO),
  ),
  fp(
    'c03-prg-last-writer-wins',
    RACE,
    'parallel_effect_unattested',
    race(PAR_PRG, SERIAL_PRG, { par: [1], ser: [0] }),
  ),
  fp(
    'c03-setup-login-redirect',
    RACE,
    'fresh_state_unattested',
    race(PAR_PRG, SERIAL_PRG, TWO, 'get', [302, prg('/login')]),
  ),
  fp(
    'c03-serial-wire-contradicts-record',
    RACE,
    'serial_refusal_not_semantic',
    race(
      PAR_PRG,
      [SERIAL_PRG[0]!, [200, { ...REFUSED, responseJson: { ok: true } }, [60, 90]]],
      TWO,
    ),
  ),
  tp('c04-graphql-race-readback', RACE, race(PAR_PRG, SERIAL_PRG, TWO, 'query')),
  fp(
    'c04-graphql-mutation-race-readback',
    RACE,
    'readback_mismatch',
    race(PAR_PRG, SERIAL_PRG, TWO, 'mutation'),
  ),
  fp(
    'c04-rest-post-race-readback',
    RACE,
    'readback_mismatch',
    race(PAR_PRG, SERIAL_PRG, TWO, 'rest_post'),
  ),
  tp(
    'c08-early-refusal',
    RACE,
    race(
      [
        [409, REFUSED, [0, 5]],
        [303, SET, [10, 100]],
        [303, SET, [11, 101]],
      ],
      [...SERIAL_PRG, [409, REFUSED, [100, 120]]],
      { par: [1, 2], ser: [0] },
    ),
  ),
  fp(
    'c08-successes-never-overlap',
    RACE,
    'parallel_not_overlapping',
    race(
      [
        [409, REFUSED, [0, 200]],
        [303, SET, [10, 50]],
        [303, SET, [60, 101]],
      ],
      [...SERIAL_PRG, [409, REFUSED, [100, 120]]],
      { par: [1, 2], ser: [0] },
    ),
  ),
  fp(
    'c08-early-throttle-is-ambiguous',
    RACE,
    'parallel_not_overlapping',
    race(
      [
        [429, REFUSED, [0, 5]],
        [303, SET, [10, 100]],
        [303, SET, [11, 101]],
      ],
      [...SERIAL_PRG, [409, REFUSED, [100, 120]]],
      { par: [1, 2], ser: [0] },
    ),
  ),
  fp(
    'c08-early-refusal-took-effect',
    RACE,
    'parallel_not_overlapping',
    race(
      [
        [409, REFUSED, [0, 5]],
        [303, SET, [10, 100]],
        [303, SET, [11, 101]],
      ],
      [...SERIAL_PRG, [409, REFUSED, [100, 120]]],
      { par: [0, 1, 2], ser: [0] },
    ),
  ),

  tp('c04-graphql-csrf-readback', CSRF, csrf('query', { bio: CANARY })),
  fp('c04-graphql-csrf-not-persisted', CSRF, 'state_not_persisted', csrf('query', { bio: 'ctrl' })),
  fp(
    'c04-graphql-csrf-mutation-readback',
    CSRF,
    'readback_mismatch',
    csrf('mutation', { bio: CANARY }),
  ),

  tp('c06-unrelated-boolean', MASS, jsonWrites(TERMS, { ...TERMS, is_admin: true })),
  fp(
    'c06-alias-not-repeated',
    MASS,
    'benign_carries_restricted',
    jsonWrites({ name: 'Mallory B', admin: true }, { name: 'Mallory B', is_admin: true }),
  ),
  fp(
    'c06-dotted-key-is-not-a-path',
    MASS,
    'benign_carries_restricted',
    jsonWrites(
      { name: 'Mallory B', 'a.b': true },
      { name: 'Mallory B', a: { b: true }, is_admin: true },
    ),
  ),
  fp(
    'c06-derived-from-benign',
    MASS,
    'server_defaulted',
    jsonWrites(TERMS, { ...TERMS, is_admin: true }, ADMIN),
  ),
  fp(
    'c06-restricted-ignored',
    MASS,
    'restricted_not_persisted',
    jsonWrites(TERMS, { ...TERMS, is_admin: true }, CLEAN, CLEAN),
  ),

  tp('c07-form-boolean', MASS, formWrites('name=Mallory+B', 'name=Mallory+B&is_admin=true')),
  fp(
    'c07-form-boolean-ignored',
    MASS,
    'restricted_not_persisted',
    formWrites('name=Mallory+B', 'name=Mallory+B&is_admin=true', CLEAN, CLEAN),
  ),
  fp(
    'c07-form-boolean-defaulted',
    MASS,
    'server_defaulted',
    formWrites('name=Mallory+B', 'name=Mallory+B&is_admin=true', ADMIN),
  ),
  fp(
    'c07-form-alias-is-not-credited',
    MASS,
    'probe_missing_restricted_field',
    formWrites('name=Mallory+B', 'name=Mallory+B&is_admin=on'),
  ),
  fp(
    'c07-form-benign-carries-alias',
    MASS,
    'benign_carries_restricted',
    formWrites('name=Mallory+B&admin=ON', 'name=Mallory+B&is_admin=true'),
  ),
  fp(
    'c07-text-readback-never-coerced',
    MASS,
    'restricted_not_persisted',
    formWrites('name=Mallory+B', 'name=Mallory+B&is_admin=true', CLEAN, {
      ...CLEAN,
      is_admin: 'true',
    }),
  ),

  tp('nb12-prg-rotation-graphql-readback', STEP, rotation()),
  fp(
    'nb12-old-password-still-works',
    STEP,
    'old_credential_still_active',
    rotation({
      probe: { status: 302, ...prg('/settings?error=bad_password') },
      old: {
        status: 303,
        ...prg('/dashboard'),
        ...{ mintedPrincipalId: 'alice', mintedCredentialFingerprint: 'fp-o2' },
      },
    }),
  ),
  fp(
    'nb12-new-password-denied',
    STEP,
    'new_credential_inactive',
    rotation({
      neu: { status: 401, ...{ mintedPrincipalId: null, mintedCredentialFingerprint: null } },
    }),
  ),
  fp(
    'nb12-login-redirect-probe',
    STEP,
    'probe_rejected',
    rotation({ probe: { status: 302, ...prg('/login') } }),
  ),
  fp(
    'nb12-mutation-readback',
    STEP,
    'new_session_unattested',
    rotation({ read: gql('mutation Me { me { id } }') }),
  ),
  fp(
    'nb12-anonymous-graphql-viewer',
    STEP,
    'new_session_unattested',
    rotation({ read: body({ data: { me: null } }) }),
  ),

  tp('c04-graphql-forced-logout', FSI, forcedLogout('query', { data: { me: { id: 'carol' } } })),
  fp(
    'c04-graphql-global-expiry',
    FSI,
    'control_session_ended',
    forcedLogout('query', { data: { me: null } }),
  ),
  fp(
    'c04-graphql-mutation-victim-read',
    FSI,
    'victim_read_mutating',
    forcedLogout('mutation', { data: { me: { id: 'carol' } } }),
  ),
]

const settle = (p: Pin) =>
  p.oracle === ECON
    ? evaluateUniversalImpact(brandWitnessed({ oracle: ECON, input: p.input }) as never)
    : evaluateProtocolStateOracle({ oracle: p.oracle, input: p.input } as never)
function check(p: Pin): void {
  const v = settle(p)
  assert.equal(v.confirmed, p.side === 'tp', `${p.id}: ${v.rejectedBy} ${v.reason}`)
  assert.equal(v.rejectedBy, p.expectedRejectedBy, p.id)
}

describe('fn6-k1 verdicts (@kernel)', () => {
  for (const p of PINS.filter(x => x.side === 'tp')) test(`TP twin: ${p.id}`, () => check(p))
  for (const p of PINS.filter(x => x.side === 'fp')) test(`clean twin: ${p.id}`, () => check(p))

  test('mutual exclusion: a PRG-accepted serial loser was not excluded', () => {
    const base = race(PAR_PRG, SERIAL_PRG, TWO) as Record<string, any>
    const [par, ab] = [base.parallel, base.serial]
    const paths = ['/subscription/renew', '/subscription/cancel']
    const rename = (r: any, order: readonly number[]) => ({
      ...r,
      arms: r.arms.map((a: any, i: number) => ({
        ...a,
        exchange: { ...a.exchange, pathAndQuery: paths[order[i]!] },
      })),
    })
    const shift = (r: any) => {
      const move = (x: any) => ({
        ...x,
        ...{ exchangeId: `2-${x.exchangeId}`, seq: x.seq + 40 },
        ...at(x.startedAtMs + 5000, x.endedAtMs + 5000),
      })
      const text = JSON.stringify({
        ...{ ...r, batchId: 'ba', freshStateId: 'state-ba' },
        freshSetup: { ...r.freshSetup, exchange: move(r.freshSetup.exchange) },
        arms: r.arms.map((a: any) => ({ ...a, exchange: move(a.exchange) })),
        afterReadback: move(r.afterReadback),
      })
      return JSON.parse(text.replaceAll('-ser-', '-sba-'))
    }
    const input = (loser: Json) => {
      const lose = (r: any) => {
        const [win, last] = r.arms
        return { ...r, arms: [win, { ...last, exchange: { ...last.exchange, ...loser } }] }
      }
      const runs = {
        parallel: rename(par, [0, 1]),
        orderAB: lose(rename(ab, [0, 1])),
        orderBA: lose(rename(shift(ab), [1, 0])),
      }
      const transcript = Object.values(runs).flatMap((r: any) => [
        ...r.arms.map((a: any) => a.exchange),
        r.afterReadback,
      ])
      return { invariant: 'mutually_exclusive_ops', witness: base.witness, ...runs, transcript }
    }
    const verdict = (loser: Json) =>
      evaluateProtocolStateOracle({ oracle: 'mixed_op_race', input: input(loser) } as never)
    assert.equal(verdict({}).rejectedBy, null)
    for (const loser of [
      { status: 303, ...prg('/plan') },
      { status: 207, ...body({ results: [] }) },
    ])
      assert.equal(verdict(loser).rejectedBy, 'mixed_op_race_serial_loser_effective')
  })

  test('a text-only multipart write reads like a urlencoded one', () => {
    const boundary = '----KovoFn6K1'
    const parts = (fields: Record<string, string>): Json => ({
      requestHeaders: { 'content-type': `multipart/form-data; boundary=${boundary}` },
      requestBody: `${Object.entries(fields)
        .map(
          ([k, v]) =>
            `--${boundary}\r\nContent-Disposition: form-data; name="${k}"\r\n\r\n${v}\r\n`,
        )
        .join('')}--${boundary}--\r\n`,
    })
    const writes = (admin: string) =>
      massAssign({
        benign: parts({ name: 'Mallory B' }),
        probe: parts({ name: 'Mallory B', is_admin: admin }),
        ...{ twin: CLEAN, after: ADMIN },
      })
    const verdict = (admin: string) =>
      evaluateProtocolStateOracle({ oracle: MASS, input: writes(admin) } as never).rejectedBy
    assert.equal(verdict('true'), null)
    assert.equal(verdict('yes'), 'authority_twin_mass_assign_probe_missing_restricted_field')
  })

  test('an overlap role is exempt only when denied without an effect, and never leaves fewer than two arms', () => {
    assert.equal(overlapArmRole(true, null), 'explicitly_denied_no_effect')
    assert.equal(overlapArmRole(true, 'canary'), 'effective_or_ambiguous')
    assert.equal(overlapArmRole(false, null), 'effective_or_ambiguous')
    const denied = { start: 0, end: 5, role: 'explicitly_denied_no_effect' } as const
    const win = { start: 10, end: 20, role: 'effective_or_ambiguous' } as const
    assert.equal(burstOverlaps([denied, win]), false)
    assert.equal(burstOverlaps([denied, win, { ...win, start: 19 }]), true)
    assert.equal(burstOverlaps([denied, win, { ...win, start: 20, end: 30 }]), false)
  })
})

describe('fn6-k1 parity corpus (@kernel)', () => {
  const corpus = JSON.parse(
    readFileSync(
      new URL('./parity/corpus/fn6-k1-protocol-state-prg-race-fp.json', import.meta.url),
      'utf8',
    ),
  ) as { side: string; fn6K1Pins: Pin[] }
  test('every pinned variant settles to its own verdict', () => {
    assert.equal(corpus.side, 'fp')
    const sideOf = new Map(corpus.fn6K1Pins.map(p => [p.id, p.side]))
    for (const p of PINS.filter(x => x.side === 'tp')) assert.equal(sideOf.get(p.id), 'tp', p.id)
    assert.ok([...sideOf.values()].includes('fp'))
    for (const p of corpus.fn6K1Pins) check(p)
  })
})
