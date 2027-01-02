/**
 * SEVEN-LINK-RECALL-KERNEL Slice 2 (@kernel): paired TP + rejecting FP cases for three zero-FP recall unlocks.
 *   - K3 `canaryReadbackDelta` (`protocol-state-readback.ts`): a non-HTML JSON array readback pair credits an exact
 *     canary leaf; a failure envelope at any depth, an empty after list or a substring-only hit never does.
 *   - K11 `mixed_op_race` (`protocol-state-mixed-race.ts`): `count_exceeds_serial` binds one target per run and one
 *     origin + method across runs, so a route carrying each run's own attested fresh-state token confirms; mixed
 *     parallel ids, a distinct route or a run carrying the peer run's token never does.
 *   - K13 `browser_sso` 3A (`browser-sso.ts`): a lossless flat string-valued `application/json` redemption body reads
 *     as parameters; `code_verifier`, a `Code` / `code` case collision or a nested value never confirms.
 * Every `tests/parity/corpus/r305-seven-link-s2-*-fp.json` pin replays here against the real oracle.
 */
import assert from 'node:assert/strict'
import { readdirSync, readFileSync } from 'node:fs'
import { describe, it } from 'node:test'

import {
  evaluateBrowserSso,
  type BrowserSsoInput,
} from '../src/server/kernel/oracles/browser-sso.ts'
import {
  evaluateCsrfBypass,
  evaluateMixedOpRace,
  type CsrfBypassInput,
  type MixedOpRaceInput,
  type ProtocolExchange,
  type ProtocolStateVerdict,
} from '../src/server/kernel/oracles/protocol-state.ts'
import { type MixedRaceRun } from '../src/server/kernel/oracles/protocol-state-mixed-race.ts'
import { canaryReadbackDelta } from '../src/server/kernel/oracles/protocol-state-readback.ts'

type Ex = { -readonly [K in keyof ProtocolExchange]: ProtocolExchange[K] } & {
  requestJson?: unknown
  responseJson?: unknown
  requestHeaders?: Record<string, string>
}
const ORIGIN = 'https://app-a.example.test'

// ------------------------------------------------------------------------------------------------ K3 readback

const RB_CANARY = 'kovo-s2-list-canary-4b7e9d21'
const body = (json: unknown, isHtml = false) => ({ text: JSON.stringify(json), json, isHtml })

function csrfListInput(
  afterRows: unknown,
  beforeRows: unknown = [{ bio: 'ctrl' }],
): CsrfBypassInput {
  const p = '/api/v1/notes'
  const ex = (id: string, seq: number, method: string, status: number, extra: Partial<Ex>): Ex => ({
    exchangeId: id,
    seq,
    origin: ORIGIN,
    method,
    pathAndQuery: p,
    status,
    requestHeaders: {},
    ...extra,
  })
  const victim = { principalId: 'victim', credentialFingerprint: 'fp-victim' }
  return {
    canary: RB_CANARY,
    validCsrfControl: ex('csrf-valid', 1, 'POST', 200, {
      ...victim,
      csrfToken: 'valid',
      requestOrigin: ORIGIN,
      requestJson: { bio: 'ctrl' },
      responseJson: { ok: true },
    }),
    unauthControl: ex('csrf-unauth', 2, 'POST', 401, {
      csrfToken: 'missing',
      requestOrigin: 'https://evil.example.net',
      requestJson: { bio: 'anon' },
      responseJson: { error: 'login_required' },
    }),
    beforeReadback: ex('csrf-before', 3, 'GET', 200, {
      principalId: 'victim',
      responseJson: beforeRows,
    }),
    crossOriginProbe: ex('csrf-probe', 4, 'POST', 200, {
      ...victim,
      credentialCarrier: 'cookie',
      csrfToken: 'missing',
      requestOrigin: 'https://evil.example.net',
      requestHeaders: {
        origin: 'https://evil.example.net',
        'sec-fetch-site': 'cross-site',
        'content-type': 'application/x-www-form-urlencoded',
      },
      requestJson: { bio: RB_CANARY },
      responseJson: { ok: true },
    }),
    afterReadback: ex('csrf-after', 5, 'GET', 200, {
      principalId: 'victim',
      responseJson: afterRows,
    }),
    transcript: [],
    sessionCookieSameSite: 'None',
  } as unknown as CsrfBypassInput
}

/** K3 rejecting FP variants: after rows (and optional before rows) plus the expected reject code. */
const K3_FP: ReadonlyArray<readonly [string, unknown, unknown, string]> = [
  ['success-false-envelope', [{ success: false, v: RB_CANARY }], [], 'readback_failed'],
  ['nested-error-object', [{ data: { error: 'denied', v: RB_CANARY } }], [], 'readback_failed'],
  [
    'nested-errors-list',
    [{ id: 1, meta: [{ errors: ['x'] }], bio: RB_CANARY }],
    [],
    'readback_failed',
  ],
  ['substring-only', [{ bio: `note ${RB_CANARY} text` }], [], 'state_not_persisted'],
  ['before-not-array', [{ bio: RB_CANARY }], { items: [] }, 'readback_failed'],
  ['after-empty', [], [], 'readback_failed'],
  ['canary-preexisting', [{ bio: RB_CANARY }], [{ bio: RB_CANARY }], 'canary_preexisting'],
]

describe('K3: non-HTML JSON array readback (@kernel)', () => {
  it('TP: an exact canary leaf in a fresh list readback confirms through csrf_bypass', () => {
    const v = evaluateCsrfBypass(csrfListInput([{ bio: 'ctrl' }, { bio: RB_CANARY }]))
    assert.equal(v.confirmed, true, JSON.stringify(v))
    assert.deepEqual(canaryReadbackDelta(body([]), body([{ bio: RB_CANARY }]), RB_CANARY), [
      '0.bio',
    ])
  })
  for (const [name, after, before, code] of K3_FP) {
    it(`FP: ${name} rejects (${code})`, () => {
      assert.equal(canaryReadbackDelta(body(before), body(after), RB_CANARY), code)
      const v = evaluateCsrfBypass(csrfListInput(after, before))
      assert.equal(v.confirmed, false)
    })
  }
  it('FP: an HTML-flagged JSON array never credits', () => {
    const after = body([{ bio: RB_CANARY }], true)
    assert.equal(canaryReadbackDelta(body([]), after, RB_CANARY), 'readback_failed')
    assert.equal(
      canaryReadbackDelta(body([], true), body([{ bio: RB_CANARY }]), RB_CANARY),
      'readback_failed',
    )
  })
})

// ------------------------------------------------------------------------------------------------ K11 mixed race

type RaceShape = 'tp' | 'mixed_parallel_ids' | 'distinct_route' | 'fresh_state_reused'
/** Each run's server-minted fresh-state id (a UUID: an id-shaped route segment, so operation identity templatizes it). */
const FRESH_IDS: Readonly<Record<string, string>> = {
  par: '5b1e7c9a-2d4f-4a8b-9c3e-1f6a0d2b7e41',
  ser: '8c3d2e1f-7a6b-4c5d-8e9f-0a1b2c3d4e5f',
  other: '1d2e3f4a-5b6c-4d7e-8f9a-0b1c2d3e4f5a',
}
const tokenOf = (batch: string) => FRESH_IDS[batch]!
const CP = ['kc-s2-par-canary-01', 'kc-s2-par-canary-02']
const CS = ['kc-s2-ser-canary-01', 'kc-s2-ser-canary-02']

function raceEx(
  id: string,
  seq: number,
  method: string,
  path: string,
  status: number,
  req: unknown,
  res: unknown,
  t: [number, number],
): Ex {
  return {
    exchangeId: id,
    seq,
    origin: ORIGIN,
    method,
    pathAndQuery: path,
    status,
    principalId: 'alice',
    credentialFingerprint: 'fp-alice',
    requestJson: req,
    responseJson: res,
    startedAtMs: t[0],
    endedAtMs: t[1],
  }
}

function tokenRouteRaceInput(shape: RaceShape): MixedOpRaceInput {
  const claimPath = (tok: string, leaf = 'claims') => `/api/v1/states/${tok}/${leaf}`
  const claim = (
    id: string,
    seq: number,
    path: string,
    c: string,
    status: number,
    t: [number, number],
  ) =>
    raceEx(
      id,
      seq,
      'POST',
      path,
      status,
      { value: c },
      status < 300 ? { ok: true } : { error: 'set' },
      t,
    )
  const read = (id: string, seq: number, values: string[], t: [number, number]) =>
    raceEx(id, seq, 'GET', '/api/v1/profile', 200, undefined, { claims: values }, t)
  const setup = (batch: string, seq: number, t: [number, number]) => ({
    exchange: raceEx(
      `${batch}-fresh`,
      seq,
      'POST',
      '/api/v1/fresh-state',
      201,
      {},
      { token: tokenOf(batch) },
      t,
    ),
    token: tokenOf(batch),
  })
  const [pt, st] = [tokenOf('par'), tokenOf('ser')]
  const p2 = shape === 'mixed_parallel_ids' ? claimPath(tokenOf('other')) : claimPath(pt)
  const serTok = shape === 'fresh_state_reused' ? pt : st
  const serLeaf = shape === 'distinct_route' ? 'votes' : 'claims'
  const parallel: MixedRaceRun = {
    batchId: 'par',
    freshStateId: 'fresh-par',
    freshSetup: setup('par', 0, [900, 950]),
    arms: [
      {
        exchange: claim('p1', 1, claimPath(pt), CP[0]!, 200, [1000, 1100]),
        witnessValue: CP[0]!,
        redemption: null,
      },
      {
        exchange: claim('p2', 2, p2, CP[1]!, 200, [1001, 1101]),
        witnessValue: CP[1]!,
        redemption: null,
      },
    ],
    afterReadback: read('p-rb', 3, CP, [1200, 1210]),
  }
  const serial: MixedRaceRun = {
    batchId: 'ser',
    freshStateId: 'fresh-ser',
    freshSetup: setup('ser', 3, [1900, 1950]),
    arms: [
      {
        exchange: claim('s1', 4, claimPath(serTok, serLeaf), CS[0]!, 200, [2000, 2050]),
        witnessValue: CS[0]!,
        redemption: null,
      },
      {
        exchange: claim('s2', 5, claimPath(serTok, serLeaf), CS[1]!, 409, [2100, 2150]),
        witnessValue: CS[1]!,
        redemption: null,
      },
    ],
    afterReadback: read('s-rb', 6, [CS[0]!], [2200, 2210]),
  }
  const transcript = [parallel, serial]
    .flatMap(r => [...r.arms.map(a => a.exchange), r.afterReadback!])
    .sort((a, b) => a.seq - b.seq)
  return {
    invariant: 'count_exceeds_serial',
    allowedLimit: 1,
    witness: { kind: 'persisted_canary' },
    parallel,
    serial,
    transcript,
  } as MixedOpRaceInput
}

const K11_FP: ReadonlyArray<readonly [RaceShape, string]> = [
  ['mixed_parallel_ids', 'target_mismatch'],
  ['distinct_route', 'twin_request_mismatch'],
  ['fresh_state_reused', 'fresh_state_reused'],
]

describe('K11: per-run sameTarget mixed-race binding (@kernel)', () => {
  it('TP: each run on its own fresh-state token route confirms count_exceeds_serial', () => {
    const v = evaluateMixedOpRace(tokenRouteRaceInput('tp'))
    assert.equal(v.confirmed, true, JSON.stringify(v))
  })
  for (const [shape, code] of K11_FP) {
    it(`FP: ${shape} rejects (${code})`, () => {
      const v = evaluateMixedOpRace(tokenRouteRaceInput(shape))
      assert.equal(v.confirmed, false)
      assert.equal(v.rejectedBy, `mixed_op_race_${code}`, JSON.stringify(v))
    })
  }
  it('FP: a serial run on another HTTP method or origin rejects (twin identity / fresh-state custody)', () => {
    for (const [patch, code] of [
      [{ method: 'PUT' }, 'twin_request_mismatch'],
      [{ origin: 'https://app-b.example.test' }, 'fresh_state_unattested'],
    ] as const) {
      const input = tokenRouteRaceInput('tp') as Extract<
        MixedOpRaceInput,
        { invariant: 'count_exceeds_serial' }
      >
      const arms = input.serial.arms.map(a => ({ ...a, exchange: { ...a.exchange, ...patch } }))
      const v = evaluateMixedOpRace({ ...input, serial: { ...input.serial, arms } })
      assert.equal(v.confirmed, false)
      assert.equal(v.rejectedBy, `mixed_op_race_${code}`, JSON.stringify(patch))
    }
  })
})

// ------------------------------------------------------------------------------------------------ K13 browser SSO

const RP = 'https://app-b.example.test'
const ARTIFACT = 'ac_Zr8Kq3Lm9Tx2Vb7Np4'
const SSO_CANARY = 'vpc_7Qm2Lx9Rt4Kz8WbN3'
type SsoShape =
  | 'tp'
  | 'code_verifier'
  | 'case_collision'
  | 'nested_object'
  | 'numeric_leaf'
  | 'escaped_canary_echo'

function jsonSsoInput(shape: SsoShape): BrowserSsoInput {
  const lines = [{ name: 'content-type', value: 'application/json' }]
  const head = {
    grant_type: 'authorization_code',
    redirect_uri: 'https://receiver.example.invalid/cb',
  }
  const redeemText = {
    tp: JSON.stringify({ ...head, code: ARTIFACT }),
    code_verifier: JSON.stringify({
      ...head,
      code: ARTIFACT,
      code_verifier: 'pkce-verifier-0f9e8d7c6b5a',
    }),
    case_collision: `{"grant_type":"authorization_code","Code":"stale-code-1a2b3c4d","code":"${ARTIFACT}"}`,
    nested_object: JSON.stringify({ ...head, code: ARTIFACT, client: { id: 'web' } }),
    numeric_leaf: JSON.stringify({ ...head, code: ARTIFACT, nonce: 7 }),
    escaped_canary_echo: `{"grant_type":"authorization_code","code":"${ARTIFACT}","state":"\\u0076pc_7Qm2Lx9Rt4Kz8WbN3"}`,
  }[shape]
  const baseText =
    shape === 'escaped_canary_echo'
      ? `{"grant_type":"authorization_code","state":"\\u0076pc_7Qm2Lx9Rt4Kz8WbN3"}`
      : shape === 'case_collision'
        ? '{"grant_type":"authorization_code","Code":"stale-code-1a2b3c4d"}'
        : JSON.stringify(JSON.parse(redeemText, (k, v) => (k === 'code' ? undefined : v)))
  const exchange = (text: string, status: number, res: string, sent: number, done: number) => ({
    method: 'POST',
    url: `${RP}/oauth/token`,
    requestHeaders: { kind: 'lossless', lines },
    requestEntity: { kind: 'lossless', mediaType: 'application/json', text },
    status,
    responseHeaders: { kind: 'lossless', lines },
    responseEntity: { kind: 'lossless', mediaType: 'application/json', text: res },
    hostSpan: { sent, done },
  })
  return {
    vulnClass: 'sso_credential_leak',
    rpOrigin: RP,
    victimPrivateCanary: SSO_CANARY,
    callbackReceipt: {
      world: 'isolated',
      isTrusted: true,
      receiverOrigin: 'https://receiver.example.invalid',
      senderOrigin: RP,
      artifact: ARTIFACT,
      hostSpan: { sent: 1100, done: 1100 },
    },
    baselineAnonymousRead: exchange(baseText, 400, '{"error":"invalid_grant"}', 1000, 1010),
    anonymousRedemption: exchange(
      redeemText,
      200,
      `{"access_token":"at_opaque","profile":{"privateNote":"${SSO_CANARY}"}}`,
      1200,
      1260,
    ),
  } as unknown as BrowserSsoInput
}

const K13_FP: ReadonlyArray<readonly [SsoShape, string]> = [
  ['code_verifier', 'sso_redemption_credentialed'],
  ['case_collision', 'sso_malformed_input'],
  ['nested_object', 'sso_malformed_input'],
  ['numeric_leaf', 'sso_malformed_input'],
  ['escaped_canary_echo', 'sso_canary_echo'],
]

describe('K13: application/json browser SSO redemption body (@kernel)', () => {
  it('TP: a flat string-valued JSON token request redeeming the leaked code confirms', () => {
    const v = evaluateBrowserSso(jsonSsoInput('tp'))
    assert.equal(v.confirmed, true, v.reason)
  })
  for (const [shape, code] of K13_FP) {
    it(`FP: ${shape} rejects (${code})`, () => {
      const v = evaluateBrowserSso(jsonSsoInput(shape))
      assert.deepEqual(
        { confirmed: v.confirmed, reasonCode: v.reasonCode },
        { confirmed: false, reasonCode: code },
      )
    })
  }
  it('FP: a JSON key shadowing a query parameter rejects (sso_malformed_input)', () => {
    const input = jsonSsoInput('tp') as Extract<
      BrowserSsoInput,
      { vulnClass: 'sso_credential_leak' }
    >
    const redeem = {
      ...input.anonymousRedemption,
      url: `${RP}/oauth/token?Grant_Type=client_credentials`,
    }
    const v = evaluateBrowserSso({ ...input, anonymousRedemption: redeem })
    assert.equal(v.reasonCode, 'sso_malformed_input')
  })
})

// ------------------------------------------------------------------------------------------------ corpus pins

interface S2Pin {
  readonly id: string
  readonly side: 'tp' | 'fp'
  readonly oracle: 'canary_readback_delta' | 'csrf_bypass' | 'mixed_op_race' | 'browser_sso'
  readonly input: unknown
  readonly expected: { readonly confirmed: boolean; readonly reasonCode: string }
}
interface S2Case {
  readonly id: string
  readonly side: string
  readonly expected: { readonly confirmed: boolean }
  readonly sevenLinkS2Pins?: readonly S2Pin[]
  readonly browserSsoPins?: readonly S2Pin[]
}

const CORPUS = new URL('./parity/corpus/', import.meta.url)
const CASES: S2Case[] = readdirSync(CORPUS)
  .filter(f => f.startsWith('r305-seven-link-s2-') && f.endsWith('-fp.json'))
  .sort()
  .map(f => JSON.parse(readFileSync(new URL(f, CORPUS), 'utf8')) as S2Case)

const protocolOutcome = (v: ProtocolStateVerdict) => ({
  confirmed: v.confirmed,
  reasonCode: v.rejectedBy ?? 'confirmed',
})

function replay(p: S2Pin): { confirmed: boolean; reasonCode: string } {
  switch (p.oracle) {
    case 'canary_readback_delta': {
      const { before, after, canary } = p.input as {
        before: unknown
        after: unknown
        canary: string
      }
      const r = canaryReadbackDelta(body(before), body(after), canary)
      return typeof r === 'string'
        ? { confirmed: false, reasonCode: r }
        : { confirmed: true, reasonCode: 'credited' }
    }
    case 'csrf_bypass':
      return protocolOutcome(evaluateCsrfBypass(p.input as CsrfBypassInput))
    case 'mixed_op_race':
      return protocolOutcome(evaluateMixedOpRace(p.input as MixedOpRaceInput))
    case 'browser_sso':
      return evaluateBrowserSso(p.input as BrowserSsoInput)
  }
}

describe('r305-seven-link-s2 rejecting FP corpus pins (@kernel)', () => {
  it('discovers one K3, K11 and K13 corpus case, each a rejecting FP with a confirming twin', () => {
    assert.equal(CASES.length, 3)
    for (const c of CASES) {
      assert.equal(c.side, 'fp')
      assert.equal(c.expected.confirmed, false)
      const pins = [...(c.sevenLinkS2Pins ?? []), ...(c.browserSsoPins ?? [])]
      assert.ok(pins.some(p => p.side === 'tp') && pins.some(p => p.side === 'fp'), c.id)
    }
  })
  for (const c of CASES) {
    for (const p of [...(c.sevenLinkS2Pins ?? []), ...(c.browserSsoPins ?? [])]) {
      it(`${c.id} ${p.side.toUpperCase()} ${p.id}`, () => {
        assert.equal(p.expected.confirmed, p.side === 'tp')
        const v = replay(p)
        assert.equal(v.confirmed, p.expected.confirmed, JSON.stringify(v))
        assert.equal(v.reasonCode, p.expected.reasonCode)
      })
    }
  }
})
