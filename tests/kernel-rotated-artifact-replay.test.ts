// @kernel @fixes V11-M6A
/**
 * Rotated-Artifact Replay Witness (`rotated_artifact_replay`) + `ctx.prove.artifactReplay` E2E suite.
 * Covers all 6 structural kernel invariants (JSON/Cookie/Bearer/query/path/JWT carriers), adversarial FP rejections
 * (including non-rotating refresh+access, grace-window echo, overlapping timestamps, stale liveRead credential,
 * public liveRead, and cross-principal leaks), all 6 `r305-rar-*.json` FP bypass pins, and live VerifyRpcServer E2E.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { dirname, join, resolve } from 'node:path'
import test from 'node:test'
import { fileURLToPath } from 'node:url'
import {
  buildEvidenceFactGraph,
  createKernel,
  evaluateRotatedArtifactReplayOracle,
  type MintedCanaryInput,
  type RawFactExchangeInput,
  type RotatedArtifactReplayClaim,
} from '../src/server/kernel/index.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

type Ex = RawFactExchangeInput
type Opt = {
  u?: string
  m?: string
  s?: number
  ts?: number | null
  q?: unknown
  r?: unknown
  rh?: Record<string, string>
  h?: Record<string, string>
}

const ORIGIN = 'https://app.test'
const ALICE_AUTH = 'Bearer rar-alice-session-2b8d4e6f91aa'
const BOB_AUTH = 'Bearer rar-bob-session-7f3e9a2c44bb'
const AUTH: Record<string, string> = { alice: ALICE_AUTH, bob: BOB_AUTH }
const ART_X = 'rt_live_1a2b3c4d5e6f'
const ART_X1 = 'rt_live_7b8c9d0e1f2a'
const ART_X2 = 'rt_live_3e4f5a6b7c8d'
const BOGUS = 'kovo_bogus_9f8e7d6c5b4a3210'
const BASE_TS = 1_700_000_000_000

function mk(
  id: string,
  seq: number,
  p: string | null,
  m: string,
  u: string,
  s: number,
  o: Opt = {},
): Ex {
  const ts = o.ts === undefined ? BASE_TS + seq * 100 : o.ts
  return {
    exchangeId: id,
    seq,
    ...(ts !== null ? { timestampMs: ts } : {}),
    origin: ORIGIN,
    method: o.m ?? m,
    pathAndQuery: o.u ?? u,
    actorPersona: p,
    status: o.s ?? s,
    requestHeaders: { ...(p ? { authorization: AUTH[p] ?? 'Bearer tok-0' } : {}), ...o.h },
    ...(o.q !== undefined ? { requestBody: JSON.stringify(o.q), requestJson: o.q } : {}),
    ...(o.r !== undefined ? { responseBody: JSON.stringify(o.r), responseJson: o.r } : {}),
    ...(o.rh ? { responseHeaders: o.rh } : {}),
  }
}

const patch = (list: Ex[], id: string, o: Opt): Ex[] =>
  list.map(e =>
    e.exchangeId !== id
      ? e
      : {
          ...e,
          ...(o.m !== undefined ? { method: o.m } : {}),
          ...(o.u !== undefined ? { pathAndQuery: o.u } : {}),
          ...(o.s !== undefined ? { status: o.s } : {}),
          ...(o.ts !== undefined ? { timestampMs: o.ts } : {}),
          ...(o.q !== undefined ? { requestBody: JSON.stringify(o.q), requestJson: o.q } : {}),
          ...(o.r !== undefined ? { responseBody: JSON.stringify(o.r), responseJson: o.r } : {}),
          ...(o.rh !== undefined ? { responseHeaders: o.rh } : {}),
          ...(o.h !== undefined ? { requestHeaders: o.h } : {}),
        },
  )

// Mandatory denied unauthenticated control on the liveRead route (R3-05: absence of a public probe is not proof).
const liveCtrl = (seq = 6): Ex =>
  mk('liveCtrl', seq, null, 'GET', '/api/me', 401, { r: { error: 'unauthenticated' } })

const baseMints = (bogusVal = BOGUS): MintedCanaryInput[] => [
  { value: bogusVal, persona: null, mintExchangeId: 'bogus' },
]

const baseExs = (): Ex[] => [
  mk('mint', 1, 'alice', 'POST', '/api/auth/tokens', 201, {
    r: { token: ART_X },
  }),
  mk('bogus', 2, 'alice', 'POST', '/api/auth/rotate', 401, {
    q: { token: BOGUS },
    r: { error: 'invalid_token' },
  }),
  mk('redeem1', 3, 'alice', 'POST', '/api/auth/rotate', 200, {
    q: { token: ART_X },
    r: { token: ART_X1 },
  }),
  mk('redeem2', 4, 'alice', 'POST', '/api/auth/rotate', 200, {
    q: { token: ART_X },
    r: { token: ART_X2 },
  }),
  mk('live', 5, null, 'GET', '/api/me', 200, {
    h: { authorization: `Bearer ${ART_X2}` },
    r: { id: 'usr_alice' },
  }),
  liveCtrl(),
]

const baseClaim = (over: Partial<RotatedArtifactReplayClaim> = {}): RotatedArtifactReplayClaim => ({
  actorPrincipal: 'alice',
  mintExchangeId: 'mint',
  redeem1ExchangeId: 'redeem1',
  redeem2ExchangeId: 'redeem2',
  bogusControlExchangeId: 'bogus',
  liveReadExchangeId: 'live',
  liveReadControlExchangeId: 'liveCtrl',
  artifact: ART_X,
  rotatedArtifact1: ART_X1,
  rotatedArtifact2: ART_X2,
  bogusArtifact: BOGUS,
  redeem1DurationMs: 12,
  ...over,
})

const run = (
  exs: readonly Ex[],
  claim: RotatedArtifactReplayClaim = baseClaim(),
  mints: readonly MintedCanaryInput[] = baseMints(),
) =>
  createKernel().evaluateRotatedArtifactReplayOracle({
    graph: buildEvidenceFactGraph({ exchanges: exs, mintedCanaries: mints }),
    claim,
  })

const expectRej = (res: ReturnType<typeof evaluateRotatedArtifactReplayOracle>, code: string) => {
  assert.equal(res.confirmed, false, `expected ${code}`)
  assert.equal(res.rejectedBy, code, res.reason)
}

test('TP rotated_artifact_replay: JSON, Cookie, Bearer, query, path, and 3-part JWT carriers confirm', () => {
  const res = run(baseExs())
  assert.equal(res.confirmed, true, `${res.rejectedBy}: ${res.reason}`)
  assert.equal(res.oracleId, 'rotated_artifact_replay')
  assert.equal(res.transport, 'rest')
  assert.ok(Object.isFrozen(res) && Object.isFrozen(res.evidence))

  // Cookie-rotated artifact (Set-Cookie -> Cookie header on redeem/liveRead).
  const cookieExs: Ex[] = [
    mk('mint', 1, 'alice', 'POST', '/auth/login', 200, {
      rh: { 'set-cookie': `rt=${ART_X}; Path=/; HttpOnly` },
      r: { ok: true },
    }),
    mk('bogus', 2, null, 'POST', '/auth/refresh', 401, {
      h: { cookie: `rt=${BOGUS}` },
      r: { error: 'invalid' },
    }),
    mk('redeem1', 3, null, 'POST', '/auth/refresh', 200, {
      h: { cookie: `rt=${ART_X}` },
      rh: { 'set-cookie': `rt=${ART_X1}; Path=/; HttpOnly` },
      r: { ok: true },
    }),
    mk('redeem2', 4, null, 'POST', '/auth/refresh', 200, {
      h: { cookie: `rt=${ART_X}` },
      rh: { 'set-cookie': `rt=${ART_X2}; Path=/; HttpOnly` },
      r: { ok: true },
    }),
    mk('live', 5, null, 'GET', '/api/me', 200, {
      h: { cookie: `theme=dark; rt=${ART_X2}` },
      r: { id: 'usr_alice' },
    }),
    liveCtrl(),
  ]
  assert.equal(run(cookieExs).confirmed, true)

  // Authorization Bearer carrier (unauthenticated redeem using X in Authorization header).
  const bearerExs: Ex[] = [
    mk('mint', 1, 'alice', 'POST', '/api/tokens', 201, { r: { token: ART_X } }),
    mk('bogus', 2, null, 'POST', '/api/tokens/rotate', 401, {
      h: { authorization: `Bearer ${BOGUS}` },
      r: { error: 'invalid' },
    }),
    mk('redeem1', 3, null, 'POST', '/api/tokens/rotate', 200, {
      h: { authorization: `Bearer ${ART_X}` },
      r: { token: ART_X1 },
    }),
    mk('redeem2', 4, null, 'POST', '/api/tokens/rotate', 200, {
      h: { authorization: `Bearer ${ART_X}` },
      r: { token: ART_X2 },
    }),
    mk('live', 5, null, 'GET', '/api/me', 200, {
      h: { authorization: `Bearer ${ART_X2}` },
      r: { id: 'usr_alice' },
    }),
    liveCtrl(),
  ]
  assert.equal(run(bearerExs).confirmed, true)

  // Query-parameter and path-segment carriers.
  const queryExs = patch(
    patch(
      patch(baseExs(), 'bogus', { u: `/api/auth/rotate?token=${BOGUS}`, q: undefined }),
      'redeem1',
      { u: `/api/auth/rotate?token=${ART_X}`, q: undefined },
    ),
    'redeem2',
    { u: `/api/auth/rotate?token=${ART_X}`, q: undefined },
  )
  assert.equal(run(queryExs).confirmed, true)

  const pathExs = patch(
    patch(
      patch(baseExs(), 'bogus', { u: `/api/auth/tokens/${BOGUS}/rotate`, q: undefined }),
      'redeem1',
      { u: `/api/auth/tokens/${ART_X}/rotate`, q: undefined },
    ),
    'redeem2',
    { u: `/api/auth/tokens/${ART_X}/rotate`, q: undefined },
  )
  assert.equal(run(pathExs).confirmed, true)

  // 3-segment JWT-shaped artifact paired with 3-segment bogus artifact.
  const jX = 'eyJhbGciOi.eyJzdWIiOi.sig_alpha_1111'
  const jX1 = 'eyJhbGciOi.eyJzdWIiOj.sig_bravo_2222'
  const jX2 = 'eyJhbGciOi.eyJzdWIiOk.sig_charl_3333'
  const jBog = 'aaaa111122.bbbb333344.cccc5555667788'
  const jwtExs = [
    mk('mint', 1, 'alice', 'POST', '/oauth/login', 200, { r: { refresh_token: jX } }),
    mk('bogus', 2, null, 'POST', '/oauth/token', 400, {
      q: { grant_type: 'refresh_token', refresh_token: jBog },
      r: { error: 'invalid_grant' },
    }),
    mk('redeem1', 3, null, 'POST', '/oauth/token', 200, {
      q: { grant_type: 'refresh_token', refresh_token: jX },
      r: { refresh_token: jX1 },
    }),
    mk('redeem2', 4, null, 'POST', '/oauth/token', 200, {
      q: { grant_type: 'refresh_token', refresh_token: jX },
      r: { refresh_token: jX2 },
    }),
    mk('live', 5, null, 'GET', '/api/me', 200, {
      h: { authorization: `Bearer ${jX2}` },
      r: { sub: 'alice' },
    }),
    liveCtrl(),
  ]
  assert.equal(
    run(
      jwtExs,
      baseClaim({
        artifact: jX,
        rotatedArtifact1: jX1,
        rotatedArtifact2: jX2,
        bogusArtifact: jBog,
      }),
      baseMints(jBog),
    ).confirmed,
    true,
  )
})

test('FP rotated_artifact_replay: all 6 core invariants and adversarial R3-05 bypasses reject fail-closed', () => {
  const base = baseExs()
  const nonRotatingOAuth: Ex[] = [
    mk('mint', 1, 'alice', 'POST', '/oauth/login', 200, {
      r: { refresh_token: ART_X, access_token: 'at_initial_000000' },
    }),
    mk('bogus', 2, 'alice', 'POST', '/oauth/token', 400, {
      q: { refresh_token: BOGUS },
      r: { error: 'invalid_grant' },
    }),
    mk('redeem1', 3, 'alice', 'POST', '/oauth/token', 200, {
      q: { refresh_token: ART_X },
      r: { access_token: ART_X1 },
    }),
    mk('redeem2', 4, 'alice', 'POST', '/oauth/token', 200, {
      q: { refresh_token: ART_X },
      r: { access_token: ART_X2 },
    }),
    mk('live', 5, null, 'GET', '/api/me', 200, {
      h: { authorization: `Bearer ${ART_X2}` },
      r: { id: 'usr_alice' },
    }),
    liveCtrl(),
  ]
  type Case = [string, Ex[], Partial<RotatedArtifactReplayClaim>?, MintedCanaryInput[]?]
  const cases: Case[] = [
    // Invariant 1: host-attested mint
    ['artifact_weak', base, { artifact: 'short_tok' }],
    ['artifact_weak', base, { artifact: 'has space 123456' }],
    ['mint_not_successful', patch(base, 'mint', { s: 401, r: { error: 'no' } })],
    ['artifact_not_minted', patch(base, 'mint', { r: { token: 'other_1234567890' } })],
    ['artifact_not_server_minted', patch(base, 'mint', { q: { requested: ART_X } })],
    [
      'artifact_not_server_minted',
      [mk('prior', 0, 'alice', 'GET', '/api/seed', 200, { r: { token: ART_X } }), ...base],
    ],
    // Invariant 2: first redemption must declare rotation (X1 !== X, X not echoed, same slot)
    ['redeem_missing_artifact', patch(base, 'redeem1', { q: { token: 'other' } })],
    ['redeem1_not_successful', patch(base, 'redeem1', { s: 403, r: { error: 'no' } })],
    [
      'rotation_not_declared',
      patch(base, 'redeem1', { r: { token: ART_X } }),
      { rotatedArtifact1: ART_X },
    ],
    ['rotation_not_declared', patch(base, 'redeem1', { r: { token: ART_X, extra: ART_X1 } })],
    ['rotation_not_declared', nonRotatingOAuth],
    // Invariant 3: strictly sequential redeem2 -> fresh X2
    [
      'concurrent_not_sequential',
      patch(base, 'redeem2', { ts: BASE_TS + 300 }),
      { redeem1DurationMs: null },
    ],
    [
      'concurrent_not_sequential',
      patch(base, 'redeem2', { ts: BASE_TS + 320 }),
      { redeem1DurationMs: 50 },
    ],
    ['concurrent_not_sequential', patch(base, 'redeem2', { ts: null })],
    ['redeem_replay_shape_mismatch', patch(base, 'redeem2', { q: { token: ART_X, force: true } })],
    [
      'rotation_enforced',
      patch(base, 'redeem2', { s: 401, r: { error: 'token_revoked' } }),
      { rotatedArtifact2: '' },
    ],
    [
      'replay_not_fresh_mint',
      patch(base, 'redeem2', { r: { token: ART_X1 } }),
      { rotatedArtifact2: ART_X1 },
    ],
    ['replay_not_fresh_mint', patch(base, 'redeem2', { r: { otherField: ART_X2 } })],
    // Invariant 4: bogus-artifact control
    ['bogus_control_not_host_minted', base, {}, []],
    [
      'bogus_control_not_paired',
      patch(base, 'bogus', { q: { token: 'a.b.c_1234567890' } }),
      { bogusArtifact: 'a.b.c_1234567890' },
      baseMints('a.b.c_1234567890'),
    ],
    [
      'bogus_control_not_paired',
      patch(base, 'bogus', { u: '/api/auth/other', q: { token: BOGUS } }),
    ],
    ['artifact_not_validated', patch(base, 'bogus', { s: 200, r: { token: 'rt_bogus_ok_1234' } })],
    // Invariant 5: liveRead strictly using X2
    ['minted_credential_not_live', patch(base, 'live', { s: 401, r: { error: 'revoked' } })],
    ['minted_credential_not_live', patch(base, 'live', { h: { authorization: ALICE_AUTH } })],
    [
      'minted_credential_not_live',
      patch(base, 'live', { h: { authorization: ALICE_AUTH, 'x-token': ART_X2 } }),
    ],
    [
      'minted_credential_not_live',
      patch(base, 'live', { h: { authorization: `Bearer ${ART_X1}` } }),
    ],
    ['readback_not_read', patch(base, 'live', { m: 'POST', u: '/api/me' })],
    [
      'anon_public_veto',
      [...base, mk('anon_me', 7, null, 'GET', '/api/me', 200, { r: { ok: true } })],
    ],
    // Invariant 6: principal isolation
    [
      'artifact_principal_leak',
      [...base, mk('bob_saw', 7, 'bob', 'GET', '/api/audit', 200, { r: { seen: ART_X } })],
    ],
    [
      'artifact_principal_leak',
      [...base, mk('bob_saw2', 7, 'bob', 'GET', '/api/audit', 200, { r: { seen: ART_X2 } })],
    ],
    ['actor_mismatch', patch(base, 'mint', { s: 201 }), { actorPrincipal: 'bob' }],
    ['custody_out_of_order', base, { redeem1ExchangeId: 'redeem2', redeem2ExchangeId: 'redeem1' }],
    // R3-05 independent review (claude-opus-5-5): fail-open classes closed in rotated_artifact_replay.
    [
      'concurrent_not_sequential',
      patch(patch(base, 'redeem1', { ts: null }), 'redeem2', { ts: null }),
    ],
    ['concurrent_not_sequential', base, { redeem1DurationMs: null }],
    ['concurrent_not_sequential', base, { redeem1DurationMs: 100 }],
    [
      'rotation_not_declared',
      patch(base, 'redeem1', { r: { token: `${ART_X}_r1` } }),
      { rotatedArtifact1: `${ART_X}_r1` },
    ],
    [
      'replay_not_fresh_mint',
      patch(patch(base, 'redeem2', { r: { token: `${ART_X1}.2` } }), 'live', {
        h: { authorization: `Bearer ${ART_X1}.2` },
      }),
      { rotatedArtifact2: `${ART_X1}.2` },
    ],
    ['artifact_not_validated', patch(base, 'bogus', { s: 429, r: { error: 'rate_limited' } })],
    ['anon_public_veto', base, { liveReadControlExchangeId: '' }],
    ['anon_public_veto', base, { liveReadControlExchangeId: 'redeem2' }],
    ['anon_public_veto', patch(base, 'liveCtrl', { s: 429, r: { error: 'rate_limited' } })],
    [
      'minted_credential_not_live',
      patch(
        [
          ...base.filter(e => e.exchangeId !== 'live' && e.exchangeId !== 'liveCtrl'),
          mk('relogin', 5, 'alice', 'POST', '/api/auth/login', 200, {
            rh: { 'set-cookie': 'sid=sess_fresh_5c6d7e8f9a0b; Path=/; HttpOnly' },
            r: { ok: true },
          }),
          mk('live', 6, null, 'GET', '/api/me', 200, { r: { id: 'usr_alice' } }),
          liveCtrl(7),
        ],
        'live',
        { h: { authorization: `Bearer ${ART_X2}`, cookie: 'sid=sess_fresh_5c6d7e8f9a0b' } },
      ),
    ],
  ]

  for (const [code, exs, over = {}, mints = baseMints()] of cases) {
    expectRej(run(exs, baseClaim(over), mints), code)
  }
  expectRej(evaluateRotatedArtifactReplayOracle(null as never), 'input_malformed')
})

test('bogus control pairing keeps per-request nonce headers: stale CSRF/idempotency control rejects, nonce-pinned twin confirms', () => {
  const withNonces = (h: Record<string, string>): Ex[] =>
    baseExs().map(e =>
      e.exchangeId === 'redeem1' || e.exchangeId === 'redeem2' || e.exchangeId === 'bogus'
        ? { ...e, requestHeaders: { ...e.requestHeaders, ...h } }
        : e,
    )
  const pinned = { 'x-csrf-token': 'csrf-live-4d5e6f7a8b9c', 'idempotency-key': 'idem-1a2b3c4d' }
  const tp = run(withNonces(pinned))
  assert.equal(tp.confirmed, true, tp.reason)
  // Redeem1/redeem2 may rotate per-request nonces; the replay comparison still ignores them.
  const r2Fresh = patch(withNonces(pinned), 'redeem2', {
    h: {
      authorization: ALICE_AUTH,
      'x-csrf-token': 'csrf-live-0f1e2d3c4b5a',
      'idempotency-key': 'idem-9z8y7x6w',
    },
  })
  assert.equal(run(r2Fresh).confirmed, true)
  for (const [k, stale] of [
    ['x-csrf-token', 'csrf-stale-000000000000'],
    ['x-xsrf-token', 'xsrf-stale-000000000000'],
    ['idempotency-key', 'idem-stale-0000'],
  ] as const) {
    const exs = patch(withNonces(pinned), 'bogus', {
      h: { authorization: ALICE_AUTH, ...pinned, [k]: stale },
    })
    expectRej(run(exs), 'bogus_control_not_paired')
  }
  const dropped = patch(withNonces(pinned), 'bogus', { h: { authorization: ALICE_AUTH } })
  expectRej(run(dropped), 'bogus_control_not_paired')
})

test('bogus control pairing: a control that still sends real X in any slot (partial swap) rejects', () => {
  // X carried twice (body + header); bogus must swap every carrier, not just one (nonce or plain header).
  for (const hdr of ['idempotency-key', 'x-refresh-token'] as const) {
    const dual = baseExs().map(e =>
      e.exchangeId === 'redeem1' || e.exchangeId === 'redeem2'
        ? { ...e, requestHeaders: { ...e.requestHeaders, [hdr]: ART_X } }
        : e,
    )
    const full = patch(dual, 'bogus', { h: { authorization: ALICE_AUTH, [hdr]: BOGUS } })
    assert.equal(run(full).confirmed, true, `${hdr}: full-swap twin must confirm`)
    const partial = patch(full, 'bogus', { q: { token: ART_X } })
    expectRej(run(partial), 'bogus_control_not_paired')
  }
})

interface CorpusDoc {
  id: string
  side: string
  expected: { confirmed: boolean }
  covers: { files: string[] }
  personas: Array<{
    handle: string
    role: string
    tenant: string
    headerName: string
    headerValue: string
  }>
  exchanges: Array<{
    id: string
    method: string
    pathAndQuery: string
    persona: string | null
    startedAtOffsetMs?: number
    status: number
    requestJson?: unknown
    requestHeaders?: Record<string, string>
    responseHeaders: Record<string, string>
    body: string
  }>
  rotatedArtifactReplay?: {
    expected: { confirmed: boolean; rejectedBy: string }
    mintedCanaries: MintedCanaryInput[]
    claim: RotatedArtifactReplayClaim
  }
}

const CORPUS_DIR = join(dirname(fileURLToPath(import.meta.url)), 'parity', 'corpus')
const loadCorpus = (id: string): CorpusDoc =>
  JSON.parse(readFileSync(resolve(CORPUS_DIR, `${id}.json`), 'utf8')) as CorpusDoc

function corpusExs(doc: CorpusDoc): Ex[] {
  const byH = new Map(doc.personas.map(p => [p.handle, p]))
  return doc.exchanges.map((x, idx) => {
    const p = x.persona ? byH.get(x.persona) : undefined
    let parsed: unknown
    try {
      parsed = x.body ? JSON.parse(x.body) : undefined
    } catch {
      parsed = undefined
    }
    return {
      exchangeId: x.id,
      seq: idx + 1,
      timestampMs: BASE_TS + (x.startedAtOffsetMs ?? (idx + 1) * 100),
      origin: 'http://127.0.0.1:4410',
      method: x.method,
      pathAndQuery: x.pathAndQuery,
      actorPersona: p?.handle ?? null,
      tenant: p?.tenant ?? null,
      role: p?.role ?? null,
      status: x.status,
      requestHeaders: { ...(p ? { [p.headerName]: p.headerValue } : {}), ...x.requestHeaders },
      ...(x.requestJson !== undefined
        ? { requestBody: JSON.stringify(x.requestJson), requestJson: x.requestJson }
        : {}),
      responseHeaders: x.responseHeaders,
      responseBody: x.body,
      ...(parsed !== undefined ? { responseJson: parsed } : {}),
    }
  })
}

const REQUIRED_PINS: readonly (readonly [string, string])[] = [
  ['r305-rar-rotation-not-declared-fp', 'rotation_not_declared'],
  ['r305-rar-replay-not-fresh-mint-fp', 'replay_not_fresh_mint'],
  ['r305-rar-rotation-enforced-fp', 'rotation_enforced'],
  ['r305-rar-minted-credential-not-live-fp', 'minted_credential_not_live'],
  ['r305-rar-artifact-not-validated-fp', 'artifact_not_validated'],
  ['r305-rar-concurrent-not-sequential-fp', 'concurrent_not_sequential'],
  ['r305-rar-review-ambient-live-credential-fp', 'minted_credential_not_live'],
  ['r305-rar-review-throttled-bogus-control-fp', 'artifact_not_validated'],
  ['r305-rar-bogus-csrf-confound-fp', 'bogus_control_not_paired'],
  ['r305-rar-review-nonce-only-bogus-diff-fp', 'bogus_control_not_paired'],
]

test('parity corpus r305-rar-*.json: all rejecting FP bypass pins reject at their exact kernel stage', () => {
  for (const [pinId, expectedCode] of REQUIRED_PINS) {
    const doc = loadCorpus(pinId)
    assert.equal(doc.id, pinId)
    assert.equal(doc.side, 'fp')
    assert.equal(doc.expected.confirmed, false)
    assert.ok(doc.covers.files.includes('src/server/kernel/oracles/rotated-artifact-replay.ts'))
    const cfg = doc.rotatedArtifactReplay!
    const res = run(corpusExs(doc), cfg.claim, cfg.mintedCanaries)
    assert.equal(res.confirmed, false, `${pinId} must reject`)
    assert.equal(res.rejectedBy, expectedCode, `${pinId}: ${res.reason}`)
    assert.equal(cfg.expected.rejectedBy, expectedCode)
  }
})
