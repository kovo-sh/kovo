/**
 * The `jarTakeovers` plane of a Kernel-Input Snapshot (`kis-takeover-db-codecs.ts`), driven through the production capture,
 * sanitizer, content-addressed encoder and strict reader of each capsule family that can record a takeover.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { describe, test } from 'node:test'
import { createKernel, type TenancyCanaryExchange } from '../src/server/kernel/index.ts'
import {
  captureCausalProofSnapshot,
  captureTenancyCanarySnapshot,
  inlineKernelInputSnapshot,
  type KernelInputSnapshotV1,
  prepareKernelInputSnapshot,
  readKernelInputSnapshot,
  sanitizeKernelInputSnapshot,
} from '../src/server/verify/replay/kernel-input-snapshot.ts'
import type { KisCausalProofInput } from '../src/server/verify/replay/kis-causal-capsule.ts'
import { captureHostGapSnapshot } from '../src/server/verify/replay/kis-host-gap-capsule.ts'
import type { SealedJarTakeoverFact } from '../src/server/verify/replay/kis-takeover-db-codecs.ts'
import { DIRECT_TEXT_WORK } from '../src/server/verify/replay/kis-text-work.ts'
import {
  KIS_INLINE_ONLY,
  kisInsertExchangeResolver,
} from '../src/server/verify/replay/kis-v3-store-codec.ts'
import { anonymousReadRound } from './helpers/anonymous-read-round.ts'
import { judgeRecordedTenancy } from './helpers/recorded-tenancy-round.ts'

const PASSWORD = 'correct-horse-9f27c1-battery'
const BEARER = 'opaque-session-7d41b8e2c95a4f06'
const COOKIE = 'c00kie-value-51ab93e7d2'
const ARMS = [
  'owner_me',
  'actor_me',
  'pre_login',
  'anon_write',
  'write',
  'post_login',
  'enrolled_me',
] as const

const TAKEOVER: SealedJarTakeoverFact = {
  probeExchangeId: 'write',
  targetPersona: 'member-b',
  ownerMeExchangeId: 'owner_me',
  actorMeExchangeId: 'actor_me',
  preLoginDeniedExchangeId: 'pre_login',
  postLoginExchangeId: 'post_login',
  enrolledMeExchangeId: 'enrolled_me',
  unauthWriteDeniedExchangeId: 'anon_write',
  authMechanism: 'bearer',
  incumbencyKind: 'incumbent_revoked',
}

/** A recorded tenancy round that also holds the seven exchanges of the takeover, each spelling its raw credentials. */
function tenancyRound() {
  const input = anonymousReadRound()
  const arm = (exchangeId: string, i: number): TenancyCanaryExchange => ({
    ...input.probeExchange,
    exchangeId,
    seq: 100 + i,
    method: 'POST',
    path: `/api/${exchangeId}`,
    requestHeaders: { authorization: `Bearer ${BEARER}`, cookie: `sid=${COOKIE}` },
    requestBody: { password: PASSWORD },
    responseJson: { token: BEARER },
    responseBody: JSON.stringify({ token: BEARER }),
  })
  return { ...input, transcript: [...(input.transcript ?? []), ...ARMS.map(arm)] }
}

function tenancyCapsule(jarTakeovers?: readonly SealedJarTakeoverFact[]): KernelInputSnapshotV1 {
  const input = tenancyRound()
  const meta = jarTakeovers === undefined ? {} : { jarTakeovers }
  return captureTenancyCanarySnapshot(input, judgeRecordedTenancy(input), meta)
}

function hostGapCapsule(jarTakeovers?: readonly SealedJarTakeoverFact[]): KernelInputSnapshotV1 {
  const { facts } = tenancyCapsule()
  return captureHostGapSnapshot(
    {
      oracle: 'intra_tenant_rbac',
      reasonCode: 'causal_write_unarmed',
      reason: 'the host armed no write effect',
      missingFact: null,
      facts,
      claims: { probe: 'write', anonControls: ['anon_write'], controls: [], transcript: null },
      canaries: [],
    },
    jarTakeovers === undefined ? {} : { jarTakeovers },
  )
}

function causalCapsule(jarTakeovers?: readonly SealedJarTakeoverFact[]): KernelInputSnapshotV1 {
  const corpus = JSON.parse(
    readFileSync(new URL('./parity/corpus/r305-gap2a-h1-h2-fp.json', import.meta.url), 'utf8'),
  ) as { causalSealerPins: { id: string; request: KisCausalProofInput }[] }
  const { request } = corpus.causalSealerPins.find(
    p => p.id === 'gap2a-h1h2-control-first-session-plane-tp',
  )!
  const extra = ARMS.map((exchangeId, i) => ({
    ...request.ledger[0]!,
    exchangeId,
    seq: 1000 + i,
  }))
  const recorded = { ...request, ledger: [...request.ledger, ...extra] } as KisCausalProofInput
  const result = createKernel().evaluateCausalProof(request)
  return captureCausalProofSnapshot(
    recorded,
    result,
    jarTakeovers === undefined ? {} : { jarTakeovers },
  )
}

/** The capsule as its run store persists it: sanitized, tagged and content-addressed. */
function persisted(s: KernelInputSnapshotV1) {
  const prepared = prepareKernelInputSnapshot(s, { runId: 'run-1' }, DIRECT_TEXT_WORK)
  if (prepared.kind !== 'prepared') throw new Error(prepared.kind)
  const { snapshotJson, exchanges } = prepared.insert
  return {
    snapshotJson,
    text: [snapshotJson, ...exchanges.map(e => e.body)].join('\n'),
    read: readKernelInputSnapshot(snapshotJson, kisInsertExchangeResolver(exchanges)),
  }
}
function readBack(s: KernelInputSnapshotV1): KernelInputSnapshotV1 {
  const { read } = persisted(s)
  if (!read.ok) throw new Error(read.reason)
  return read.snapshot
}

/** The stored tenancy capsule with its takeover plane replaced by `plane`, read back. */
function readPlanted(plane: unknown) {
  const record = inlineKernelInputSnapshot(tenancyCapsule([TAKEOVER])) as Record<string, unknown>
  return readKernelInputSnapshot(
    JSON.stringify({ ...record, jarTakeovers: plane }),
    KIS_INLINE_ONLY,
  )
}

const FAMILIES = [
  ['tenancy', tenancyCapsule],
  ['host gap', hostGapCapsule],
  ['causal', causalCapsule],
] as const

describe('KIS jarTakeovers codec', () => {
  for (const [name, capsuleOf] of FAMILIES) {
    test(`a ${name} capsule keeps its takeovers through sanitize, store and read`, () => {
      const second: SealedJarTakeoverFact = {
        ...TAKEOVER,
        postLoginExchangeId: 'enrolled_me',
        enrolledMeExchangeId: 'post_login',
        authMechanism: 'cookie',
        incumbencyKind: 'none',
      }
      const back = readBack(capsuleOf([TAKEOVER, second]))
      assert.deepEqual(back.jarTakeovers, [TAKEOVER, second])
      const recorded = new Set(back.facts.map(f => f.exchangeId))
      assert.ok(ARMS.every(id => recorded.has(id)))
    })

    test(`a ${name} capsule without takeovers has no such member and still reads`, () => {
      assert.equal(Object.hasOwn(capsuleOf(), 'jarTakeovers'), false)
      assert.deepEqual(capsuleOf([]), capsuleOf())
      assert.equal(Object.hasOwn(readBack(capsuleOf()), 'jarTakeovers'), false)
    })
  }

  test('a legacy plain JSON row without the plane reads as before', () => {
    const read = readKernelInputSnapshot(JSON.stringify(tenancyCapsule()), KIS_INLINE_ONLY)
    assert.ok(read.ok)
    assert.equal(read.storage, 'v1_plain')
    assert.equal(read.snapshot.jarTakeovers, undefined)
  })

  test('the planted control reads, so each refusal below is the edit alone', () => {
    const read = readPlanted([TAKEOVER])
    assert.ok(read.ok)
    assert.deepEqual(read.snapshot.jarTakeovers, [TAKEOVER])
  })

  const { enrolledMeExchangeId: _cut, ...truncated } = TAKEOVER
  const MALFORMED: readonly (readonly [string, unknown])[] = [
    ['null', null],
    ['no list', TAKEOVER],
    ['an empty list', []],
    ['a null record', [null]],
    ['a truncated record', [truncated]],
    ['a truncated record beside a whole one', [TAKEOVER, truncated]],
    ['a blank handle', [{ ...TAKEOVER, targetPersona: ' ' }]],
    ['a mistyped exchange id', [{ ...TAKEOVER, probeExchangeId: 7 }]],
    ['an unknown mechanism', [{ ...TAKEOVER, authMechanism: 'basic' }]],
    ['an unknown incumbency', [{ ...TAKEOVER, incumbencyKind: 'assumed' }]],
    ['an unknown boundary', [{ ...TAKEOVER, boundary: 'same_tenant' }]],
    [
      'an unauthenticated write without its token control',
      [{ ...TAKEOVER, boundary: 'unauthenticated' }],
    ],
    [
      'a token control of a signed-in write',
      [{ ...TAKEOVER, wrongTokenDeniedExchangeId: 'anon_write' }],
    ],
    [
      'a token control that is another arm',
      [{ ...TAKEOVER, boundary: 'unauthenticated', wrongTokenDeniedExchangeId: 'anon_write' }],
    ],
    ['an unknown secret origin', [{ ...TAKEOVER, secretOrigin: 'guessed' }]],
    ['an inherited name as a tag', [{ ...TAKEOVER, incumbencyKind: 'toString' }]],
    ['an unknown member', [{ ...TAKEOVER, bearer: BEARER }]],
    ['one exchange cited for two arms', [{ ...TAKEOVER, actorMeExchangeId: 'owner_me' }]],
    ['one login claimed twice', [TAKEOVER, TAKEOVER]],
    ['an exchange the capsule never recorded', [{ ...TAKEOVER, preLoginDeniedExchangeId: 'gone' }]],
  ]
  for (const [what, plane] of MALFORMED)
    test(`${what} refuses the whole capsule`, () => {
      assert.deepEqual(readPlanted(plane), { ok: false, reason: 'invalid_capsule' })
    })

  test('a host gap refuses a malformed plane too', () => {
    const row = { ...hostGapCapsule([TAKEOVER]), jarTakeovers: [truncated] }
    assert.deepEqual(readKernelInputSnapshot(JSON.stringify(row), KIS_INLINE_ONLY), {
      ok: false,
      reason: 'invalid_capsule',
    })
  })

  test('capture throws on facts its own reader would refuse, and names no recorded value', () => {
    const leaking = { ...TAKEOVER, bearer: BEARER }
    const dangling = { ...TAKEOVER, enrolledMeExchangeId: BEARER }
    for (const [, capsuleOf] of FAMILIES)
      for (const bad of [leaking, dangling])
        assert.throws(
          () => capsuleOf([bad]),
          (err: unknown) => err instanceof TypeError && !err.message.includes(BEARER),
        )
  })

  test('no raw password, bearer or cookie of the round persists', () => {
    const live = JSON.stringify(tenancyCapsule([TAKEOVER]))
    for (const [, capsuleOf] of [FAMILIES[0], FAMILIES[1]]) {
      const { text } = persisted(capsuleOf([TAKEOVER]))
      for (const secret of [PASSWORD, BEARER, COOKIE]) {
        assert.ok(live.includes(secret))
        assert.equal(text.includes(secret), false)
      }
    }
  })

  test('a handle that spells a credential of the round is sealed; sanitizing twice changes nothing', () => {
    const jwt = 'eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJhbGljZSJ9.c2lnbmF0dXJlLXZhbHVl'
    const capsule = tenancyCapsule([{ ...TAKEOVER, targetPersona: jwt }])
    const clean = sanitizeKernelInputSnapshot(capsule)
    assert.equal(JSON.stringify(clean).includes(jwt), false)
    assert.deepEqual(sanitizeKernelInputSnapshot(clean).jarTakeovers, clean.jarTakeovers)
    const { read, text } = persisted(capsule)
    assert.equal(text.includes(jwt), false)
    assert.ok(read.ok)
  })
})
