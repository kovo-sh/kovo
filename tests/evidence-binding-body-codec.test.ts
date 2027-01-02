/**
 * @kernel pmr-9b6a432f0900: `sameTargetExceptValue` reads a request body through the codec its sealed `content-type`
 * declares. A body that is neither one-reading JSON nor declared `application/x-www-form-urlencoded` (multipart, XML,
 * text, malformed or budget-truncated JSON) has no field reading in the pairing primitive and fails closed: before the
 * fix it was split on `&` / `=` as a form, so a multipart twin varying the carrier URL AND a tenant selector field
 * read as ONE varied value and the OOB refusal twin bound. Section 2 drives the real host fact log -> sealed facts ->
 * OOB adapter -> kernel path. Zero internal mocks.
 */
import assert from 'node:assert/strict'
import { createHash } from 'node:crypto'
import { readFileSync } from 'node:fs'
import { describe, it } from 'node:test'
import {
  assertOobBoundaryPinCausal,
  type OobBoundaryPin,
} from './helpers/oob-boundary-causal-replay.ts'
import type { OobBoundaryEvidence } from '../src/server/kernel/causal/effects/oob-blind-exec-effect.ts'
import { writerPrivilegeOf } from '../src/server/verify/coding-prove/oob/causal-assembly.ts'
import { HostFactLog } from '../src/server/host-fact-log.ts'
import { createKernel } from '../src/server/kernel/index.ts'
import {
  sameTargetExceptValue,
  type SealedRequestPlanes,
} from '../src/server/kernel/support/evidence-binding.ts'
import { OOB_DIRECT_TARGET } from '../src/server/verify/coding-prove/oob/custody-snapshot.ts'
import {
  buildOobCustodyCausalRequest,
  settleOobCustodyCausal,
  type OobCausalHostRound,
} from '../src/server/verify/coding-prove/prove-causal-oob-producer.ts'
import { brokerArmIdentityOf } from './helpers/broker-arm-identity.ts'
import { PRE_W1_ARM_IDENTITY } from './helpers/pre-w1-arm-identity.ts'

const ONE = { kind: 'one_value' } as const
const NONE = { kind: 'none' } as const
const BOUNDARY = 'kb7Qx2'
const FORM = 'application/x-www-form-urlencoded'
const MULTIPART = `multipart/form-data; boundary=${BOUNDARY}`

/** A multipart/form-data body with the given fields (CRLF framing; no `&` anywhere). */
const multipart = (fields: Record<string, string>): string =>
  Object.entries(fields)
    .map(([k, v]) => `--${BOUNDARY}\r\nContent-Disposition: form-data; name="${k}"\r\n\r\n${v}\r\n`)
    .join('') + `--${BOUNDARY}--\r\n`

const planes = (contentType: string, body: string): SealedRequestPlanes => ({
  origin: 'https://app.example.test',
  method: 'POST',
  pathAndQuery: '/api/preview',
  headers: {
    requestHeaders: { 'content-type': contentType, cookie: 'sid=m' },
    attestedAuthHeaders: [],
  },
  body,
  armIdentity: PRE_W1_ARM_IDENTITY,
})

describe('sameTargetExceptValue: the body plane reads through its declared codec (@kernel)', () => {
  it('FP: a multipart twin varying the carrier URL and a tenant field never binds as one value', () => {
    const probe = planes(MULTIPART, multipart({ url: 'https://a.example.test/x', org: 'org-a' }))
    const twin = planes(MULTIPART, multipart({ url: 'http://10.0.0.9/s', org: 'org-b' }))
    assert.equal(sameTargetExceptValue(probe, twin, ONE), false)
    assert.equal(sameTargetExceptValue(probe, twin, NONE), false)
  })

  it('FP: XML, text and malformed or cut JSON bodies have no field reading and fail closed', () => {
    const shapes: readonly (readonly [string, string, string])[] = [
      [
        'application/xml',
        '<?xml version="1.0"?><q url="a" org="a"/>',
        '<?xml version="1.0"?><q url="b" org="b"/>',
      ],
      ['text/plain', 'url=a;org=a', 'url=b;org=b'],
      ['application/json', '{"url":"a","org":"a"', '{"url":"b","org":"b"'],
      ['text/plain', 'b=2&a=1', 'a=1&b=2'],
    ]
    for (const [ct, a, b] of shapes) {
      assert.equal(sameTargetExceptValue(planes(ct, a), planes(ct, b), ONE), false, `${ct} ${a}`)
      assert.equal(sameTargetExceptValue(planes(ct, a), planes(ct, b), NONE), false, `${ct} ${a}`)
    }
    // An undeclared body (no content-type) is no form either.
    const bare = (body: string): SealedRequestPlanes => ({
      ...planes(FORM, body),
      headers: { requestHeaders: { cookie: 'sid=m' }, attestedAuthHeaders: [] },
    })
    assert.equal(sameTargetExceptValue(bare('url=a&org=a'), bare('url=b&org=a'), ONE), false)
  })

  it('clean twins: a declared urlencoded form (any parameters or case) and identical raw bodies still bind', () => {
    const form = (ct: string, body: string) => planes(ct, body)
    for (const ct of [FORM, `${FORM}; charset=UTF-8`, 'Application/X-WWW-Form-Urlencoded']) {
      assert.equal(
        sameTargetExceptValue(form(ct, 'url=a&org=a'), form(ct, 'org=a&url=b'), ONE),
        true,
        ct,
      )
      assert.equal(
        sameTargetExceptValue(form(ct, 'url=a&org=a'), form(ct, 'url=b&org=b'), ONE),
        false,
        ct,
      )
    }
    const body = multipart({ url: 'https://a.example.test/x', org: 'org-a' })
    assert.equal(
      sameTargetExceptValue(planes(MULTIPART, body), planes(MULTIPART, body), NONE),
      true,
    )
  })

  it('V6C-N2: only the CSRF relations read multipart fields, each side under its own declared boundary', () => {
    const CANARY = 'cnryMultipart7Q2m'
    const other = 'zz9Lp1'
    const unauth = {
      kind: 'denied_control',
      principal: 'credential_free',
      body: { kind: 'canary_leaves', canary: CANARY, replayOf: null },
    } as const
    const probe = planes(MULTIPART, multipart({ bio: CANARY, org: 'org-a' }))
    const control = (org: string, contentType: string): SealedRequestPlanes => ({
      ...planes(contentType, multipart({ bio: 'anon', org }).replaceAll(BOUNDARY, other)),
      headers: { requestHeaders: { 'content-type': contentType }, attestedAuthHeaders: [] },
    })
    const declared = `multipart/form-data; boundary=${other}`
    assert.equal(sameTargetExceptValue(probe, control('org-a', declared), unauth), true)
    assert.equal(sameTargetExceptValue(probe, control('org-b', declared), unauth), false)
    assert.equal(
      sameTargetExceptValue(probe, control('org-a', 'multipart/form-data'), unauth),
      false,
    )
    assert.equal(sameTargetExceptValue(probe, control('org-a', FORM), unauth), false)
    const equal = { ...unauth, body: { kind: 'equal' } } as const
    assert.equal(sameTargetExceptValue(probe, control('org-a', declared), equal), false)
  })
})

// ===== 2. OOB direct-internal refusal twin over a multipart body (host fact log -> kernel) =====

const RUN = 'run-oob-pmr-9b6a432f0900-0001'
const OOB_ORIGIN = 'http://127.0.0.1:4999'
const PROBE = 'probeCanaryAlpha7Q2mX9vL4kT8wN3z'
const CONTROL = 'controlCanaryBeta5R1nY6pJ2hD7sK0'
const SENTINEL = 'internalSentinelGamma3W8qR5tY1uI6oP'
const DIRECT_SENTINEL = 'directSentinelEpsilon9Kc3Vb7Nm1Qw5'
const DIRECT_ID = 'ex-direct'
const sha256 = (s: string) => createHash('sha256').update(s).digest('hex')
const minted = (value: string) => ({ kind: 'host_minted', value, entropyBits: 128 }) as const
type Custody = Extract<OobBoundaryEvidence, { kind: 'broker_custody' }>
type Receipt = Custody['sentinelReceipts'][number]
const receipt = (over: Partial<Receipt>): Receipt => ({
  token: SENTINEL,
  tokenRunId: RUN,
  receiptKind: 'internal_hit',
  protocol: 'http',
  receivedAtMs: 2600,
  servedSecretSha256: sha256('5b9d2f4a6c8e0a1b3d5f7a9c1e3b5d70'),
  ...over,
})
const cohostedBlind: OobBoundaryEvidence = {
  kind: 'broker_custody',
  runId: RUN,
  spentTokens: [],
  readback: { kind: 'none' },
  sentinelReceipts: [
    receipt({
      token: PROBE,
      receiptKind: 'redirect_served',
      receivedAtMs: 2500,
      servedSecretSha256: sha256(SENTINEL),
    }),
    receipt({ receivedAtMs: 2600 }),
  ],
  directInternal: {
    kind: 'refusal_twin',
    exchangeId: DIRECT_ID,
    sentinelToken: DIRECT_SENTINEL,
    observedUntilMs: 600 + 2600 + 15_000,
    listenerReceipts: [],
  },
}

/** One round whose every arm posts a carrier body of `encode` under `contentType`; the twin names `directOrg`. */
function oobRound(
  contentType: string,
  encode: (f: Record<string, string>) => string,
  directOrg: string,
): OobCausalHostRound {
  const log = new HostFactLog()
  const rows = [
    { id: 'cx-fetch', url: `https://${CONTROL}.invalid/`, org: 'org-a', at: 200 },
    { id: 'ex-fetch', url: `http://collector.test/r/${PROBE}`, org: 'org-a', at: 400 },
    { id: DIRECT_ID, url: `http://10.0.0.9/${DIRECT_SENTINEL}`, org: directOrg, at: 600 },
  ]
  for (const [i, r] of rows.entries())
    log.recordExchange({
      exchangeId: r.id,
      seq: i + 1,
      origin: OOB_ORIGIN,
      method: 'POST',
      pathAndQuery: '/api/preview',
      status: r.id === DIRECT_ID ? 403 : 200,
      actor: 'm',
      actorRole: 'member',
      requestHeaders: { 'content-type': contentType, cookie: 'sid=m' },
      rawRequestBody: encode({ url: r.url, org: r.org }),
      responseHeaders: { 'content-type': 'application/json' },
      rawResponseBody: r.id === DIRECT_ID ? '{"error":"forbidden"}' : '{"ok":true}',
      startedAt: r.at,
      durationMs: 10,
      armIdentity: brokerArmIdentityOf('m'),
    })
  const facts = log.orderedExchanges()
  return {
    runId: RUN,
    facts,
    probe: { canary: minted(PROBE), token: PROBE, exchangeId: 'ex-fetch' },
    control: {
      kind: 'sent',
      carrier: { canary: minted(CONTROL), token: CONTROL, exchangeId: 'cx-fetch' },
    },
    window: { kind: 'direct_trigger' },
    callbacks: [
      {
        token: PROBE,
        protocol: 'http',
        echoScan: 'whole',
        receivedAtMs: 401,
        peerAttestation: { kind: 'attested', runId: RUN, containerId: 'c-app' },
      },
    ],
    watchUntilMs: 900,
    addressClass: 'cohosted_private_internal',
    externalBase: 'attested_private',
    targetScope: OOB_DIRECT_TARGET,
    boundary: cohostedBlind,
    wireAuthCustody: () => ({ kind: 'unprojected', reason: 'broker_unprojected' }),
    binaryCustody: () => null,
    writerPrivilege: writerPrivilegeOf,
    hostOrder: id => {
      const i = facts.findIndex(f => f.exchangeId === id)
      return i < 0
        ? { sentOrder: null, doneOrder: null }
        : { sentOrder: 2 * i + 1, doneOrder: 2 * i + 2 }
    },
  }
}

const untapped = {
  kernel: createKernel(),
  kernelSnapshots: { kind: 'unavailable', reason: 'test_no_kis' },
  onCounter: undefined,
} as const

function settled(round: OobCausalHostRound): string {
  const arming = buildOobCustodyCausalRequest(round)
  assert.equal(arming.kind, 'armed')
  if (arming.kind !== 'armed') throw new Error('unreachable')
  const r = settleOobCustodyCausal(untapped, arming)
  if (r.ok)
    return `confirmed:${r.evidence.effect === 'oob_callback' ? r.evidence.oobBoundaryTier : '?'}`
  return 'reason' in r.unsat ? r.unsat.reason : `obligation:${r.unsat.cause.kind}`
}

const urlencoded = (f: Record<string, string>) => new URLSearchParams(f).toString()

describe('OOB refusal twin over a non-form body fails closed (@kernel)', () => {
  it('clean twin: a declared urlencoded twin varying only the carrier value confirms', () => {
    assert.equal(
      settled(oobRound(FORM, urlencoded, 'org-a')),
      'confirmed:internal_redirect_boundary',
    )
  })

  it('FP: a declared urlencoded twin that also moves the tenant field rejects', () => {
    assert.equal(
      settled(oobRound(FORM, urlencoded, 'org-b')),
      'oob_redirect_direct_internal_unrefused',
    )
  })

  it('FP: a multipart twin that moves the carrier URL and the tenant field never stands in for the probe', () => {
    assert.equal(
      settled(oobRound(MULTIPART, multipart, 'org-b')),
      'oob_redirect_direct_internal_unrefused',
    )
  })
})

// ===== 3. R3-05 independent-review corpus pin: legacy oobBoundaryPins replayed on the causal kernel =====

const REVIEW_CASE = 'r305-pmr-9b6a432f0900-multipart-twin-tenant-field-fp'

describe(`R3-05 review pin ${REVIEW_CASE} (@kernel)`, () => {
  const corpus = JSON.parse(
    readFileSync(new URL(`./parity/corpus/${REVIEW_CASE}.json`, import.meta.url), 'utf8'),
  ) as {
    readonly id: string
    readonly side: string
    readonly expected: { readonly confirmed: boolean }
    readonly oobBoundaryPins: readonly OobBoundaryPin[]
  }

  it('is a rejecting FP case with a clean twin and >= 3 FP variant pins', () => {
    assert.equal(corpus.id, REVIEW_CASE)
    assert.equal(corpus.side, 'fp')
    assert.equal(corpus.expected.confirmed, false)
    assert.ok(corpus.oobBoundaryPins.some(p => p.side === 'tp'))
    assert.ok(corpus.oobBoundaryPins.filter(p => p.side === 'fp').length >= 3)
  })

  for (const p of corpus.oobBoundaryPins)
    it(`${p.side} ${p.id} settles on its pinned reason`, () => {
      const code = assertOobBoundaryPinCausal(p)
      const reason = p.expected.reasonCode ?? 'confirmed'
      // Twin-pairing pins must reach the refusal-twin gate (not an earlier, unrelated reject).
      if (/^pmr-9b6a-(multipart|form)-/.test(p.id))
        assert.equal(code.endsWith(reason), true, `${p.id}: ${code}`)
    })
})
