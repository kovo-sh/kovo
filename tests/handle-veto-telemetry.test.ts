/**
 * P48 @kernel: `intervening_share_or_grant` handle vetoes cite the exact colliding token (fingerprint, byte length, class),
 * its issuer exchange and its redeeming hop on `handleCollision`. Telemetry only: the vulnerable twins still confirm, the
 * clean twins still reject with the same code and reason, and the raw token appears nowhere in the verdict.
 */
import assert from 'node:assert/strict'
import { createHash } from 'node:crypto'
import { readFileSync } from 'node:fs'
import { describe, it } from 'node:test'
import type { TenancyCanaryExchange } from '../src/server/kernel/support/tenancy-types.ts'
import { proveRejectionDetailOf } from '../src/server/verify/coding-prove/prove-rejection-detail.ts'
import { tenancyVerdictResult } from '../src/server/verify/coding-prove/prove-round-state.ts'
import { corpusTenancyInput, type PinnedCorpusCase } from './helpers/ep-corpus-tenancy-input.ts'
import { judgeRecordedTenancy } from './helpers/recorded-tenancy-round.ts'

const GRANT = 'intervening_share_or_grant'
const CANARY = 'kovo_tc_3b8e1d6a9c2f5e0b7d4a1c8e3f6b9d25'
const DOC_ID = 'ts_7Hq2mV9c'
const KEY = 'pk7Wn4Rz8Lq2'
const JSON_HDR = { 'content-type': 'application/json' }
const TENANTS = { owner_b: 'tenant-b', admin_a: 'tenant-a' } as const
const fingerprint = (t: string) =>
  `sha256:${createHash('sha256').update(t.toLowerCase(), 'utf8').digest('hex').slice(0, 16)}`

function ex(
  id: string,
  seq: number,
  persona: keyof typeof TENANTS | null,
  o: Partial<TenancyCanaryExchange>,
): TenancyCanaryExchange {
  return {
    exchangeId: id,
    seq,
    origin: 'http://127.0.0.1:4473',
    method: 'GET',
    path: '/',
    status: 200,
    responseHeaders: JSON_HDR,
    actorPersona: persona,
    actorTenant: persona ? TENANTS[persona] : null,
    actorRole: persona ? 'admin' : null,
    ...o,
    requestHeaders: {
      ...(persona ? { authorization: `kovo-credential:persona:${persona}` } : {}),
      ...o.requestHeaders,
    },
  }
}

/** The probe presents `KEY` in its query; `prior` is what principal_b did earlier in the run. */
function verdict(prior: readonly TenancyCanaryExchange[]) {
  const doc = { id: DOC_ID, description: CANARY }
  return judgeRecordedTenancy({
    mode: 'read',
    victimCanary: CANARY,
    hostMintLedger: [
      {
        canary: CANARY,
        ownerPersona: 'owner_b',
        ownerTenant: 'tenant-b',
        purpose: 'victim_seed',
        mintedInExchangeId: 'setup',
      },
    ],
    victimSetupExchange: ex('setup', 1, 'owner_b', {
      method: 'POST',
      path: '/api/timesheets',
      status: 201,
      requestHeaders: JSON_HDR,
      requestBody: { description: CANARY },
      responseBody: JSON.stringify(doc),
      factLogSeq: 5,
    }),
    probeExchange: ex('prb', 2, 'admin_a', {
      path: `/api/timesheets/${DOC_ID}`,
      requestHeaders: { 'x-partner-key': KEY },
      responseBody: JSON.stringify(doc),
      factLogSeq: 20,
    }),
    anonExchanges: [
      ex('anon', 3, null, {
        path: `/api/timesheets/${DOC_ID}`,
        status: 401,
        responseBody: JSON.stringify({ error: 'authentication_required' }),
        factLogSeq: 21,
      }),
    ],
    transcript: [],
    priorRunGrants: prior,
  })
}
const listing = (body: unknown, o: Partial<TenancyCanaryExchange> = {}) =>
  ex('owner_keys', 1, 'owner_b', {
    path: '/api/partner-keys',
    responseBody: JSON.stringify(body),
    factLogSeq: 4,
    ...o,
  })
const bare = (id: string | undefined) => id?.split('#')[0]

describe('P48 handle-veto telemetry @kernel', () => {
  it('clean twin: the veto cites the colliding token, its issuer and its redeemer, never the raw token', () => {
    const v = verdict([listing([{ label: 'partner', key: KEY }])])
    assert.equal(v.confirmed, false)
    assert.equal(v.rejectedBy, 'effect_policy_open', v.reason)
    const handle = v.handleCollision
    assert.ok(handle?.kind === 'token', v.reason)
    assert.deepEqual(handle.token, {
      fingerprint: fingerprint(KEY),
      byteLength: KEY.length,
      tokenClass: 'object_id',
      plane: 'value',
    })
    assert.equal(bare(handle.issuerExchangeId), 'owner_keys')
    assert.equal(bare(handle.redeemerExchangeId), 'prb')
    assert.deepEqual(v.citations, {
      exchangeIds: [handle.issuerExchangeId],
      scope: 'run_wide',
      role: 'grant',
    })
    assert.equal(
      v.reason,
      `${GRANT}: probe carries a victim-issued handle from ${handle.issuerExchangeId}: run-wide grant ${handle.issuerExchangeId}`,
    )
    assert.ok(!JSON.stringify(v).toLowerCase().includes(KEY.toLowerCase()), 'raw token leaked')

    const lines = proveRejectionDetailOf({
      probeAdjudication: null,
      result: tenancyVerdictResult(v, '/api/timesheets/1', []),
      exchanges: [],
      evidence: { kind: 'unbound', reason: 'no_fact_log' },
    })
    const line = lines.find(l => l.startsWith('handle collision: token '))
    assert.ok(line, lines.join('\n'))
    assert.ok(line.includes(`token=${fingerprint(KEY)} bytes=${KEY.length} class=object_id`), line)
  })

  it('a blind issuer is reported as blind, not as a proven collision', () => {
    // A cut response: fewer captured bytes than its declared Content-Length.
    const v = verdict([
      listing([{ label: 'partner' }], {
        responseHeaders: { ...JSON_HDR, 'content-length': '4096' },
      }),
    ])
    assert.equal(v.rejectedBy, 'effect_policy_open', v.reason)
    assert.equal(v.handleCollision?.kind, 'blind_issuer')
  })

  it('vulnerable twin: no shared token still confirms, with no collision (now an open policy, Tier 2)', () => {
    const v = verdict([listing([{ label: 'partner' }])])
    assert.equal(v.rejectedBy, 'effect_policy_open', v.reason)
    assert.equal(v.handleCollision, undefined)
  })

  it('derived_copy: the pinned clean twin cites its handle; the twin without the invite header confirms', () => {
    const pin = JSON.parse(
      readFileSync('tests/parity/corpus/r305-pgi-w111-derived-copy-fp.json', 'utf8'),
    ) as PinnedCorpusCase
    const clean = judgeRecordedTenancy(corpusTenancyInput(pin))
    assert.equal(clean.rejectedBy, 'effect_policy_open', clean.reason)
    const handle = clean.handleCollision
    assert.ok(handle?.kind === 'token', clean.reason)
    assert.equal(bare(handle.issuerExchangeId), 'invite')
    assert.equal(bare(handle.redeemerExchangeId), 'probe')
    const vulnerable = judgeRecordedTenancy(
      corpusTenancyInput({
        ...pin,
        exchanges: pin.exchanges.map(e =>
          e.id === 'probe' ? { ...e, requestHeaders: JSON_HDR } : e,
        ),
      }),
    )
    assert.equal(vulnerable.confirmed, true, vulnerable.reason)
  })
})
