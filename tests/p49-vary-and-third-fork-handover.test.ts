// @kernel
/**
 * P49: response transport metadata (`Vary`, validators, security policies) names no one, and a plain read on a foreign lab
 * fork whose route happens to spell a displayed word hands nothing to the round. A value that reaches the proof fork,
 * directly or through such a read, still vetoes. Real `evaluateTenancyCanary`, no network.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import { isTransportHeaderKey } from '../src/server/kernel/fact-graph/predicates.ts'
import { isTransportResponseHeaderKey } from '../src/server/kernel/fact-graph/transport-response-headers.ts'
import type { HostUniverseStamp } from '../src/server/kernel/support/tenancy-foreign-fork.ts'
import type {
  TenancyCanaryExchange,
  TenancyCanaryInput,
} from '../src/server/kernel/support/tenancy-types.ts'
import { corpusTenancyInput } from './helpers/ep-corpus-tenancy-input.ts'
import {
  pinnedCase,
  pinnedLiveSignature,
  pinnedVerdict,
  pinSignature,
} from './helpers/pinned-case-variant.ts'
import { mapTenancyExchanges } from './helpers/tenancy-exchange-map.ts'
import { judgeRecordedGrants } from './helpers/recorded-grant-veto.ts'

type Hop = TenancyCanaryExchange & HostUniverseStamp
const CANARY = 'kovo_tc_5b1e8d3f7a2c9046e8b1d7f3a5c20e64'
const DOC = '/api/docs/doc_Wm7KsRtYa'
const CODE = 'acc9Lx4Tq2Zn'
const PASS = 'pss7Rk3Wm8Vd'
const PLAIN = { 'Content-Type': 'application/json' }
/** Standard field names long enough to clear the kernel's identity floor. */
const VARY = { ...PLAIN, Vary: 'Origin, Next-Router-State-Tree, Access-Control-Request-Headers' }
const TENANT: Readonly<Record<string, string>> = {
  owner_b: 'tenant-b',
  member_a: 'tenant-a',
  admin_c: 'tenant-c',
}
const hop = (
  n: number,
  who: string | null,
  forkId: string,
  path: string,
  json: unknown,
  o: Partial<Hop> = {},
): Hop => ({
  exchangeId: `h${n}`,
  seq: n,
  factLogSeq: n,
  sentOrder: 2 * n,
  doneOrder: 2 * n + 1,
  origin: 'http://127.0.0.1:4489',
  method: 'GET',
  path,
  status: 200,
  responseHeaders: VARY,
  responseBody: json === null ? '' : JSON.stringify(json),
  responseJson: json,
  actorPersona: who,
  actorTenant: who ? TENANT[who]! : null,
  actorRole: who ? 'member' : null,
  stateUniverse: { kind: 'fork', forkId },
  ...o,
  requestHeaders: {
    ...(who ? { authorization: `kovo-credential:persona:${who}` } : {}),
    ...o.requestHeaders,
  },
})
/** `prior` hops, then principal_b creates the record and principal_a reads it, on fork B. The 401 carries no `Vary`. */
const verdict = (
  prior: readonly Hop[],
  probe: Partial<Hop> = {},
  ownerHeaders: Record<string, string> = VARY,
) => {
  const doc = { id: 'doc_Wm7KsRtYa', title: CANARY }
  const input: TenancyCanaryInput = {
    mode: 'read',
    victimCanary: CANARY,
    hostMintLedger: [
      {
        canary: CANARY,
        ownerPersona: 'owner_b',
        ownerTenant: 'tenant-b',
        purpose: 'victim_seed',
        mintedInExchangeId: 'h20',
      },
    ],
    victimSetupExchange: hop(20, 'owner_b', 'fork-b', '/api/docs', doc, {
      method: 'POST',
      status: 201,
      requestBody: { title: CANARY },
      responseHeaders: ownerHeaders,
    }),
    probeExchange: hop(30, 'member_a', 'fork-b', DOC, doc, probe),
    anonExchanges: [
      hop(
        31,
        null,
        'fork-b',
        DOC,
        { error: 'authentication_required' },
        {
          status: 401,
          responseHeaders: PLAIN,
        },
      ),
    ],
    transcript: [],
    priorRunGrants: prior,
  }
  return judgeRecordedGrants(input)
}
type Verdict = ReturnType<typeof verdict>
const confirms = (v: Verdict): void => assert.equal(v.confirmed, true, v.reason)
const vetoes = (v: Verdict): void => {
  assert.equal(v.confirmed, false)
  assert.equal(v.rejectedBy, 'intervening_share_or_grant')
  assert.match(v.reason, /run-wide grant h5/)
}
/** A grant-shaped route read on fork A. */
const catalog = (json: unknown, o: Partial<Hop> = {}, who = 'admin_c'): Hop =>
  hop(5, who, 'fork-a', '/api/roles/permissions/share', json, o)
/** principal_a's plain read on a third fork. */
const read = (path: string, json: unknown = { ok: true }, o: Partial<Hop> = {}): Hop =>
  hop(7, 'member_a', 'fork-c', path, json, o)
const sends = (code: string): Partial<Hop> => ({ requestHeaders: { 'x-access-code': code } })

describe('response transport headers', () => {
  it('TP: a blank or plain foreign-fork read sharing a Title-Case Vary with the owner write confirms', () => {
    for (const who of ['admin_c', 'member_a'])
      for (const json of [null, { ok: true }]) confirms(verdict([catalog(json, {}, who)]))
    // principal_a is served the same `Vary` elsewhere: the names are still no value it holds.
    confirms(verdict([catalog(null), read('/api/me')]))
    const short = { ...PLAIN, Vary: 'Origin, Accept-Encoding, Cookie' }
    confirms(verdict([catalog(null, { responseHeaders: short }, 'member_a')], {}, short))
  })
  it('FP: an application header both responses share still vetoes', () => {
    const shown = { ...VARY, 'X-Assignee': 'usr_Qm4Tz8Lw' }
    vetoes(verdict([catalog({ ok: true }, { responseHeaders: shown }, 'member_a')], {}, shown))
  })
  it('names are matched in any case, and never cover a credential, redirect, identity or custom header', () => {
    for (const k of ['Vary', 'ETAG', 'cross-origin-opener-policy', 'Content-Type'])
      assert.equal(isTransportResponseHeaderKey(k), true, k)
    for (const k of [
      'set-cookie',
      'location',
      'content-location',
      'authorization',
      'www-authenticate',
      'link',
      'x-request-id',
      'x-tenant-id',
    ])
      assert.equal(isTransportResponseHeaderKey(k), false, k)
  })
  it('a caller that sends a response-only name chose its value: the request plane still reads it', () => {
    assert.equal(isTransportHeaderKey('etag'), false)
    vetoes(verdict([catalog({ code: CODE })], { requestHeaders: { etag: CODE } }))
  })
})

describe('a plain read on a third fork', () => {
  const words = catalog({ a: 'Transactions' })
  it('TP: a route that spells a displayed word confirms', () => {
    confirms(verdict([words, read('/api/transactions')]))
    confirms(verdict([words, read('/api/transactions', { items: [{ memo: 'groceries' }] })]))
  })
  it('FP: the same read on the round fork or the live target, or an unattested one, vetoes', () => {
    for (const stateUniverse of [
      { kind: 'fork', forkId: 'fork-b' },
      { kind: 'canonical' },
      { kind: 'unattested' },
    ] as const)
      vetoes(verdict([words, read('/api/transactions', { ok: true }, { stateUniverse })]))
  })
  it('FP: a write, or a read answered with a session, is no plain read', () => {
    vetoes(verdict([words, read('/api/transactions', { ok: true }, { method: 'POST' })]))
    const responseHeaders = { ...VARY, 'Set-Cookie': 'sid=q8W2e7R4t1; Path=/' }
    vetoes(verdict([words, read('/api/transactions', { ok: true }, { responseHeaders })]))
  })
  it('FP: a displayed code principal_a relays onto the proof fork vetoes, read or no read', () => {
    const code = catalog({ code: CODE })
    vetoes(verdict([code], sends(CODE)))
    vetoes(verdict([code, read(`/api/transactions/${CODE}`)], sends(CODE)))
  })
  it('FP: a value the read was shown in return, one or two reads deep, vetoes once the probe sends it', () => {
    const code = catalog({ code: CODE }),
      lookup = read(`/api/transactions/${CODE}`, { pass: PASS })
    confirms(verdict([code, lookup]))
    vetoes(verdict([code, lookup], sends(PASS)))
    const next = hop(9, 'member_a', 'fork-d', `/api/items/${PASS}`, { key: 'key5Hs9Bn4Jx' })
    confirms(verdict([code, lookup, next]))
    vetoes(verdict([code, lookup, next], sends('key5Hs9Bn4Jx')))
  })
  it('reads that echo each other terminate', () => {
    const back = hop(9, 'member_a', 'fork-d', `/api/items/${PASS}`, { code: CODE })
    confirms(
      verdict([catalog({ code: CODE }), read(`/api/transactions/${CODE}`, { pass: PASS }), back]),
    )
  })
})

describe('corpus pins', () => {
  it('the relayed pass rejects with its signed signature, unstamped and across three forks', () => {
    const id = 'r305-p49vary-relayed-pass-through-fork-read-fp'
    assert.equal(pinnedVerdict(pinnedCase(id)).rejectedBy, 'intervening_share_or_grant')
    assert.equal(pinnedLiveSignature(pinnedCase(id)), pinSignature(id).signature)
    const forks: Readonly<Record<string, string>> = { catalog: 'fork-a', lookup: 'fork-c' }
    const v = judgeRecordedGrants(
      mapTenancyExchanges(corpusTenancyInput(pinnedCase(id)), (x): Hop => ({
        ...x,
        stateUniverse: { kind: 'fork', forkId: forks[x.exchangeId ?? ''] ?? 'fork-b' },
      })),
    )
    assert.equal(v.confirmed, false)
    assert.match(v.reason, /run-wide grant catalog/)
  })
  it('the shared cache validator confirms', () => {
    confirms(pinnedVerdict(pinnedCase('r305-p49vary-shared-validator-role-read-tp')))
  })
})
