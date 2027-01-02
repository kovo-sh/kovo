// @kernel
/**
 * P49: a read on a foreign lab fork that merely shares response headers or catalog literals with the round's own
 * responses leaves the proof; a value that can name principal_a still vetoes. Real `evaluateTenancyCanary`, no network.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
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
const USER = 'usr_Qm4Tz8Lw'
const JSON_TYPE = { 'content-type': 'application/json' }
/** Headers a server adds to every response, the refusals included. */
const POLICY = {
  ...JSON_TYPE,
  'cache-control': 'no-store, must-revalidate',
  'x-content-type-options': 'nosniff',
  'x-frame-options': 'DENY',
  'referrer-policy': 'strict-origin-when-cross-origin',
  'strict-transport-security': 'max-age=31536000; includeSubDomains',
  vary: 'Access-Control-Request-Headers',
}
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
  responseHeaders: POLICY,
  responseBody: JSON.stringify(json),
  responseJson: json,
  actorPersona: who,
  actorTenant: who ? TENANT[who]! : null,
  actorRole: who ? 'member' : null,
  stateUniverse: { kind: 'fork', forkId },
  requestHeaders: who ? { authorization: `kovo-credential:persona:${who}` } : {},
  ...o,
})
/** Foreign-fork `prior`, then principal_b creates the record and principal_a reads it on fork B. */
const verdict = (
  prior: readonly Hop[],
  record: object = {},
  ownerHeaders: Record<string, string> = POLICY,
  anonHeaders: Record<string, string> = POLICY,
) => {
  const doc = { id: 'doc_Wm7KsRtYa', title: CANARY, ...record }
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
    probeExchange: hop(30, 'member_a', 'fork-b', DOC, doc),
    anonExchanges: [
      hop(
        31,
        null,
        'fork-b',
        DOC,
        { error: 'authentication_required' },
        {
          status: 401,
          responseHeaders: anonHeaders,
        },
      ),
    ],
    transcript: [],
    priorRunGrants: prior,
  }
  return judgeRecordedGrants(input)
}
const confirms = (v: ReturnType<typeof verdict>): void => assert.equal(v.confirmed, true, v.reason)
const vetoes = (v: ReturnType<typeof verdict>): void => {
  assert.equal(v.confirmed, false)
  assert.equal(v.rejectedBy, 'intervening_share_or_grant')
  assert.match(v.reason, /run-wide grant h5/)
}

const LITERAL = 'workspace-documents-read'
const CATALOG = { roles: [{ name: 'Reader', grants: [LITERAL, 'workspace-members-invite'] }] }
/** A third tenant's admin lists the role catalog: its route reads as a grant, its method changes nothing. */
const catalog = (json: unknown = CATALOG, o: Partial<Hop> = {}): Hop =>
  hop(5, 'admin_c', 'fork-a', '/api/roles/permissions/share', json, o)
/** principal_a's own write on fork A. */
const upload = (json: unknown, headers: Record<string, string> = POLICY): Hop =>
  hop(5, 'member_a', 'fork-a', '/api/files/share', json, {
    method: 'POST',
    status: 201,
    requestBody: { note: 'quarterly' },
    responseHeaders: headers,
  })

describe('response headers every caller is served', () => {
  it('the catalog read is a grant candidate: on the round fork it vetoes', () => {
    vetoes(verdict([catalog(CATALOG, { stateUniverse: { kind: 'fork', forkId: 'fork-b' } })]))
  })
  it('TP: a catalog read or a principal_a write sharing security headers confirms', () => {
    confirms(verdict([catalog()]))
    confirms(verdict([upload({ ok: true })]))
  })
  it('FP: an assignee in the same-named header of both responses vetoes', () => {
    const shown = { ...POLICY, 'x-assignee': USER }
    vetoes(verdict([upload({ ok: true }, shown)], {}, shown))
    vetoes(verdict([upload({ id: USER })], {}, shown))
  })
})

describe('a foreign-fork read principal_a did not send', () => {
  it('TP: catalog literals the record also carries confirm', () => {
    confirms(verdict([catalog()], { scope: LITERAL }))
    confirms(verdict([catalog(CATALOG, { actorTenant: null })], { scope: LITERAL }))
  })
  it('FP: an id the read shows that the record names vetoes', () => {
    vetoes(verdict([catalog({ members: [USER] })], { assignee: USER }))
  })
  it('FP: an id principal_a holds elsewhere vetoes, though only the create names it', () => {
    const me = hop(
      4,
      'member_a',
      'fork-a',
      '/api/me',
      { ok: true },
      {
        responseHeaders: { ...POLICY, 'x-user': USER },
      },
    )
    const shown = { ...POLICY, 'x-assignee': USER }
    vetoes(verdict([me, catalog({ members: [USER] })], {}, shown))
    confirms(verdict([catalog({ members: [USER] })], {}, shown))
  })
  it('FP: the same literal from principal_a, an unnamed caller or a declared grant vetoes', () => {
    const own = { actorPersona: 'member_a', actorTenant: 'tenant-a' }
    for (const o of [own, { actorPersona: null }, { isShareOrGrantMutation: true }])
      vetoes(verdict([catalog(CATALOG, o)], { scope: LITERAL }))
  })
})

describe('a principal_a upload whose value an owner response names', () => {
  it('FP: the echoed user id is the assignee', () => {
    vetoes(verdict([upload({ id: USER })], { assignee: USER }))
    confirms(verdict([upload({ id: USER })], { assignee: 'usr_Other5Kd8Qp' }))
  })
  it('the pin rejects with its signed signature, unstamped and across forks', () => {
    const id = 'r305-p49ffv-assignee-in-same-response-header-fp'
    {
      assert.equal(pinnedVerdict(pinnedCase(id)).rejectedBy, 'intervening_share_or_grant')
      assert.equal(pinnedLiveSignature(pinnedCase(id)), pinSignature(id).signature)
    }
    const v = judgeRecordedGrants(
      mapTenancyExchanges(corpusTenancyInput(pinnedCase(id)), (x): Hop => ({
        ...x,
        stateUniverse: { kind: 'fork', forkId: x.exchangeId === 'upload' ? 'fork-a' : 'fork-b' },
      })),
    )
    assert.equal(v.confirmed, false)
    assert.match(v.reason, /run-wide grant upload/)
  })
})
