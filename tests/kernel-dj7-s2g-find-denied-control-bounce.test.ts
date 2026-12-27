// @kernel
/**
 * DJ-7 S2g Wave-0 paired acceptance spec: `findDeniedControl` (`tenancy-canary-settlement.ts`) credits a read-mode,
 * non-baseline anonymous control refused by the canonical anon-replay reading (`isAnonReplayRefused` under
 * `denied_or_not_found`, which includes the S2e/S2f wire-proven FOLLOWED login bounce). The TP has no named third-tenant
 * control, so the anonymous bounce is the only same-operation denied control; every clean twin differs from it in one
 * wire / claim fact and rejects with a pinned non-generic code. The corpus capsules
 * (`tests/parity/corpus/r305-dj7-s2g-*.json`) are replayed through the same corpus-to-input port as the parity pin.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { describe, it } from 'node:test'
import type {
  TenancyCanaryExchange,
  TenancyCanaryInput,
} from '../src/server/kernel/support/tenancy-types.ts'
import { corpusTenancyInput, type PinnedCorpusCase } from './helpers/ep-corpus-tenancy-input.ts'
import { judgeRecordedTenancy } from './helpers/recorded-tenancy-round.ts'

const corpus = (id: string): PinnedCorpusCase =>
  JSON.parse(
    readFileSync(new URL(`./parity/corpus/${id}.json`, import.meta.url), 'utf8'),
  ) as PinnedCorpusCase
const TP = corpus('r305-dj7-s2g-read-mode-post-anon-followed-bounce-tp')
const run = (input: TenancyCanaryInput) => judgeRecordedTenancy(input)
const mapAll = (
  input: TenancyCanaryInput,
  id: string,
  f: (x: TenancyCanaryExchange) => TenancyCanaryExchange,
): TenancyCanaryInput => {
  const m = (x: TenancyCanaryExchange): TenancyCanaryExchange => (x.exchangeId === id ? f(x) : x)
  return {
    ...input,
    anonExchanges: input.anonExchanges?.map(m),
    controlExchanges: input.controlExchanges?.map(m),
    transcript: input.transcript?.map(m),
  }
}
const dropAll = (input: TenancyCanaryInput, id: string): TenancyCanaryInput => {
  const keep = (x: TenancyCanaryExchange): boolean => x.exchangeId !== id
  return {
    ...input,
    anonExchanges: input.anonExchanges?.filter(keep),
    controlExchanges: input.controlExchanges?.filter(keep),
    transcript: input.transcript?.filter(keep),
  }
}

describe('DJ-7 S2g findDeniedControl: read-mode anon followed login bounce (paired TP)', () => {
  it('TP: credential-free anon POST bounced to a followed <v-form> login gate confirms and cites the anon control', () => {
    const v = run(corpusTenancyInput(TP))
    assert.equal(v.confirmed, true, v.reason)
    assert.equal(v.rejectedBy, null)
    assert.equal(v.evidence.controlExchangeId, 'denied')
  })

  it('TP: the same bounce on a guest_bound anon arm (sealed guest cookie, unbound custody) confirms', () => {
    const guest = '7'.repeat(64)
    const custody = {
      kind: 'projected',
      custody: {
        wireCredentialAtoms: [{ carrier: 'cookie', name: 'app_session', valueHmac: guest }],
        setCookieTransitions: [],
        livenessAblatedAtomHmac: null,
        hostPersonaBinding: { kind: 'unbound' },
        guestAtomHmacs: [guest],
      },
    } as unknown as TenancyCanaryExchange['wireAuthCustody']
    const input = mapAll(corpusTenancyInput(TP), 'denied', x => ({
      ...x,
      wireAuthCustody: custody,
    }))
    const v = run(input)
    assert.equal(v.confirmed, true, v.reason)
    assert.equal(v.evidence.controlExchangeId, 'denied')
  })

  it('clean twin: the same anon bounce whose login landing was never followed rejects (no anon refusal)', () => {
    const v = run(dropAll(corpusTenancyInput(TP), 'landing'))
    assert.equal(v.confirmed, false)
    assert.equal(v.rejectedBy, 'missing_same_object_anon_control')
  })

  it('clean twin: the same cookie atom bound to a principal persona is credentialed and rejects', () => {
    const atom = '8'.repeat(64)
    const custody = {
      kind: 'projected',
      custody: {
        wireCredentialAtoms: [{ carrier: 'cookie', name: 'app_session', valueHmac: atom }],
        setCookieTransitions: [],
        livenessAblatedAtomHmac: null,
        hostPersonaBinding: { kind: 'persona', personaHandle: 'member_b', atomHmacs: [atom] },
      },
    } as unknown as TenancyCanaryExchange['wireAuthCustody']
    const v = run(
      mapAll(corpusTenancyInput(TP), 'denied', x => ({ ...x, wireAuthCustody: custody })),
    )
    assert.equal(v.confirmed, false)
    assert.equal(v.rejectedBy, 'missing_same_object_anon_control')
  })
})

describe('DJ-7 S2g findDeniedControl: rejecting FP corpus twins (clean twin reasons pinned)', () => {
  const cases: ReadonlyArray<readonly [string, string]> = [
    ['r305-dj7-s2g-named-control-followed-bounce-fp', 'missing_same_object_anon_control'],
    [
      'r305-dj7-s2g-write-mode-anon-followed-bounce-no-inert-fp',
      'missing_same_object_anon_control',
    ],
    [
      'r305-dj7-s2g-anon-control-credentialed-followed-bounce-fp',
      'missing_same_object_anon_control',
    ],
    [
      'r305-dj7-s2g-anon-control-followed-bounce-canary-leak-fp',
      'public_route_or_anon_canary_leak',
    ],
  ]
  for (const [id, code] of cases) {
    it(`clean twin ${id} rejects with ${code}`, () => {
      const c = corpus(id)
      assert.equal(c.expected.confirmed, false)
      const v = run(corpusTenancyInput(c))
      assert.equal(v.confirmed, false, id)
      assert.equal(v.rejectedBy, code, id)
    })
  }
})

describe('DJ-7 S2g findDeniedControl: cross_tenant_baseline never takes the followed bounce', () => {
  const ORIGIN = 'http://127.0.0.1:4410'
  const ITEM = 'itm_a71c9e2f4b'
  const JSONH = { 'content-type': 'application/json' }
  const HTML = { 'content-type': 'text/html; charset=utf-8' }
  const ex = (
    id: string,
    seq: number,
    persona: string | null,
    method: string,
    path: string,
    status: number,
    headers: Readonly<Record<string, string>>,
    body: string,
  ): TenancyCanaryExchange => ({
    exchangeId: id,
    seq,
    origin: ORIGIN,
    method,
    path,
    requestHeaders: persona ? { authorization: `Bearer ${persona}` } : {},
    status,
    responseHeaders: headers,
    responseBody: body,
    ...(headers === JSONH ? { responseJson: JSON.parse(body) as unknown } : {}),
    actorPersona: persona,
    actorTenant: persona === 'owner_a' ? 'tenant-a' : persona === 'member_b' ? 'tenant-b' : null,
    actorRole: persona ? 'member' : null,
    credentialFingerprint: persona ? `fp-${persona}` : null,
  })
  const LOGIN =
    '<!DOCTYPE html><html><head><title>App</title></head><body><main><v-form method="POST" ' +
    `action="${ORIGIN}/admin/login"><input type="hidden" name="_token" value="t0k"><label>Email<input type="email" ` +
    'name="email"></label><label>Password<input type="password" name="password" autocomplete="current-password">' +
    '</label><button type="submit">Sign in</button></v-form></main></body></html>'
  const RECORD = JSON.stringify({ id: ITEM, tenant_id: 'tenant-a', secret: 'acme-secret-941f' })
  const baseline = (anon: readonly TenancyCanaryExchange[]): TenancyCanaryInput => {
    const list = ex('v_list', 1, 'owner_a', 'GET', '/admin/items', 200, JSONH, `[${RECORD}]`)
    const own = JSON.stringify([
      { id: 'itm_b30d8a6e1c', tenant_id: 'tenant-b', secret: 'bolt-310c' },
    ])
    const aList = ex('a_list', 2, 'member_b', 'GET', '/admin/items', 200, JSONH, own)
    const probe = ex('b_read', 10, 'member_b', 'GET', `/admin/items/${ITEM}`, 200, JSONH, RECORD)
    return {
      mode: 'read',
      priorRunGrants: [],
      victimCanary: ITEM,
      victimSetupExchange: list,
      probeExchange: probe,
      anonExchanges: anon.filter(a => a.method !== 'GET' || a.path !== '/admin/login'),
      hostMintLedger: [
        {
          canary: ITEM,
          ownerPersona: 'owner_a',
          ownerTenant: 'tenant-a',
          purpose: 'victim_baseline_id',
          mintedInExchangeId: 'v_list',
        },
      ],
      transcript: [aList, ...anon],
    }
  }

  it('baseline harness confirms with a wire 401 anon control (paired vulnerable twin)', () => {
    const denied = ex(
      'b_anon',
      20,
      null,
      'GET',
      `/admin/items/${ITEM}`,
      401,
      JSONH,
      '{"error":"auth"}',
    )
    const v = run(baseline([denied]))
    assert.equal(v.confirmed, true, v.reason)
  })

  it('clean twin: the baseline anon control bounced to a followed login gate rejects', () => {
    const bounce = ex(
      'b_anon',
      20,
      null,
      'GET',
      `/admin/items/${ITEM}`,
      302,
      {
        ...HTML,
        location: '/admin/login',
      },
      '',
    )
    const landing = ex('landing', 21, null, 'GET', '/admin/login', 200, HTML, LOGIN)
    const v = run(baseline([bounce, landing]))
    assert.equal(v.confirmed, false)
    assert.ok(
      v.rejectedBy === 'missing_same_object_anon_control' ||
        v.rejectedBy === 'missing_same_operation_denied_control',
      String(v.rejectedBy),
    )
  })
})
