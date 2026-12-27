/**
 * c60-8e9a4966f5 (R3-05): the custody-view `responseText` reads a response body kept only pre-parsed (`pre_parsed_lossy`:
 * `responseJson` with no raw wire text) as `''`, so the handle veto's `custodyShown` never saw a whole custody credential a
 * run-wide victim read DISPLAYED in that JSON-only body: the `modOwn` own-credential exemption then cleared the prober's own
 * cookie and a clean twin confirmed. The view now surfaces the lossy arm (`responsePayload`) and `custodyShown` treats such a
 * body as blind (fail closed): it may display a credential its lossy record does not render byte-exact.
 *
 * Positive controls: the same listing as complete wire JSON that never shows the credential, and a pre-parsed-only read that
 * shares no token with the probe, still confirm. Rung-1 (<1s, zero LLM) through the real `evaluateTenancyCanary` entry point.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import type { TenancyCanaryExchange } from '../src/server/kernel/support/tenancy-types.ts'
import { buildOracleFactGraph } from '../src/server/kernel/support/share-grant-visibility.ts'
import { sealFactCustodyView } from '../src/server/kernel/evidence-view/custody-view.ts'
import { judgeRecordedTenancy } from './helpers/recorded-tenancy-round.ts'

const ORIGIN = 'http://127.0.0.1:4473'
const CANARY = 'kovo_tc_3b8e1d6a9c2f5e0b7d4a1c8e3f6b9d25'
const DOC_ID = 'ts_7Hq2mV9c'
const JSON_HDR = { 'content-type': 'application/json' }
const SESSION = 'app_session=4e9b2c7a1f8d3e605b2a'
/** A partner key a principal_b listing hands out; the vault later carried it in principal_a's attested cookie jar. */
const KEY = 'pk7Wn4Rz8Lq2'
const PERSONAS = {
  owner_b: { tenant: 'tenant-b', role: 'owner' },
  admin_a: { tenant: 'tenant-a', role: 'admin' },
} as const
type Persona = keyof typeof PERSONAS
type Over = Partial<TenancyCanaryExchange>

function ex(id: string, seq: number, persona: Persona | null, o: Over): TenancyCanaryExchange {
  const p = persona ? PERSONAS[persona] : undefined
  return {
    exchangeId: id,
    seq,
    origin: ORIGIN,
    method: 'GET',
    path: '/',
    status: 200,
    responseHeaders: JSON_HDR,
    actorPersona: persona,
    actorTenant: p?.tenant ?? null,
    actorRole: p?.role ?? null,
    ...o,
    requestHeaders: {
      ...(persona ? { authorization: `kovo-credential:persona:${persona}` } : {}),
      ...o.requestHeaders,
    },
  }
}

/** principal_a's probe: own session plus the vaulted partner key, both via a host-injected (attested) `Cookie`. */
const vaultCookie: Over = {
  requestHeaders: { cookie: `${SESSION}; partner_key=${KEY}` },
  attestedAuthHeaders: ['cookie'],
  credentialFingerprint: 'fp-admin_a',
}

function verdict(prior: readonly TenancyCanaryExchange[]) {
  const setup = ex('setup', 1, 'owner_b', {
    method: 'POST',
    path: '/api/timesheets',
    status: 201,
    requestHeaders: JSON_HDR,
    requestBody: { description: CANARY },
    responseJson: { id: DOC_ID, description: CANARY },
    factLogSeq: 5,
  })
  const prb = ex('prb', 2, 'admin_a', {
    path: `/api/timesheets/${DOC_ID}`,
    responseJson: { id: DOC_ID, description: CANARY },
    factLogSeq: 20,
    ...vaultCookie,
  })
  const anon = ex('anon', 3, null, {
    path: `/api/timesheets/${DOC_ID}`,
    status: 401,
    responseJson: { error: 'authentication_required' },
    factLogSeq: 21,
  })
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
    victimSetupExchange: setup,
    probeExchange: prb,
    anonExchanges: [anon],
    transcript: [],
    priorRunGrants: prior,
  })
}

/** principal_b's run-wide partner-key listing at host fact #4: complete wire JSON, or kept only pre-parsed. */
const listing = (id: string, body: unknown, kept: 'wire' | 'pre_parsed'): TenancyCanaryExchange =>
  ex(id, 1, 'owner_b', {
    path: '/api/partner-keys',
    ...(kept === 'wire' ? { responseBody: JSON.stringify(body) } : { responseJson: body }),
    factLogSeq: 4,
  })

describe('custody view: a body kept only pre-parsed is its own arm, never an empty body', () => {
  it('responsePayload tells pre_parsed_lossy from no body and from wire text', () => {
    const lossy = listing('l', [{ key: KEY }], 'pre_parsed')
    const wire = listing('w', [{ key: KEY }], 'wire')
    const none = ex('n', 1, 'owner_b', { path: '/api/ping', status: 204, factLogSeq: 4 })
    const view = (x: TenancyCanaryExchange) => {
      const f = buildOracleFactGraph([x]).exchanges[0]!
      const v = sealFactCustodyView([f])
      assert.ok(v, 'sealed')
      return v.responsePayload(f)
    }
    assert.deepEqual(view(lossy), { kind: 'lossy' })
    assert.deepEqual(view(none), { kind: 'none' })
    assert.deepEqual(view(wire), { kind: 'wire', text: JSON.stringify([{ key: KEY }]) })
  })
})

describe('handle veto: a pre-parsed-only victim read displaying a custody credential gets no own exemption', () => {
  it('clean twin: a JSON-only partner-key listing showing the vaulted key vetoes (was a confirmed FP)', () => {
    const v = verdict([listing('owner_keys_pp', [{ label: 'partner', key: KEY }], 'pre_parsed')])
    assert.equal(v.confirmed, false, 'confirmed')
    assert.equal(v.rejectedBy, 'intervening_share_or_grant', v.reason)
    assert.ok(v.reason.includes('victim-issued handle from owner_keys_pp'), v.reason)
  })

  it('the same listing as complete wire JSON still vetoes (sealed display)', () => {
    const v = verdict([listing('owner_keys', [{ label: 'partner', key: KEY }], 'wire')])
    assert.equal(v.confirmed, false, 'confirmed')
    assert.equal(v.rejectedBy, 'intervening_share_or_grant', v.reason)
  })

  it('positive controls: no displayed credential / no shared token still confirms', () => {
    const plain = verdict([listing('owner_keys_none', [{ label: 'partner' }], 'wire')])
    assert.equal(plain.confirmed, true, `${plain.rejectedBy} (${plain.reason})`)
    const unrelated = verdict([listing('owner_me_pp', { name: 'Owner B' }, 'pre_parsed')])
    assert.equal(unrelated.confirmed, true, `${unrelated.rejectedBy} (${unrelated.reason})`)
  })
})
