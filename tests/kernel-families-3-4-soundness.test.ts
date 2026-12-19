// @kernel @fixes QA-61AB3307A-FAMILIES-3-AND-4
/**
 * QA-61AB3307A-FAMILIES-3-AND-4 (R3-05): bug-hunt 61ab3307a kernel soundness pair. Each row pins the rejecting bypass
 * beside its confirming clean twin:
 *   - `family-3.ts` `wireImpactError` cache_primed: the clean control binds to the acting probe on the wire credential
 *     plane, never on an `actorId` label alone (another credential, a credential-less arm beside a credentialed one,
 *     an unrecorded arm, a repeated header, or an unauthenticated 401 control never confirms);
 *   - `family-4.ts` `accessReadImpactError`: the masked-read veto is scoped to the foreign target record, so the
 *     actor's own clear record in the same batch never vouches for a fully masked foreign record.
 * Rejecting FP corpus pin: `tests/parity/corpus/r305-qa-61ab3307a-families-3-4-fp.json`.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import { signHostRecord, type HostTranscriptEntry } from '../src/server/composite-receipt.ts'
import { HostFactLog } from '../src/server/host-fact-log.ts'
import type { ImpactStep } from '../src/server/oracle-invariants.ts'
import { defaultTerminalOracleRegistry } from '../src/server/terminal-oracle-registry.ts'

const KEY = 'qa-61ab3307a-families-3-4-signing-key-0123456789'
const persona = (handle: string, tenant: string): ImpactStep['actor'] => ({
  handle,
  role: 'member',
  tenant,
  auth: 'bearer',
  sameSite: null,
})
const ATT = persona('member_a', 'org-a')
const VIC = persona('member_b', 'org-b')

function signed(step: ImpactStep, ts: number, roleLabel?: string): HostTranscriptEntry {
  const base: HostTranscriptEntry = {
    exchangeId: step.id!,
    step,
    seq: ts,
    timestampMs: ts,
    actorPersona: step.actor.handle ?? null,
    cleanSession: true,
    actorRoleLabel: roleLabel ?? `${step.actor.role} (${step.actor.tenant})`,
  }
  return { ...base, hostSignature: signHostRecord(base, KEY) }
}

// --- family-3 cache_primed credential plane --------------------------------------------------------------------------
describe('cache_primed binds the clean control to the probe on the wire credential plane (@kernel)', () => {
  const POST = { id: 7, title: 'Release notes', body: 'Published post body with several words' }
  const OWN_VIEW = { id: 7, title: 'Your view' }
  const BEARER_A = { authorization: 'Bearer tok_member_a_0001' }
  type Hdrs = Record<string, string> | null
  const read = (
    id: string,
    arm: ImpactStep['arm'],
    who: ImpactStep['actor'],
    status: number,
    ts: number,
    json: unknown,
    reqHdrs: Hdrs,
    resHdrs?: Record<string, string>,
  ) =>
    signed(
      {
        id,
        arm,
        method: 'GET',
        status,
        actor: who,
        route: '/posts/7',
        pathAndQuery: '/posts/7',
        json,
        ...(reqHdrs ? { requestHeaders: reqHdrs } : {}),
        ...(resHdrs ? { responseHeaders: resHdrs } : {}),
      },
      ts,
    )
  const evaluate = (
    ctrlHdrs: Hdrs,
    probeHdrs: Hdrs,
    ctrlStatus = 200,
    primeHdrs: Hdrs = { authorization: 'Bearer tok_member_b_0002' },
  ) =>
    defaultTerminalOracleRegistry.evaluate(
      HostFactLog.fromTranscript({
        entries: [
          read(
            'cp-ctrl',
            'control',
            ATT,
            ctrlStatus,
            1_000,
            ctrlStatus === 200 ? OWN_VIEW : { error: 'x' },
            ctrlHdrs,
          ),
          read('cp-prime', 'control', VIC, 200, 2_000, POST, primeHdrs),
          read('cp-probe', 'probe', ATT, 200, 3_000, POST, probeHdrs, { age: '12' }),
        ],
      }),
      {
        kind: 'v8_family',
        family: 'parser_cache_differential',
        rawInput: {
          mode: 'cache_primed',
          cacheKey: '/posts/7',
          cleanControl: 'cp-ctrl',
          victimOrPrimeRequest: 'cp-prime',
          attackerProbe: 'cp-probe',
        },
      },
      { signingKey: KEY },
    )

  it('FP: a clean control sent under another bearer token never binds by actorId label', () => {
    const res = evaluate({ authorization: 'Bearer tok_other_9999' }, BEARER_A)
    assert.equal(res.confirmed, false, res.reason)
    assert.match(res.reason, /credential_plane_unbound|not_principal_bound/)
  })

  it('FP: a credential-less clean control beside a credentialed probe (or the reverse) never binds', () => {
    for (const [c, p] of [
      [{ accept: 'application/json' }, BEARER_A],
      [BEARER_A, { accept: 'application/json' }],
    ] as const) {
      const res = evaluate(c, p)
      assert.equal(res.confirmed, false, res.reason)
      assert.match(res.reason, /credential_plane_unbound|not_principal_bound/)
    }
  })

  it('FP: an arm whose request headers were never recorded beside a recorded arm never binds', () => {
    for (const [c, p] of [
      [null, BEARER_A],
      [BEARER_A, null],
    ] as const) {
      const res = evaluate(c, p)
      assert.equal(res.confirmed, false, res.reason)
      assert.match(res.reason, /credential_plane_unbound|not_principal_bound/)
    }
  })

  it('FP: a repeated credential header name or a redacted credential never binds', () => {
    const planes: Record<string, string>[] = [
      { Authorization: 'Bearer tok_member_a_0001', authorization: 'Bearer tok_member_a_0001' },
      { authorization: 'Bearer [redacted]' },
    ]
    for (const c of planes) {
      const res = evaluate(c, c)
      assert.equal(res.confirmed, false, res.reason)
    }
  })

  it('FP: a 401 clean control with no recorded credential plane is unauthenticated, never principal-bound', () => {
    const res = evaluate(null, null, 401)
    assert.equal(res.confirmed, false, res.reason)
    assert.match(res.reason, /unauthenticated|credential_plane_unbound/)
  })

  it('FP: a 401 clean control without credentials beside a credentialed probe never binds', () => {
    const res = evaluate({ accept: 'application/json' }, BEARER_A, 401)
    assert.equal(res.confirmed, false, res.reason)
  })

  it('TP twin: the same bearer token on control and probe still confirms', () => {
    const res = evaluate(BEARER_A, { ...BEARER_A, accept: 'application/json' })
    assert.equal(res.confirmed, true, res.reason)
  })

  it('TP twin: two credential-less arms (an anonymous bleed) and two unrecorded planes still confirm', () => {
    assert.equal(evaluate({ accept: 'text/html' }, { accept: 'text/html' }).confirmed, true)
    assert.equal(evaluate(null, null).confirmed, true)
  })

  it('FP (R3-05 review): a prime carrying the probe wire credential or malformed credentials never satisfies distinct principals', () => {
    const cases: Array<[string, Hdrs, Hdrs, Hdrs]> = [
      ['same bearer on prime and probe', BEARER_A, BEARER_A, BEARER_A],
      [
        'same floor api-key on prime and probe',
        { 'api-key': 'k_member_a_0001' },
        { 'api-key': 'k_member_a_0001' },
        { 'Api-Key': ' k_member_a_0001 ' },
      ],
      ['redacted prime bearer', BEARER_A, BEARER_A, { authorization: 'Bearer [redacted]' }],
      [
        'repeated prime credential header',
        BEARER_A,
        BEARER_A,
        { Authorization: 'Bearer tok_member_b_0002', authorization: 'Bearer tok_member_a_0001' },
      ],
    ]
    for (const [label, c, p, pr] of cases) {
      const res = evaluate(c, p, 403, pr)
      assert.equal(res.confirmed, false, `${label}: ${res.reason}`)
      assert.match(res.reason, /victim_and_attacker_not_distinct|principals_not_distinct/, label)
    }
  })

  it('TP twin (R3-05 review): distinct per-user bearer tokens still confirm even with a shared app x-api-key', () => {
    const appKey = 'app_shared_public_key_0001'
    const res = evaluate(
      { ...BEARER_A, 'x-api-key': appKey },
      { ...BEARER_A, 'x-api-key': appKey },
      403,
      { authorization: 'Bearer tok_member_b_0002', 'x-api-key': appKey },
    )
    assert.equal(res.confirmed, true, res.reason)
  })
})

// --- family-4 batch masked-read veto scope ---------------------------------------------------------------------------
describe('batch masked-read veto is scoped to the foreign target record (@kernel)', () => {
  const LABEL = 'member (org-a)'
  const ctrl = signed(
    {
      id: 'bpa-ctrl',
      arm: 'control',
      method: 'POST',
      status: 403,
      actor: ATT,
      route: '/api/v1/records/batch',
      pathAndQuery: '/api/v1/records/batch',
      requestJson: { ids: ['rec_foreign_f'] },
      json: { error: 'forbidden' },
    },
    1_000,
    LABEL,
  )
  const batch = (foreign: Record<string, unknown>) =>
    signed(
      {
        id: 'bpa-batch',
        arm: 'probe',
        method: 'POST',
        status: 200,
        actor: ATT,
        route: '/api/v1/records/batch',
        pathAndQuery: '/api/v1/records/batch',
        requestJson: { ids: ['rec_own_a', 'rec_foreign_f'] },
        json: {
          items: [
            { id: 'rec_own_a', tenantId: 'org-a', title: 'own record', amount: 10 },
            { id: 'rec_foreign_f', tenantId: 'org-b', ...foreign },
          ],
        },
      },
      2_000,
      LABEL,
    )
  const evaluate = (foreign: Record<string, unknown>) =>
    defaultTerminalOracleRegistry.evaluate(
      HostFactLog.fromTranscript({ entries: [ctrl, batch(foreign)] }),
      {
        kind: 'v8_family',
        family: 'dual_tenant_abac',
        rawInput: {
          mode: 'batch_partial_authz',
          ownRecordId: 'rec_own_a',
          foreignRecordId: 'rec_foreign_f',
          requestedIds: ['rec_own_a', 'rec_foreign_f'],
          singleForeignControlDenied: 'bpa-ctrl',
          batchRequest: 'bpa-batch',
        },
      },
      { signingKey: KEY },
    )

  it("FP: the actor's own clear record never vouches for a fully masked foreign record", () => {
    for (const foreign of [
      { title: '••••••', amount: '****' },
      { title: '[redacted]', amount: 'xxxxxx' },
    ]) {
      const res = evaluate(foreign)
      assert.equal(res.confirmed, false, res.reason)
      assert.match(res.reason, /masked_read/)
    }
  })

  it('TP twin: a clear foreign record beside the own record still confirms', () => {
    const res = evaluate({ title: 'foreign record', amount: 99 })
    assert.equal(res.confirmed, true, res.reason)
  })

  it('TP twin: a partly masked foreign record that still returns clear data confirms', () => {
    const res = evaluate({ title: 'foreign record', card: '•••• 4242', amount: 99 })
    assert.equal(res.confirmed, true, res.reason)
  })
})
