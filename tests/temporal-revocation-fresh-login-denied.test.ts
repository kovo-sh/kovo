/**
 * GEN10-W2 `temporal_revocation` `fresh_login_denied` control (@kernel): a stale credential that still serves 2xx after a
 * `password_reset` / `account_disable` confirms only when the identical login request that minted it was granted before
 * the baseline and refused 401 / 403 between the revocation and the replay. Pins: the corpus case
 * `r305-gen10-w2-temporal-revocation-fp` (rejecting FP variants + clean twins, through the universal-impact facade and
 * the direct oracle) and the prove-host settlement threading `role:'freshLoginGranted'` / `role:'freshLoginDenied'`.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { dirname, join, resolve } from 'node:path'
import { describe, it } from 'node:test'
import { fileURLToPath } from 'node:url'
import { createHostVerifiedExchangeWitness } from '../src/server/kernel/oracles/sca-corroborated-cve.ts'
import {
  evaluateTemporalRevocation,
  type TemporalRevocationInput,
} from '../src/server/kernel/oracles/temporal-revocation.ts'
import {
  evaluateUniversalImpact,
  type UniversalImpactInput,
} from '../src/server/kernel/oracles/universal-impact.ts'
import {
  sealWitnessedWireExchange,
  type WitnessedWireExchange,
} from '../src/server/kernel/wire-leaves.ts'
import { TEMPORAL_REVOCATION_REJECT_CODES } from '../src/server/verify/leads/reject-codes/temporal-revocation.ts'
import { newProveRoundBindings } from '../src/server/verify/coding-prove/prove-explicit-bindings.ts'
import type { ProveHostCore } from '../src/server/verify/coding-prove/prove-host-core.ts'
import { createProveHostKernel } from '../src/server/verify/coding-prove/prove-host-ports.ts'
import type { RoundState } from '../src/server/verify/coding-prove/prove-round-state.ts'
import { settleTemporalSameSurface } from '../src/server/verify/coding-prove/prove-temporal-revocation-settlement.ts'

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const CASE_ID = 'r305-gen10-w2-temporal-revocation-fp'

interface C23Pin {
  readonly id: string
  readonly side: 'fp' | 'tp'
  readonly request: UniversalImpactInput
  readonly expected: { readonly confirmed: boolean; readonly rejectedBy: string | null }
}
const pinCase = JSON.parse(
  readFileSync(join(ROOT, 'tests', 'parity', 'corpus', `${CASE_ID}.json`), 'utf8'),
) as {
  readonly id: string
  readonly side: string
  readonly expected: { readonly confirmed: boolean }
  readonly covers: { readonly files: readonly string[] }
  readonly c23Pins: readonly C23Pin[]
}

/** JSON `witness` strings -> host witness brand + seal (deserialized JSON never carries either). */
function brand<V>(v: V): V {
  if (Array.isArray(v)) return v.map(brand) as V
  if (!v || typeof v !== 'object') return v
  const out: Record<string, unknown> = {}
  const id = (v as Record<string, unknown>).witness
  for (const [k, x] of Object.entries(v)) {
    if (k === 'witness') {
      if (typeof x === 'string') out.hostWitness = createHostVerifiedExchangeWitness(x)
      continue
    }
    out[k] = brand(x)
  }
  return (
    typeof id === 'string' && typeof out.seq === 'number'
      ? sealWitnessedWireExchange(out as unknown as WitnessedWireExchange)
      : out
  ) as V
}

describe('temporal_revocation fresh_login_denied corpus pins (@kernel)', () => {
  it('corpus case is a rejecting FP case covering the oracle', () => {
    assert.equal(pinCase.id, CASE_ID)
    assert.equal(pinCase.side, 'fp')
    assert.equal(pinCase.expected.confirmed, false)
    assert.ok(pinCase.covers.files.includes('src/server/kernel/oracles/temporal-revocation.ts'))
    const fpCodes = new Set(
      pinCase.c23Pins.filter(p => p.side === 'fp').map(p => p.expected.rejectedBy),
    )
    for (const code of [
      'revocation_event_not_confirmed',
      'baseline_auth_read_not_2xx',
      'fresh_login_denied_missing',
      'replay_denied_revocation_enforced',
      'fresh_login_still_granted',
      'fresh_login_control_not_bound',
      'fresh_login_granted_not_minting',
      'fresh_login_denial_inconclusive',
      'fresh_login_control_not_applicable',
    ])
      assert.ok(fpCodes.has(code), code)
    assert.ok(pinCase.c23Pins.filter(p => p.side === 'tp').length >= 3)
  })

  for (const p of pinCase.c23Pins) {
    it(`${p.side.toUpperCase()} ${p.id}`, () => {
      const req = brand(p.request)
      const v = evaluateUniversalImpact(req)
      assert.equal(v.confirmed, p.expected.confirmed, `${p.id}: ${v.rejectedBy} (${v.reason})`)
      assert.equal(v.rejectedBy, p.expected.rejectedBy, `${p.id}: ${v.reason}`)
      const direct = evaluateTemporalRevocation(req.input as TemporalRevocationInput)
      assert.equal(direct.confirmed, v.confirmed, `${p.id}: direct oracle parity`)
      assert.equal(direct.rejectedBy, v.rejectedBy, `${p.id}: direct oracle parity`)
      // Unbranded JSON never confirms.
      assert.equal(evaluateUniversalImpact(p.request).confirmed, false)
    })
  }

  it('a confirmation cites both fresh-login arms by id and never a credential value', () => {
    const tp = pinCase.c23Pins.find(p => p.id === 'clean-twin-password-reset-bearer-survives')!
    const v = evaluateTemporalRevocation(brand(tp.request).input as TemporalRevocationInput)
    assert.equal(v.confirmed, true)
    assert.equal(v.evidence['freshLoginGrantedId'], 'w-g10w2-login-granted')
    assert.equal(v.evidence['freshLoginDeniedId'], 'w-g10w2-login-denied')
    assert.doesNotMatch(JSON.stringify(v), /gen10-member-token|fixture-pre-reset-secret/)
  })

  it('every fresh-login reject code is classified (none is a refutation)', () => {
    const codes = [
      'fresh_login_denied_missing',
      'fresh_login_control_not_applicable',
      'fresh_login_control_not_bound',
      'fresh_login_granted_not_minting',
      'fresh_login_still_granted',
      'fresh_login_denial_inconclusive',
    ]
    for (const c of codes) {
      assert.equal(TEMPORAL_REVOCATION_REJECT_CODES.kernel[c], 'flash_suppliable', c)
      assert.equal(TEMPORAL_REVOCATION_REJECT_CODES.refuted?.[c], undefined, c)
    }
  })
})

describe('temporal_revocation settlement threads role:freshLoginGranted / role:freshLoginDenied to the kernel', () => {
  const T = 'https://app.target.test'
  const PROFILE = '{"email":"member.private@fixture-a.test","displayName":"Member Private"}'
  const DENIED = '{"error":"denied"}'
  const SID = 'sid=gen10-settle-member-a1'
  const LOGIN_BODY = '{"login":"member","secret":"fixture-pre-reset-secret"}'
  /** [role, persona|null, method, path, status, response body, cookie, request body, response headers]. */
  type Row = readonly [
    string,
    string | null,
    string,
    string,
    number,
    string,
    string | null,
    string,
    Readonly<Record<string, string>>,
  ]
  const json = { 'content-type': 'application/json' }
  const read = (
    role: string,
    persona: string | null,
    path: string,
    status: number,
    body: string,
  ): Row => [role, persona, 'GET', path, status, body, persona ? SID : null, '', json]
  const rows: Row[] = [
    read('anonControl', null, '/api/me', 401, DENIED),
    [
      'freshLoginGranted',
      null,
      'POST',
      '/api/session',
      200,
      '{"ok":true}',
      null,
      LOGIN_BODY,
      {
        ...json,
        'set-cookie': `${SID}; Path=/; HttpOnly`,
      },
    ],
    read('baselineAuthRead', 'member', '/api/me', 200, PROFILE),
    read('effectBefore', 'member', '/api/settings', 200, '{"theme":"dark"}'),
    [
      'revocationEvent',
      'member',
      'POST',
      '/api/account/password',
      200,
      '{}',
      SID,
      '{"secret":"x"}',
      json,
    ],
    read('effectAfter', 'member', '/api/settings', 401, DENIED),
    ['freshLoginDenied', null, 'POST', '/api/session', 401, DENIED, null, LOGIN_BODY, json],
    read('postRevokeReplay', 'member', '/api/me', 200, PROFILE),
  ]

  function settle(
    arms: readonly Row[],
    revocationKind: string,
    factExtra: (role: string, persona: string | null) => Record<string, unknown> = () => ({}),
  ) {
    const facts = new Map<string, unknown>()
    const exchanges = arms.map(
      ([role, persona, method, path, status, body, cookie, reqBody, resHeaders], i) => {
        const seq = i + 1
        const exchangeId = `ex-${seq}`
        const headers: Record<string, string> = cookie ? { cookie } : {}
        facts.set(exchangeId, {
          ...{ seq, exchangeId, method, origin: T, pathAndQuery: path, status },
          ...{
            requestHeaders: headers,
            rawRequestBody: reqBody,
            responseHeaders: resHeaders,
            rawResponseBody: body,
          },
          ...factExtra(role, persona),
        })
        return {
          ...{ exchangeId, seq, origin: T, method, path, pathAndQuery: path, query: {} },
          ...{ rawRequestUrl: `${T}${path}`, rawRequestHeaders: headers, rawRequestBody: reqBody },
          ...{ requestHeaders: headers, requestBody: reqBody, requestJson: null, status },
          ...{
            responseHeaders: resHeaders,
            responseBody: body,
            responseJson: JSON.parse(body || 'null'),
          },
          actorPersona: persona ?? 'anonymous',
          actorTenant: persona ? 't1' : null,
          actorRole: persona ? 'member' : null,
          credentialFingerprint: persona ? `fp-${persona}` : null,
          roleTag: role,
          usedHandles: [] as string[],
        }
      },
    )
    const core = {
      runId: 'run-gen10-w2',
      targetOrigin: T,
      kernel: createProveHostKernel(),
      evidence: {
        kind: 'recorded',
        factLog: { getExchange: (id: string) => facts.get(id) },
        recordedIds: new Set(facts.keys()),
      },
      personaMap: new Map(),
      wire: { sessionEndingRounds: { kind: 'unavailable', reason: 'test_no_run_broker' } },
      onCounter: undefined,
    } as unknown as ProveHostCore
    const state = {
      ...{ round: 1, exchanges, canaries: [], seq: 100 },
      bindings: newProveRoundBindings({ revocationKind }),
    } as unknown as RoundState
    return settleTemporalSameSurface(core, state, {
      oracle: 'temporal_revocation',
      mode: 'same_surface_reuse',
      script: '',
    })
  }

  it('password_reset with both fresh-login arms confirms and cites all 8 exchanges', () => {
    const r = settle(rows, 'password_reset')
    assert.equal(r.confirmed, true, `${r.reasonCode ?? ''} ${r.hint ?? ''}`)
    assert.equal((r.receipt?.['exchangeIds'] as string[]).length, 8)
  })

  it('password_reset without the fresh-login arms reaches the kernel and fails closed', () => {
    const r = settle(
      rows.filter(([role]) => !role.startsWith('freshLogin')),
      'password_reset',
    )
    assert.equal(r.confirmed, false)
    assert.equal(r.reasonCode, 'fresh_login_denied_missing')
  })

  it('a half-tagged fresh-login pair is a missing-arms host gap, never silently dropped', () => {
    for (const drop of ['freshLoginGranted', 'freshLoginDenied']) {
      const r = settle(
        rows.filter(([role]) => role !== drop),
        'password_reset',
      )
      assert.equal(r.confirmed, false, drop)
      assert.equal(r.reasonCode, 'missing_temporal_revocation_arms', drop)
      assert.match(r.hint ?? '', new RegExp(drop))
    }
  })

  // GEN10 sign-off P0: a vault-scrubbed member plane proves the mint only through the broker's HMAC custody, which the
  // settlement threads off each arm's own fact (the granted login's Set-Cookie atom vs. the baseline's cookie atom).
  const scrubbed = rows.map(r =>
    r[6] === SID
      ? ([...r.slice(0, 6), 'sid=[redacted:vault]', ...r.slice(7)] as unknown as Row)
      : r,
  )
  const custodyFacts =
    (mintedHmac: string) =>
    (role: string, persona: string | null): Record<string, unknown> => ({
      requestPlaneVaultScrubbed: persona !== null ? true : undefined,
      wireAuthCustody: {
        wireCredentialAtoms: persona
          ? [{ carrier: 'cookie', name: 'sid', valueHmac: 'a1'.repeat(32) }]
          : [],
        setCookieTransitions:
          role === 'freshLoginGranted'
            ? [{ kind: 'minted', name: 'sid', valueHmac: mintedHmac }]
            : [],
        livenessAblatedAtomHmac: null,
        hostPersonaBinding: persona
          ? { kind: 'persona', personaHandle: persona, atomHmacs: ['a1'.repeat(32)] }
          : { kind: 'unbound' },
      },
    })

  it('a vault-scrubbed member plane confirms through the minted cookie atom the settlement threads', () => {
    const r = settle(scrubbed, 'password_reset', custodyFacts('a1'.repeat(32)))
    assert.equal(r.confirmed, true, `${r.reasonCode ?? ''} ${r.hint ?? ''}`)
  })

  it('a vault-scrubbed plane whose login minted another session rejects as not minting', () => {
    const r = settle(scrubbed, 'password_reset', custodyFacts('b2'.repeat(32)))
    assert.equal(r.confirmed, false)
    assert.equal(r.reasonCode, 'fresh_login_granted_not_minting')
  })

  it('a fresh login that still succeeds after the reset is relayed as the kernel rejection', () => {
    const still = rows.map(r =>
      r[0] === 'freshLoginDenied'
        ? ([...r.slice(0, 4), 200, '{"ok":true}', ...r.slice(6)] as unknown as Row)
        : r,
    )
    const r = settle(still, 'password_reset')
    assert.equal(r.confirmed, false)
    assert.equal(r.reasonCode, 'fresh_login_still_granted')
  })
})
