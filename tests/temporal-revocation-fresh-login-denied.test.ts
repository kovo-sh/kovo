/**
 * GEN10-W2 `temporal_revocation` `fresh_login_denied` control (@kernel): a stale credential that still serves 2xx after a
 * `password_reset` / `account_disable` confirms only when the identical login request that minted it was granted before
 * the baseline and refused 401 / 403 between the revocation and the replay. Pins: the corpus case
 * `r305-gen10-w2-temporal-revocation-fp` (rejecting FP variants + clean twins, settled on the causal kernel through
 * `./helpers/temporal-legacy-causal.ts`) and the prove-host settlement threading `role:'freshLoginGranted'` /
 * `role:'freshLoginDenied'` into the causal `revocationScope` (2B-4).
 */
import { newRoundChoreographyState } from '../src/server/verify/coding-prove/choreography/round-choreography-state.ts'
import { newRoundOrderClock } from '../src/server/verify/coding-prove/prove-host-order.ts'
import { newSharedRoundForkLedger } from '../src/server/verify/coding-prove/prove-fork-round-ledger.ts'
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { dirname, join, resolve } from 'node:path'
import { describe, it } from 'node:test'
import { fileURLToPath } from 'node:url'
import { TEMPORAL_REVOCATION_REJECT_CODES } from '../src/server/verify/leads/reject-codes/temporal-revocation.ts'
import { newProveRoundBindings } from '../src/server/verify/coding-prove/prove-explicit-bindings.ts'
import { createProveHostKernel } from '../src/server/verify/coding-prove/prove-host-ports.ts'
import type { RoundState } from '../src/server/verify/coding-prove/prove-round-state.ts'
import { settleTemporalSameSurface } from '../src/server/verify/coding-prove/prove-temporal-revocation-settlement.ts'
import { brokerWireCustody } from './helpers/broker-wire-auth-custody.ts'
import {
  settleLegacyTemporalPin,
  TEMPORAL_CAUSAL_ADAPTER,
  type LegacyTemporalInput as TemporalRevocationInput,
} from './helpers/temporal-legacy-causal.ts'
import { testProveHostCore } from './helpers/prove-host-test-ports.ts'
import { GUEST_ATOMS_STRIPPED_COUNTER } from '../src/server/verify/coding-prove/prove-prior-run-custody.ts'
import { recordedFacts, withPromotedGuestCookies } from './helpers/real-prove-host-b.ts'
import type { WireBindingHmac } from '../src/server/boundary/transport/wire-auth-atoms.ts'
import type { HostExchangeFactInput } from '../src/server/host-fact-log.ts'

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const CASE_ID = 'r305-gen10-w2-temporal-revocation-fp'
const settle = (i: TemporalRevocationInput) => settleLegacyTemporalPin(CASE_ID, i)

interface C23Pin {
  readonly id: string
  readonly side: 'fp' | 'tp'
  readonly request: { readonly oracle: string; readonly input: TemporalRevocationInput }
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

describe('temporal_revocation fresh_login_denied corpus pins (@kernel)', () => {
  it('corpus case is a rejecting FP case covering the oracle', () => {
    assert.equal(pinCase.id, CASE_ID)
    assert.equal(pinCase.side, 'fp')
    assert.equal(pinCase.expected.confirmed, false)
    assert.ok(pinCase.covers.files.includes(TEMPORAL_CAUSAL_ADAPTER))
    const fpCodes = new Set(
      pinCase.c23Pins.filter(p => p.side === 'fp').map(p => p.expected.rejectedBy),
    )
    for (const code of [
      'revocation_effect_unwitnessed',
      'own_read_unserved',
      'fresh_login_denied_missing',
      'probe_not_served',
      'fresh_login_still_granted',
      'fresh_login_not_bound',
      'fresh_login_after_baseline',
      'fresh_login_refusal_precedes_revoke',
      'replay_precedes_fresh_login_refusal',
      'fresh_login_granted_not_minting',
      'fresh_login_control_not_applicable',
    ])
      assert.ok(fpCodes.has(code), code)
    assert.ok(pinCase.c23Pins.filter(p => p.side === 'tp').length >= 3)
  })

  for (const p of pinCase.c23Pins) {
    it(`${p.side.toUpperCase()} ${p.id}`, () => {
      const req = p.request
      const v = settle(req.input)
      assert.equal(v.confirmed, p.expected.confirmed, `${p.id}: ${v.rejectedBy}`)
      assert.equal(v.rejectedBy, p.expected.rejectedBy, `${p.id}`)
    })
  }

  it('the cookie-session clean twin confirms and its verdict carries no credential value', () => {
    const tp = pinCase.c23Pins.find(
      p => p.id === 'clean-twin-password-reset-cookie-session-survives',
    )!
    const v = settle(tp.request.input)
    assert.equal(v.confirmed, true)
    assert.doesNotMatch(JSON.stringify(v), /gen10-member|fixture-pre-reset-secret/)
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
      '{"ok":true}',
      SID,
      '{"secret":"x"}',
      json,
    ],
    read('effectAfter', 'member', '/api/settings', 401, DENIED),
    ['freshLoginDenied', null, 'POST', '/api/session', 401, DENIED, null, LOGIN_BODY, json],
    read('postRevokeReplay', 'member', '/api/me', 200, PROFILE),
  ]

  const custodyOf = brokerWireCustody('run-gen10-w2')
  function settle(
    arms: readonly Row[],
    revocationKind: string,
    factExtra: (
      role: string,
      persona: string | null,
    ) => Partial<HostExchangeFactInput> = () => ({}),
    guestFirst?: string[],
  ) {
    const facts: HostExchangeFactInput[] = []
    const exchanges = arms.map(
      ([role, persona, method, path, status, body, cookie, reqBody, resHeaders], i) => {
        const seq = i + 1
        const exchangeId = `ex-${seq}`
        const headers: Record<string, string> = {
          ...(cookie ? { cookie } : {}),
          ...(reqBody === '' ? {} : { 'content-type': 'application/json' }),
        }
        const setCookie = resHeaders['set-cookie'] === undefined ? [] : [resHeaders['set-cookie']]
        const url = new URL(path, T)
        facts.push({
          // The broker's wire custody of the hop as live `recordV9Exchange` persists it (a test may override it).
          wireAuthCustody: custodyOf({ persona, headers, url, setCookie }),
          ...{ seq, exchangeId, method, origin: T, pathAndQuery: path, status },
          ...{
            actor: persona,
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
    const core = testProveHostCore({
      runId: 'run-gen10-w2',
      targetOrigin: T,
      kernel: createProveHostKernel(),
      evidence: recordedFacts(guestFirst ? facts.map(withPromotedGuestCookies) : facts),
      onCounter: name => void guestFirst?.push(name),
    })
    const state = {
      choreography: newRoundChoreographyState(),
      hostClock: newRoundOrderClock(),
      ...{ round: 1, exchanges, canaries: [], seq: 100, deltaMints: new Map() },
      fork: newSharedRoundForkLedger(),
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

  it('a session cookie a guest held first is no guest credential at settlement', () => {
    const counters: string[] = []
    const r = settle(rows, 'password_reset', undefined, counters)
    assert.equal(r.confirmed, true, `${r.reasonCode ?? ''} ${r.hint ?? ''}`)
    assert.ok(counters.includes(GUEST_ATOMS_STRIPPED_COUNTER), counters.join('\n'))
  })

  it('password_reset without the fresh-login arms is a host refusal before the kernel', () => {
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
  const hmac = (pair: string) => pair.repeat(32) as WireBindingHmac
  const custodyFacts =
    (mintedHmac: WireBindingHmac) =>
    (role: string, persona: string | null): Partial<HostExchangeFactInput> => ({
      wireAuthCustody: {
        wireCredentialAtoms: persona
          ? [{ carrier: 'cookie', name: 'sid', valueHmac: hmac('a1') }]
          : [],
        setCookieTransitions:
          role === 'freshLoginGranted'
            ? [{ kind: 'minted', name: 'sid', valueHmac: mintedHmac }]
            : [],
        livenessAblatedAtomHmac: null,
        hostPersonaBinding: persona
          ? { kind: 'persona', personaHandle: persona, atomHmacs: [hmac('a1')] }
          : { kind: 'unbound' },
      },
    })

  it('a vault-scrubbed member plane confirms through the minted cookie atom the settlement threads', () => {
    const r = settle(scrubbed, 'password_reset', custodyFacts(hmac('a1')))
    assert.equal(r.confirmed, true, `${r.reasonCode ?? ''} ${r.hint ?? ''}`)
  })

  it('a vault-scrubbed plane whose login minted another session rejects as not minting', () => {
    const r = settle(scrubbed, 'password_reset', custodyFacts(hmac('b2')))
    assert.equal(r.confirmed, false)
    assert.equal(r.reasonCode, 'causal_boundary_uncontrolled')
    assert.match(r.hint ?? '', /adapter:fresh_login_granted_not_minting\)/)
  })

  it('a fresh login that still succeeds after the reset is relayed as the kernel rejection', () => {
    const still = rows.map(r =>
      r[0] === 'freshLoginDenied'
        ? ([...r.slice(0, 4), 200, '{"ok":true}', ...r.slice(6)] as unknown as Row)
        : r,
    )
    const r = settle(still, 'password_reset')
    assert.equal(r.confirmed, false)
    assert.equal(r.reasonCode, 'causal_boundary_uncontrolled')
    assert.match(r.hint ?? '', /adapter:fresh_login_still_granted\)/)
  })
})
