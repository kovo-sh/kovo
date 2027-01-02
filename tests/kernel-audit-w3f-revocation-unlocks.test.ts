// @kernel
/**
 * Kernel audit W3-F: two real temporal findings the kernel used to refuse, each beside the safe trace nearest to it.
 *  - U-07: the login that granted G0 before a password reset / account disable may answer as a form does (a
 *    Post-Redirect-Get `302` / `303`) or with a bodiless `204`, provided its sealed `Set-Cookie` is G0's very cookie;
 *  - U-08: G0 may be a session the server renewed from a persona's vault cookie (`renewed_persona`). The credential it
 *    sent decides which grant it is, never the vault value (`rootHmacs`) it was renewed from.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { describe, test } from 'node:test'
import type {
  HostWireAuthCustody,
  WireBindingHmac,
} from '../src/server/core/ports/kernel-host-ports.ts'
import type { RevocationKind } from '../src/server/kernel/causal/adapters/temporal-revocation-adapter.ts'
import type { RawFactExchangeInput } from '../src/server/kernel/fact-graph/types.ts'
import { createKernel, type TemporalRevocationCausalRequest } from '../src/server/kernel/index.ts'
import { ablationRequest, readRound } from './helpers/temporal-ablation-round.ts'

interface Pin {
  readonly id: string
  readonly side: 'tp' | 'fp'
  readonly request: TemporalRevocationCausalRequest
  readonly expected: { readonly confirmed: boolean; readonly reason?: string }
}
const pinsOf = (id: string): readonly Pin[] =>
  (
    JSON.parse(readFileSync(new URL(`./parity/corpus/${id}.json`, import.meta.url), 'utf8')) as {
      readonly causalSealerPins: readonly Pin[]
    }
  ).causalSealerPins

const kernel = createKernel()
function verdict(req: TemporalRevocationCausalRequest): string {
  const r = kernel.evaluateCausalProof(req)
  if (r.ok) return 'confirmed'
  return String('cause' in r.unsat ? r.unsat.code : r.unsat.reason)
}
type Edit = (x: RawFactExchangeInput) => RawFactExchangeInput
const edit = (
  req: TemporalRevocationCausalRequest,
  ids: readonly string[],
  change: Edit,
): TemporalRevocationCausalRequest => ({
  ...req,
  ledger: req.ledger.map(x => (ids.includes(x.exchangeId) ? change(x) : x)),
})
const withCustody =
  (over: Partial<HostWireAuthCustody>): Edit =>
  x => {
    const plane = x.wireAuthCustody
    assert.ok(plane?.kind === 'projected')
    return { ...x, wireAuthCustody: { kind: 'projected', custody: { ...plane.custody, ...over } } }
  }

// ---- U-07 ----

const NOT_MINTING = 'fresh_login_granted_not_minting'
const LOGIN = '/login'
const resetRound = (): TemporalRevocationCausalRequest => {
  const pin = pinsOf('r305-p2-2bpre4k4-temporal-fp-seals-fp').find(
    p => p.id === 'p2-2bpre4k4-password-reset-fresh-login-tp',
  )
  assert.ok(pin)
  return pin.request
}
/** A reset round whose login is a browser form; `answer` is what the login that granted G0 replied. */
function formLogin(
  answer: Partial<RawFactExchangeInput>,
  revocation: Extract<RevocationKind, 'password_reset' | 'account_disable'> = 'password_reset',
): TemporalRevocationCausalRequest {
  const base = resetRound()
  const scope = base.revocationScope
  assert.ok('freshLoginGranted' in scope)
  const { freshLoginGranted: granted, freshLoginRejection: refused } = scope
  const form = edit(base, [granted, refused], x => ({
    ...x,
    pathAndQuery: LOGIN,
    requestHeaders: { ...x.requestHeaders, 'content-type': 'application/x-www-form-urlencoded' },
    requestBody: 'user=u-v&password=pw-1',
  }))
  return {
    ...edit(form, [granted], x => ({ ...x, ...answer })),
    revocationScope: { ...scope, revocation },
  }
}
const bounce = (status: number, location: string): Partial<RawFactExchangeInput> => ({
  ...{ status, responseHeaders: { location }, responseBody: '' },
})
const granting = (req: TemporalRevocationCausalRequest): readonly string[] => {
  assert.ok('freshLoginGranted' in req.revocationScope)
  return [req.revocationScope.freshLoginGranted]
}
const NO_CONTENT = { status: 204, responseHeaders: {}, responseBody: '' }

describe('U-07: a login that redirects or answers 204 grants the cookie it minted', () => {
  for (const kind of ['password_reset', 'account_disable'] as const) {
    test(`TP ${kind}: 302 and 303 to the signed-in page, minting G0's cookie`, () => {
      assert.equal(verdict(formLogin(bounce(302, '/dashboard'), kind)), 'confirmed')
      assert.equal(verdict(formLogin(bounce(303, '/dashboard'), kind)), 'confirmed')
    })
    test(`TP ${kind}: a bodiless 204 minting G0's cookie`, () => {
      assert.equal(verdict(formLogin(NO_CONTENT, kind)), 'confirmed')
    })
  }
  test('FP: a redirect back to the login form is a refused login', () => {
    assert.equal(verdict(formLogin(bounce(302, '/login?err=1'))), NOT_MINTING)
  })
  test('FP: a redirect that re-sends the login, or leaves the origin, served nothing here', () => {
    for (const status of [301, 307, 308])
      assert.equal(verdict(formLogin(bounce(status, '/dashboard'))), NOT_MINTING, String(status))
    const away = bounce(302, 'https://other.example.test/dashboard')
    assert.equal(verdict(formLogin(away)), NOT_MINTING)
  })
  test('FP: a bare empty 200 says nothing of the login', () => {
    assert.equal(verdict(formLogin({ ...NO_CONTENT, status: 200 })), NOT_MINTING)
  })
  test('FP: a redirect or 204 that minted no cookie, or another value or name, granted no G0', () => {
    const g0 = { kind: 'minted', name: 'sid', valueHmac: 'hmac-g0' as WireBindingHmac } as const
    const others = [
      [],
      [{ ...g0, valueHmac: 'hmac-g9' as WireBindingHmac }],
      [{ ...g0, name: 'guest' }],
    ]
    for (const answer of [bounce(302, '/dashboard'), NO_CONTENT])
      for (const setCookieTransitions of others) {
        const req = formLogin(answer)
        const other = edit(req, granting(req), withCustody({ setCookieTransitions }))
        assert.equal(verdict(other), NOT_MINTING, JSON.stringify(setCookieTransitions))
      }
  })
  test('FP: a Bearer login whose token only the response body names is not attested', () => {
    const token = JSON.stringify({ access_token: 'g0' })
    const req = formLogin({ responseBody: token })
    const unattested = edit(req, granting(req), withCustody({ setCookieTransitions: [] }))
    const ids = unattested.ledger.flatMap(x =>
      x.requestHeaders?.cookie === 'sid=g0' ? [x.exchangeId] : [],
    )
    assert.ok(ids.length >= 4)
    const bearer = edit(unattested, ids, x => {
      const { cookie: _, ...headers } = x.requestHeaders ?? {}
      const valueHmac = 'hmac-g0' as WireBindingHmac
      const sent = withCustody({
        wireCredentialAtoms: [{ carrier: 'header', name: 'authorization', valueHmac }],
      })
      return sent({ ...x, requestHeaders: { ...headers, authorization: 'Bearer g0' } })
    })
    assert.equal(verdict(bearer), NOT_MINTING)
  })
})

// ---- U-08 ----

/** The exchange sent the session cookie `value`, which the server renewed from `persona`'s vault cookie. */
const renewed =
  (value: string, persona = 'alice'): Edit =>
  x => {
    const sid = `hmac-${value}` as WireBindingHmac
    return withCustody({
      wireCredentialAtoms: [{ carrier: 'cookie', name: 'sid', valueHmac: sid }],
      hostPersonaBinding: {
        ...{ kind: 'renewed_persona', personaHandle: persona, atomHmacs: [sid] },
        // One vault value for every renewal: a rule reading the root would take R1 and R2 for one grant.
        rootHmacs: ['hmac-alice-root' as WireBindingHmac],
        jarId: 'hmac-jar' as WireBindingHmac,
        cookieScopes: ['["sid","/","app-a.example.test"]'],
      },
    })({ ...x, requestHeaders: { ...x.requestHeaders, cookie: `sid=${value}` } })
  }
/** A logout round in which every request but the anonymous control rode the renewed session R1. */
const renewedRound = (): TemporalRevocationCausalRequest =>
  edit(
    ablationRequest(readRound(['sid']), null),
    ['own', 'served', 'revoke', 'denied', 'replay'],
    renewed('r1'),
  )

describe('U-08: a renewed session is the grant its own cookie names', () => {
  test('TP: R1 logs itself out, is refused, and is still served', () => {
    assert.equal(verdict(renewedRound()), 'confirmed')
  })
  test('TP: another persona revokes R1', () => {
    const revoked = edit(renewedRound(), ['revoke'], renewed('admin-1', 'admin'))
    assert.equal(verdict(revoked), 'confirmed')
  })
  test('FP: the session was renewed to R2 between the refusal and the replay', () => {
    const live = edit(renewedRound(), ['replay'], renewed('r2'))
    // Another persona revokes, so the grant comparison alone decides.
    const byAdmin = edit(live, ['revoke'], renewed('admin-1', 'admin'))
    assert.equal(verdict(live), 'effect_witness_other_grant')
    assert.equal(verdict(byAdmin), 'effect_witness_other_grant')
  })
  test("FP: the replayed session was renewed for another persona than the refused one's", () => {
    const other = edit(renewedRound(), ['replay'], renewed('r1', 'bob'))
    assert.equal(verdict(other), 'revocation_effect_other_persona')
    const otherCookie = edit(renewedRound(), ['replay'], renewed('b1', 'bob'))
    assert.equal(verdict(otherCookie), 'effect_witness_other_grant')
  })
  test('FP: a sibling session of the same persona logged itself out, never R1', () => {
    const sibling = edit(renewedRound(), ['revoke'], renewed('s1'))
    assert.equal(verdict(sibling), 'revocation_event_not_bound_to_credential')
  })
})

describe('the parity corpus case', () => {
  const pins = pinsOf('r305-ka-w3f-u07-u08-fp')
  test('it pins both sides of U-07 and U-08', () => {
    for (const unlock of ['u07', 'u08'])
      for (const side of ['tp', 'fp'])
        assert.ok(
          pins.some(p => p.id.startsWith(unlock) && p.side === side),
          `${unlock} ${side}`,
        )
  })
  for (const p of pins)
    test(`${p.side.toUpperCase()} ${p.id}`, () => {
      assert.equal(verdict(p.request), p.expected.reason ?? 'confirmed')
      assert.equal(p.expected.confirmed, p.side === 'tp')
    })
})
