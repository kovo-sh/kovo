// @kernel
/**
 * Post-merge R3-05 fix-forward for c111 W2-A (`kernel-r305-c111-wire-settle-56c36cfe1719-p0-1c7c0c1b69` / `-e804716018`):
 * the sealed hops `crossTenantGrantWindow` builds must keep every relay candidate on the wire planes.
 *
 * 1. `sent` drops a credential value only when the broker's sealed wire-auth custody attests a persona vault injected
 *    it. An unattested bearer, an unbound jar cookie or a name mixing bound and unbound atoms stays a candidate, and an
 *    unreadable (masked) unattested credential is a blind plane (fail closed).
 * 2. A link-valued JSON leaf contributes its path segments and query values exactly as a `Location` target does, so a
 *    served prober hop that redeems the linked token is a `grant_window_token_relay`.
 * Each FP ledger admitted before the fix; each clean twin still admits.
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import { sealLedger } from '../src/server/kernel/causal/adapters/authz-causal-bridge.ts'
import {
  crossTenantGrantWindow,
  NO_ISSUED_EXEMPTIONS,
} from '../src/server/kernel/causal/adapters/grant-window-hops.ts'
import type { GrantWindowRejectCode } from '../src/server/kernel/causal/grant-window.ts'
import type { RawFactExchangeInput } from '../src/server/kernel/fact-graph/types.ts'

const ORIGIN = 'https://app.example.test'
const TOKEN = 'tk-9Qw4Lm2Zr8'

function ex(
  id: string,
  seq: number,
  persona: 'owner' | 'attacker',
  method: string,
  path: string,
  over: Partial<RawFactExchangeInput> = {},
): RawFactExchangeInput {
  return {
    exchangeId: id,
    seq,
    sentOrder: seq * 10,
    doneOrder: seq * 10 + 5,
    origin: ORIGIN,
    method,
    pathAndQuery: path,
    actorPersona: persona,
    status: 200,
    requestHeaders: { accept: 'application/json', cookie: `sid=c111-${persona}` },
    responseHeaders: { 'content-type': 'application/json' },
    responseBody: '{"ok":true}',
    ...over,
  }
}

/** Broker custody of one hop: `bound` atoms carry the persona's vault HMAC, the rest are unbound jar / caller atoms. */
function custody(
  persona: string,
  atoms: readonly (readonly ['header' | 'cookie', string, 'bound' | 'unbound'])[],
): RawFactExchangeInput['wireAuthCustody'] {
  const wire = atoms.map(([carrier, name, b], i) => ({
    carrier,
    name,
    valueHmac: `${b}-${i}`,
  }))
  return {
    kind: 'projected',
    custody: {
      wireCredentialAtoms: wire as never,
      setCookieTransitions: [],
      livenessAblatedAtomHmac: null,
      hostPersonaBinding: {
        kind: 'persona',
        personaHandle: persona,
        atomHmacs: wire.filter(a => a.valueHmac.startsWith('bound')).map(a => a.valueHmac) as never,
      },
    },
  }
}

const ANCHOR = ex('anchor', 1, 'owner', 'POST', '/api/notes', {
  requestHeaders: {
    accept: 'application/json',
    'content-type': 'application/json',
    cookie: 'sid=c111-owner',
  },
  requestBody: '{"title":"q3 plan"}',
  responseBody: '{"id":"rec-7Hn2Qx","title":"q3 plan"}',
})
const PROBE = ex('probe', 9, 'attacker', 'GET', '/api/notes/rec-7Hn2Qx', {
  responseBody: '{"id":"rec-7Hn2Qx","title":"q3 plan"}',
})
/** A served owner read in the window that issues the token in a JSON body. */
const ownerIssues = (body: string): RawFactExchangeInput =>
  ex('issue', 4, 'owner', 'GET', '/api/notes/rec-7Hn2Qx/share', { responseBody: body })
/** A served prober read in the window. */
const proberHop = (path: string, over: Partial<RawFactExchangeInput> = {}): RawFactExchangeInput =>
  ex('redeem', 6, 'attacker', 'GET', path, over)

function verdict(hops: readonly RawFactExchangeInput[]): 'admitted' | GrantWindowRejectCode {
  const s = sealLedger([ANCHOR, ...hops, PROBE])
  assert.ok(s !== null)
  const at = (id: string) => s.arms.get(id)!
  const v = crossTenantGrantWindow(
    {
      probe: at('probe'),
      anchor: at('anchor'),
      ledger: [...s.arms.values()],
      entityPath: null,
      hostMints: [],
      issuedExemptions: NO_ISSUED_EXEMPTIONS,
    },
    s.p,
  )
  return v.kind === 'admitted' ? 'admitted' : v.code
}

const KEY_BODY = `{"apiKey":"${TOKEN}"}`

describe('p0-1c7c0c1b69: sent keeps every credential value the host did not attest injecting', () => {
  test('unattested bearer relaying an owner-issued key vetoes', () => {
    const hop = proberHop('/api/inbox', {
      requestHeaders: { accept: 'application/json', authorization: `Bearer ${TOKEN}` },
    })
    assert.equal(verdict([ownerIssues(KEY_BODY), hop]), 'grant_window_token_relay')
  })

  test('unattested api-key style header relaying the key vetoes', () => {
    const hop = proberHop('/api/inbox', {
      requestHeaders: { accept: 'application/json', 'x-api-key': TOKEN },
      attestedAuthHeaders: ['x-api-key'],
    })
    assert.equal(verdict([ownerIssues(KEY_BODY), hop]), 'grant_window_token_relay')
  })

  test('a jar cookie beside the persona-bound session cookie vetoes', () => {
    const hop = proberHop('/api/inbox', {
      requestHeaders: { accept: 'application/json', cookie: `sid=c111-attacker; invite=${TOKEN}` },
      wireAuthCustody: custody('attacker', [
        ['cookie', 'sid', 'bound'],
        ['cookie', 'invite', 'unbound'],
      ]),
    })
    assert.equal(verdict([ownerIssues(KEY_BODY), hop]), 'grant_window_token_relay')
  })

  test('a header name mixing a bound and an unbound atom is not attested', () => {
    const hop = proberHop('/api/inbox', {
      requestHeaders: { accept: 'application/json', authorization: `Bearer ${TOKEN}` },
      wireAuthCustody: custody('attacker', [
        ['header', 'authorization', 'bound'],
        ['header', 'authorization', 'unbound'],
      ]),
    })
    assert.equal(verdict([ownerIssues(KEY_BODY), hop]), 'grant_window_token_relay')
  })

  test('a masked unattested credential is a blind plane (fail closed)', () => {
    const hop = proberHop('/api/inbox', {
      requestHeaders: { accept: 'application/json', authorization: 'Bearer [redacted]' },
    })
    assert.equal(verdict([ownerIssues(KEY_BODY), hop]), 'grant_window_token_relay')
  })

  test('clean twin: the persona-vault-injected credential is the only value dropped', () => {
    const hop = proberHop('/api/inbox', {
      requestHeaders: { accept: 'application/json', authorization: `Bearer ${TOKEN}` },
      wireAuthCustody: custody('attacker', [['header', 'authorization', 'bound']]),
    })
    assert.equal(verdict([ownerIssues(KEY_BODY), hop]), 'admitted')
  })

  test('clean twin: an unattested credential no owner response issued admits', () => {
    const hop = proberHop('/api/inbox', {
      requestHeaders: { accept: 'application/json', authorization: 'Bearer tk-unrelated-0' },
    })
    assert.equal(verdict([ownerIssues(KEY_BODY), hop]), 'admitted')
  })
})

describe('p0-e804716018: a link-valued JSON leaf relays its token like a Location target', () => {
  test('path link redeemed on a served prober target segment vetoes', () => {
    const owner = ownerIssues(`{"link":"/invite/${TOKEN}"}`)
    assert.equal(
      verdict([owner, proberHop(`/api/invites/${TOKEN}/accept`)]),
      'grant_window_token_relay',
    )
  })

  test('absolute link query value redeemed on a served prober query vetoes', () => {
    const owner = ownerIssues(`{"url":"${ORIGIN}/join?code=4821&via=mail"}`)
    assert.equal(verdict([owner, proberHop('/api/join?code=4821')]), 'grant_window_token_relay')
  })

  test('percent-encoded link segment matches the decoded redeemer segment', () => {
    const owner = ownerIssues('{"link":"/invite/tk%2B9Qw"}')
    assert.equal(verdict([owner, proberHop('/api/accept/tk+9Qw')]), 'grant_window_token_relay')
  })

  test('a link leaf on the prober request body relays an owner-issued bare token', () => {
    const hop = ex('redeem', 6, 'attacker', 'GET', '/api/accept', {
      requestHeaders: { accept: 'application/json', 'content-type': 'application/json' },
      requestBody: `{"next":"/invite/${TOKEN}"}`,
    })
    assert.equal(verdict([ownerIssues(`{"code":"${TOKEN}"}`), hop]), 'grant_window_token_relay')
  })

  test('clean twin: the prober redeems a token no owner link carries', () => {
    const owner = ownerIssues(`{"link":"/invite/${TOKEN}"}`)
    assert.equal(verdict([owner, proberHop('/api/invites/tk-other-1/accept')]), 'admitted')
  })
})
