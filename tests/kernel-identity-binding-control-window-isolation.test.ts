// @kernel
/**
 * Identity Binding Witness — the pre-binding control window must be isolated from attacker-side visibility changes.
 *
 * Differential probe: a consent-free attacker write (follow the victim) between the same-shape control and the
 * self-read R is a non-binding cause of the victim canary appearing in R. The oracle must not attribute that
 * visibility to the binding flow F (here a read-only GET on a binding-shaped provider listing). Clean twin: a real
 * OAuth callback binding with no intervening attacker write keeps confirming.
 */
import assert from 'node:assert/strict'
import test from 'node:test'
import {
  buildEvidenceFactGraph,
  evaluateIdentityBindingOracle,
} from '../src/server/kernel/index.ts'
import type { MintedCanaryInput, RawFactExchangeInput } from '../src/server/kernel/index.ts'

const CANARY = 'kovo_k4_feed_8c3a1e5d7b9f2046'
const TOKENS: Readonly<Record<string, string>> = {
  mallory: 'att-tok-4e7a1c9b3d5f2e80',
  alice: 'vic-tok-9b2d6f1e8a3c5d74',
}
const VIC_ID = 'u_alice_31'

type Ex = RawFactExchangeInput
function ex(
  id: string,
  persona: string,
  method: string,
  path: string,
  status: number,
  req: unknown,
  res: unknown,
): Ex {
  return {
    exchangeId: id,
    seq: 0,
    origin: 'https://app.test',
    method,
    pathAndQuery: path,
    actorPersona: persona,
    status,
    requestHeaders: { authorization: `Bearer ${TOKENS[persona]}` },
    ...(req === undefined ? {} : { requestBody: JSON.stringify(req), requestJson: req }),
    ...(res === undefined ? {} : { responseBody: JSON.stringify(res), responseJson: res }),
  }
}
const seqd = (exs: readonly Ex[]): Ex[] => exs.map((e, i) => ({ ...e, seq: i + 1 }))
const mints: readonly MintedCanaryInput[] = [
  { value: CANARY, persona: 'alice', mintExchangeId: 'mint', mintSeq: 1, objectId: VIC_ID },
]
const run = (exs: readonly Ex[]) =>
  evaluateIdentityBindingOracle({
    graph: buildEvidenceFactGraph({ exchanges: seqd(exs), mintedCanaries: mints }),
    claim: {
      canary: CANARY,
      attackerPrincipal: 'mallory',
      victimPrincipal: 'alice',
      credentialOwner: 'mallory',
      bindingExchangeId: 'bind',
      selfReadExchangeId: 'read',
      idpIssuance: { kind: 'unbound', reason: 'no lab IdP in this fixture' },
      // Host custody of the victim principal (JWT `sub`): R3-05 c55-k2 #8 only it may displace R's self.
      victimIdentifiers: [VIC_ID],
    },
  })

// R3-05 c55-k2 #2: a binding displaces the self-read's identity (attacker -> victim); a feed that merely gains the victim's
// post is visibility, which no wording-free kernel can tell from a follow, so the twins read the attacker's own `/me`.
const victimPost = (): Ex =>
  ex('mint', 'alice', 'PATCH', '/me', 200, { bio: CANARY }, { id: VIC_ID, bio: CANARY })
const feedControl = (): Ex =>
  ex('ctl', 'mallory', 'GET', '/me', 200, undefined, { id: 'u_mallory_31', bio: 'hi' })
// Consent-free social follow: attacker-side, not consent-shaped, names the victim by handle.
const followVictim = (): Ex =>
  ex('follow', 'mallory', 'POST', '/follows', 201, { handle: 'alice' }, { following: true })
const providerListing = (): Ex =>
  ex('bind', 'mallory', 'GET', '/oauth/providers', 200, undefined, {
    providers: ['github', 'gitlab'],
  })
const oauthCallback = (): Ex =>
  ex(
    'bind',
    'mallory',
    'GET',
    '/oauth/callback?state=st_5b2e91&code=cd_7d4c13',
    302,
    undefined,
    undefined,
  )
const feedRead = (): Ex =>
  ex('read', 'mallory', 'GET', '/me', 200, undefined, { id: VIC_ID, bio: CANARY })

test('clean twin: unconsented OAuth callback binding with an isolated control window confirms', () => {
  const res = run([victimPost(), feedControl(), oauthCallback(), feedRead()])
  assert.equal(res.confirmed, true, `${res.rejectedBy}: ${res.reason}`)
})

test('attacker follow write between control and self-read, with a read-only provider listing as F, is not identity binding', () => {
  const res = run([victimPost(), feedControl(), followVictim(), providerListing(), feedRead()])
  assert.equal(
    res.confirmed,
    false,
    `confirmed via F=GET /oauth/providers although the follow write caused visibility`,
  )
})

test('attacker follow write inside the control window confounds even a real binding flow', () => {
  const res = run([victimPost(), feedControl(), followVictim(), oauthCallback(), feedRead()])
  assert.equal(
    res.confirmed,
    false,
    'confirmed although an attacker write between control and R was never examined',
  )
})
