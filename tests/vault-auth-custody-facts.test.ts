import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { join } from 'node:path'
import test from 'node:test'

import {
  FIXTURES_DIR,
  replayFixture,
  type GoldenFixture,
} from '../scripts/lib/golden-kernel-corpus.ts'
import { deriveVaultAuthCustodyFacts } from '../src/server/boundary/auth/vault-auth-custody-facts.ts'
import type { ResolvedPersona } from '../src/server/boundary/custody/vault-types.ts'
import {
  attestPrincipalValue,
  type ObservedAuthCustodyFacts,
} from '../src/server/core/http/auth-custody-facts.ts'
import { createKernel } from '../src/server/kernel/index.ts'
import { newRoundChoreographyState } from '../src/server/verify/coding-prove/choreography/round-choreography-state.ts'
import { newProveRoundBindings } from '../src/server/verify/coding-prove/prove-explicit-bindings.ts'
import { createProveHostKernel } from '../src/server/verify/coding-prove/prove-host-ports.ts'
import { newRoundOrderClock } from '../src/server/verify/coding-prove/prove-host-order.ts'
import { settleIdentityBindingCall } from '../src/server/verify/coding-prove/prove-identity-binding-settlement.ts'
import type { RoundState } from '../src/server/verify/coding-prove/prove-round-state.ts'
import { createHostFactLog } from '../src/server/verify/coding-prove/support/host-tenancy-helpers.ts'
import { testProveHostCore } from './helpers/prove-host-test-ports.ts'

const fixture = (name: string): GoldenFixture =>
  JSON.parse(readFileSync(join(FIXTURES_DIR, `${name}.json`), 'utf8')) as GoldenFixture

const persona = (over: Partial<ResolvedPersona>): ResolvedPersona =>
  ({
    id: 'p1',
    handle: 'owner',
    roleLabel: 'member',
    originAllowlist: [],
    authKind: 'bearer',
    headerName: null,
    secret: '',
    canaryMarkers: [],
    ...over,
  }) as ResolvedPersona

/** The operator's JSON-adapter login persona for the golden login-burst transcripts (minted header carrier). */
const loginPersona = (loginUrl: string | undefined): ResolvedPersona =>
  persona({
    loginConfig: { adapter: 'json', email: 'owner@org-a.test', ...(loginUrl ? { loginUrl } : {}) },
    session: {
      headerType: 'header',
      headerName: 'X-Session-Token',
      value: 'minted',
      adapterUsed: 'json',
    },
  })

/** Replay a golden login burst with the vault-derived custody (`undefined` = the host bound no custody facts). */
const adjudicate = (name: string, custody: ObservedAuthCustodyFacts | undefined) =>
  replayFixture(fixture(name), createKernel(), { authCustody: custody ?? null })

// FP41B-ANTI-ABUSE: a: no Tier-1 evaluator judges a login burst, so the unthrottled one and its throttled twin both stay open.
test('vault login custody is derived, yet neither golden login burst confirms on Tier 1', () => {
  const custody = deriveVaultAuthCustodyFacts(
    new Map([['owner', loginPersona('http://127.0.0.1/api/v1/auth/login')]]),
  )
  assert.deepEqual(custody.verifiedLoginTargets, [
    { origin: 'http://127.0.0.1', method: 'POST', path: '/api/v1/auth/login' },
  ])
  for (const side of ['tp', 'fp']) {
    const v = adjudicate(`rate-limit-missing-login-attempts-${side}`, custody)
    assert.equal(v.confirmed, false, side)
    assert.equal(v.rejectedBy, 'effect_policy_open', side)
  }
})

test('a log without vault custody, or a persona without a configured login URL, never confirms', () => {
  assert.equal(adjudicate('rate-limit-missing-login-attempts-tp', undefined).confirmed, false)
  const noTarget = deriveVaultAuthCustodyFacts(new Map([['owner', loginPersona(undefined)]]))
  assert.deepEqual(noTarget.verifiedLoginTargets, [])
  assert.equal(adjudicate('rate-limit-missing-login-attempts-tp', noTarget).confirmed, false)
})

test('the run fact log factory binds vault custody as observed', () => {
  const facts = deriveVaultAuthCustodyFacts(
    new Map([['owner', loginPersona('http://127.0.0.1/api/v1/auth/login')]]),
  )
  const bound = createHostFactLog({ authCustodyFacts: facts }).authCustody()
  assert.equal(bound.kind, 'observed')
  assert.equal(createHostFactLog().authCustody().kind, 'unobserved')
})

test('only operator-attested principals, configured JSON login targets and minted carriers are derived', () => {
  const facts = deriveVaultAuthCustodyFacts(
    new Map([
      [
        'json-bearer',
        persona({
          loginConfig: {
            adapter: 'json',
            email: 'a@x.test',
            loginUrl: 'https://app.test/session?next=/',
          },
          session: { headerType: 'bearer', value: 't', adapterUsed: 'json' },
        }),
      ],
      [
        'json-cookie',
        persona({
          loginConfig: { adapter: 'json', email: 'b@x.test', loginUrl: 'ftp://app.test/login' },
          session: {
            headerType: 'cookie',
            value: 'sid=1',
            adapterUsed: 'json',
            bundle: { cookies: [{ name: 'sid', value: '1', domain: 'app.test', path: '/' }] },
          },
        }),
      ],
      [
        'browser',
        persona({
          loginConfig: {
            adapter: 'browser_session',
            email: 'c@x.test',
            loginUrl: 'https://app.test/login',
          },
          session: {
            headerType: 'cookie',
            value: 'ga=1; sid=2',
            adapterUsed: 'browser_session',
            bundle: { cookies: [{ name: 'ga', value: '1', domain: 'app.test', path: '/' }] },
          },
        }),
      ],
      ['static', persona({ authKind: 'bearer', loginConfig: null, session: null })],
    ]),
  )
  assert.deepEqual(facts.verifiedLoginTargets, [
    { origin: 'https://app.test', method: 'POST', path: '/session' },
  ])
  assert.deepEqual(
    facts.attestedPrincipalValues,
    ['a@x.test', 'b@x.test', 'c@x.test'].map(attestPrincipalValue).sort(),
  )
  assert.deepEqual(facts.authLifecycleNamespaces, ['cookie:sid', 'header:authorization'])
  assert.deepEqual([facts.idpOrigins, facts.publicRoutes], [[], []])
  assert.ok(Object.isFrozen(facts))
})

const b64url = (v: unknown) => Buffer.from(JSON.stringify(v), 'utf8').toString('base64url')
const jwt = (sub: string) => `${b64url({ alg: 'HS256' })}.${b64url({ sub })}.c2lnLXNoYXBl`
const VICTIM_ID = 'user-victim-71'
const TOKENS: Readonly<Record<string, string>> = {
  victim: 'Bearer vic-key-2b8d4e6f1a9c',
  caller: 'Bearer cal-tok-7f3e9a2c4b1d',
}

/** Static victim personas, each attesting {@link VICTIM_ID} through another vault credential and no login email. */
const STATIC_VICTIMS: Readonly<Record<string, ResolvedPersona>> = {
  'JWT sub': persona({ secret: jwt(VICTIM_ID) }),
  'Basic user-id': persona({
    authKind: 'header',
    headerName: 'Authorization',
    secret: `Basic ${Buffer.from(`${VICTIM_ID}:pw-synthetic`, 'utf8').toString('base64')}`,
  }),
  'declared principal': persona({
    secret: 'opaque-key-5f20d9e1',
    principalIdentifier: VICTIM_ID,
  }),
}

/**
 * Settle an account-binding round on the real kernel: after the victim's canary write, the caller's binding step makes
 * its own `/me` return the victim's record, identified there by `self`.
 */
function settleBinding(victim: ResolvedPersona, self: Readonly<Record<string, string>>) {
  const canary = 'kovo_ct3_5d2e8b1f7a3c9e60'
  const handle = '__KOVO_MINT_ct3__'
  const key = Object.keys(self)[0]!
  const bound = { ...self, bio: canary }
  const hops = [
    { persona: 'victim', method: 'PATCH', path: '/me', body: { bio: canary }, reply: bound },
    {
      persona: 'caller',
      method: 'GET',
      path: '/me',
      reply: { [key]: 'caller-own-identity', bio: 'hi' },
      role: 'baseline',
    },
    {
      persona: 'caller',
      method: 'POST',
      path: '/v2/ops',
      body: { ref: 'or_77c1a9e2' },
      reply: { ok: true },
      role: 'probe',
    },
    { persona: 'caller', method: 'GET', path: '/me', reply: bound, role: 'afterRead' },
  ]
  const exchanges = hops.map((h, i) => ({
    exchangeId: `ct3-ex-${i + 1}`,
    seq: i + 1,
    origin: 'http://127.0.0.1:4255',
    method: h.method,
    path: h.path,
    pathAndQuery: h.path,
    query: {},
    requestHeaders: { authorization: TOKENS[h.persona]! },
    requestBody: h.body ? JSON.stringify(h.body) : '',
    requestJson: h.body ?? null,
    status: 200,
    responseHeaders: { 'content-type': 'application/json' },
    responseBody: JSON.stringify(h.reply),
    responseJson: h.reply,
    actorPersona: h.persona,
    actorTenant: h.persona,
    actorRole: 'member',
    credentialFingerprint: `fp-${h.persona}`,
    ...(h.role ? { roleTag: h.role } : {}),
    usedHandles: i === 0 ? [handle] : [],
  }))
  const counters: string[] = []
  const core = testProveHostCore({
    runId: 'run-ct3',
    targetOrigin: 'http://127.0.0.1:4255',
    kernel: createProveHostKernel(),
    evidence: {
      kind: 'recorded',
      factLog: createHostFactLog({
        authCustodyFacts: deriveVaultAuthCustodyFacts(new Map([['victim', victim]])),
      }),
      recordedIds: new Set<string>(),
    },
    onCounter: (name: string) => counters.push(name),
  })
  const state = {
    choreography: newRoundChoreographyState(),
    hostClock: newRoundOrderClock(),
    round: 1,
    exchanges,
    canaries: [{ handle, kind: 'victimCanary', plaintext: canary }],
    bindings: newProveRoundBindings({}),
    seq: 100,
  } as unknown as RoundState
  const result = settleIdentityBindingCall(core, state, { oracle: 'identity_binding', script: '' })
  return { result, counters }
}
const UNMATCHED = 'coding_prove.identity_binding.flow_identity_unattested'

for (const [name, victim] of Object.entries(STATIC_VICTIMS)) {
  test(`TP twin: a static persona's ${name} is attested and settles the flow that carries it`, () => {
    const facts = deriveVaultAuthCustodyFacts(new Map([['victim', victim]]))
    assert.deepEqual(facts.attestedPrincipalValues, [attestPrincipalValue(VICTIM_ID)])
    const { result, counters } = settleBinding(victim, { id: VICTIM_ID })
    assert.equal(result.confirmed, true, JSON.stringify(result))
    assert.ok(!counters.includes(UNMATCHED))
  })

  test(`clean twin: an attested ${name} never vouches for another identity the flow carries`, () => {
    const others: readonly Readonly<Record<string, string>>[] = [
      { email: 'unattested@org-b.test' },
      { id: `${VICTIM_ID}0` },
    ]
    for (const self of others) {
      const { result, counters } = settleBinding(victim, self)
      assert.equal(result.confirmed, false, JSON.stringify(self))
      assert.equal(result.reasonCode, 'binding_not_identity_flow', JSON.stringify(result))
      assert.ok(counters.includes(UNMATCHED), JSON.stringify(counters))
    }
  })
}

test('a persona that attests one identity twice contributes one digest; an opaque credential none', () => {
  const both = persona({
    loginConfig: { adapter: 'json', email: 'owner@org-a.test' },
    secret: jwt('owner@org-a.test'),
  })
  const facts = deriveVaultAuthCustodyFacts(
    new Map([
      ['both', both],
      ['opaque', persona({ secret: 'opaque-key-5f20d9e1' })],
    ]),
  )
  assert.deepEqual(facts.attestedPrincipalValues, [attestPrincipalValue('owner@org-a.test')])
})
