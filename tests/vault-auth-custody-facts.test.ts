import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { join } from 'node:path'
import test from 'node:test'

import {
  buildAdjudicatorFixtureInput,
  buildFixtureFactLog,
  FIXTURES_DIR,
  type GoldenFixture,
} from '../scripts/lib/golden-kernel-corpus.ts'
import { deriveVaultAuthCustodyFacts } from '../src/server/boundary/auth/vault-auth-custody-facts.ts'
import type { ResolvedPersona } from '../src/server/boundary/custody/vault-types.ts'
import {
  attestPrincipalValue,
  type ObservedAuthCustodyFacts,
} from '../src/server/core/http/auth-custody-facts.ts'
import { createKernel } from '../src/server/kernel/index.ts'
import { createHostFactLog } from '../src/server/verify/coding-prove/support/host-tenancy-helpers.ts'
import {
  evaluateV11Claim,
  hostTenantMembershipsFromFactLog,
} from '../src/server/verify/adjudicator/v11-claim-adjudicator.ts'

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

function adjudicate(name: string, custody: ObservedAuthCustodyFacts | undefined) {
  const inp = buildAdjudicatorFixtureInput(fixture(name))
  const factLog = buildFixtureFactLog(inp.recordedExchanges, inp.personas, custody)
  return evaluateV11Claim(inp.v11Claim, {
    kernel: createKernel(),
    factLog,
    personas: inp.personas,
    hostTenantMemberships: hostTenantMembershipsFromFactLog(factLog),
    hostMintLedger: inp.hostMintLedger,
    hostRolePremises: inp.hostRolePremises,
  })
}

test('vault login custody confirms the unthrottled login burst and rejects its throttled clean twin', () => {
  const custody = deriveVaultAuthCustodyFacts(
    new Map([['owner', loginPersona('http://127.0.0.1/api/v1/auth/login')]]),
  )
  const tp = adjudicate('rate-limit-missing-login-attempts-tp', custody)
  assert.equal(tp.confirmed, true, `${tp.rejectedBy}: ${tp.reason}`)
  const fp = adjudicate('rate-limit-missing-login-attempts-fp', custody)
  assert.equal(fp.confirmed, false)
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
