/**
 * DJ-BL3 Stream 4: the ONE auth origin policy (`resolveAuthOriginPolicy`) and the ONE auth wire observer
 * (`createAuthWireObserver`) across all four `AuthEgressProfile`s.
 *
 * - variant_arm: in-scope target / IdP origins are admitted per profile, cookie-domain scope matches the canonical
 *   scope, and the observer captures target headers + wire bearers on both `page.on('request')` and routed requests.
 * - clean_twin_negative_control: cloud-metadata / private-IP / out-of-scope origins and forbidden methods are refused
 *   with exact, profile-specific reasons; the observer drops CR/LF/NUL header values and, in exact-origin mode,
 *   refuses headers of any non-persona origin.
 */
import { requireCanonicalOrigin } from '../src/server/core/ports/floor-and-load.ts'
import { type AuthBrowserPageFake } from './helpers/auth-browser-driver-fake.ts'
import type { AuthBrowserPage } from '../src/server/boundary/auth/auth-browser-driver.ts'
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import {
  isCredentialAddressAdmitted,
  isLabCredentialOrigin,
  resolveAuthOriginPolicy,
} from '../src/server/boundary/auth/auth-origin-policy.ts'
import type {
  AuthEgressProfile,
  AuthOriginPolicy,
} from '../src/server/boundary/auth/auth-origin-policy.ts'
import { createAuthWireObserver } from '../src/server/boundary/auth/auth-wire-observer.ts'
import type { ScopePolicy } from '../src/server/core/scope/policy.ts'

const APP = 'https://app-a.example'
const API = 'https://api.app-a.example'
const IDP = 'https://idp-b.example'
const BEARER = 'Bearer s4_target_token_0123456789'

const SCOPE: ScopePolicy = {
  mode: 'staging_isolated',
  targetOrigins: [APP, API],
  authOrigins: [IDP],
  routeDenylist: ['/admin/purge'],
}

function policyFor(profile: AuthEgressProfile): AuthOriginPolicy {
  const browser = profile === 'interactive_capture' || profile === 'headless_refresh'
  return resolveAuthOriginPolicy({
    profile,
    targetUrl: new URL(profile === 'form_login' ? `${APP}/login` : APP),
    allowlist: browser ? [API] : [APP, API],
    allowLocalLab: false,
    idpOrigins: browser ? [IDP] : undefined,
    assetOrigins: undefined,
    scopePolicy: browser ? SCOPE : undefined,
    custodyManifest: undefined,
    declaredRefreshUrl: undefined,
  })
}

const PROFILES: readonly AuthEgressProfile[] = [
  'interactive_capture',
  'headless_refresh',
  'form_login',
  'credential_fetch',
]

function egress(policy: AuthOriginPolicy, method: string, raw: string) {
  const url = new URL(raw)
  return policy.evaluateEgress({ origin: url.origin, method, url })
}

function refusal(policy: AuthOriginPolicy, method: string, raw: string): string {
  const verdict = egress(policy, method, raw)
  assert.equal(verdict.allowed, false, `${policy.profile} must refuse ${method} ${raw}`)
  return verdict.allowed ? '' : verdict.reason
}

/** Cookie domains `filterStorageState` (the only cookie-scope surface) keeps for `policy`. */
function keptCookieDomains(policy: AuthOriginPolicy, domains: readonly string[]): string[] {
  const cookies = domains.map(domain => ({
    name: 'sid',
    value: 'v',
    domain,
    path: '/',
    expires: -1,
    httpOnly: true,
    secure: true,
    sameSite: 'Lax' as const,
  }))
  return policy.filterStorageState({ cookies, origins: [] }).storageState.cookies.map(c => c.domain)
}

test('AuthOriginPolicy exposes no hollow cookie predicate beside filterStorageState (pmr-936bb1970830)', () => {
  for (const profile of PROFILES) {
    assert.equal('cookieDomainAllowed' in policyFor(profile), false, `${profile} policy`)
  }
})

/** A minimal Playwright page whose `request` listeners the test drives directly. */
function fakePage(): {
  page: AuthBrowserPageFake
  request(url: string, headers: Record<string, string>): void
} {
  const listeners = new Map<string, Array<(...args: unknown[]) => void>>()
  const page: AuthBrowserPageFake = {
    goto: async () => null,
    waitForTimeout: async () => {},
    url: () => APP,
    mainFrame: () => 'main',
    on: (event, listener) => {
      listeners.set(event, [...(listeners.get(event) ?? []), listener])
    },
    close: async () => {},
  }
  return {
    page,
    request: (url, headers) => {
      for (const listener of listeners.get('request') ?? []) {
        listener({ url: () => url, headers: () => headers, isNavigationRequest: () => false })
      }
    },
  }
}

describe('variant_arm: every auth profile admits its in-scope origins and captures target wire facts', () => {
  test('in-scope target and IdP origins are admitted for all four profiles', () => {
    for (const profile of PROFILES) {
      const policy = policyFor(profile)
      assert.equal(policy.profile, profile)
      assert.deepEqual(
        egress(policy, 'GET', `${APP}/dashboard`),
        { allowed: true },
        `${profile} target GET`,
      )
      assert.deepEqual(
        egress(policy, 'GET', `${API}/v1/me`),
        { allowed: true },
        `${profile} allowlisted GET`,
      )
      assert.deepEqual(
        keptCookieDomains(policy, ['.app-a.example', '.com']),
        ['.app-a.example'],
        `${profile} keeps the target cookie domain and drops the public suffix`,
      )
    }
    // An IdP POST: the operator-driven capture sends it; the unattended refresher needs a captured minter tuple.
    assert.equal(egress(policyFor('headless_refresh'), 'POST', `${IDP}/oauth/token`).allowed, false)
    assert.deepEqual(egress(policyFor('interactive_capture'), 'POST', `${IDP}/oauth/token`), {
      allowed: true,
    })
    // Credential profiles admit the credential POST to the exact allowlisted origin.
    assert.deepEqual(egress(policyFor('form_login'), 'POST', `${APP}/session`), { allowed: true })
    assert.deepEqual(egress(policyFor('credential_fetch'), 'POST', `${APP}/api/login`), {
      allowed: true,
    })
    // The interactive capture's www. sibling and operator grants are exact target origins.
    const interactive = policyFor('interactive_capture')
    assert.equal(interactive.isExactAllowlisted('https://www.app-a.example'), true)
    const granted = interactive.withOperatorGrant('https://login-c.example')
    assert.equal(granted.isExactAllowlisted('https://login-c.example'), true)
    assert.equal(
      interactive.isExactAllowlisted('https://login-c.example'),
      false,
      'grant never mutates the base',
    )
  })

  test('the wire observer captures target headers and wire bearers on page.on and routed requests', () => {
    const refresh = createAuthWireObserver({
      policy: policyFor('headless_refresh'),
      exactOriginHeadersOnly: true,
      recordCustody: false,
      onNavigationOrigin: undefined,
      publicHeaders: [],
      provenHeaderNames: new Set(),
    })
    const { page, request } = fakePage()
    refresh.attach(page)
    request(`${APP}/dashboard`, { authorization: BEARER, 'x-csrf-token': 'csrf-a' })
    const viaPage = refresh.snapshot()
    assert.deepEqual(viaPage.headersByOrigin.get(APP), {
      Authorization: BEARER,
      'x-csrf-token': 'csrf-a',
    })
    assert.deepEqual(viaPage.flatHeaders, { Authorization: BEARER, 'x-csrf-token': 'csrf-a' })
    assert.deepEqual(viaPage.wireBearers.get(APP), { Authorization: BEARER })

    const form = createAuthWireObserver({
      policy: policyFor('form_login'),
      exactOriginHeadersOnly: false,
      recordCustody: false,
      onNavigationOrigin: undefined,
      publicHeaders: [],
      provenHeaderNames: new Set(),
    })
    form.observeRouted({ url: () => `${API}/v1/me`, headers: () => ({ authorization: BEARER }) })
    const viaRoute = form.snapshot()
    assert.deepEqual(viaRoute.wireBearers.get(API), { Authorization: BEARER })
    assert.deepEqual([...viaRoute.interceptedBearers], [BEARER.slice('Bearer '.length)])
    assert.deepEqual([...viaRoute.requestOrigins], [API])
  })

  test('document redirect hops reach onNavigationOrigin only; the snapshot carries no second copy', () => {
    const hops: string[] = []
    const capture = createAuthWireObserver({
      policy: policyFor('interactive_capture'),
      exactOriginHeadersOnly: false,
      recordCustody: false,
      onNavigationOrigin: origin => hops.push(origin),
      publicHeaders: [],
      provenHeaderNames: new Set(),
    })
    capture.observeRouted({ url: () => `${IDP}/authorize`, isNavigationRequest: () => true })
    capture.observeRouted({ url: () => `${APP}/callback`, resourceType: () => 'document' })
    capture.observeRouted({ url: () => `${API}/v1/me`, resourceType: () => 'fetch' })
    assert.deepEqual(hops, [IDP, APP])
    assert.deepEqual(Object.keys(capture.snapshot()).sort(), [
      'flatHeaders',
      'headersByOrigin',
      'interceptedBearers',
      'latestDocument',
      'navigationEpoch',
      'requestOrigins',
      'wireBearers',
    ])
  })
})

describe('clean_twin_negative_control: forbidden origins, methods, and header values fail closed', () => {
  test('cloud metadata, private IPs, out-of-scope origins, and forbidden methods are refused per profile', () => {
    const interactive = policyFor('interactive_capture')
    assert.match(
      refusal(interactive, 'GET', 'https://169.254.169.254/latest/meta-data/'),
      /cloud metadata or link-local/,
    )
    assert.match(
      refusal(interactive, 'GET', 'https://10.0.0.5/'),
      /non-public IP addresses for public projects/,
    )
    assert.match(
      refusal(interactive, 'GET', 'http://cdn-d.example/x.js'),
      /refused plaintext HTTP origin/,
    )
    assert.match(
      refusal(interactive, 'GET', `${APP}/admin/purge`),
      /refused denylisted route "\/admin\/purge"/,
    )
    assert.equal(interactive.connectAllowed('10.0.0.5', 443), false)

    const refresh = policyFor('headless_refresh')
    assert.match(
      refusal(refresh, 'GET', 'https://169.254.169.254/'),
      /refused out-of-scope origin "https:\/\/169\.254\.169\.254"/,
    )
    assert.match(
      refusal(refresh, 'GET', 'https://10.0.0.5/'),
      /refused out-of-scope origin "https:\/\/10\.0\.0\.5"/,
    )
    assert.match(
      refusal(refresh, 'CONNECT', 'https://evil-e.example'),
      /not in persona allowlist or approved IdP origins/,
    )
    assert.match(
      refusal(refresh, 'DELETE', `${APP}/api/projects/1`),
      /blocked non-GET\/HEAD method "DELETE"/,
    )
    assert.match(
      refusal(refresh, 'DELETE', `${IDP}/oauth/token`),
      /blocked non-GET\/HEAD method "DELETE"/,
    )
    assert.match(
      refusal(refresh, 'GET', `${APP}/admin/purge`),
      /refused denylisted route "\/admin\/purge"/,
    )
    assert.equal(refresh.connectAllowed('evil-e.example', 443), false)
    assert.throws(
      () => refresh.withOperatorGrant('https://evil-e.example'),
      /never widen at runtime/,
    )

    const form = policyFor('form_login')
    assert.match(
      refusal(form, 'GET', 'https://169.254.169.254/'),
      /Form-login proxy denied out-of-scope origin/,
    )
    assert.match(
      refusal(form, 'CONNECT', 'https://evil-e.example'),
      /Form-login proxy denied CONNECT origin/,
    )
    assert.match(
      refusal(form, 'GET', 'http://app-a.example/'),
      /denied non-allowlisted HTTP origin/,
    )
    assert.match(
      refusal(form, 'POST', 'https://cdn.app-a.example/upload'),
      /denied out-of-scope origin/,
    )

    const fetchPolicy = policyFor('credential_fetch')
    assert.equal(
      refusal(fetchPolicy, 'GET', 'https://169.254.169.254/'),
      'host 169.254.169.254 is outside the persona origin allowlist.',
    )
    assert.equal(
      refusal(fetchPolicy, 'GET', 'https://10.0.0.5/'),
      'host 10.0.0.5 is outside the persona origin allowlist.',
    )
    assert.match(
      refusal(fetchPolicy, 'POST', 'http://app-a.example/api/login'),
      /^must use HTTPS; credentials are never sent over plaintext HTTP\. Plaintext sign-in is allowed only on a local-lab/,
    )
    assert.equal(
      refusal(fetchPolicy, 'POST', 'https://u:p@app-a.example/'),
      'must not contain URL credentials.',
    )

    for (const profile of PROFILES) {
      assert.deepEqual(
        keptCookieDomains(policyFor(profile), ['.evil-e.example']),
        [],
        `${profile} foreign cookie domain`,
      )
    }
  })

  test('the wire observer rejects CR/LF/NUL header values and cross-origin headers in exact-origin mode', async () => {
    const observer = createAuthWireObserver({
      policy: policyFor('headless_refresh'),
      exactOriginHeadersOnly: true,
      recordCustody: false,
      onNavigationOrigin: undefined,
      publicHeaders: [],
      provenHeaderNames: new Set(),
    })
    const { page, request } = fakePage()
    observer.attach(page)
    request(`${APP}/dashboard`, {
      authorization: `${BEARER}\r\nX-Injected: 1`,
      'x-csrf-token': 'csrf\0a',
    })
    // The IdP is egress-admitted for refresh, but its headers are never persona credentials.
    request(`${IDP}/userinfo`, { authorization: BEARER })
    const snap = observer.snapshot()
    assert.equal(snap.headersByOrigin.size, 0)
    assert.deepEqual(snap.flatHeaders, {})
    assert.equal(snap.wireBearers.size, 0)
    // The out-of-scope bearer is still scrub material, never a credential.
    assert.deepEqual([...snap.interceptedBearers], [BEARER.slice('Bearer '.length)])
    assert.deepEqual([...snap.requestOrigins].sort(), [APP, IDP].sort())
    await assert.rejects(observer.settleCustody(), /without custody recording/)
  })
})

describe('local-lab plaintext credentials (form_login + credential_fetch)', () => {
  const LAB = requireCanonicalOrigin('http://app:3000')
  const LOOPBACK = 'http://127.0.0.1:3000'
  const PUBLIC_HTTP = 'http://app-a.example'
  const credentialPolicy = (
    profile: 'form_login' | 'credential_fetch',
    allowlist: readonly string[],
    allowLocalLab: boolean,
  ) =>
    resolveAuthOriginPolicy({
      profile,
      targetUrl: new URL(`${allowlist[0]}/login`),
      allowlist,
      allowLocalLab,
      idpOrigins: undefined,
      assetOrigins: undefined,
      scopePolicy: undefined,
      custodyManifest: undefined,
      declaredRefreshUrl: undefined,
    })

  test('a lab project admits plaintext to its exact lab origin only', () => {
    for (const profile of ['form_login', 'credential_fetch'] as const) {
      const lab = credentialPolicy(profile, [LAB], true)
      assert.deepEqual(egress(lab, 'POST', `${LAB}/login`), { allowed: true }, profile)
      assert.equal(isLabCredentialOrigin(lab, LAB), true, profile)
      // A sibling lab name or port that is not allowlisted never inherits the grant.
      assert.equal(
        isLabCredentialOrigin(lab, requireCanonicalOrigin('http://app:4000')),
        false,
        profile,
      )
      assert.equal(
        isLabCredentialOrigin(lab, requireCanonicalOrigin('http://other:3000')),
        false,
        profile,
      )
    }
  })

  test('the same lab origin on a non-lab project is refused with the remediation', () => {
    assert.match(
      refusal(credentialPolicy('credential_fetch', [LAB], false), 'POST', `${LAB}/login`),
      /^must use HTTPS; .*local-lab project for a lab origin .*otherwise serve the app over HTTPS\.$/,
    )
    assert.match(
      refusal(credentialPolicy('form_login', [LAB], false), 'POST', `${LAB}/login`),
      /denied non-allowlisted HTTP origin/,
    )
    assert.equal(
      isLabCredentialOrigin(credentialPolicy('credential_fetch', [LAB], false), LAB),
      false,
    )
  })

  test('a public http origin on a lab project is refused', () => {
    assert.match(
      refusal(
        credentialPolicy('credential_fetch', [PUBLIC_HTTP], true),
        'POST',
        `${PUBLIC_HTTP}/login`,
      ),
      /^must use HTTPS; credentials are never sent over plaintext HTTP\./,
    )
    assert.match(
      refusal(credentialPolicy('form_login', [PUBLIC_HTTP], true), 'POST', `${PUBLIC_HTTP}/login`),
      /denied non-allowlisted HTTP origin/,
    )
  })

  test('loopback plaintext is unchanged with or without the lab grant', () => {
    for (const allowLocalLab of [false, true]) {
      for (const profile of ['form_login', 'credential_fetch'] as const) {
        const policy = credentialPolicy(profile, [LOOPBACK], allowLocalLab)
        assert.deepEqual(egress(policy, 'POST', `${LOOPBACK}/login`), { allowed: true }, profile)
      }
    }
  })

  test('lab-network addresses are admitted only for a lab origin; metadata never', () => {
    const lab = { exactAllowlisted: true, labOrigin: true }
    const loopbackOnly = { exactAllowlisted: true, labOrigin: false }
    const none = { exactAllowlisted: false, labOrigin: false }
    assert.equal(isCredentialAddressAdmitted('172.18.0.5', lab), true)
    assert.equal(isCredentialAddressAdmitted('172.18.0.5', loopbackOnly), false)
    assert.equal(isCredentialAddressAdmitted('127.0.0.1', loopbackOnly), true)
    assert.equal(isCredentialAddressAdmitted('127.0.0.1', none), false)
    assert.equal(isCredentialAddressAdmitted('169.254.169.254', lab), false)
    assert.equal(isCredentialAddressAdmitted('93.184.216.34', none), true)
  })
})
