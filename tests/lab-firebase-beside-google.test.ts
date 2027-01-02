/**
 * A lab with both Firebase's sign-in service and Kovo's stand-in for Google's own sign-in, which share three of Google's hosts: the
 * real Firebase service in front of the real stand-in (`kovo-ext`), on loopback. An ordinary sign-in with Google works through it,
 * and everything a boot asks the stand-in to refuse is still refused.
 */
import assert from 'node:assert/strict'
import { test } from 'node:test'
import type { LabVendorRoutes } from '../src/domain.ts'
import { hasLabIdp, labIdpRequest } from '../src/server/boundary/auth/lab-idp-sign-in.ts'
import { asksLabFirebase } from '../src/server/boundary/egress/lab-firebase-service.ts'
import { LAB_IDP_SIGN_IN_PATH } from '../src/server/core/auth/lab-idp-challenge.ts'
import { labIdpCli, signInAt, startIdpLab, type IdpLab } from './helpers/lab-idp-lab.ts'

const { startRig }: any = await import('./helpers/lab-firebase-rig.mjs' as string)
const { SHARED_HOSTS }: any = await import(
  '../packages/cli/assets/lab-firebase/hosts.mjs' as string
)
const { FIREBASE }: any = await import('../packages/cli/src/lab-firebase.mjs' as string)
const { withServiceRoutes }: any = await import(
  '../packages/cli/src/lab-sign-in-services.mjs' as string
)
const ADA = { email: 'ada@app-a.test', password: 'lab-ada-1' }
const APP = 'http://web:3000'

test("the lab's stand-in for Google works and refuses as before behind the Firebase service", async t => {
  const signIn = { google: { redirectUris: ['/callback'] }, accounts: [ADA] }
  const google = await startIdpLab(t, signIn, [APP])
  const firebase = await startRig(t, {
    googleStandIn: { host: '127.0.0.1', port: google.ports[0] },
  })

  const { client } = google.config.providers[0] ?? assert.fail('no provider')
  const redirectUri = client.redirectUris[0] ?? assert.fail('no redirect address')
  const asked = { client_id: client.clientId, redirect_uri: redirectUri, state: 's' }
  const query = new URLSearchParams({ ...asked, response_type: 'code', scope: 'openid email' })
  /** Google's sign-in window, asked the way a lab with both leads there. */
  const window = {
    ask: async (href: string, init: { method?: string } = {}) => {
      const { host, pathname, search } = new URL(href)
      const more = { method: 'GET', ...init }
      const { status, headers, text } = await firebase.ask(host, pathname + search, more)
      return { status, location: headers.location ?? null, body: text }
    },
  } as unknown as IdpLab
  const back = await signInAt(window, `https://accounts.google.com/o/oauth2/v2/auth?${query}`, ADA)
  const form = {
    grant_type: 'authorization_code',
    code: new URL(back.location ?? '').searchParams.get('code') ?? '',
    redirect_uri: redirectUri,
    client_id: client.clientId,
    client_secret: client.clientSecret,
  }
  const headers = { 'content-type': 'application/x-www-form-urlencoded' }
  const body = new URLSearchParams(form).toString()
  const tokens = await firebase.ask('oauth2.googleapis.com', '/token', { headers, body })
  assert.equal(tokens.status, 200, tokens.text)
  const me = await firebase.ask('www.googleapis.com', '/oauth2/v3/userinfo', {
    method: 'GET',
    headers: { authorization: `Bearer ${tokens.body.access_token}` },
  })
  assert.deepEqual([me.status, me.body.email], [200, ADA.email])

  const checks = labIdpCli
    .idpChecks(google.config.providers[0])
    .filter(({ host }: { host: string }) => SHARED_HOSTS.includes(host))
  assert.ok(checks.length > 10)
  for (const { host, path, name, method, headers, body } of checks) {
    const { status } = await firebase.ask(host, path, { method, headers, body: body ?? '' })
    assert.ok([400, 401, 403].includes(status), `${name}: ${host}${path} ${status}`)
  }
  assert.equal((await firebase.accessToken()).status, 200, 'the service account beside it')
})

test("Google's sign-in window stays that of the stand-in to Kovo's browsers, and without one belongs to nobody", () => {
  const google = { kind: 'on', providers: [{ kind: 'google' }], accounts: [] }
  const firebase = {
    ...{ kind: 'on', authDomain: 'app-a.firebaseapp.com' },
    firestore: { kind: 'off' },
  }
  const routesWith = (signIn: object): LabVendorRoutes => ({
    kind: 'gate',
    proxy: { host: '10.0.0.2', port: 3128 },
    caPem: null,
    hosts: withServiceRoutes([{ entry: FIREBASE, on: firebase }], labIdpCli.signInRoutes(signIn)),
  })
  const page = new URL(`https://accounts.google.com${LAB_IDP_SIGN_IN_PATH}?request=r`)
  const isFirebases = (routes: LabVendorRoutes) =>
    asksLabFirebase({ routes, host: 'accounts.google.com' }, page)
  const both = routesWith(google)
  assert.equal(isFirebases(both), false)
  assert.ok(hasLabIdp(both))
  assert.equal(labIdpRequest(both, page.href), 'r')
  // Every browser is refused there (`firebaseCallOf` knows no call of that host).
  assert.equal(isFirebases(routesWith({ kind: 'off' })), true)
})
