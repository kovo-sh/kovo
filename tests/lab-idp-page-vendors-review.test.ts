/**
 * A review of who may show Kovo's sign-in page (`/kovo/sign-in`), by somebody who did not write it: the parts that need no
 * browser. Which route and which address count, and what one proof is worth at the lab's own sign-in service, asked over
 * loopback. A test marked `expectFailure` shows a point that does not hold today, and names what it has to fail with. In a
 * browser: `tests/ui/lab-idp-page-vendors-review-browser.test.ts`.
 *
 * Defensive QA verification only: loopback-only benign sign-in lab.
 */
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import { resolve } from 'node:path'
import { describe, test, type TestContext } from 'node:test'
import { pathToFileURL } from 'node:url'
import { registerLabVendorRoutesSchema, type LabVendorRoutes } from '../src/domain.ts'
import { LAB_OIDC_ISSUER } from '../src/domain/lab-vendor-routes.ts'
import {
  hasLabIdp,
  labIdpRequest,
  signInProviderNames,
  signInProviderOrigin,
} from '../src/server/boundary/auth/lab-idp-sign-in.ts'
import { labIdpProof } from '../src/server/core/auth/lab-idp-challenge.ts'
import { postForm, startIdpLab, type IdpLab } from './helpers/lab-idp-lab.ts'
import { PAGE } from './lab-idp-page-vendors-review-lab.ts'

const labRoutes: any = await import(
  pathToFileURL(resolve(import.meta.dirname, '../packages/cli/src/lab-vendor-routes.mjs')).href
)
const HOST = 'auth.example.test'
const AT = `https://${HOST}${PAGE}?request=r-1`
const LISTED = ['mock-idp', 'workos']
type Host = Readonly<{ host: string; vendor: string; label: string }>
const routed = (hosts: readonly Host[]): LabVendorRoutes => ({
  ...{ kind: 'gate', proxy: { host: '127.0.0.1', port: 1 }, caPem: null },
  hosts,
})
/** `vendor` may be what no schema lets through: a route read back from storage is not checked again. */
const given = (vendor: unknown): Host => ({ host: HOST, vendor: vendor as string, label: 'x' })
/** Everything the sign-in asks about a page of the lab: all of it says no. */
const isUnknown = (routes: LabVendorRoutes): boolean => {
  const signIn = {
    ...{ idpOrigins: [], assetOrigins: [], listedOrigins: [], publicHeaders: [] },
    ...{ vendorRoutes: routes, emailCode: { kind: 'none' } as const },
  }
  return (
    !hasLabIdp(routes) &&
    labIdpRequest(routes, AT) === null &&
    signInProviderNames(signIn).length === 0 &&
    signInProviderOrigin(signIn, AT) === null
  )
}

describe('which route and which address are those of the sign-in page', () => {
  test('a vendor name of another letter case, with a space or of another type is unknown', () => {
    for (const vendor of LISTED) {
      assert.equal(isUnknown(routed([given(vendor)])), false, `${vendor} itself`)
      const [first = '', rest = ''] = [vendor[0], vendor.slice(1)]
      for (const other of [
        ...[vendor.toUpperCase(), first.toUpperCase() + rest, ` ${vendor}`, `${vendor} `],
        ...[`${vendor}\n`, `${vendor}\u0000`, `${vendor}\u200b`, vendor.replace('o', '\u043e')],
        ...[[vendor], new String(vendor), { vendor }, { toString: () => vendor }],
        ...[null, undefined, true, 0, 1],
      ])
        assert.ok(isUnknown(routed([given(other)])), `${vendor}: ${JSON.stringify(other)}`)
    }
  })

  test(
    'a vendor name with a space around it is unknown once a boot registered it',
    {
      expectFailure: {
        label: 'registerLabVendorRoutesSchema trims the name, so the lab stores the listed one',
        match: /counts as listed: " mock-idp","workos\\n"/,
      },
    },
    () => {
      const counted = [' mock-idp', 'workos\n'].filter(vendor => {
        const { routes } = registerLabVendorRoutesSchema.parse({
          ...{ requestId: randomUUID(), projectId: randomUUID() },
          routes: {
            ...{ kind: 'gate', proxy: { host: '127.0.0.1', port: 1 }, hosts: [given(vendor)] },
            caPem: '-----BEGIN CERTIFICATE-----',
          },
        })
        return !isUnknown(routes)
      })
      const names = counted.map(name => JSON.stringify(name)).join()
      assert.ok(counted.length === 0, `counts as listed: ${names}`)
    },
  )

  test('an address that only looks like the page is not the page', () => {
    for (const vendor of LISTED) {
      const routes = routed([given(vendor)])
      assert.equal(labIdpRequest(routes, AT), 'r-1')
      for (const url of [
        ...['/kovo/sign%2Din', '/kovo%2Fsign-in', '/kovo//sign-in', '//kovo/sign-in'],
        ...['/kovo/sign-in;x', '/kovo/sign-in%00', '/kovo/sign-in%20', '/x/kovo/sign-in'],
      ].map(path => `https://${HOST}${path}?request=r-1`))
        assert.equal(labIdpRequest(routes, url), null, url)
      for (const url of [
        ...[`blob:${AT}`, `view-source:${AT}`, `data:text/html,${AT}`, 'about:blank', ''],
        ...[`https://app-a.test/?next=${AT}`, `https://app-a.test${PAGE}?request=r-1#${AT}`],
        ...[`https://${HOST}.app-a.test${PAGE}?request=r-1`, `https://${HOST}${PAGE}#request=r-1`],
      ])
        assert.equal(labIdpRequest(routes, url), null, url)
    }
  })

  test('of two vendors for one host the first counts, and a boot sends only one', () => {
    const [stripe, workos] = [given('stripe'), given('workos')]
    assert.equal(labIdpRequest(routed([stripe, workos]), AT), null)
    assert.equal(labIdpRequest(routed([workos, stripe]), AT), 'r-1')
    const transparent = { kind: 'on', routes: [workos, stripe], caPem: 'x' }
    const { routes } = labRoutes.vendorRoutesRequest(randomUUID(), transparent, '127.0.0.1', [])
    assert.deepEqual(routes.hosts, [stripe])
  })
})

const APP = 'http://app-a-web:3000'
const ADA = { email: 'ada@app-a.test', password: 'lab-ada-1' }
const BOB = { email: 'bob@app-b.test', password: 'lab-bob-1' }
const GOOGLE = 'https://accounts.google.com'
const MICROSOFT = 'https://login.microsoftonline.com'
const AUTHORIZE = {
  google: `${GOOGLE}/o/oauth2/v2/auth`,
  microsoft: `${MICROSOFT}/common/oauth2/v2.0/authorize`,
  oidc: `${LAB_OIDC_ISSUER}/authorize`,
} as const
type Kind = keyof typeof AUTHORIZE
const KINDS: readonly Kind[] = ['google', 'microsoft', 'oidc']

const startLab = (t: TestContext): Promise<IdpLab> =>
  startIdpLab(
    t,
    {
      ...Object.fromEntries(KINDS.map(kind => [kind, { redirectUris: [`/back/${kind}`] }])),
      accounts: [ADA, BOB],
    },
    [APP],
  )
/** The app starts a sign-in through `kind`: the address of the sign-in page it leads to, and the request in it. */
async function started(lab: IdpLab, kind: Kind, state: string) {
  const { client } = lab.config.providers.find(p => p.kind === kind) ?? assert.fail(kind)
  const query = new URLSearchParams({
    ...{ client_id: client.clientId, redirect_uri: `${APP}/back/${kind}`, state },
    ...{ response_type: 'code', scope: 'openid email' },
  })
  const { location } = await lab.ask(`${AUTHORIZE[kind]}?${query}`)
  const page = new URL(location ?? assert.fail(kind), AUTHORIZE[kind])
  return { page: page.href, request: page.searchParams.get('request') ?? assert.fail(page.href) }
}
/** What the page answers to a proof: `code` with where it sends the browser, or the status of its refusal. */
async function answered(lab: IdpLab, page: string, account: string, proof: string) {
  const { status, location } = await postForm(lab, page, { account, proof })
  const back = location === null ? null : new URL(location)
  return back?.searchParams.has('code') ? `code at ${back.origin}${back.pathname}` : status
}

describe("what one proof is worth at the lab's own sign-in service", () => {
  test('nothing for another request, another account, another provider or another lab', async t => {
    const [lab, other] = [await startLab(t), await startLab(t)]
    for (const kind of KINDS) {
      const { page, request } = await started(lab, kind, 'st-1')
      const proof = labIdpProof(ADA.password, request, ADA.email)
      const second = await started(lab, kind, 'st-2')
      assert.equal(await answered(lab, second.page, ADA.email, proof), 403, `${kind}: request`)
      assert.equal(await answered(lab, page, BOB.email, proof), 403, `${kind}: account`)
      const bobs = labIdpProof(BOB.password, request, ADA.email)
      assert.equal(await answered(lab, page, ADA.email, bobs), 403, `${kind}: password`)
      for (const elsewhere of KINDS.filter(k => k !== kind)) {
        const its = await started(lab, elsewhere, 'st-1')
        assert.equal(await answered(lab, its.page, ADA.email, proof), 403, `${kind}: ${elsewhere}`)
      }
      // The other lab has the same accounts and the same app: it knows neither the request nor the proof.
      assert.equal(await answered(other, page, ADA.email, proof), 400, `${kind}: the other lab`)
      const its = await started(other, kind, 'st-1')
      assert.equal(await answered(other, its.page, ADA.email, proof), 403, `${kind}: its request`)
      // On another host of the service it is still a sign-in through the provider of the request.
      const host = kind === 'google' ? MICROSOFT : GOOGLE
      const moved = `${host}${PAGE}?${new URLSearchParams({ request })}`
      const back = `code at ${APP}/back/${kind}`
      assert.equal(await answered(lab, moved, ADA.email, proof), back, `${kind}: on ${host}`)
      assert.equal(await answered(lab, page, ADA.email, proof), back, `${kind}: its own`)
    }
  })

  test(
    'nothing once it was used, or a year later',
    {
      expectFailure: {
        label: 'a sealed request has no time and is not marked as used (LabIdp #seal, #signIn)',
        match: /used again: code at .*; a year later: code at /,
      },
    },
    async t => {
      const lab = await startLab(t)
      const { page, request } = await started(lab, 'google', 'st-1')
      const proof = labIdpProof(ADA.password, request, ADA.email)
      const first = await answered(lab, page, ADA.email, proof)
      assert.equal(first, `code at ${APP}/back/google`, 'the first use')
      const again = await answered(lab, page, ADA.email, proof)
      lab.advance(365 * 24 * 3_600_000)
      const late = await answered(lab, page, ADA.email, proof)
      const isRefused = [again, late].every(answer => typeof answer === 'number')
      assert.ok(isRefused, `used again: ${again}; a year later: ${late}`)
    },
  )

  test(
    'nothing for a second sign-in the app starts with the same words',
    {
      expectFailure: {
        label: 'the sealed request holds nothing of its own, so two equal starts are one request',
        match: /the second sign-in took the proof of the first/,
      },
    },
    async t => {
      const lab = await startLab(t)
      const [one, two] = [await started(lab, 'oidc', 'same'), await started(lab, 'oidc', 'same')]
      const proof = labIdpProof(ADA.password, one.request, ADA.email)
      const answer = await answered(lab, two.page, ADA.email, proof)
      assert.equal(answer, 403, 'the second sign-in took the proof of the first')
    },
  )
})
