// Clerk Backend API (`@clerk/backend`) and Clerk as an OAuth/OIDC provider. Emulate 0.15.0's Clerk has no strict
// mode: it answers a made-up secret key as a real one, so the gate here is what makes Clerk safe to emulate.
// Emulate answers `application/json; charset=UTF-8`, which @clerk/backend reads as text (it parses JSON only on exactly
// `application/json`), and wraps `GET /v1/users` in a `{data,total_count}` envelope where Clerk returns a bare array.
import {
  authorizationCredential,
  credentialGate,
  noSelfProvingCredentials,
  seedTokenKeys,
  vendorJson,
} from '../credential-gate.mjs'
import { isObject, mediaType, replaceJson, successJson } from '../fix-json.mjs'

export const service = 'clerk'

/**
 * What a lab's `.kovo/lab.json` `vendors.clerk.uses` can list, and whether each feature works through this layer
 * (`docs/emulate-compat.md`, "With Kovo layer"); `other` is any call this list does not name.
 */
export const vendor = {
  label: 'Clerk',
  // API host names the app's SDK calls: with `use: 'fake'` the lab routes them to this fake over HTTPS (transparent
  // mode); with `use: 'test'` the egress gate lets them out to the real vendor.
  hosts: ['api.clerk.com'],
  runtimeOnlyHosts: [],
  seedHosts: () => [],
  // Hosts the app's sign-in widget loads scripts, styles and images from in test mode (the Frontend API itself is the
  // registered sign-in provider): Kovo's persona sign-in browser may load subresources from them, never navigate,
  // submit or keep a credential there.
  assetHosts: ['cdn.protect.clerk.com'],
  testKey: { env: 'CLERK_SECRET_KEY', prefixes: ['sk_test_'] },
  // `use: 'test'` needs no key: Kovo creates an accountless Clerk development app for the lab (`lab-clerk.mjs`).
  accountless: true,
  // Signs the events that Kovo sends itself in test mode (`lab-clerk-events.mjs`); Svix keys its signature with the base64 after it.
  webhookSecret: { prefix: 'whsec_', encoding: 'base64', signedIn: 'test' },
  fakeKeys: [],
  dataPages: 'the ones that show users or organizations, and those of users who signed in since the lab was booted',
  features: [
    { id: 'users', fake: 'works' },
    { id: 'organizations', fake: 'works' },
    { id: 'oauth', fake: 'works' },
    { id: 'session_tokens', fake: 'lacks', gap: 'minted session tokens fail verifyToken', signIn: true },
    { id: 'frontend_api', fake: 'lacks', gap: 'no Frontend API for the browser widgets', signIn: true },
    { id: 'webhooks', fake: 'lacks', gap: 'no Svix webhook delivery', signIn: false },
    { id: 'other', fake: 'lacks', gap: 'not checked against the fake', signIn: false },
  ],
  // Used features the vendor's test mode cannot exercise in the lab (`kovo lab boot` reports them untested).
  testGaps: [
    // Clerk's servers cannot reach the lab's webhook endpoint. With `webhookUrl` in the lab file, Kovo sends what it can say itself.
    {
      id: 'webhooks',
      gap: 'Clerk cannot deliver webhooks into the lab',
      withAddress: {
        id: "webhooks on deletions, sessions, invitations and changes made in Clerk's own dashboard",
        gap: 'Clerk cannot deliver webhooks into the lab, and Kovo sends the app only what it does itself for the accounts it adds: '
          + '`user.created` and `user.updated`, and when `uses` lists `organizations` also `organization.created`, '
          + '`organizationMembership.created` and `organizationMembership.updated`',
      },
    },
  ],
}

/** Statuses whose answer carries no body (a Response refuses one). */
const NULL_BODY = new Set([101, 204, 205, 304])

/** The seed entry Emulate reads: all of it. @param {Record<string, any>} seed */
export const emulateSeed = seed => seed

/**
 * @param {{ seed: Record<string, any>, tokens: unknown }} ctx the `clerk` seed entry and the seed's top-level tokens
 * @returns {import('../proxy.mjs').Fix[]}
 */
export function fixes({ tokens }) {
  return [
    credentialGate({
      id: 'clerk-credential-gate',
      probe: 'auth: made-up secret key refused',
      // Emulate's Clerk reads its secret keys from the top-level `tokens` map.
      seeded: seedTokenKeys(tokens),
      clientAuth: req => req.method === 'POST' && req.url.pathname === '/oauth/token',
      presented: req => authorizationCredential(req.headers.get('authorization'), ['bearer'], () => []),
      verify: noSelfProvingCredentials,
      // OAuth access tokens Emulate issues are what the app later sends to /oauth/userinfo.
      issuer: req =>
        req.method === 'POST' && req.url.pathname === '/oauth/token' ? fields => [fields.access_token] : null,
      // Clerk's Backend API answer to a key it does not know (exactly `application/json`: @clerk/backend parses JSON
      // only on that type).
      refusal: () =>
        vendorJson(
          401,
          {
            errors: [
              {
                message: 'Invalid authentication',
                long_message: 'Unable to authenticate the request, you need to supply an active API key',
                code: 'authentication_invalid',
              },
            ],
          },
          'application/json',
        ),
    }),
    {
      // Clerk sends exactly `application/json`; @clerk/backend compares the header byte for byte before parsing.
      id: 'clerk-json-content-type',
      probe: 'response Content-Type parsed as JSON by @clerk/backend',
      appliesTo: () => true,
      async onResponse(res) {
        const type = res.headers.get('content-type')
        if (NULL_BODY.has(res.status) || mediaType(type) !== 'application/json' || type === 'application/json')
          return { kind: 'pass' }
        const headers = new Headers(res.headers)
        headers.set('content-type', 'application/json')
        const response = new Response(await res.body(), { status: res.status, headers })
        return { kind: 'replace', response, note: 'content-type-application-json' }
      },
    },
    {
      // `GET /v1/users` answers a bare array of users in Clerk (the count is `GET /v1/users/count`); Emulate's
      // envelope makes @clerk/backend's getUserList return the envelope itself as `data`.
      id: 'clerk-users-list-array',
      probe: 'users.getUserList pagination (limit + offset + totalCount)',
      appliesTo: req => req.method === 'GET' && req.url.pathname === '/v1/users',
      async onResponse(res) {
        const body = await successJson(res)
        if (!isObject(body) || !Array.isArray(body.data)) return { kind: 'pass' }
        return replaceJson(res, body.data, 'users-envelope-to-array')
      },
    },
  ]
}
