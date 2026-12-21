// Clerk Backend API (`@clerk/backend`) and Clerk as an OAuth/OIDC provider. Emulate 0.15.0's Clerk has no strict
// mode: it answers a made-up secret key as a real one, so the gate here is what makes Clerk safe to emulate.
import {
  authorizationCredential,
  credentialGate,
  noSelfProvingCredentials,
  seedTokenKeys,
  vendorJson,
} from '../credential-gate.mjs'

export const service = 'clerk'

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
  ]
}
