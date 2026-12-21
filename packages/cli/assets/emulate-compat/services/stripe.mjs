// Stripe API (`stripe` for Node). Stripe takes the secret key as a Bearer token, or as the Basic user name (curl -u).
import {
  authorizationCredential,
  credentialGate,
  noSelfProvingCredentials,
  seedTokenKeys,
  vendorJson,
} from '../credential-gate.mjs'

export const service = 'stripe'

/**
 * @param {{ seed: Record<string, any>, tokens: unknown }} ctx the `stripe` seed entry and the seed's top-level tokens
 * @returns {import('../proxy.mjs').Fix[]}
 */
export function fixes({ seed, tokens }) {
  const apiKeys = Array.isArray(seed.api_keys) ? seed.api_keys : []
  return [
    credentialGate({
      id: 'stripe-credential-gate',
      probe: 'auth: made-up secret key refused',
      seeded: [...apiKeys, ...seedTokenKeys(tokens)],
      clientAuth: () => false,
      presented: req => authorizationCredential(req.headers.get('authorization'), ['bearer'], ({ user }) => [user]),
      verify: noSelfProvingCredentials,
      issuer: () => null,
      // Stripe's answer to an unknown key. Stripe echoes a masked key in the message; the layer echoes none of it.
      refusal: () =>
        vendorJson(
          401,
          { error: { message: 'Invalid API Key provided.', type: 'invalid_request_error' } },
          'application/json',
          { 'www-authenticate': 'Basic realm="Stripe"' },
        ),
    }),
  ]
}
