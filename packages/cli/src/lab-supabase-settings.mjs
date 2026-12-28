// What the gateway (Kong) and Auth of the lab's Supabase stack (`lab-supabase.mjs`) run with. The gateway's settings label is a
// hash of these too: one changed byte makes a running lab count as changed.
import { composeLiteral as literal } from './lab-egress.mjs'
import { authCallback } from './lab-supabase-config.mjs'
import { templateVariables } from './lab-supabase-mail.mjs'
import { AUTH, dbUrl, ref, REST, STORAGE, VAR } from './lab-supabase-names.mjs'

/** @typedef {import('./lab-supabase-config.mjs').SupabaseOn} SupabaseOn */

/**
 * Kong's `Authorization` header, as a request-transformer template: a real bearer token passes through, the lab's
 * `sb_` keys become the JWT they stand for, and any other key goes on as a bearer token for PostgREST or Auth to refuse.
 * That last step differs from the Supabase CLI, which passes a bare key: PostgREST ignores a header with no `Bearer`, so
 * a made-up key would be answered as `anon`; a hosted project refuses it.
 */
const BEARER =
  literal("$((headers.authorization ~= nil and headers.authorization:sub(1, 10) ~= 'Bearer sb_' and headers.authorization) ") +
  `or (headers.apikey == '${ref(VAR.secretKey)}' and 'Bearer ${ref(VAR.serviceRoleKey)}') ` +
  `or (headers.apikey == '${ref(VAR.publishableKey)}' and 'Bearer ${ref(VAR.anonKey)}') ` +
  "or (headers.apikey ~= nil and 'Bearer ' .. headers.apikey) or headers.authorization)"

/** The gateway's routes and nothing else: a trimmed copy of the Supabase CLI's `kong.yml` (compose fills in the keys). */
export function kongConfig() {
  const cors = { name: 'cors' }
  const authorize = (...headers) => {
    const authorization = `Authorization: ${BEARER}`
    return { name: 'request-transformer', config: { add: { headers: [...headers, authorization] }, replace: { headers: [authorization] } } }
  }
  const service = (name, url, path, plugins) => ({ name, url, routes: [{ name, strip_path: true, paths: [path] }], plugins })
  const auth = `http://${AUTH}:9999`
  const rest = `http://${REST}:3000`
  const storage = `http://${STORAGE}:5000`
  return {
    _format_version: '1.1',
    services: [
      service('auth-v1-open', `${auth}/verify`, '/auth/v1/verify', [cors]),
      service('auth-v1-open-callback', `${auth}/callback`, '/auth/v1/callback', [cors]),
      service('auth-v1-open-authorize', `${auth}/authorize`, '/auth/v1/authorize', [cors]),
      service('auth-v1', `${auth}/`, '/auth/v1/', [cors, authorize()]),
      service('rest-v1', `${rest}/`, '/rest/v1/', [cors, authorize()]),
      service('graphql-v1', `${rest}/rpc/graphql`, '/graphql/v1', [cors, authorize('Content-Profile: graphql_public')]),
      // S3 clients sign their requests: `Authorization` must reach Storage as sent.
      service('storage-v1-s3', `${storage}/s3`, '/storage/v1/s3/', [cors]),
      service('storage-v1', `${storage}/`, '/storage/v1/', [cors, authorize()]),
    ],
  }
}

/** @param {SupabaseOn} supabase @param {string} origin the app's */
export function authEnvironment({ url, env, redirectPaths, adminEmail, external, hooks, templates }, origin) {
  const base = `${url}/auth/v1`
  const verify = `${base}/verify`
  const minted = client => ({ CLIENT_ID: ref(`${client}_CLIENT_ID`), SECRET: ref(`${client}_CLIENT_SECRET`) })
  const signInFake = {
    google: minted('KOVO_GOOGLE'),
    // The issuer Auth expects is this URL's: the tenant the sign-in fake signs for.
    azure: { ...minted('KOVO_MICROSOFT'), URL: `https://login.microsoftonline.com/${ref('KOVO_MICROSOFT_TENANT_ID')}` },
  }
  // GitHub's client is made up in the fake's committed seed, so it is no secret (and `.kovo/.env` may not repeat it).
  const providers = external.flatMap(p => {
    const { name, own } = p.kind === 'github_fake'
      ? { name: 'github', own: { CLIENT_ID: literal(p.clientId), SECRET: literal(p.clientSecret) } }
      : { name: p.name, own: signInFake[p.name] }
    const vars = { ENABLED: 'true', REDIRECT_URI: authCallback(url), ...own }
    return Object.entries(vars).map(([key, value]) => [`GOTRUE_EXTERNAL_${name.toUpperCase()}_${key}`, value])
  })
  return {
    API_EXTERNAL_URL: base,
    GOTRUE_API_HOST: '0.0.0.0',
    GOTRUE_API_PORT: '9999',
    GOTRUE_DB_DRIVER: 'postgres',
    GOTRUE_DB_DATABASE_URL: dbUrl('supabase_auth_admin', ref(VAR.dbPassword)),
    GOTRUE_SITE_URL: origin,
    GOTRUE_URI_ALLOW_LIST: literal([...redirectPaths.map(p => `${origin}${p}`), `${origin}/**`].join(',')),
    GOTRUE_JWT_SECRET: ref(VAR.jwtSecret),
    GOTRUE_JWT_ISSUER: base,
    GOTRUE_JWT_ADMIN_ROLES: 'service_role',
    GOTRUE_JWT_AUD: 'authenticated',
    GOTRUE_JWT_DEFAULT_GROUP_NAME: 'authenticated',
    GOTRUE_EXTERNAL_PHONE_ENABLED: 'false',
    // The lab's own mail catcher (`lab-ext.mjs`): no login, no TLS. A mail server the app configures is never used.
    GOTRUE_SMTP_HOST: 'mock-smtp',
    GOTRUE_SMTP_PORT: '2525',
    GOTRUE_SMTP_ADMIN_EMAIL: literal(adminEmail),
    GOTRUE_RATE_LIMIT_EMAIL_SENT: '360000',
    ...Object.fromEntries(['INVITE', 'CONFIRMATION', 'RECOVERY', 'EMAIL_CHANGE'].map(k => [`GOTRUE_MAILER_URLPATHS_${k}`, verify])),
    ...Object.fromEntries(Object.entries({ ...env.auth, ...templateVariables(templates) }).map(([k, v]) => [k, literal(v)])),
    ...Object.fromEntries(providers),
    ...Object.fromEntries(hooks.flatMap(h => [[`${h.env}_ENABLED`, 'true'], [`${h.env}_URI`, h.uri]])),
  }
}
