// What the gateway (Kong) and Auth of the lab's Supabase stack (`lab-supabase.mjs`) run with. The gateway's settings label is a
// hash of these too: one changed byte makes a running lab count as changed.
import { composeLiteral as literal } from './lab-egress.mjs'
import { authCallback } from './lab-supabase-config.mjs'
import { templateVariables } from './lab-supabase-mail.mjs'
import { AUTH, dbUrl, ref, REST, signingEnvironment, STORAGE, VAR } from './lab-supabase-names.mjs'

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

/**
 * Two refusals of a hosted project that the Supabase CLI's gateway lacks, as Lua for Kong's `pre-function`, which runs before the
 * keys are exchanged. Read on 2026-12-29:
 *
 *   a browser   https://supabase.com/docs/guides/getting-started/api-keys: a secret key does not work in a browser, "Supabase matches
 *               on the `User-Agent` header and returns HTTP 401 Unauthorized". Supabase publishes no exact rule. Every browser's header
 *               starts with `Mozilla/`, and hosted projects are reported to refuse PowerShell's `Mozilla/5.0 (...) PowerShell/7.4.6` too,
 *               which names no browser. The message is in https://github.com/orgs/supabase/discussions/52680.
 *   the root    the same page, "Known limitations": `GET /rest/v1/`, the list of tables, "accepts only secret keys"; the service_role
 *               key keeps it (https://supabase.com/changelog/42949-breaking-change-removing-access-to-openapi-spec-via-the-anon-key).
 *               The message is what a publishable key got from a hosted project
 *               (https://erfi.dev/reference/supabase-data-surface-lockdown/), not the one the changelog announced. The rule reads the
 *               path PostgREST would get, so no other spelling of the root passes.
 */
const NO_SECRET_KEY_IN_BROWSER = `
if (kong.request.get_header('apikey') or ''):sub(1, 10) == 'sb_secret_'
  and (kong.request.get_header('user-agent') or ''):sub(1, 8) == 'Mozilla/' then
  return kong.response.exit(401, {
    message = 'Forbidden use of secret API key in browser',
    hint = 'Secret API keys can only be used in a protected environment and should never be used in a browser. ' ..
      'Delete this secret API key immediately!',
  })
end`
const ROOT_NEEDS_SECRET_KEY = `
local method, key = kong.request.get_method(), kong.request.get_header('apikey')
if (method == 'GET' or method == 'HEAD') and ngx.var.upstream_uri == '/'
  and key ~= '${ref(VAR.secretKey)}' and key ~= '${ref(VAR.serviceRoleKey)}'
  and kong.request.get_header('authorization') ~= 'Bearer ${ref(VAR.serviceRoleKey)}' then
  return kong.response.exit(401, {
    message = 'Secret API key required',
    hint = 'Only secret API keys can be used for this endpoint.',
  })
end`

/**
 * The gateway's routes and nothing else: a trimmed copy of the Supabase CLI's `kong.yml` (compose fills in the keys), with the
 * refusals of a hosted project.
 */
export function kongConfig() {
  const cors = { name: 'cors' }
  const refuse = (...access) => ({ name: 'pre-function', config: { access } })
  const noBrowser = refuse(NO_SECRET_KEY_IN_BROWSER)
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
      service('auth-v1', `${auth}/`, '/auth/v1/', [cors, noBrowser, authorize()]),
      service('rest-v1', `${rest}/`, '/rest/v1/', [cors, refuse(NO_SECRET_KEY_IN_BROWSER, ROOT_NEEDS_SECRET_KEY), authorize()]),
      service('graphql-v1', `${rest}/rpc/graphql`, '/graphql/v1', [cors, noBrowser, authorize('Content-Profile: graphql_public')]),
      // S3 clients sign their requests: `Authorization` must reach Storage as sent.
      service('storage-v1-s3', `${storage}/s3`, '/storage/v1/s3/', [cors]),
      service('storage-v1', `${storage}/`, '/storage/v1/', [cors, noBrowser, authorize()]),
    ],
  }
}

/** @param {SupabaseOn} supabase @param {string} origin the app's */
export function authEnvironment({ url, env, signing, redirectPaths, adminEmail, external, hooks, templates }, origin) {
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
    ...signingEnvironment(signing).auth,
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
