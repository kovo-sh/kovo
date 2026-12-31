// Better Auth with the settings Neon runs it with. Each has its source: `D` is a page of Neon's documents (neon.com/docs/auth/...),
// `L` a file of Neon's library (`neondatabase/neon-pkgs` 328a418, `packages/auth/src/`). Where the two say nothing, Better Auth's own
// default stays.
//
// The packages are those of `../lab-neon-install/package-lock.json`, in a `node_modules` above this folder: `better-auth`, `pg`,
// `kysely` (which Better Auth brings anyway; its schema setting needs a dialect from it) and `ws` (for Neon's database driver).
// How to move them to another version: change the exact version in that `package.json`, take one that has been out for at least
// 14 days, make the lockfile anew in a container (`npm install --package-lock-only --ignore-scripts --before=<14 days ago>`), then
// run `KOVO_REQUIRE_DOCKER_TESTS=1 node --test tests/lab-neon-auth.test.mjs`, which asks this server what a lab depends on.
import { betterAuth } from 'better-auth'
import { createAuthMiddleware, isAPIError } from 'better-auth/api'
import { admin, emailOTP, jwt, organization } from 'better-auth/plugins'
import { getOrgAdapter } from 'better-auth/plugins/organization'
import { PostgresDialect } from 'kysely'

/** D guides/manage-auth-api: `base_url` is `https://<host>/neondb/auth`. */
export const BASE_PATH = '/neondb/auth'

/** D guides/webhooks, "Populating signup_metadata from the client": a sign-up takes these, "any extra fields are ignored". */
const SIGN_UP_FIELDS = ['email', 'password', 'name', 'image', 'callbackURL', 'rememberMe']

/** Calls Better Auth has and this server refuses with 404. */
const NOT_SERVED = [
  // D reference/nextjs-server, "Account deletion": "the managed service returns HTTP 404".
  ...['/delete-user', '/delete-user/callback'],
  // D guides/user-management: "Email address changes are not currently supported."
  ...['/change-email', '/email-otp/request-email-change', '/email-otp/change-email'],
  // Neon has it, Kovo's copy does not yet: sign-in with Google and others.
  ...['/sign-in/social', '/link-social'],
  // D guides/email-verification: links that confirm an address need "a custom email provider", codes do not. The lab mails codes.
  '/verify-email',
  // Neither the documents nor the library (L `server/endpoints.ts`) say that Neon answers these.
  ...['/ok', '/error', '/update-session', '/verify-password', '/unlink-account'],
]
/** The same for those with a name in their path, which Better Auth's own setting cannot tell. */
const NOT_SERVED_BELOW = ['/callback/']

/** Where an app has the library's route: D quick-start/nextjs-api-only; L `server/middleware/route-protection.ts` has the same. */
const APP_BASE_PATH = '/api/auth'

/** @param {number} status @param {{ code: string, message: string }} error */
const refusal = (status, error) => ({ response: Response.json(error, { status }) })

/** What Neon does on top of Better Auth. */
const neonRules = {
  id: 'kovo-lab-neon',
  /** @param {Request} request @param {import('better-auth').AuthContext} context */
  async onRequest(request, context) {
    const path = new URL(request.url).pathname.slice(BASE_PATH.length)
    if (NOT_SERVED_BELOW.some(start => path.startsWith(start))) return { response: new Response('Not Found', { status: 404 }) }
    // D troubleshooting, "Origin errors". There a sign-in without cookies needs no `Origin`; here every one does.
    const isSignUp = path.startsWith('/sign-up/')
    if (!isSignUp && !path.startsWith('/sign-in/') && path !== '/sign-out') return
    const origin = request.headers.get('origin')
    if (origin === null && isSignUp) return refusal(400, { code: 'MISSING_ORIGIN', message: 'Missing Origin' })
    if (origin === null || origin === 'null')
      return refusal(403, { code: 'MISSING_OR_NULL_ORIGIN', message: 'Missing or null Origin' })
    if (!context.isTrustedOrigin(origin)) return refusal(403, { code: 'INVALID_ORIGIN', message: 'Invalid origin' })
  },
  hooks: {
    before: [
      {
        matcher: (/** @type {{ path?: string }} */ { path }) => path === '/sign-up/email',
        handler: createAuthMiddleware(async ({ body }) => {
          for (const name of Object.keys(body ?? {})) if (!SIGN_UP_FIELDS.includes(name)) delete body[name]
        }),
      },
    ],
  },
}

/**
 * @param {{ settings: import('./settings.mjs').AuthSettings, secret: string, pool: import('pg').Pool,
 *   mail: ReturnType<typeof import('./mail.mjs').createMail>, onFailure: (error: unknown) => void }} lab
 *   `onFailure`: gets what is a fault of this server, not of a request
 */
export function createLabAuth({ settings, secret, pool, mail, onFailure }) {
  /**
   * Better Auth's link, through the app's own route: L `CHANGELOG.md` 0.10.0, "password reset links under `/api/auth`". It leads to the
   * address of the app that asks, but never to one that a request made up.
   * @param {string} url @param {Request | undefined} request
   */
  function throughApp(url, request) {
    const asking = request?.headers.get('origin')
    const app = settings.appOrigins.find(origin => origin === asking) ?? settings.appOrigins[0]
    if (app === undefined) throw new Error('the settings have no address of the app')
    return `${app}${APP_BASE_PATH}${url.slice(`${settings.origin}${BASE_PATH}`.length)}`
  }

  /** D guides/plugins/jwt, "Example decoded JWT payload" and "Organization claim". @param {{ user: any, session: any }} signedIn */
  async function claimsOf({ user: { image: _, ...user }, session }) {
    const claims = { ...user, role: 'authenticated' }
    const organizationId = session.activeOrganizationId
    if (!organizationId) return claims
    const inOrganizations = getOrgAdapter(await auth.$context)
    const active = await inOrganizations.findOrganizationById(organizationId)
    const member = await inOrganizations.findMemberByOrgId({ userId: user.id, organizationId })
    return active && member ? { ...claims, o: { id: active.id, slug: active.slug, role: member.role } } : claims
  }

  const auth = betterAuth({
    // Also `iss` and `aud` of a token: by default Better Auth takes the address without its path, as D guides/plugins/jwt has it.
    baseURL: settings.origin,
    basePath: BASE_PATH,
    secret,
    // D authentication-flow: "All authentication data ... lives in your database's `neon_auth` schema".
    database: { dialect: new PostgresDialect({ pool }), type: 'postgres', schemaName: 'neon_auth', transaction: true },
    emailAndPassword: {
      enabled: true,
      // D guides/email-verification, "Required vs optional verification": without it "users can sign in immediately".
      requireEmailVerification: settings.confirmAddress,
      // D guides/password-reset: a link, good for 1 hour, and the sessions stay. Both are Better Auth's own.
      sendResetPassword: ({ user, url }, request) => mail.sendPasswordLink({ email: user.email, link: throughApp(url, request) }),
    },
    emailVerification: {
      // Neon's API has it as `send_verification_email_on_sign_in`. Better Auth asks it only where a confirmed address is needed.
      sendOnSignIn: true,
      // D guides/email-verification, "Handle code verification": "auto-sign-in is enabled (default behavior)".
      autoSignInAfterVerification: true,
    },
    trustedOrigins: [
      ...settings.appOrigins,
      // D guides/configure-domains: "Any `localhost` port".
      ...['http', 'https'].flatMap(scheme => [`${scheme}://localhost`, `${scheme}://localhost:*`]),
      ...settings.trustedOrigins,
    ],
    advanced: {
      // The numbers in D authentication-flow; the type of the column follows from it.
      database: { generateId: 'uuid' },
      // L `server/constants.ts`: `__Secure-neon-auth.session_token`.
      cookiePrefix: 'neon-auth',
      useSecureCookies: true,
      // D authentication-flow: "HTTPS only, HttpOnly, SameSite=None".
      defaultCookieAttributes: { secure: true, httpOnly: true, sameSite: 'none' },
      // Better Auth's default, said here because it turns both off where NODE_ENV is `test`.
      disableOriginCheck: false,
      disableCSRFCheck: false,
    },
    // Neon names no numbers for its limits, and Better Auth's depend on NODE_ENV: none.
    rateLimit: { enabled: false },
    disabledPaths: NOT_SERVED,
    plugins: [
      neonRules,
      admin(), // D guides/plugins/admin
      // D guides/plugins/organization: no teams; the numbers under "Configure the organization plugin".
      organization({ organizationLimit: 10, membershipLimit: 100, creatorRole: 'owner' }),
      jwt({
        // L `server/endpoints.ts`, D guides/plugins/jwt.
        jwks: { jwksPath: '/.well-known/jwks.json', keyPairConfig: { alg: 'EdDSA', crv: 'Ed25519' } },
        jwt: { expirationTime: '15m', definePayload: claimsOf },
      }),
      // D guides/email-verification: 5 minutes; guides/customize-emails: 6 digits. Both are Better Auth's own, as are the three tries.
      // D guides/email-verification: whatever asks for a mail that confirms an address gets the kind that is set, here a code.
      emailOTP({ sendVerificationOTP: mail.sendCode, overrideDefaultEmailVerification: true }),
    ],
    telemetry: { enabled: false },
    // Its lines can hold addresses of links, with what stands in them.
    logger: { disabled: true },
    onAPIError: {
      onError: error => {
        if (!isAPIError(error)) onFailure(error)
      },
    },
  })
  return auth
}
