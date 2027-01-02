/**
 * Ambient `kovo.d.ts` declarations for `kovo.jar()` and the `csrf` binding of `user.fetch` / `jar.fetch` (`layer: verify`; single-paragraph JSDoc), rendered by
 * `kovo-sdk-dts.ts`. Kept apart from their runtimes (`prove-auth-jar-transition.ts`, `prove-csrf-binding.ts`), so rendering the SDK text never loads
 * the prove host's dispatch stack.
 */
export const KOVO_AUTH_JAR_DECLARATIONS = [
  "/** Isolated host-custodied anonymous session for login / step-up transitions: cookies, plus the JSON token at the `bearer` pointer, ride later fetches (no manual cookies or auth headers; user.secret(slot) and disposable placeholders resolve in headers / body on the wire only). Its session is no configured user's: replay a logged-out session as `kovo.user(id)`. */",
  '/** `kovo.jar()` options. */',
  'interface KovoAuthJarOptions {',
  "  /** JSON Pointer to the response leaf that holds the token (`'/access_token'`). */",
  '  readonly bearer: string',
  '  /** The response that minted the token: a whole 2xx of this round to a state-changing request of any user. Absent: a login this jar sends. */',
  '  readonly from?: KovoResponse',
  "  /** The request header the token rides in (`'x-api-key'`). Absent: `Authorization`. */",
  '  readonly header?: string',
  "  /** The auth-scheme before the token (`'Token'`); `null` sends the token alone, in a `header` of its own. Absent: `Bearer`. */",
  '  readonly scheme?: string | null',
  '}',
  'interface KovoAuthJar {',
  '  readonly id: string',
  "  fetch(url: string | URL, init?: Omit<KovoFetchInit, 'cookies' | 'redirect'> & { redirect?: 'manual' | 'error' }): Promise<KovoResponse>",
  '}',
  '/** The `kovo.jar({ bearer, from, header, scheme })` overload of `kovo.jar`: a jar that acts as a token this round already minted, or sends its token in another header. */',
  'interface KovoMintedTokenJar {',
  '  readonly jar: (opts: KovoAuthJarOptions) => KovoAuthJar',
  '}',
  '',
].join('\n')

/** The declared `csrf` binding of `KovoFetchInit` (`prove-csrf-binding.ts` parses and applies it). */
export const KOVO_CSRF_BINDING_DECLARATIONS = `/**
 * Where one request gets its anti-forgery token (\`from\`) and where it carries it (\`to\`), both named by you: the host
 * never tries another name. \`fromPath\` / \`primePath\` is a path on the request's origin, fetched first with GET as the
 * same user (a recorded request). When that GET is refused or redirected (\`session_expired\`), or the named token is
 * missing (\`token_absent\`), the call throws and the request is not sent. The probe of a csrf_bypass proof never gets a
 * token. Not for \`kovo.sync\`. Share one as \`const csrf = { ... } satisfies CsrfBinding\`. Example:
 * \`csrf: { from: { kind: 'form_field', name: 'authenticity_token', fromPath: '/form' }, to: { kind: 'body_field', name: 'authenticity_token' } }\`
 */
interface CsrfBinding {
  from:
    /** The value exactly as this round's responses set it; \`primePath\` names a GET that sets it. */
    | { kind: 'cookie'; name: string; primePath?: string }
    /** A response header of \`fromPath\`. */
    | { kind: 'header'; name: string; fromPath: string }
    /** The JSON string at a JSON Pointer (\`'/csrf/token'\`) or dotted path. */
    | { kind: 'json'; pointer: string; fromPath: string }
    /** \`<input name>\` (its \`value\`) or \`<meta name>\` (its \`content\`). */
    | { kind: 'form_field'; name: string; fromPath: string }
  /** \`body_field\`: a member of a JSON object, or a field of a url-encoded or multipart body. */
  to: { kind: 'header' | 'body_field' | 'query'; name: string }
}
`
