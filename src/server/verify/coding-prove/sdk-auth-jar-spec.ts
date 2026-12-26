/**
 * Ambient `kovo.d.ts` declaration for `kovo.jar()` (`layer: verify`; single-paragraph JSDoc), rendered by
 * `kovo-sdk-dts.ts`. Kept apart from its runtime (`prove-auth-jar-transition.ts`), so rendering the SDK text never loads
 * the prove host's dispatch stack.
 */
export const KOVO_AUTH_JAR_DECLARATIONS = [
  '/** Isolated host-custodied anonymous cookie jar for login / step-up transitions (no manual cookies or auth headers; user.secret(slot) placeholders resolve in headers / body on the wire only). */',
  'interface KovoAuthJar {',
  '  readonly id: string',
  "  fetch(url: string | URL, init?: Omit<KovoFetchInit, 'cookies' | 'redirect'> & { redirect?: 'manual' | 'error' }): Promise<KovoResponse>",
  '}',
  '',
].join('\n')
