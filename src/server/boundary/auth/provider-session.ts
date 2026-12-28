/**
 * The end of a sign-in that an identity provider answered and the page did not finish (`layer: boundary`). A provider's
 * library may tell the app with a POST before it stores the session; `form-login-write-guard.ts` refuses that POST, as any
 * write a signed-in page could make, and the page waits for it for good. When the provider signed the browser in all the
 * same, opening the app again shows it: there the library asks the provider, with reads, and stores the session.
 *
 * Nothing is admitted for it: no step is under way, so every write of those pages to the app is refused. And it counts
 * only by cause: the app's cookies must hold a value the provider first gave with its yes to the typed secret or after it.
 * What the browser held before (an anonymous cookie, the provider's name for this browser) is no session.
 *
 * Without such a value nothing shows that the provider said yes: one may refuse a password, or ask for a code, with status
 * 200. The failure then says what Kovo saw and claims neither.
 */
import { PersonaAuthError } from './persona-auth-types.ts'
import type { SignInBrowser } from './sign-in-browser.ts'
import { OTP_INPUT } from './sign-in-fields.ts'

/** Resolves once `signal` aborts. */
export async function onceAborted(signal: AbortSignal): Promise<null> {
  if (signal.aborted) return null
  return await new Promise(resolve =>
    signal.addEventListener('abort', () => resolve(null), { once: true }),
  )
}

/**
 * Open the app at `appUrl` again, from a page that still asks for a code or shows its sign-in form. True once the app's
 * cookies hold a session of the provider's; it throws what Kovo saw when they do not.
 */
export async function openSignedInAtProvider(
  { page, activity, writes }: Pick<SignInBrowser, 'page' | 'activity' | 'writes'>,
  options: {
    readonly appUrl: string
    readonly timeoutMs: number
    readonly assertLive: () => void
    readonly appCookies: () => Promise<readonly { readonly value: string }[]>
  },
): Promise<true> {
  const { appUrl, timeoutMs, assertLive, appCookies } = options
  const open = async (): Promise<void> => {
    assertLive()
    activity.begin(null)
    await page.goto(appUrl, { waitUntil: 'domcontentloaded', timeout: timeoutMs })
    await activity.quiet(new AbortController().signal, timeoutMs)
  }
  const asksForCode = (await page.locator(OTP_INPUT).first().count()) > 0
  await open()
  const held = (await appCookies()).map(({ value }) => value)
  if (!writes.cameWithProviderYes(held))
    throw new PersonaAuthError(
      'AUTH_FAILED',
      'Kovo cannot tell whether the identity provider accepted what Kovo typed: it answered without an HTTP error, the page ' +
        `still ${asksForCode ? 'asked for a one-time code' : 'showed its sign-in form'}, and the browser held no session ` +
        `from it when Kovo opened ${appUrl} again.`,
    )
  // The app answered that page before the browser had the session: only now does it answer the account.
  await open()
  return true
}
