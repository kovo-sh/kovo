/**
 * The end of a sign-in that an identity provider accepted and the page did not finish (`layer: boundary`). A provider's
 * library may tell the app with a POST before it stores the session; `form-login-write-guard.ts` refuses that POST, as any
 * write a signed-in page could make, and the page waits for it for good. The browser is signed in at the provider all the
 * same, so the host opens the app again: there the library asks the provider, with reads, and stores the session.
 *
 * Nothing is admitted for it: no step is under way, so every write of those pages to the app is refused. And it counts
 * only by cause: the app's cookies must hold a value the provider first gave with its yes to the typed secret or after it.
 * What the browser held before (an anonymous cookie, the provider's name for this browser) is no session.
 */
import type { SignInBrowser } from './sign-in-browser.ts'

/** Resolves once `signal` aborts. */
export async function onceAborted(signal: AbortSignal): Promise<null> {
  if (signal.aborted) return null
  return await new Promise(resolve =>
    signal.addEventListener('abort', () => resolve(null), { once: true }),
  )
}

/** Open the app at `appUrl` again; whether its cookies then hold a session of the provider's. */
export async function openSignedInAtProvider(
  { page, activity, writes }: Pick<SignInBrowser, 'page' | 'activity' | 'writes'>,
  options: {
    readonly appUrl: string
    readonly timeoutMs: number
    readonly assertLive: () => void
    readonly appCookies: () => Promise<readonly { readonly value: string }[]>
  },
): Promise<boolean> {
  const { appUrl, timeoutMs, assertLive, appCookies } = options
  const open = async (): Promise<void> => {
    assertLive()
    activity.begin(null)
    await page.goto(appUrl, { waitUntil: 'domcontentloaded', timeout: timeoutMs })
    await activity.quiet(new AbortController().signal, timeoutMs)
  }
  await open()
  const held = (await appCookies()).map(({ value }) => value)
  if (!writes.cameWithProviderYes(held)) return false
  // The app answered that page before the browser had the session: only now does it answer the account.
  await open()
  return true
}
