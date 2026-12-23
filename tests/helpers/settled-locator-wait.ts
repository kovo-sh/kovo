/**
 * Playwright `locator.waitFor` for a sign-in page fake whose DOM changes synchronously (on `goto`, `fill` or
 * `click`): the page is already settled when the strategy waits, so the wait resolves when the first match is in the
 * wanted state now and rejects like a Playwright timeout otherwise. A fake that renders late polls instead (see
 * `clerkSignInBrowser` in `tests/persona-lab-sign-in-provider.test.ts`).
 */
export function settledWaitFor(count: () => Promise<number>) {
  return async ({ state, timeout }: { state: string; timeout: number }): Promise<void> => {
    const present = (await count()) > 0
    const want = state === 'attached' || state === 'visible'
    if (present !== want) throw new Error(`locator.waitFor: Timeout ${timeout}ms exceeded.`)
  }
}
