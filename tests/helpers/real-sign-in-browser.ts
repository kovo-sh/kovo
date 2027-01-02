/** Sign-ins in the real Chromium of the production launcher: whether it starts here, and the session a loopback app gives. */
import assert from 'node:assert/strict'
import { chromium } from 'playwright-core'
import type { AuthBrowserDriver } from '../../src/server/boundary/auth/auth-browser-driver.ts'
import { launchDefaultChromium } from '../../src/server/boundary/auth/persona-auth.ts'
import type { MintedPersonaSession } from '../../src/server/boundary/custody/vault.ts'

const SESSION = 'sid=real_browser_session_0123456789abcdef'
export const SESSION_COOKIE = { 'set-cookie': `${SESSION}; Path=/` }

/** Why Playwright's Chromium cannot start with the production sign-in launch options here; null when it can. */
export async function chromiumGap(): Promise<string | null> {
  return await launchDefaultChromium(undefined, {
    launch: async options => (await chromium.launch(options)) as unknown as AuthBrowserDriver,
  }).then(
    async browser => {
      await browser.close()
      return null
    },
    (error: unknown) => `no Playwright Chromium on this node: ${String(error)}`,
  )
}

/** The sign-in ended with the session of {@link SESSION_COOKIE}. */
export function signedInAs(ended: MintedPersonaSession | Error): void {
  if (ended instanceof Error) throw ended
  assert.equal(ended.value, SESSION)
}
