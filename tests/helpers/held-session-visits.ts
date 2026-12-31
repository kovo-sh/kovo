/**
 * Runs in the container of Kovo's server (`ui/lab-neon-real-browser.test.ts`): it opens the app in the server's own Chromium, behind the
 * server's own proxy, once with each browser session that the server holds, and prints what the pages say.
 *
 *   node held-session-visits.ts <origin of the app> [<whose session ends with a press on "Sign out">]
 */
import { globSync } from 'node:fs'
import type { Browser, BrowserContext } from 'playwright-core'
import {
  buildPlaywrightChromiumLaunchOptions,
  launchPlaywrightChromium,
  newHardenedBrowserContext,
} from '../../src/server/boundary/browser/launch.ts'
import { playwrightStorageStateOf } from '../../src/server/boundary/custody/session-snapshot-codec.ts'
import { readSessionFile } from '../../src/server/boundary/custody/vault-credential-files.ts'
import { createLoopbackProxy } from '../../src/server/boundary/egress/gateway.ts'
import { exactOriginProxyPolicy } from '../../src/server/boundary/egress/wire-target.ts'

export interface Visit {
  readonly notes: string
  readonly admin: string
  /** What `/notes` says after the sign-out; null for a session that goes on. */
  readonly signedOut: string | null
}

const [origin = '', leaves] = process.argv.slice(2)
const proxy = await createLoopbackProxy(
  exactOriginProxyPolicy(new URL(origin), async () => undefined),
)
const browser = await launchPlaywrightChromium<Browser>(buildPlaywrightChromiumLaunchOptions())
const visits: Visit[] = []
try {
  for (const file of globSync('/data/**/*.v3.session')) {
    const held = readSessionFile(file)
    if (held?.kind !== 'v3' || held.file.session === null) throw new Error('no session')
    const context = await newHardenedBrowserContext<BrowserContext>(browser, {
      ...{ ignoreHTTPSErrors: false, javaScriptEnabled: true, serviceWorkers: 'block' },
      proxy: proxy.proxyConfig,
      storageState: playwrightStorageStateOf(held.file.session),
    })
    const page = await context.newPage()
    const says = async (path: string) => {
      await page.goto(origin + path)
      return page.locator('p').innerText()
    }
    const [admin, notes] = [await says('/admin'), await says('/notes')]
    let signedOut: string | null = null
    if (leaves !== undefined && notes.includes(leaves)) {
      await page.getByRole('button', { name: 'Sign out' }).click()
      await page.getByText('[signed out]').waitFor()
      signedOut = await says('/notes')
    }
    visits.push({ notes, admin, signedOut })
    await context.close()
  }
} finally {
  await browser.close()
  await proxy.close()
}
console.log(JSON.stringify(visits))
