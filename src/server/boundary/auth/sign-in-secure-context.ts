/**
 * Whether a page of the lab asked for `crypto.subtle` and got none. A browser has it only at a secure address, which a lab's
 * usual address is not, and a page that needs it for its sign-in then does nothing, or shows no form.
 *
 * Seen without changing what the page finds, as measured in Chromium: where there is no `subtle`, a pass-through object goes
 * behind `Crypto.prototype` and tells of every question that reaches it. `crypto.subtle` stays undefined,
 * `'subtle' in crypto` stays false (a getter would make it true), nothing is new on `crypto` or `window`, and a page that
 * brings its own `subtle` can still set it. Only a page that compares the prototype of `Crypto.prototype` itself can tell.
 * At a secure address nothing is touched.
 */
import { randomUUID } from 'node:crypto'
import { isTrustworthyCookieOrigin } from '../custody/vault-bundle.ts'
import type { AuthBrowserContext } from './auth-browser-driver.ts'

/** Tells `<token> <origin>` once for each frame that asks, by the console as it was before the page could change it. */
const watchScript = (token: string): string => `(() => {
  const crypto = globalThis.Crypto?.prototype
  if (crypto === undefined || 'subtle' in crypto) return
  const { get, has } = Reflect
  const say = console.debug.bind(console, ${JSON.stringify(token)}, location.origin)
  const above = Object.getPrototypeOf(crypto)
  let told = false
  const asked = key => {
    if (key !== 'subtle' || told) return
    told = true
    say()
  }
  Object.setPrototypeOf(crypto, new Proxy(Object.create(above), {
    get(target, key, receiver) { asked(key); return get(target, key, receiver) },
    has(target, key) { asked(key); return has(target, key) },
  }))
})()`

/** Watches every page of `context`, before one is open; the returned call gives the lab origin that asked first, or null. */
export async function watchSubtleAsks(
  context: Pick<AuthBrowserContext, 'addInitScript' | 'on'>,
  isLabOrigin: (origin: string) => boolean,
): Promise<() => string | null> {
  const token = `kovo-asks-${randomUUID()}`
  let askedAt: string | null = null
  context.on?.('console', message => {
    const [said, origin = ''] = message.text().split(' ')
    if (said !== token || askedAt !== null) return
    const at = URL.parse(origin)
    if (at !== null && !isTrustworthyCookieOrigin(at) && isLabOrigin(at.origin)) askedAt = at.origin
  })
  await context.addInitScript?.(watchScript(token))
  return () => askedAt
}
