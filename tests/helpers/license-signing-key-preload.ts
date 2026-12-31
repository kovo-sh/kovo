/**
 * Preloaded into a spawned Kovo server (`licensedServer` in `license-keys.ts`): the server trusts the test signing key
 * in this module URL's query instead of the pinned one. The pinned key is rewritten as modules load because the server
 * holds two copies of `license.ts`, its source and the one in `build/server`, and no product setting may replace it.
 */
import { registerHooks } from 'node:module'

const testKey = new URL(import.meta.url).searchParams.get('spki')
if (!testKey) throw new Error('The license signing key preload needs ?spki=<base64 SPKI>.')

/** The base64 of any Ed25519 public key in SPKI DER: a fixed 12-byte header, then the 32-byte key. */
const ED25519_SPKI = /MCowBQYDK2VwAyEA[A-Za-z0-9+/]{43}=/g

registerHooks({
  load(url, context, nextLoad) {
    const loaded = nextLoad(url, context)
    if (!/\/src\/server\/license\.ts$|\/build\/server\//.test(url) || !loaded.source) return loaded
    const source =
      typeof loaded.source === 'string' ? loaded.source : new TextDecoder().decode(loaded.source)
    return { ...loaded, source: source.replace(ED25519_SPKI, () => testKey) }
  },
})
