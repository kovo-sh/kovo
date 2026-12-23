/**
 * Signs a second account, `bea`, in to a loopback app. An issued header is kept only when another account's value in its
 * place signs that account in, so a test that expects a captured header needs this account's sign-in on record first.
 */
import { randomUUID } from 'node:crypto'
import { PersonaAuthManager } from '../../src/server/boundary/auth/persona-auth.ts'
import { createProjectPersona } from '../../src/server/boundary/custody/vault.ts'
import type { Store } from '../../src/server/store.ts'
import { scriptedSignInBrowser, type PageScript } from './scripted-sign-in-browser.ts'

export const PEER_EMAIL = 'bea@app-a.test'

/** The peer holds a cookie of its own: a sign-in that keeps no credential at all leaves no record to compare with. */
export async function signInPeer(input: {
  readonly storage: Store
  readonly projectId: string
  readonly origin: string
  readonly password: string
  readonly signedIn: PageScript['signedIn']
}): Promise<void> {
  const { storage, projectId, origin, password, signedIn } = input
  const { id } = createProjectPersona(storage, {
    ...{ requestId: randomUUID(), projectId, handle: 'bea', roleLabel: 'Member' },
    ...{ originAllowlist: [origin], authKind: 'login', secret: password, canaryMarkers: [] },
    loginConfig: { adapter: 'browser_session', email: PEER_EMAIL },
  })
  const cookies = [{ name: 'locale', value: 'en' }]
  const manager = new PersonaAuthManager({
    launchBrowser: scriptedSignInBrowser(origin, { signedIn, cookies }),
    timeoutMs: 2_000,
    resolveHost: async () => ['127.0.0.1'],
  })
  await manager.authenticatePersona(storage, projectId, id)
}
