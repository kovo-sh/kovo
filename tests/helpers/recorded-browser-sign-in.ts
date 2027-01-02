/**
 * A browser's form sign-in on a loopback app, through the real chain: the capture's recorder, its manifest, the session file
 * written and read back, and the custody facts a run binds from it. Only the browser is played, by `fetch` and a cookie map.
 */
import assert from 'node:assert/strict'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import {
  captureCustodyManifest,
  createCustodyExchangeRecorder,
  deriveObservedAuthCustodyFacts,
} from '../../src/server/boundary/auth/observed-custody-manifest.ts'
import {
  deriveVaultAuthCustodyFacts,
  mergeAuthCustodyFacts,
} from '../../src/server/boundary/auth/vault-auth-custody-facts.ts'
import { commitPersonaSessionSnapshot } from '../../src/server/boundary/custody/session-snapshot-store.ts'
import type { ResolvedPersona } from '../../src/server/boundary/custody/vault-types.ts'
import { heldSessionOf } from './session-file-state.ts'

export interface FormSignIn {
  readonly origin: string
  readonly pagePath: string
  readonly email: string
  readonly password: string
}

/** Open the form, send it with its hidden fields, and open the page it leads to. */
async function recordSignIn({ origin, pagePath, email, password }: FormSignIn) {
  const recorder = createCustodyExchangeRecorder()
  const jar = new Map<string, string>()
  const visit = async (method: string, url: string, form?: URLSearchParams) => {
    const headers: Record<string, string> = { referer: origin + pagePath }
    if (jar.size > 0) headers.cookie = [...jar].map(pair => pair.join('=')).join('; ')
    if (form) headers['content-type'] = 'application/x-www-form-urlencoded'
    const body = form?.toString() ?? null
    const res = await fetch(url, { method, headers, body, redirect: 'manual' })
    const text = await res.text()
    const cookies = res.headers.getSetCookie()
    for (const line of cookies) {
      const [, name = '', value = ''] = /^([^=]+)=([^;]*)/.exec(line) ?? []
      jar.set(name, value)
    }
    // Playwright's `allHeaders()` joins repeated fields with a line break.
    const answered = { ...Object.fromEntries(res.headers), 'set-cookie': cookies.join('\n') }
    recorder.onResponse({
      ...{ url: () => url, status: () => res.status, headers: () => answered },
      text: async () => text,
      request: () => ({
        ...{ method: () => method, resourceType: () => 'document' },
        ...{ postData: () => body, headers: () => headers },
      }),
    })
    return { text, location: res.headers.get('location') }
  }
  const page = await visit('GET', origin + pagePath)
  const hidden = page.text.matchAll(/type="hidden" name="([^"]+)" value="([^"]*)"/g)
  const form = new URLSearchParams([...hidden].map(([, name = '', value = '']) => [name, value]))
  form.set('email', email)
  form.set('password', password)
  const { location } = await visit('POST', `${origin}/login`, form)
  assert.ok(location, 'the sign-in leads on')
  await visit('GET', new URL(location, origin).href)
  return recorder.settle()
}

/** The custody facts of a run whose one account signed in through the browser, read back from its session file. */
export async function custodyOfBrowserSignIn(signIn: FormSignIn) {
  const custodyManifest = captureCustodyManifest(await recordSignIn(signIn))
  const dir = mkdtempSync(join(tmpdir(), 'kovo-browser-sign-in-'))
  try {
    const path = join(dir, 'session.json')
    commitPersonaSessionSnapshot(path, {
      ...{ headerType: 'cookie', value: 'sid=saved', adapterUsed: 'browser_session' },
      custodyManifest,
    })
    const session = heldSessionOf(path)
    const persona: ResolvedPersona = {
      ...{ id: 'p1', handle: 'member', roleLabel: 'Member', originAllowlist: [signIn.origin] },
      ...{ authKind: 'login', headerName: null, secret: signIn.password, canaryMarkers: [] },
      loginConfig: {
        ...{ adapter: 'browser_session', email: signIn.email },
        loginUrl: signIn.origin + signIn.pagePath,
      },
      session,
      ...(session.custodyManifest ? { custodyManifest: session.custodyManifest } : {}),
    }
    return mergeAuthCustodyFacts([
      deriveVaultAuthCustodyFacts(new Map([[persona.handle, persona]])),
      deriveObservedAuthCustodyFacts({ manifest: persona.custodyManifest ?? null, exchanges: [] }),
    ])
  } finally {
    rmSync(dir, { recursive: true, force: true })
  }
}
