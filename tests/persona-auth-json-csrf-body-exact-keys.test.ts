/**
 * A JSON persona login behind CSRF middleware echoes the prefetched anti-forgery body token and nothing else: the
 * login body carries exactly the token key plus the credential fields. A strict login schema (unknown keys → 400)
 * must accept it in both JSON and form-encoded shapes.
 */
import assert from 'node:assert/strict'
import { test } from 'node:test'
import { jsonLoginStrategy } from '../src/server/boundary/auth/persona-auth-json.ts'
import type {
  PersonaAuthStrategyDeps,
  ValidatedCredentialTarget,
} from '../src/server/boundary/auth/persona-auth-types.ts'
import type { ResolvedPersona } from '../src/server/boundary/custody/vault.ts'
import type { PersonaLoginConfig } from '../src/domain.ts'
import { globalKillSwitch } from '../src/server/kill-switch.ts'
import { ok } from '../src/server/core/fx/result.ts'
import { succeeded } from './helpers/sign-in-result.ts'

const ORIGIN = 'http://127.0.0.1:9'
const ALLOWED = ['authenticity_token', 'email', 'password']

function jwt(): string {
  const enc = (v: unknown) => Buffer.from(JSON.stringify(v)).toString('base64url')
  return `${enc({ alg: 'none' })}.${enc({ sub: 'u', exp: Math.floor(Date.now() / 1000) + 3_600 })}.sig`
}

function strictDeps(formEncoded: boolean, seenKeys: string[][]): PersonaAuthStrategyDeps {
  return {
    killSwitch: globalKillSwitch,
    timeoutMs: 4_000,
    signInTimers: {
      schedule: () => {
        throw new Error('sign-in timers not used')
      },
    },
    resolveHost: async () => ['127.0.0.1'],
    launchBrowser: async () => {
      throw new Error('browser not used')
    },
    launchBrowserSession: undefined,
    beginWrites: () => () => undefined,
    mfaAbortMessage: email => `mfa:${email}`,
    assertCredentialTarget: async rawUrl =>
      ok({
        url: new URL(rawUrl),
        addresses: ['127.0.0.1'],
        exactAllowlisted: true,
      } as ValidatedCredentialTarget),
    credentialFetch: async (url, init) => {
      if (url.endsWith('/csrf'))
        return ok(
          new Response(JSON.stringify({ authenticity_token: 'tok' }), {
            status: 200,
            headers: { 'content-type': 'application/json' },
          }),
        )
      const raw = String(init.body)
      const keys = formEncoded
        ? [...new URLSearchParams(raw).keys()]
        : Object.keys(JSON.parse(raw) as Record<string, unknown>)
      seenKeys.push(keys)
      // Strict login schema: any key beyond the declared fields is rejected.
      const extra = keys.filter(k => !ALLOWED.includes(k))
      if (extra.length)
        return ok(
          new Response(JSON.stringify({ error: `unrecognized keys: ${extra.join(',')}` }), {
            status: 400,
            headers: { 'content-type': 'application/json' },
          }),
        )
      return ok(
        new Response(JSON.stringify({ access_token: jwt() }), {
          status: 200,
          headers: { 'content-type': 'application/json' },
        }),
      )
    },
    finishSession: (_sessionPath, session) => session,
    browserHostSafety: async () => {
      throw new Error('host safety not used')
    },
    createFormLoopbackProxy: async () => {
      throw new Error('proxy not used')
    },
    resolveBrowserRefresherHostInputs: () => {
      throw new Error('refresher inputs not used')
    },
  }
}

async function strictLogin(formEncoded: boolean): Promise<string[]> {
  const seenKeys: string[][] = []
  succeeded(
    await jsonLoginStrategy(
      strictDeps(formEncoded, seenKeys),
      { id: 'p-strict', handle: 'strict', originAllowlist: [ORIGIN] } as unknown as ResolvedPersona,
      {
        adapter: 'json',
        csrfPrefetchUrl: `${ORIGIN}/csrf`,
        tokenJsonPath: 'access_token',
        ...(formEncoded
          ? { headers: { 'Content-Type': 'application/x-www-form-urlencoded' } }
          : {}),
      } as unknown as PersonaLoginConfig,
      'u@strict.example',
      'pw-strict',
      ORIGIN,
      'https_only',
      undefined,
      null,
      false,
    ),
  )
  assert.equal(seenKeys.length, 1)
  return [...(seenKeys[0] ?? [])].sort()
}

test('a JSON login echoes only the CSRF body token beside the credentials (strict schema accepts it)', async () => {
  assert.deepEqual(await strictLogin(false), ALLOWED)
})

test('a form-encoded login echoes only the CSRF body token beside the credentials (no stray json param)', async () => {
  assert.deepEqual(await strictLogin(true), ALLOWED)
})
