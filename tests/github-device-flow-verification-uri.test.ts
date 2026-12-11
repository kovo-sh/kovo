/**
 * Device-flow `verificationUri` is rendered as an `<a href target=_blank>`; the upstream base URL is
 * configurable, so the server must fail closed on any non-http(s) scheme. Also pins the persona edit
 * modal's captured-session detection to the canonical login adapter (legacy / missing adapters).
 */
import assert from 'node:assert/strict'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { afterEach, beforeEach, describe, test } from 'node:test'

import { isCapturedBrowserSessionPersona } from '../src/components/project/persona-form-model.ts'
import type { PublicPersona } from '../src/domain.ts'
import { startGithubDeviceFlow } from '../src/server/github-auth.ts'

const WEB = 'https://github.test'

function deviceCodeFetch(verificationUri: unknown): typeof fetch {
  return (async () =>
    new Response(
      JSON.stringify({
        device_code: 'dev-code-1',
        user_code: 'ABCD-1234',
        verification_uri: verificationUri,
      }),
      { status: 200, headers: { 'content-type': 'application/json' } },
    )) as typeof fetch
}

describe('GitHub device-flow verification URI scheme', () => {
  let dataDir = ''
  beforeEach(() => {
    dataDir = mkdtempSync(join(tmpdir(), 'kovo-gh-verif-uri-'))
  })
  afterEach(() => {
    rmSync(dataDir, { recursive: true, force: true })
  })

  for (const uri of ['https://github.test/login/device', 'http://127.0.0.1:9/login/device']) {
    test(`accepts ${uri}`, async () => {
      const started = await startGithubDeviceFlow({
        dataDir,
        githubBaseUrl: WEB,
        fetchImpl: deviceCodeFetch(uri),
      })
      assert.equal(started.verificationUri, uri)
    })
  }

  for (const uri of [
    'javascript:alert(1)',
    'data:text/html,hi',
    '//github.test/login/device',
    'not a url',
  ]) {
    test(`rejects ${JSON.stringify(uri)}`, async () => {
      await assert.rejects(
        startGithubDeviceFlow({ dataDir, githubBaseUrl: WEB, fetchImpl: deviceCodeFetch(uri) }),
        /non-http\(s\) verification URI/,
      )
    })
  }
})

describe('isCapturedBrowserSessionPersona uses the canonical login adapter', () => {
  const persona = (loginConfig: Record<string, unknown> | undefined): PublicPersona =>
    ({ authKind: 'login', loginConfig }) as unknown as PublicPersona

  test('missing and legacy browser adapters without an email are captured sessions', () => {
    for (const adapter of [
      undefined,
      'browser_session',
      'auto',
      'form',
      'oidc',
      'clerk',
      'supabase',
    ]) {
      assert.equal(isCapturedBrowserSessionPersona(persona({ adapter })), true, String(adapter))
    }
  })

  test('an email login or a non-browser adapter is not a captured session', () => {
    assert.equal(
      isCapturedBrowserSessionPersona(persona({ adapter: 'auto', email: 'a@b.test' })),
      false,
    )
    assert.equal(isCapturedBrowserSessionPersona(persona({ adapter: 'json' })), false)
    assert.equal(isCapturedBrowserSessionPersona(persona({ adapter: 'clerk_client' })), false)
  })
})
