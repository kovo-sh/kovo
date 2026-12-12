import assert from 'node:assert/strict'
import { chmodSync, mkdtempSync, rmSync, symlinkSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { after, describe, test } from 'node:test'
import { personaLoginConfigSchema } from '../src/domain.ts'
import {
  LoginHeaderRefError,
  loginRequestHeaders,
  registerLoginHeaderNeedles,
  resolvePostLoginHeaders,
} from '../src/server/boundary/custody/vault-login-headers.ts'
import { createSecretNeedleBuilder } from '../src/server/boundary/custody/vault-secret-needles.ts'
import {
  loadPersonaBundleFile,
  PersonaBundleError,
} from '../src/server/runtime/lab/persona-bundle.ts'

const dir = mkdtempSync(join(tmpdir(), 'kovo-persona-bundle-'))
after(() => rmSync(dir, { recursive: true, force: true }))

const origin = 'https://app.example.com'
const markers = Array.from({ length: 24 }, (_, i) => `canary-marker-${i}`)

function loginEntry(handle: string): Record<string, unknown> {
  return {
    handle,
    roleLabel: `${handle} role`,
    authKind: 'login',
    secret: 'correct-horse-battery',
    loginConfig: {
      adapter: 'json',
      email: `${handle}@example.com`,
      headers: { 'X-Client': 'lab' },
    },
    extraHeaders: { 'X-Workspace-Id': '$ref(capture:workspace_id)' },
    tenantRef: 'tenant-a',
    privilege: 'admin',
    originAllowlist: [origin],
    canaryMarkers: markers,
  }
}

function staticEntry(handle: string): Record<string, unknown> {
  return { handle, authKind: 'bearer', secret: 'tok-static-value', originAllowlist: [origin] }
}

let fileSeq = 0
function writeBundle(body: unknown, mode = 0o600): string {
  const path = join(dir, `bundle-${fileSeq++}.json`)
  writeFileSync(path, typeof body === 'string' ? body : JSON.stringify(body), { mode })
  chmodSync(path, mode)
  return path
}

function bundleError(fn: () => unknown, code: string): PersonaBundleError {
  try {
    fn()
  } catch (err) {
    assert.ok(err instanceof PersonaBundleError, `expected PersonaBundleError, got ${String(err)}`)
    assert.equal(err.code, code)
    return err
  }
  assert.fail(`expected PersonaBundleError ${code}`)
}

describe('loadPersonaBundleFile custody', () => {
  test('accepts an owner-only 0600 regular file', () => {
    const path = writeBundle({ version: 1, personas: [staticEntry('alice')] })
    const [persona] = loadPersonaBundleFile(path)
    assert.equal(persona?.handle, 'alice')
    assert.equal(persona?.authKind, 'bearer')
  })

  test('rejects a 0644 bundle file', () => {
    const path = writeBundle([staticEntry('alice')], 0o644)
    bundleError(() => loadPersonaBundleFile(path), 'unsafe_mode')
  })

  test('rejects a symlink even when its target is a valid 0600 bundle', () => {
    const target = writeBundle([staticEntry('alice')])
    const link = join(dir, 'bundle-link.json')
    symlinkSync(target, link)
    bundleError(() => loadPersonaBundleFile(link), 'symlink')
  })

  test('rejects a directory path', () => {
    bundleError(() => loadPersonaBundleFile(dir), 'not_regular_file')
  })
})

describe('loadPersonaBundleFile atomic validation', () => {
  test('a corrupted last row rejects the whole bundle', () => {
    const bad = { ...staticEntry('carol'), secret: '' }
    const path = writeBundle({
      version: 1,
      personas: [loginEntry('alice'), staticEntry('bob'), bad],
    })
    let loaded: unknown = null
    const err = bundleError(() => {
      loaded = loadPersonaBundleFile(path)
    }, 'invalid_entry')
    assert.equal(err.entryIndex, 2)
    assert.equal(loaded, null)
    assert.ok(!err.message.includes('tok-static-value'))
  })

  test('rejects duplicate handles, missing authKind, unknown fields, and empty bundles', () => {
    const dup = writeBundle([staticEntry('alice'), staticEntry('alice')])
    assert.equal(bundleError(() => loadPersonaBundleFile(dup), 'duplicate_handle').entryIndex, 1)
    const { authKind: _drop, ...noKind } = staticEntry('alice')
    bundleError(() => loadPersonaBundleFile(writeBundle([noKind])), 'invalid_entry')
    const typo = { ...staticEntry('alice'), headers: { 'X-A': 'b' } }
    bundleError(() => loadPersonaBundleFile(writeBundle([typo])), 'invalid_entry')
    const loginless = { ...loginEntry('alice'), loginConfig: undefined }
    bundleError(() => loadPersonaBundleFile(writeBundle([loginless])), 'invalid_entry')
    bundleError(
      () => loadPersonaBundleFile(writeBundle({ version: 1, personas: [] })),
      'invalid_shape',
    )
    bundleError(
      () => loadPersonaBundleFile(writeBundle({ version: 2, personas: [] })),
      'invalid_shape',
    )
    bundleError(
      () => loadPersonaBundleFile(writeBundle('{"secret": "s3cr3t-value"')),
      'invalid_json',
    )
  })

  test('rejects capture slots on static personas and malformed slots on login personas', () => {
    const staticRef = { ...staticEntry('alice'), extraHeaders: { 'X-W': '$ref(capture:w)' } }
    bundleError(() => loadPersonaBundleFile(writeBundle([staticRef])), 'invalid_entry')
    const malformed = { ...loginEntry('alice'), extraHeaders: { 'X-W': '$ref(env:HOME)' } }
    bundleError(() => loadPersonaBundleFile(writeBundle([malformed])), 'invalid_entry')
  })

  test('preserves full login persona fidelity with 24 canary markers', () => {
    const path = writeBundle([loginEntry('alice'), staticEntry('bob')])
    const [alice, bob] = loadPersonaBundleFile(path)
    assert.ok(alice?.authKind === 'login')
    assert.equal(alice.loginConfig.adapter, 'json')
    assert.equal(alice.loginConfig.email, 'alice@example.com')
    assert.deepEqual(alice.loginConfig.headers, { 'X-Client': 'lab' })
    assert.deepEqual(alice.extraHeaders, { 'X-Workspace-Id': '$ref(capture:workspace_id)' })
    assert.equal(alice.tenantRef, 'tenant-a')
    assert.equal(alice.privilege, 'admin')
    assert.equal(alice.roleLabel, 'alice role')
    assert.deepEqual(alice.originAllowlist, [origin])
    assert.deepEqual(alice.canaryMarkers, markers)
    assert.equal(bob?.roleLabel, 'bob')
    assert.equal(bob?.tenantRef, null)
  })
})

describe('login extra-header resolution', () => {
  const primaryHeaders = {
    Cookie: 'session=primary-cookie-value',
    Authorization: 'Bearer primary-token-1',
  }

  test('substitutes captures and registers resolved values as secret needles', () => {
    const resolved = resolvePostLoginHeaders({
      extraHeaders: {
        'X-Workspace-Id': '$ref(capture:workspace_id)',
        'X-Scope': 'ws/$ref(capture:workspace_id)/all',
      },
      captures: { workspace_id: 'ws_9f3a1c77' },
      primaryHeaders,
    })
    assert.equal(resolved.headers['X-Workspace-Id'], 'ws_9f3a1c77')
    assert.equal(resolved.headers['X-Scope'], 'ws/ws_9f3a1c77/all')
    assert.ok(!JSON.stringify(resolved.headers).includes('$ref('))
    const builder = createSecretNeedleBuilder()
    registerLoginHeaderNeedles(builder, '[persona:alice:secret]', resolved)
    assert.ok(builder.values().includes('ws_9f3a1c77'))
  })

  test('fails closed on a missing capture instead of sending the literal slot', () => {
    assert.throws(
      () =>
        resolvePostLoginHeaders({
          extraHeaders: { 'X-Workspace-Id': '$ref(capture:workspace_id)' },
          captures: { other: 'value-1234' },
          primaryHeaders,
        }),
      (err: unknown) =>
        err instanceof LoginHeaderRefError &&
        err.code === 'unresolved_capture_ref' &&
        err.capture === 'workspace_id' &&
        err.header === 'X-Workspace-Id',
    )
  })

  test('rejects captured values that would inject header framing', () => {
    assert.throws(() =>
      resolvePostLoginHeaders({
        extraHeaders: { 'X-W': '$ref(capture:w)' },
        captures: { w: 'abc\r\nX-Evil: 1' },
        primaryHeaders,
      }),
    )
  })

  test('primary Cookie and Authorization win case-insensitive collisions', () => {
    const resolved = resolvePostLoginHeaders({
      extraHeaders: {
        cookie: 'session=attacker',
        authorization: 'Bearer $ref(capture:tok)',
        'X-A': 'kept-value',
      },
      captures: { tok: 'captured-token-1' },
      primaryHeaders,
    })
    assert.deepEqual(resolved.headers, { 'X-A': 'kept-value', ...primaryHeaders })
    assert.deepEqual(resolved.secretHeaders, { 'X-A': 'kept-value' })
  })

  test('login request headers merge loginConfig.headers and refuse capture slots', () => {
    const config = personaLoginConfigSchema.parse({
      adapter: 'json',
      email: 'a@example.com',
      headers: { accept: 'application/vnd.lab+json' },
    })
    assert.deepEqual(
      loginRequestHeaders(config, {
        Accept: 'application/json',
        'Content-Type': 'application/json',
      }),
      {
        'Content-Type': 'application/json',
        accept: 'application/vnd.lab+json',
      },
    )
    const withRef = personaLoginConfigSchema.parse({
      adapter: 'json',
      email: 'a@example.com',
      headers: { 'X-W': '$ref(capture:w)' },
    })
    assert.throws(
      () => loginRequestHeaders(withRef, {}),
      (err: unknown) =>
        err instanceof LoginHeaderRefError && err.code === 'capture_ref_in_login_request',
    )
  })
})
