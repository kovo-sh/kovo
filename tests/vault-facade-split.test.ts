import assert from 'node:assert/strict'
import { randomBytes } from 'node:crypto'
import { chmodSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test, type TestContext } from 'node:test'
import * as vault from '../src/server/boundary/custody/vault.ts'
import * as browserSession from '../src/server/boundary/custody/vault-browser-session.ts'
import * as bundle from '../src/server/boundary/custody/vault-bundle.ts'
import * as credentialFiles from '../src/server/boundary/custody/vault-credential-files.ts'
import * as secretNeedles from '../src/server/boundary/custody/vault-secret-needles.ts'
import * as types from '../src/server/boundary/custody/vault-types.ts'

/** Runtime (value) export surface of the persona vault facade; importers depend on every name. */
const FACADE_VALUE_EXPORTS = [
  'MIN_PERSONA_SECRET_NEEDLE_LENGTH',
  'MIN_PRIMARY_SECRET_NEEDLE_LENGTH',
  'assertOriginsWithinProjectScope',
  'buildPersonaHeader',
  'buildPersonaSecretNeedles',
  'buildSessionFromBrowserBundle',
  'bundleSecrets',
  'createBrowserSessionPersona',
  'createProjectPersona',
  'createSecretNeedleBuilder',
  'deletePersonaCredentialFiles',
  'deleteProjectPersona',
  'extractBrowserBundleSecrets',
  'extractScrubbableCookieMapNeedles',
  'frameForSessionOrigin',
  'isAcceptablePrimarySecretNeedle',
  'isAcceptableSecretNeedle',
  'isBrowserSessionConfig',
  'isPersonaRevoked',
  'isScrubbableDerivedValue',
  'isSessionExpired',
  'listProjectPersonas',
  'loadRunPersonaKeyring',
  'normalizeBrowserStorageBundle',
  'normalizeImportedSecret',
  'normalizePersonaBundle',
  'normalizePlaywrightStorageState',
  'originMatchesAttachment',
  'personaRevocationEpoch',
  'personaSecrets',
  'readBrowserSessionCredentialFile',
  'readLoginCredentialFile',
  'readProjectPersonaLoginConfig',
  'refreshPersonaSecret',
  'refreshPersonaSession',
  'resolveRunPersonas',
  'revokePersona',
  'updateBrowserSessionPersona',
  'updateProjectPersona',
  'writeBrowserSessionCredentialFile',
  'writePersonaSessionFile',
  'writeProjectPersonaLoginConfig',
]

test('vault facade keeps its exact runtime export surface', () => {
  assert.deepEqual(Object.keys(vault).sort(), [...FACADE_VALUE_EXPORTS].sort())
})

test('every facade re-export is the identical binding from exactly one sub-module', () => {
  const subModules: Record<string, Record<string, unknown>> = {
    types,
    bundle,
    credentialFiles,
    secretNeedles,
    browserSession,
  }
  for (const name of FACADE_VALUE_EXPORTS) {
    const owners = Object.entries(subModules).filter(([, mod]) => name in mod)
    assert.ok(owners.length <= 1, `${name} is exported by ${owners.map(([key]) => key).join(', ')}`)
    if (owners.length === 1) {
      assert.equal(owners[0]![1][name], (vault as Record<string, unknown>)[name], name)
    }
  }
})

test('split modules interoperate: sanitized bundle cookies become scrub needles', () => {
  const sessionValue = randomBytes(24).toString('hex')
  const normalized = vault.normalizePersonaBundle({
    cookies: [{ name: 'session', value: sessionValue, domain: 'app.example.test', path: '/' }],
    headers: { 'X-Benign-Canary': 'plain' },
  })
  assert.ok(normalized)
  assert.equal(normalized.cookies?.[0]?.path, '/')
  assert.ok(vault.bundleSecrets(normalized).includes(sessionValue))
  const frame = vault.frameForSessionOrigin(
    {
      headerType: 'cookie',
      headerName: 'session',
      value: sessionValue,
      adapterUsed: 'test',
      bundle: normalized,
    },
    ['https://app.example.test'],
    'https://app.example.test',
  )
  assert.equal(frame?.cookies[0]?.value, sessionValue)
})

test('facade-local revocation epochs stay run-scoped', () => {
  const runId = `run-${randomBytes(4).toString('hex')}`
  assert.equal(vault.personaRevocationEpoch(runId, 'alice'), 0)
  assert.equal(vault.revokePersona(runId, 'alice'), 1)
  assert.equal(vault.isPersonaRevoked(runId, 'alice', 0), true)
  assert.equal(vault.isPersonaRevoked(runId, 'alice', 1), false)
  assert.equal(vault.personaRevocationEpoch(runId, 'bob'), 0)
})

const NEEDLE_ORIGIN = 'https://app.example.test'

function needleLoginPersona(
  handle: string,
  sessionHeaders: Record<string, string>,
  loginHeaders?: Record<string, string>,
): types.ResolvedPersona {
  return {
    id: `id-${handle}`,
    handle,
    roleLabel: 'Member',
    originAllowlist: [NEEDLE_ORIGIN],
    authKind: 'login',
    headerName: null,
    loginConfig: {
      adapter: 'json',
      email: `${handle}@example.test`,
      ...(loginHeaders ? { headers: loginHeaders } : {}),
    } as types.ResolvedPersona['loginConfig'],
    secret: `pw-${randomBytes(8).toString('hex')}`,
    canaryMarkers: [],
    session: {
      headerType: 'bearer',
      value: randomBytes(16).toString('hex'),
      adapterUsed: 'json',
      bundle: { headers: sessionHeaders },
    },
  }
}

function needleValues(personas: readonly types.ResolvedPersona[]): string[] {
  const map = new Map(personas.map(persona => [persona.handle, persona]))
  return vault.buildPersonaSecretNeedles(map, { refreshFromDisk: false }).map(n => n.value)
}

function tmpSessionPath(t: TestContext): string {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-vault-needles-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  return join(dir, 'persona.session')
}

test('operator-declared login headers are primary needles whatever their name; own-origin values stay readable', () => {
  const values = needleValues([
    needleLoginPersona(
      'alice',
      {},
      { 'Ocp-Apim-Subscription-Key': 'subk9f3a', 'X-App-Key': 'appk7c1d', Origin: NEEDLE_ORIGIN },
    ),
  ])
  assert.ok(values.includes('subk9f3a'), 'custom subscription header is redacted')
  assert.ok(values.includes('appk7c1d'), 'custom app-key header is redacted')
  assert.ok(!values.includes(NEEDLE_ORIGIN), 'the persona origin is never a needle')
})

test('browser-observed headers become needles only when their value varies across personas on the origin', () => {
  const observed = (key: string) => ({ 'X-App-Key': key, 'x-app-name': 'dashboard' })
  const aliceKey = 'k-alice-7Gk2Lq9Xz4Vb'
  const bobKey = 'k-bob-3Hm8Wq1Lx6Rv0'
  const both = needleValues([
    needleLoginPersona('alice', observed(aliceKey)),
    needleLoginPersona('bob', observed(bobKey)),
  ])
  assert.ok(
    both.includes(aliceKey) && both.includes(bobKey),
    'per-persona header values are redacted',
  )
  assert.ok(!both.includes('dashboard'), 'a constant application header stays intact')
  const alone = needleValues([needleLoginPersona('alice', observed(aliceKey))])
  assert.ok(!alone.includes(aliceKey), 'no variance witness and no credential name: not a needle')
})

test('a header value rotated between session generations is kept as a needle; constants are not', t => {
  const sessionPath = tmpSessionPath(t)
  const generation = (key: string) =>
    vault.writePersonaSessionFile(sessionPath, {
      headerType: 'bearer',
      value: randomBytes(16).toString('hex'),
      adapterUsed: 'json',
      bundle: { headers: { 'X-App-Key': key, 'x-app-name': 'dashboard' } },
    })
  generation('gen1-7Gk2Lq9Xz4Vb8Nm3')
  const second = generation('gen2-3Hm8Wq1Lx6Rv0Tk5')
  assert.ok(second.scrubTokens?.includes('gen1-7Gk2Lq9Xz4Vb8Nm3'))
  assert.ok(second.scrubTokens?.includes('gen2-3Hm8Wq1Lx6Rv0Tk5'))
  assert.ok(!second.scrubTokens?.includes('dashboard'))
})

test('100 session rotations keep all 100 prior tokens as scrub needles (no history cap)', t => {
  const sessionPath = tmpSessionPath(t)
  const tokens = Array.from({ length: 100 }, () => randomBytes(16).toString('hex'))
  let last: ReturnType<typeof vault.writePersonaSessionFile> | null = null
  for (const value of tokens) {
    last = vault.writePersonaSessionFile(sessionPath, {
      headerType: 'bearer',
      value,
      adapterUsed: 'json',
    })
  }
  const kept = new Set(last?.scrubTokens)
  assert.deepEqual(
    tokens.filter(token => !kept.has(token)),
    [],
    'every rotated token is still a needle',
  )
})

test('an unreadable or corrupt prior session file fails closed instead of dropping its needles', t => {
  const sessionPath = tmpSessionPath(t)
  writeFileSync(sessionPath, '{"headerType":"bearer","value":', { mode: 0o600 })
  const fresh = {
    headerType: 'bearer' as const,
    value: randomBytes(16).toString('hex'),
    adapterUsed: 'json',
  }
  assert.throws(() => vault.writePersonaSessionFile(sessionPath, fresh), SyntaxError)
  assert.equal(
    readFileSync(sessionPath, 'utf8'),
    '{"headerType":"bearer","value":',
    'prior file untouched',
  )
  chmodSync(sessionPath, 0o644)
  assert.throws(() => vault.writePersonaSessionFile(sessionPath, fresh), /owner-only/)
  // The keyring refresh path no longer swallows the same failure.
  const persona = { ...needleLoginPersona('alice', {}), sessionPath, session: null }
  assert.throws(() => vault.buildPersonaSecretNeedles(new Map([['alice', persona]])), /owner-only/)
})
