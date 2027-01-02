/**
 * Track C1 — Unified Principal Custody Store behavioral tests.
 *
 * Covers:
 *   1. Multi-tenant principal registration: structured `privilege` drives the privilege class (no name regexes).
 *   2. Isolated-session header custody: every redaction-candidate header (canonical
 *      `isRedactionCandidateHeader` projection), `Bearer `-stripped values, and per-pair `Cookie` values are
 *      exact-scrubbed; non-credential headers are not.
 *   3. `WeakMap` non-serialization (`JSON.stringify` / `util.inspect` leak zero secrets), credential
 *      rotation scrubbing across configured personas, isolated broker sessions, and cloned worker
 *      cookie rotations, plus `runAllRunDisposers(runId)` complete disposal.
 */
import { ASKED_BY_HOST } from '../src/server/boundary/auth/sign-in-marks.ts'
import assert from 'node:assert/strict'
import test from 'node:test'
import { inspect } from 'node:util'
import { IsolatedSessionCache } from '../src/server/broker-session-isolation.ts'
import { CANONICAL_LOGIN, loginIn } from '../src/server/broker-session-isolation.ts'
import type { PersonaSessionClone } from '../src/server/boundary/auth/persona-auth.ts'
import { PersonaSessionPool } from '../src/server/boundary/auth/persona-auth-pool.ts'
import type { MintedPersonaSession, ResolvedPersona } from '../src/server/boundary/custody/vault.ts'
import {
  PrincipalCustodyStore,
  disposePrincipalCustodyStore,
  getOrCreatePrincipalCustodyStore,
  getPrincipalCustodyStore,
} from '../src/server/boundary/custody/principal.ts'
import { redact } from '../src/server/redact.ts'
import { runAllRunDisposers } from '../src/server/run-disposers.ts'
import { cloneWorkerPersona } from '../src/server/session-isolation.ts'
import { mintedLogin } from './helpers/isolated-mint.ts'

function makePersona(overrides: Partial<ResolvedPersona> & { handle: string }): ResolvedPersona {
  return {
    id: `p_${overrides.handle}`,
    roleLabel: overrides.roleLabel ?? 'Account',
    tenantRef: overrides.tenantRef ?? null,
    privilege: overrides.privilege ?? null,
    originAllowlist: overrides.originAllowlist ?? ['https://app.example.test'],
    authKind: overrides.authKind ?? 'bearer',
    headerName: overrides.headerName ?? null,
    secret: overrides.secret ?? `sec_${overrides.handle}_9f8e7d6c5b4a`,
    canaryMarkers: overrides.canaryMarkers ?? [],
    ...overrides,
  }
}

test('C1: multi-tenant principal registration classifies privilege from structured fields, not names', () => {
  const store = new PrincipalCustodyStore({ runId: 'run-c1-ordering' })
  // Deliberately opaque handles and labels (no "admin"/"viewer" strings in names) to prove the
  // privilege class honors structured `privilege` rather than name regexes.
  const personas = new Map<string, ResolvedPersona>([
    ['acct_01', makePersona({ handle: 'acct_01', roleLabel: 'Slot Alpha', tenantRef: 'tenant-a', privilege: 'owner' })],
    ['acct_02', makePersona({ handle: 'acct_02', roleLabel: 'Slot Beta', tenantRef: 'tenant-b', privilege: 'admin' })],
    ['acct_03', makePersona({ handle: 'acct_03', roleLabel: 'Slot Gamma', tenantRef: 'tenant-a', privilege: 'member' })],
    ['acct_04', makePersona({ handle: 'acct_04', roleLabel: 'Slot Delta', tenantRef: 'tenant-b', privilege: 'viewer' })],
  ])
  const registered = store.registerPersonas(personas)
  assert.deepEqual(registered.map(p => [p.handle, p.configIndex, p.kind]), [
    ['acct_01', 0, 'configured_persona'], ['acct_02', 1, 'configured_persona'],
    ['acct_03', 2, 'configured_persona'], ['acct_04', 3, 'configured_persona'],
  ])
  const cls = (h: string) => store.getPrincipal(h)!.privilegeClass
  assert.deepEqual([cls('acct_04').rank, cls('acct_03').rank, cls('acct_02').rank, cls('acct_01').rank], [0, 1, 4, 5])
  assert.deepEqual([cls('acct_04').elevated, cls('acct_03').elevated, cls('acct_02').elevated], [false, false, true])
  assert.equal(store.getPrincipal('persona:acct_02')?.tenantRef, 'tenant-b')
  assert.equal(store.getPrincipal('acct_99'), null)
  store.dispose()
})

test('C1: isolated-session headers scrub every redaction-candidate header, Bearer-stripped, and per-pair cookie value', () => {
  const store = new PrincipalCustodyStore({ runId: 'run-c1-iso-headers' })
  store.registerPersona(makePersona({ handle: 'member_hdr', privilege: 'member' }), 0)
  const bearer = 'iso_bearer_value_7f6e5d4c3b2a'
  // Header names outside the retired fixed allowlist but inside the canonical redaction projection.
  const customAuth = 'custom_auth_value_1a2b3c4d5e6f'
  const tenantSession = 'tenant_session_value_9z8y7x6w5v'
  const sid = 'cookie_sid_value_0f1e2d3c4b5a'
  const csrf = 'cookie_csrf_value_5a4b3c2d1e0f'
  const benign = 'benign_trace_value_abcdef012345'
  const principal = store.registerIsolatedSession({
    sessionKey: 'control:a1:default', personaHandle: 'member_hdr', origin: 'https://app.example.test/path',
    headers: {
      Authorization: `Bearer ${bearer}`, 'X-Custom-Auth': customAuth, 'X-Tenant-Session': tenantSession,
      Cookie: `sid=${sid}; csrf=${csrf}; short=abc`, 'X-Trace-Id': benign,
    },
    loginObserved: [],
  })
  assert.equal(principal.kind, 'isolated_clone')
  assert.equal(principal.parentPrincipalId, 'persona:member_hdr')
  assert.deepEqual(principal.originAllowlist, ['https://app.example.test'])
  const byValue = new Map(store.scrubDescriptors().map(d => [d.value, d.placeholder]))
  for (const secret of [`Bearer ${bearer}`, bearer, customAuth, tenantSession, sid, csrf]) {
    assert.ok(byValue.has(secret), `custodied header value must be exact-scrubbed: ${secret.slice(0, 12)}`)
  }
  assert.equal(byValue.get(customAuth), '[redacted:principal:member_hdr:x-custom-auth]')
  assert.equal(byValue.get(sid), '[redacted:principal:member_hdr:cookie:sid]')
  assert.equal(byValue.has(benign), false, 'non-credential headers are not custodied')
  assert.equal(byValue.has(`sid=${sid}; csrf=${csrf}; short=abc`), false, 'cookie header is split per pair, not scrubbed whole')
  store.dispose()
})

test('C1: WeakMap non-serialization, rotation scrubbing (isolated + cloned sessions), and runAllRunDisposers() disposal', async () => {
  const runId = 'run-c1-lifecycle-test'
  const store = getOrCreatePrincipalCustodyStore(runId)

  const initialSecret = 'persona_initial_secret_8877665544'
  const rotatedSecret = 'persona_rotated_secret_1122334455'
  const isoSecret = 'isolated_ctrl_bearer_aabbccddeeff'
  const clonedRotatedCookie = 'rotated_clone_sid_99001122334455'
  const sealedVaultToken = 'vault_sealed_token_ffeeddccbbaa99'

  const basePersona = makePersona({
    handle: 'member_rot',
    roleLabel: 'Member',
    tenantRef: 'tenant-rot',
    privilege: 'member',
    authKind: 'login',
    secret: initialSecret,
    session: {
      headerType: 'cookie',
      value: `sid=${initialSecret}`,
      adapterUsed: 'json',
      generation: 1,
    },
  })
  store.registerPersona(basePersona, 0)

  // Rotate configured persona credential
  store.registerPersona({
    ...basePersona,
    secret: rotatedSecret,
    secretHistory: [initialSecret],
    session: { headerType: 'cookie', value: `sid=${rotatedSecret}`, adapterUsed: 'json', generation: 2 },
  }, 0)

  // Register isolated broker session via IsolatedSessionCache
  const isoCache = new IsolatedSessionCache()
  await isoCache.getOrMint(
    { runId, sessionKey: 'control:a1:default', personaHandle: 'member_rot', origin: 'https://app.example.test' },
    loginIn(async () => mintedLogin({ headers: { Authorization: `Bearer ${isoSecret}` } }), CANONICAL_LOGIN, ASKED_BY_HOST),
  )

  // Register cloned worker persona & rotate cookie via clone.applySetCookie
  const fakeClone: PersonaSessionClone = {
    id: 'clone-1',
    handle: 'member_rot',
    runId,
    generation: 2,
    servedGeneration: 2,
    poolGeneration: 2,
    syncServedGeneration: () => 2,
    isLoggedOut: () => false,
    headersFor: () => ({ Cookie: `sid=${rotatedSecret}` }),
    storageFor: () => null,
    cookiesFor: () => [{ name: 'sid', value: rotatedSecret, domain: 'app.example.test', path: '/' }],
    applySetCookie: () => { /* recorded in custody via wrapper */ },
    reportUnauthorized: async () => 'already-fresh',
    logout: () => {},
    dispose: () => {},
  }
  const cloned = cloneWorkerPersona(basePersona, 'assign-1', () => fakeClone, undefined, runId)
  assert.ok(cloned)
  cloned.clone.applySetCookie('https://app.example.test', [`sid=${clonedRotatedCookie}; Path=/; HttpOnly`])

  // Seal a derived capability through the composed vault (its scrub descriptors merge into the store's).
  store.vault.seal({ hopReceiptId: 'hop_sec', slot: 'tok', rawValue: sealedVaultToken, kind: 'header_secret' })

  // WeakMap non-serialization invariant: zero raw secrets appear in JSON, inspect, or keys
  const serialized = [
    JSON.stringify(store),
    JSON.stringify(store.vault),
    inspect(store),
    inspect(store.vault),
    JSON.stringify(Object.keys(store)),
  ].join('\n')
  for (const secret of [initialSecret, rotatedSecret, isoSecret, clonedRotatedCookie, sealedVaultToken]) {
    assert.equal(serialized.includes(secret), false, `secret leaked in serialized store: ${secret.slice(0, 12)}`)
  }

  // Rotation scrubbing: ALL historical, current, isolated, cloned-rotated, and sealed secrets are scrubbed
  const descriptors = store.scrubDescriptors()
  const sampleText = `init=${initialSecret} rot=${rotatedSecret} iso=${isoSecret} clone=${clonedRotatedCookie} cap=${sealedVaultToken}`
  const redacted = redact(sampleText, descriptors)
  for (const secret of [initialSecret, rotatedSecret, isoSecret, clonedRotatedCookie, sealedVaultToken]) {
    assert.equal(redacted.includes(secret), false, `secret was not scrubbed: ${secret.slice(0, 12)}`)
  }

  // Complete disposal via runAllRunDisposers(runId)
  assert.equal(getPrincipalCustodyStore(runId), store)
  const drain = runAllRunDisposers(runId)
  assert.equal(drain.errors.length, 0)
  assert.equal(getPrincipalCustodyStore(runId), undefined)
  assert.equal(store.getPrincipal('member_rot'), null)
  assert.equal(store.vault.list().length, 0)
  // Principal scrub history is cleared; revoked vault capabilities stay scrubbable by design.
  assert.deepEqual(store.scrubDescriptors().map(d => d.value), [sealedVaultToken])
  assert.equal(disposePrincipalCustodyStore(runId), false)
})

test('C1: lowercase passphrase persona credentials and long word-chain session values stay exact-scrubbed', () => {
  const store = new PrincipalCustodyStore({ runId: 'run-c1-wordchain' })
  const shortPassphrase = 'letmein'
  const longPassphrase = 'correct-horse-battery-staple'
  const sessionValue = 'quiet_meadow_river_lantern'
  const scrubToken = 'amber_harbor_willow_cascade'
  const rotatedCookie = 'silver_canyon_ember_orchid'
  store.registerPersona(makePersona({
    handle: 'member_words', privilege: 'member', authKind: 'login', secret: shortPassphrase,
    secretHistory: [longPassphrase],
    session: { headerType: 'bearer', value: sessionValue, adapterUsed: 'json', generation: 1, scrubTokens: [scrubToken] },
  }), 0)
  store.recordRotatedCloneCookies({ assignmentId: 'a1', personaHandle: 'member_words', setCookieLines: [`sid=${rotatedCookie}; Path=/`] })
  const values = new Set(store.scrubDescriptors().map(d => d.value))
  for (const secret of [shortPassphrase, longPassphrase, sessionValue, scrubToken, rotatedCookie]) {
    assert.ok(values.has(secret), `custodied word-chain credential must be exact-scrubbed: ${secret.slice(0, 6)}`)
  }
  // Short harvested enum values are still public structure on the derived tier.
  store.recordRotatedCloneCookies({ assignmentId: 'a1', personaHandle: 'member_words', setCookieLines: ['state=in_progress'] })
  assert.equal(new Set(store.scrubDescriptors().map(d => d.value)).has('in_progress'), false)
  store.dispose()
})

test('a worker copy of a renewed login whose end is not known never names the end of the login before it', t => {
  const runId = 'run-c1-renewed'
  t.after(() => disposePrincipalCustodyStore(runId))
  const store = getOrCreatePrincipalCustodyStore(runId)
  const first: MintedPersonaSession = { headerType: 'bearer', value: 'tok_first_login', adapterUsed: 'json', expiresAt: 1_700_000_000_000 }
  const persona = makePersona({ handle: 'renewed', authKind: 'login', session: first })
  const pool = new PersonaSessionPool()
  pool.register('renewed', { session: first, allowlist: persona.originAllowlist }, runId)
  const copyFor = (worker: string) =>
    cloneWorkerPersona(persona, worker, (h, id) => pool.clone(h, id, runId), h => pool.session(h, runId), runId)

  const before = copyFor('before')
  assert.equal(before?.persona.session?.expiresAt, 1_700_000_000_000)

  pool.rotate('renewed', { headerType: 'bearer', value: 'tok_renewed_login', adapterUsed: 'json' }, runId)
  assert.equal(before?.persona.session?.value, 'tok_renewed_login')
  assert.equal(before?.persona.session?.expiresAt, undefined)

  assert.ok(copyFor('after'))
  assert.equal(store.getPrincipal('clone:after:renewed')?.expiresAtMs, null)
})
