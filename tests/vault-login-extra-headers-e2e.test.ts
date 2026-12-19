/**
 * `--persona @<bundle>` -> vault login persona with post-login extra headers, end to end (hermetic, `$0`): a 0600
 * persona bundle carrying a `login` persona with a static `X-Workspace-Id` header, a `$ref(capture:...)` slot, and 24
 * host-marker private canaries loads through `loadPersonaSpecs`, lands in the vault with every canary intact, resolves
 * the capture slot against the minted session, registers every resolved header value as a secret needle, keeps the
 * session `Cookie` primary over colliding extras, and feeds the host mint ledger with tenant-bound canaries. The login
 * email counts toward the physical canary byte ceiling with explicit truncation telemetry. Unsafe bundles (non-0600,
 * symlink, broken last row) are rejected atomically, in-process and through the real `cli.ts`.
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { randomUUID } from 'node:crypto'
import { chmodSync, mkdtempSync, rmSync, symlinkSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join, resolve } from 'node:path'
import { test, type TestContext } from 'node:test'
import { cliPersonaCreateInput, loadPersonaSpecs } from '../scripts/lib/cli-persona-file.ts'
import { PRODUCTION_NODE_FLAGS } from '../scripts/runtime-profile.ts'
import { HOST_MARKER_RE } from '../src/domain/seed-recipe.ts'
import { LoginHeaderRefError } from '../src/server/boundary/custody/vault-login-headers.ts'
import {
  buildPersonaHeader,
  createProjectPersona,
  personaSecrets,
  resolveRunPersonas,
  writePersonaSessionFile,
  type MintedPersonaSession,
} from '../src/server/boundary/custody/vault.ts'
import { PERSONA_CANARY_MARKERS_MAX_BYTES } from '../src/server/run-safety-budgets.ts'
import { Store } from '../src/server/store.ts'
import { seedHostMintLedgerFromGrant } from '../src/server/verify/coding-prove/support/host-tenancy-helpers.ts'

const REPO_ROOT = resolve(import.meta.dirname, '..')
const ORIGIN = 'https://app.vault-bundle.example'
const PASSWORD = 'BundleLoginPass!9c2e71'
const WORKSPACE_ID = 'ws_static_7f3a9c21e4'
const CSRF = 'csrf_0d8b6e5a4c3f2a1b'
const SESSION_SID = 'sess_b7c1d9e3f5a7c9e1'
const EXTRA_AUTHORIZATION = 'Bearer extra_loses_to_primary_4d2c'
const CANARIES = Array.from(
  { length: 24 },
  (_, i) => `kovo_tc_${String(i).padStart(2, '0')}abcdefghijklmnop`,
)

function tmp(t: TestContext, prefix: string): string {
  const dir = mkdtempSync(join(tmpdir(), prefix))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  return dir
}

const loginPersona = (overrides: Record<string, unknown> = {}) => ({
  handle: 'org_a_owner',
  authKind: 'login',
  secret: PASSWORD,
  tenantRef: 'org-a',
  privilege: 'owner',
  originAllowlist: [ORIGIN],
  canaryMarkers: CANARIES,
  loginConfig: { adapter: 'json', loginUrl: `${ORIGIN}/api/login`, email: 'owner@org-a.example' },
  extraHeaders: {
    'X-Workspace-Id': WORKSPACE_ID,
    'X-CSRF-Token': '$ref(capture:csrftoken)',
    Cookie: 'extra_cookie=loses_to_session',
    Authorization: EXTRA_AUTHORIZATION,
  },
  ...overrides,
})

function writeBundle(t: TestContext, personas: unknown[], mode = 0o600): string {
  const path = join(tmp(t, 'kovo-vault-bundle-src-'), 'personas.json')
  writeFileSync(path, JSON.stringify({ version: 1, personas }), { mode })
  chmodSync(path, mode)
  return path
}

function project(t: TestContext): {
  storage: Store
  projectId: string
  events: Array<[string, Record<string, unknown>]>
} {
  const storage = new Store(tmp(t, 'kovo-vault-bundle-store-'))
  t.after(() => storage.close())
  const events: Array<[string, Record<string, unknown>]> = []
  const emit = storage.event.bind(storage)
  storage.event = (runId, kind, message, detail) => {
    events.push([kind, detail ?? {}])
    return emit(runId, kind, message, detail)
  }
  const { id: projectId } = storage.createProject({
    requestId: randomUUID(),
    name: 'vault bundle e2e',
    seeds: [ORIGIN],
    environment: 'public',
  })
  return { storage, projectId, events }
}

const session = (cookie: string): MintedPersonaSession => ({
  headerType: 'cookie',
  value: cookie,
  adapterUsed: 'json',
})

test('bundle login persona: 24 canaries intact, capture slot resolved, needles registered, primary Cookie wins', t => {
  const [parsed, ...rest] = loadPersonaSpecs(`@${writeBundle(t, [loginPersona()])}`, [], false)
  assert.equal(rest.length, 0)
  assert.ok(parsed && parsed.authKind === 'login')
  assert.deepEqual(parsed.canaryMarkers, CANARIES)
  assert.equal(parsed.headers?.['X-CSRF-Token'], '$ref(capture:csrftoken)')

  const { storage, projectId, events } = project(t)
  const created = createProjectPersona(
    storage,
    cliPersonaCreateInput(parsed, projectId),
    parsed.headers,
  )

  // Before any login: the persona carries templates, the capture slot is deferred (no session frame, no wire).
  const before = resolveRunPersonas(storage, projectId, [created.id]).get('org_a_owner')!
  assert.deepEqual(before.canaryMarkers, [...CANARIES, 'owner@org-a.example'])
  assert.equal(before.extraHeaders?.['X-Workspace-Id'], WORKSPACE_ID)
  assert.equal(buildPersonaHeader(before, ORIGIN), null)
  const deferred = events.filter(([kind]) => kind === 'vault.login_extra_headers.attached').at(-1)
  assert.equal(deferred?.[1].deferredCaptureHeaders, 1)

  writePersonaSessionFile(
    `${before.secretPath}.session`,
    session(`sid=${SESSION_SID}; csrftoken=${CSRF}`),
  )
  const grant = resolveRunPersonas(storage, projectId, [created.id])
  const persona = grant.get('org_a_owner')!
  const attached = events.filter(([kind]) => kind === 'vault.login_extra_headers.attached').at(-1)
  assert.deepEqual(
    { attached: attached?.[1].attached, deferred: attached?.[1].deferredCaptureHeaders },
    { attached: 2, deferred: 0 },
  )

  const wire = buildPersonaHeader(persona, ORIGIN)!
  const header = (name: string) =>
    Object.entries(wire).find(([key]) => key.toLowerCase() === name.toLowerCase())?.[1]
  assert.equal(header('X-Workspace-Id'), WORKSPACE_ID)
  assert.equal(header('X-CSRF-Token'), CSRF)
  assert.match(header('Cookie') ?? '', new RegExp(`sid=${SESSION_SID}`))
  assert.ok(
    !(header('Cookie') ?? '').includes('loses_to_session'),
    'extra Cookie never reaches the wire',
  )
  assert.equal(
    header('Authorization'),
    undefined,
    'extra Authorization never displaces the session credential',
  )

  const needles = new Set(personaSecrets(grant).map(entry => entry.value))
  for (const value of [WORKSPACE_ID, CSRF, PASSWORD])
    assert.ok(needles.has(value), 'resolved header is a needle')

  const ledger = seedHostMintLedgerFromGrant(grant)
  // The appended login email is a canary marker but not a host-minted seed: skipped silently, never seeded.
  assert.deepEqual(ledger.dropped, [])
  assert.ok(!ledger.mints.some(record => record.canary.toLowerCase() === 'owner@org-a.example'))
  assert.equal(ledger.mints.length, CANARIES.length)
  for (const record of ledger.mints) {
    assert.ok(HOST_MARKER_RE.test(record.canary))
    assert.deepEqual([record.ownerPersona, record.ownerTenant], ['org_a_owner', 'org-a'])
  }

  // A session without the captured value fails closed on the wire instead of sending an unresolved slot.
  writePersonaSessionFile(`${before.secretPath}.session`, session(`sid=${SESSION_SID}`))
  const stale = resolveRunPersonas(storage, projectId, [created.id]).get('org_a_owner')!
  assert.throws(
    () => buildPersonaHeader(stale, ORIGIN),
    (err: unknown) => err instanceof LoginHeaderRefError && err.code === 'unresolved_capture_ref',
  )
})

test('stale session missing a capture never deadlocks persona resolution; re-login recovers', t => {
  const [parsed] = loadPersonaSpecs(`@${writeBundle(t, [loginPersona()])}`, [], false)
  assert.ok(parsed && parsed.authKind === 'login')
  const { storage, projectId, events } = project(t)
  const created = createProjectPersona(
    storage,
    cliPersonaCreateInput(parsed, projectId),
    parsed.headers,
  )
  const sessionPath = `${resolveRunPersonas(storage, projectId, [created.id]).get('org_a_owner')!.secretPath}.session`
  writePersonaSessionFile(sessionPath, session(`sid=${SESSION_SID}`))

  // Resolution (run start, refresher reload, persona-edit snapshot) and the redaction keyring both survive.
  const grant = resolveRunPersonas(storage, projectId, [created.id])
  const stale = grant.get('org_a_owner')!
  const needles = new Set(personaSecrets(grant).map(entry => entry.value))
  assert.ok(needles.has(WORKSPACE_ID) && needles.has(PASSWORD) && needles.has(SESSION_SID))
  const telemetry = events.filter(([kind]) => kind === 'vault.login_extra_headers.attached').at(-1)
  assert.deepEqual(telemetry?.[1].unresolvedCaptureRefs, [
    { header: 'X-CSRF-Token', capture: 'csrftoken' },
  ])
  assert.equal(telemetry?.[1].attached, 1)
  assert.ok(!JSON.stringify(telemetry).includes(SESSION_SID), 'telemetry is value-free')

  // The wire stays fail-closed: no literal `$ref(...)` and no header without its capture.
  assert.throws(
    () => buildPersonaHeader(stale, ORIGIN),
    (err: unknown) =>
      err instanceof LoginHeaderRefError &&
      err.code === 'unresolved_capture_ref' &&
      err.capture === 'csrftoken',
  )

  // Re-login writes a fresh session carrying the capture: the same resolved persona frames again.
  writePersonaSessionFile(sessionPath, session(`sid=${SESSION_SID}; csrftoken=${CSRF}`))
  const wire = buildPersonaHeader(stale, ORIGIN)!
  assert.equal(
    Object.entries(wire).find(([key]) => key.toLowerCase() === 'x-csrf-token')?.[1],
    CSRF,
  )
  const recovered = events.length
  resolveRunPersonas(storage, projectId, [created.id])
  const after = events
    .slice(recovered)
    .find(([kind]) => kind === 'vault.login_extra_headers.attached')
  assert.deepEqual(after?.[1].unresolvedCaptureRefs, [])
})

test('capture-slot extras bind to the live session: late login, rotation, and worker clones', t => {
  const [parsed] = loadPersonaSpecs(`@${writeBundle(t, [loginPersona()])}`, [], false)
  assert.ok(parsed && parsed.authKind === 'login')
  const { storage, projectId } = project(t)
  const created = createProjectPersona(
    storage,
    cliPersonaCreateInput(parsed, projectId),
    parsed.headers,
  )
  const wireHeader = (wire: Record<string, string> | null, name: string) =>
    Object.entries(wire ?? {}).find(([key]) => key.toLowerCase() === name.toLowerCase())?.[1]

  // Resolved before any login (the auth-probe order), then the SAME object gains a session.
  const grant = resolveRunPersonas(storage, projectId, [created.id])
  const persona = grant.get('org_a_owner')!
  const sessionPath = `${persona.secretPath}.session`
  writePersonaSessionFile(sessionPath, session(`sid=${SESSION_SID}; csrftoken=${CSRF}`))
  const first = buildPersonaHeader(persona, ORIGIN)
  assert.equal(wireHeader(first, 'X-CSRF-Token'), CSRF, 'slotted extra rides the late session')
  assert.equal(wireHeader(first, 'X-Workspace-Id'), WORKSPACE_ID)

  // Rotation: the next session's capture replaces the old value on the wire and in the needles.
  const rotated = 'csrf_rotated_9e8d7c6b5a4f'
  writePersonaSessionFile(sessionPath, session(`sid=sess_rotated_1a2b3c4d; csrftoken=${rotated}`))
  const second = buildPersonaHeader(persona, ORIGIN)
  assert.equal(wireHeader(second, 'X-CSRF-Token'), rotated, 'no stale capture after rotation')
  assert.ok(new Set(personaSecrets(grant).map(entry => entry.value)).has(rotated))

  // Worker clone with a live pool session: extras follow the clone's session, not the bootstrap one.
  const pooled = 'csrf_pool_lane_3c2b1a0f9e8d'
  const clone = {
    ...persona,
    sessionPath: undefined,
    sessionMtimeMs: undefined,
    sessionIno: undefined,
    session: session(`sid=sess_pool_5e6f7a8b; csrftoken=${pooled}`),
  }
  assert.equal(wireHeader(buildPersonaHeader(clone, ORIGIN), 'X-CSRF-Token'), pooled)
})

test('login email counts toward the physical canary byte ceiling with truncation telemetry', t => {
  const full = Array.from({ length: 16 }, () => '€'.repeat(160))
  assert.equal(Buffer.byteLength(full.join('')), PERSONA_CANARY_MARKERS_MAX_BYTES)
  const [parsed] = loadPersonaSpecs(
    `@${writeBundle(t, [loginPersona({ canaryMarkers: full, extraHeaders: {} })])}`,
    [],
    false,
  )
  const { storage, projectId, events } = project(t)
  const created = createProjectPersona(
    storage,
    cliPersonaCreateInput(parsed!, projectId),
    parsed!.headers,
  )
  const stored = resolveRunPersonas(storage, projectId, [created.id]).get('org_a_owner')!
  assert.deepEqual(stored.canaryMarkers, full, 'the email that would overflow is not stored')
  const truncation = events.find(([kind]) => kind === 'persona.canary_markers.truncated')
  assert.equal(truncation?.[1].truncatedCount, 1)
  assert.equal(truncation?.[1].source, 'login_email')

  const over = [...full, 'kovo_tc_one_more_marker_abcdef']
  assert.throws(
    () =>
      loadPersonaSpecs(`@${writeBundle(t, [loginPersona({ canaryMarkers: over })])}`, [], false),
    /over the \d+-byte ceiling \(1 marker\(s\) would not fit\)/,
  )
})

test('unsafe bundles are rejected atomically with value-free errors', t => {
  assert.throws(
    () => loadPersonaSpecs(`@${writeBundle(t, [loginPersona()], 0o644)}`, [], false),
    /Persona bundle rejected \(unsafe_mode\)/,
  )
  const target = writeBundle(t, [loginPersona()])
  const link = join(tmp(t, 'kovo-vault-bundle-link-'), 'link.json')
  symlinkSync(target, link)
  assert.throws(
    () => loadPersonaSpecs(`@${link}`, [], false),
    /Persona bundle rejected \(symlink\)/,
  )

  const brokenLast = {
    ...loginPersona({ handle: 'org_b_owner' }),
    extraHeaders: { 'X-Bad': '$ref(capture:' },
  }
  let loaded: unknown = null
  assert.throws(
    () => {
      loaded = loadPersonaSpecs(`@${writeBundle(t, [loginPersona(), brokenLast])}`, [], false)
    },
    (err: Error) => {
      assert.match(err.message, /Persona bundle rejected \(invalid_entry\)/)
      assert.ok(!err.message.includes(PASSWORD), err.message)
      return true
    },
  )
  assert.equal(loaded, null, 'no persona loads from a bundle with a broken last row')
})

test('real cli.ts: symlinked and group-readable bundles exit 1 before any scan, stderr secret-free', t => {
  const link = join(tmp(t, 'kovo-vault-bundle-cli-'), 'link.json')
  symlinkSync(writeBundle(t, [loginPersona()]), link)
  for (const [bundle, code] of [
    [link, 'symlink'],
    [writeBundle(t, [loginPersona()], 0o640), 'unsafe_mode'],
  ] as const) {
    const res = spawnSync(
      process.execPath,
      [
        ...PRODUCTION_NODE_FLAGS,
        'scripts/cli.ts',
        'scan',
        '--origin',
        ORIGIN,
        '--persona',
        `@${bundle}`,
      ],
      { cwd: REPO_ROOT, encoding: 'utf8', timeout: 20_000 },
    )
    assert.equal(res.status, 1, res.stderr)
    assert.match(res.stderr, new RegExp(`Persona bundle rejected \\(${code}\\)`))
    for (const out of [res.stderr, res.stdout]) {
      assert.ok(
        !out.includes(PASSWORD) && !out.includes(WORKSPACE_ID),
        'no credential bytes on stdio',
      )
    }
  }
})
