import { custodyHeaderMap } from '../src/server/boundary/custody/vault-bundle.ts'
import { requireCanonicalOrigin } from '../src/server/core/ports/floor-and-load.ts'
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import { describe, it } from 'node:test'
import { createPersona, updatePersona } from '../src/domain/persona.ts'
import { normalizePersonaExtraHeaders } from '../src/server/boundary/custody/persona-extra-headers.ts'
import type { MintedPersonaSession, ResolvedPersona } from '../src/server/boundary/custody/vault.ts'
import { buildPersonaHeader } from '../src/server/boundary/custody/vault-credential-files.ts'
import {
  LoginHeaderRefError,
  resolvePostLoginHeaders,
} from '../src/server/boundary/custody/vault-login-headers.ts'
import {
  enforcePersonaCanaryByteCeiling,
  PERSONA_CANARY_MARKERS_MAX_BYTES,
} from '../src/server/run-safety-budgets.ts'

const ORIGIN = requireCanonicalOrigin('https://app.example.test')
const markers = (count: number, text: (i: number) => string) =>
  Array.from({ length: count }, (_, i) => text(i))
const createInput = (canaryMarkers: string[]) => ({
  requestId: randomUUID(),
  projectId: randomUUID(),
  handle: 'alice',
  roleLabel: 'Alice',
  originAllowlist: [ORIGIN],
  authKind: 'bearer' as const,
  secret: 'tok_alice',
  canaryMarkers,
})

describe('persona canary byte ceiling', () => {
  it('keeps every one of 24+ ordinary markers (no count slice)', () => {
    const list = markers(32, i => `canary-alice-${String(i).padStart(3, 'x')}-marker`)
    const result = enforcePersonaCanaryByteCeiling(list)
    assert.deepEqual(result.markers, list)
    assert.equal(result.truncatedCount, 0)
    assert.equal(result.totalBytes, list.join('').length)
    assert.deepEqual(createPersona.parse(createInput(list)).canaryMarkers, list)
  })

  it('still accepts the worst-case UTF-8 envelope of the retired 16 x shortText count cap', () => {
    const list = markers(16, () => '€'.repeat(160))
    const result = enforcePersonaCanaryByteCeiling(list)
    assert.equal(result.totalBytes, PERSONA_CANARY_MARKERS_MAX_BYTES)
    assert.equal(result.truncatedCount, 0)
    assert.equal(createPersona.safeParse(createInput(list)).success, true)
  })

  it('reports explicit truncation telemetry past the ceiling and rejects the list', () => {
    const list = markers(51, i => `${String(i).padStart(2, '0')}${'m'.repeat(158)}`)
    const result = enforcePersonaCanaryByteCeiling(list)
    assert.equal(result.markers.length, PERSONA_CANARY_MARKERS_MAX_BYTES / 160)
    assert.deepEqual(result.markers, list.slice(0, result.markers.length))
    assert.equal(result.truncatedCount, list.length - result.markers.length)
    assert.ok(result.truncatedCount > 0)
    assert.equal(result.totalBytes, list.length * 160)

    const parsed = updatePersona.safeParse({ ...createInput(list), personaId: randomUUID() })
    assert.equal(parsed.success, false)
    const issues = parsed.error?.issues ?? []
    assert.deepEqual(
      issues.map(issue => issue.path),
      [['canaryMarkers']],
    )
    const message = issues[0]?.message ?? ''
    assert.match(message, new RegExp(`${result.truncatedCount} marker\\(s\\) would not fit`))
    assert.match(message, new RegExp(`total ${result.totalBytes} UTF-8 bytes`))
  })
})

function loginPersona(
  session: MintedPersonaSession,
  extraHeaders?: Record<string, string>,
): ResolvedPersona {
  return {
    id: 'p_login',
    handle: 'login-alice',
    roleLabel: 'Alice',
    originAllowlist: [ORIGIN],
    authKind: 'login',
    headerName: null,
    secret: '',
    canaryMarkers: [],
    session,
    ...(extraHeaders ? { extraHeaders: custodyHeaderMap(extraHeaders) } : {}),
  }
}

describe('login persona extra headers', () => {
  it('carries post-login extra headers beside a cookie session; the session cookie wins collisions', () => {
    const persona = loginPersona(
      { headerType: 'cookie', value: 'sid=session-cookie', adapterUsed: 'json' },
      {
        'X-Workspace-Id': 'ws_alice',
        cookie: 'sid=operator-cookie',
        Authorization: 'Bearer operator-token',
      },
    )
    assert.deepEqual(buildPersonaHeader(persona, ORIGIN), {
      'X-Workspace-Id': 'ws_alice',
      Cookie: 'sid=session-cookie',
    })
  })

  it('keeps the bearer session Authorization over a colliding extra header', () => {
    const persona = loginPersona(
      { headerType: 'bearer', value: 'session-jwt', adapterUsed: 'json' },
      { authorization: 'Bearer operator-token', 'X-Workspace-Id': 'ws_alice' },
    )
    assert.deepEqual(buildPersonaHeader(persona, ORIGIN), {
      'X-Workspace-Id': 'ws_alice',
      Authorization: 'Bearer session-jwt',
    })
  })

  it('lets an operator extra header replace a captured non-credential bundle header', () => {
    const persona = loginPersona(
      {
        headerType: 'cookie',
        value: 'sid=legacy',
        adapterUsed: 'browser_session',
        bundle: { headers: { 'x-workspace-id': 'ws_captured', 'X-Csrf': 'csrf-1' }, cookies: [] },
      },
      { 'X-Workspace-Id': 'ws_operator' },
    )
    const headers = buildPersonaHeader(persona, ORIGIN) ?? {}
    assert.equal(headers['X-Workspace-Id'], 'ws_operator')
    assert.equal(headers['x-workspace-id'], undefined)
    assert.equal(headers['X-Csrf'], 'csrf-1')
  })

  it('fails closed on an unresolved capture slot instead of sending the literal $ref', () => {
    const persona = loginPersona(
      { headerType: 'cookie', value: 'sid=session-cookie', adapterUsed: 'json' },
      { 'X-Workspace-Id': '$ref(capture:workspace_id)' },
    )
    assert.throws(
      () => buildPersonaHeader(persona, ORIGIN),
      (err: unknown) =>
        err instanceof LoginHeaderRefError &&
        err.code === 'unresolved_capture_ref' &&
        err.header === 'X-Workspace-Id',
    )
  })

  it('keeps a custom-header session credential over a colliding extra header', () => {
    const persona = loginPersona(
      { headerType: 'header', value: 'session-key', adapterUsed: 'json' },
      { 'x-api-key': 'operator-key', 'X-Workspace-Id': 'ws_alice' },
    )
    assert.deepEqual(buildPersonaHeader(persona, ORIGIN), {
      'X-Workspace-Id': 'ws_alice',
      'X-Api-Key': 'session-key',
    })
  })

  it('never takes Cookie or Authorization from extras, even when the session does not carry them', () => {
    const resolved = resolvePostLoginHeaders({
      extraHeaders: { cookie: 'sid=operator', 'X-Workspace-Id': 'ws_alice' },
      captures: {},
      primaryHeaders: { Authorization: 'Bearer session-jwt' },
    })
    assert.deepEqual(resolved.headers, {
      'X-Workspace-Id': 'ws_alice',
      Authorization: 'Bearer session-jwt',
    })
  })

  it('attaches nothing without a minted session or outside the origin allowlist', () => {
    const persona = loginPersona(
      { headerType: 'cookie', value: 'sid=s', adapterUsed: 'json' },
      { 'X-Workspace-Id': 'ws' },
    )
    assert.equal(
      buildPersonaHeader(persona, requireCanonicalOrigin('https://other.example.test')),
      null,
    )
    persona.session = null
    assert.equal(buildPersonaHeader(persona, ORIGIN), null)
  })

  it('accepts login extra headers at write time and leaves credential collisions to the frame', () => {
    for (const name of ['Cookie', 'authorization']) {
      assert.deepEqual(normalizePersonaExtraHeaders({ [name]: 'v' }, { authKind: 'login' }), {
        [name]: 'v',
      })
    }
    assert.deepEqual(
      normalizePersonaExtraHeaders({ 'X-Workspace-Id': 'ws_alice' }, { authKind: 'login' }),
      {
        'X-Workspace-Id': 'ws_alice',
      },
    )
  })
})
