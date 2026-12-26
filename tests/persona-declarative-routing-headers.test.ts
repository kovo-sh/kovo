/**
 * Operator-declared persona `routingHeaders`: a shared platform tenant selector (`X-Tenant-Id: default`) is sent on
 * every persona's wire requests, never registered as an exact-secret needle, and replayed on anonymous controls, while
 * each persona keeps its own office `tenantRef` (`branch-a` / `branch-b`) for cross-office isolation. Every
 * `extraHeaders` value stays a fail-closed `primary_credential` needle, and a credential-bearing name declared as a
 * routing header fails closed at load time.
 */
import { custodyHeaderMap } from '../src/server/boundary/custody/vault-bundle.ts'
import { requireCanonicalOrigin } from '../src/server/core/ports/floor-and-load.ts'
import assert from 'node:assert/strict'
import { randomBytes, randomUUID } from 'node:crypto'
import { existsSync, mkdtempSync, rmSync, statSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test } from 'node:test'
import type { TestContext } from 'node:test'

import {
  cliPersonaCreateInput,
  loadPersonaFile,
  loadPersonaSpecs,
} from '../scripts/lib/cli-persona-file.ts'
import { normalizePersonaRoutingHeaders } from '../src/server/boundary/custody/persona-routing-headers.ts'
import {
  buildPersonaHeader,
  createProjectPersona,
  resolveRunPersonas,
} from '../src/server/boundary/custody/vault.ts'
import {
  createSecretNeedleBuilder,
  personaRoutingHeaders,
} from '../src/server/boundary/custody/vault-secret-needles.ts'
import type { ResolvedPersona } from '../src/server/boundary/custody/vault-types.ts'
import { redactSecrets } from '../src/server/boundary/egress/sanitizer.ts'
import { attestedAnonReplayHeaders } from '../src/server/boundary/transport/broker-request-send.ts'
import type { WireCredentialProvenance } from '../src/server/core/ports/kernel-host-ports.ts'
import { AUTH_OR_BYPASS_HEADER_RE } from '../src/server/proof-kernel/reflection.ts'
import { Store } from '../src/server/store.ts'

const ORIGIN = requireCanonicalOrigin('https://app.routing.example')
/** A shared platform tenant selector outside the kernel's anon-strip bypass grammar (`x-tenant-*` is stripped). */
const TENANT_HEADER = 'Platform-TenantId'

function persona(
  handle: string,
  tenantRef: string,
  over: Partial<ResolvedPersona> = {},
): ResolvedPersona {
  return {
    id: `p-${handle}`,
    handle,
    roleLabel: handle,
    tenantRef,
    originAllowlist: [ORIGIN],
    authKind: 'bearer',
    headerName: null,
    secret: `tok_${randomBytes(16).toString('hex')}`,
    canaryMarkers: [],
    routingHeaders: custodyHeaderMap({ [TENANT_HEADER]: 'default' }),
    ...over,
  }
}

function needles(p: ResolvedPersona) {
  const builder = createSecretNeedleBuilder()
  builder.addPersona(p, { refreshFromDisk: false })
  return builder.build()
}

function tempDir(t: TestContext, prefix: string): string {
  const dir = mkdtempSync(join(tmpdir(), prefix))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  return dir
}

test('declared routing header is attested, never a needle, and replays on anon controls across offices', () => {
  for (const p of [persona('principal_a', 'branch-a'), persona('principal_b', 'branch-b')]) {
    assert.deepEqual(personaRoutingHeaders(p), {
      'platform-tenantid': { source: 'declared_routing', value: 'default' },
    })
    const built = needles(p)
    assert.ok(
      !built.some(n => n.value === 'default'),
      `${p.handle}: routing value registered as a needle`,
    )
    const text = 'tenant default; pageSize=default'
    assert.equal(redactSecrets(text, built), text)

    const provenance: WireCredentialProvenance = {
      authenticated: true,
      source: 'persona_vault',
      sources: ['persona_vault'],
      personaHandle: p.handle,
      session: null,
      headerNames: ['authorization', 'platform-tenantid'],
      cookieNames: [],
      vaultCookieNames: [],
      jarCookieNames: [],
      vaultHeaderNames: ['authorization', 'platform-tenantid'],
      callerAuthHeaderNames: [],
      authMutated: false,
    }
    const out = attestedAnonReplayHeaders(
      { Accept: 'application/json' },
      {
        wireCredentialProvenance: provenance,
        requestHeaders: {
          authorization: `[persona:${p.handle}:secret]`,
          'platform-tenantid': 'default',
        },
      },
      AUTH_OR_BYPASS_HEADER_RE,
      personaRoutingHeaders(p),
    )
    assert.deepEqual(out.headers, { Accept: 'application/json', 'platform-tenantid': 'default' })
  }
})

test('X-Tenant-Id routing value is never scrubbed; the kernel bypass grammar still strips it from anon controls', () => {
  const p = persona('principal_a', 'branch-a', {
    routingHeaders: custodyHeaderMap({ 'X-Tenant-Id': 'default' }),
  })
  assert.deepEqual(personaRoutingHeaders(p), {
    'x-tenant-id': { source: 'declared_routing', value: 'default' },
  })
  assert.ok(!needles(p).some(n => n.value === 'default'))
  const out = attestedAnonReplayHeaders(
    { 'X-Tenant-Id': 'default' },
    undefined,
    AUTH_OR_BYPASS_HEADER_RE,
    personaRoutingHeaders(p),
  )
  assert.deepEqual(out.headers, {})
})

test('extraHeaders values stay primary_credential needles beside declared routing headers', () => {
  const p = persona('principal_a', 'branch-a', {
    extraHeaders: custodyHeaderMap({ 'X-Partner-Pin': '1234' }),
  })
  const built = needles(p)
  assert.ok(
    built.some(n => n.value === '1234'),
    'extra-header PIN not registered',
  )
  assert.ok(!built.some(n => n.value === 'default'))
  assert.equal(
    redactSecrets('pin=1234 tenant=default', built),
    `pin=[persona:principal_a:secret] tenant=default`,
  )
  // An undeclared extra header is never attested as routing, so the anon control strips it.
  assert.deepEqual(personaRoutingHeaders(p), {
    'platform-tenantid': { source: 'declared_routing', value: 'default' },
  })
})

test('credential-bearing routing header names fail closed at validation and CLI load time', t => {
  for (const name of ['Authorization', 'Cookie', 'cookie', 'X-Api-Key']) {
    assert.throws(
      () =>
        normalizePersonaRoutingHeaders({ [name]: 'default' }, { authKind: 'bearer' }, undefined),
      /carries credentials/,
    )
  }
  assert.throws(
    () =>
      normalizePersonaRoutingHeaders(
        { 'X-Org-Key': 'v' },
        { authKind: 'header', headerName: 'X-Org-Key' },
        {},
      ),
    /carries credentials/,
  )
  assert.throws(
    () =>
      normalizePersonaRoutingHeaders({ 'X-Pin': 'v' }, { authKind: 'bearer' }, { 'x-pin': '1234' }),
    /also declared in "headers"/,
  )

  const dir = tempDir(t, 'kovo-routing-cli-')
  for (const name of ['Authorization', 'Cookie']) {
    const path = join(dir, `${name}.json`)
    writeFileSync(
      path,
      JSON.stringify({ secret: 's3cr3t-token', routingHeaders: { [name]: 'x' } }),
      { mode: 0o600 },
    )
    assert.throws(() => loadPersonaFile(`owner:${path}`, [ORIGIN], false), /carries credentials/)
  }
})

test('CLI routingHeaders persist in an owner-only sidecar and ride the persona wire frame', t => {
  const dir = tempDir(t, 'kovo-routing-vault-')
  const storage = new Store(dir)
  t.after(() => storage.close())
  const { id: projectId } = storage.createProject({
    requestId: randomUUID(),
    name: 'Routing',
    seeds: [ORIGIN],
    environment: 'public',
  })
  const ids: string[] = []
  for (const [handle, tenantRef] of [
    ['principal_a', 'branch-a'],
    ['principal_b', 'branch-b'],
  ] as const) {
    const file = join(dir, `${handle}.json`)
    writeFileSync(
      file,
      JSON.stringify({
        secret: `tok_${randomBytes(16).toString('hex')}`,
        tenantRef,
        headers: { 'X-Partner-Pin': '1234' },
        routingHeaders: { [TENANT_HEADER]: 'default' },
      }),
      { mode: 0o600 },
    )
    const parsed = loadPersonaFile(`${handle}:${file}`, [ORIGIN], false)
    assert.deepEqual(parsed.routingHeaders, { [TENANT_HEADER]: 'default' })
    ids.push(
      createProjectPersona(
        storage,
        cliPersonaCreateInput(parsed, projectId),
        parsed.headers,
        parsed.routingHeaders,
      ).id,
    )
  }
  const resolved = resolveRunPersonas(storage, projectId, ids)
  for (const [handle, tenantRef] of [
    ['principal_a', 'branch-a'],
    ['principal_b', 'branch-b'],
  ] as const) {
    const p = resolved.get(handle)
    assert.ok(p?.secretPath)
    assert.equal(p.tenantRef, tenantRef)
    const sidecar = `${p.secretPath}.routing`
    assert.ok(existsSync(sidecar))
    assert.equal(statSync(sidecar).mode & 0o777, 0o600)
    const wire = buildPersonaHeader(p, ORIGIN)
    assert.equal(wire?.[TENANT_HEADER], 'default')
    assert.equal(wire?.['X-Partner-Pin'], '1234')
    assert.match(wire?.Authorization ?? '', /^Bearer tok_/)
    assert.deepEqual(personaRoutingHeaders(p), {
      'platform-tenantid': { source: 'declared_routing', value: 'default' },
    })
    assert.ok(!needles(p).some(n => n.value === 'default'))
    assert.ok(needles(p).some(n => n.value === '1234'))
  }
})

test('CLI persona file and @bundle forward parentTenantRef into vault custody (HQ ancestry parity with UI/RPC)', t => {
  const dir = tempDir(t, 'kovo-parent-tenant-')
  const storage = new Store(dir)
  t.after(() => storage.close())
  const { id: projectId } = storage.createProject({
    requestId: randomUUID(),
    name: 'ParentTenant',
    seeds: [ORIGIN],
    environment: 'public',
  })
  const file = join(dir, 'hq_branch.json')
  const secret = (): string => `tok_${randomBytes(16).toString('hex')}`
  writeFileSync(
    file,
    JSON.stringify({ secret: secret(), tenantRef: 'branch-a', parentTenantRef: ' hq ' }),
    { mode: 0o600 },
  )
  const bundle = join(dir, 'bundle.json')
  writeFileSync(
    bundle,
    JSON.stringify({
      version: 1,
      personas: [
        {
          handle: 'bundle_branch',
          authKind: 'bearer',
          secret: secret(),
          tenantRef: 'branch-b',
          parentTenantRef: 'hq',
          originAllowlist: [ORIGIN],
        },
        {
          handle: 'bundle_root',
          authKind: 'bearer',
          secret: secret(),
          tenantRef: 'hq',
          originAllowlist: [ORIGIN],
        },
      ],
    }),
    { mode: 0o600 },
  )
  const parsed = [
    loadPersonaFile(`file_branch:${file}`, [ORIGIN], false),
    ...loadPersonaSpecs(`@${bundle}`, [ORIGIN], false),
  ]
  assert.deepEqual(
    parsed.map(p => [p.handle, cliPersonaCreateInput(p, projectId).parentTenantRef ?? null]),
    [
      ['file_branch', 'hq'],
      ['bundle_branch', 'hq'],
      ['bundle_root', null],
    ],
  )
  const ids = parsed.map(p => createProjectPersona(storage, cliPersonaCreateInput(p, projectId)).id)
  const resolved = resolveRunPersonas(storage, projectId, ids)
  assert.equal(resolved.get('file_branch')?.parentTenantRef, 'hq')
  assert.equal(resolved.get('bundle_branch')?.parentTenantRef, 'hq')
  assert.equal(resolved.get('bundle_root')?.parentTenantRef ?? null, null)

  const bad = join(dir, 'bad.json')
  writeFileSync(bad, JSON.stringify({ secret: secret(), parentTenantRef: 7 }), { mode: 0o600 })
  assert.throws(() => loadPersonaFile(`bad:${bad}`, [ORIGIN], false), /"parentTenantRef" must be/)
})
