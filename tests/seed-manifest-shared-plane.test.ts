/**
 * `/kovo-shared/seed-manifest.json`: the live seam publishes a lab run's seed manifest as a canary-free, host-field-free
 * projection on the run-shared plane (black-box seam surface here), fails closed on any host canary marker before a
 * write, and leaves every session-opening input (plane facts line, README, surface snapshot) byte-identical.
 */
import assert from 'node:assert/strict'
import { existsSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test } from 'node:test'
import { createSeamSurface } from '../src/server/engine/coding-swarm/seam-surface.ts'
import {
  SEED_MANIFEST_FILE,
  renderSharedPlaneReadme,
} from '../src/server/engine/coding-swarm/shared-plane-readme.ts'
import {
  countHostMarkers,
  renderSharedPlaneFacts,
  SeedManifestRefusal,
  type SeedManifest,
} from '../src/server/engine/coding-swarm/shared-plane-surface.ts'
import { HOST_MARKER_RE } from '../src/server/verify/coding-prove/support/host-persona-directory.ts'

const CANARY = 'kovo_tc_a1b2c3d4e5f6a7b8c9d0'
const PUBLISHED_EVENT = 'seam.shared_plane.seed_manifest_published'

/** A host-side manifest: worker-visible fields plus host-only ones (secrets, canary markers, cross-tenant answers). */
function hostManifest(): SeedManifest {
  const personas = [
    {
      handle: 'alpha_owner',
      tenantRef: 'tenant-a',
      roleLabel: 'owner',
      privilege: 'admin' as const,
      authKind: 'cookie' as const,
      secret: 'session=very-secret-cookie',
      canaryMarkers: [CANARY],
    },
    {
      handle: 'beta_member',
      tenantRef: 'tenant-b',
      roleLabel: 'member',
      privilege: 'member' as const,
      authKind: 'bearer' as const,
      secret: 'Bearer very-secret-token',
      canaryMarkers: [],
    },
  ]
  const objects = [
    {
      slot: 'doc_a',
      ownerHandle: 'alpha_owner',
      tenantRef: 'tenant-a',
      visibility: 'private' as const,
      objectId: 'obj-1001',
      readPath: '/api/docs/obj-1001',
      uses: ['read', 'update'],
      foreignReadAtSeed: { beta_member: 200 },
      canary: CANARY,
    },
    {
      slot: 'doc_b',
      ownerHandle: 'beta_member',
      tenantRef: 'tenant-b',
      visibility: 'shared' as const,
      objectId: 'obj-2002',
      readPath: '/api/docs/obj-2002',
      uses: ['read'],
      foreignReadAtSeed: { alpha_owner: 403 },
    },
  ]
  const manifest = {
    personas,
    objects,
    featureFlags: ['signup_open'],
    mockServices: ['mock-idp', 'mock-smtp', 'kovo-ext'],
    recipePinDigest: 'sha256:0f1e2d3c',
    hostTelemetry: { seededAtMs: 1 },
  }
  return manifest
}

function seed(dir: string, seedManifest: SeedManifest | null) {
  const counters = new Map<string, number>()
  const surface = createSeamSurface({
    repoRoot: null,
    listTemplates: () => [],
    rolePairs: () => [],
    bump: (name, delta = 1) => counters.set(name, (counters.get(name) ?? 0) + delta),
    externalReport: null,
    seedManifest,
  })
  const shared = join(dir, 'shared')
  mkdirSync(shared, { recursive: true })
  return { surface, shared, counters, run: () => surface.seedSharedPlane(shared) }
}

const keysOf = (v: unknown): string[] =>
  v === null || typeof v !== 'object'
    ? []
    : Object.entries(v).flatMap(([k, x]) => [...(Array.isArray(v) ? [] : [k]), ...keysOf(x)])

test('publishes the canary-free seed manifest projection on the plane', () => {
  const dir = mkdtempSync(join(tmpdir(), 'seed-manifest-'))
  try {
    const s = seed(dir, hostManifest())
    s.run()
    const body = readFileSync(join(s.shared, SEED_MANIFEST_FILE), 'utf8')
    const published = JSON.parse(body) as SeedManifest
    assert.deepEqual(
      published.personas.map(p => [p.handle, p.tenantRef, p.roleLabel, p.privilege, p.authKind]),
      [
        ['alpha_owner', 'tenant-a', 'owner', 'admin', 'cookie'],
        ['beta_member', 'tenant-b', 'member', 'member', 'bearer'],
      ],
    )
    assert.deepEqual(
      published.objects.map(o => [o.slot, o.ownerHandle, o.tenantRef, o.visibility, o.objectId]),
      [
        ['doc_a', 'alpha_owner', 'tenant-a', 'private', 'obj-1001'],
        ['doc_b', 'beta_member', 'tenant-b', 'shared', 'obj-2002'],
      ],
    )
    assert.deepEqual(published.mockServices, ['mock-idp', 'mock-smtp', 'kovo-ext'])
    assert.equal(published.recipePinDigest, 'sha256:0f1e2d3c')
    assert.ok((s.counters.get(PUBLISHED_EVENT) ?? 0) > 0)
    // Zero host markers, zero cross-tenant answers, zero secrets / host-only fields.
    assert.equal(countHostMarkers(body), 0)
    assert.equal(body.split(/[^A-Za-z0-9_-]+/).filter(t => HOST_MARKER_RE.test(t)).length, 0)
    const keys = keysOf(published)
    for (const hostOnly of [
      'foreignReadAtSeed',
      'secret',
      'canaryMarkers',
      'canary',
      'hostTelemetry',
    ])
      assert.ok(!keys.includes(hostOnly), hostOnly)
    assert.ok(!body.includes('very-secret'))
  } finally {
    rmSync(dir, { recursive: true, force: true })
  }
})

test('a host canary marker in any published field fails closed before any write', () => {
  const leaks: Array<[string, (m: SeedManifest) => SeedManifest]> = [
    ['handle', m => ({ ...m, personas: [{ ...m.personas[0]!, handle: CANARY }] })],
    ['persona tenantRef', m => ({ ...m, personas: [{ ...m.personas[0]!, tenantRef: CANARY }] })],
    ['roleLabel', m => ({ ...m, personas: [{ ...m.personas[0]!, roleLabel: `role-${CANARY}` }] })],
    ['slot', m => ({ ...m, objects: [{ ...m.objects[0]!, slot: CANARY }] })],
    ['ownerHandle', m => ({ ...m, objects: [{ ...m.objects[0]!, ownerHandle: CANARY }] })],
    ['object tenantRef', m => ({ ...m, objects: [{ ...m.objects[0]!, tenantRef: CANARY }] })],
    ['objectId', m => ({ ...m, objects: [{ ...m.objects[0]!, objectId: CANARY }] })],
    [
      'readPath',
      m => ({ ...m, objects: [{ ...m.objects[0]!, readPath: `/api/x/${CANARY}?v=1` }] }),
    ],
    ['uses', m => ({ ...m, objects: [{ ...m.objects[0]!, uses: [CANARY] }] })],
    ['featureFlags', m => ({ ...m, featureFlags: [`flag_${CANARY}`] })],
    ['mockServices', m => ({ ...m, mockServices: [`${CANARY}.mock`] })],
    ['recipePinDigest', m => ({ ...m, recipePinDigest: 'kovo_rb_ffffffffffffffffffff' })],
  ]
  for (const [field, mutate] of leaks) {
    const dir = mkdtempSync(join(tmpdir(), 'seed-manifest-'))
    try {
      const s = seed(dir, mutate(hostManifest()))
      assert.throws(
        s.run,
        (err: unknown) =>
          err instanceof SeedManifestRefusal &&
          err.code === 'SEED_MANIFEST_CANARY_LEAK' &&
          !err.message.includes(CANARY),
        field,
      )
      assert.ok(!existsSync(join(s.shared, SEED_MANIFEST_FILE)), field)
      assert.deepEqual(readdirSync(s.shared), [], field)
      assert.equal(s.counters.get(PUBLISHED_EVENT), undefined, field)
    } finally {
      rmSync(dir, { recursive: true, force: true })
    }
  }
})

test('marker scan ignores kovo_ text that is not a host marker', () => {
  assert.equal(
    countHostMarkers('/kovo-shared kovo_shared kovo_tc_short kovo_xx_a1b2c3d4e5f6a7b8c9'),
    0,
  )
  assert.equal(countHostMarkers(`"${CANARY}" and x${CANARY}-copy`), 2)
})

test('an invalid object visibility fails closed', () => {
  const dir = mkdtempSync(join(tmpdir(), 'seed-manifest-'))
  try {
    const m = hostManifest()
    const bad = {
      ...m,
      objects: [{ ...m.objects[0]!, visibility: 'public' }],
    } as unknown as SeedManifest
    const s = seed(dir, bad)
    assert.throws(
      s.run,
      (err: unknown) => err instanceof SeedManifestRefusal && err.code === 'SEED_MANIFEST_INVALID',
    )
    assert.deepEqual(readdirSync(s.shared), [])
  } finally {
    rmSync(dir, { recursive: true, force: true })
  }
})

test('session-opening inputs are byte-identical with and without a seed manifest', () => {
  const dir = mkdtempSync(join(tmpdir(), 'seed-manifest-'))
  try {
    const withM = seed(join(dir, 'with'), hostManifest())
    const without = seed(join(dir, 'without'), null)
    const readmeBefore = renderSharedPlaneReadme()
    withM.run()
    without.run()
    assert.ok(existsSync(join(withM.shared, SEED_MANIFEST_FILE)))
    assert.ok(!existsSync(join(without.shared, SEED_MANIFEST_FILE)))
    assert.equal(without.counters.get(PUBLISHED_EVENT), undefined)
    const facts = (hostDir: string) =>
      renderSharedPlaneFacts({ hostDir, mountedAt: '/kovo-shared' })
    assert.equal(facts(withM.shared), facts(without.shared))
    assert.ok(!facts(withM.shared).includes(SEED_MANIFEST_FILE))
    assert.equal(renderSharedPlaneReadme(), readmeBefore)
    assert.ok(readmeBefore.includes(`## ${SEED_MANIFEST_FILE}`))
    assert.deepEqual(withM.surface.port.read(), without.surface.port.read())
  } finally {
    rmSync(dir, { recursive: true, force: true })
  }
})
