/**
 * `/kovo-shared/seed-manifest.json`: the live seam publishes a lab run's seed manifest as a canary-free, host-field-free
 * projection on the run-shared plane (black-box seam surface here), fails closed on any host canary marker before a
 * write, and leaves every session-opening input (plane facts line, README, surface snapshot, the Root's Turn-0
 * orientation card) byte-identical. The orientation card (c90 M3) renders pure structural counts of the plane docs,
 * the observed API namespaces (canonical `extractApiNamespace`) and the repo topology head within its byte ceiling (omissions counted).
 */
import assert from 'node:assert/strict'
import {
  existsSync,
  mkdirSync,
  mkdtempSync,
  readdirSync,
  readFileSync,
  rmSync,
  writeFileSync,
} from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test } from 'node:test'
import { createSeamSurface } from '../src/server/engine/coding-swarm/seam-surface.ts'
import {
  SEED_MANIFEST_FILE,
  renderSharedPlaneReadme,
} from '../src/server/engine/coding-swarm/shared-plane-readme.ts'
import {
  buildRootOrientationCard,
  countHostMarkers,
  renderSharedPlaneFacts,
  SeedManifestRefusal,
  type ObservedSurfaceLine,
  type SeedManifest,
} from '../src/server/engine/coding-swarm/shared-plane-surface.ts'
import { extractApiNamespace } from '../src/server/core/coverage/obligation-priority.ts'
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
    assert.ok(readmeBefore.includes(`## /kovo-shared/${SEED_MANIFEST_FILE}`))
    assert.deepEqual(withM.surface.port.read(), without.surface.port.read())
    const card = (planeHostDir: string) =>
      buildRootOrientationCard({
        repoTree: '# Repository topology',
        planeHostDir,
        observed: [],
        floorSummary: 'floor ok',
        maxBytes: 8_000,
      }).text
    assert.equal(card(withM.shared), card(without.shared))
    assert.ok(!card(withM.shared).includes('seed-manifest'))
  } finally {
    rmSync(dir, { recursive: true, force: true })
  }
})

test('the Root orientation card keys observed lines by the canonical extractApiNamespace', () => {
  const wire = (pathTemplate: string, opId: string | undefined): ObservedSurfaceLine => ({
    protocol: 'rest',
    record:
      opId === undefined
        ? { source: 'wire', method: 'POST', pathTemplate }
        : { source: 'wire', method: 'POST', pathTemplate, opId },
  })
  const denial: ObservedSurfaceLine = {
    protocol: 'rest',
    record: {
      source: 'role_denial',
      method: 'GET',
      path: '/api/v1/admin?y=2',
      allowedPersona: 'owner',
      deniedPersona: 'member',
      deniedStatus: 403,
    },
  }
  const observed = [
    wire('/page#next-action:a1', 'next-action:a1'),
    wire('/page#next-action:b2', 'next-action:b2'),
    wire('/page#next-action:c3', undefined),
    wire('/550e8400-e29b-41d4-a716-446655440000/edit', undefined),
    wire('/api/v1/users/:id?x=1', undefined),
    denial,
  ]
  const card = buildRootOrientationCard({
    repoTree: null,
    planeHostDir: tmpdir(),
    observed,
    floorSummary: 'floor ok',
    maxBytes: 8_000,
  })
  const rows = card.text.split('Observed surface by API namespace (6 line(s)):\n')[1]?.split('\n')
  // Server Action ops share ONE `#<protocol>`-marked family (never one prefix per opId); an object-id first segment
  // folds to `/`; a version segment stays in the namespace — exactly the shared core/coverage classifier.
  assert.deepEqual(rows, ['/page#next-action 3', '/api/v1 2', '/ 1'])
  assert.equal(extractApiNamespace('/page#next-action:a1', 'next-action:a1'), '/page#next-action')
  assert.ok(!card.text.includes('next-action:'), 'an opId never leaks into a namespace key')
})

test('the Root orientation card renders plane counts, API namespaces and the topology head within its ceiling', () => {
  const dir = mkdtempSync(join(tmpdir(), 'orientation-card-'))
  try {
    const row = (o: object): string => `${JSON.stringify(o)}\n`
    writeFileSync(join(dir, 'repo-files.txt'), 'a.ts\nb.ts\nc.ts\n')
    writeFileSync(
      join(dir, 'structural-index.jsonl'),
      row({ kind: 'route' }) + row({ kind: 'route' }) + row({ kind: 'spec' }),
    )
    writeFileSync(
      join(dir, 'entrypoint-sink-index.jsonl'),
      row({ kind: 'entrypoint' }) + row({ kind: 'sink' }) + row({ kind: 'entrypoint' }),
    )
    const template = (pathTemplate: string) => ({
      protocol: 'rest' as const,
      record: { source: 'wire' as const, method: 'GET', pathTemplate, opId: pathTemplate },
    })
    const api = Array.from({ length: 30 }, (_, i) => template(`/api/r${i}/:id`))
    const observed = [...api, ...Array.from({ length: 20 }, (_, i) => template(`/p${i}`))]
    const tree = [
      '# Repository topology',
      ...Array.from({ length: 400 }, (_, i) => `- dir${i}/ .ts 1`),
    ]
    const input = { planeHostDir: dir, observed, floorSummary: 'floor ok', maxBytes: 2_000 }
    const white = buildRootOrientationCard({ ...input, repoTree: tree.join('\n') })
    assert.match(white.text, /Structural counts: files=3 declared_routes=2 entrypoint_rows=2/)
    // Both sections shrink by the same proportional ratio: the largest prefix groups survive head-first.
    assert.match(
      white.text,
      /Observed surface by API namespace \(50 line\(s\)\):\n\/api 30\n\/p0 1\n/,
    )
    assert.ok(!white.text.includes('/p19 1'))
    assert.match(white.text, /full doc: observed-surface\.jsonl on the plane/)
    assert.ok(white.text.includes('Host deterministic floor (already ran): floor ok'))
    assert.ok(white.text.includes('dir0/') && !white.text.includes('dir399/'), 'head-first digest')
    assert.match(
      white.text,
      /…\d+ line\(s\) omitted \(opening byte share\); full doc: repo-tree\.md/,
    )
    assert.ok(white.omittedLines > 0)
    assert.ok(white.bytes <= input.maxBytes, `${white.bytes} <= ${input.maxBytes}`)
    assert.ok(white.repoTopologyBytes > 0)
    const black = buildRootOrientationCard({ ...input, repoTree: null })
    assert.equal(black.repoTopologyBytes, 0)
    assert.equal(black.omittedLines, 0)
    assert.doesNotMatch(black.text, /Structural counts|Repository topology/)
    const bare = buildRootOrientationCard({
      ...input,
      planeHostDir: join(dir, 'none'),
      repoTree: 'x',
    })
    assert.match(bare.text, /files=absent declared_routes=absent entrypoint_rows=absent/)
  } finally {
    rmSync(dir, { recursive: true, force: true })
  }
})
