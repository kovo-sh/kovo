/**
 * arena-race over the production Execution spine: `scripts/arena-race.ts` routes every in-process cell through
 * `runCell` (`lib/arena-race-cell.ts`) with zero imports of the retiring `src/server/app/kovo-scan-runtime*` adapter,
 * and the declared `runCell` personas keep each warm-farm entry's auth kind, secret custody and privilege tier.
 */
import assert from 'node:assert/strict'
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join, resolve } from 'node:path'
import { after, describe, it } from 'node:test'
import { loadPersonaConfigsForTarget, parseArenaArgs } from '../scripts/arena-race.ts'
import { ArenaUsageError } from '../scripts/lib/arena-cell-runtime.ts'
import { loadArenaPersonaConfigs } from '../scripts/lib/arena-race-cell.ts'

const ROOT = resolve(import.meta.dirname, '..')
const ORIGIN = 'http://127.0.0.1:4100'
const roots: string[] = []
after(() => {
  for (const d of roots) rmSync(d, { recursive: true, force: true })
})

/** Warm-farm state root holding `<target>/personas.json`. */
function stateDir(target: string, personas: Record<string, unknown>): string {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-arena-run-cell-'))
  roots.push(dir)
  mkdirSync(join(dir, target))
  writeFileSync(
    join(dir, target, 'personas.json'),
    JSON.stringify({ version: 1, target, origin: ORIGIN, personas }),
  )
  return dir
}

const sources = (personasDir: string, isTwin = false) => ({
  personasJson: null,
  personasDir,
  isTwin,
  targetUrl: ORIGIN,
})

const importsOf = (rel: string): string[] =>
  [
    ...readFileSync(join(ROOT, rel), 'utf8').matchAll(
      /^\s*(?:import|export)\b[^;]*?from '([^']+)'/gms,
    ),
  ].map(m => m[1]!)

describe('arena-race runCell wiring', () => {
  it('imports no src/server/app/kovo-scan-runtime* module and drives cells through runCell', () => {
    for (const rel of ['scripts/arena-race.ts', 'scripts/lib/arena-race-cell.ts'])
      assert.deepEqual(
        importsOf(rel).filter(s => s.includes('/app/kovo-scan-runtime')),
        [],
        `${rel} imports the retiring adapter`,
      )
    assert.ok(importsOf('scripts/arena-race.ts').includes('./lib/arena-race-cell.ts'))
    const cell = readFileSync(join(ROOT, 'scripts/lib/arena-race-cell.ts'), 'utf8')
    assert.ok(
      importsOf('scripts/lib/arena-race-cell.ts').includes('../../src/server/app/run-cell.ts'),
    )
    assert.match(cell, /runCell\(\{/)
    const race = readFileSync(join(ROOT, 'scripts/arena-race.ts'), 'utf8')
    assert.doesNotMatch(race, /createKovoScanRuntime/)
  })
})

describe('loadArenaPersonaConfigs custody', () => {
  const personas = {
    owner: {
      authKind: 'bearer',
      secret: 'Bearer tok-owner-1',
      tenantRef: 'org-a',
      privilege: 'owner',
      roleLabel: 'Owner',
    },
    member: {
      authKind: 'cookie',
      secret: 'sess=member-1',
      cookie: 'theme=dark',
      tenantRef: 'org-a',
      privilege: 'member',
      headers: { 'x-tenant': 'org-a' },
    },
    service: {
      authKind: 'header',
      headerName: 'X-Api-Key',
      secret: 'key-svc-1',
      tenantRef: 'org-b',
      privilege: 'admin',
    },
    basic: { authKind: 'basic', secret: 'ops:pw-1', tenantRef: 'org-b' },
  }

  it('keeps auth kind, secret, header name, extra headers and the typed privilege tier', () => {
    const byId = Object.fromEntries(
      loadArenaPersonaConfigs('app', sources(stateDir('app', personas))).map(p => [p.id, p]),
    )
    assert.deepEqual(Object.keys(byId).sort(), ['basic', 'member', 'owner', 'service'])
    assert.equal(byId.owner!.authKind, 'bearer')
    assert.equal(byId.owner!.secret, 'tok-owner-1', 'the vault frames Bearer itself')
    assert.equal(byId.owner!.privilegeTier, 'high')
    assert.equal(byId.owner!.role, 'owner')
    assert.equal(byId.owner!.tenantId, 'org-a')
    assert.equal(byId.member!.authKind, 'cookie')
    assert.equal(byId.member!.secret, 'sess=member-1; theme=dark')
    assert.equal(byId.member!.privilegeTier, 'low')
    assert.deepEqual(byId.member!.extraHeaders, { 'x-tenant': 'org-a' })
    assert.equal(byId.service!.authKind, 'header')
    assert.equal(byId.service!.headerName, 'X-Api-Key')
    assert.equal(byId.service!.secret, 'key-svc-1')
    assert.equal(byId.service!.privilegeTier, 'high')
    assert.equal(byId.basic!.authKind, 'basic')
    assert.equal(byId.basic!.secret, 'ops:pw-1', 'the vault encodes user:pass')
    assert.equal(byId.basic!.privilegeTier, 'low', 'untyped persona never elevated')
  })

  it('arena-race declares the same personas for a cell target', () => {
    const dir = stateDir('app', personas)
    const opts = {
      ...parseArenaArgs(['--engines', 'solo', '--apps', 'app']),
      targetUrls: { app: ORIGIN },
      personasDir: dir,
    }
    assert.deepEqual(
      loadPersonaConfigsForTarget(opts, 'app'),
      loadArenaPersonaConfigs('app', sources(dir)),
    )
  })

  it('a legacy wire entry declares a low-tier header / cookie persona; credential-less entries stay anonymous', () => {
    const dir = stateDir('legacy', {
      alice: {
        headers: { authorization: 'Bearer tok-a', 'x-org': 'a' },
        tenant: 'a',
        role: 'admin',
      },
      bob: { cookies: { sid: 'b-1' }, tenant: 'b' },
      anon: { tenant: 'public' },
    })
    const byId = Object.fromEntries(
      loadArenaPersonaConfigs('legacy', sources(dir)).map(p => [p.id, p]),
    )
    assert.deepEqual(Object.keys(byId).sort(), ['alice', 'bob'])
    assert.equal(byId.alice!.authKind, 'header')
    assert.equal(byId.alice!.headerName, 'authorization')
    assert.equal(byId.alice!.secret, 'Bearer tok-a')
    assert.deepEqual(byId.alice!.extraHeaders, { 'x-org': 'a' })
    assert.equal(byId.alice!.privilegeTier, 'low', 'a wire map carries no privilege attestation')
    assert.equal(byId.bob!.authKind, 'cookie')
    assert.equal(byId.bob!.secret, 'sid=b-1')
  })

  it('fails closed on a malformed privilege attestation and on a shared map for a clean twin', () => {
    const bad = stateDir('app', { x: { authKind: 'bearer', secret: 't', privilege: 'superuser' } })
    assert.throws(() => loadArenaPersonaConfigs('app', sources(bad)), ArenaUsageError)
    const flat = mkdtempSync(join(tmpdir(), 'kovo-arena-run-cell-flat-'))
    roots.push(flat)
    const personasJson = join(flat, 'personas.json')
    writeFileSync(personasJson, JSON.stringify({ alice: { authorization: 'Bearer tok-a' } }))
    assert.throws(
      () =>
        loadArenaPersonaConfigs('twin', {
          personasJson,
          personasDir: null,
          isTwin: true,
          targetUrl: ORIGIN,
        }),
      /clean twin 'twin' must load its own personas/,
    )
  })
})
