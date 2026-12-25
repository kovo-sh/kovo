/**
 * P0-ADMIN-OUTRANKING ingress (<5s, `$0`): an operator's `platformScope: true` on a CLI persona JSON file or a seed
 * generation's custody `personas.json` survives `createPersona` -> SQLite vault -> `projectV9Principals`
 * (`declaredGridRoleOf` -> `superadmin`) -> the prove host's persona info (`holdsPlatformScope`), so it is never a host
 * peer control. Synthetic personas and tokens only.
 */
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { describe, it, type TestContext } from 'node:test'
import { cliPersonaCreateInput, loadPersonaFile } from '../scripts/lib/cli-persona-file.ts'
import {
  admitCliSeedPersonas,
  loadCliSeedGeneration,
} from '../src/server/app/cli/seed-persona-admit.ts'
import {
  createProjectPersona,
  listProjectPersonas,
  resolveRunPersonas,
} from '../src/server/boundary/custody/vault.ts'
import { declaredGridRoleOf } from '../src/server/core/auth/declared-grid-role.ts'
import { projectV9Principals } from '../src/server/engine/live-bootstrap.ts'
import { holdsPlatformScope } from '../src/server/verify/coding-prove/wire-replay-custody.ts'
import { attestedPersonas } from './helpers/prove-host-test-ports.ts'
import { openPrimedStore } from './helpers/store-template.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

function scratch(t: TestContext, prefix: string): string {
  const dir = mkdtempSync(join(tmpdir(), prefix))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  return dir
}

// ---------------------------------------------------------------------------------------------------------------
// Test 1: CLI + seed ingress round-trip
// ---------------------------------------------------------------------------------------------------------------

const LAB_ORIGIN = 'http://127.0.0.1:4011'

/** SQLite vault -> live grid projection -> prove persona info of every vaulted persona. */
function provePersonasOf(storage: ReturnType<typeof openPrimedStore>, projectId: string) {
  const ids = listProjectPersonas(storage, projectId).map(p => p.id)
  const resolved = [...resolveRunPersonas(storage, projectId, ids).values()]
  const { principals } = projectV9Principals(new Map(resolved.map(p => [p.handle, p])))
  const personas = attestedPersonas(
    principals
      .filter(p => p.privilegeTier !== 'anon')
      .map(p => ({
        id: p.id,
        tenant: p.tenantId,
        role: p.role,
        authenticated: true,
        routingHeaders: {},
      })),
  )
  return { resolved, personas }
}

function project(t: TestContext) {
  const storage = openPrimedStore(scratch(t, 'kovo-p0-pscope-store-'))
  t.after(() => storage.close())
  const { id: projectId } = storage.createProject({
    requestId: randomUUID(),
    name: 'Platform scope ingress',
    seeds: [LAB_ORIGIN],
    environment: 'local-lab',
  })
  return { storage, projectId }
}

/** Every platform-scope assertion of one vaulted project: `global` is `superadmin`, `admin_a` is not. */
function assertPlatformScopeSurvives(
  storage: ReturnType<typeof openPrimedStore>,
  projectId: string,
) {
  const { resolved, personas } = provePersonasOf(storage, projectId)
  const global = resolved.find(p => p.handle === 'global')!
  assert.equal(global.platformScope, true)
  assert.equal(declaredGridRoleOf(global, false), 'superadmin')
  const info = personas.find(p => p.id === 'global')!
  assert.equal(info.role, 'superadmin')
  assert.equal(holdsPlatformScope(info), true)
  const scoped = personas.find(p => p.id === 'admin_a')!
  assert.equal(holdsPlatformScope(scoped), false)
}

describe('Test 1: platformScope survives CLI persona-file and seed-manifest ingress', () => {
  it('a CLI persona JSON file carries platformScope into the vault and the prove persona view', t => {
    const { storage, projectId } = project(t)
    const dir = scratch(t, 'kovo-p0-pscope-cli-')
    const file = (handle: string, body: Record<string, unknown>) => {
      const path = join(dir, `${handle}.json`)
      writeFileSync(path, JSON.stringify(body), { mode: 0o600 })
      return `${handle}:${path}`
    }
    const specs = [
      file('global', {
        secret: 'tok-global-91d2',
        roleLabel: 'admin',
        tenantRef: 'team-a',
        privilege: 'admin',
        platformScope: true,
      }),
      file('admin_a', {
        secret: 'tok-admin-a-91d2',
        roleLabel: 'admin',
        tenantRef: 'team-a',
        privilege: 'admin',
      }),
      file('member_b', {
        secret: 'tok-member-b-91d2',
        roleLabel: 'member',
        tenantRef: 'team-b',
        privilege: 'member',
      }),
    ]
    for (const spec of specs) {
      const parsed = loadPersonaFile(spec, [LAB_ORIGIN], true)
      createProjectPersona(storage, cliPersonaCreateInput(parsed, projectId))
    }
    assert.equal(loadPersonaFile(specs[0]!, [LAB_ORIGIN], true).platformScope, true)
    assert.equal(loadPersonaFile(specs[1]!, [LAB_ORIGIN], true).platformScope, undefined)
    assertPlatformScopeSurvives(storage, projectId)
  })

  it('a non-boolean platformScope in a CLI persona file fails closed', t => {
    const path = join(scratch(t, 'kovo-p0-pscope-bad-'), 'p.json')
    writeFileSync(path, JSON.stringify({ secret: 's-1', platformScope: 'yes' }), { mode: 0o600 })
    assert.throws(
      () => loadPersonaFile(`p:${path}`, [LAB_ORIGIN], true),
      /"platformScope" must be a boolean/,
    )
  })

  it('a seed generation custody entry carries platformScope into the vault and the prove persona view', async t => {
    const { storage, projectId } = project(t)
    const dir = scratch(t, 'kovo-p0-pscope-seed-')
    const sha = '9'.repeat(64)
    const rows = [
      ['global', 'team-a', 'admin', true],
      ['admin_a', 'team-a', 'admin', undefined],
      ['member_b', 'team-b', 'member', undefined],
    ] as const
    const custody = {
      version: 1,
      bootGenerationId: 'boot-1',
      recipeSha256: sha,
      personas: rows.map(([handle, , , platformScope]) => ({
        handle,
        origin: LAB_ORIGIN,
        ...(platformScope !== undefined ? { platformScope } : {}),
        cookies: [],
        headers: { authorization: `tok-${handle}-seed-77a1` },
      })),
      canaries: [],
    }
    const manifest = {
      version: 1,
      bootGenerationId: 'boot-1',
      recipeSha256: sha,
      pin: { scope: 'lab_inputs' },
      personas: rows.map(([handle, tenantRef, privilege], i) => ({
        handle,
        roleLabel: privilege,
        authKind: 'header',
        tenantRef,
        privilege,
        principalId: `u${i}`,
      })),
      objects: [],
      counters: {},
    }
    writeFileSync(join(dir, 'personas.json'), JSON.stringify(custody), { mode: 0o600 })
    writeFileSync(join(dir, 'seed-manifest.json'), JSON.stringify(manifest), { mode: 0o600 })
    const generation = await loadCliSeedGeneration({
      dir,
      observeBoot: async () => 'boot-1',
      origins: [LAB_ORIGIN],
      localLab: true,
    })
    const byHandle = new Map(generation.personas.map(p => [p.config.handle, p.config]))
    assert.equal(byHandle.get('global')?.platformScope, true)
    assert.equal(byHandle.get('admin_a')?.platformScope, false)
    admitCliSeedPersonas(storage, projectId, generation)
    assertPlatformScopeSurvives(storage, projectId)
  })
})
