/**
 * TEST-USERS foundations: the `lab_inputs` recipe pin contract, the host-generated mode-`0600` apply key (never on
 * argv, never printed), and seeded-persona admission from a published generation into the project vault (summaries
 * carry handles / tenants / vault ids only, never a credential).
 */
import assert from 'node:assert/strict'
import { createHash, randomUUID } from 'node:crypto'
import { chmodSync, mkdtempSync, rmSync, statSync, writeFileSync } from 'node:fs'
import { readFile, stat } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { describe, it, type TestContext } from 'node:test'
import { parseSeedRecipe } from '../src/domain/seed-recipe.ts'
import { loadApplyKey } from '../src/server/app/cli/seed-apply-key.ts'
import { parseSeedCliArgs } from '../src/server/app/cli/seed-cli-args.ts'
import {
  admitCliSeedPersonas,
  loadCliSeedGeneration,
} from '../src/server/app/cli/seed-persona-admit.ts'
import { listProjectPersonas } from '../src/server/boundary/custody/vault.ts'
import { Store } from '../src/server/store.ts'
import { seedDriftOf, seedOk } from './helpers/seed-results.ts'

const SHA = (c: string) => c.repeat(64)
const LAB_INPUTS_PIN = {
  scope: 'lab_inputs',
  composeSha256: SHA('b'),
  registryBaseImageDigests: { 'postgres:16': `sha256:${SHA('d')}` },
}

function scratch(t: TestContext, prefix: string): string {
  const dir = mkdtempSync(join(tmpdir(), prefix))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  return dir
}

function minimalRecipe(pin: Record<string, unknown>): Record<string, unknown> {
  const persona = (handle: string, tenantRef: string) => ({
    handle,
    roleLabel: 'member',
    authKind: 'cookie',
    tenantRef,
    privilege: 'member',
    whoami: {
      method: 'GET',
      path: '/me',
      expectStatus: 200,
      principalIdCapture: { pointer: '/id', capture: `${handle}.principal` },
    },
  })
  const signup = (handle: string, tenant: string) => ({
    kind: 'http',
    id: `signup-${handle}`,
    as: handle,
    method: 'POST',
    path: '/signup',
    body: { email: `$ref(mint:email:${handle})`, password: `$ref(mint:secret:${handle})`, tenant },
    expectStatus: 201,
  })
  return {
    version: 1,
    pin,
    boot: { env: {} },
    personas: [persona('principal_a', 'org_a'), persona('principal_b', 'org_b')],
    objects: [],
    steps: [signup('principal_a', 'org_a'), signup('principal_b', 'org_b')],
  }
}

describe('lab_inputs recipe pin contract', () => {
  it('parses a compose + image digest pin with no whole-tree hash', () => {
    const recipe = seedOk(parseSeedRecipe(minimalRecipe(LAB_INPUTS_PIN)))
    assert.deepEqual(recipe.pin, LAB_INPUTS_PIN)
  })

  it('stays strict: no tree hash, patch overlay, or unknown scope rides on a lab_inputs pin', () => {
    for (const pin of [
      { ...LAB_INPUTS_PIN, baseTreeSha256: SHA('a') },
      { ...LAB_INPUTS_PIN, patchOverlay: { basePin: LAB_INPUTS_PIN, patchDiffSha256: SHA('c') } },
      { ...LAB_INPUTS_PIN, scope: 'work_tree' },
      { scope: 'lab_inputs', registryBaseImageDigests: {} },
    ])
      assert.equal(seedDriftOf(parseSeedRecipe(minimalRecipe(pin))).reason, 'RECIPE_SCHEMA_INVALID')
  })
})

describe('host-generated apply key (never on argv)', () => {
  const base = [
    '--repo',
    '.',
    '--compose-file',
    'lab.yml',
    '--recipe',
    'r.json',
    '--out-dir',
    'gen',
  ]

  it('rejects an inline --apply-key and requires a key file', () => {
    assert.throws(
      () => parseSeedCliArgs(['apply', '--replay', ...base, '--apply-key', 'k']),
      /Unknown seed flag: "--apply-key"/,
    )
    assert.throws(() => parseSeedCliArgs(['apply', '--replay', ...base]), /--apply-key-file/)
  })

  it('apply generates the key on the host; verify must find it', () => {
    const apply = parseSeedCliArgs(['apply', '--replay', ...base, '--apply-key-file', 'k'])
    assert.equal(apply.command === 'apply' && apply.applyKey.kind, 'host_generated_file')
    const verify = parseSeedCliArgs([
      'verify',
      '--origin',
      'http://127.0.0.1:3000',
      '--recipe',
      'r.json',
      '--out-dir',
      'gen',
      '--apply-key-file',
      'k',
    ])
    assert.equal(verify.command === 'verify' && verify.applyKey.kind, 'existing_file')
  })

  it('writes a fresh 0600 key under a 0700 dir once, then reuses it', async t => {
    const path = join(scratch(t, 'kovo-apply-key-'), 'lab', 'apply.key')
    const first = await loadApplyKey({ kind: 'host_generated_file', path })
    assert.match(first, /^[0-9a-f]{64}$/)
    assert.equal((await stat(path)).mode & 0o777, 0o600)
    assert.equal(statSync(join(path, '..')).mode & 0o777, 0o700)
    assert.equal(await loadApplyKey({ kind: 'host_generated_file', path }), first)
    assert.equal(await loadApplyKey({ kind: 'existing_file', path }), first)
    assert.equal((await readFile(path, 'utf8')).trim(), first)
  })

  it('refuses a group/world-readable key file and a missing verify key', async t => {
    const dir = scratch(t, 'kovo-apply-key-')
    const loose = join(dir, 'loose.key')
    writeFileSync(loose, 'k\n')
    chmodSync(loose, 0o644)
    await assert.rejects(loadApplyKey({ kind: 'host_generated_file', path: loose }), /mode 0600/)
    const missing = join(dir, 'missing.key')
    await assert.rejects(loadApplyKey({ kind: 'existing_file', path: missing }), /ENOENT/)
    await assert.rejects(stat(missing), /ENOENT/)
  })
})

describe('seeded persona admission (src/server, not scripts/)', () => {
  const ORIGIN = 'http://127.0.0.1:43017'
  const RECIPE_SHA = SHA('9')
  const SECRETS = ['sid=alice-session-cookie-value', 'bob-bearer-token-value']

  function generation(t: TestContext, opts: { custodyMode?: number } = {}): string {
    const dir = scratch(t, 'kovo-seed-gen-')
    const custody = {
      version: 1,
      bootGenerationId: 'boot-1',
      recipeSha256: RECIPE_SHA,
      personas: [
        {
          handle: 'principal_a',
          origin: ORIGIN,
          cookies: [{ name: 'sid', value: 'alice-session-cookie-value' }],
          headers: {},
        },
        {
          handle: 'principal_b',
          origin: ORIGIN,
          cookies: [],
          headers: { authorization: 'bob-bearer-token-value' },
        },
      ],
      canaries: [],
    }
    const manifest = {
      version: 1,
      bootGenerationId: 'boot-1',
      recipeSha256: RECIPE_SHA,
      pin: LAB_INPUTS_PIN,
      personas: [
        ['principal_a', 'org_a', 'u1'],
        ['principal_b', 'org_b', 'u2'],
      ].map(([handle, tenantRef, principalId]) => ({
        handle,
        roleLabel: 'member',
        authKind: 'cookie',
        tenantRef,
        privilege: 'member',
        principalId,
      })),
      objects: [],
      counters: {},
    }
    writeFileSync(join(dir, 'personas.json'), JSON.stringify(custody), { mode: 0o600 })
    chmodSync(join(dir, 'personas.json'), opts.custodyMode ?? 0o600)
    writeFileSync(join(dir, 'seed-manifest.json'), JSON.stringify(manifest), { mode: 0o600 })
    return dir
  }

  /** The local-lab consent gate the admission path enforces before it admits a loopback origin. */
  function allowLocalLab(t: TestContext): void {
    const prior = process.env.KOVO_ALLOW_LOCAL_LAB
    process.env.KOVO_ALLOW_LOCAL_LAB = '1'
    t.after(() => {
      if (prior === undefined) delete process.env.KOVO_ALLOW_LOCAL_LAB
      else process.env.KOVO_ALLOW_LOCAL_LAB = prior
    })
  }

  function project(t: TestContext): { storage: Store; projectId: string } {
    allowLocalLab(t)
    const storage = new Store(scratch(t, 'kovo-seed-store-'))
    t.after(() => storage.close())
    const { id: projectId } = storage.createProject({
      requestId: randomUUID(),
      name: 'Seeded lab',
      seeds: [ORIGIN],
    })
    return { storage, projectId }
  }

  it('vaults every verified persona in its own tenant and returns secret-free summaries', async t => {
    const { storage, projectId } = project(t)
    const loaded = await loadCliSeedGeneration({
      dir: generation(t),
      observeBoot: async () => 'boot-1',
      origins: [ORIGIN],
      localLab: true,
    })
    const admitted = admitCliSeedPersonas(storage, projectId, loaded)
    assert.deepEqual(
      admitted.map(({ handle, tenantRef, authKind }) => ({ handle, tenantRef, authKind })),
      [
        { handle: 'principal_a', tenantRef: 'org_a', authKind: 'cookie' },
        { handle: 'principal_b', tenantRef: 'org_b', authKind: 'header' },
      ],
    )
    assert.ok(admitted.every(p => typeof p.personaId === 'string' && p.personaId.length > 0))
    const summaryText = JSON.stringify(admitted)
    for (const secret of SECRETS)
      assert.ok(!summaryText.includes(secret), 'summary leaks a credential')
    const vaulted = listProjectPersonas(storage, projectId)
    assert.deepEqual(vaulted.map(p => p.handle).sort(), ['principal_a', 'principal_b'])
    const vaultText = JSON.stringify(vaulted)
    for (const secret of SECRETS)
      assert.ok(!vaultText.includes(secret), 'listing leaks a credential')
  })

  it('fails closed on a loose custody file or a restarted lab', async t => {
    allowLocalLab(t)
    await assert.rejects(
      loadCliSeedGeneration({
        dir: generation(t, { custodyMode: 0o644 }),
        observeBoot: async () => 'boot-1',
        origins: [ORIGIN],
        localLab: true,
      }),
      /mode 0600/,
    )
    await assert.rejects(
      loadCliSeedGeneration({
        dir: generation(t),
        observeBoot: async () => 'boot-2',
        origins: [ORIGIN],
        localLab: true,
      }),
      /GENERATION_MISMATCH/,
    )
  })

  it('rejects a recipe other than the one the generation was seeded from', async t => {
    allowLocalLab(t)
    const dir = generation(t)
    const recipePath = join(dir, 'other-recipe.json')
    writeFileSync(recipePath, '{}')
    assert.notEqual(createHash('sha256').update('{}').digest('hex'), RECIPE_SHA)
    await assert.rejects(
      loadCliSeedGeneration({
        dir,
        recipePath,
        observeBoot: async () => 'boot-1',
        origins: [ORIGIN],
        localLab: true,
      }),
      /seeded from another recipe/,
    )
  })
})
