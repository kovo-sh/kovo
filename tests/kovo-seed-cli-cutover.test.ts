/**
 * c57 W3 cutover of `scripts/cli.ts` onto the `kovo seed` primitives:
 *   - `kovo seed ...` routes to `runSeedCli` ahead of the scan parser (real process), including `--compose-network`.
 *   - the retired `--lab-seed` scan flag fails closed with typed `LAB_SEED_COMMAND_RETIRED` guidance (real process).
 *   - `--seed-manifest` / `--seed-recipe` / `--persona-bundle` parse, and a published generation admits 100% of its
 *     verified personas into the vault, the run scope, and `readLabProvisioning(run.id)` under one run id; a manifest
 *     from another lab boot, a foreign recipe, or an out-of-scope origin fails closed.
 */
import assert from 'node:assert/strict'
import { createHash, randomUUID } from 'node:crypto'
import { chmodSync, mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join, resolve } from 'node:path'
import { after, describe, it } from 'node:test'
import { fileURLToPath } from 'node:url'
import { admitCliSeedPersonas, loadCliSeedGeneration, parseCliArgs } from '../scripts/cli.ts'
import {
  provisionLabPersonasAndCustody,
  readLabProvisioning,
  forgetLabProvisioning,
} from '../src/server/runtime/lab/lab-persona-provisioner.ts'
import { Store } from '../src/server/store.ts'
import { spawnDisposable } from '../src/server/runtime/disposable-handles.ts'

const REPO_ROOT = fileURLToPath(new URL('..', import.meta.url))
const dir = mkdtempSync(join(tmpdir(), 'kovo-seed-cutover-'))
after(() => rmSync(dir, { recursive: true, force: true }))

/** `scripts/cli.ts`'s shebang flags (`hardenCliProcess` refuses to start without them). */
const CLI_NODE_FLAGS = [
  '--disable-proto=delete',
  '--enable-experimental-regexp-engine-on-excessive-backtracks',
  '--regexp-backtracks-before-fallback=10000',
]
interface CliRun {
  readonly status: number | null
  readonly stdout: string
  readonly stderr: string
}
/** Spawns the real `scripts/cli.ts` (group-killed on teardown); every spawn starts at load so they overlap. */
function runCliProcess(...args: string[]): Promise<CliRun> {
  const { child } = spawnDisposable(
    { defer: fn => after(() => fn()) },
    process.execPath,
    [...CLI_NODE_FLAGS, 'scripts/cli.ts', ...args],
    {
      cwd: REPO_ROOT,
      env: { ...process.env, NODE_TEST_CONTEXT: '' },
    },
  )
  let stdout = ''
  let stderr = ''
  child.stdout?.on('data', (chunk: Buffer) => (stdout += chunk.toString('utf8')))
  child.stderr?.on('data', (chunk: Buffer) => (stderr += chunk.toString('utf8')))
  return new Promise((resolveRun, reject) => {
    child.once('error', reject)
    child.once('close', status => resolveRun({ status, stdout, stderr }))
  })
}

const ORIGIN = 'https://app.example.test'
const RECIPE = '{"recipe":"fixture"}\n'
const RECIPE_SHA = createHash('sha256').update(RECIPE).digest('hex')

const PERSONAS = [
  { handle: 'alice', tenantRef: 'acme', principalId: 'u1' },
  { handle: 'bob', tenantRef: 'globex', principalId: 'u2' },
  { handle: 'carol', tenantRef: 'acme', principalId: 'u3' },
] as const

/** A generation as `kovo seed apply` publishes it (custody `personas.json` 0600 + canary-free manifest). */
function publishGeneration(name: string, bootGenerationId: string, origin = ORIGIN): string {
  const gen = join(dir, name)
  mkdirSync(gen, { mode: 0o700 })
  const manifest = {
    version: 1,
    bootGenerationId,
    recipeSha256: RECIPE_SHA,
    pin: { baseTreeSha256: 'a'.repeat(64) },
    personas: PERSONAS.map(p => ({
      handle: p.handle,
      roleLabel: 'member',
      authKind: 'cookie',
      tenantRef: p.tenantRef,
      privilege: 'member',
      principalId: p.principalId,
    })),
    objects: [],
    counters: {},
  }
  const custody = {
    version: 1,
    bootGenerationId,
    recipeSha256: RECIPE_SHA,
    personas: PERSONAS.map((p, i) => ({
      handle: p.handle,
      origin,
      cookies: p.handle === 'bob' ? [] : [{ name: 'sid', value: `s${i}` }],
      headers: p.handle === 'bob' ? { 'x-api-key': 'k-bob', 'x-tenant': 'globex' } : {},
    })),
    canaries: [
      { tenant: 'acme', slug: 'n1', ownerHandle: 'alice', canary: 'kovo-canary-alice-n1' },
    ],
  }
  writeFileSync(join(gen, 'seed-manifest.json'), JSON.stringify(manifest), { mode: 0o600 })
  writeFileSync(join(gen, 'personas.json'), JSON.stringify(custody), { mode: 0o600 })
  chmodSync(join(gen, 'personas.json'), 0o600)
  return gen
}

const recipePath = join(dir, 'seed-recipe.json')
writeFileSync(recipePath, RECIPE)
const keyFile = join(dir, 'apply.key')
writeFileSync(keyFile, 'k'.repeat(64), { mode: 0o600 })

const helpRun = runCliProcess('seed', '--help')
const applyRun = runCliProcess(
  'seed',
  'apply',
  '--replay',
  '--repo',
  dir,
  '--compose-file',
  'compose.yml',
  '--compose-network',
  'labnet',
  '--recipe',
  recipePath,
  '--out-dir',
  join(dir, 'gen-apply'),
  '--apply-key-file',
  keyFile,
  '--json',
)
const labSeedRun = runCliProcess(
  'scan',
  '--origin',
  ORIGIN,
  '--lab-seed',
  'node seed.mjs',
  '--output-dir',
  join(dir, 'never'),
)

describe('kovo seed CLI cutover', () => {
  it('routes `kovo seed` to runSeedCli ahead of the scan parser, parsing --compose-network', async () => {
    const help = await helpRun
    assert.equal(help.status, 0, help.stderr)
    assert.match(help.stdout, /kovo seed synthesize/)
    assert.match(help.stdout, /--compose-network <name>/)

    const apply = await applyRun
    assert.equal(apply.status, 1, apply.stderr)
    const out = JSON.parse(apply.stdout.trim().split('\n').at(-1) ?? '{}') as {
      ok: boolean
      command: string
      error: { code: string; message: string }
      lifecycle: { lingering: { stacks: number; extHosts: number } }
    }
    assert.equal(out.ok, false)
    assert.equal(out.command, 'apply')
    assert.equal(out.error.code, 'SEED_CLI_ERROR')
    assert.match(out.error.message, /^SEED_LAB_PORT_UNAVAILABLE:/)
    assert.deepEqual(out.lifecycle.lingering, { stacks: 0, extHosts: 0 })
  })

  it('fails closed on the retired --lab-seed scan flag with typed migration guidance', async () => {
    const r = await labSeedRun
    assert.equal(r.status, 1)
    assert.match(r.stderr, /LAB_SEED_COMMAND_RETIRED: --lab-seed was retired/)
    assert.match(r.stderr, /--seed-manifest <generation-dir>/)
    assert.throws(
      () => parseCliArgs(['scan', '--lab-seed', 'x']),
      (err: Error & { code?: string }) =>
        err.code === 'LAB_SEED_COMMAND_RETIRED' && /kovo seed apply/.test(err.message),
    )
  })

  it('parses --seed-manifest / --seed-recipe / --persona-bundle', () => {
    const opts = parseCliArgs([
      'scan',
      '--origin',
      ORIGIN,
      '--seed-manifest',
      'gen',
      '--seed-recipe',
      'r.json',
      '--persona-bundle',
      'b.json',
    ])
    assert.equal(opts.seedManifestDir, resolve('gen'))
    assert.equal(opts.seedRecipePath, resolve('r.json'))
    assert.deepEqual(opts.personas, [`@${resolve('b.json')}`])
    assert.throws(
      () => parseCliArgs(['scan', '--seed-recipe', 'r.json']),
      /--seed-recipe requires --seed-manifest/,
    )
    assert.throws(
      () => parseCliArgs(['scan', '--seed-manifest']),
      /Missing value for --seed-manifest/,
    )
  })

  it('admits every verified seeded persona into the vault, scope, and lab provisioning under one run id', async () => {
    const gen = publishGeneration('gen-ok', randomUUID())
    const generation = await loadCliSeedGeneration({
      dir: gen,
      recipePath,
      boot: { kind: 'external_origin' },
      origins: [ORIGIN],
      localLab: false,
    })
    assert.deepEqual(
      generation.personas.map(p => p.config.authKind),
      ['cookie', 'header', 'cookie'],
    )
    assert.equal(generation.personas[1]?.config.headerName, 'x-api-key')
    assert.deepEqual(generation.personas[0]?.config.canaryMarkers, ['kovo-canary-alice-n1'])

    const storage = new Store(join(dir, 'data'), { autoRecover: false })
    after(() => storage.close())
    const { id: projectId } = storage.createProject({
      requestId: randomUUID(),
      name: 'seed cutover',
      seeds: [ORIGIN],
      environment: 'public',
    })
    const seeded = admitCliSeedPersonas(storage, projectId, generation)
    const personaIds = seeded.map(p => p.personaId ?? '')
    assert.equal(new Set(personaIds).size, PERSONAS.length)
    const { id: runId } = storage.createRun({
      requestId: randomUUID(),
      projectId,
      goal: 'seed cutover',
      sourceMode: 'public',
      capabilityTier: 2,
      approvedPersonaIds: personaIds,
      budgetUsd: 1,
      budgetRequests: 10,
      maxRpsPerOrigin: 1,
      workerConcurrency: 1,
      workerMaxTurns: 1,
    })
    assert.deepEqual([...storage.run(runId).approvedPersonaIds].sort(), [...personaIds].sort())
    provisionLabPersonasAndCustody({ runId, seeded })
    after(() => forgetLabProvisioning(runId))
    const lab = readLabProvisioning(runId)
    assert.equal(lab?.personas, 3)
    assert.equal(lab?.tenants, 2)
    assert.equal(lab?.crossTenantPairs, 2)
    assert.equal(lab?.unattributedPersonas, 0)
  })

  it('fails closed on a stale lab boot, a foreign recipe, and an out-of-scope seed origin', async () => {
    const gen = publishGeneration('gen-stale', randomUUID())
    await assert.rejects(
      loadCliSeedGeneration({
        dir: gen,
        boot: { kind: 'fresh_lab_boot', bootGenerationId: randomUUID() },
        origins: [ORIGIN],
        localLab: false,
      }),
      /GENERATION_MISMATCH .*different lab boot/,
    )
    const otherRecipe = join(dir, 'other-recipe.json')
    writeFileSync(otherRecipe, '{"recipe":"other"}\n')
    await assert.rejects(
      loadCliSeedGeneration({
        dir: gen,
        recipePath: otherRecipe,
        boot: { kind: 'external_origin' },
        origins: [ORIGIN],
        localLab: false,
      }),
      /seeded from another recipe/,
    )
    const foreign = publishGeneration('gen-foreign', randomUUID(), 'https://other.example.test')
    await assert.rejects(
      loadCliSeedGeneration({
        dir: foreign,
        boot: { kind: 'external_origin' },
        origins: [ORIGIN],
        localLab: false,
      }),
      /not a scan --origin/,
    )
    chmodSync(join(gen, 'personas.json'), 0o644)
    await assert.rejects(
      loadCliSeedGeneration({
        dir: gen,
        boot: { kind: 'external_origin' },
        origins: [ORIGIN],
        localLab: false,
      }),
      /mode 0600/,
    )
  })
})
