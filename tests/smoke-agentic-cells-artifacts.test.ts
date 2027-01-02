/**
 * A Tier 1 lift cell reads the scorecard its child process wrote. The child here is a real process that parses the
 * battery's flags with the benchmark's own parser and names its files with the benchmark's own writer helper; only the
 * model run itself and the `docker info` probe are faked.
 */
import assert from 'node:assert/strict'
import {
  chmodSync,
  existsSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  readdirSync,
  rmSync,
  writeFileSync,
} from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { test, type TestContext } from 'node:test'
import { pathToFileURL } from 'node:url'
import { parseRealisticArgs } from '../scripts/benchmark-realistic-args.ts'
import { planTierOne, runLiftCellTwice } from '../scripts/lib/smoke-agentic-cells.ts'
import { parseSmokeArgs, tierTwoCommand } from '../scripts/smoke-agentic.ts'
import { saveModelProfile } from '../src/server/runtime/llm/model-settings.ts'
import { Store } from '../src/server/store.ts'

const ROOT = resolve(import.meta.dirname, '..')
const moduleUrl = (path: string) => JSON.stringify(pathToFileURL(join(ROOT, path)).href)

const CARD = {
  targets: 4,
  confirmed: 3,
  precision: 1,
  decoyFalsePositives: 0,
  unmatchedFalsePositives: 0,
  totalCostUsd: 0.25,
  vulns: ['a', 'b', 'c'].map(siteId => ({ siteId, outcome: 'confirmed' })),
}
const FLOOR = { targets: 4, confirmed: 1, vulns: [{ siteId: 'a', outcome: 'confirmed' }] }

const WRITES_CARD = `
import { writeFileSync } from 'node:fs'
import { parseRealisticArgs } from ${moduleUrl('scripts/benchmark-realistic-args.ts')}
import { cellSlug, realisticArtifactPaths } from ${moduleUrl('scripts/lib/realistic-cell-artifacts.ts')}
const args = parseRealisticArgs(process.argv.slice(2))
const paths = realisticArtifactPaths(args.outDir, cellSlug(args.apps[0], args.seeds[0], args.mode))
writeFileSync(paths.jsonPath, ${JSON.stringify(JSON.stringify(CARD))})
writeFileSync(paths.metaPath, JSON.stringify({ durationMs: 1234, assignments: { completed: 14 } }))
`

/** Opens its data dir and loads its model through the benchmark's own steps, then writes a card without a cost. */
const LOADS_MODEL = `
import { writeFileSync } from 'node:fs'
import { parseRealisticArgs } from ${moduleUrl('scripts/benchmark-realistic-args.ts')}
import { loadCellModelProfiles, prepareCellDataDir } from ${moduleUrl('scripts/benchmark-realistic-cell-steps.ts')}
import { shouldIsolateDataDir } from ${moduleUrl('scripts/benchmark-realistic-data-dir.ts')}
import { cellSlug, realisticArtifactPaths } from ${moduleUrl('scripts/lib/realistic-cell-artifacts.ts')}
import { Store } from ${moduleUrl('src/server/store.ts')}
const args = parseRealisticArgs(process.argv.slice(2))
const [app, seed] = [args.apps[0], args.seeds[0]]
const slug = cellSlug(app, seed, args.mode)
const { dataDir, isolated } = prepareCellDataDir({
  args, app, seed, slug, cellCount: 1, sourceDataDir: args.dataDir, isolate: shouldIsolateDataDir(args),
})
const storage = new Store(dataDir)
const models = loadCellModelProfiles({ storage, args, isolated, notes: [] }).map(p => p.model)
storage.close()
console.log(JSON.stringify({ models, kept: args.keepDataDirs }))
const { totalCostUsd, ...card } = ${JSON.stringify(CARD)}
writeFileSync(realisticArtifactPaths(args.outDir, slug).jsonPath, JSON.stringify(card))
`

function setEnv(t: TestContext, name: string, value: string): void {
  const previous = process.env[name]
  process.env[name] = value
  t.after(() => {
    if (previous === undefined) delete process.env[name]
    else process.env[name] = previous
  })
}

/** A checkout whose benchmark script is `child`, a model profile to copy, and a usable-looking `docker`. */
async function liftCell(t: TestContext, child: string) {
  const root = mkdtempSync(join(tmpdir(), 'smoke-cells-'))
  t.after(() => rmSync(root, { recursive: true, force: true }))
  const write = (path: string, text: string) => {
    mkdirSync(dirname(join(root, path)), { recursive: true })
    writeFileSync(join(root, path), text)
  }
  write('repo/package.json', '{"type":"module"}')
  write('repo/scripts/benchmark-realistic.ts', child)
  write('bin/docker', '#!/bin/sh\nexit 0\n')
  chmodSync(join(root, 'bin/docker'), 0o755)
  const path = `${join(root, 'bin')}:${dirname(process.execPath)}:${process.env.PATH}`
  // The cell starts through a login shell, which may reset PATH.
  write('home/.bash_profile', `export PATH='${path}'\n`)
  setEnv(t, 'PATH', path)
  setEnv(t, 'HOME', join(root, 'home'))
  setEnv(t, 'KOVO_CREDENTIALS_DIR', '')

  const dataDir = join(root, 'source')
  const storage = new Store(dataDir, { autoRecover: false })
  await saveModelProfile(
    {
      name: 'Loopback',
      endpoint: 'https://openrouter.ai/api/v1',
      model: 'vendor/model-x',
      protocol: 'responses',
      key: 'not-a-real-key',
      contextWindow: 128_000,
      inputCostPerMtok: 1,
      cachedInputCostPerMtok: 0.1,
      outputCostPerMtok: 2,
    },
    storage,
    { skipConnectionCheck: true },
  )
  storage.close()

  const outDir = join(root, 'out')
  write('out/snapshots/baseline/acme-saas-seed1-white-box.json', JSON.stringify(FLOOR))
  const opts = {
    ...parseSmokeArgs(['--seed', '1', '--out-dir', outDir, '--data-dir', dataDir]),
    repoRoot: join(root, 'repo'),
  }
  return { opts, plan: planTierOne(opts)[0]!, write }
}

test('a lift cell scores the card its child wrote, against the floor of the same mode', async t => {
  const { opts, plan } = await liftCell(t, WRITES_CARD)
  const { cell } = await runLiftCellTwice(plan, opts)
  assert.equal(cell.error, undefined)
  assert.deepEqual(
    [cell.targets, cell.confirmed, cell.precision, cell.completedAssignments, cell.wallMs],
    [4, 3, 1, 14, 1234],
  )
  assert.deepEqual([cell.floorConfirmed, cell.floorPreserved, cell.netNew], [1, 1, 2])
})

test('a card left by an earlier run is purged, never scored for a run that wrote none', async t => {
  const { opts, plan, write } = await liftCell(t, 'process.exit(3)\n')
  const stale = 'out/cells/lift/acme-saas-seed1-white-box'
  write(`${stale}.json`, JSON.stringify(CARD))
  write(`${stale}.meta.json`, JSON.stringify({ assignments: { completed: 14 } }))
  const { cell } = await runLiftCellTwice(plan, opts)
  assert.ok(cell.error)
  assert.deepEqual([cell.targets, cell.confirmed, cell.completedAssignments], [0, 0, 0])
  assert.equal(existsSync(join(plan.outDir, 'acme-saas-seed1-white-box.json')), false)
})

test('a lift cell runs with the model of the source data dir, and its cost is read from the DB it used', async t => {
  const { opts, plan } = await liftCell(t, LOADS_MODEL)
  const { cell } = await runLiftCellTwice(plan, opts)
  const log = readFileSync(join(plan.outDir, 'run.log'), 'utf8')
  assert.equal(cell.error, undefined, log)
  assert.ok(log.includes('{"models":["vendor/model-x"],"kept":true}'), log)
  assert.equal(cell.costUsd, 0)
})

test('the real benchmark refuses a lift cell whose model key cannot be used', async t => {
  const { opts, plan } = await liftCell(t, '')
  const credentials = join(opts.dataDir, 'credentials')
  const pins = readdirSync(credentials).filter(name => /^model-.*\.pin$/.test(name))
  assert.equal(pins.length, 1)
  // The key is now bound to another endpoint, so the loader must not hand it out.
  writeFileSync(join(credentials, pins[0]!), JSON.stringify({ pinSha256: '0'.repeat(64) }))
  const { cell } = await runLiftCellTwice(plan, { ...opts, repoRoot: ROOT })
  const log = readFileSync(join(plan.outDir, 'run.log'), 'utf8')
  assert.match(log, /loaded 0 usable model profiles/)
  assert.match(cell.error ?? '', /^harness exit /)
})

test('the benchmark accepts every command --tier 2 prints', () => {
  const printed = tierTwoCommand().join('\n').replaceAll('\\\n', ' ')
  const commands = [...printed.matchAll(/benchmark:realistic -- ([^']+)'/g)].map(m => m[1]!)
  assert.equal(commands.length, 3)
  for (const command of commands)
    assert.doesNotThrow(() =>
      parseRealisticArgs(command.trim().split(/\s+/), { KOVO_RB_HELDOUT_SALT: '0'.repeat(48) }),
    )
})
