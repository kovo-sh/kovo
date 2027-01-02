/**
 * Direct tests of the modules behind `scripts/check-unwired.ts` (`scripts/lib/unwired-*.ts`), each with a violating and
 * a clean arm over real parsed files, so `scripts/mutate-fp-guards.mts` maps every module to a suite. The real-process
 * arms are in `check-unwired-ticket-gate-git-fault`, `dj-process-v8-unwired-ticketed-additions-gate` and
 * `qa-p1-ratchet-never-fires-class-flush`.
 */
import assert from 'node:assert/strict'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import { test, type TestContext } from 'node:test'
import * as cli from '../scripts/check-unwired.ts'
import { EMPTY_MOVE_LEDGER, type PathMoveLedger } from '../scripts/lib/path-aliases.ts'
import {
  canonicalizeCycle,
  cycleNodes,
  findRuntimeImportCycles,
} from '../scripts/lib/unwired-import-cycles.ts'
import {
  hasAliasedKey,
  isProductionEntrypoint,
  isReachabilityEntrypoint,
  type UnwiredBaseline,
} from '../scripts/lib/unwired-model.ts'
import { createUnwiredParser, type ParsedFileInfo } from '../scripts/lib/unwired-parse-cache.ts'
import {
  buildBaselineFromResult,
  findDuplicateBaselineEntries,
  isValidIsoDate,
  loadUnwiredBaseline,
  parseUnwiredBaseline,
  raisedUnwiredBaseline,
} from '../scripts/lib/unwired-ratchet.ts'
import {
  analyzeActiveEngineReachability,
  analyzeProductionReachability,
  analyzeUnwiredExports,
} from '../scripts/lib/unwired-reachability.ts'

const FILES: Readonly<Record<string, string>> = {
  'src/server.ts': `import { live } from './server/a.ts'\nimport './server/engine/wired.ts'\nlive()\n`,
  'src/server/a.ts': `import { b } from './b.ts'\nexport const live = () => b\n`,
  'src/server/b.ts': `import { live } from './a.ts'\nexport const b = () => live\n`,
  'src/server/dead.ts': `export const tested = 1\nexport const orphan = 2\n`,
  'src/server/engine/wired.ts': `export const wired = 1\nconsole.log(wired)\n`,
  'src/server/engine/lost.ts': `export const lost = 1\n`,
  'tests/dead.test.ts': `import { tested } from '../src/server/dead.ts'\nconsole.log(tested)\n`,
}

function tree(t: TestContext, files: Readonly<Record<string, string>> = FILES): string {
  const root = mkdtempSync(join(tmpdir(), 'unwired-modules-'))
  t.after(() => rmSync(root, { recursive: true, force: true }))
  for (const [rel, text] of Object.entries(files)) {
    mkdirSync(dirname(join(root, rel)), { recursive: true })
    writeFileSync(join(root, rel), text)
  }
  return root
}

function parsed(t: TestContext): Map<string, ParsedFileInfo> {
  const parser = createUnwiredParser(tree(t))
  const out = new Map<string, ParsedFileInfo>()
  for (const rel of Object.keys(FILES))
    out.set(rel, parser.parse(rel, rel.startsWith('tests/'), rel === 'src/server.ts'))
  parser.finish()
  return out
}

const CYCLE = 'src/server/a.ts -> src/server/b.ts -> src/server/a.ts'
const baseline = (over: Partial<UnwiredBaseline> = {}): UnwiredBaseline => ({
  version: 1,
  allowedCycles: [],
  keepUnwired: [],
  baselinedExports: [],
  ...over,
})

test('import cycles: the one runtime cycle is found and canonicalized; an acyclic set has none', t => {
  const files = parsed(t)
  assert.deepEqual(findRuntimeImportCycles(files), [CYCLE])
  assert.deepEqual(cycleNodes(CYCLE), ['src/server/a.ts', 'src/server/b.ts'])
  assert.equal(canonicalizeCycle(CYCLE, EMPTY_MOVE_LEDGER), CYCLE)
  files.delete('src/server/b.ts')
  assert.deepEqual(findRuntimeImportCycles(files), [])
})

test('import cycles: a ledger move maps the node and re-rotates to the smallest path', () => {
  const move = { wave: 'W0', shimExpiresWave: 'W1', kind: 'move' } as const
  const ledger: PathMoveLedger = {
    version: 1,
    moves: [{ from: 'src/server/a.ts', to: 'src/server/z.ts', ...move }],
  }
  assert.equal(
    canonicalizeCycle(CYCLE, ledger),
    'src/server/b.ts -> src/server/z.ts -> src/server/b.ts',
  )
})

test('model: entrypoint predicates and key membership', () => {
  const entry = new Set(['src/server.ts'])
  assert.equal(isProductionEntrypoint('src/server.ts', entry), true)
  assert.equal(isProductionEntrypoint('worker/main.ts', entry), true)
  assert.equal(isProductionEntrypoint('worker/main.test.ts', entry), false)
  assert.equal(isProductionEntrypoint('src/client.tsx', entry), false)
  assert.equal(isReachabilityEntrypoint('src/client.tsx', entry, new Set(['src/client.tsx'])), true)
  assert.equal(isReachabilityEntrypoint('src/server/a.ts', entry, new Set()), false)
  assert.equal(hasAliasedKey(new Set(['a::b']), 'a::b', EMPTY_MOVE_LEDGER), true)
  assert.equal(hasAliasedKey(new Set(['a::b']), 'a::c', EMPTY_MOVE_LEDGER), false)
})

test('reachability: test-only and orphan exports are told apart from live ones', t => {
  const files = parsed(t)
  const res = analyzeUnwiredExports(files)
  const kinds = Object.fromEntries(res.unwired.map(u => [u.key, u.kind]))
  assert.equal(kinds['src/server/dead.ts::tested'], 'test_only')
  assert.equal(kinds['src/server/dead.ts::orphan'], 'unreferenced')
  assert.ok(res.wiredKeys.has('src/server/a.ts::live'))
  const walk = analyzeProductionReachability(files, res.testImportersByKey)
  assert.equal(walk.entrypoints, 1)
  assert.deepEqual(walk.testOnlyKeys, ['src/server/dead.ts::tested'])
  assert.deepEqual(walk.unreachableKeys, [
    'src/server/dead.ts::orphan',
    'src/server/engine/lost.ts::lost',
  ])
})

test('reachability: an unwired active-engine module is new until baselined, and a wired one goes stale', t => {
  const files = parsed(t)
  const bare = analyzeActiveEngineReachability(files, { baseline: [] })
  const lost = { file: 'src/server/engine/lost.ts', reason: 'orphan', importers: [] }
  assert.deepEqual(bare.newUnreachable, [lost])
  assert.equal(bare.reachable, 1)
  const held = analyzeActiveEngineReachability(files, {
    baseline: ['src/server/engine/lost.ts', 'src/server/engine/wired.ts'],
  })
  assert.deepEqual(held.newUnreachable, [])
  assert.deepEqual(held.staleBaseline, ['src/server/engine/wired.ts'])
})

test('ratchet: a raised baseline, a duplicate row and a malformed file are each caught', t => {
  const gate = { kind: 'trailers', allowed: () => new Set<string>() } as const
  const raised = (candidate: UnwiredBaseline) =>
    raisedUnwiredBaseline(baseline(), candidate, gate, EMPTY_MOVE_LEDGER)
  assert.deepEqual(raised(baseline()), [])
  assert.deepEqual(raised(baseline({ allowedCycles: [CYCLE], baselinedExports: ['a::b'] })), [
    `allowedCycles + ${CYCLE}`,
    'baselinedExports + a::b (no ticketedAdditions entry)',
  ])
  assert.deepEqual(findDuplicateBaselineEntries(baseline({ baselinedExports: ['a::b'] })), [])
  assert.deepEqual(findDuplicateBaselineEntries(baseline({ baselinedExports: ['a::b', 'a::b'] })), [
    'baselinedExports: a::b (x2)',
  ])
  assert.throws(() => parseUnwiredBaseline('{"version":2}', 'x.json'), /x\.json: malformed/)
  assert.deepEqual(
    loadUnwiredBaseline(join(tree(t, {}), 'absent.json')).keepUnwired,
    cli.DEFAULT_KEEP_UNWIRED,
  )
  assert.equal(isValidIsoDate('2099-02-28'), true)
  assert.equal(isValidIsoDate('2099-02-30'), false)
})

test('the CLI module scans through the same modules and re-exports them', t => {
  const res = cli.runUnwiredCheck({
    rootDir: tree(t),
    baseline: baseline(),
    moveLedger: EMPTY_MOVE_LEDGER,
  })
  assert.equal(res.ok, false)
  assert.deepEqual(res.newCycles, [CYCLE])
  const built = buildBaselineFromResult(res, [], [])
  assert.deepEqual(built.allowedCycles, [CYCLE])
  assert.deepEqual(
    built.baselinedExports,
    res.newUnwiredExports.map(u => u.key),
  )
  assert.equal(cli.raisedUnwiredBaseline, raisedUnwiredBaseline)
  assert.equal(cli.findRuntimeImportCycles, findRuntimeImportCycles)
  assert.equal(cli.analyzeActiveEngineReachability, analyzeActiveEngineReachability)
})
