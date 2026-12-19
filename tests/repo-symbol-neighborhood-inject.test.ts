import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import {
  mkdirSync,
  mkdtempSync,
  readdirSync,
  rmSync,
  statSync,
  utimesSync,
  writeFileSync,
} from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { after, test } from 'node:test'
import { fileURLToPath } from 'node:url'
import {
  formatLeaseBriefTelemetry,
  HOST_LEASE_HEADING,
  injectLeaseWithTurn0Neighborhood,
} from '../scripts/lib/dispatch-lease-prompt-inject.mts'
import {
  formatTurn0SymbolNeighborhood,
  loadOrBuildSymbolMap,
  SYMBOL_MAP_RETAINED_SHAS,
  TURN0_NEIGHBORHOOD_HEADING,
} from '../scripts/lib/repo-symbol-neighborhood.mts'

const repoRoot = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const scratch = mkdtempSync(join(tmpdir(), 'kovo-symbol-neighborhood-'))
after(() => rmSync(scratch, { recursive: true, force: true }))
let seq = 0
const freshDir = (label: string): string => {
  seq += 1
  const dir = join(scratch, `${label}-${seq}`)
  mkdirSync(dir, { recursive: true })
  return dir
}

const GIT_ISOLATION = ['-c', 'core.hooksPath=/dev/null', '-c', 'commit.gpgsign=false']
function git(repo: string, ...args: string[]): string {
  const r = spawnSync('git', ['-C', repo, ...GIT_ISOLATION, ...args], { encoding: 'utf8' })
  assert.equal(r.status, 0, `git ${args.join(' ')}: ${r.stderr}`)
  return r.stdout.trim()
}

/** A committed fixture repo; returns its path. */
function fixtureRepo(files: Record<string, string>): string {
  const repo = freshDir('repo')
  for (const [rel, text] of Object.entries(files)) {
    mkdirSync(dirname(join(repo, rel)), { recursive: true })
    writeFileSync(join(repo, rel), text)
  }
  git(repo, 'init', '-q', '-b', 'main')
  git(repo, 'add', '-A')
  git(
    repo,
    '-c',
    'user.name=fixture',
    '-c',
    'user.email=fixture@example.invalid',
    'commit',
    '-qm',
    'fixture',
  )
  return repo
}

const baseFixture = {
  'src/lib.ts': [
    "import { helper } from './util.js'",
    "export { helper as reHelper } from './util.ts'",
    "export * from './types.ts'",
    'export function run(): number { return helper() }',
    'export async function runAsync(): Promise<number> { return helper() }',
    'export class Runner {}',
    'export interface RunOptions { fast: boolean }',
    'export type RunMode = "a" | "b"',
    'export const LIMIT_MS = 5, { left, right: renamed } = { left: 1, right: 2 }',
    'export enum Kind { A }',
    'const internal = 1',
    'export { internal as publicInternal }',
    'export default run',
  ].join('\n'),
  'src/util.ts': 'export const helper = (): number => 1\n',
  'src/types.ts': 'export type Shape = { id: string }\n',
  'src/app.ts':
    "import { run } from './lib.ts'\nconst m = await import('./util.ts')\nrun(); void m\n",
  'scripts/cli.mjs':
    "const lib = require('../src/lib.ts')\nimport fs from 'node:fs'\nvoid lib; void fs\n",
  'tests/lib.test.ts': "import { run } from '../src/lib.ts'\nrun()\n",
  'docs/readme.md': '# not source\n',
}

test('fixture map: exports, direct imports, callers and tests come from HEAD, not the dirty worktree', () => {
  const repo = fixtureRepo(baseFixture)
  // A worktree-only edit after the commit must not leak into the HEAD-keyed graph.
  writeFileSync(
    join(repo, 'src/types.ts'),
    "import '../src/app.ts'\nexport type Shape = { id: string }\n",
  )
  const cacheDir = freshDir('cache')
  const result = formatTurn0SymbolNeighborhood({
    repoDir: repo,
    lease: ['src/lib.ts', 'src/types.ts', 'src/**', 'docs/readme.md', 'src/'],
    cacheDir,
  })
  assert.equal(result.kind, 'rendered')
  if (result.kind !== 'rendered') return
  assert.deepEqual(result.files, ['src/lib.ts', 'src/types.ts'])
  assert.deepEqual(result.load.map.files, [
    'scripts/cli.mjs',
    'src/app.ts',
    'src/lib.ts',
    'src/types.ts',
    'src/util.ts',
    'tests/lib.test.ts',
  ])
  const lines = result.markdown.split('\n')
  assert.equal(lines[0], TURN0_NEIGHBORHOOD_HEADING)
  const libAt = lines.indexOf('### `src/lib.ts`')
  assert.deepEqual(lines.slice(libAt + 1, libAt + 5), [
    '- exports (13): `fn run`, `fn runAsync`, `class Runner`, `type RunMode`, `type RunOptions`, ' +
      '`const LIMIT_MS`, `const default`, `const left`, `const publicInternal`, `const renamed`, `enum Kind`, ' +
      "`reexport * from './types.ts'`, `reexport reHelper`",
    '- imports (2): `src/types.ts`, `src/util.ts`',
    '- callers (2): `scripts/cli.mjs`, `src/app.ts`',
    '- tests (1): `tests/lib.test.ts`',
  ])
  const typesAt = lines.indexOf('### `src/types.ts`')
  assert.deepEqual(lines.slice(typesAt + 1), [
    '- exports (1): `type Shape`',
    '- imports (0)',
    '- callers (1): `src/lib.ts`',
    '- tests (0)',
  ])
})

test('per-SHA cache: miss builds, hit reuses and refreshes LRU mtime, corrupt file rebuilds', () => {
  const repo = fixtureRepo(baseFixture)
  const cacheDir = freshDir('cache')
  const first = loadOrBuildSymbolMap({ repoDir: repo, cacheDir })
  assert.equal(first.cache, 'absent')
  assert.equal(first.cachePath, join(cacheDir, `${git(repo, 'rev-parse', 'HEAD')}.json`))
  const old = new Date(Date.UTC(2020, 0, 1))
  utimesSync(first.cachePath, old, old)
  const second = loadOrBuildSymbolMap({ repoDir: repo, cacheDir })
  assert.equal(second.cache, 'hit')
  assert.deepEqual(second.map, first.map)
  assert.ok(statSync(first.cachePath).mtimeMs > old.getTime(), 'a hit refreshes the LRU mtime')

  writeFileSync(first.cachePath, '{"schema":')
  const rebuilt = loadOrBuildSymbolMap({ repoDir: repo, cacheDir })
  assert.equal(rebuilt.cache, 'corrupt')
  assert.deepEqual(rebuilt.map, first.map)

  git(
    repo,
    '-c',
    'user.name=f',
    '-c',
    'user.email=f@example.invalid',
    'commit',
    '-qm',
    'next',
    '--allow-empty',
  )
  const nextSha = loadOrBuildSymbolMap({ repoDir: repo, cacheDir })
  assert.equal(nextSha.cache, 'absent', 'a new HEAD SHA is a new cache key')
  assert.equal(readdirSync(cacheDir).filter(name => name.endsWith('.json')).length, 2)
})

test('LRU prune keeps the most recent SYMBOL_MAP_RETAINED_SHAS maps and reports the evicted ones', () => {
  const repo = fixtureRepo(baseFixture)
  const cacheDir = freshDir('cache')
  const seeded = Array.from(
    { length: SYMBOL_MAP_RETAINED_SHAS },
    (_, i) => `${String(i).repeat(40)}.json`,
  )
  seeded.forEach((name, i) => {
    writeFileSync(join(cacheDir, name), '{}')
    const at = new Date(Date.UTC(2021, 0, 1 + i))
    utimesSync(join(cacheDir, name), at, at)
  })
  writeFileSync(join(cacheDir, 'unrelated.txt'), 'kept')
  const load = loadOrBuildSymbolMap({ repoDir: repo, cacheDir })
  assert.deepEqual(load.pruned, [seeded[0]], 'the least recently used map is evicted')
  const left = readdirSync(cacheDir).sort()
  assert.equal(left.filter(name => name.endsWith('.json')).length, SYMBOL_MAP_RETAINED_SHAS)
  assert.ok(
    left.includes('unrelated.txt') && left.includes(`${git(repo, 'rev-parse', 'HEAD')}.json`),
  )
})

test('rendering is bounded per list with explicit +N more telemetry and deterministic across cache hits', () => {
  const callers = Object.fromEntries(
    Array.from({ length: 15 }, (_, i) => [
      `src/c${String(i).padStart(2, '0')}.ts`,
      "import { hub } from './hub.ts'\nvoid hub\n",
    ]),
  )
  const exportsText = Array.from(
    { length: 30 },
    (_, i) => `export const s${String(i).padStart(2, '0')} = ${i}`,
  )
  const repo = fixtureRepo({
    'src/hub.ts': `${exportsText.join('\n')}\nexport const hub = 1\n`,
    ...callers,
  })
  const cacheDir = freshDir('cache')
  const built = formatTurn0SymbolNeighborhood({ repoDir: repo, lease: ['src/hub.ts'], cacheDir })
  const hit = formatTurn0SymbolNeighborhood({ repoDir: repo, lease: ['./src/hub.ts'], cacheDir })
  assert.ok(built.kind === 'rendered' && hit.kind === 'rendered')
  assert.equal(hit.load.cache, 'hit')
  assert.equal(hit.markdown, built.markdown)
  const callerLine = built.markdown.split('\n').find(line => line.startsWith('- callers'))!
  assert.match(callerLine, /^- callers \(15\): `src\/c00\.ts`, .*`src\/c11\.ts`, … \+3 more$/)
  const exportLine = built.markdown.split('\n').find(line => line.startsWith('- exports'))!
  assert.match(exportLine, /^- exports \(31\): .*, … \+7 more$/)
  assert.ok(built.markdown.length < 1_500, `section stays compact (${built.markdown.length} chars)`)
})

test('fail-open: missing leased files render a note, non-source leases are empty, git errors surface', () => {
  const repo = fixtureRepo(baseFixture)
  const cacheDir = freshDir('cache')
  const missing = formatTurn0SymbolNeighborhood({
    repoDir: repo,
    lease: ['src/new-file.ts'],
    cacheDir,
  })
  assert.equal(missing.kind, 'rendered')
  if (missing.kind === 'rendered')
    assert.match(
      missing.markdown,
      /### `src\/new-file\.ts`\n- not present at this HEAD or in the worktree/,
    )
  writeFileSync(join(repo, 'src/untracked.ts'), "export const fresh = 1\nimport './lib.ts'\n")
  const untracked = formatTurn0SymbolNeighborhood({
    repoDir: repo,
    lease: ['src/untracked.ts'],
    cacheDir,
  })
  assert.ok(untracked.kind === 'rendered')
  assert.match(untracked.markdown, /- exports \(1\): `const fresh`\n- not tracked at this HEAD/)
  assert.deepEqual(
    formatTurn0SymbolNeighborhood({ repoDir: repo, lease: ['docs/readme.md', 'src/**'], cacheDir }),
    { kind: 'empty', reason: 'no_source_files' },
  )
  const notRepo = freshDir('not-a-repo')
  assert.throws(
    () => formatTurn0SymbolNeighborhood({ repoDir: notRepo, lease: ['a.ts'], cacheDir }),
    /git rev-parse failed/,
  )
})

test('dispatch wrapper appends the neighborhood after the lease section, idempotently, and fails open', () => {
  const repo = fixtureRepo(baseFixture)
  const cacheDir = freshDir('cache')
  const brief = '# Stream `demo`\n\n## Goal\nDo it.\n'
  const lease = ['src/lib.ts', 'tests/lib.test.ts']
  const first = injectLeaseWithTurn0Neighborhood({
    promptText: brief,
    lease,
    allowKernel: false,
    repoDir: repo,
    cacheDir,
    maxBytes: Infinity,
  })
  assert.equal(first.injection.kind, 'injected')
  assert.equal(first.neighborhood.kind, 'appended')
  if (first.injection.kind !== 'injected' || first.neighborhood.kind !== 'appended') return
  assert.deepEqual(first.neighborhood.files, ['src/lib.ts', 'tests/lib.test.ts'])
  const text = first.injection.promptText
  assert.ok(text.indexOf(HOST_LEASE_HEADING) < text.indexOf(TURN0_NEIGHBORHOOD_HEADING))
  assert.match(text, /### `tests\/lib\.test\.ts`\n- exports: none\n- imports \(1\): `src\/lib\.ts`/)
  assert.ok(text.endsWith('\n'))

  const again = injectLeaseWithTurn0Neighborhood({
    promptText: text,
    lease,
    allowKernel: false,
    repoDir: repo,
    cacheDir,
    maxBytes: Infinity,
  })
  assert.equal(again.injection.kind, 'deduplicated')
  if (again.injection.kind === 'deduplicated') assert.equal(again.injection.promptText, text)

  const unioned = injectLeaseWithTurn0Neighborhood({
    promptText: `${brief}\n## Strictly Scoped File Lease\n- \`other.ts\`\n`,
    lease,
    allowKernel: false,
    repoDir: repo,
    cacheDir,
    maxBytes: Infinity,
  })
  assert.equal(unioned.injection.kind, 'unioned')
  if (unioned.injection.kind === 'unioned')
    assert.deepEqual(unioned.injection.lease, ['other.ts', 'src/lib.ts', 'tests/lib.test.ts'])
  assert.equal(unioned.neighborhood.kind, 'appended')

  const noSource = injectLeaseWithTurn0Neighborhood({
    promptText: brief,
    lease: ['docs/readme.md'],
    allowKernel: false,
    repoDir: repo,
    cacheDir,
    maxBytes: Infinity,
  })
  assert.deepEqual(noSource.neighborhood, { kind: 'skipped', reason: 'no_source_files' })

  const broken = injectLeaseWithTurn0Neighborhood({
    promptText: brief,
    lease,
    allowKernel: false,
    repoDir: freshDir('not-a-repo'),
    cacheDir,
    maxBytes: Infinity,
  })
  assert.equal(broken.injection.kind, 'injected')
  assert.equal(broken.neighborhood.kind, 'unavailable')
  if (broken.neighborhood.kind === 'unavailable') {
    assert.equal(broken.neighborhood.code, 'symbol_map_error')
    assert.match(broken.neighborhood.message, /git rev-parse failed/)
  }
  assert.doesNotMatch(
    broken.injection.kind === 'injected' ? broken.injection.promptText : '',
    /Turn-0/,
  )
})

test('real repo: graph edges for ts-imports.ts and dispatch-lease-validate.mts match their source', () => {
  const cacheDir = freshDir('cache')
  const result = formatTurn0SymbolNeighborhood({
    repoDir: repoRoot,
    lease: ['scripts/lib/ts-imports.ts', 'scripts/lib/dispatch-lease-validate.mts'],
    cacheDir,
  })
  assert.equal(result.kind, 'rendered')
  if (result.kind !== 'rendered') return
  assert.ok(result.load.elapsedMs < 10_000, `cold build ${result.load.elapsedMs}ms`)
  const { files, imports } = result.load.map
  const at = (file: string) => {
    const index = files.indexOf(file)
    assert.ok(index >= 0, `${file} is in the HEAD map`)
    return index
  }
  const tsImports = at('scripts/lib/ts-imports.ts')
  const validate = at('scripts/lib/dispatch-lease-validate.mts')
  assert.ok(imports[validate]!.includes(tsImports), 'dispatch-lease-validate imports ts-imports')
  assert.ok(imports[tsImports]!.includes(at('scripts/lib/path-aliases.ts')))
  assert.ok(imports[at('tests/dispatch-lease-validate-and-importers.test.ts')]!.includes(validate))
  const section = result.markdown.slice(result.markdown.indexOf('### `scripts/lib/ts-imports.ts`'))
  assert.match(section, /- exports \(\d+\): .*`fn resolutionCandidates`/)
  assert.match(section, /- imports \(1\): `scripts\/lib\/path-aliases\.ts`/)
  assert.match(section, /- callers \(\d+\): .*`scripts\/lib\/dispatch-lease-validate\.mts`/)
  const validateSection = result.markdown.slice(
    result.markdown.indexOf('### `scripts/lib/dispatch-lease-validate.mts`'),
    result.markdown.indexOf('### `scripts/lib/ts-imports.ts`'),
  )
  assert.match(
    validateSection,
    /- tests \(\d+\): .*`tests\/dispatch-lease-validate-and-importers\.test\.ts`/,
  )
})

test('CLI end to end: prints the section and a JSON cache summary against a fixture repo', () => {
  const repo = fixtureRepo(baseFixture)
  const cacheDir = freshDir('cache')
  const script = join(repoRoot, 'scripts/lib/repo-symbol-neighborhood.mts')
  const run = (...args: string[]) =>
    spawnSync(process.execPath, [script, '--repo', repo, '--cache-dir', cacheDir, ...args], {
      encoding: 'utf8',
      timeout: 15_000,
    })
  const json = run('--json', 'src/util.ts')
  assert.equal(json.status, 0, json.stderr)
  const summary = JSON.parse(json.stdout) as {
    kind: string
    files: string[]
    load: { cache: string }
  }
  assert.deepEqual(
    [summary.kind, summary.files, summary.load.cache],
    ['rendered', ['src/util.ts'], 'absent'],
  )
  const text = run('src/util.ts')
  assert.equal(text.status, 0, text.stderr)
  assert.match(text.stdout, /^## Turn-0 Symbol & Caller Neighborhood\n/)
  assert.match(text.stdout, /- callers \(2\): `src\/app\.ts`, `src\/lib\.ts`\n/)
  const none = run('docs/readme.md')
  assert.equal(none.status, 0)
  assert.equal(none.stdout, '')
  assert.match(none.stderr, /no concrete leased source files \(no_source_files\)/)
})

test('dispatch wrapper omits whatever exceeds the byte budget and reports it, never truncating', () => {
  const repo = fixtureRepo(baseFixture)
  const cacheDir = freshDir('cache')
  const brief = '# Stream `demo`\n\n## Goal\nDo it.\n'
  const input = {
    promptText: brief,
    lease: ['src/lib.ts'],
    allowKernel: false,
    repoDir: repo,
    cacheDir,
  }
  const full = injectLeaseWithTurn0Neighborhood({ ...input, maxBytes: Infinity })
  assert.equal(full.neighborhood.kind, 'appended')
  const fullBytes = Buffer.byteLength(
    full.injection.kind === 'injected' ? full.injection.promptText : '',
  )
  assert.match(
    formatLeaseBriefTelemetry('demo', full),
    /^\[kovo-dispatch\] LEASE_BRIEF job=demo lease=injected turn0=appended files=src\/lib\.ts cache=absent elapsed_ms=\d+ pruned=0$/,
  )

  const tight = injectLeaseWithTurn0Neighborhood({ ...input, maxBytes: fullBytes - 1 })
  assert.equal(tight.injection.kind, 'injected')
  assert.deepEqual(tight.neighborhood, {
    kind: 'omitted',
    reason: 'max_prompt_bytes',
    promptBytes: fullBytes,
    maxBytes: fullBytes - 1,
  })
  if (tight.injection.kind === 'injected') {
    assert.ok(tight.injection.promptText.includes(HOST_LEASE_HEADING))
    assert.ok(!tight.injection.promptText.includes(TURN0_NEIGHBORHOOD_HEADING))
  }
  assert.match(
    formatLeaseBriefTelemetry('demo', tight),
    / lease=injected turn0=omitted reason=max_prompt_bytes /,
  )

  const none = injectLeaseWithTurn0Neighborhood({ ...input, maxBytes: Buffer.byteLength(brief) })
  assert.deepEqual(none.injection, {
    kind: 'unchanged',
    reason: 'max_prompt_bytes',
    promptText: brief,
  })
  assert.equal(none.neighborhood.kind, 'omitted')
})

/** The dispatcher wiring: `kovo-dispatch.mjs --dag --dry-run --json` against a fixture repo (real process). */
function dispatchFixture(brief: string, lease: string[]) {
  const repo = fixtureRepo(baseFixture)
  const home = freshDir('home')
  const root = freshDir('dag')
  writeFileSync(join(root, 'brief.md'), brief)
  const dag = join(root, 'dag.json')
  writeFileSync(dag, JSON.stringify([{ stream: 'demo', promptFile: 'brief.md', lease }]))
  const r = spawnSync(
    process.execPath,
    [join(repoRoot, 'scripts/kovo-dispatch.mjs'), '--dag', dag, '--dry-run', '--json'],
    { cwd: repo, encoding: 'utf8', timeout: 30_000, env: { ...process.env, HOME: home } },
  )
  return { ...r, home }
}

test('kovo-dispatch DAG plan injects the host lease section and the Turn-0 neighborhood into the brief', () => {
  const run = dispatchFixture('# Stream `demo`\n\n## Goal\nDo it.\n', ['src/lib.ts'])
  assert.equal(run.status, 0, run.stderr)
  const plan = JSON.parse(run.stdout) as { jobs: { runBatchJob: { cmd: string } }[] }
  const encoded = /'--prompt-b64' '([^']+)'/.exec(plan.jobs[0]!.runBatchJob.cmd)![1]!
  const prompt = Buffer.from(encoded, 'base64').toString('utf8')
  assert.ok(
    prompt.includes(`${HOST_LEASE_HEADING}\n`),
    'host lease section reaches the worker brief',
  )
  const turn0 = prompt.indexOf(TURN0_NEIGHBORHOOD_HEADING)
  assert.ok(
    turn0 > prompt.indexOf(HOST_LEASE_HEADING),
    'Turn-0 neighborhood follows the lease section',
  )
  assert.match(prompt.slice(turn0), /- callers \(2\): `scripts\/cli\.mjs`, `src\/app\.ts`/)
  assert.match(
    run.stderr,
    /LEASE_BRIEF job=demo lease=injected turn0=appended files=src\/lib\.ts cache=absent /,
  )
  const cached = readdirSync(join(run.home, '.cache/kovo/symbol-maps'))
  assert.equal(cached.length, 1, 'the per-SHA map lands in the default cache dir')
})

test('kovo-dispatch unions a brief lease section that drifts from the JSON lease (soft hints)', () => {
  const brief = '# Stream `demo`\n\n## Strictly Scoped File Lease\n- `src/other.ts`\n'
  const run = dispatchFixture(brief, ['src/lib.ts'])
  assert.equal(run.status, 0, run.stderr)
  assert.match(
    run.stderr,
    /LEASE_BRIEF job=demo lease=unioned replaced_sections=1 dag_only=1 brief_only=1 /,
  )
  const plan = JSON.parse(run.stdout) as {
    jobs: { lease: string[]; runBatchJob: { cmd: string } }[]
  }
  assert.deepEqual(
    plan.jobs[0]!.lease,
    ['src/lib.ts'],
    'the landing lease stays the DAG JSON lease',
  )
  const encoded = /'--prompt-b64' '([^']+)'/.exec(plan.jobs[0]!.runBatchJob.cmd)![1]!
  const prompt = Buffer.from(encoded, 'base64').toString('utf8')
  assert.match(prompt, /- `src\/lib\.ts`\n- `src\/other\.ts`/)
})
