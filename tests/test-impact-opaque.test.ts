/**
 * Test-10x C1 (`scripts/lib/test-impact-opaque.mts` + the URL folder's temp-dir roots): a reached test is a sink for
 * `path` edges, a scoped-routed JSON seeds its direct observers only, `mkdtemp(tmpdir())` imports are external (never
 * an opaque repo wildcard), the reviewed dynamic-import registry narrows run-static-checks (to the gate registry's
 * static_check sites) / serve edges, and the real
 * selector CLI keeps a non-kernel fixture edit on the spine (live-repo bounds: test-impact-kernel-closure.test.ts).
 * Each resolved loader of the CLI is an edge to all it loads. The registry's keys are fresh and make no
 * edge, and the one check whose rule folders make none runs in every gate.
 * Also `.test.mjs` files (scripts/lib/mjs-suite-shards.mts): every one belongs to exactly one shard, those with a `@linux-only`
 * line to the Linux one, each ends with the process that runs it, one that fails, crashes
 * or runs no case fails it, and a change to one or to anything it imports selects its shard.
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { once } from 'node:events'
import { mkdirSync, mkdtempSync, readdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import { test, type TestContext } from 'node:test'
import { fileURLToPath } from 'node:url'
import ts from 'typescript-v6'
import {
  linuxOnlyReason,
  MJS_SHARD_COUNTS,
  mjsShard,
  mjsSuites,
  mjsSuitesOfShard,
  type MjsShardKind,
} from '../scripts/lib/mjs-suite-shards.mts'
import {
  buildImportGraph,
  buildReverseEdges,
  listCodeFiles,
} from '../scripts/lib/test-impact-graph.ts'
import {
  directObserverTests,
  reverseReach,
  type ReachScope,
} from '../scripts/lib/test-impact-opaque.mts'
import { resolveUrlAndBarrelEdges } from '../scripts/lib/test-impact-url-barrel.mts'
import {
  assertMjsSuitePassed,
  failedMjsCases,
  runMjsSuite,
  settleMjsSuite,
} from './helpers/mjs-suite-run.ts'
import { listenDisposable } from './helpers/disposable.ts'
import { startForTest } from './helpers/spawn-async.ts'
import { ALWAYS_ON, makeFixture, T, write } from './helpers/test-impact-fixture.ts'

const ROOT = join(dirname(fileURLToPath(import.meta.url)), '..')

function scope(
  edges: ReadonlyArray<readonly [from: string, to: string, kind: 'import' | 'path']>,
  changed: readonly string[],
): ReachScope {
  const reverse = new Map<string, string[]>()
  const reverseImport = new Map<string, string[]>()
  for (const [from, to, kind] of edges)
    for (const map of kind === 'import' ? [reverse, reverseImport] : [reverse])
      map.set(to, [...(map.get(to) ?? []), from])
  const tests = new Set(edges.flatMap(([a, b]) => [a, b]).filter(f => f.endsWith('.test.ts')))
  return {
    reverse,
    reverseIndirect: reverse,
    reverseImport,
    changed: new Set(changed),
    tests,
    narrow: undefined,
  }
}

test('reach: a reached test is a path-edge sink; a changed test keeps its path readers', () => {
  const edges = [
    ['tests/a.test.ts', 'src/lib.ts', 'import'],
    ['scripts/runner.ts', 'src/lib.ts', 'import'],
    ['tests/spawner.test.ts', 'scripts/runner.ts', 'path'],
    ['scripts/census.ts', 'tests/a.test.ts', 'path'],
    ['tests/census.test.ts', 'scripts/census.ts', 'import'],
    ['tests/b.test.ts', 'tests/a.test.ts', 'import'],
  ] as const
  const lib = reverseReach(scope(edges, ['src/lib.ts']), ['src/lib.ts'])
  assert.deepEqual(
    [...lib].sort(),
    [
      'scripts/runner.ts',
      'src/lib.ts',
      'tests/a.test.ts',
      'tests/b.test.ts',
      'tests/spawner.test.ts',
    ],
    'a spawned script keeps its path referrers; a reached test only its importers',
  )
  const own = reverseReach(scope(edges, ['tests/a.test.ts']), ['tests/a.test.ts'])
  assert.ok(own.has('tests/census.test.ts'), 'a changed test text reaches the census reading it')
})

test('scoped JSON: direct referrer tests + importers of a direct referrer, never wider closures', () => {
  const s = scope(
    [
      ['scripts/reader.ts', 'scripts/w.json', 'path'],
      ['tests/direct.test.ts', 'scripts/w.json', 'path'],
      ['tests/reader.test.ts', 'scripts/reader.ts', 'import'],
      ['scripts/wider.ts', 'scripts/reader.ts', 'import'],
      ['tests/wider.test.ts', 'scripts/wider.ts', 'import'],
    ],
    ['scripts/w.json'],
  )
  assert.deepEqual(directObserverTests(s, 'scripts/w.json').sort(), [
    'tests/direct.test.ts',
    'tests/reader.test.ts',
  ])
})

test('folder: imports below a mkdtemp(tmpdir()) root are external; a cwd-relative mkdtemp stays opaque', t => {
  const root = mkdtempSync(join(tmpdir(), 'kovo-ti-opaque-'))
  t.after(() => rmSync(root, { recursive: true, force: true }))
  const file = 'scripts/tmp-loader.mts'
  mkdirSync(join(root, 'scripts'), { recursive: true })
  writeFileSync(
    join(root, file),
    [
      "import { mkdtempSync, realpathSync } from 'node:fs'",
      "import { tmpdir } from 'node:os'",
      "import { join } from 'node:path'",
      "import { pathToFileURL } from 'node:url'",
      'export async function load(app: string) {',
      "  const dir = mkdtempSync(join(tmpdir(), 'x-'))",
      "  await import(pathToFileURL(join(dir, app, 'src/app.mjs')).href)",
      "  await import(pathToFileURL(join(realpathSync(mkdtempSync(join(tmpdir(), 'y-'))), 'a.mjs')).href)",
      "  await import(pathToFileURL(join(mkdtempSync('rel-'), 'b.mjs')).href)",
      '}',
      '',
    ].join('\n'),
  )
  const sites = resolveUrlAndBarrelEdges(root, [file]).get(file)?.dynamicSites ?? []
  assert.deepEqual(
    sites.map(s => s.resolutions.map(r => r.kind)),
    [['external'], ['external'], ['opaque']],
  )
})

test('registry: run-static-checks loads the gate registry checks only; serve.ts loads its bundle entries', () => {
  const graph = buildImportGraph(ROOT, ['scripts/run-static-checks.ts', 'scripts/serve.ts'])
  const checks = [...(graph.forward.get('scripts/run-static-checks.ts') ?? [])]
    .filter(([, kind]) => kind === 'import')
    .map(([f]) => f)
  assert.ok(
    checks.includes('scripts/check-empty-catch.ts'),
    'a registry static_check script is an edge',
  )
  assert.ok(
    !checks.includes('scripts/check-kis-flips.mts'),
    'a check-* outside the registry is no edge',
  )
  assert.ok(!checks.includes('scripts/kovo-dispatch.mjs'), 'a non-check script is no scope edge')
  const serve = graph.forward.get('scripts/serve.ts')
  for (const entry of ['src/server.ts', 'src/router.tsx'])
    assert.equal(serve?.get(entry), 'import', `serve.ts -> ${entry}`)
  assert.equal(
    serve?.has('src/components/project/ProjectInventoryTab.tsx'),
    false,
    'no blanket src/ scope',
  )
  for (const f of ['scripts/run-static-checks.ts', 'scripts/serve.ts'])
    assert.equal(graph.opaque.has(f), false, `${f} is not opaque`)
})

const REGISTRY = 'scripts/lib/test-impact-opaque.mts'

/** The registry's keys, read from its source: the table is private, so that its keys provably stay names. */
function registryKeys(): string[] {
  const text = readFileSync(join(ROOT, REGISTRY), 'utf8')
  const keys: string[] = []
  ts.forEachChild(ts.createSourceFile(REGISTRY, text, ts.ScriptTarget.Latest, true), s => {
    const d = ts.isVariableStatement(s) ? s.declarationList.declarations[0] : undefined
    if (d?.name.getText() !== 'DYNAMIC_IMPORT_RESOLUTIONS' || !d.initializer) return
    assert.ok(ts.isObjectLiteralExpression(d.initializer))
    for (const p of d.initializer.properties) {
      assert.ok(p.name && ts.isStringLiteral(p.name), p.getText())
      keys.push(p.name.text)
    }
  })
  assert.ok(keys.length > 0, 'the registry table was not found')
  return keys
}

test('registry: every key names a file or folder that still has a non-literal import', () => {
  const stale = registryKeys().filter(key => {
    const files = key.endsWith('/') ? listCodeFiles(ROOT, key.slice(0, -1)) : [key]
    return !files.some(f =>
      /\b(?:import|require)\(\s*[^\s'")]/.test(readFileSync(join(ROOT, f), 'utf8')),
    )
  })
  assert.deepEqual(stale, [], 'renamed, moved, deleted or no longer dynamic: update the registry')
})

/** What a loader's reviewed import can load in this checkout, listed here without the registry's own pattern. */
function loadedByReviewedImports(): ReadonlyArray<{
  loader: string
  suite: string
  files: readonly string[]
}> {
  const compat = 'packages/cli/assets/emulate-compat'
  const services = readdirSync(join(ROOT, compat, 'services'))
    .filter(f => f.endsWith('.mjs'))
    .map(f => `${compat}/services/${f}`)
  // Emulate's own code, wherever a stand-in for it is: the module looks for this export in the files of this name.
  const registries = ['packages', 'scripts', 'tests']
    .flatMap(dir => listCodeFiles(ROOT, dir))
    .filter(f => /\/chunk-[^/]*\.js$/.test(f))
    .filter(f => readFileSync(join(ROOT, f), 'utf8').includes('SERVICE_REGISTRY'))
  const resend = 'tests/emulate-compat-resend.test.mjs'
  return [
    {
      loader: 'packages/cli/src/lab-vendor-catalog.mjs',
      suite: 'tests/lab-vendor-modules.test.ts',
      files: services,
    },
    { loader: `${compat}/https-front.mjs`, suite: resend, files: services },
    { loader: `${compat}/layer.mjs`, suite: resend, files: services },
    {
      loader: `${compat}/keep/emulate-state.mjs`,
      suite: 'tests/stand-ins-keep-data.test.mjs',
      files: registries,
    },
    {
      loader: 'packages/cli/src/self-install.mjs',
      suite: 'tests/install-by-package.test.mjs',
      files: ['packages/cli/src/install-layout.mjs'],
    },
  ]
}

for (const { loader, suite, files } of loadedByReviewedImports())
  test(`registry: a change in a file that ${loader} loads picks the suite reaching it`, () => {
    assert.ok(registryKeys().includes(loader))
    assert.ok(files.length > 0)
    const graph = buildImportGraph(ROOT, [suite], false, new Set(), true)
    assert.ok(graph.dynamicFiles.has(loader), `${suite} no longer reaches ${loader}`)
    assert.equal(graph.opaque.has(loader), false)
    // Only the edges out of the loader, and those that lead to it: no other way from the file to the suite counts.
    const only = { ...graph, forward: new Map(graph.forward) }
    for (const [from, tos] of graph.forward)
      if (from !== loader)
        only.forward.set(from, new Map([...tos].filter(([to]) => !files.includes(to))))
    for (const file of files) {
      assert.equal(graph.forward.get(loader)?.get(file), 'import', `${loader} -> ${file}`)
      const reach: ReachScope = {
        ...buildReverseEdges(only),
        changed: new Set([file]),
        tests: new Set([suite]),
        narrow: undefined,
      }
      assert.ok(reverseReach(reach, [file]).has(suite), `${file} does not pick ${suite}`)
    }
  })

test('registry: the table names no folder of the CLI, so a change there does not pick the suites of the selector', () => {
  const { runtimeDirRefs } = buildImportGraph(ROOT, [REGISTRY], true)
  const named = [...runtimeDirRefs].filter(([, from]) => from.has(REGISTRY)).map(([dir]) => dir)
  assert.ok(named.length > 0)
  assert.deepEqual(
    named.filter(dir => `${dir}/`.startsWith('packages/')),
    [],
  )
})

test('registry: the eval spec loader stays opaque, since --spec can name any file', () => {
  const loader = 'scripts/lib/flash-dx-eval-spec.mts'
  assert.ok(buildImportGraph(ROOT, [loader], false, new Set(), true).opaque.has(loader))
})

test('registry: a key makes no edge; a deleted one still selects this suite, a real import still counts', () => {
  const key = 'scripts/lib/flash-dx-eval-discovery.mts'
  const suite = 'tests/test-impact-opaque.test.ts'
  assert.ok(registryKeys().includes(key))
  const live = buildImportGraph(ROOT, [REGISTRY, 'scripts/flash-dx-eval.mts'])
  assert.deepEqual(
    [...live.forward.get(REGISTRY)!].filter(([, kind]) => kind === 'path'),
    [],
  )
  assert.equal(live.forward.get('scripts/flash-dx-eval.mts')?.get(key), 'import')
  const gone = buildImportGraph(ROOT, [suite], false, new Set([key]))
  assert.equal(gone.forward.get(REGISTRY)?.get(key), 'path')
  assert.equal(gone.forward.get(suite)?.get(REGISTRY), 'import')
})

test('gate rules: only the repo-invariants check loads rules by folder, and every gate declares all its parts', () => {
  const graph = buildImportGraph(ROOT, ['scripts/run-static-checks.ts'], false, new Set(), true)
  const rules = new Set([...graph.ruleDirRefs.values()].flatMap(refs => [...refs]))
  assert.ok(rules.size > 0)
  assert.deepEqual(
    [...rules].filter(f => !f.startsWith('scripts/static-invariants/')),
    [],
  )
  const r = spawnSync('bash', ['scripts/worker-gate.sh', '--print-static-checks'], {
    cwd: ROOT,
    encoding: 'utf8',
  })
  assert.equal(r.status, 0, r.stderr)
  const declared = r.stdout.split('\n').map(line => line.split('\t').slice(1).join(' ').trim())
  const parts = declared.filter(line => line.startsWith('node scripts/check-repo-invariants.mts'))
  assert.ok(parts.length > 0, r.stdout)
  assert.deepEqual(
    parts,
    parts.map((_, i) => `node scripts/check-repo-invariants.mts --shard ${i + 1}/${parts.length}`),
    'parts 1/n .. n/n, which together hold every rule once',
  )
})

test('registry: the bounded model checker loads its family modules only, never all of scripts/lib', () => {
  const registry = 'scripts/lib/clean-twin-bmc-registry.mts'
  const graph = buildImportGraph(ROOT, [registry])
  const loaded = [...(graph.forward.get(registry)?.keys() ?? [])]
  for (const family of ['jwt', 'header'])
    assert.ok(loaded.includes(`scripts/lib/clean-twin-bmc-family-${family}.mts`), loaded.join('\n'))
  assert.deepEqual(
    loaded.filter(f => !f.startsWith('scripts/lib/clean-twin-bmc-family-')),
    [],
  )
  assert.equal(graph.opaque.has(registry), false)
})

test('real process: the selector CLI keeps a non-kernel edit on the spine and a mkdtemp loader non-opaque', t => {
  const root = makeFixture(t)
  write(root, 'tests/kernel-other.test.ts', T(''))
  write(
    root,
    'tests/helpers/launch.ts',
    [
      "import { mkdtempSync } from 'node:fs'",
      "import { tmpdir } from 'node:os'",
      "import { join } from 'node:path'",
      "import { pathToFileURL } from 'node:url'",
      'export async function launch(name: string) {',
      "  const dir = mkdtempSync(join(tmpdir(), 'app-'))",
      "  return import(pathToFileURL(join(dir, name, 'app.mjs')).href)",
      '}',
      '',
    ].join('\n'),
  )
  write(
    root,
    'tests/launch.test.ts',
    T("import { launch } from './helpers/launch.ts'\nvoid launch"),
  )
  const env: NodeJS.ProcessEnv = {
    ...process.env,
    KOVO_GATE_FULL: '0',
    KOVO_GATE_FORCE_FULL: '0',
    KOVO_CACHE_DIR: root,
  }
  delete env.NODE_TEST_CONTEXT
  const r = spawnSync(
    process.execPath,
    [join(ROOT, 'scripts/lib/test-impact.ts'), '--root', root, '--changed', 'src/c.ts'],
    { cwd: root, env, encoding: 'utf8' },
  )
  assert.equal(r.status, 0, r.stderr)
  const out = JSON.parse(r.stdout) as {
    mode: string
    kernelTouched: boolean
    alwaysOnTests: string[]
    selectedTests: string[]
    opaqueTests: string[]
  }
  assert.equal(out.mode, 'scoped', r.stdout)
  assert.equal(out.kernelTouched, false)
  for (const s of ALWAYS_ON) assert.ok(out.alwaysOnTests.includes(s), `spine ${s}`)
  assert.equal(
    out.selectedTests.includes('tests/kernel-other.test.ts'),
    false,
    'kernel-* is kernel-lane only',
  )
  assert.ok(out.opaqueTests.includes('tests/opaque.test.ts'), 'the fixture env loader stays opaque')
  assert.equal(
    out.opaqueTests.includes('tests/launch.test.ts'),
    false,
    'a mkdtemp(tmpdir()) loader is external',
  )
})

const shardFiles = (kind: MjsShardKind): string[] =>
  Array.from({ length: MJS_SHARD_COUNTS[kind] }, (_, k) => `tests/mjs-suites-${kind}-${k}.test.ts`)
const LINUX_SHARDS = shardFiles('linux')
const ALL_SHARDS = [...shardFiles('shard'), ...LINUX_SHARDS]

test('the shard files are exactly 0..count-1 of each kind, and together own every file once', () => {
  const present = readdirSync(import.meta.dirname).map(f => `tests/${f}`)
  assert.deepEqual(present.filter(f => mjsShard(f) !== null).sort(), ALL_SHARDS.toSorted())
  const owned = ALL_SHARDS.map(file => mjsSuitesOfShard(ROOT, file))
  assert.ok(owned.every(files => files.length > 0))
  assert.deepEqual(owned.flat().sort(), mjsSuites(ROOT))
  assert.deepEqual(mjsSuitesOfShard(ROOT, 'tests/test-impact-opaque.test.ts'), [])
})

test('a suite that says it needs Linux belongs to one Linux shard file alone, any other never does', t => {
  const root = makeFixture(t)
  const owners = (suite: string) =>
    ALL_SHARDS.filter(f => mjsSuitesOfShard(root, f).includes(suite))
  // Many names, so that the marked ones would come from every hash.
  const names = Array.from({ length: 60 }, (_, i) => `tests/s${i}.test.mjs`)
  for (const name of names) write(root, name, '// What it checks.\nrun()\n')
  const before = new Map(names.map(name => [name, owners(name)]))
  assert.ok(names.every(name => before.get(name)?.length === 1))
  assert.ok(LINUX_SHARDS.every(shard => mjsSuitesOfShard(root, shard).length === 0))
  const marked = names.filter((_, i) => i % 2 === 0)
  for (const name of marked)
    write(root, name, '// What it checks.\n// @linux-only: it reads /proc\nrun()\n')
  assert.equal(linuxOnlyReason(root, names[0]), 'it reads /proc')
  for (const name of names) {
    const now = owners(name)
    if (!marked.includes(name)) assert.deepEqual(now, before.get(name), name)
    else assert.ok(now.length === 1 && LINUX_SHARDS.includes(now[0]), `${name}: ${now.join()}`)
  }

  for (const line of [
    '// @linux-only',
    '// @linux-only:',
    '// @linux-only:  ',
    '// @linux-only it reads',
  ]) {
    write(root, 'tests/s0.test.mjs', `${line}\nrun()\n`)
    assert.throws(() => mjsSuitesOfShard(root, LINUX_SHARDS[0]), /s0\.test\.mjs.*gives no reason/)
    const [shard] = before.get('tests/s0.test.mjs') ?? []
    assert.throws(() => mjsSuitesOfShard(root, shard), /s0\.test\.mjs.*gives no reason/)
  }
})

test('the test selector reaches a shard from its files and from what they import', () => {
  const root = mkdtempSync(join(tmpdir(), 'mjs-graph-'))
  try {
    mkdirSync(join(root, 'tests'))
    mkdirSync(join(root, 'src'))
    writeFileSync(join(root, 'src/dep.ts'), 'export const x = 1\n')
    const suite = "import { x } from '../src/dep.ts'\nx\n"
    writeFileSync(join(root, 'tests/a.test.mjs'), suite)
    writeFileSync(join(root, 'tests/l.test.mjs'), `// @linux-only: it reads /proc\n${suite}`)
    for (const f of ALL_SHARDS) writeFileSync(join(root, f), '')
    const { forward } = buildImportGraph(root, ALL_SHARDS)
    const owners = (file: string) => ALL_SHARDS.filter(f => forward.get(f)?.get(file) === 'import')
    assert.deepEqual(
      owners('tests/a.test.mjs').map(f => mjsShard(f)?.kind),
      ['shard'],
    )
    assert.deepEqual(
      owners('tests/l.test.mjs').map(f => mjsShard(f)?.kind),
      ['linux'],
    )
    for (const file of ['tests/a.test.mjs', 'tests/l.test.mjs'])
      assert.equal(forward.get(file)?.get('src/dep.ts'), 'import')
  } finally {
    rmSync(root, { recursive: true, force: true })
  }
})

test('a new file is found and fails its shard when it fails, crashes or runs nothing', async t => {
  const root = mkdtempSync(join(tmpdir(), 'mjs-suites-'))
  t.after(() => rmSync(root, { recursive: true, force: true }))
  mkdirSync(join(root, 'tests/deep/er'), { recursive: true })
  const head = "import { test } from 'node:test'\n"
  const files = {
    'tests/crash.test.mjs': "throw new Error('boom')\n",
    'tests/deep/er/red.test.mjs': `${head}test('x', () => { throw new Error('red') })\n`,
    'tests/empty.test.mjs': head,
    'tests/green.test.mjs': `${head}test('x', () => {})\n`,
    'tests/skipped.test.mjs': `${head}test('x', { skip: true }, () => {})\n`,
  }
  for (const [file, text] of Object.entries(files)) writeFileSync(join(root, file), text)
  assert.deepEqual(mjsSuites(root), Object.keys(files).sort())
  const failed: string[] = []
  await Promise.all(
    mjsSuites(root).map(async file => {
      const r = await runMjsSuite(t, file, root)
      try {
        assertMjsSuitePassed(file, r)
      } catch {
        failed.push(file)
      }
    }),
  )
  assert.deepEqual(
    failed.sort(),
    Object.keys(files)
      .filter(f => f !== 'tests/green.test.mjs')
      .sort(),
  )
})

test('a failed .test.mjs file opens with its failed cases, not with the cases that passed', async t => {
  const root = makeFixture(t)
  const file = 'tests/mixed.test.mjs'
  write(
    root,
    file,
    "import assert from 'node:assert/strict'\nimport { test } from 'node:test'\ntest('fine', () => {})\n" +
      "test('broken', () => assert.equal(1, 2, 'one is not two'))\n",
  )
  const r = await runMjsSuite(t, file, root)
  assert.deepEqual(failedMjsCases(r.stdout), ['not ok 2 - broken: one is not two'])
  assert.throws(
    () => assertMjsSuitePassed(file, r),
    (e: Error) => e.message.split('\n')[1] === 'not ok 2 - broken: one is not two',
  )
})

test(
  'a stuck .test.mjs file ends when the process that runs it is killed',
  { timeout: 30_000 },
  async t => {
    const root = makeFixture(t)
    // The suite says its pid and is then stuck where none of its own code runs. Its connection ends with the process.
    const { promise: stuck, resolve } = Promise.withResolvers<{
      pid: number
      closed: Promise<unknown>
    }>()
    const { origin } = await listenDisposable(t, (req, res) => {
      // A process that is killed can reset the connection.
      req.socket.on('error', () => {})
      resolve({ pid: Number(req.url?.slice(1)), closed: once(req.socket, 'close') })
      res.write('go on')
    })
    write(
      root,
      'tests/stuck.test.mjs',
      `import { spawnSync } from 'node:child_process'
import { get } from 'node:http'
get('${origin}/' + process.pid, () => spawnSync('sleep', ['600']))
`,
    )
    const runner = new URL('./helpers/mjs-suite-run.ts', import.meta.url).href
    write(
      root,
      'runner.mjs',
      `import { runMjsSuite } from ${JSON.stringify(runner)}
const { signal } = new AbortController()
await runMjsSuite({ after() {}, signal }, 'tests/stuck.test.mjs', ${JSON.stringify(root)})
`,
    )
    const { child } = startForTest(t, process.execPath, [join(root, 'runner.mjs')], {
      cwd: root,
      env: process.env,
    })
    const { pid, closed } = await stuck
    let ended = false
    t.after(() => {
      if (!ended) process.kill(-pid, 'SIGKILL')
    })
    assert.equal(child.exitCode, null)
    child.kill('SIGKILL')
    await closed
    ended = true
  },
)

test('a .test.mjs file that skips a case on a Mac counts as skipped there, so that Linux runs it too', async t => {
  const root = makeFixture(t)
  const head = "import { test } from 'node:test'\ntest('runs', () => {})\n"
  write(root, 'tests/part.test.mjs', `${head}test('left out', { skip: 'needs Linux' }, () => {})\n`)
  write(root, 'tests/whole.test.mjs', head)
  const skips = async (file: string, platform: NodeJS.Platform): Promise<string[]> => {
    const said: string[] = []
    const r = await runMjsSuite(t, file, root)
    settleMjsSuite({ skip: why => void said.push(why ?? '') }, file, r, platform)
    return said
  }
  assert.deepEqual(await skips('tests/part.test.mjs', 'darwin'), [
    '1 case(s) cannot run on darwin: give the file a // @linux-only line',
  ])
  assert.deepEqual(await skips('tests/part.test.mjs', 'linux'), [])
  assert.deepEqual(await skips('tests/whole.test.mjs', 'darwin'), [])
})
