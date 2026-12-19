/**
 * TS 7 (native) compatibility of the gate's incremental typecheck (scripts/lib/incremental-tsc.mts) and its
 * `--diagnostics` summary (scripts/lib/gate-tsc-stats.sh): compiler-family cache keys, `--checkers` only for the
 * native compiler, and a clean cold rerun when TS 7 rejects its buildinfo. The real-process cases run the helper CLI
 * against a stub `node_modules/typescript` whose version and buildinfo behavior the test controls.
 */
import assert from 'node:assert/strict'
import { execFileSync, type SpawnSyncReturns } from 'node:child_process'
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { availableParallelism } from 'node:os'
import { join } from 'node:path'
import { describe, test, type TestContext } from 'node:test'
import { fileURLToPath } from 'node:url'
import ts from 'typescript-v6'
import { main as blRatchetMain } from '../scripts/check-bl-heuristic-ratchet.mts'
import {
  type GateSliceCpu,
  readGateSliceCpu,
  sliceCheckerCount,
  tscCacheKey,
  tscCheckerArgs,
  tscCheckerRun,
  tscCompilerIdentity,
  tscRejectedBuildInfo,
} from '../scripts/lib/incremental-tsc.mts'
import {
  createPerTreeProgramCache,
  gitBlobOid,
  type ProgramCacheEviction,
  STATIC_PROGRAM_CACHE_MAX_BYTES,
  type StaticTree,
} from '../scripts/lib/static-program-cache.mts'
import { spawnAsync } from './helpers/spawn-async.ts'

const root = fileURLToPath(new URL('../', import.meta.url))
const helper = join(root, 'scripts/lib/incremental-tsc.mts')
const statsLib = join(root, 'scripts/lib/gate-tsc-stats.sh')

const ts5 = { version: '5.9.3', major: 5 }
const ts6 = { version: '6.0.3', major: 6 }
const ts7 = { version: '7.1.1-rc', major: 7 }

/** TS 7 `--diagnostics` block: extra rows, grouped digits, and a sub-second unit. */
const TS7_STATS = [
  'Files:                  1,204',
  'Lines:                212,345',
  'Types:                 48,113',
  'Instantiations:       391,020',
  'Memory used:          612,345K',
  'Memory allocs:      4,321,000',
  'BuildInfo read time:    12ms',
  'Parse time:            0.214s',
  'Bind time:             0.051s',
  'Check time:            1.377s',
  'Total time:            1.702s',
].join('\n')

const GO_PANIC = [
  'panic: runtime error: index out of range [3] with length 2',
  '',
  'goroutine 1 [running]:',
  'github.com/microsoft/typescript-go/internal/execute/incremental.(*toProgramSnapshot).setFileInfoAndEmitSignatures(...)',
  '\t/build/internal/execute/incremental/buildInfotosnapshot.go:88 +0x1a4',
].join('\n')

function result(status: number | null, stdout = '', stderr = ''): SpawnSyncReturns<string> {
  return { pid: 1, status, signal: null, stdout, stderr, output: [null, stdout, stderr] }
}

function tmpRoot(t: TestContext): string {
  const disk = join(root, '.kovo')
  mkdirSync(disk, { recursive: true })
  const dir = mkdtempSync(join(disk, 'ts7-compat-test-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  return dir
}

function stubCompiler(dir: string, version: string): void {
  const pkg = join(dir, 'node_modules', 'typescript')
  mkdirSync(join(pkg, 'bin'), { recursive: true })
  writeFileSync(join(pkg, 'package.json'), JSON.stringify({ name: 'typescript', version }))
  writeFileSync(
    join(pkg, 'bin', 'tsc'),
    `const { appendFileSync } = require('node:fs')
const argv = process.argv.slice(2)
appendFileSync(process.env.STUB_ARGV_LOG, JSON.stringify(argv) + '\\n')
if (argv.includes('--incremental') && process.env.STUB_PANIC === '1') {
  process.stderr.write(${JSON.stringify(GO_PANIC)} + '\\n')
  process.exit(2)
}
if (argv.includes('--diagnostics')) process.stdout.write(${JSON.stringify(TS7_STATS)} + '\\n')
`,
  )
}

describe('compiler identity', () => {
  test('cache keys differ across compiler families and exact versions', () => {
    const parts = { tsconfig: 'a'.repeat(64), lockfile: 'b'.repeat(64), tree: 'c'.repeat(40) }
    const keys = [ts5, ts6, ts7, { version: '7.1.2', major: 7 }].map(compiler =>
      tscCacheKey({ ...parts, compiler }),
    )
    assert.equal(new Set(keys).size, keys.length)
    for (const key of keys) assert.match(key, /^[a-f0-9]{64}$/)
    assert.equal(tscCacheKey({ ...parts, compiler: ts7 }), keys[2], 'keys are deterministic')
  })

  test('reads version and major from the installed package', t => {
    const dir = tmpRoot(t)
    stubCompiler(dir, '7.1.1-rc')
    assert.deepEqual(tscCompilerIdentity(dir), ts7)
    stubCompiler(dir, '5.9.3')
    assert.deepEqual(tscCompilerIdentity(dir), ts5)
    stubCompiler(dir, 'next')
    assert.throws(() => tscCompilerIdentity(dir), /unparseable TypeScript version next/)
  })
})

/** Argv for a compiler's checker run (the gate passes {@link tscCheckerRun}'s result to {@link tscCheckerArgs}). */
const checkerArgv = (...args: Parameters<typeof tscCheckerRun>) =>
  tscCheckerArgs(tscCheckerRun(...args))

describe('--checkers', () => {
  const slice = (cpu: GateSliceCpu) => () => cpu
  const unbounded = slice({ kind: 'no-cgroup-v2', reason: 'test' })

  test('is passed only to the native (>= 7) compiler', () => {
    assert.deepEqual(checkerArgv(ts5, {}, unbounded, 8), [])
    assert.deepEqual(checkerArgv(ts6, {}, unbounded, 8), [])
    assert.deepEqual(checkerArgv(ts7, {}, unbounded, 8), ['--checkers', '8'])
    assert.deepEqual(checkerArgv(ts7, { KOVO_TSC_CHECKERS: '' }, unbounded, 8), ['--checkers', '8'])
  })

  test('KOVO_TSC_CHECKERS overrides the native count and never reaches TS 5', () => {
    assert.deepEqual(checkerArgv(ts7, { KOVO_TSC_CHECKERS: '4' }, unbounded, 8), [
      '--checkers',
      '4',
    ])
    assert.deepEqual(checkerArgv(ts5, { KOVO_TSC_CHECKERS: '4' }, unbounded, 8), [])
    for (const bad of ['0', '-1', '1.5', 'all'])
      assert.throws(
        () => checkerArgv(ts7, { KOVO_TSC_CHECKERS: bad }, unbounded, 8),
        /positive integer/,
      )
  })

  /** Fake cgroup v2 mount: `kovo.slice/{kovo-gates.slice (400), kovo-workers.slice (100), idle.slice (900)}`. */
  function fakeCgroups(t: TestContext, gatesMax = '4800000 100000') {
    const fsRoot = tmpRoot(t)
    const cg = (rel: string, files: Record<string, string>) => {
      mkdirSync(join(fsRoot, rel), { recursive: true })
      for (const [name, body] of Object.entries(files))
        writeFileSync(join(fsRoot, rel, name), `${body}\n`)
    }
    cg('user.slice', { 'cpu.max': 'max 100000', 'cpu.weight': '100' })
    cg('user.slice/kovo.slice', { 'cpu.max': '1600000 100000', 'cpu.weight': '100' })
    cg('user.slice/kovo.slice/kovo-gates.slice', { 'cpu.max': gatesMax, 'cpu.weight': '400' })
    cg('user.slice/kovo.slice/kovo-gates.slice/gate-1.scope', { 'cpu.max': 'max 100000' })
    cg('user.slice/kovo.slice/kovo-workers.slice', {
      'cpu.max': 'max 100000',
      'cpu.weight': '100',
      'cgroup.events': 'populated 1\nfrozen 0',
    })
    cg('user.slice/kovo.slice/idle.slice', {
      'cpu.weight': '900',
      'cgroup.events': 'populated 0\nfrozen 0',
    })
    const proc = join(fsRoot, 'self.cgroup')
    writeFileSync(proc, '0::/user.slice/kovo.slice/kovo-gates.slice/gate-1.scope\n')
    return { fsRoot, proc }
  }

  test('derives n from the gate slice cpu.weight share and cpu.max quota, never a free-core sample', t => {
    const { fsRoot, proc } = fakeCgroups(t)
    const cpu = readGateSliceCpu({}, fsRoot, proc)
    assert.deepEqual(cpu, {
      kind: 'cgroup',
      cgroup: '/user.slice/kovo.slice/kovo-gates.slice/gate-1.scope',
      aboveSliceQuotaCores: 16,
      // The unpopulated idle.slice holds no CPU, so it never dilutes the gate share.
      weight: { slice: 'user.slice/kovo.slice/kovo-gates.slice', share: 0.8 },
      quotaCores: 48,
    })
    // 0.8 of the parent's 16-core quota (the host has 64), under the slice's own 48-core quota.
    assert.equal(sliceCheckerCount(cpu, 64), 12)
    assert.deepEqual(
      checkerArgv(ts7, {}, () => cpu, 64),
      ['--checkers', '12'],
    )
    // Fewer host cores than the quota: the share applies to what exists.
    assert.equal(sliceCheckerCount(cpu, 10), 8)
    // KOVO_GATE_CGROUP picks the cgroup instead of /proc/self/cgroup.
    const worker = readGateSliceCpu(
      { KOVO_GATE_CGROUP: '/user.slice/kovo.slice/kovo-workers.slice' },
      fsRoot,
      proc,
    )
    assert.deepEqual(worker.kind === 'cgroup' && worker.weight, {
      slice: 'user.slice/kovo.slice/kovo-workers.slice',
      share: 0.2,
    })
    assert.equal(sliceCheckerCount(worker, 64), 3)
  })

  test('a tight slice quota wins, n stays >= 1, and malformed cgroup files fail closed', t => {
    const tight = fakeCgroups(t, '150000 100000')
    assert.equal(sliceCheckerCount(readGateSliceCpu({}, tight.fsRoot, tight.proc), 64), 1)
    const bad = fakeCgroups(t, 'lots 100000')
    assert.throws(
      () => readGateSliceCpu({}, bad.fsRoot, bad.proc),
      /malformed .*kovo-gates\.slice\/cpu\.max/,
    )
    assert.throws(
      () => readGateSliceCpu({ KOVO_GATE_CGROUP: '/a/../b' }, bad.fsRoot, bad.proc),
      /cgroup path/,
    )
  })

  test('off cgroup v2 it falls back to availableParallelism()', t => {
    const dir = tmpRoot(t)
    const v1 = join(dir, 'v1.cgroup')
    writeFileSync(v1, '12:cpu,cpuacct:/user.slice\n')
    assert.deepEqual(readGateSliceCpu({}, dir, join(dir, 'missing')), {
      kind: 'no-cgroup-v2',
      reason: `${join(dir, 'missing')} absent`,
    })
    const cpu = readGateSliceCpu({}, dir, v1)
    assert.equal(cpu.kind, 'no-cgroup-v2')
    assert.equal(sliceCheckerCount(cpu, 6), 6)
  })
})

describe('static-program-cache', () => {
  const lockfileSha = 'f'.repeat(64)

  function fixtureTree(t: TestContext, treeOid: string, files: Record<string, string>): StaticTree {
    const root = tmpRoot(t)
    for (const [rel, text] of Object.entries(files)) writeFileSync(join(root, rel), text)
    return { root, treeOid, checkerTreeOid: 'c'.repeat(40) }
  }

  test('object CreateSourceFileOptions and numeric ScriptTarget both hit the content-addressed parse cache', t => {
    const tree = fixtureTree(t, 'a'.repeat(40), {})
    const cache = createPerTreeProgramCache({
      lockfileSha,
      maxBytes: STATIC_PROGRAM_CACHE_MAX_BYTES,
      onEvict: () => {},
    })
    const text = 'export const x: number = 1\n'
    const objectOptions: ts.CreateSourceFileOptions = {
      languageVersion: ts.ScriptTarget.Latest,
      impliedNodeFormat: ts.ModuleKind.ESNext,
    }
    const first = cache.sourceFile(tree, 'a.ts', text, objectOptions)
    assert.equal(cache.sourceFile(tree, 'a.ts', text, { ...objectOptions }), first)
    assert.equal(first.parent, undefined)
    assert.ok(first.statements[0]!.parent === first, 'parent-linked')
    const numeric = cache.sourceFile(tree, 'b.ts', text, ts.ScriptTarget.Latest)
    assert.equal(cache.sourceFile(tree, 'b.ts', text, ts.ScriptTarget.Latest), numeric)
    // New content under the same path is a new blob oid: a miss, never a stale hit.
    assert.notEqual(cache.sourceFile(tree, 'a.ts', `${text}// edit\n`, objectOptions), first)
    assert.deepEqual(cache.stats().parse, { hits: 2, misses: 3, bypassed: 0 })
    assert.equal(
      gitBlobOid('hello\n'),
      'ce013625030ba8dba906f756967f9e9ca394464a',
      'matches git hash-object',
    )
  })

  test('one program and checker per tree; unchanged files are shared across trees without reparsing', t => {
    const files = {
      'a.ts': "import { b } from './b.ts'\nexport const a: number = b\n",
      'b.ts': 'export const b = 1\n',
    }
    const one = fixtureTree(t, '1'.repeat(40), files)
    const cache = createPerTreeProgramCache({
      lockfileSha,
      maxBytes: STATIC_PROGRAM_CACHE_MAX_BYTES,
      onEvict: () => {},
    })
    const options: ts.CompilerOptions = {
      noEmit: true,
      strict: true,
      noLib: true,
      types: [],
      module: ts.ModuleKind.NodeNext,
      allowImportingTsExtensions: true,
    }
    const p1 = cache.program(one, ['a.ts'], options)
    assert.equal(cache.program(one, ['a.ts'], options), p1, 'unchanged tree reuses its program')
    // Same checkout, next tree: b.ts changed, a.ts did not.
    writeFileSync(join(one.root, 'b.ts'), "export const b = 'one'\n")
    const two = { ...one, treeOid: '2'.repeat(40) }
    const before = cache.stats().parse
    const p2 = cache.program(two, ['a.ts'], options)
    const after = cache.stats().parse
    assert.notEqual(p2, p1)
    assert.notEqual(p2.getTypeChecker(), p1.getTypeChecker(), 'no shared mutable checker')
    assert.equal(p2.getSourceFile(join(one.root, 'a.ts')), p1.getSourceFile(join(one.root, 'a.ts')))
    assert.deepEqual(
      [after.hits - before.hits, after.misses - before.misses, after.bypassed],
      [1, 1, 0],
    )
    const diagnostics = (p: ts.Program) => p.getSemanticDiagnostics().map(d => d.code)
    assert.deepEqual(diagnostics(p1), [])
    assert.deepEqual(diagnostics(p2), [2322], 'each tree is checked against its own files')
    assert.deepEqual(cache.stats().programs, { created: 2, reused: 1, live: 2 })
  })

  test('the LRU evicts the least recently used other tree past the byte ceiling and reports it', t => {
    const text = `export const v = '${'x'.repeat(200)}'\n`
    const evictions: ProgramCacheEviction[] = []
    const perFile = Buffer.byteLength(text) * 12
    const cache = createPerTreeProgramCache({
      lockfileSha,
      maxBytes: perFile * 2,
      onEvict: e => evictions.push(e),
    })
    const trees = ['1', '2', '3'].map(n => fixtureTree(t, n.repeat(40), {}))
    cache.sourceFile(trees[0]!, 'v.ts', text, ts.ScriptTarget.Latest)
    cache.sourceFile(trees[1]!, 'v.ts', text, ts.ScriptTarget.Latest)
    cache.sourceFile(trees[0]!, 'v.ts', text, ts.ScriptTarget.Latest) // tree 1 is now most recent
    assert.deepEqual(evictions, [])
    cache.sourceFile(trees[2]!, 'v.ts', text, ts.ScriptTarget.Latest)
    assert.deepEqual(evictions, [
      {
        treeOid: trees[1]!.treeOid,
        root: trees[1]!.root,
        freedBytes: perFile,
        totalBytes: perFile * 2,
        maxBytes: perFile * 2,
      },
    ])
    assert.deepEqual(cache.stats().lru, {
      bytes: perFile * 2,
      maxBytes: perFile * 2,
      evictedTrees: 1,
      evictedBytes: perFile,
    })
    // A lone tree over the ceiling fails closed instead of silently retaining past it.
    const tiny = createPerTreeProgramCache({
      lockfileSha,
      maxBytes: perFile - 1,
      onEvict: () => {},
    })
    assert.throws(
      () => tiny.sourceFile(trees[0]!, 'v.ts', text, ts.ScriptTarget.Latest),
      /one tree needs/,
    )
    assert.equal(tiny.stats().lru.bytes, 0)
  })

  test('static checks export main(args, ctx): the per-tree ctx checkout is the resolution root', t => {
    const tree = fixtureTree(t, 'd'.repeat(40), {})
    // Only the ctx checkout has `only-in-tree/`: resolved against process.cwd() it would be a missing scan root.
    mkdirSync(join(tree.root, 'only-in-tree'))
    const programs = createPerTreeProgramCache({
      lockfileSha,
      maxBytes: STATIC_PROGRAM_CACHE_MAX_BYTES,
      onEvict: () => {},
    })
    const args = ['--root', 'only-in-tree', '--baseline', 'none.json']
    assert.throws(
      () => blRatchetMain(args, { tree, programs }),
      (error: Error & { exitCode?: number }) => {
        assert.equal(error.exitCode, 2)
        assert.match(error.message, /^none\.json missing/)
        return true
      },
    )
    assert.throws(() => blRatchetMain(args), /scan root .*only-in-tree does not exist/)
  })
})

describe('buildinfo rejection', () => {
  const local = '/w/.kovo/tsc.tsbuildinfo.3f2a.tsbuildinfo'

  test('TS 7 panics in its incremental reader fall back cold', () => {
    assert.equal(tscRejectedBuildInfo(result(2, '', GO_PANIC), local), true)
    const unrelated = GO_PANIC.replaceAll('internal/execute/incremental', 'internal/checker')
    assert.equal(tscRejectedBuildInfo(result(2, '', unrelated), local), false)
  })

  test('diagnostics naming only the scratch buildinfo (absolute or relative) fall back cold', () => {
    const relative = `error TS5083: Cannot read file '.kovo/tsc.tsbuildinfo.3f2a.tsbuildinfo'.`
    const write = `error TS5033: Could not write file '${local}': EACCES.`
    assert.equal(tscRejectedBuildInfo(result(1, relative), local), true)
    assert.equal(tscRejectedBuildInfo(result(1, write), local), true)
    const user = "src/a.ts(1,7): error TS2322: Type 'number' is not assignable to type 'string'."
    assert.equal(tscRejectedBuildInfo(result(1, `${relative}\n${user}`), local), false)
    assert.equal(tscRejectedBuildInfo(result(1, user), local), false)
  })

  test('TS 5 builder-program stacks still fall back; clean exits never do', () => {
    const stack = 'TypeError: x\n    at readBuilderProgram (tsc.js:1:2)'
    assert.equal(tscRejectedBuildInfo(result(1, '', stack), local), true)
    assert.equal(tscRejectedBuildInfo(result(0, '', GO_PANIC), local), false)
  })
})

describe('incremental-tsc CLI (real process, stub compiler)', () => {
  async function gateRun(t: TestContext, version: string, extraEnv: NodeJS.ProcessEnv = {}) {
    const cwd = tmpRoot(t)
    const env: NodeJS.ProcessEnv = {
      PATH: process.env.PATH,
      HOME: cwd,
      KOVO_TSC_CACHE_DIR: join(cwd, 'state'),
      KOVO_TMPDIR: join(cwd, 'scratch'),
      STUB_ARGV_LOG: join(cwd, 'argv.log'),
      ...extraEnv,
    }
    const git = (...args: string[]) =>
      execFileSync('git', ['-c', 'user.name=T', '-c', 'user.email=t@example.test', ...args], {
        cwd,
        env,
        encoding: 'utf8',
      })
    git('init', '-q', '-b', 'main')
    writeFileSync(join(cwd, 'tsconfig.json'), '{}')
    writeFileSync(join(cwd, 'package-lock.json'), '{"lockfileVersion":3}')
    git('add', 'tsconfig.json', 'package-lock.json')
    git('commit', '-q', '-m', 'fixture')
    stubCompiler(cwd, version)
    const run = await spawnAsync(t, process.execPath, [helper, '--gate'], {
      cwd,
      env,
      timeout: 20_000,
    })
    const argv = readFileSync(env.STUB_ARGV_LOG!, 'utf8')
      .trim()
      .split('\n')
      .map(line => JSON.parse(line) as string[])
    return { cwd, run, argv }
  }

  test('TS 7 gets slice-derived --checkers; TS 5.9 argv is unchanged', async t => {
    // The cgroup v2 root has no quota and no weighted slice: n = availableParallelism() (same off cgroup v2).
    const native = await gateRun(t, '7.1.1-rc', { KOVO_GATE_CGROUP: '/' })
    assert.equal(native.run.status, 0, native.run.stderr)
    assert.equal(native.argv.length, 1)
    assert.deepEqual(native.argv[0]!.slice(0, 7), [
      '--noEmit',
      '--project',
      'tsconfig.json',
      '--pretty',
      'false',
      '--diagnostics',
      '--checkers',
    ])
    assert.equal(native.argv[0]![7], String(availableParallelism()))
    assert.match(native.run.stderr, new RegExp(`typecheck: checkers=${availableParallelism()}\\n`))
    assert.ok(native.argv[0]!.includes('--incremental'))

    // CI's tsc budget reads TS 7's digit-grouped `Memory used` row from the same run.
    assert.match(
      native.run.stderr,
      new RegExp(
        `check-tsc-budget: PASS \\(memory=612345K <= ceiling [0-9.]+ GiB \\(\\d+K\\) @ ${availableParallelism()} checkers`,
      ),
    )

    const legacy = await gateRun(t, '5.9.3', { KOVO_TSC_CHECKERS: '4' })
    assert.equal(legacy.run.status, 0, legacy.run.stderr)
    assert.ok(!legacy.argv[0]!.includes('--checkers'), JSON.stringify(legacy.argv))
    // The legacy run keeps the absolute memory ceiling, judged on the same run.
    assert.match(
      legacy.run.stderr,
      /check-tsc-budget: PASS \(memory=612345K <= ceiling 4\.0 GiB \(4200000K\) @ legacy compiler/,
    )
    assert.ok(legacy.argv[0]!.includes('--incremental'))
  })

  test('a TS 7 buildinfo panic reruns clean and the gate stays green', async t => {
    const { cwd, run, argv } = await gateRun(t, '7.1.1-rc', {
      STUB_PANIC: '1',
      KOVO_TSC_CHECKERS: '2',
    })
    assert.equal(run.status, 0, run.stderr)
    assert.match(run.stderr, /typecheck: compiler rejected its buildinfo .*running clean tsc/s)
    assert.equal(argv.length, 2)
    assert.ok(argv[0]!.includes('--incremental'))
    assert.ok(!argv[1]!.includes('--incremental'), 'the rerun is cold')
    assert.deepEqual(argv[1]!.slice(-2), ['--checkers', '2'], 'the cold rerun keeps the CPU bound')

    // The gate folds the rerun's TS 7 stats block into one summary line.
    const log = join(cwd, 'tsc.log')
    writeFileSync(log, `${run.stdout}${run.stderr}`)
    const summary = execFileSync(
      'bash',
      ['-c', 'source "$1" && tsc_stats_split "$2"', '_', statsLib, log],
      {
        encoding: 'utf8',
      },
    ).trim()
    assert.equal(
      summary,
      'typecheck: stats files=1204 types=48113 instantiations=391020 parse=0.214s bind=0.051s check=1.377s ' +
        'total=1.702s memory=612345K',
    )
    assert.doesNotMatch(readFileSync(log, 'utf8'), /^(?:Types|Memory allocs|BuildInfo read time):/m)
  })
})
