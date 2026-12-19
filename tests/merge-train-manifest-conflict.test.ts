/**
 * Generated-JSON merge conflicts (scripts/lib/merge-train-manifest-conflict.mts): a conflict set inside the
 * registry resolves per file (regen or three-way structural merge) + runs each file's check + the kernel review;
 * anything else keeps failing closed. Hermetic temp git repos; generator / check / review commands are stubs.
 */
import { test, type TestContext } from 'node:test'
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import {
  appendFileSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  rmSync,
  writeFileSync,
} from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath, pathToFileURL } from 'node:url'

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const HELPER = join(ROOT, 'scripts', 'lib', 'merge-train-manifest-conflict.mts')
const mb = await import(pathToFileURL(join(ROOT, 'scripts', 'merge-batch.mjs')).href)
const MANIFEST = 'scripts/kernel-manifest.json'
const PENDING = 'scripts/evidence-view-pending.json'
const BINDING = 'scripts/evidence-binding-baseline.json'
const REGENERATED = '{"regenerated":true}\n'
const PRUNED = '{"pruned":true}\n'

type Files = Record<string, string>
type Sides = { readonly base: Files; readonly branch: Files; readonly main: Files }
const MANIFEST_SIDES: Sides = {
  base: { [MANIFEST]: '{"v":0}\n', 'a.ts': 'export const a = 0\n' },
  branch: { [MANIFEST]: '{"v":"x"}\n', 'x.ts': 'x\n' },
  main: { [MANIFEST]: '{"v":"main"}\n' },
}

function setup(t: TestContext, sides: Sides = MANIFEST_SIDES, failCheck = '') {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-mtmc-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const repo = join(dir, 'repo')
  mkdirSync(join(repo, 'scripts'), { recursive: true })
  const reviewLog = join(dir, 'review.log')
  const checkLog = join(dir, 'check.log')
  const writer = (file: string, body: string) =>
    JSON.stringify([
      process.execPath,
      '-e',
      `require('fs').writeFileSync(${JSON.stringify(file)}, ${JSON.stringify(body)})`,
    ])
  const check = (label: string) =>
    JSON.stringify([
      process.execPath,
      '-e',
      `require('fs').appendFileSync(${JSON.stringify(checkLog)}, ${JSON.stringify(`${label}\n`)});` +
        `process.exit(${label === failCheck ? 1 : 0})`,
    ])
  const env = {
    ...process.env,
    GIT_AUTHOR_NAME: 't',
    GIT_AUTHOR_EMAIL: 't@t.local',
    GIT_COMMITTER_NAME: 't',
    GIT_COMMITTER_EMAIL: 't@t.local',
    GIT_CONFIG_GLOBAL: '/dev/null',
    GIT_CONFIG_NOSYSTEM: '1',
    KOVO_TMPDIR: join(dir, 'kovo-tmp'),
    KOVO_MANIFEST_REGEN_CMD: writer(MANIFEST, REGENERATED),
    KOVO_MANIFEST_CHECK_CMD: check('manifest'),
    KOVO_MANIFEST_PENDING_REGEN_CMD: writer(PENDING, PRUNED),
    KOVO_MANIFEST_PENDING_CHECK_CMD: check('pending'),
    KOVO_MANIFEST_BINDING_CHECK_CMD: check('binding'),
    KOVO_MANIFEST_SEQ_WINDOW_CHECK_CMD: check('seq-window'),
    KOVO_MANIFEST_REVIEW_CMD: JSON.stringify([
      process.execPath,
      '-e',
      `require('fs').writeFileSync(${JSON.stringify(reviewLog)}, process.argv.slice(1).join(' '))`,
      '--',
    ]),
  }
  const git = (cwd: string, ...args: string[]) => {
    const r = spawnSync('git', args, { cwd, encoding: 'utf8', env })
    assert.equal(r.status, 0, `git ${args.join(' ')}: ${r.stderr}`)
    return r.stdout.trim()
  }
  const commit = (files: Files, msg: string) => {
    for (const [f, body] of Object.entries(files)) {
      mkdirSync(dirname(join(repo, f)), { recursive: true })
      writeFileSync(join(repo, f), body)
    }
    git(repo, 'add', '-A')
    git(repo, 'commit', '-q', '-m', msg)
  }
  git(repo, 'init', '-q', '-b', 'main')
  commit(sides.base, 'base')
  git(repo, 'checkout', '-q', '-b', 'agents/x')
  commit(sides.branch, 'x')
  git(repo, 'checkout', '-q', 'main')
  commit(sides.main, 'main side')
  const checks = () => {
    appendFileSync(checkLog, '')
    return readFileSync(checkLog, 'utf8').split('\n').filter(Boolean)
  }
  return {
    dir,
    repo,
    env,
    git,
    checkLog,
    reviewLog,
    checks,
    base: git(repo, 'rev-parse', 'main'),
    branchSha: git(repo, 'rev-parse', 'agents/x'),
  }
}

function runCli(f: ReturnType<typeof setup>) {
  const wt = join(f.dir, 'wt')
  f.git(f.repo, 'worktree', 'add', '-q', '--detach', wt, f.base)
  const m = spawnSync('git', ['merge', '--no-edit', '-q', f.branchSha], {
    cwd: wt,
    encoding: 'utf8',
    env: f.env,
  })
  assert.notEqual(m.status, 0, 'fixture merge must conflict')
  const r = spawnSync(
    process.execPath,
    [HELPER, '--worktree', wt, '--base', f.base, '--branch', 'agents/x', '--deps-source', f.repo],
    { cwd: wt, encoding: 'utf8', env: f.env },
  )
  return { ...r, wt }
}

function assertMerged(f: ReturnType<typeof setup>, r: ReturnType<typeof runCli>, resolved: string) {
  assert.equal(r.status, 0, r.stderr)
  const sha = r.stdout.trim()
  assert.ok(
    r.stderr.includes(`MANIFEST_AUTO_REGEN agents/x ${sha} resolved=${resolved}\n`),
    r.stderr,
  )
  assert.equal(f.git(r.wt, 'rev-parse', 'HEAD^1'), f.base)
  assert.equal(f.git(r.wt, 'rev-parse', 'HEAD^2'), f.branchSha)
  assert.equal(f.git(r.wt, 'status', '--porcelain', '--untracked-files=no'), '')
  assert.equal(readFileSync(f.reviewLog, 'utf8'), `--root ${r.wt} --base ${f.base}`)
}

function assertRejected(f: ReturnType<typeof setup>, r: ReturnType<typeof runCli>, reason: RegExp) {
  assert.equal(r.status, 1)
  assert.match(r.stderr, reason)
  assert.equal(f.git(r.wt, 'rev-parse', 'HEAD'), f.base)
  assert.equal(f.git(r.wt, 'status', '--porcelain', '--untracked-files=no'), '')
}

test('pending + manifest conflict: both regenerated in order, each check + review ran', t => {
  const f = setup(t, {
    base: { [MANIFEST]: '{"v":0}\n', [PENDING]: '{"p":0}\n' },
    branch: { [MANIFEST]: '{"v":"x"}\n', [PENDING]: '{"p":"x"}\n', 'x.ts': 'x\n' },
    main: { [MANIFEST]: '{"v":"main"}\n', [PENDING]: '{"p":"main"}\n' },
  })
  const r = runCli(f)
  assertMerged(f, r, `${MANIFEST},${PENDING}`)
  assert.equal(readFileSync(join(r.wt, MANIFEST), 'utf8'), REGENERATED)
  assert.equal(readFileSync(join(r.wt, PENDING), 'utf8'), PRUNED)
  assert.deepEqual(f.checks(), ['manifest', 'pending'])
})

test('baseline map conflict: each side adds a different key, three-way merge keeps both', t => {
  const f = setup(t, {
    base: { [BINDING]: '{\n  "exempt": {\n    "k0": "r0"\n  },\n  "unbound": []\n}\n' },
    branch: {
      [BINDING]: '{\n  "exempt": {\n    "k0": "r0",\n    "kx": "rx"\n  },\n  "unbound": []\n}\n',
    },
    main: {
      [BINDING]: '{\n  "exempt": {\n    "k0": "r0",\n    "km": "rm"\n  },\n  "unbound": []\n}\n',
    },
  })
  const r = runCli(f)
  assertMerged(f, r, BINDING)
  assert.deepEqual(JSON.parse(readFileSync(join(r.wt, BINDING), 'utf8')), {
    exempt: { k0: 'r0', km: 'rm', kx: 'rx' },
    unbound: [],
  })
  assert.deepEqual(f.checks(), ['binding'])
})

test('baseline divergent scalar stays a conflict; worktree reset to base', t => {
  const f = setup(t, {
    base: { [BINDING]: '{"exempt":{"k0":"r0"}}\n' },
    branch: { [BINDING]: '{"exempt":{"k0":"rx"}}\n' },
    main: { [BINDING]: '{"exempt":{"k0":"rm"}}\n' },
  })
  assertRejected(
    f,
    runCli(f),
    /MANIFEST_AUTO_REGEN_REJECTED agents\/x \(resolve scripts\/evidence-binding-baseline/,
  )
  assert.deepEqual(f.checks(), [])
})

test('manifest + non-registry .ts conflict stays a conflict; worktree reset to base', t => {
  const f = setup(t, {
    base: MANIFEST_SIDES.base,
    branch: { ...MANIFEST_SIDES.branch, 'a.ts': 'export const a = 1\n' },
    main: { ...MANIFEST_SIDES.main, 'a.ts': 'export const a = 2\n' },
  })
  assertRejected(
    f,
    runCli(f),
    /MANIFEST_AUTO_REGEN_REJECTED agents\/x \(conflicts beyond the generated-JSON registry/,
  )
})

test('a failing per-file check rejects; merge commit discarded and worktree reset to base', t => {
  const f = setup(t, MANIFEST_SIDES, 'manifest')
  assertRejected(
    f,
    runCli(f),
    /MANIFEST_AUTO_REGEN_REJECTED agents\/x \(check scripts\/kernel-manifest\.json:/,
  )
})

test('merge-batch buildTip resolves a registry-only conflict and still ejects a .ts conflict', t => {
  for (const [tsConflict, expectIncluded] of [
    [false, true],
    [true, false],
  ] as const) {
    const f = setup(
      t,
      tsConflict
        ? {
            base: MANIFEST_SIDES.base,
            branch: { ...MANIFEST_SIDES.branch, 'a.ts': 'export const a = 1\n' },
            main: { ...MANIFEST_SIDES.main, 'a.ts': 'export const a = 2\n' },
          }
        : MANIFEST_SIDES,
    )
    const saved = { ...process.env }
    Object.assign(process.env, f.env)
    try {
      const built = mb.buildTip(f.repo, f.base, [{ name: 'agents/x', sha: f.branchSha }], {})
      assert.equal(built.included.length === 1, expectIncluded)
      assert.equal(built.conflicts.length === 1, !expectIncluded)
      if (expectIncluded) {
        assert.equal(f.git(f.repo, 'show', `${built.tip}:${MANIFEST}`) + '\n', REGENERATED)
        assert.equal(f.git(f.repo, 'rev-parse', `${built.tip}^2`), f.branchSha)
      } else {
        assert.equal(built.tip, f.base)
        // pmr-d19e3b695202: a conflict carries why it was not resolved into the CONFLICT_DEFERRED note.
        assert.equal(built.conflicts[0].reason, 'non-manifest conflict')
      }
      assert.equal(f.git(f.repo, 'worktree', 'list').split('\n').length, 1, 'temp worktree removed')
    } finally {
      for (const k of Object.keys(process.env)) if (!(k in saved)) delete process.env[k]
      Object.assign(process.env, saved)
    }
  }
})

test('lossless-binding pending count map is an auto-regen registry file', async () => {
  const h = await import(pathToFileURL(HELPER).href)
  assert.equal(h.isGeneratedJsonOnlyConflict(['scripts/lossless-binding-pending.json']), true)
  assert.equal(
    h.isGeneratedJsonOnlyConflict(['scripts/lossless-binding-pending.json', 'a.ts']),
    false,
  )
})

test('unwired baseline is a shrink-only union-regen row; mixed with a source path fails closed', async () => {
  const h = await import(pathToFileURL(HELPER).href)
  const UNWIRED = 'scripts/unwired-baseline.json'
  assert.equal(h.isGeneratedJsonOnlyConflict([UNWIRED]), true)
  assert.equal(h.isGeneratedJsonOnlyConflict([UNWIRED, MANIFEST]), true)
  assert.equal(h.isGeneratedJsonOnlyConflict([UNWIRED, 'a.ts']), false)
  const rows: Array<{ path: string; argv: string[]; fence: string }> = h.generatedJsonRegenCommands(
    {},
  )
  const row = rows.find(r => r.path === UNWIRED)!
  assert.deepEqual(row.argv.slice(-2), ['scripts/check-unwired.ts', '--write-baseline'])
  assert.equal(row.argv.includes('--allow-add-with-ticket'), false, 'removal-only, never adds')
  assert.equal(row.fence, 'shrink-only')
})

test('obligation-IR pending list is a shrink-only regen row after the manifest, fed by the guard scan dirs', async () => {
  const h = await import(pathToFileURL(HELPER).href)
  const guard = await import(
    pathToFileURL(join(ROOT, 'scripts/check-kernel-obligation-ir.ts')).href
  )
  assert.equal(h.isGeneratedJsonOnlyConflict([guard.PENDING_FILE]), true)
  const rows: Array<{ path: string; argv: string[]; inputs: string[] }> =
    h.generatedJsonRegenCommands({})
  const at = rows.findIndex(r => r.path === guard.PENDING_FILE)
  assert.ok(at > rows.findIndex(r => r.path === MANIFEST), 'regenerated after the kernel manifest')
  const row = rows[at]!
  assert.deepEqual(row.argv.slice(-2), ['scripts/check-kernel-obligation-ir.ts', '--write-pending'])
  assert.deepEqual(row.inputs, guard.SCAN_DIRS, 'inputs mirror the guard SCAN_DIRS')
  assert.equal(h.regenTriggeredBy(row, guard.PENDING_FILE), true)
  assert.equal(h.regenTriggeredBy(row, `${guard.SCAN_DIRS[0]}/a.ts`), true)
  assert.equal(h.regenTriggeredBy(row, `${guard.SCAN_DIRS[0]}-x/a.ts`), false)
  assert.equal(h.regenTriggeredBy(row, 'src/server/kernel/primitives/a.ts'), false)
  const pending = rows.find(r => r.path === PENDING)!
  assert.equal(
    h.regenTriggeredBy(pending, `${guard.SCAN_DIRS[0]}/a.ts`),
    false,
    'no inputs: own file only',
  )
})

test('kernel manifest row inputs are what gen-kernel-manifest.ts reads: src/server + the path-move ledger', async () => {
  const h = await import(pathToFileURL(HELPER).href)
  const gen = await import(pathToFileURL(join(ROOT, 'scripts/gen-kernel-manifest.ts')).href)
  const aliases = await import(pathToFileURL(join(ROOT, 'scripts/lib/path-aliases.ts')).href)
  const rows: Array<{ path: string; inputs: string[] }> = h.generatedJsonRegenCommands({})
  const row = rows.find(r => r.path === MANIFEST)!
  const ledger: string = aliases.DEFAULT_MOVE_LEDGER_PATH
  assert.ok(row.inputs.includes(ledger), 'the move ledger the generator loads')
  assert.ok(row.inputs.includes(ledger.replace(/\.json$/, '.d')), 'its drop-in directory')
  const manifest = JSON.parse(readFileSync(join(ROOT, MANIFEST), 'utf8'))
  const sources: string[] = [
    ...gen.KERNEL_MEMBER_DIRS.map((d: string) => `${d}x.ts`),
    ...gen.CONFIRMATION_ENTRY_ROOTS.map((r: { file: string }) => r.file),
    ...gen.NON_KERNEL_INFRA_BOUNDARY_FILES,
    ...(manifest.files as string[]),
  ]
  for (const src of sources) assert.ok(h.regenTriggeredBy(row, src), `${src} is a manifest input`)
  assert.equal(h.regenTriggeredBy(row, 'src/client/a.ts'), false)
  assert.equal(h.regenTriggeredBy(row, 'scripts/path-moves.json.bak'), false)
})

// Clean merges: both sides change the kernel tree (the manifest row's train scope, merge-train-regen-scope.mts)
// since the merge-base, neither touches the manifest.
const SERVER_SIDES: Sides = {
  base: { [MANIFEST]: '{"v":0}\n', 'src/server/kernel/a.ts': 'a\n' },
  branch: { 'src/server/kernel/x.ts': 'x\n' },
  main: { 'src/server/kernel/y.ts': 'y\n' },
}
/** Manifest check stub: logs `manifest`, passes iff the tree's manifest is fresh (`REGENERATED`) or `always`. */
const freshnessCheck = (f: ReturnType<typeof setup>, mode: 'fresh' | 'always-fail') =>
  JSON.stringify([
    process.execPath,
    '-e',
    `const fs = require('fs'); fs.appendFileSync(${JSON.stringify(f.checkLog)}, 'manifest\\n');` +
      `process.exit(${mode === 'fresh'} && fs.readFileSync(${JSON.stringify(MANIFEST)}, 'utf8') === ` +
      `${JSON.stringify(REGENERATED)} ? 0 : 1)`,
  ])

/**
 * The real merge-batch in a child process; its gate mirrors the manifest check (`mode`, as `freshnessCheck`) on the
 * gated tip: the train's final normalization rebuilds a stale manifest, so only a check the regen cannot fix fails it.
 */
function runBatchChild(f: ReturnType<typeof setup>, mode: 'fresh' | 'always-fail') {
  const env = { KOVO_MANIFEST_CHECK_CMD: freshnessCheck(f, mode) }
  const code = `
    const { execFileSync } = await import('node:child_process')
    const mb = await import(${JSON.stringify(pathToFileURL(join(ROOT, 'scripts', 'merge-batch.mjs')).href)})
    const show = sha => execFileSync('git', ['show', sha + ':' + ${JSON.stringify(MANIFEST)}], { encoding: 'utf8' })
    const s = await mb.runMergeBatch(
      { repo: ${JSON.stringify(f.repo)}, branches: ['agents/x'], base: 'main', remoteGate: 'off',
        stateDir: ${JSON.stringify(join(f.dir, 'state'))}, opusReview: false },
      { gate: async ({ tipSha }) => ({ ok: ${mode === 'fresh'} && show(tipSha) === ${JSON.stringify(REGENERATED)} }),
        kernelReview: () => ({ ok: true }), landingChecks: async () => ({ ok: true }), skipSync: true,
        postMergeReview: () => ({ started: true }) })
    process.stdout.write(JSON.stringify(s.results.map(r => [r.branch, r.status])))`
  const r = spawnSync(process.execPath, ['--input-type=module', '-e', code], {
    cwd: f.repo,
    encoding: 'utf8',
    env: { ...f.env, ...env },
    timeout: 30_000,
  })
  assert.equal(r.status, 0, r.stderr)
  return { results: JSON.parse(r.stdout) as Array<[string, string]>, stderr: r.stderr }
}

test('clean merge leaving the manifest stale: compose regenerates it into the merge commit, the gate passes', t => {
  const f = setup(t, SERVER_SIDES)
  const r = runBatchChild(f, 'fresh')
  assert.deepEqual(r.results, [['agents/x', 'MERGED']], r.stderr)
  const tip = f.git(f.repo, 'rev-parse', 'main')
  assert.match(r.stderr, new RegExp(`MANIFEST_AUTO_REGEN agents/x ${tip} resolved=${MANIFEST}\n`))
  assert.equal(f.git(f.repo, 'show', `${tip}:${MANIFEST}`) + '\n', REGENERATED)
  assert.equal(
    f.git(f.repo, 'rev-parse', `${tip}^1`),
    f.base,
    'the merge commit itself carries the regen',
  )
  assert.equal(f.git(f.repo, 'rev-parse', `${tip}^2`), f.branchSha)
  assert.deepEqual(
    f.checks(),
    ['manifest', 'manifest'],
    'stale on the merged tree, fresh after regen',
  )
  assert.match(readFileSync(f.reviewLog, 'utf8'), new RegExp(`--base ${f.base}$`))
  assert.equal(f.git(f.repo, 'worktree', 'list').split('\n').length, 1, 'temp worktree removed')
})

test('a failing check regen cannot fix keeps the plain merge, so the gate still fails', t => {
  const f = setup(t, SERVER_SIDES)
  const r = runBatchChild(f, 'always-fail')
  assert.deepEqual(r.results, [['agents/x', 'GATE_FAILED']], r.stderr)
  assert.match(
    r.stderr,
    /MANIFEST_AUTO_REGEN_REJECTED agents\/x \(check scripts\/kernel-manifest\.json:/,
  )
  assert.doesNotMatch(r.stderr, /MANIFEST_AUTO_REGEN agents/)
  assert.equal(f.git(f.repo, 'rev-parse', 'main'), f.base, 'nothing landed')
  assert.deepEqual(f.checks(), ['manifest', 'manifest'])
})

test('clean merge: a fresh merged manifest, a one-sided or untracked row runs no regen', t => {
  const cases: Array<[string, Sides, string[]]> = [
    [
      'both sides, fresh',
      { ...SERVER_SIDES, base: { ...SERVER_SIDES.base, [MANIFEST]: REGENERATED } },
      ['manifest'],
    ],
    ['main side outside the inputs', { ...SERVER_SIDES, main: { 'docs/y.md': 'y\n' } }, []],
    ['manifest untracked', { ...SERVER_SIDES, base: { 'src/server/kernel/a.ts': 'a\n' } }, []],
    [
      'both sides outside the train scope (non-kernel src/server)',
      {
        ...SERVER_SIDES,
        branch: { 'src/server/verify/x.ts': 'x\n' },
        main: { 'src/server/engine/y.ts': 'y\n' },
      },
      [],
    ],
  ]
  for (const [label, sides, checks] of cases) {
    const f = setup(t, sides)
    const env = { ...f.env, KOVO_MANIFEST_CHECK_CMD: freshnessCheck(f, 'fresh') }
    const h = spawnSync(
      process.execPath,
      [
        '--input-type=module',
        '-e',
        `const h = await import(${JSON.stringify(pathToFileURL(HELPER).href)});` +
          `process.stdout.write(JSON.stringify(h.regenStaleMergeDetached({ repo: ${JSON.stringify(f.repo)}, ` +
          `head: '${f.base}', branch: { name: 'agents/x', sha: '${f.branchSha}' }, message: 'm', env: process.env })))`,
      ],
      { cwd: f.repo, encoding: 'utf8', env },
    )
    assert.equal(h.status, 0, `${label}: ${h.stderr}`)
    assert.deepEqual(JSON.parse(h.stdout), { kind: 'fresh' }, label)
    assert.deepEqual(f.checks(), checks, label)
    assert.doesNotMatch(h.stderr, /MANIFEST_AUTO_REGEN/, label)
  }
})
