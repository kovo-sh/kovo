/**
 * GATE_TREE_CACHE reuse fixes (scripts/lib/pre-enqueue-tree-delta.mts, pre-enqueue-tree-attestation.mts,
 * run-fast-tests.sh): delta reuse with `local` parked runs on a pool node (host classifies the delta's tests with
 * read-only `git ls-tree` / `git show`, the node plans the tip), the runner's `--check-only --json` inventory names
 * its full-lane files, concurrent receipt writers never drop each other, a miss names why each merged head's receipt
 * was dropped, an unrelated script edit keeps the receipt, and kernel / deleted-test / protected-test deltas still
 * fail closed. Real processes: git, the real pool scheduler over loopback ssh / scp shims, the real runner script.
 */
import { test, type TestContext } from 'node:test'
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import {
  chmodSync,
  existsSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  rmSync,
  symlinkSync,
  writeFileSync,
} from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath, pathToFileURL } from 'node:url'
import {
  readTreeVerificationReceipts,
  recordTreeAttestation,
  resolveAttestedGate,
  treeAttestationPath,
  treeGateFingerprint,
  type TreeGit,
} from '../scripts/lib/pre-enqueue-tree-attestation.mts'
import { classifyDeltaTests } from '../scripts/lib/pre-enqueue-tree-delta.mts'
import { spawnShardProcess } from '../scripts/lib/remote-sharded-gate.mts'
import { spawnDisposable } from './helpers/disposable.ts'
import { probeFixture, IDLE_PROBE } from './helpers/pool-probe-fixture.ts'

const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const ATTESTATION_MODULE = join(REPO_ROOT, 'scripts/lib/pre-enqueue-tree-attestation.mts')
const CANARY = 'tests/sys-contract-canary.test.ts'
const REQUIRED = ['tests/a.test.ts', 'tests/b.test.ts', CANARY]
const ATTESTED_RAN = ['tests/a.test.ts', 'tests/b.test.ts', 'tests/c.test.ts', CANARY]
/** Noon UTC: a +45 / +61 minute lookup never crosses the toolchain's UTC day bucket. */
const T0 = Date.UTC(2026, 11, 16, 12, 0, 0)
const MIN = 60_000
const NODE = 'kovo-worker-1'
const GIT_ENV = {
  GIT_AUTHOR_NAME: 't',
  GIT_AUTHOR_EMAIL: 't@t',
  GIT_COMMITTER_NAME: 't',
  GIT_COMMITTER_EMAIL: 't@t',
  GIT_CONFIG_GLOBAL: '/dev/null',
  GIT_CONFIG_NOSYSTEM: '1',
}

const git: TreeGit = (cwd, args) => {
  const r = spawnSync('git', args, { cwd, encoding: 'utf8', env: { ...process.env, ...GIT_ENV } })
  return { ok: r.status === 0, out: (r.stdout ?? '').trim() }
}
function sh(cwd: string, ...args: string[]): string {
  const r = git(cwd, args)
  assert.ok(r.ok, `git ${args.join(' ')}`)
  return r.out
}

/** A host repo (`pool`: scripts/lib links this checkout's modules for the node, plus loopback ssh / scp shims). */
function setup(t: TestContext, o: { pool: boolean }) {
  const dir = mkdtempSync(join(tmpdir(), 'gate-tree-pool-delta-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const repo = join(dir, 'repo')
  const ranLog = join(dir, 'ran.log')
  const files: Record<string, string> = {
    'scripts/worker-gate.sh':
      `#!/usr/bin/env bash\necho "$PWD" >> '${ranLog}'\n` +
      '[[ "$1" == "--print-plan" ]] && { cat scripts/plan.json; exit 0; }\nexit 3\n',
    'scripts/plan.json': JSON.stringify({
      mode: 'graph',
      fastTestMode: 'scoped',
      scopedTestFiles: REQUIRED,
    }),
    'scripts/kernel-manifest.json': '{"version":1,"files":["src/kernel.ts"]}\n',
    'src/lib.ts': 'export const lib = 1\n',
    'src/other.ts': 'export const other = 1\n',
    'tests/a.test.ts': "import { lib } from '../src/lib.ts'\nvoid lib\n",
    'tests/b.test.ts': "import { other } from '../src/other.ts'\nvoid other\n",
    'tests/c.test.ts': 'export {}\n',
    'tests/d.test.ts': 'export {}\n',
    'tests/kernel-parity-pin.test.ts': 'export {}\n',
    [CANARY]: 'export {}\n',
  }
  for (const [rel, text] of Object.entries(files)) {
    mkdirSync(dirname(join(repo, rel)), { recursive: true })
    writeFileSync(join(repo, rel), text)
  }
  chmodSync(join(repo, 'scripts/worker-gate.sh'), 0o755)
  if (o.pool) symlinkSync(join(REPO_ROOT, 'scripts', 'lib'), join(repo, 'scripts', 'lib'))
  sh(repo, 'init', '-q', '-b', 'main')
  sh(repo, 'add', '-A')
  sh(repo, 'commit', '-q', '-m', 'base')
  const base = sh(repo, 'rev-parse', 'main')
  const commitOn = (branch: string, from: string, edits: Record<string, string | null>) => {
    sh(repo, 'checkout', '-q', '-B', branch, from)
    for (const [rel, text] of Object.entries(edits)) {
      if (text === null) sh(repo, 'rm', '-q', rel)
      else {
        mkdirSync(dirname(join(repo, rel)), { recursive: true })
        writeFileSync(join(repo, rel), text)
      }
    }
    sh(repo, 'add', '-A')
    sh(repo, 'commit', '-q', '-m', branch)
    const sha = sh(repo, 'rev-parse', 'HEAD')
    sh(repo, 'checkout', '-q', '--detach')
    return sha
  }
  const merge = (onto: string, ...tips: string[]) => {
    let head = onto
    for (const tip of tips) {
      const tree = sh(repo, 'merge-tree', '--write-tree', head, tip).split('\n')[0]!
      head = sh(repo, 'commit-tree', tree, '-p', head, '-p', tip, '-m', 'm')
    }
    return head
  }
  const env: Record<string, string> = { KOVO_STATE_DIR: join(dir, 'state') }
  const attest = (name: string, selection = 'scoped: graph', ran = ATTESTED_RAN) => {
    const head = commitOn(name, base, { 'src/other.ts': `export const other = '${name}'\n` })
    const r = recordTreeAttestation(
      {
        git,
        repoRoot: repo,
        baseSha: base,
        mergedSha: merge(base, head),
        branch: name,
        headSha: head,
        selection,
        ran,
        checks: ['tsc'],
      },
      { env, now: T0 },
    )
    assert.equal(r.recorded, true, JSON.stringify(r))
    return head
  }
  const resolveOn = (baseSha: string, tipSha: string, now = T0 + MIN) =>
    resolveAttestedGate(
      { repo, baseSha, tipSha, baseRef: 'main', git },
      { env: { ...process.env, ...env }, now },
    )
  if (o.pool) {
    const remoteHome = join(dir, 'node-home')
    mkdirSync(join(remoteHome, 'guardian-lab'), { recursive: true })
    sh(dir, 'clone', '-q', repo, join(remoteHome, 'guardian-lab', 'repo'))
    const bin = join(dir, 'bin')
    mkdirSync(bin)
    const strip =
      'while [[ $# -gt 0 ]]; do case "$1" in -o) shift 2 ;; --) shift; break ;; -*) shift ;; *) break ;; esac; done'
    writeFileSync(
      join(bin, 'ssh'),
      `#!/usr/bin/env bash\nset -euo pipefail\n${strip}\nshift; SCRIPT="$*"\n` +
        `HOME='${remoteHome}' /bin/sh -c "$SCRIPT"\n`,
    )
    writeFileSync(
      join(bin, 'scp'),
      `#!/usr/bin/env bash\nset -euo pipefail\n${strip}\ncp "\${1#*:}" "\${2#*:}"\n`,
    )
    chmodSync(join(bin, 'ssh'), 0o755)
    chmodSync(join(bin, 'scp'), 0o755)
    Object.assign(env, {
      ...GIT_ENV,
      CI: '',
      KOVO_POOL_OFF: '',
      KOVO_COMPUTE_POOL: JSON.stringify([{ name: 'local', disabled: true }, { name: NODE }]),
      KOVO_POOL_PROBE_FIXTURE: probeFixture({ [NODE]: IDLE_PROBE }),
      KOVO_SSH_BIN: join(bin, 'ssh'),
      KOVO_SCP_BIN: join(bin, 'scp'),
      KOVO_TMPDIR: join(dir, 'tmp'),
      KOVO_POOL_LEASES_PATH: join(dir, 'pool-leases.json'),
      KOVO_REMOTE_REPO_DIR: '~/guardian-lab/repo',
    })
    mkdirSync(env.KOVO_TMPDIR!)
  }
  const ran = () => (existsSync(ranLog) ? readFileSync(ranLog, 'utf8').trim().split('\n') : [])
  return { dir, repo, env, base, commitOn, merge, attest, resolveOn, ran }
}

/** Run `fn` with `env` over process.env (tipExecutor / the scheduler read the registry from it). */
async function withEnv<T>(t: TestContext, env: Record<string, string>, fn: () => Promise<T>) {
  const saved = Object.fromEntries(Object.keys(env).map(k => [k, process.env[k]]))
  t.after(() => {
    for (const [k, v] of Object.entries(saved))
      v === undefined ? delete process.env[k] : (process.env[k] = v)
  })
  Object.assign(process.env, env)
  return fn()
}

test('local parked: delta reuse classifies on the host and plans the tip on a pool node', async t => {
  const s = setup(t, { pool: true })
  const b1 = s.attest('b1')
  const main2 = s.commitOn('main', s.base, { 'src/lib.ts': 'export const lib = 2\n' })
  const tip = s.merge(main2, b1)
  const r = await withEnv(t, s.env, () => s.resolveOn(main2, tip))
  assert.equal(r.hit, true, r.line)
  assert.ok(r.line.startsWith('GATE_TREE_CACHE_DELTA files=1 selected=2 '), r.line)
  if (r.hit) assert.deepEqual(r.files, ['tests/a.test.ts', CANARY])
  const rows = s.ran()
  assert.ok(rows.length > 0, 'the tip plan ran nowhere')
  for (const cwd of rows) {
    assert.ok(!cwd.startsWith(s.repo), `plan ran in the host repo: ${cwd}`)
    assert.ok(!/kovo-tree-attest-/.test(cwd), `plan ran in a host worktree: ${cwd}`)
  }
})

test('pool delta: a plan over the argv ceiling is a clean miss, never an E2BIG throw', async t => {
  const s = setup(t, { pool: true })
  const b1 = s.attest('b1')
  // ~1200 changed paths of ~110 chars: the base64url plan is well over Linux MAX_ARG_STRLEN (128 KiB).
  const edits: Record<string, string> = {}
  for (let i = 0; i < 1200; i++)
    edits[`src/bulk/${'x'.repeat(96)}-${i}.ts`] = `export const v${i} = ${i}\n`
  const main2 = s.commitOn('main', s.base, edits)
  const r = await withEnv(t, s.env, () => s.resolveOn(main2, s.merge(main2, b1)))
  assert.equal(r.hit, false, r.line)
  assert.match(r.line, / delta=delta_plan_over_\d+_bytes /)
  assert.deepEqual(s.ran(), [], 'an oversized plan must never reach a pool node')
})

test('spawnShardProcess turns a synchronous spawn throw (E2BIG) into a spawn_error exit', async t => {
  const dir = mkdtempSync(join(tmpdir(), 'shard-spawn-e2big-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const log = join(dir, 'shard.log')
  const h = spawnShardProcess([process.execPath, '-e', '0', 'y'.repeat(256 * 1024)], log)
  const code = await h.done
  assert.notEqual(code, 0)
  assert.match(readFileSync(log, 'utf8'), /\[sharded-gate\] spawn failed: .*E2BIG/)
  h.cancel()
})

test('run-fast-tests --check-only --json names its selected files without --file (full lane)', t => {
  const root = mkdtempSync(join(tmpdir(), 'kovo-rft-full-inv-'))
  t.after(() => rmSync(root, { recursive: true, force: true }))
  const testsDir = join(root, 'tests')
  mkdirSync(testsDir)
  for (const n of ['x', 'y', 'z']) writeFileSync(join(testsDir, `${n}.test.ts`), '')
  const q = join(root, 'quarantine.json')
  writeFileSync(
    q,
    '{"version":2,"maxQuarantinedCases":0,"maxKernelVerdictQuarantinedCases":0,"entries":[]}\n',
  )
  const args = ['scripts/run-fast-tests.sh', '--check-only', '--json', '--suites-only']
  const r = spawnSync('bash', [...args, '--tests-dir', testsDir, '--quarantine', q], {
    cwd: REPO_ROOT,
    encoding: 'utf8',
    timeout: 20_000,
  })
  assert.equal(r.status, 0, r.stderr.slice(-2000))
  const inv = JSON.parse(r.stdout) as {
    ok: boolean
    scoped: boolean
    fast: number
    selectedFiles: string[]
  }
  assert.equal(inv.ok, true)
  assert.equal(inv.scoped, false)
  assert.equal(inv.selectedFiles.length, 3)
  assert.equal(inv.selectedFiles.length, inv.fast)
})

test('concurrent receipt writers never drop each other', async t => {
  const s = setup(t, { pool: false })
  const writers = Array.from({ length: 8 }, (_, i) => {
    const head = s.commitOn(`w${i}`, s.base, { [`src/w${i}.ts`]: `export const w = ${i}\n` })
    return { head, merged: s.merge(s.base, head), branch: `w${i}` }
  })
  const driver = join(s.dir, 'record-driver.mts')
  writeFileSync(
    driver,
    `import { spawnSync } from 'node:child_process'\n` +
      `import { recordTreeAttestation } from ${JSON.stringify(pathToFileURL(ATTESTATION_MODULE).href)}\n` +
      `const [repo, baseSha, mergedSha, headSha, branch] = process.argv.slice(2) as string[]\n` +
      `const git = (cwd: string, args: string[]) => {\n` +
      `  const r = spawnSync('git', args, { cwd, encoding: 'utf8' })\n` +
      `  return { ok: r.status === 0, out: (r.stdout ?? '').trim() }\n}\n` +
      `const input = { git, repoRoot: repo!, baseSha: baseSha!, mergedSha: mergedSha!, headSha: headSha! }\n` +
      `const r = recordTreeAttestation({ ...input, branch: branch!, selection: 'scoped: g', ran: ['tests/a.test.ts'] })\n` +
      `if (!r.recorded) { console.error(r.reason); process.exit(1) }\n`,
  )
  const codes = await Promise.all(
    writers.map(
      w =>
        new Promise<number | null>(done => {
          const args = [driver, s.repo, s.base, w.merged, w.head, w.branch]
          const { child } = spawnDisposable(t, process.execPath, args, {
            env: { ...process.env, ...s.env },
            stdio: 'inherit',
          })
          child.on('exit', code => done(code))
        }),
    ),
  )
  assert.deepEqual(
    codes,
    writers.map(() => 0),
  )
  const branches = readTreeVerificationReceipts(treeAttestationPath(s.env)).map(e => e.branch)
  assert.deepEqual(branches.sort(), writers.map(w => w.branch).sort())
})

test('a delta miss names why each merged head receipt was dropped; the window is 60 minutes', async t => {
  const s = setup(t, { pool: false })
  const b1 = s.attest('b1')
  const main2 = s.commitOn('main', s.base, { 'src/lib.ts': 'export const lib = 2\n' })
  const tip = s.merge(main2, b1)
  const fresh45 = await s.resolveOn(main2, tip, T0 + 45 * MIN)
  assert.ok(fresh45.line.startsWith('GATE_TREE_CACHE_DELTA '), fresh45.line)
  const expired = await s.resolveOn(main2, tip, T0 + 61 * MIN)
  assert.ok(expired.line.endsWith(' delta=no_ticket_attestation:expired reason=no_attestation'))

  const gateEdit = s.commitOn('main', s.base, {
    'scripts/worker-gate.sh': `${readFileSync(join(s.repo, 'scripts/worker-gate.sh'), 'utf8')}# v2\n`,
  })
  const moved = await s.resolveOn(gateEdit, s.merge(gateEdit, b1))
  assert.ok(
    moved.line.endsWith(' delta=no_ticket_attestation:fingerprint_changed reason=no_attestation'),
  )

  const docs = s.attest('docs1', 'docs-only', [])
  const staticOnly = await s.resolveOn(main2, s.merge(main2, docs))
  assert.ok(
    staticOnly.line.endsWith(
      ' delta=no_ticket_attestation:docs_or_static_only reason=no_attestation',
    ),
    staticOnly.line,
  )
})

test('an unrelated script edit keeps the gate fingerprint and the receipt', async t => {
  const s = setup(t, { pool: false })
  const b1 = s.attest('b1')
  const helper = s.commitOn('main', s.base, {
    'scripts/lib/merge-train-helper.mts': 'export const helper = 2\n',
  })
  const tip = s.merge(helper, b1)
  assert.equal(
    treeGateFingerprint(git, s.repo, tip),
    treeGateFingerprint(git, s.repo, s.merge(s.base, b1)),
  )
  const r = await s.resolveOn(helper, tip)
  assert.ok(r.line.startsWith('GATE_TREE_CACHE_DELTA files=1 '), r.line)
})

test('kernel, deleted-test and protected-test deltas still fail closed to the full gate', async t => {
  const s = setup(t, { pool: false })
  const b1 = s.attest('b1')
  const cases: Array<[Record<string, string | null>, RegExp]> = [
    [
      { 'src/server/kernel/oracle.ts': 'export {}\n' },
      / delta=kernel_delta:src\/server\/kernel\/oracle\.ts /,
    ],
    [{ 'tests/d.test.ts': null }, / delta=deleted_test_delta:tests\/d\.test\.ts /],
    [
      { 'tests/kernel-parity-pin.test.ts': '// edited\n' },
      / delta=selection_full:touches_protected_test/,
    ],
  ]
  for (const [edits, why] of cases) {
    const moved = s.commitOn('main', s.base, edits)
    const r = await s.resolveOn(moved, s.merge(moved, b1))
    assert.equal(r.hit, false, r.line)
    assert.ok(why.test(r.line), r.line)
  }
  // Host classification reads only git objects: a brand-new kernel-tagged test is handed on, a modified one is FULL.
  const added = s.commitOn('main', s.base, { 'tests/new-guard.test.ts': '// @kernel\nexport {}\n' })
  const trees = { attested: sh(s.repo, 'rev-parse', `${s.base}^{tree}`), tip: added }
  const fresh = classifyDeltaTests(git, s.repo, ['tests/new-guard.test.ts'], trees)
  assert.deepEqual(fresh, { kind: 'scoped', newKernelTests: ['tests/new-guard.test.ts'] })
  const edited = s.commitOn('main', added, { 'tests/new-guard.test.ts': '// @kernel\n// v2\n' })
  const again = classifyDeltaTests(git, s.repo, ['tests/new-guard.test.ts'], {
    attested: added,
    tip: edited,
  })
  assert.equal(again.kind, 'full')
})
