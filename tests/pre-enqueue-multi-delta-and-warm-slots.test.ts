/**
 * TEST-10X C11 + C12 core:
 *   - multi-receipt delta attestation (scripts/lib/pre-enqueue-multi-delta.mts): every merged head's receipt credits
 *     the suites it ran that its OWN delta to the tip cannot reach; a receipt whose delta touches a kernel /
 *     proof-kernel file, a kernel manifest, a lockfile, a package manifest, a tsconfig or an opaque entry is refused
 *     (it attests nothing), while the other receipts still credit;
 *   - `gateTreeCacheHitPct` counts exact-tree and delta attestation hits;
 *   - warm remote gate slots (`pool_slot=fresh|reuse|evict`), shard-1-only tsc seeds and the gate ssh ControlMaster,
 *     through the real `pool-scheduler.mjs remote-gate` CLI over loopback ssh / scp shims;
 *   - tree-SHA-keyed incremental tsc snapshots: an advanced `main` reuses the last gate's snapshot.
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import {
  chmodSync,
  existsSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  realpathSync,
  rmSync,
  symlinkSync,
  writeFileSync,
} from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { describe, test, type TestContext } from 'node:test'
import { fileURLToPath, pathToFileURL } from 'node:url'
import { gateCmdTypechecks } from '../scripts/lib/gate-shard-balance.mts'
import { reduceMergeTrain } from '../scripts/lib/perf-telemetry-layers.mts'
import {
  planMultiDeltaGate,
  unionDeltaCredits,
  type DeltaCredit,
} from '../scripts/lib/pre-enqueue-multi-delta.mts'
import {
  GATE_TREE_CACHE_DELTA_TAG,
  GATE_TREE_CACHE_HIT_TAG,
  recordTreeAttestation,
  resolveAttestedGate,
  type TreeAttestation,
  type TreeGit,
} from '../scripts/lib/pre-enqueue-tree-attestation.mts'
import { lookupDeltaAttestations } from '../scripts/lib/pre-enqueue-tree-delta.mts'
import { spawnAsync } from './helpers/spawn-async.ts'

const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const CANARY = 'tests/sys-contract-canary.test.ts'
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
  assert.ok(r.ok, `git ${args.join(' ')} in ${cwd}`)
  return r.out
}
/** A scratch dir on the home filesystem (never RAM-backed tmpfs: warm slots refuse it). */
function diskDir(t: TestContext, prefix: string): string {
  const parent = join(REPO_ROOT, '.kovo')
  mkdirSync(parent, { recursive: true })
  const dir = mkdtempSync(join(parent, prefix))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  return dir
}

// --- multi-receipt union (pure) ---------------------------------------------------------------------------------

const receipt = (branch: string, ran: string[], lane: 'scoped' | 'full' = 'scoped') =>
  ({ branch, headSha: branch.repeat(40).slice(0, 40), lane, ran }) as unknown as TreeAttestation

describe('multi-receipt delta union (pure)', () => {
  test('credits disjoint suites from 2 receipts, still running anything a receipt delta reaches', () => {
    const r1 = receipt('a', ['tests/a.test.ts', 'tests/b.test.ts', CANARY])
    const r2 = receipt('b', ['tests/c.test.ts', 'tests/d.test.ts', CANARY])
    const credits: DeltaCredit[] = [
      { entry: r1, rerun: ['tests/b.test.ts', CANARY] }, // r1's delta to the tip reaches b
      { entry: r2, rerun: ['tests/d.test.ts', CANARY] }, // r2's delta to the tip reaches d
    ]
    const required = {
      lane: 'scoped' as const,
      tests: [
        'tests/a.test.ts',
        'tests/b.test.ts',
        'tests/c.test.ts',
        'tests/d.test.ts',
        'tests/e.test.ts',
      ],
    }
    const p = planMultiDeltaGate(required, credits)
    assert.equal(p.hit, true)
    if (!p.hit) return
    assert.deepEqual(p.residual, ['tests/b.test.ts', 'tests/d.test.ts', 'tests/e.test.ts'])
    assert.deepEqual(p.files, p.residual)
    assert.equal(p.skipped, 2)
    assert.deepEqual(new Set(p.contributors), new Set([r1, r2]))
    // A suite reached by EVERY receipt's delta is never credited, even though both ran it.
    const both = unionDeltaCredits('scoped', [
      { entry: r1, rerun: ['tests/a.test.ts'] },
      { entry: receipt('c', ['tests/a.test.ts']), rerun: ['tests/a.test.ts'] },
    ])
    assert.equal(both.has('tests/a.test.ts'), false)
  })

  test('a narrower-lane receipt credits nothing; no credit is a miss', () => {
    const scoped = receipt('a', ['tests/a.test.ts'])
    const full = { lane: 'full' as const, tests: ['tests/a.test.ts'] }
    assert.deepEqual(planMultiDeltaGate(full, [{ entry: scoped, rerun: [] }]), {
      hit: false,
      reason: 'lane_narrower_than_required:full',
    })
    const reached = planMultiDeltaGate({ lane: 'scoped', tests: ['tests/a.test.ts'] }, [
      { entry: scoped, rerun: ['tests/a.test.ts'] },
    ])
    assert.deepEqual(reached, { hit: false, reason: 'no_required_test_attested' })
  })
})

// --- multi-receipt delta over real git ------------------------------------------------------------------------

const STUB_GATE =
  '#!/usr/bin/env bash\n[[ "$1" == "--print-plan" ]] && { cat scripts/plan.json; exit 0; }\nexit 3\n'
const REQUIRED = ['tests/a.test.ts', 'tests/b.test.ts', CANARY]

function deltaRepo(t: TestContext) {
  const root = mkdtempSync(join(tmpdir(), 'multi-delta-'))
  t.after(() => rmSync(root, { recursive: true, force: true }))
  const repo = join(root, 'repo')
  const env = { KOVO_STATE_DIR: join(root, 'state') }
  const files: Record<string, string> = {
    'scripts/worker-gate.sh': STUB_GATE,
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
    [CANARY]: 'export {}\n',
  }
  for (const [rel, text] of Object.entries(files)) {
    mkdirSync(dirname(join(repo, rel)), { recursive: true })
    writeFileSync(join(repo, rel), text)
  }
  sh(repo, 'init', '-q', '-b', 'main')
  sh(repo, 'add', '-A')
  sh(repo, 'commit', '-q', '-m', 'base')
  const base = sh(repo, 'rev-parse', 'main')
  /** Branch `name` off base with `edits` (`'->target'`: a symlink); returns its head. */
  const branch = (name: string, edits: Record<string, string>) => {
    sh(repo, 'checkout', '-q', '-B', name, base)
    for (const [rel, text] of Object.entries(edits)) {
      mkdirSync(dirname(join(repo, rel)), { recursive: true })
      if (text.startsWith('->')) symlinkSync(text.slice(2), join(repo, rel))
      else writeFileSync(join(repo, rel), text)
    }
    sh(repo, 'add', '-A')
    sh(repo, 'commit', '-q', '-m', name)
    const head = sh(repo, 'rev-parse', 'HEAD')
    sh(repo, 'checkout', '-q', '--detach')
    return head
  }
  const merge = (...tips: string[]) => {
    let head = base
    for (const tip of tips) {
      const tree = sh(repo, 'merge-tree', '--write-tree', head, tip).split('\n')[0]!
      head = sh(repo, 'commit-tree', tree, '-p', head, '-p', tip, '-m', 'm')
    }
    return head
  }
  const record = (name: string, head: string, ran: string[]) => {
    const r = recordTreeAttestation(
      {
        git,
        repoRoot: repo,
        baseSha: base,
        mergedSha: merge(head),
        branch: name,
        headSha: head,
        selection: 'scoped: graph',
        ran,
      },
      { env },
    )
    assert.equal(r.recorded, true, JSON.stringify(r))
  }
  const input = (tip: string) => ({ repo, baseSha: base, tipSha: tip, baseRef: 'main', git })
  return { repo, env, base, branch, merge, record, input }
}

describe('multi-receipt delta attestation over real git', () => {
  test('receipts union their credits; a suite a receipt ran but its OWN delta reaches still runs', async t => {
    const s = deltaRepo(t)
    const lib = (name: string) => s.branch(name, { 'src/lib.ts': `export const lib = '${name}'\n` })
    const other = (name: string) =>
      s.branch(name, { 'src/other.ts': `export const other = '${name}'\n` })
    // Disjoint: each receipt ran only its own branch's suite; neither branch's change reaches the other's suite.
    const b1 = lib('b1')
    const b2 = other('b2')
    s.record('b1', b1, ['tests/a.test.ts', CANARY])
    s.record('b2', b2, ['tests/b.test.ts', CANARY])
    const r = await resolveAttestedGate(s.input(s.merge(b1, b2)), { env: s.env })
    assert.equal(r.hit, true, r.line)
    assert.match(r.line, /^GATE_TREE_CACHE_DELTA files=2 /)
    assert.match(r.line, / receipts=2\/2 refused=0 /)
    // a (credited by b1) and b (credited by b2) both skip; only the always-on canary re-runs.
    if (r.hit) assert.deepEqual([r.files, r.residual], [[CANARY], [CANARY]])

    // Reached: c1 ran a + b, but c1's delta to the tip (c2's src/other.ts) reaches b; c2 ran only a, which its own
    // delta (c1's src/lib.ts) reaches. a is credited by c1; b still runs although c1 ran it.
    const c1 = lib('c1')
    const c2 = other('c2')
    s.record('c1', c1, ['tests/a.test.ts', 'tests/b.test.ts', CANARY])
    s.record('c2', c2, ['tests/a.test.ts', CANARY])
    const reached = await resolveAttestedGate(s.input(s.merge(c1, c2)), { env: s.env })
    assert.equal(reached.hit, true, reached.line)
    assert.match(reached.line, / receipts=1\/2 /)
    if (reached.hit) assert.deepEqual(reached.files.sort(), ['tests/b.test.ts', CANARY].sort())
  })

  test('a receipt whose delta touches kernel / manifest / lockfile / tsconfig / opaque entries is refused', t => {
    const s = deltaRepo(t)
    const b1 = s.branch('b1', { 'src/lib.ts': "export const lib = 'b1'\n" })
    s.record('b1', b1, ['tests/a.test.ts', CANARY])
    const lookup = (tip: string) =>
      lookupDeltaAttestations(s.input(tip), sh(s.repo, 'rev-parse', `${tip}^{tree}`), {
        env: s.env,
      })
    // Positive control: an unrelated change on the tip keeps b1's receipt usable.
    const plain = s.branch('plain', { 'src/other.ts': "export const other = 'plain'\n" })
    const ok = lookup(s.merge(b1, plain))
    assert.equal(ok.ok && ok.bases.length, 1)
    const blockers: Array<[string, string, string]> = [
      ['src/server/kernel/k.ts', 'export {}\n', 'kernel'],
      ['src/server/proof-kernel/p.ts', 'export {}\n', 'kernel'],
      ['scripts/kernel-manifest.json', '{"version":1,"files":[]}\n', 'kernel_manifest'],
      ['package-lock.json', '{}\n', 'lockfile'],
      ['package.json', '{}\n', 'package_manifest'],
      ['tsconfig.build.json', '{}\n', 'tsconfig'],
      ['src/link.ts', '->lib.ts', 'opaque'],
    ]
    for (const [path, text, kind] of blockers) {
      // An unattested branch carrying the blocker refuses b1's receipt across it: a miss naming it (full gate).
      const c = s.branch(`c-${blockers.findIndex(b => b[0] === path)}`, { [path]: text })
      assert.deepEqual(lookup(s.merge(b1, c)), { ok: false, reason: `${kind}_delta:${path}` }, path)
    }
    // Per receipt: an ATTESTED branch carrying a blocker refuses the other receipt only; its own delta is clean.
    const b2 = s.branch('b2', { 'src/server/proof-kernel/p.ts': 'export {}\n' })
    s.record('b2', b2, ['tests/b.test.ts', CANARY])
    const both = lookup(s.merge(b1, b2))
    assert.equal(both.ok, true)
    if (both.ok) {
      assert.deepEqual(both.refused, ['kernel_delta:src/server/proof-kernel/p.ts'])
      assert.deepEqual(
        both.bases.map(b => b.entry.headSha),
        [b2],
      )
    }
  })
})

// --- gateTreeCacheHitPct ------------------------------------------------------------------------------------------

test('gateTreeCacheHitPct counts exact-tree and delta attestation hits; a miss line never counts', () => {
  const log = [
    'merge-batch: gate-cache hit (tree a, base tree b); skipping gate',
    `[merge-batch] ${GATE_TREE_CACHE_HIT_TAG} tree=t lane=scoped`,
    'GATE_START label=one pin=none hint=any',
    `[merge-batch] ${GATE_TREE_CACHE_DELTA_TAG} files=2 selected=1 tree=t`,
    'GATE_START label=two pin=none hint=any',
    '[merge-batch] GATE_TREE_CACHE_MISS tree=t delta=kernel_delta:src/server/kernel/k.ts reason=no_attestation',
    'GATE_START label=three pin=none hint=any',
  ].join('\n')
  const r = reduceMergeTrain({
    mergeLogTexts: [log],
    unclockedLogTexts: [],
    landings: [],
    timeoutFlakeShas: new Set(),
    queueWaitMs: [],
    commitSubjects: [],
  })
  // 4 gates (1 skipped by the gate cache + 3 started); 3 reused a prior pass.
  assert.equal(r.gateTreeCacheHitPct, 75)
  assert.equal(r.gateDeltaReusePct, 25)
})

// --- shard-1-only tsc seeds --------------------------------------------------------------------------------------

test('only a typechecking gate command (unsharded or shard 1) ships tsc seeds', () => {
  assert.equal(gateCmdTypechecks('bash scripts/worker-gate.sh'), true)
  assert.equal(
    gateCmdTypechecks('X=1 bash scripts/worker-gate.sh --shard 1/3 --shard-files a'),
    true,
  )
  assert.equal(
    gateCmdTypechecks('X=1 bash scripts/worker-gate.sh --shard 2/3 --shard-files a'),
    false,
  )
  assert.equal(gateCmdTypechecks('bash scripts/worker-gate.sh --shard 3/3'), false)
  // Ambiguous specs ship the seeds: a seed only warms a typecheck, it never decides a verdict.
  assert.equal(gateCmdTypechecks('worker-gate.sh --shard 4/3'), true)
  assert.equal(gateCmdTypechecks('worker-gate.sh --shard 2/3 --shard 1/3'), true)
})

test('the shared cold slot lines (pool-exec: unverified add + dirty patch) never keep a checkout', async () => {
  const pool = await import(pathToFileURL(join(REPO_ROOT, 'scripts/pool-scheduler.mjs')).href)
  const cold = (pool.remoteGateSlotLines() as string[]).join('\n')
  assert.match(cold, /remote_worktree_dispose "\$WT" 0 1 \|\| exit \d+/)
  assert.doesNotMatch(cold, /KEEP_OUT=1|slot_warm=1/)
  const gate = pool.buildRemoteGateScript({
    remoteTmp: '/srv/kovo/tmp/kovo-remote-x',
    runId: 'r',
    sha: 'a'.repeat(40),
    nodeName: 'kovo-worker-1',
  }) as string
  assert.match(gate, /slot_warm=1; KEEP_OUT=1/)
  assert.match(gate, /kovo_gate_slot_checkout "\$WT" "\$SHA"/)
})

// --- warm remote gate slots over the real CLI -------------------------------------------------------------------

function remoteFixture(t: TestContext) {
  const root = diskDir(t, 'warm-slot-')
  const local = join(root, 'local')
  const remoteHome = join(root, 'rhome')
  const remote = join(remoteHome, 'guardian-lab', 'repo')
  mkdirSync(local, { recursive: true })
  sh(local, 'init', '-q', '-b', 'main')
  writeFileSync(join(local, 'README.md'), 'hello\n')
  sh(local, 'add', '-A')
  sh(local, 'commit', '-q', '-m', 'init')
  const base = sh(local, 'rev-parse', 'HEAD')
  mkdirSync(dirname(remote), { recursive: true })
  sh(root, 'clone', '-q', local, remote)
  writeFileSync(join(local, 'feat.txt'), 'feat\n')
  sh(local, 'add', '-A')
  sh(local, 'commit', '-q', '-m', 'feat')
  const sha = sh(local, 'rev-parse', 'HEAD')
  const bin = join(root, 'bin')
  mkdirSync(bin)
  const trace = join(root, 'ssh-argv.log')
  const strip =
    'while [ $# -gt 0 ]; do case "$1" in -o) shift 2 ;; -q) shift ;; --) shift; break ;; -*) shift ;; *) break ;; esac; done'
  writeFileSync(
    join(bin, 'ssh'),
    `#!/usr/bin/env bash\nprintf '%s\\n' "$*" >> '${trace}'\n${strip}\nshift\n` +
      `HOME='${remoteHome}' KOVO_TMPDIR='${remoteHome}/rtmp' exec /bin/sh -c "$*"\n`,
  )
  writeFileSync(join(bin, 'scp'), `#!/usr/bin/env bash\n${strip}\ncp "\${1#*:}" "\${2#*:}"\n`)
  chmodSync(join(bin, 'ssh'), 0o755)
  chmodSync(join(bin, 'scp'), 0o755)
  const home = join(root, 'home')
  mkdirSync(home)
  const { KOVO_TSC_CACHE_FILE, KOVO_GATE_TSC_CACHE, KOVO_STRICT_CACHE_FILE, ...inherited } =
    process.env
  void [KOVO_TSC_CACHE_FILE, KOVO_GATE_TSC_CACHE, KOVO_STRICT_CACHE_FILE]
  const env = {
    ...inherited,
    ...GIT_ENV,
    HOME: home,
    KOVO_STATE_DIR: join(root, 'state'),
    KOVO_TMPDIR: join(root, 'ltmp'),
    KOVO_COMPUTE_POOL: 'kovo-worker-1',
    KOVO_SSH_BIN: join(bin, 'ssh'),
    KOVO_SCP_BIN: join(bin, 'scp'),
  }
  mkdirSync(env.KOVO_TMPDIR)
  const scheduler = join(REPO_ROOT, 'scripts/pool-scheduler.mjs')
  const gate = (t: TestContext, gateCmd: string) =>
    spawnAsync(
      t,
      process.execPath,
      [
        scheduler,
        'remote-gate',
        '--host',
        'kovo-worker-1',
        '--repo',
        local,
        '--remote-repo',
        '~/guardian-lab/repo',
        '--sha',
        sha,
        '--base-sha',
        base,
        '--gate-cmd',
        gateCmd,
      ],
      { cwd: local, env, signal: t.signal },
    )
  const slotWt = join(remoteHome, 'rtmp', 'kovo-gate-slot-0', 'wt')
  return { gate, slotWt, trace }
}

test('remote-gate CLI: fresh then verified warm reuse, eviction of a corrupt slot, shard-1 seeds, ssh mux', async t => {
  const f = remoteFixture(t)
  const first = await f.gate(t, 'test -f feat.txt && echo junk > junk.txt && echo GATE_OK')
  assert.equal(first.status, 0, first.stderr)
  assert.match(first.stdout, /GATE_OK/)
  assert.match(first.stderr, /pool_slot=fresh dir=\S+kovo-gate-slot-0\/wt/)
  assert.doesNotMatch(first.stderr, /test_only_shard/)
  assert.ok(existsSync(join(f.slotWt, 'feat.txt')), 'the slot checkout stays warm after the gate')

  // A test-only shard (worker-gate --shard 2/K) gets no tsc seeds; the reused slot was cleaned (junk.txt gone).
  const second = await f.gate(
    t,
    ': --shard 2/3 && test ! -e junk.txt && test -f feat.txt && echo GATE_OK',
  )
  assert.equal(second.status, 0, second.stderr)
  assert.match(second.stderr, /pool_slot=reuse dir=\S+kovo-gate-slot-0\/wt/)
  assert.doesNotMatch(second.stderr, /pool_slot=(?:fresh|evict)/)
  assert.match(second.stderr, /tsc seeds: shipped=\[\] skipped=\[test_only_shard\]/)

  // A slot whose checkout lost its git link is evicted and refilled fresh, never reused.
  writeFileSync(join(f.slotWt, '.git'), 'gitdir: /nonexistent\n')
  const third = await f.gate(t, 'test -f feat.txt && echo GATE_OK')
  assert.equal(third.status, 0, third.stderr)
  assert.match(third.stderr, /pool_slot=evict dir=\S+kovo-gate-slot-0\/wt/)
  assert.match(third.stderr, /pool_slot=fresh dir=\S+kovo-gate-slot-0\/wt/)
  assert.doesNotMatch(third.stderr, /pool_slot=reuse/)
  assert.equal(sh(f.slotWt, 'rev-parse', '--show-toplevel'), realpathSync(f.slotWt))

  // Every ssh of the run carries the per-run ControlMaster socket; no master ran under the shim, so none is left.
  const calls = readFileSync(f.trace, 'utf8').trim().split('\n')
  assert.ok(
    calls.every(c => /-o ControlMaster=auto -o ControlPath=\S+\/cm -o ControlPersist=60s /.test(c)),
    calls.join('\n'),
  )
  assert.match(third.stderr, /remote gate ssh mux: unused/)
})

// --- tree-SHA-keyed incremental tsc snapshots --------------------------------------------------------------------

test('a green typecheck is keyed by its tree: advancing main reuses the last gate snapshot', async t => {
  const cwd = diskDir(t, 'tsc-tree-key-')
  const {
    KOVO_GATE_BASE_REF,
    KOVO_MERGE_STREAM_BASE,
    KOVO_TSC_CACHE_DIR,
    KOVO_TSC_CACHE_FILE,
    KOVO_GATE_TSC_CACHE,
    KOVO_NO_TSC_CACHE,
    KOVO_TSC_INCREMENTAL,
    NODE_TEST_CONTEXT,
    ...inherited
  } = process.env
  void [
    KOVO_GATE_BASE_REF,
    KOVO_MERGE_STREAM_BASE,
    KOVO_TSC_CACHE_DIR,
    KOVO_TSC_CACHE_FILE,
    KOVO_GATE_TSC_CACHE,
    KOVO_NO_TSC_CACHE,
    KOVO_TSC_INCREMENTAL,
    NODE_TEST_CONTEXT,
  ]
  const env = {
    ...inherited,
    ...GIT_ENV,
    HOME: cwd,
    KOVO_STATE_DIR: join(cwd, 'state'),
    KOVO_TMPDIR: join(cwd, 'scratch'),
  }
  const config = {
    compilerOptions: { strict: true, lib: ['es5'], types: [], skipLibCheck: true },
    files: ['source.ts'],
  }
  writeFileSync(join(cwd, 'tsconfig.json'), JSON.stringify(config))
  writeFileSync(join(cwd, 'package-lock.json'), '{"lockfileVersion":3}')
  symlinkSync(join(REPO_ROOT, 'node_modules'), join(cwd, 'node_modules'))
  writeFileSync(join(cwd, '.gitignore'), 'node_modules\n.kovo\nstate\nscratch\n')
  sh(cwd, 'init', '-q', '-b', 'main')
  const commit = (value: number) => {
    writeFileSync(join(cwd, 'source.ts'), `export const value: number = ${value}\n`)
    sh(cwd, 'add', '-A')
    sh(cwd, 'commit', '-q', '-m', `v${value}`)
    return sh(cwd, 'rev-parse', 'HEAD')
  }
  const tsc = async () => {
    const r = await spawnAsync(
      t,
      process.execPath,
      [join(REPO_ROOT, 'scripts/lib/incremental-tsc.mts')],
      {
        cwd,
        env,
        signal: t.signal,
      },
    )
    assert.equal(r.status, 0, r.stderr)
    return /typecheck: seed=(\S+) tree=(\w+)/.exec(r.stderr)!.slice(1)
  }
  commit(1)
  assert.equal((await tsc())[0], 'cold')
  sh(cwd, 'checkout', '-q', '-b', 'topic')
  const gated = commit(2) // the merge gate's tip ...
  assert.equal((await tsc())[0], 'base-cache')
  sh(cwd, 'update-ref', 'refs/heads/main', gated) // ... lands: main advances to it
  commit(3)
  // The next checkout's merge base IS the gated tree: its snapshot is a hit (a merge-base-only key was cold here).
  const [seed, tree] = await tsc()
  assert.equal(seed, 'base-cache')
  assert.equal(tree, sh(cwd, 'rev-parse', `${gated}^{tree}`).slice(0, 12))
  // Re-checking the same HEAD hits its own exact-tree snapshot first.
  assert.equal((await tsc())[0], 'tree-cache')
})
