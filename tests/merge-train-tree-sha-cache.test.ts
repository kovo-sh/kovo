/**
 * Merge-train reuse of a tree-SHA-bound PRE_ENQUEUE_CHECK attestation (scripts/lib/pre-enqueue-tree-attestation.mts).
 *
 * Real git repos + a stub `scripts/worker-gate.sh` / `scripts/run-fast-tests.sh` committed in the tree. The tip plan
 * is a real `bash` child of the stub gate. Pins: an exact (merged tree, base tree, gate fingerprint, lane) hit reduces
 * the merge gate to `--shard 1/1 --shard-files-from <residual list>` (every non-test check still runs; a residual of
 * any size ships as a file, never argv); a moved main, a
 * coalesced second branch, a 1-byte tree / fingerprint change, a narrower lane, or an expired attestation misses
 * fail-closed; the default merge-batch gate ships the reduced command and never caches it as a full gate PASS.
 */
import { DEFAULT_SHARD_REQUEST } from '../scripts/lib/merge-batch-shard-request.mts'
import { describe, test, type TestContext } from 'node:test'
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import {
  chmodSync,
  existsSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  rmSync,
  writeFileSync,
} from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath, pathToFileURL } from 'node:url'
import {
  ATTESTATION_WINDOW_MS,
  attestedLane,
  planAttestedGate,
  readTreeAttestations,
  recordTreeAttestation,
  resolveAttestedGate,
  treeAttestationPath,
  type TreeAttestation,
  type TreeGit,
} from '../scripts/lib/pre-enqueue-tree-attestation.mts'
import { parseTreeResult } from '../scripts/lib/pre-enqueue-check.mts'

const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const mb = await import(pathToFileURL(join(REPO_ROOT, 'scripts/merge-batch.mjs')).href)
const GATE = 'bash scripts/worker-gate.sh'

const STUB_GATE = `#!/usr/bin/env bash
[[ "$1" == "--print-plan" ]] && { cat scripts/plan.json; exit 0; }
exit 3
`
const STUB_RUNNER = `#!/usr/bin/env bash
printf '{"ok":true,"selectedFiles":["tests/a.test.ts","tests/b.test.ts","tests/c.test.ts","tests/d.test.ts"]}\\n'
`
const scopedPlan = (files: string[]) =>
  JSON.stringify({ mode: 'graph', fastTestMode: 'scoped', scopedTestFiles: files })

function sh(cwd: string, ...args: string[]): string {
  const r = spawnSync('git', ['-c', 'user.name=t', '-c', 'user.email=t@t', ...args], {
    cwd,
    encoding: 'utf8',
  })
  assert.equal(r.status, 0, `git ${args.join(' ')}: ${r.stderr}`)
  return r.stdout.trim()
}

function setup(t: TestContext) {
  const root = mkdtempSync(join(tmpdir(), 'tree-attest-'))
  t.after(() => rmSync(root, { recursive: true, force: true }))
  const repo = join(root, 'repo')
  const stateDir = join(root, 'state')
  mkdirSync(join(repo, 'scripts'), { recursive: true })
  sh(repo, 'init', '-q', '-b', 'main')
  writeFileSync(join(repo, 'scripts/worker-gate.sh'), STUB_GATE)
  writeFileSync(join(repo, 'scripts/run-fast-tests.sh'), STUB_RUNNER)
  writeFileSync(join(repo, 'scripts/plan.json'), scopedPlan(['tests/a.test.ts', 'tests/b.test.ts']))
  writeFileSync(join(repo, 'base.txt'), 'base\n')
  sh(repo, 'add', '-A')
  sh(repo, 'commit', '-q', '-m', 'base')
  const commitOn = (branch: string, from: string, file: string, text: string) => {
    sh(repo, 'checkout', '-q', '-B', branch, from)
    writeFileSync(join(repo, file), text)
    sh(repo, 'add', '-A')
    sh(repo, 'commit', '-q', '-m', `${branch} ${file}`)
    const sha = sh(repo, 'rev-parse', 'HEAD')
    sh(repo, 'checkout', '-q', '--detach')
    return sha
  }
  /** Merge commit of `tips` onto `base` (merge-tree + commit-tree, as buildTip / mergedCommit build it). */
  const merge = (base: string, ...tips: string[]) => {
    let head = base
    for (const tip of tips) {
      const tree = sh(repo, 'merge-tree', '--write-tree', head, tip).split('\n')[0]!
      head = sh(repo, 'commit-tree', tree, '-p', head, '-p', tip, '-m', 'm')
    }
    return head
  }
  const env = { KOVO_STATE_DIR: stateDir }
  const git: TreeGit = (cwd, args) => {
    const r = spawnSync('git', args, { cwd, encoding: 'utf8' })
    return { ok: r.status === 0, out: (r.stdout ?? '').trim() }
  }
  const base = sh(repo, 'rev-parse', 'main')
  return { repo, stateDir, env, git, base, commitOn, merge }
}

function attestB1(
  s: ReturnType<typeof setup>,
  ran = ['tests/a.test.ts'],
  selection = 'scoped: graph',
  now = Date.now(),
) {
  const b1 = s.commitOn('b1', s.base, 'b1.txt', 'one\n')
  const merged = s.merge(s.base, b1)
  const r = recordTreeAttestation(
    {
      git: s.git,
      repoRoot: s.repo,
      baseSha: s.base,
      mergedSha: merged,
      branch: 'b1',
      headSha: b1,
      selection,
      ran,
    },
    { env: s.env, now },
  )
  assert.equal(r.recorded, true, JSON.stringify(r))
  return { b1, merged }
}

/**
 * The real `pool-scheduler remote-gate --shard-files-from` over ssh / scp PATH shims (the "remote" is a local clone
 * under a scratch HOME). The shims record the byte length of every argv string they receive; ssh passes its stdin on.
 */
function remoteGateWithList(t: TestContext, files: readonly string[]) {
  const root = mkdtempSync(join(tmpdir(), 'tree-attest-remote-'))
  t.after(() => rmSync(root, { recursive: true, force: true }))
  const local = join(root, 'local')
  const home = join(root, 'home')
  const bin = join(root, 'bin')
  const trace = join(root, 'argv.trace')
  for (const d of [join(local, 'scripts'), home, bin]) mkdirSync(d, { recursive: true })
  writeFileSync(
    join(local, 'scripts/worker-gate.sh'),
    [
      '#!/usr/bin/env bash',
      '[[ "$1 $2 $3" == "--shard 1/1 --shard-files-from" && -f "$4" ]] || exit 9',
      'echo "STUB_GATE shard=$2 files=$(wc -l < "$4") first=$(head -n1 "$4")"',
      '',
    ].join('\n'),
  )
  sh(local, 'init', '-q', '-b', 'main')
  sh(local, 'add', '-A')
  sh(local, 'commit', '-q', '-m', 'gate stub')
  const sha = sh(local, 'rev-parse', 'HEAD')
  mkdirSync(join(home, 'guardian-lab'))
  sh(root, 'clone', '-q', local, join(home, 'guardian-lab/repo'))
  const skip =
    'while [[ $# -gt 0 ]]; do case "$1" in -o) shift 2 ;; --) shift; break ;; -*) shift ;; *) break ;; esac; done'
  const record = `for a in "$@"; do printf '%s %s\\n' "$(basename "$0")" "\${#a}" >> ${JSON.stringify(trace)}; done`
  writeFileSync(
    join(bin, 'ssh'),
    `#!/usr/bin/env bash\n${record}\n${skip}\nshift\nprintf 'cmd %s\\n' "$*" >> ${JSON.stringify(trace)}\n` +
      `HOME=${JSON.stringify(home)} /bin/sh -c "$*"\n`,
  )
  writeFileSync(
    join(bin, 'scp'),
    `#!/usr/bin/env bash\n${record}\n${skip}\ncp "\${1#*:}" "\${2#*:}"\n`,
  )
  chmodSync(join(bin, 'ssh'), 0o755)
  chmodSync(join(bin, 'scp'), 0o755)
  const list = join(root, 'shard-files.txt')
  writeFileSync(list, `${files.join('\n')}\n`)
  const argv = [
    'remote-gate',
    '--host',
    'kovo-worker-1',
    '--repo',
    local,
    '--remote-repo',
    '~/guardian-lab/repo',
  ]
  argv.push('--sha', sha, '--gate-cmd', 'bash scripts/worker-gate.sh', '--shard-files-from', list)
  const env: NodeJS.ProcessEnv = {
    ...process.env,
    HOME: root,
    KOVO_STATE_DIR: root,
    KOVO_TMPDIR: root,
  }
  Object.assign(env, {
    KOVO_SSH_BIN: join(bin, 'ssh'),
    KOVO_SCP_BIN: join(bin, 'scp'),
    GIT_CONFIG_GLOBAL: '/dev/null',
  })
  delete env.KOVO_COMPUTE_POOL
  const r = spawnSync(process.execPath, [join(REPO_ROOT, 'scripts/pool-scheduler.mjs'), ...argv], {
    encoding: 'utf8',
    env,
    timeout: 30_000,
  })
  const rows = readFileSync(trace, 'utf8').split('\n').filter(Boolean)
  const sizes = rows.filter(l => !l.startsWith('cmd ')).map(l => Number(l.split(' ')[1]))
  return {
    rc: r.status,
    stdout: r.stdout,
    stderr: r.stderr,
    maxArgBytes: Math.max(...sizes),
    sshCommands: rows.filter(l => l.startsWith('cmd ')).map(l => l.slice(4)),
  }
}

const resolveOn = (s: ReturnType<typeof setup>, baseSha: string, tipSha: string, now?: number) =>
  resolveAttestedGate(
    { repo: s.repo, baseSha, tipSha, baseRef: 'main', git: s.git },
    { env: s.env, ...(now === undefined ? {} : { now }) },
  )

describe('merge train tree-SHA PRE_ENQUEUE_CHECK attestation', () => {
  test('exact (merged tree, gate fingerprint, lane) hits: the gate keeps every check, fast suites drop to the residual', async t => {
    const s = setup(t)
    const { merged } = attestB1(s)
    const [entry] = readTreeAttestations(treeAttestationPath(s.env))
    assert.equal(entry!.mergedTreeSha, sh(s.repo, 'rev-parse', `${merged}^{tree}`))
    assert.equal(entry!.lane, 'scoped')
    // A different commit with the identical tree (buildTip's own merge) still hits: the key is the tree.
    const rebuilt = s.merge(s.base, sh(s.repo, 'rev-parse', 'b1'))
    const r = await resolveOn(s, s.base, rebuilt)
    assert.equal(r.hit, true, r.line)
    assert.ok(
      r.line.startsWith(
        `GATE_TREE_CACHE_HIT tree=${entry!.mergedTreeSha} lane=scoped saved_tests=1`,
      ),
      r.line,
    )
    if (!r.hit) return
    assert.deepEqual(r.files, ['tests/b.test.ts'])
    assert.deepEqual([r.skipped, r.residual, r.canary], [1, ['tests/b.test.ts'], null])
  })

  test('every required suite attested: one attested suite re-runs as the canary (the gate needs a non-empty list)', async t => {
    const s = setup(t)
    const { merged } = attestB1(s, ['tests/a.test.ts', 'tests/b.test.ts', 'tests/z.test.ts'])
    const r = await resolveOn(s, s.base, merged)
    assert.equal(r.hit, true, r.line)
    if (r.hit) assert.deepEqual(r.files, ['tests/a.test.ts'])
  })

  test('main moved or a second branch coalesced: a different merged tree misses and the full gate runs', async t => {
    const s = setup(t)
    const { b1 } = attestB1(s)
    const main2 = s.commitOn('main', s.base, 'main2.txt', 'moved\n')
    const moved = await resolveOn(s, main2, s.merge(main2, b1))
    assert.deepEqual([moved.hit, moved.hit ? '' : moved.reason], [false, 'no_attestation'])
    const b2 = s.commitOn('b2', s.base, 'b2.txt', 'two\n')
    const both = await resolveOn(s, s.base, s.merge(s.base, b1, b2))
    assert.equal(both.hit, false)
    assert.ok(both.line.startsWith('GATE_TREE_CACHE_MISS tree='), both.line)
    assert.ok(both.line.endsWith('reason=no_attestation'), both.line)
  })

  test('a 1-byte change of the attested tree SHA or gate fingerprint misses', async t => {
    const s = setup(t)
    const { merged } = attestB1(s)
    const file = treeAttestationPath(s.env)
    const original = readFileSync(file, 'utf8')
    const [entry] = readTreeAttestations(file)
    const flip = (hex: string) => `${hex.slice(0, -1)}${hex.endsWith('0') ? '1' : '0'}`
    writeFileSync(file, original.replace(entry!.mergedTreeSha, flip(entry!.mergedTreeSha)))
    const tree = await resolveOn(s, s.base, merged)
    assert.equal(tree.hit ? '' : tree.reason, 'no_attestation')
    writeFileSync(file, original.replace(entry!.gateFingerprint, flip(entry!.gateFingerprint)))
    const fp = await resolveOn(s, s.base, merged)
    assert.equal(fp.hit ? '' : fp.reason, 'gate_fingerprint_mismatch')
  })

  test('expired, bypassed, or narrower-lane attestations miss fail-closed', async t => {
    // Expiry is judged at a fixed UTC midday: a wall-clock pass in the last window before midnight would
    // otherwise read the next day's toolchain (`toolchain_mismatch:day`) instead of `expired`.
    const sLate = setup(t)
    const midday = Date.UTC(2026, 0, 15, 12)
    const { merged: lateTip } = attestB1(sLate, undefined, undefined, midday)
    const [entry] = readTreeAttestations(treeAttestationPath(sLate.env))
    const late = await resolveOn(
      sLate,
      sLate.base,
      lateTip,
      entry!.passedAt + ATTESTATION_WINDOW_MS + 1,
    )
    assert.equal(late.hit ? '' : late.reason, 'expired')
    const s = setup(t)
    const { merged } = attestB1(s)
    const bypass = await resolveAttestedGate(
      { repo: s.repo, baseSha: s.base, tipSha: merged, baseRef: 'main', git: s.git },
      { env: { ...s.env, KOVO_GATE_CACHE_BYPASS: '1' } },
    )
    assert.equal(bypass.hit ? '' : bypass.reason, 'bypass')
    // The tip's real gate plan (stub child) requires the full lane; a scoped attestation is narrower.
    const full = await resolveAttestedGate(
      { repo: s.repo, baseSha: s.base, tipSha: merged, baseRef: 'main', git: s.git },
      {
        env: s.env,
        plan: async () => ({ ok: true, lane: 'full', tests: ['tests/a.test.ts'], reason: 'full' }),
      },
    )
    assert.equal(full.hit ? '' : full.reason, 'lane_narrower_than_required:full')
  })

  test('a full-lane tip plan reads the runner inventory; a full attestation covers it', async t => {
    const s = setup(t)
    const b1 = s.commitOn(
      'b1',
      s.base,
      'scripts/plan.json',
      JSON.stringify({ mode: 'full', fastTestMode: 'full' }),
    )
    const merged = s.merge(s.base, b1)
    const ran = ['tests/a.test.ts', 'tests/b.test.ts', 'tests/c.test.ts']
    const input = {
      git: s.git,
      repoRoot: s.repo,
      baseSha: s.base,
      mergedSha: merged,
      branch: 'b1',
      headSha: b1,
    }
    assert.equal(
      recordTreeAttestation({ ...input, selection: 'full: protected', ran }, { env: s.env })
        .recorded,
      true,
    )
    const r = await resolveOn(s, s.base, merged)
    assert.equal(r.hit, true, r.line)
    if (r.hit)
      assert.deepEqual([r.requiredLane, r.residual, r.skipped], ['full', ['tests/d.test.ts'], 3])
  })

  test('only scoped/full selections with passed suites are attested; tree lines carry `ran`', () => {
    assert.deepEqual(
      ['scoped: graph', 'full: x', 'pin-only: 2 file(s)', 'docs-only: md', 'disabled'].map(
        attestedLane,
      ),
      ['scoped', 'full', null, null, null],
    )
    const stats = { elapsedMs: 1, selected: 1, deferredBuild: 0, selection: 'scoped: g' }
    const withRan = parseTreeResult(
      JSON.stringify({ ok: true, tsc: 'ok', ran: ['tests/a.test.ts'], ...stats }),
    )
    assert.deepEqual(withRan?.ok && withRan.ran, ['tests/a.test.ts'])
    const older = parseTreeResult(JSON.stringify({ ok: true, tsc: 'ok', ...stats }))
    assert.deepEqual(older?.ok && older.ran, undefined, 'a line without `ran` attests nothing')
    const entry = { lane: 'scoped', ran: ['tests/a.test.ts'] } as TreeAttestation
    const unsafe = planAttestedGate(
      { lane: 'scoped', tests: ['tests/a.test.ts', 'tests/b c.ts'] },
      [entry],
    )
    assert.deepEqual(unsafe, { hit: false, reason: 'unsafe_test_path' })
    const none = planAttestedGate({ lane: 'scoped', tests: ['tests/q.test.ts'] }, [entry])
    assert.deepEqual(none, { hit: false, reason: 'no_required_test_attested' })
  })

  test('a 5,000-path residual hits and reaches the remote gate as a file: every ssh / scp argv string < 8 KiB', async t => {
    const path = (i: number) => `tests/residual-argv-${String(i).padStart(6, '0')}.test.ts`
    const files = Array.from({ length: 5000 }, (_, i) => path(i))
    const entry = { lane: 'full', ran: ['tests/attested.test.ts'] } as TreeAttestation
    const plan = planAttestedGate({ lane: 'full', tests: [...files, ...entry.ran] }, [entry])
    assert.ok(plan.hit, 'a residual of any size is admitted (no csv ceiling)')
    assert.deepEqual([plan.files.length, plan.skipped, plan.canary], [5000, 1, null])
    const r = remoteGateWithList(t, plan.files)
    assert.equal(r.rc, 0, r.stderr)
    // The tip's gate read all 5,000 paths from the shipped list (`--shard 1/1 --shard-files-from <remote tmp>`).
    assert.match(
      r.stdout,
      /STUB_GATE shard=1\/1 files=5000 first=tests\/residual-argv-000000\.test\.ts/,
    )
    assert.match(r.stderr, /remote gate shard files: 5000 tests -> /)
    // ssh got the script on stdin (`sh -s`), never as an argument; no argv string comes near MAX_ARG_STRLEN.
    assert.ok(r.sshCommands.includes('sh -s'), r.sshCommands.join('\n'))
    assert.ok(
      r.maxArgBytes > 0 && r.maxArgBytes < 8 * 1024,
      `largest ssh/scp argv string ${r.maxArgBytes} B`,
    )
  })

  test('merge-batch default gate ships the reduced command to the placed gate and records an attested_residual gate-cache PASS', async t => {
    const s = setup(t)
    const { merged } = attestB1(s)
    const saved = Object.fromEntries(
      ['KOVO_STATE_DIR', 'KOVO_GATE_CACHE_BYPASS', 'KOVO_MERGE_BATCH_GATE_CMD'].map(k => [
        k,
        process.env[k],
      ]),
    )
    t.after(() => {
      for (const [k, v] of Object.entries(saved))
        v === undefined ? delete process.env[k] : (process.env[k] = v)
    })
    process.env.KOVO_STATE_DIR = s.stateDir
    delete process.env.KOVO_GATE_CACHE_BYPASS
    delete process.env.KOVO_MERGE_BATCH_GATE_CMD
    const pick = { action: 'place', local: false, host: 'w9', leaseId: 'L9' }
    const spawnSyncFake = (_cmd: string, argv: string[]) =>
      argv.includes('pick')
        ? { status: 0, stdout: JSON.stringify(pick) }
        : { status: 0, stdout: '' }
    const calls: string[][] = []
    const lists: string[] = []
    const gate = mb.makeDefaultGate(
      { repo: s.repo, base: 'main', remoteGate: 'auto', stateDir: s.stateDir, dryRun: false },
      {
        spawnSync: spawnSyncFake,
        renewLease: () => {},
        runLogged: async (_c: string, a: string[]) => {
          calls.push(a)
          lists.push(readFileSync(a[a.indexOf('--shard-files-from') + 1]!, 'utf8'))
          return 0
        },
      },
    )
    const r = await gate({
      baseSha: s.base,
      tipSha: merged,
      label: 'lbl',
      priorityLane: 'landing',
      shardRequest: DEFAULT_SHARD_REQUEST,
      hint: 'any',
    })
    assert.equal(r.ok, true)
    const args = calls[0]!
    // The base gate command + the residual as a staged list file (removed once the gate settles).
    assert.equal(args[args.indexOf('--gate-cmd') + 1], GATE)
    assert.deepEqual(lists, ['tests/b.test.ts\n'])
    assert.equal(existsSync(args[args.indexOf('--shard-files-from') + 1]!), false)
    const notes = spawnSync('git', ['notes', '--ref=refs/notes/gate-cache', 'list'], {
      cwd: s.repo,
      encoding: 'utf8',
    })
    const tree = spawnSync('git', ['rev-parse', `${merged}^{tree}`], {
      cwd: s.repo,
      encoding: 'utf8',
    }).stdout.trim()
    assert.deepEqual(
      (notes.stdout ?? '')
        .trim()
        .split('\n')
        .map(l => l.split(' ')[1]),
      [tree],
      'an attested residual gate PASS is cached against the merged tree (GatePassKind attested_residual)',
    )
  })
})
