/**
 * kovo-dispatch DAG file leases (parse-time concurrent-overlap rejection + post-run lease audit) and the
 * automated greening fan-out (worker-gate FAILED_PHASES + Opus P0 JSON -> disjoint leased micro-repair
 * jobs + serialized ratchet node). Hermetic: temp dirs / temp git repo, no workers, no network.
 */
import { describe, it, after } from 'node:test'
import assert from 'node:assert/strict'
import { execFileSync, spawnSync } from 'node:child_process'
import { existsSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath, pathToFileURL } from 'node:url'

type Rec = Record<string, any>
const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const load = async (rel: string) => (await import(pathToFileURL(join(REPO_ROOT, rel)).href)) as Rec
const cli = await load('scripts/kovo-dispatch.mjs')
const dag = await load('scripts/lib/kovo-dispatch-dag.mjs')
const green = await load('scripts/lib/kovo-dispatch-greening.mjs')
const greenCli = await load('scripts/kovo-dispatch-greening.mjs')

const roots: string[] = []
after(() => {
  for (const d of roots) rmSync(d, { recursive: true, force: true })
})
const tmp = () => {
  const d = mkdtempSync(join(tmpdir(), 'kovo-greening-test-'))
  roots.push(d)
  return d
}
const parse = (list: Rec[]) =>
  dag.parseDagManifest(list, { baseDir: tmp(), normalizeJob: cli.normalizeJob })
const job = (id: string, extra: Rec = {}) => ({ stream: id, promptFile: `${id}.md`, ...extra })
const sink = () => {
  const o = { text: '' }
  return { o, w: { write: (c: string) => ((o.text += c), true) } }
}

const GATE_LOG = [
  '== phase summary',
  '  FAIL      10.0s  typecheck',
  'worker-gate: FAILED_PHASES=typecheck; static: oxfmt changed-files format gate; ' +
    'unwired-export ratchet; fast behavioral suites / quarantine / orphan check',
  '-- FAIL typecheck (last 12 log lines)',
  '   | src/server/verify/alpha.ts(12,3): error TS2322: type mismatch',
  '   | tests/alpha-verify.test.ts(4,1): error TS2304: missing name',
  '-- FAIL static: oxfmt changed-files format gate (last 12 log lines)',
  '   | scripts/lib/fmt-me.mjs: not formatted',
  '-- FAIL unwired-export ratchet (last 12 log lines)',
  '   | FAIL [new-unwired]: src/server/discovery/beta.ts#betaHelper',
  '-- FAIL fast behavioral suites / quarantine / orphan check (last 12 log lines)',
  '   | not ok 7 - suite crashed before reporting a file',
  'worker-gate: FAIL (42s)',
].join('\n')

const OPUS_JSON = {
  opusFindings: [
    {
      branch: 'agents/x',
      sha: 'abc',
      findings: [
        {
          severity: 'P0',
          ruleId: 'R5',
          file: 'src/server/verify/gamma.ts',
          line: 9,
          proof: 'swallowed error',
        },
        {
          severity: 'P0',
          ruleId: 'R1',
          file: 'src/server/discovery/beta.ts',
          proof: 'hollow export',
        },
        { severity: 'P0', ruleId: 'R3', file: '', proof: 'unregistered cap somewhere' },
        { severity: 'P1', ruleId: 'R2', file: 'src/server/other.ts', proof: 'not a P0' },
      ],
    },
  ],
}

describe('DAG lease guard', () => {
  it('lease glob overlap algebra', () => {
    const o = green.leaseGlobsOverlap
    assert.equal(o('src/server/*', 'src/server/x.ts'), true)
    assert.equal(o('src/**', 'src/a/b/c.ts'), true)
    assert.equal(o('src/*/x.ts', 'src/a/*'), true)
    assert.equal(o('**/*.test.ts', 'tests/*'), true)
    assert.equal(o('scripts/', 'scripts/lib/x.mjs'), true, 'trailing slash = whole subtree')
    assert.equal(o('tests/{a,b}.ts', 'tests/b.ts'), true)
    assert.equal(o('src/a/*', 'src/b/*'), false)
    assert.equal(o('src/a/*', 'src/a/b/*'), false, 'single-level * never crosses /')
    assert.equal(o('tests/{a,b}.ts', 'tests/c.ts'), false)
    assert.equal(o('a?b', 'ab'), false)
    assert.equal(green.fileInLease('src/a/x.ts', ['src/a/*']), true)
    assert.equal(green.fileInLease('src/a/b/x.ts', ['src/a/*']), false)
  })

  it('concurrent sibling jobs with overlapping leases launch together (soft hint); exclusive serializes', () => {
    const list = [
      job('root'),
      job('a', { lease: ['src/server/verify/*'], dependsOn: ['root'] }),
      job('b', { lease: ['src/server/**'], dependsOn: ['root'] }),
    ]
    assert.equal(parse(list)[2].leaseWait, undefined)
    const noDeps = [
      job('a', { lease: ['scripts/x.mts'], exclusive: true }),
      job('b', { lease: ['scripts/*'] }),
    ]
    assert.deepEqual(parse(noDeps)[1].leaseWait, ['a'])
  })

  it('allows overlapping leases on serialized (dependsOn, incl. transitive) jobs and disjoint siblings', () => {
    const nodes = parse([
      job('a', { lease: ['src/server/**'] }),
      job('mid', { dependsOn: ['a'] }),
      job('b', { lease: ['src/server/verify/*'], dependsOn: ['mid'] }),
      job('c', { lease: ['tests/*'] }),
    ])
    assert.deepEqual(
      nodes.map((n: Rec) => [n.id, n.lease ?? null]),
      [
        ['a', ['src/server/**']],
        ['mid', null],
        ['b', ['src/server/verify/*']],
        ['c', ['tests/*']],
      ],
    )
  })

  it('rejects malformed leases and leases on cmd nodes', () => {
    for (const lease of [
      [],
      [''],
      ['../x'],
      ['/abs/x'],
      ['src/[ab].ts'],
      ['!src/x'],
      'src/*',
      ['a/{b'],
    ]) {
      assert.throws(() => parse([job('a', { lease })]), /lease/, JSON.stringify(lease))
    }
    assert.throws(
      () => parse([{ id: 'c', cmd: 'true', lease: ['x'] }]),
      /a cmd job takes only id, dependsOn, cmd, title and why/,
    )
  })

  it('post-run audit flags out-of-lease modified files', () => {
    const node = { id: 'a', lease: ['src/server/verify/*', 'tests/alpha-*.test.ts'] }
    const r = dag.auditLeaseFiles(node, [
      'src/server/verify/alpha.ts',
      'tests/alpha-verify.test.ts',
      'src/server/core/budgets/x.ts',
      'src/server/verify/deep/y.ts',
    ])
    assert.deepEqual(r, {
      ok: false,
      outOfLease: ['src/server/core/budgets/x.ts', 'src/server/verify/deep/y.ts'],
    })
    assert.deepEqual(dag.auditLeaseFiles({ id: 'x' }, ['anything']), { ok: true, outOfLease: [] })
  })

  it('branchTouchedFiles reads non-merge commits since the plan base from git', () => {
    const repo = tmp()
    const git = (...a: string[]) =>
      execFileSync('git', ['-C', repo, '-c', 'user.name=t', '-c', 'user.email=t@t', ...a], {
        encoding: 'utf8',
      }).trim()
    git('init', '-q', '-b', 'main')
    writeFileSync(join(repo, 'README.md'), 'x\n')
    git('add', '-A')
    git('commit', '-q', '-m', 'init')
    const base = git('rev-parse', 'HEAD')
    git('checkout', '-q', '-b', 'agents/s')
    writeFileSync(join(repo, 'in.ts'), '1\n')
    writeFileSync(join(repo, 'out.ts'), '1\n')
    git('add', '-A')
    git('commit', '-q', '-m', 'work')
    const files = dag.branchTouchedFiles({ repoRoot: repo, baseSha: base, branch: 'agents/s' })
    assert.deepEqual([...files].sort(), ['in.ts', 'out.ts'])
    const node = { id: 's', lease: ['in.ts'], job: { mode: 'implement' } }
    const plan = { repoRoot: repo, baseSha: base, jobs: [{ branch: 'agents/s' }] }
    assert.deepEqual(dag.auditNodeLease(node, plan).outOfLease, ['out.ts'])
    const missing = { ...plan, jobs: [{ branch: 'agents/nope' }] }
    assert.equal(dag.auditNodeLease(node, missing).ok, false, 'unreadable history fails closed')
  })

  it('runDagDispatch fails a green node that committed outside its lease and skips its dependents', async () => {
    const nodes = parse([
      job('a', { lease: ['src/server/verify/*'] }),
      job('b', { lease: ['tests/*'], dependsOn: ['a'] }),
      job('c', { lease: ['docs/*'] }),
    ])
    const touched: Rec = {
      'agents/a': ['src/server/verify/x.ts', 'src/server/kernel/k.ts'],
      'agents/c': ['docs/ok.md'],
    }
    const ran: string[] = []
    const err = sink()
    const code = await dag.runDagDispatch(
      { dag: nodes, jobs: nodes.map((n: Rec) => n.job), autoMerge: true },
      {
        planFor: (o: Rec) => ({
          repoRoot: '/r',
          baseSha: 'b',
          jobs: [{ branch: `agents/${o.jobs[0].stream}` }],
        }),
        executePlan: async (_p: unknown, o: Rec) => {
          ran.push(o.jobs[0].stream)
          return { exitCode: 0, rows: [{ stream: o.jobs[0].stream, exit: 0, detail: null }] }
        },
        leaseTouchedFiles: ({ branch }: Rec) => touched[branch] ?? [],
        poolOk: () => true,
        env: {},
        stdout: sink().w,
        stderr: err.w,
        signalTarget: {},
      },
    )
    assert.notEqual(code, 0)
    assert.deepEqual(ran.sort(), ['a', 'c'], 'b is skipped behind the lease violation')
    assert.match(
      err.o.text,
      /DAG_LEASE_VIOLATION id=a lease-violation \(1 file\(s\) outside lease\): src\/server\/kernel\/k\.ts/,
    )
    assert.match(err.o.text, /DAG_SKIP id=b reason=upstream-failed upstream=a/)
    assert.doesNotMatch(err.o.text, /DAG_LEASE_VIOLATION id=c/)
  })
})

describe('greening fan-out', () => {
  const failures = green.parseGateFailures(GATE_LOG)
  const findings = green.parseOpusP0(OPUS_JSON)

  it('parses FAILED_PHASES tails and Opus P0 JSON', () => {
    assert.deepEqual(
      failures.map((f: Rec) => [f.label, f.ratchet, f.pure, f.tail.length]),
      [
        ['typecheck', null, false, 2],
        ['static: oxfmt changed-files format gate', 'oxfmt', true, 1],
        ['unwired-export ratchet', 'unwired-baseline', false, 1],
        ['fast behavioral suites / quarantine / orphan check', null, false, 1],
      ],
    )
    assert.deepEqual(
      findings.map((f: Rec) => f.ruleId),
      ['R5', 'R1', 'R3'],
      'P0 only',
    )
    assert.deepEqual(green.parseOpusP0([{ severity: 'P0', ruleId: 'R7', file: 'a.ts' }]).length, 1)
    assert.deepEqual(green.parseGateFailures('worker-gate: PASS (3s)'), [])
  })

  it('clusters mixed failures + P0s into disjoint leased micro-jobs and a serialized final ratchet node', () => {
    const {
      dag: list,
      prompts,
      summary,
    } = green.buildGreeningDag({ failures, findings, prefix: 'gt' })
    const nodes = parse(structuredClone(list)) // real --dag parser: refs, cycles, concurrent lease overlap
    const byId = new Map(nodes.map((n: Rec) => [n.id, n]))
    assert.equal(nodes[0].id, 'main-sync')
    assert.match(nodes[0].cmd, /merge-base --is-ancestor 'main\^\{commit\}' HEAD/)
    const leased = nodes.filter((n: Rec) => n.lease)
    assert.deepEqual(
      leased.map((n: Rec) => n.lease),
      [['src/server/discovery/*'], ['src/server/verify/*'], ['tests/*']],
    )
    for (const n of leased)
      assert.deepEqual(n.dependsOn, ['main-sync'], `${n.id} starts right after sync`)
    for (const a of leased)
      for (const b of leased)
        if (a !== b) assert.equal(green.leaseGlobsOverlap(a.lease[0], b.lease[0]), false)
    const triage = nodes.find((n: Rec) => n.id.endsWith('-triage'))
    assert.ok(triage && !triage.lease, 'file-less failures go to one lease-less triage job')
    assert.deepEqual([...triage.dependsOn].sort(), leased.map((n: Rec) => n.id).sort())
    const ratchet = byId.get('ratchet') as Rec
    assert.equal(ratchet.kind, 'cmd')
    assert.deepEqual(
      [...ratchet.dependsOn].sort(),
      [...leased, triage].map((n: Rec) => n.id).sort(),
    )
    assert.match(ratchet.cmd, /check-unwired\.ts --write-baseline/)
    assert.match(ratchet.cmd, /check-oxfmt-changed\.mjs --write --base 'main'/)
    assert.match(ratchet.cmd, /merge-stream\.sh 'agents\/gt-ratchet'/)
    assert.equal(nodes.at(-1).id, 'ratchet')
    assert.deepEqual(summary, { clusters: 3, jobs: 4, ratchets: ['oxfmt', 'unwired-baseline'] })
    const verify = prompts.find((p: Rec) => p.name.includes('src-server-verify'))
    assert.match(verify.text, /`src\/server\/verify\/\*`/)
    assert.match(verify.text, /\[R5\] src\/server\/verify\/gamma\.ts:9/)
    assert.match(verify.text, /alpha\.ts\(12,3\)/)
    assert.doesNotMatch(
      verify.text,
      /alpha-verify\.test\.ts/,
      'tests/ evidence goes to the tests job',
    )
    assert.ok(
      !prompts.some((p: Rec) => p.text.includes('fmt-me.mjs')),
      'pure ratchet phases get no job',
    )
  })

  it('links dirs named on one line into one cluster and chains oversized clusters as serialized slices', () => {
    const tail = Array.from({ length: 8 }, (_, i) => `src/server/big/f${i}.ts(1,1): error`)
    tail.push('tests/link.test.ts imports src/server/big/f0.ts')
    const { dag: list } = green.buildGreeningDag({
      failures: [{ label: 'typecheck', tail, ratchet: null, pure: false }],
      prefix: 'gs',
      baseRef: 'agents/c31-cutover',
      baseSha: 'abc1234',
    })
    const nodes = parse(structuredClone(list))
    const jobs = nodes.filter((n: Rec) => n.kind === 'job')
    assert.equal(jobs.length, 2, '9 files / 6 per slice -> 2 slices')
    assert.deepEqual(jobs[0].lease, ['src/server/big/*', 'tests/*'])
    assert.deepEqual(
      jobs[1].lease,
      jobs[0].lease,
      'same lease is legal because the slices are serialized',
    )
    assert.deepEqual(jobs[1].dependsOn, [jobs[0].id])
    assert.match(nodes[0].cmd, /= 'abc1234'/)
    assert.match(
      (nodes.at(-1) as Rec).cmd,
      /git push -q \. 'agents\/gs-ratchet:refs\/heads\/agents\/c31-cutover'/,
    )
  })

  it('fails closed on nothing to green and invalid refs', () => {
    assert.throws(() => green.buildGreeningDag({ failures: [], prefix: 'x' }), /nothing to green/)
    assert.throws(
      () => green.buildGreeningDag({ failures, prefix: 'x', baseRef: 'a..b' }),
      /invalid base ref/,
    )
    assert.throws(
      () => green.buildGreeningDag({ failures, prefix: 'bad prefix' }),
      /invalid prefix/,
    )
  })

  it('CLI writes a ready-to-run --dag manifest + prompts and validates usage', () => {
    const dir = tmp()
    writeFileSync(join(dir, 'gate.log'), GATE_LOG)
    writeFileSync(join(dir, 'opus.json'), JSON.stringify(OPUS_JSON))
    const out = sink()
    const argv = [
      '--gate-log',
      'gate.log',
      '--opus-json',
      'opus.json',
      '--out',
      'round/dag.json',
      '--prefix',
      'gc',
    ]
    assert.equal(greenCli.main(argv, { cwd: dir, stdout: out.w, stderr: sink().w }), 0)
    assert.match(out.o.text, /clusters=3 jobs=4 ratchets=oxfmt,unwired-baseline/)
    const written = JSON.parse(readFileSync(join(dir, 'round', 'dag.json'), 'utf8'))
    for (const n of written.filter((x: Rec) => x.promptFile))
      assert.ok(existsSync(join(dir, 'round', n.promptFile)), n.promptFile)
    const opts = cli.parseDispatchArgs(['--dag', join(dir, 'round', 'dag.json'), '--auto-merge'], {
      cwd: dir,
      env: {},
    })
    assert.equal(
      opts.dag.length,
      written.length,
      'kovo-dispatch --dag accepts the generated manifest',
    )
    const err = sink()
    assert.equal(
      greenCli.main(['--out', 'x.json'], { cwd: dir, stdout: sink().w, stderr: err.w }),
      2,
    )
    assert.match(err.o.text, /--gate-log and --out are required/)
    writeFileSync(join(dir, 'green.log'), 'worker-gate: PASS (3s)\n')
    const none = ['--gate-log', 'green.log', '--out', 'n/dag.json']
    assert.equal(greenCli.main(none, { cwd: dir, stdout: sink().w, stderr: sink().w }), 1)
  })
})

describe('greening CLI (real process)', () => {
  it('pins every repair job to opus and rejects the retired --model flag', () => {
    const dir = tmp()
    const gateLog = join(dir, 'gate.log')
    writeFileSync(gateLog, GATE_LOG)
    const script = join(REPO_ROOT, 'scripts', 'kovo-dispatch-greening.mjs')
    const out = join(dir, 'dag', 'dag.json')
    const run = (extra: string[]) =>
      spawnSync(process.execPath, [script, '--gate-log', gateLog, '--out', out, ...extra], {
        cwd: dir,
        encoding: 'utf8',
        timeout: 5_000,
      })
    const retired = run(['--model', 'fable'])
    assert.equal(retired.status, 2, retired.stderr)
    assert.match(retired.stderr, /unknown argument "--model"/)
    const ok = run([])
    assert.equal(ok.status, 0, ok.stderr)
    const jobs = (JSON.parse(readFileSync(out, 'utf8')) as Rec[]).filter(n => n.stream)
    assert.ok(jobs.length > 0)
    for (const j of jobs) assert.equal(j.model, 'opus')
  })
})

describe('greening ratchet: gen-kernel-manifest leaves a local-disabled host', () => {
  const MANIFEST = 'scripts/kernel-manifest.json'
  const gitIn = (cwd: string, args: string[], env: Rec = {}) =>
    execFileSync('git', ['-c', 'user.name=t', '-c', 'user.email=t@t', ...args], {
      cwd,
      encoding: 'utf8',
      env: { ...process.env, ...env },
      input: env.INPUT,
    }).trim()
  const repo = () => {
    const dir = tmp()
    gitIn(dir, ['init', '-q', '-b', 'main'])
    execFileSync('mkdir', ['-p', join(dir, 'scripts')])
    writeFileSync(join(dir, MANIFEST), '{"local":true}\n')
    writeFileSync(
      join(dir, 'scripts', 'gen-kernel-manifest.ts'),
      "import { writeFileSync } from 'node:fs'\n" +
        'writeFileSync(\'scripts/kernel-manifest.json\', \'{"generated":"local"}\\n\')\n',
    )
    gitIn(dir, ['add', '-A'])
    gitIn(dir, ['commit', '-q', '-m', 'init'])
    return dir
  }
  /** A remote result commit carrying `content` at the manifest path (what remote-exec would pull back). */
  const resultCommit = (dir: string, content: string) => {
    const blob = gitIn(dir, ['hash-object', '-w', '--stdin'], { INPUT: content })
    const idx = { GIT_INDEX_FILE: join(tmp(), 'index') }
    gitIn(dir, ['read-tree', 'HEAD'], idx)
    gitIn(dir, ['update-index', '--add', '--cacheinfo', `100644,${blob},${MANIFEST}`], idx)
    const tree = gitIn(dir, ['write-tree'], idx)
    return gitIn(dir, ['commit-tree', tree, '-p', 'HEAD', '-m', 'remote'])
  }
  const envFor = (pool: unknown[]) => ({
    ...process.env,
    KOVO_POOL_OFF: '',
    CI: '',
    KOVO_COMPUTE_POOL: JSON.stringify(pool),
    KOVO_STATE_DIR: tmp(),
  })
  const deps = (dir: string, env: Rec, scheduler: (args: readonly string[]) => Rec) => {
    const calls = { local: 0, scheduler: [] as string[] }
    const lines: string[] = []
    return {
      calls,
      lines,
      deps: {
        cwd: dir,
        env,
        stdout: sink().w,
        stderr: sink().w,
        say: (l: string) => void lines.push(l),
        runLocal: () => {
          calls.local++
          return { status: 0, stdout: '', stderr: '' }
        },
        scheduler: (args: readonly string[]) => {
          calls.scheduler.push(String(args[0]))
          return { status: 0, stdout: '', stderr: '', ...scheduler(args) }
        },
      },
    }
  }

  it('ratchetCmd runs the kernel-manifest step through the offload CLI, never gen-kernel-manifest directly', () => {
    const cmd = green.ratchetCmd({
      stream: 'g-ratchet',
      baseRef: 'main',
      ratchets: ['kernel-manifest'],
    })
    assert.match(
      cmd,
      /node scripts\/lib\/kovo-dispatch-greening\.mjs offload-ratchet 'kernel-manifest'/,
    )
    assert.doesNotMatch(cmd, /node scripts\/gen-kernel-manifest\.ts/)
  })

  it('local disabled: offloads via runOffloadedPostJobCommand and copies the manifest back (no local spawn)', async () => {
    const dir = repo()
    const sha = resultCommit(dir, '{"generated":"remote"}\n')
    const t = deps(dir, envFor([{ name: 'local', disabled: true }, 'kw-1']), args =>
      args[0] === 'pick'
        ? { stdout: JSON.stringify({ action: 'place', node: 'kw-1', host: 'kw-1' }) }
        : { stdout: JSON.stringify({ resultSha: sha }) },
    )
    assert.equal(await green.runOffloadedRatchet('kernel-manifest', t.deps), 0)
    assert.equal(t.calls.local, 0, 'gen-kernel-manifest never spawned locally')
    assert.deepEqual(t.calls.scheduler, ['pick', 'remote-exec'])
    assert.equal(readFileSync(join(dir, MANIFEST), 'utf8'), '{"generated":"remote"}\n')
    assert.ok(
      t.lines.some(l =>
        /POST_JOB_OFFLOAD host=kw-1 .*gen-kernel-manifest\.ts --write.* reason=local_disabled/.test(
          l,
        ),
      ),
    )
  })

  it('local disabled + no placeable remote: fails closed (exit 1), still no local spawn', async () => {
    const dir = repo()
    const t = deps(dir, envFor(['kw-1']), () => ({
      stdout: JSON.stringify({ action: 'wait', reason: 'no headroom' }),
    }))
    assert.equal(await green.runOffloadedRatchet('kernel-manifest', t.deps), 1)
    assert.equal(t.calls.local, 0)
    assert.ok(t.lines.some(l => /local_disabled_unplaced \(pick: no headroom\)/.test(l)))
    assert.equal(readFileSync(join(dir, MANIFEST), 'utf8'), '{"local":true}\n')
  })

  it('local enabled: runs locally under the post-job lock, never asks the scheduler', async () => {
    const dir = repo()
    const t = deps(dir, envFor(['local', 'kw-1']), () => assert.fail('scheduler must not run'))
    assert.equal(await green.runOffloadedRatchet('kernel-manifest', t.deps), 0)
    assert.equal(t.calls.local, 1)
    assert.deepEqual(t.calls.scheduler, [])
  })

  it('real process: offload-ratchet CLI runs the generator (pool off) and rejects unknown steps', () => {
    const dir = repo()
    const script = join(REPO_ROOT, 'scripts', 'lib', 'kovo-dispatch-greening.mjs')
    const env = { ...envFor(['local']), KOVO_POOL_OFF: '1' }
    const run = (args: string[]) =>
      spawnSync(process.execPath, [script, ...args], {
        cwd: dir,
        env,
        encoding: 'utf8',
        timeout: 5_000,
      })
    const ok = run(['offload-ratchet', 'kernel-manifest'])
    assert.equal(ok.status, 0, ok.stderr)
    assert.match(ok.stderr, /POST_JOB_OFFLOAD host=local .* reason=pool_off/)
    assert.equal(readFileSync(join(dir, MANIFEST), 'utf8'), '{"generated":"local"}\n')
    const bad = run(['offload-ratchet', 'bogus'])
    assert.notEqual(bad.status, 0)
    assert.match(bad.stderr, /unknown offloaded ratchet "bogus"/)
    assert.equal(run([]).status, 2)
  })
})
