/**
 * A merge host whose `local` node is disabled and whose checkout has no node_modules formats finished branches on a pool
 * node. Real processes: the real pool-scheduler over `ssh` / `scp` shims that run the "remote" side on this host, in a
 * clone that does have the packages. Every test drives the production entry points from the package-less checkout.
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import {
  chmodSync,
  copyFileSync,
  cpSync,
  existsSync,
  mkdirSync,
  mkdtempSync,
  realpathSync,
  rmSync,
  symlinkSync,
  writeFileSync,
} from 'node:fs'
import { tmpdir } from 'node:os'
import { join, resolve } from 'node:path'
import { after, describe, test, type TestContext } from 'node:test'
import { pathToFileURL } from 'node:url'
import { runAutoRepair } from '../scripts/lib/kovo-dispatch-auto-repair.mts'
import { defaultGit } from '../scripts/lib/kovo-dispatch-kernel-overlap.mts'
import { poolOpPorts } from '../scripts/lib/pool-op.mts'
import { preGateOxfmtOnPool } from '../scripts/lib/pool-oxfmt.mts'
import { FORMATTER_NO_VERDICT } from '../scripts/lib/pre-gate-oxfmt-sha.mts'
import { fakeTool } from './helpers/fake-tool.ts'
import { answering } from './helpers/pool-op-reply.ts'
import { IDLE_PROBE, probeFixture } from './helpers/pool-probe-fixture.ts'
import { spawnAsync } from './helpers/spawn-async.ts'

const ROOT = resolve(import.meta.dirname, '..')
const NODE = 'kovo-test-node-a'
const BRANCH = 'agents/feat'
const KERNEL_FILE = 'src/kernel.ts'
const lib = (rel: string) => JSON.stringify(pathToFileURL(join(ROOT, 'scripts/lib', rel)).href)

const git = (cwd: string, ...args: string[]) => {
  const r = spawnSync('git', ['-c', 'user.name=t', '-c', 'user.email=t@t', ...args], {
    cwd,
    encoding: 'utf8',
  })
  assert.equal(r.status, 0, `git ${args.join(' ')}: ${r.stderr}`)
  return r.stdout.trim()
}
const newDir = () => realpathSync(mkdtempSync(join(tmpdir(), 'merge-host-format-')))

/** The host's checkout, the node's clone of it and the `ssh` / `scp` shims: made once, copied by every case. */
const prepared = newDir()
after(() => rmSync(prepared, { recursive: true, force: true }))
{
  const [host, node, bin] = ['host', 'node-repo', 'bin'].map(d => join(prepared, d)) as [
    string,
    string,
    string,
  ]
  const put = (rel: string, text: string) => writeFileSync(join(host, rel), text)
  mkdirSync(join(host, 'src'), { recursive: true })
  git(host, 'init', '-q', '-b', 'main')
  // The pool serves only clones of this repository (post-job-placement.mts `poolServesRepo`).
  const objects = git(ROOT, 'rev-parse', '--path-format=absolute', '--git-path', 'objects')
  writeFileSync(join(host, '.git/objects/info/alternates'), `${objects}\n`)
  for (const f of ['.oxfmtrc.json', 'package.json']) copyFileSync(join(ROOT, f), join(host, f))
  symlinkSync(join(ROOT, 'scripts'), join(host, 'scripts')) // main's own tools
  put('.gitignore', '/node_modules\n')
  put(KERNEL_FILE, 'export const pick = (a: number, b: number) => (a > b ? a:b)\n')
  git(host, 'add', '-A')
  git(host, 'commit', '-qm', 'base')
  git(prepared, 'clone', '-q', host, node)
  symlinkSync(join(ROOT, 'node_modules'), join(node, 'node_modules'))
  git(host, 'checkout', '-qb', BRANCH)
  put('src/b.ts', 'export const b   =  "two"\n')
  put('NOTES.md', '# Notes\n* one\n* two\n')
  git(host, 'add', '-A')
  git(host, 'commit', '-qm', 'feat')
  git(host, 'checkout', '-q', 'main')
  // A handful of commits: no process per commit that finds nothing to do.
  for (const repo of [host, node]) git(repo, 'config', 'maintenance.auto', 'false')

  mkdirSync(bin)
  const toHost = 'while [ "$1" != -- ]; do shift; done\n'
  fakeTool(join(bin, 'ssh'), `${toHost}shift 2\nexec sh -c "$*"\n`)
  fakeTool(join(bin, 'scp'), `${toHost}shift\nexec cp "\${1#*:}" "\${2#*:}"\n`)
  fakeTool(join(bin, 'dead'), 'exit 255\n')
}

function mergeHost(t: TestContext) {
  const dir = newDir()
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  cpSync(prepared, dir, { recursive: true, preserveTimestamps: true, verbatimSymlinks: true })
  const [host, node, bin] = [join(dir, 'host'), join(dir, 'node-repo'), join(dir, 'bin')]
  git(node, 'remote', 'set-url', 'origin', host)
  // The copied files are new inodes.
  for (const repo of [host, node]) git(repo, 'update-index', '-q', '--refresh')
  const put = (rel: string, text: string) => writeFileSync(join(host, rel), text)
  const env: NodeJS.ProcessEnv = {
    ...process.env,
    HOME: dir,
    KOVO_STATE_DIR: join(dir, 'state'),
    KOVO_TMPDIR: join(dir, 'tmp'),
    KOVO_POOL_LEASES_PATH: join(dir, 'leases.json'),
    KOVO_STRICT_CACHE_FILE: join(dir, 'no-strict-seed'),
    KOVO_TSC_CACHE_FILE: join(dir, 'no-tsc-seed'),
    KOVO_POOL_DAEMON_PORT: '0',
    KOVO_COMPUTE_POOL: JSON.stringify({
      nodes: [
        { name: 'local', disabled: true },
        { name: NODE, repoDir: node },
      ],
    }),
    KOVO_POOL_PROBE_FIXTURE: probeFixture({ local: null, [NODE]: IDLE_PROBE }),
    KOVO_SSH_BIN: join(bin, 'ssh'),
    KOVO_SCP_BIN: join(bin, 'scp'),
  }
  // This suite itself may run on a pool node.
  for (const k of ['NODE_TEST_CONTEXT', 'KOVO_POOL_REMOTE', 'KOVO_POOL_OFF', 'KOVO_REPO_DIR'])
    delete env[k]

  let runs = 0
  /** Runs `body` on the merge host; its `out` (JSON) and how many commands went to the pool. */
  const run = async <T>(body: string, over: NodeJS.ProcessEnv = {}) => {
    const driver = join(dir, `driver-${runs++}.mts`)
    writeFileSync(
      driver,
      [
        `const repoRoot = ${JSON.stringify(host)}, branch = ${JSON.stringify(BRANCH)}, env = process.env`,
        `const say = line => void process.stderr.write(line + '\\n')`,
        'let out = null;',
        body,
        `process.stdout.write('\\n' + JSON.stringify(out) + '\\n')`,
      ].join('\n'),
    )
    const io = { cwd: host, env: { ...env, ...over }, signal: t.signal }
    const r = await spawnAsync(t, process.execPath, [driver], io)
    assert.equal(r.status, 0, `${r.stdout}\n${r.stderr}`)
    assert.equal(existsSync(join(host, 'node_modules')), false, 'the host has no packages')
    return {
      out: JSON.parse(r.stdout.trim().split('\n').at(-1)!) as T,
      trips: r.stderr.split('\n').filter(l => l.startsWith(`POST_JOB_OFFLOAD host=${NODE}`)).length,
      log: r.stderr,
    }
  }
  const dead = { KOVO_SSH_BIN: join(bin, 'dead') }
  const tip = () => git(host, 'rev-parse', BRANCH)
  const show = (rel: string) => git(host, 'show', `${BRANCH}:${rel}`)
  return { dir, host, node, env, put, run, dead, tip, show }
}
type Host = ReturnType<typeof mergeHost>
type PreGate = { fixed: boolean; reason: string | null; files: string[] }
type Autofix = { kind: string; reason?: string }

const PRE_GATE = [
  `const { defaultGit: git } = await import(${lib('kovo-dispatch-results.mjs')})`,
  `const { preGateOxfmtWithScratch } = await import(${lib('kovo-dispatch-job-done.mts')})`,
  `const job = { stream: 'feat', mode: 'implement', branch, localWorktree: null }`,
  'out = preGateOxfmtWithScratch(job, { env, say, git, repoRoot })',
].join('\n')
const AUTOFIX = [
  `const { defaultGit: git } = await import(${lib('kovo-dispatch-results.mjs')})`,
  `const { runEnqueueAutofix } = await import(${lib('enqueue-autofix.mts')})`,
  'out = runEnqueueAutofix({ repoRoot, branch, sha: null, formatted: null, git, env, say })',
].join('\n')

describe('merge host without packages', { concurrency: true }, () => {
  test('the pre-gate pass formats code and Markdown on one pool node and moves the branch', async t => {
    const h = mergeHost(t)
    const before = h.tip()
    const { out, trips, log } = await h.run<PreGate>(PRE_GATE)
    assert.equal(out.fixed, true, log)
    assert.deepEqual([...out.files].sort(), ['NOTES.md', 'src/b.ts'])
    assert.equal(trips, 1, log)
    assert.match(log, /PRE_GATE_OXFMT job=feat fixed=1 files=2/)
    assert.equal(git(h.host, 'rev-parse', `${BRANCH}^`), before)
    assert.equal(
      git(h.host, 'log', '-1', '--format=%s', BRANCH),
      'style: auto-oxfmt before merge gate',
    )
    assert.doesNotMatch(h.show('src/b.ts'), / {2}/)
    assert.equal(git(h.host, 'branch', '--list', 'kovo-remote/*'), '', 'no transfer branch stays')

    const again = await h.run<PreGate>(PRE_GATE)
    assert.deepEqual([again.out.fixed, again.out.reason], [false, 'clean'], again.log)
  })

  test('the reformat of a repair carries a clean checkout of the branch along', async t => {
    const h = mergeHost(t)
    const wt = join(h.dir, 'branch-wt')
    git(h.host, 'worktree', 'add', '-q', wt, BRANCH)
    const body = [
      `const { runPreGateOxfmtAll, defaultGit: git } = await import(${lib('kovo-dispatch-results.mjs')})`,
      `const job = { stream: 'feat', mode: 'implement', branch, localWorktree: ${JSON.stringify(wt)} }`,
      `out = runPreGateOxfmtAll(job, { env, say, git, repoRoot, base: 'main' })`,
    ].join('\n')
    const { out, log } = await h.run<PreGate>(body)
    assert.equal(out.fixed, true, log)
    assert.equal(git(wt, 'rev-parse', 'HEAD'), h.tip())
    assert.equal(git(wt, 'status', '--porcelain'), '')
  })

  test('the enqueue autofix commits its own bot fix from a pool node', async t => {
    const h = mergeHost(t)
    // The branch carries no usable tools of its own: only main's copy can format it.
    git(h.host, 'checkout', '-q', BRANCH)
    rmSync(join(h.host, 'scripts'))
    h.put('scripts', 'the branch replaced the tools\n')
    git(h.host, 'commit', '-qam', 'own tools')
    git(h.host, 'checkout', '-q', 'main')
    const { out, trips, log } = await h.run<Autofix>(AUTOFIX)
    assert.equal(out.kind, 'committed', log)
    assert.equal(trips, 1, log)
    assert.match(git(h.host, 'log', '-1', '--format=%an %s', BRANCH), /^kovo-enqueue-autofix /)
    assert.doesNotMatch(h.show('src/b.ts'), / {2}/)
  })

  test('no pool node answers: a typed no-verdict, never clean, and the branch stays', async t => {
    const h = mergeHost(t)
    const before = h.tip()
    const pre = await h.run<PreGate>(PRE_GATE, h.dead)
    assert.deepEqual([pre.out.fixed, pre.out.reason], [false, FORMATTER_NO_VERDICT], pre.log)
    assert.match(pre.log, /PRE_GATE_OXFMT_NO_VERDICT .*unreachable/)
    const fix = await h.run<Autofix>(AUTOFIX, h.dead)
    assert.equal(fix.out.kind, 'no-verdict', fix.log)
    assert.match(fix.log, /ENQUEUE_AUTOFIX branch=agents\/feat result=no-verdict/)
    const unread = await h.run<PreGate>(PRE_GATE, { KOVO_COMPUTE_POOL: '{"nodes":' })
    assert.equal(unread.out.reason, FORMATTER_NO_VERDICT, unread.log)
    assert.equal(h.tip(), before)
  })

  /** One job-done of an auto-merge job whose log carries `marker`; the enqueue autofix runs after the pre-gate. */
  const jobDone = (h: Host, marker: string) => {
    const at = (rel: string) => JSON.stringify(join(h.dir, rel))
    const job = { stream: 'feat', mode: 'implement', branch: BRANCH, localWorktree: null }
    const flags = { autoMerge: true, deferMerge: true, noPreEnqueueCheck: true }
    const jobs = { feat: { ...job, ...flags, baseSha: git(h.host, 'rev-parse', 'main') } }
    writeFileSync(
      join(h.dir, 'ctx.json'),
      JSON.stringify({ repoRoot: h.host, resultsDir: h.dir, jobs }),
    )
    writeFileSync(join(h.dir, 'job.log'), `${marker}\n[kovo-dispatch] DONE exit=0\n`)
    const body = [
      `const { runJobDoneWithResume } = await import(${lib('kovo-dispatch-job-done.mts')})`,
      `Object.assign(env, { JOB_NAME: 'feat', JOB_EXIT: '0', JOB_LOG: ${at('job.log')} })`,
      `const proofGtEnqueueGates = () => ({ kind: 'pass' })`,
      `await runJobDoneWithResume(['--ctx', ${at('ctx.json')}], { env, proofGtEnqueueGates })`,
      `const { readFileSync } = await import('node:fs')`,
      `out = JSON.parse(readFileSync(${at('feat.json')}, 'utf8'))`,
    ].join('\n')
    return h.run<{ exit: number }>(body)
  }

  test('job-done: one trip formats an unformatted head, none a head its worker formatted', async t => {
    const h = mergeHost(t)
    const first = await jobDone(h, 'no marker')
    assert.equal(first.out.exit, 0, first.log)
    assert.equal(first.trips, 1, first.log)
    assert.match(first.log, /ENQUEUE_AUTOFIX branch=agents\/feat result=clean/)

    const bound = await jobDone(h, `[kovo-dispatch] PRE_GATE_OXFMT_SHA=${h.tip()}`)
    assert.equal(bound.trips, 0, bound.log)
    assert.match(bound.log, /reason=worker-exec-formatted/)
    assert.match(bound.log, /ENQUEUE_AUTOFIX branch=agents\/feat result=clean/)
  })

  test('the host takes only edits of regular files the branch changed, and signs them itself', async t => {
    const h = mergeHost(t)
    // The branch also changes a data file, a symlink and a submodule entry whose names look like code.
    const main = git(h.host, 'rev-parse', 'main')
    git(h.host, 'checkout', '-q', BRANCH)
    h.put('src/data.json', '{}\n')
    symlinkSync('b.ts', join(h.host, 'src/link.ts'))
    git(h.host, 'add', '-A')
    git(h.host, 'update-index', '--add', '--cacheinfo', `160000,${main},src/sub.ts`)
    git(h.host, 'commit', '-qm', 'more')
    git(h.host, 'checkout', '-q', 'main')
    const tip = h.tip()
    /** A commit of the node on `parent` (default: the tip) after `edit`, as a node answers it. */
    const commit = (edit: () => void, parent = tip) => {
      git(h.node, 'checkout', '-q', '--detach', parent)
      edit()
      git(h.node, 'add', '-A')
      git(h.node, 'commit', '-qm', 'formatted\n\nReviewed-by: nobody x')
      const sha = git(h.node, 'rev-parse', 'HEAD')
      const pack = spawnSync('git', ['-C', h.node, 'pack-objects', '--revs', '--stdout', '-q'], {
        input: `${sha}\n^${tip}\n`,
      })
      assert.equal(pack.status, 0, String(pack.stderr))
      return { sha, pack: pack.stdout.toString('base64') }
    }
    const ident = ['-c', 'user.name=host', '-c', 'user.email=h@h']
    const signed = (files: readonly string[]) => ({ ident, message: `own ${files.join()}` })
    const write = (rel: string) => () => writeFileSync(join(h.node, rel), 'export const b = 2\n')
    git(h.node, 'fetch', '-q', 'origin', BRANCH)
    const good = commit(write('src/b.ts'))
    const pass = (packed: ReturnType<typeof commit>, meanwhile = () => {}) => {
      const said: string[] = []
      const say = (line: string) => void said.push(line)
      // The node names every file it touched: its word is not what the host goes by.
      const files = ['src/b.ts', KERNEL_FILE, 'src/data.json', 'src/link.ts', 'src/sub.ts']
      const result = { fixed: true, reason: null, files, legacy: 0 }
      const scheduler = answering({ commit: packed, result }, {}, meanwhile)
      const here = () => assert.fail('a parked host formats nothing itself')
      const at = {
        repoRoot: h.host,
        branch: BRANCH,
        base: 'main',
        env: h.env,
        git: defaultGit,
        signed,
      }
      const ports = { ...poolOpPorts(h.env), scheduler, say }
      const r = preGateOxfmtOnPool({ ...at, say, here }, ports)
      return { reason: r.reason, files: r.files, log: said.join('\n') }
    }
    const refused = {
      'another file too': commit(() => (write('src/b.ts')(), write(KERNEL_FILE)())),
      'a file of a kind no pass formats': commit(write('src/data.json')),
      'a retargeted symlink': commit(() => {
        rmSync(join(h.node, 'src/link.ts'))
        symlinkSync('kernel.ts', join(h.node, 'src/link.ts'))
      }),
      'a moved submodule entry': commit(
        () => void git(h.node, 'update-index', '--cacheinfo', `160000,${tip},src/sub.ts`),
      ),
      'a new file': commit(() => (write('src/b.ts')(), write('src/new.ts')())),
      'a deleted file': commit(() => rmSync(join(h.node, 'src/b.ts'))),
      'a mode change': commit(
        () => (write('src/b.ts')(), chmodSync(join(h.node, 'src/b.ts'), 0o755)),
      ),
      'another parent': commit(write('src/b.ts'), 'main'),
      'a second commit': commit(write('src/b.ts'), commit(write('NOTES.md')).sha),
      'no such commit': { ...good, sha: 'f'.repeat(40) },
    }
    for (const [what, packed] of Object.entries(refused)) {
      const { reason, log } = pass(packed)
      assert.equal(reason, FORMATTER_NO_VERDICT, what)
      assert.match(log, /answered off contract/, what)
      assert.equal(h.tip(), tip, what)
    }
    const raced = pass(good, () => git(h.host, 'update-ref', `refs/heads/${BRANCH}`, main))
    assert.deepEqual([raced.reason, h.tip()], ['ref-moved', main], raced.log)
    git(h.host, 'update-ref', `refs/heads/${BRANCH}`, tip)
    const taken = pass(good)
    assert.deepEqual([taken.reason, taken.files], [null, ['src/b.ts']], taken.log)
    const show = (format: string) => git(h.host, 'log', '-1', `--format=${format}`, BRANCH)
    assert.equal(show('%T %P'), git(h.host, 'log', '-1', '--format=%T %P', good.sha))
    assert.equal(show('%an <%ae>|%cn|%B'), 'host <h@h>|host|own src/b.ts')
  })

  test('a dispatcher from before pool-op.mts still gets its branch formatted and its kernel files judged', async t => {
    const h = mergeHost(t)
    const main = git(h.host, 'rev-parse', 'main')
    const env = { ...h.env, KOVO_POOL_REMOTE: '1' }
    const ask = async (at: string, script: string, ...args: string[]) => {
      git(h.node, 'fetch', '-q', 'origin', `${BRANCH}:refs/old/tip`)
      git(h.node, 'checkout', '-q', '--detach', at)
      const argv = [join(ROOT, 'scripts/lib', script), ...args]
      const r = await spawnAsync(t, process.execPath, argv, { cwd: h.node, env, signal: t.signal })
      return { ...r, json: JSON.parse(r.stdout.trim().split('\n').at(-1) ?? '') }
    }
    for (const [pass, files] of [
      ['pre-gate', ['NOTES.md', 'src/b.ts']],
      ['enqueue-autofix', ['src/b.ts']],
    ] as const) {
      const old = ['--stream', BRANCH, '--base', main]
      const { json, stderr } = await ask(h.tip(), 'pool-oxfmt-node.mts', pass, ...old)
      assert.equal(json.pass, pass, stderr)
      assert.deepEqual([...(json.result ?? json.plan).files].sort(), files)
      // Its commit is left on the tip, where that dispatcher pulls it back from.
      assert.equal(json.commit, git(h.node, 'rev-parse', 'HEAD'))
      assert.equal(git(h.node, 'rev-parse', 'HEAD^'), h.tip())
    }
    git(h.host, 'checkout', '-q', BRANCH)
    h.put(KERNEL_FILE, 'export const pick = (a: number, b: number) => (a > b ? a : b)\n')
    git(h.host, 'commit', '-qam', 'format only')
    git(h.host, 'checkout', '-q', 'main')
    const range = ['--base', main, '--exact-base', '--head', h.tip(), '--root', '.', '--json']
    const judged = await ask(h.tip(), 'kernel-format-equivalence.ts', ...range, KERNEL_FILE)
    assert.deepEqual(judged.json.formatEquivalent, [KERNEL_FILE], judged.stderr)
  })

  test('kernel format equivalence is proven on a pool node, and nothing else is exempt', async t => {
    const h = mergeHost(t)
    const edit = (branch: string, text: string) => {
      git(h.host, 'checkout', '-qb', branch, 'main')
      h.put(KERNEL_FILE, text)
      git(h.host, 'commit', '-qam', branch)
      git(h.host, 'checkout', '-q', 'main')
    }
    edit('format-only', 'export const pick = (a: number, b: number) => (a > b ? a : b)\n')
    edit('behaviour', 'export const pick = (a: number, b: number) => (a < b ? a : b)\n')
    const ask = (head: string, over?: NodeJS.ProcessEnv) => {
      const body = [
        // The predicate itself loads no npm package on the merge host.
        `(await import('node:module')).registerHooks({ resolve(spec, ctx, next) {`,
        `  const r = next(spec, ctx)`,
        `  if (r.url.includes('/node_modules/')) throw new Error('npm package loaded: ' + spec)`,
        `  return r } })`,
        `const m = await import(${lib('kernel-format-equivalence.ts')})`,
        `out = m.partitionFormatEquivalentKernelFiles({ rootDir: repoRoot, baseRef: 'main',`,
        `  headRef: ${JSON.stringify(head)}, kernelFiles: [${JSON.stringify(KERNEL_FILE)}] })`,
      ].join('\n')
      return h.run<{ formatEquivalent: string[]; behavioral: string[] }>(body, over)
    }
    const same = await ask('format-only')
    assert.deepEqual(same.out.formatEquivalent, [KERNEL_FILE], same.log)
    assert.equal(same.trips, 1)
    const changed = await ask('behaviour')
    assert.deepEqual(changed.out.behavioral, [KERNEL_FILE], changed.log)
    const unanswered = await ask('format-only', h.dead)
    assert.deepEqual(unanswered.out.behavioral, [KERNEL_FILE], unanswered.log)
    assert.match(unanswered.log, /fail-closed \(formatter\): no pool verdict/)
  })
})

test('a repair whose formatting got no pool answer stops: no worker is dispatched for a host fault', async () => {
  const said: string[] = []
  const never = async () => assert.fail('nothing may be repaired or re-merged')
  const row = {
    stream: 'feat',
    branch: BRANCH,
    exit: 1,
    detail: 'merge-failed',
    merge: {
      exit: 1,
      line: 'GATE_FAILED',
      summary: 'FAIL: oxfmt changed-files format gate',
    },
  }
  const end = await runAutoRepair(row, {
    attempts: 2,
    rebase: () => ({ ok: true, conflict: false, note: 'rebased' }),
    remerge: never,
    redispatch: never,
    reformat: async () => ({ fixed: false, reason: FORMATTER_NO_VERDICT }),
    kernelScope: undefined,
    branchFiles: () => assert.fail('a format bounce needs no file list'),
    deriveLease: () => assert.fail('a format bounce needs no lease'),
    leaseHolders: () => assert.fail('a format bounce is never salvaged'),
    mainRedLocked: () => false,
    say: l => said.push(l),
  })
  assert.equal(end.detail, 'merge-failed')
  assert.match(said.join('\n'), /AUTO_REPAIR_STOP job=feat reason=formatter-no-verdict/)
})
