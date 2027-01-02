/**
 * The sandbox of the merge train's offloaded checks: a repository, its clone on a pool node, and `ssh` / `scp` that run the
 * "remote" side on this host (tests/merge-train-row-tool-remote-base-ref.test.ts, tests/merge-train-docker-suite-*.test.ts).
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { cpSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join, resolve } from 'node:path'
import { after, type TestContext } from 'node:test'
import { pathToFileURL } from 'node:url'
import type { LandingCheckResult } from '../../scripts/lib/merge-batch-landing.mts'
import type { PreEnqueueResult } from '../../scripts/lib/pre-enqueue-check.mts'
import { thenDockerSuites } from '../../scripts/lib/pre-enqueue-docker-suites.mts'
import { fakeTool } from './fake-tool.ts'
import { IDLE_PROBE, probeFixture } from './pool-probe-fixture.ts'
import { spawnAsync } from './spawn-async.ts'

export const ROOT = resolve(import.meta.dirname, '../..')
export const NODE = 'kovo-test-a'
export const OTHER_NODE = 'kovo-test-b'
export const lib = (rel: string) => pathToFileURL(join(ROOT, 'scripts/lib', rel)).href

export const git = (cwd: string, ...args: string[]) => {
  const r = spawnSync('git', ['-c', 'user.name=t', '-c', 'user.email=t@t', ...args], {
    cwd,
    encoding: 'utf8',
  })
  assert.equal(r.status, 0, `git ${args.join(' ')}: ${r.stderr}`)
  return r.stdout.trim()
}
/** Both repositories, the row check and the `ssh` / `scp` shims: made once, copied by every case. */
const prepared = mkdtempSync(join(tmpdir(), 'row-tool-remote-base-'))
after(() => rmSync(prepared, { recursive: true, force: true }))
export const mainSha = (() => {
  // main: the baseline at 1. The "remote" clone holds main only; the branch commit rides the offload bundle.
  const [local, remote] = [join(prepared, 'local'), join(prepared, 'remote-repo')]
  mkdirSync(local)
  git(local, 'init', '-q', '--template=', '-b', 'main')
  writeFileSync(join(local, 'baseline.json'), '{"n":1}\n')
  git(local, 'add', '-A')
  git(local, 'commit', '-qm', 'base')
  const sha = git(local, 'rev-parse', 'HEAD')
  git(prepared, 'clone', '-q', '--template=', local, remote)
  git(local, 'checkout', '-qb', 'agents/feat')
  writeFileSync(join(local, 'a.txt'), 'feat\n')
  git(local, 'add', '-A')
  git(local, 'commit', '-qm', 'feat')
  // A handful of commits: no process per commit or fetch that finds nothing to do.
  for (const repo of [local, remote]) git(repo, 'config', 'maintenance.auto', 'false')

  // The row check: the shared base ratchet (ratchet-base-compare.ts) over `baseline.json`.
  const check = join(prepared, 'check.mts')
  writeFileSync(
    check,
    [
      `import { readFileSync } from 'node:fs'`,
      `const { enforceBaseRatchet } = await import(${JSON.stringify(lib('ratchet-base-compare.ts'))})`,
      `const r = enforceBaseRatchet({`,
      `  root: process.cwd(),`,
      `  baselineRel: 'baseline.json',`,
      `  candidate: JSON.parse(readFileSync('baseline.json', 'utf8')),`,
      `  parse: (text) => JSON.parse(text),`,
      `  compare: (b, c) => (c.n > b.n ? [\`n \${b.n} -> \${c.n}\`] : []),`,
      `})`,
      `if (r.messages.length) process.stderr.write(r.messages.join('\\n') + '\\n')`,
      `process.stdout.write('checked\\n')`,
      `process.exitCode = r.exitCode`,
    ].join('\n'),
  )

  const bin = join(prepared, 'bin')
  mkdirSync(bin)
  const toHost = 'while [ "$1" != -- ]; do shift; done\n'
  fakeTool(join(bin, 'ssh'), `${toHost}shift 2\nexec sh -c "$*"\n`)
  fakeTool(join(bin, 'scp'), `${toHost}shift\nexec cp "\${1#*:}" "\${2#*:}"\n`)
  return sha
})()

export function sandbox(t: TestContext, tipCount: number) {
  const dir = mkdtempSync(join(tmpdir(), 'row-tool-remote-base-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  cpSync(prepared, dir, { recursive: true, preserveTimestamps: true, verbatimSymlinks: true })
  const [local, remote] = [join(dir, 'local'), join(dir, 'remote-repo')]
  const [check, ssh, scp] = [join(dir, 'check.mts'), join(dir, 'bin/ssh'), join(dir, 'bin/scp')]
  const config = join(remote, '.git/config')
  writeFileSync(config, readFileSync(config, 'utf8').replaceAll(prepared, dir))
  for (const repo of [local, remote]) git(repo, 'update-index', '-q', '--refresh') // new inodes
  // The regenerated (uncommitted) baseline the row's check judges: the offload snapshots the working tree.
  writeFileSync(join(local, 'baseline.json'), `{"n":${tipCount}}\n`)
  const env: NodeJS.ProcessEnv = {
    ...process.env,
    HOME: dir,
    KOVO_STATE_DIR: join(dir, 'state'),
    KOVO_TMPDIR: join(dir, 'tmp'),
    KOVO_POOL_LEASES_PATH: join(dir, 'leases.json'),
    KOVO_STRICT_CACHE_FILE: join(dir, 'no-strict-seed'),
    KOVO_TSC_CACHE_FILE: join(dir, 'no-tsc-seed'),
    KOVO_COMPUTE_POOL: JSON.stringify({
      nodes: [
        { name: 'local', disabled: true },
        { name: NODE, repoDir: remote },
      ],
    }),
    KOVO_POOL_PROBE_FIXTURE: probeFixture({ local: null, [NODE]: IDLE_PROBE }),
    KOVO_SSH_BIN: ssh,
    KOVO_SCP_BIN: scp,
    KOVO_MANIFEST_UNWIRED_CHECK_CMD: JSON.stringify([process.execPath, check]),
    KOVO_GATE_BASE_REF: 'main',
  }
  delete env.NODE_TEST_CONTEXT
  delete env.KOVO_CONTRACT_BASE
  delete env.KOVO_MERGE_STREAM_BASE
  delete env.KOVO_POOL_OFF

  const driver = join(dir, 'driver.mts')
  writeFileSync(
    driver,
    [
      `const m = await import(${JSON.stringify(lib('merge-train-manifest-conflict.mts'))})`,
      `const row = m.generatedJsonRegenCommands(process.env).find(r => r.path === 'scripts/unwired-baseline.json')`,
      `const say = line => void process.stderr.write(line + '\\n')`,
      `const out = m.runGeneratedJsonCheck(row, ${JSON.stringify(local)}, process.env, say)`,
      `process.stdout.write(JSON.stringify(out) + '\\n')`,
    ].join('\n'),
  )
  const run = (over: NodeJS.ProcessEnv = {}) => {
    const r = spawnSync(process.execPath, [driver], {
      cwd: local,
      env: { ...env, ...over },
      encoding: 'utf8',
    })
    assert.equal(r.status, 0, `${r.stdout}\n${r.stderr}`)
    const out = JSON.parse(r.stdout.trim().split('\n').at(-1) ?? '{}') as {
      kind: string
      detail?: string
      output?: string
      exit?: { kind: string; code?: number }
    }
    return { out, stderr: r.stderr }
  }
  /** The Docker suite runner over the same route, on the pool of `nodes`; `cmd` stands in for its script. */
  const suiteRun = (nodes: readonly string[], cmd: string) => {
    const pool = nodes.map(name => ({ name, repoDir: remote }))
    const args = [
      '--root',
      local,
      '--lane',
      'landing',
      '--images',
      'x',
      '--test',
      'tests/x.test.ts',
    ]
    return {
      argv: [process.execPath, join(ROOT, 'scripts/lib/merge-docker-suite.mts'), ...args],
      cwd: local,
      env: {
        ...env,
        KOVO_COMPUTE_POOL: JSON.stringify({
          nodes: [{ name: 'local', disabled: true }, ...pool],
        }),
        KOVO_POOL_PROBE_FIXTURE: probeFixture({
          local: null,
          ...Object.fromEntries(nodes.map(name => [name, IDLE_PROBE])),
        }),
        KOVO_MERGE_DOCKER_SUITE_CMD: JSON.stringify(['sh', '-c', cmd]),
      },
    }
  }
  const suite = (nodes: readonly string[], cmd: string) => {
    const { argv, cwd, env } = suiteRun(nodes, cmd)
    const r = spawnSync(argv[0]!, argv.slice(1), { cwd, env, encoding: 'utf8' })
    const ranOn = [...r.stderr.matchAll(/^POST_JOB_OFFLOAD host=(\S+) /gm)].map(m => m[1])
    return { status: r.status, stderr: r.stderr, ranOn }
  }
  return { dir, run, suite, suiteRun, local, env }
}

/** The one line of a second run: suite, first node, second node, what each said and what decided. */
export const RETRIED =
  /^\[docker-suite\] DOCKER_SUITE_CROSS_HOST_RETRY suite=(\S+) from=(\S+) to=(\S+) first=(\S+ outcome=\S+ decides=\S+)/gm

/**
 * Both callers of the Docker lane over a diff that runs `count` suites: the check before queueing is a function of the
 * environment it is given, the landing reads its own and gets a process.
 */
export function lane(
  t: TestContext,
  nodes: readonly string[],
  count: number,
  cmd: (dir: string) => string,
) {
  const { dir, local, suiteRun } = sandbox(t, 1)
  const main = git(local, 'rev-parse', 'HEAD')
  mkdirSync(join(local, 'tests'))
  const files = ['tests/a-docker.test.ts', 'tests/b-docker.test.ts'].slice(0, count)
  for (const file of files)
    writeFileSync(join(local, file), '/**\n * @landing-docker-images x\n */\n')
  git(local, 'add', '-A')
  git(local, 'commit', '-qm', 'suites')
  const merged = git(local, 'rev-parse', 'HEAD')
  const bin = join(dir, 'no-docker')
  mkdirSync(bin)
  fakeTool(join(bin, 'docker'), 'exit 1\n')
  mkdirSync(join(dir, 'tmp'), { recursive: true })
  /** One call's own directory and environment. */
  const place = (name: string, over: NodeJS.ProcessEnv) => {
    const at = mkdtempSync(join(dir, `${name}-`))
    const own = { KOVO_GATE_STATE_DIR: at, PATH: `${bin}:${process.env.PATH}` }
    return { at, env: { ...suiteRun(nodes, cmd(at)).env, ...own, ...over } }
  }
  const retriesIn = (stderr: string) => [...stderr.matchAll(RETRIED)].map(m => m.slice(1))
  const checked: PreEnqueueResult = {
    ok: true,
    tsc: 'ok',
    elapsedMs: 1,
    selected: 1,
    deferredBuild: 0,
    selection: 'all',
  }
  const beforeQueueing = (over: NodeJS.ProcessEnv = {}) => {
    const { at, env } = place('queue', over)
    const said: string[] = []
    const req = { repoRoot: local, main, merged, env }
    const got = thenDockerSuites(checked, req, line => void said.push(line))
    const stderr = said.join('\n')
    return { got, stderr, retries: retriesIn(stderr), at }
  }
  const landing = async (over: NodeJS.ProcessEnv = {}) => {
    const { at, env } = place('landing', over)
    const driver = join(at, 'driver.mts')
    writeFileSync(
      driver,
      `const { runLandingChecks } = await import(${JSON.stringify(lib('merge-batch-landing.mts'))})
const at = { repo: ${JSON.stringify(local)}, baseSha: '${main}', tipSha: '${merged}' }
const got = await runLandingChecks({ ...at, refs: [], integration: false, stateDir: process.env.KOVO_GATE_STATE_DIR, stop: null })
process.stdout.write(JSON.stringify(got))
`,
    )
    const r = await spawnAsync(t, process.execPath, [driver], { cwd: local, env, signal: t.signal })
    assert.equal(r.status, 0, r.stderr)
    const got = JSON.parse(r.stdout) as LandingCheckResult
    return { got, stderr: r.stderr, retries: retriesIn(r.stderr), at }
  }
  return {
    files,
    /** The admission board the picks of both callers share. */
    board: join(dir, 'pool-admission-waiters'),
    beforeQueueing,
    landing,
    /** Both callers at the same time. Each has a pool of its own, so neither takes a place or a turn from the other. */
    both: async (over: NodeJS.ProcessEnv = {}) => {
      const own = mkdtempSync(join(dir, 'landing-pool-'))
      const landed = landing({ ...over, KOVO_POOL_LEASES_PATH: join(own, 'leases.json') })
      // This one blocks the test's process; the landing, which has started, goes on in its own.
      const queued = beforeQueueing(over)
      return { queued, landed: await landed }
    },
  }
}
export const BOTH = [NODE, OTHER_NODE]
/** `first` on the suite's first node, `second` on the next one. */
export const inTurn = (first: string, second: string) => (dir: string) =>
  `if mkdir ${dir}/ran 2>/dev/null; then ${first}; else ${second}; fi`
