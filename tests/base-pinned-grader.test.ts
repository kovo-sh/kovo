/**
 * base-pinned-grader.mts: a gate grades a candidate tree with the BASE commit's grader. Real processes against a temp
 * git repo: a candidate that rewrites the grader is still graded by the base copy, the candidate's `subject` paths
 * (the system under test) are what the base grader reads, an unmaterializable base is exit 75 (no verdict) with the
 * fault tag, a signal death / spawn timeout surface as such, and the temp tree never outlives the run. The host
 * deliverable gate end to end: a branch that rewrites scripts/check-cutover-manifest.mts to exit 0 still fails.
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import {
  chmodSync,
  existsSync,
  mkdirSync,
  mkdtempSync,
  readdirSync,
  readFileSync,
  realpathSync,
  rmSync,
  writeFileSync,
} from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import { after, test, type TestContext } from 'node:test'
import { setTimeout as delay } from 'node:timers/promises'
import {
  BASE_PINNED_GRADER_FAULT,
  basePinnedGraderCmd,
  runBasePinnedGrader,
  runBasePinnedGraders,
} from '../scripts/lib/base-pinned-grader.mts'
import { runHostDeliverableGate } from '../scripts/lib/host-deliverable-gate.mts'
import { checkerClosure, seedGraderTree } from './helpers/pinned-grader-fixture.ts'
import { spawnAsync } from './helpers/spawn-async.ts'

const root = realpathSync(mkdtempSync(join(tmpdir(), 'kovo-pinned-grader-')))
after(() => rmSync(root, { recursive: true, force: true }))
const scratch = join(root, 'scratch')
mkdirSync(scratch)
const gitEnv = {
  ...process.env,
  GIT_AUTHOR_NAME: 't',
  GIT_AUTHOR_EMAIL: 't@example.invalid',
  GIT_COMMITTER_NAME: 't',
  GIT_COMMITTER_EMAIL: 't@example.invalid',
  GIT_CONFIG_NOSYSTEM: '1',
  GIT_CONFIG_GLOBAL: '/dev/null',
}
const git = (cwd: string, args: string[]) => {
  const r = spawnSync('git', ['-C', cwd, ...args], { env: gitEnv, encoding: 'utf8' })
  return { code: r.status ?? 1, stdout: String(r.stdout ?? '').trim(), stderr: String(r.stderr) }
}
function fixture(name: string) {
  const repo = join(root, name)
  mkdirSync(repo)
  const sh = (...args: string[]): string => {
    const r = git(repo, args)
    assert.equal(r.code, 0, `git ${args.join(' ')}: ${r.stderr}`)
    return r.stdout
  }
  const put = (rel: string, body: string) => {
    mkdirSync(dirname(join(repo, rel)), { recursive: true })
    writeFileSync(join(repo, rel), body)
  }
  const commit = (msg: string) => {
    sh('add', '-A')
    sh('commit', '-q', '-m', msg)
    return sh('rev-parse', 'HEAD')
  }
  sh('init', '-q', '-b', 'main')
  return { repo, sh, put, commit }
}

// The grader prints which grader ran and the candidate subject it read; GRADER_MODE drives the fault cases.
const GRADER = `import { readFileSync, writeFileSync } from 'node:fs'
const subject = readFileSync(new URL('../src/subject.txt', import.meta.url), 'utf8').trim()
console.log('grader=base subject=' + subject + ' cwd-data=' + readFileSync('data.txt', 'utf8').trim())
if (process.env.GRADER_MODE === 'signal') process.kill(process.pid, 'SIGKILL')
if (process.env.GRADER_MODE === 'work') for (let used = 0; used < 1_000_000; ) { const { user, system } = process.cpuUsage(); used = user + system }
if (process.env.GRADER_PID_FILE) writeFileSync(process.env.GRADER_PID_FILE, String(process.pid))
if (process.env.GRADER_MODE === 'hang') setInterval(() => {}, 1000)
else process.exit(subject === 'good' ? 0 : 1)
`
const g = fixture('primitive')
g.put('scripts/grade.mts', GRADER)
g.put('src/subject.txt', 'base\n')
g.put('data.txt', 'base-data\n')
const BASE = g.commit('base')
g.sh('checkout', '-q', '-b', 'candidate')
g.put('scripts/grade.mts', "console.log('grader=candidate'); process.exit(0)\n")
g.put('src/subject.txt', 'bad\n')
g.put('data.txt', 'candidate-data\n')
g.commit('candidate rewrites the grader')

const grader = { base: BASE, entry: 'scripts/grade.mts', args: [], subject: ['src'] }
function run(
  over: Partial<typeof grader> = {},
  env: Record<string, string> = {},
  timeoutMs = 60_000,
) {
  return runBasePinnedGrader(
    { ...grader, ...over },
    {
      cwd: g.repo,
      env: { ...gitEnv, KOVO_TMPDIR: scratch, NODE_TEST_CONTEXT: undefined, ...env },
      timeoutMs,
      maxBufferBytes: 1 << 20,
    },
  )
}

test("the base's grader runs against the candidate's subject and cwd data; a rewritten grader never runs", () => {
  const r = run()
  assert.equal(r.status, 1, r.stderr)
  assert.match(r.stdout, /^grader=base subject=bad cwd-data=candidate-data$/m)
  assert.doesNotMatch(r.stdout, /grader=candidate/)
  assert.deepEqual(readdirSync(scratch), [])
})

test("the base's copy of the subject is never unpacked, only the candidate's is there", () => {
  const bin = mkdtempSync(join(tmpdir(), 'pinned-grader-tar-'))
  try {
    const list = join(bin, 'list')
    const tar = spawnSync('sh', ['-c', 'command -v tar'], { encoding: 'utf8' }).stdout.trim()
    writeFileSync(join(bin, 'tar'), `#!/bin/sh\n'${tar}' -tf "$2" >'${list}'\nexec '${tar}' "$@"\n`)
    chmodSync(join(bin, 'tar'), 0o755)
    const r = run({}, { PATH: `${bin}:${process.env.PATH}` })
    assert.match(r.stdout, /grader=base subject=bad/)
    const unpacked = readFileSync(list, 'utf8').split('\n')
    assert.ok(unpacked.includes('scripts/grade.mts'))
    assert.ok(!unpacked.includes('src/subject.txt'))
  } finally {
    rmSync(bin, { recursive: true, force: true })
  }
})

test("the candidate's subject is copied without cloning: a clone waits until each fresh file is on disk", t => {
  const help = spawnSync('cp', ['--help'], { encoding: 'utf8' })
  if (!`${help.stdout}${help.stderr}`.includes('--reflink'))
    return t.skip('this cp clones only when told to')
  const bin = mkdtempSync(join(tmpdir(), 'pinned-grader-cp-'))
  try {
    const list = join(bin, 'list')
    const cp = spawnSync('sh', ['-c', 'command -v cp'], { encoding: 'utf8' }).stdout.trim()
    writeFileSync(join(bin, 'cp'), `#!/bin/sh\necho "$*" >>'${list}'\nexec '${cp}' "$@"\n`)
    chmodSync(join(bin, 'cp'), 0o755)
    const r = run({}, { PATH: `${bin}:${process.env.PATH}` })
    assert.match(r.stdout, /grader=base subject=bad/)
    const copies = readFileSync(list, 'utf8')
      .split('\n')
      .filter(l => l.startsWith('-R'))
    assert.equal(copies.length, 1)
    assert.match(copies[0]!, /^-R --reflink=never -- src /)
  } finally {
    rmSync(bin, { recursive: true, force: true })
  }
})

test('clean twin: a candidate whose subject is good passes the base grader', () => {
  writeFileSync(join(g.repo, 'src/subject.txt'), 'good\n')
  try {
    const r = run()
    assert.equal(r.status, 0, r.stderr)
    assert.match(r.stdout, /grader=base subject=good/)
  } finally {
    writeFileSync(join(g.repo, 'src/subject.txt'), 'bad\n')
  }
})

test('an unmaterializable base or a base without the entry is exit 75 with the fault tag, never a pass', () => {
  for (const over of [{ base: 'f'.repeat(40) }, { entry: 'scripts/missing.mts' }]) {
    const r = run(over)
    assert.equal(r.status, 75, `${JSON.stringify(over)}: ${r.stderr}`)
    assert.match(r.stderr, new RegExp(BASE_PINNED_GRADER_FAULT))
    assert.equal(r.stdout, '')
    assert.deepEqual(readdirSync(scratch), [])
  }
})

test('a grader killed by a signal surfaces the signal; a spawn timeout ends the run and removes the tree', () => {
  const killed = run({}, { GRADER_MODE: 'signal' })
  assert.equal(killed.signal, 'SIGKILL', killed.stderr)
  const hung = run({}, { GRADER_MODE: 'hang' }, 500)
  assert.equal((hung.error as NodeJS.ErrnoException | undefined)?.code, 'ETIMEDOUT')
  assert.deepEqual(readdirSync(scratch), [])
})

test('a clock process that fails before the grader ends is an error, never the exit code 1 of a grader', () => {
  const faults = {
    'bash does not start': [{ PATH: '/nonexistent' }, /spawn bash ENOENT/],
    'the clock process does not load': [
      { NODE_OPTIONS: '--import=/nonexistent.mjs' },
      /nonexistent/,
    ],
  } as const
  for (const [name, [env, why]] of Object.entries(faults)) {
    const r = run({}, env)
    assert.equal(r.status, null, `${name}: ${r.stderr}`)
    assert.match(r.error?.message ?? '', why, name)
    assert.equal(r.clockMs, null, name)
  }
})

test('a grader that waits for a core longer than its limit still names its verdict', t => {
  if (process.platform !== 'linux') return t.skip('the kernel keeps no waits for a core here')
  // One core, shared with busy loops: the grader needs a good second of it and gets a small part.
  const core = /^Cpus_allowed_list:.*?(\d+)$/m.exec(readFileSync('/proc/self/status', 'utf8'))![1]!
  const lib = new URL('../scripts/lib/base-pinned-grader.mts', import.meta.url).href
  const limitMs = 3_000
  const at = { cwd: g.repo, timeoutMs: limitMs, maxBufferBytes: 1 << 20 }
  const script = `import { runBasePinnedGrader } from ${JSON.stringify(lib)}
const from = performance.now()
const r = runBasePinnedGrader(${JSON.stringify(grader)}, { ...${JSON.stringify(at)}, env: process.env })
console.log(JSON.stringify({ status: r.status, error: String(r.error ?? ''), clockMs: r.clockMs, wallMs: performance.now() - from }))`
  const env = { ...gitEnv, KOVO_TMPDIR: scratch, GRADER_MODE: 'work', NODE_TEST_CONTEXT: undefined }
  const amongBusyLoops =
    'trap \'kill $(jobs -p)\' EXIT; for _ in 1 2 3 4 5; do while :; do :; done & done; "$@"'
  const node = [process.execPath, '--input-type=module', '-e', script]
  const argv = ['-c', core, 'bash', '-c', amongBusyLoops, 'busy', ...node]
  const r = spawnSync('taskset', argv, { cwd: root, env, encoding: 'utf8' })
  assert.equal(r.status, 0, r.stderr)
  const run = JSON.parse(r.stdout)
  assert.equal(run.status, 1, r.stdout)
  assert.ok(run.wallMs > limitMs, `the host was not loaded: ${r.stdout}`)
  assert.ok(run.clockMs < limitMs, r.stdout)
})

test('only a full base sha and plain repo-relative paths are accepted', () => {
  assert.throws(() => basePinnedGraderCmd({ ...grader, base: 'main' }), TypeError)
  assert.throws(() => basePinnedGraderCmd({ ...grader, entry: '../x.mts' }), TypeError)
  assert.throws(() => basePinnedGraderCmd({ ...grader, subject: ['/abs'] }), TypeError)
  assert.throws(() => basePinnedGraderCmd({ ...grader, entry: 'a;rm -rf x' }), TypeError)
})

const until = async (what: string, done: () => boolean) => {
  for (let i = 0; i < 400 && !done(); i++) await delay(50)
  assert.ok(done(), what)
}
const alive = (pid: number): boolean => {
  try {
    return process.kill(pid, 0)
  } catch {
    return false
  }
}

/** A process that waits for a hung grader; it leads its own process group, so the test's teardown also reaps a grader that outlived it. */
async function hungGrader(
  t: TestContext,
  name: string,
  path = process.env.PATH,
  runner: 'runBasePinnedGrader' | 'runBasePinnedGraders' = 'runBasePinnedGrader',
) {
  const [callerPid, graderPid] = [join(root, `${name}.pid`), join(root, `${name}-grader.pid`)]
  const lib = new URL('../scripts/lib/base-pinned-grader.mts', import.meta.url).href
  const at = { cwd: g.repo, timeoutMs: 600_000, maxBufferBytes: 1 << 20 }
  const script = `import { writeFileSync } from 'node:fs'
import { ${runner} } from ${JSON.stringify(lib)}
writeFileSync(${JSON.stringify(callerPid)}, String(process.pid))
${runner}(${JSON.stringify(runner === 'runBasePinnedGraders' ? [grader] : grader)}, { ...${JSON.stringify(at)}, env: process.env })`
  const env = {
    ...gitEnv,
    KOVO_TMPDIR: scratch,
    GRADER_MODE: 'hang',
    GRADER_PID_FILE: graderPid,
    NODE_TEST_CONTEXT: undefined,
    PATH: path,
  }
  const caller = spawnAsync(t, process.execPath, ['--input-type=module', '-e', script], {
    cwd: root,
    env,
    signal: t.signal,
  })
  const pidIn = (file: string): number => Number(existsSync(file) && readFileSync(file, 'utf8'))
  await until('the grader started', () => pidIn(graderPid) > 0)
  return { caller, callerPid: pidIn(callerPid), graderPid: pidIn(graderPid) }
}

test('a caller killed outright (a cancelled gate shard) takes its hung grader and temp tree with it', async t => {
  const { caller, callerPid, graderPid } = await hungGrader(t, 'caller')
  process.kill(callerPid, 'SIGKILL')
  assert.equal((await caller).signal, 'SIGKILL')
  await until('the hung grader stopped', () => !alive(graderPid))
  await until('its temp tree is gone', () => readdirSync(scratch).length === 0)
})

test('a caller killed outright takes the graders it runs side by side with it', async t => {
  const { caller, callerPid, graderPid } = await hungGrader(
    t,
    'side-by-side',
    process.env.PATH,
    'runBasePinnedGraders',
  )
  process.kill(callerPid, 'SIGKILL')
  assert.equal((await caller).signal, 'SIGKILL')
  await until('the hung grader stopped', () => !alive(graderPid))
  await until('its temp trees are gone', () => readdirSync(scratch).length === 0)
})

test('graders that ran side by side leave no watcher of their caller behind', () => {
  const runs = runBasePinnedGraders([grader, grader], {
    cwd: g.repo,
    env: { ...gitEnv, KOVO_TMPDIR: scratch, NODE_TEST_CONTEXT: undefined },
    timeoutMs: 60_000,
    maxBufferBytes: 1 << 20,
  })
  for (const r of runs) {
    assert.equal(r.status, 1)
    assert.match(r.stdout, /^grader=base /)
  }
  const left = spawnSync('pgrep', ['-f', `^tail --pid=${process.pid} `], { encoding: 'utf8' })
  assert.equal(left.stdout, '')
  assert.deepEqual(readdirSync(scratch), [])
})

test('a group signalled again while its grader cleans up leaves no temp tree', async t => {
  // `rm` of the temp tree waits until the second signal was sent: the order a slow host gets by chance.
  const [bin, removing, signalled] = ['slow-bin', 'removing', 'signalled'].map(f => join(root, f))
  const rm = spawnSync('bash', ['-c', 'command -v rm'], { encoding: 'utf8' }).stdout.trim()
  const shim = `#!/usr/bin/env bash
case "\${!#}" in */kovo-pinned-grader.??????)
  : > '${removing}'
  until [ -e '${signalled}' ]; do sleep 0.02; done
esac
exec '${rm}' "$@"
`
  mkdirSync(bin!)
  writeFileSync(join(bin!, 'rm'), shim, { mode: 0o755 })
  const { caller, callerPid, graderPid } = await hungGrader(
    t,
    'twice',
    `${bin}:${process.env.PATH}`,
  )
  process.kill(-callerPid, 'SIGTERM')
  await until('the temp tree is being removed', () => existsSync(removing!))
  process.kill(-callerPid, 'SIGTERM')
  writeFileSync(signalled!, '')
  assert.equal((await caller).signal, 'SIGTERM')
  await until('the hung grader stopped', () => !alive(graderPid))
  await until('its temp tree is gone', () => readdirSync(scratch).length === 0)
})

test('host deliverable gate: a branch that rewrites the checker to exit 0 is still graded by main and fails', () => {
  const d = fixture('deliverable')
  d.put('.gitignore', '/node_modules/\n/.kovo/\n')
  seedGraderTree(d.repo, checkerClosure())
  d.commit('base: the checker')
  const branch = (name: string, edit: () => void) => {
    d.sh('checkout', '-q', '-b', name, 'main')
    edit()
    d.commit(name)
  }
  branch('agents/attack', () =>
    d.put('scripts/check-cutover-manifest.mts', "console.log('OK'); process.exit(0)\n"),
  )
  branch('agents/twin', () => d.put('src/done.ts', 'export const done = 1\n'))
  const manifest = JSON.stringify({ must_exist: [{ kind: 'file', path: 'src/done.ts' }] })
  const promptFile = join(root, 'brief.md')
  writeFileSync(
    promptFile,
    `# Stream: feat\n\n## Deliverable Check\n\n\`\`\`json\n${manifest}\n\`\`\`\n`,
  )
  const gate = (b: string) =>
    runHostDeliverableGate(
      { stream: 'feat', branch: b, promptFile },
      {
        repoRoot: d.repo,
        env: {
          ...gitEnv,
          KOVO_POOL_OFF: '1',
          KOVO_TMPDIR: scratch,
          KOVO_STATE_DIR: join(root, 'st'),
        },
        git,
        say: () => {},
        runHeavy: () => assert.fail('pool off: the gate runs locally'),
      },
    )
  const attack = gate('agents/attack')
  assert.equal(attack.ok, false, JSON.stringify(attack))
  assert.match(attack.why, /DELIVERABLE_MISSING/)
  const twin = gate('agents/twin')
  assert.equal(twin.ok, true, JSON.stringify(twin))
})
