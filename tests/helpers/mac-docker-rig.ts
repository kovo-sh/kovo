/**
 * A landing or pre-queue check whose plain Docker suites may run in the Linux VM of a Mac (scripts/lib/mac-docker-group.mts):
 * the real lane of merge-stream.sh, suite runners, scheduler and scripts for the Mac and its VM, over a real repository.
 *
 * Stand-ins, at the border only. `ssh` to the Mac runs the command with the Mac's home and none of the caller's environment,
 * in a session of its own, so the command goes on when `ssh` is killed, as on a real host. `limactl` has the real exits:
 * 1 for a VM that does not run or does not exist, and the command's own code for `shell`. The VM is a home directory and a
 * `docker` that keeps its containers in files; stopping it kills its processes. On the Linux workers a given command stands
 * in for every suite.
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import {
  appendFileSync,
  existsSync,
  mkdirSync,
  mkdtempSync,
  readdirSync,
  readFileSync,
  rmSync,
  symlinkSync,
  writeFileSync,
} from 'node:fs'
import { tmpdir } from 'node:os'
import { join, resolve } from 'node:path'
import type { TestContext } from 'node:test'
import { setTimeout as delay } from 'node:timers/promises'
import { KERNEL_REVIEW_CHILD_TIMEOUT_MS } from '../../scripts/lib/merge-train-kernel-review.mts'
import { POOL_REPO_GENESIS } from '../../scripts/lib/post-job-placement.mts'
import { fakeBashTool, fakeTool } from './fake-tool.ts'
import { IDLE_PROBE, probeFixture } from './pool-probe-fixture.ts'
import { spawnAsync } from './spawn-async.ts'

export const ROOT = resolve(import.meta.dirname, '../..')
export const MAC = 'mac-a'
export const WORKER = 'worker-a'
export const VM = 'docker-trial'
const IMAGE = 'x:1'

/** A suite file with these tag lines and this body. */
export const suite = (body: string, tags = ` * @landing-docker-images ${IMAGE}`): string =>
  `/**\n${tags}\n */\nimport { test } from 'node:test'\nimport { appendFileSync } from 'node:fs'\n` +
  `import { execFileSync } from 'node:child_process'\n` +
  `const sh = c => execFileSync('bash', ['-c', c], { encoding: 'utf8' }).trim()\n${body}\n`
export const PASSES = suite(`test('passes', () => {})`)
export const FAILS = suite(`test('breaks', () => { throw new Error('broken here') })`)
/** It leaves a container and files behind, says that it runs and does not end by itself. */
export const HANGS = suite(
  `test('hangs', async () => {\n  sh('docker run left-behind; echo x >"$TMPDIR/file"; echo x >junk; echo $$ >>"$HOME/running"')\n` +
    `  await new Promise(r => setTimeout(r, 1e6))\n})`,
)

const SSH = (dir: string) => `
env >>'${dir}/ssh-env'
args="$*"; while [ "$1" != -- ]; do shift; done; host="$2"; shift 2
case "$host" in
  ${MAC}) ;;
  *) exec sh -c "$*" ;;
esac
echo "$args" >>'${dir}/mac-ssh'
[ ! -e '${dir}/mac-gone' ] || { echo "ssh: connect to host $host port 22: Operation timed out" >&2; exit 255; }
exec '${process.execPath}' '${dir}/ssh-relay.mjs' "$*"
`
/** The client end: killed, it closes its own pipes at once, and the command on the Mac sees no more than that. */
const SSH_RELAY = (dir: string) => `
import { spawn } from 'node:child_process'
import { existsSync } from 'node:fs'
const env = { HOME: '${dir}/mac', PATH: '${dir}/mac-bin:${process.env.PATH}' }
const child = spawn('sh', ['-c', process.argv[2]], { env, detached: true })
child.stdin.on('error', () => {})
process.stdin.pipe(child.stdin)
child.stdout.pipe(process.stdout)
child.stderr.pipe(process.stderr)
child.on('close', code => {
  process.stdin.destroy()
  process.exitCode = existsSync('${dir}/exit-lost') ? 0 : (code ?? 255)
})
`
const LIMACTL = (dir: string) => `
state() { cat '${dir}/vm-state'; }
fatal() { echo "time=\\"now\\" level=fatal msg=\\"$*\\"" >&2; exit 1; }
echo "$*" | head -n 1 >>'${dir}/limactl'
cmd="$1"; shift
case "$cmd" in
  list)
    case "$*" in
      --quiet) echo other; echo ${VM} ;;
      '--format {{.Status}} ${VM}') state ;;
      *) fatal "unknown flag: $*" ;;
    esac ;;
  start)
    [ "$*" = '--tty=false ${VM}' ] || fatal "unknown flag: $*"
    [ ! -e '${dir}/no-start' ] || fatal "did not receive an event with the running status"
    [ "$(state)" = Stopped ] || fatal "instance is already running"
    echo Running >'${dir}/vm-state' ;;
  stop)
    [ "$(state)" = Running ] || fatal "expected status Running, got $(state)"
    for at in $(grep -lszxF -e 'FAKE_VM=${dir}' /proc/[0-9]*/environ); do at="\${at%/environ}"; kill -s KILL "\${at#/proc/}"; done
    ls '${dir}/containers' | paste -sd, - >>'${dir}/containers-at-stop'
    echo Stopped >'${dir}/vm-state' ;;
  shell)
    [ "$1 $2 $3" = '--workdir / ${VM}' ] || fatal "unknown flag: $*"
    shift 3
    [ "$(state)" = Running ] || fatal "instance \\"${VM}\\" is stopped, run \\\`limactl start ${VM}\\\` to start the instance"
    cd / && exec env -i FAKE_VM='${dir}' HOME='${dir}/vm' PATH='${dir}/vm-bin:/usr/bin:/bin' "$@" ;;
  *) fatal "unknown command $cmd" ;;
esac
`
/** With `docker-hangs`, `docker ps` hangs until its VM is stopped (or the test ends), even when the switch is off again. */
const DOCKER = (dir: string) => `
case "$1 $2" in
  'info '*) ;;
  'image inspect') [ "\${!#}" = ${IMAGE} ] || { echo "Error: No such image: \${!#}" >&2; exit 1; } ;;
  'ps --all')
    if [ -e '${dir}/docker-hangs' ]; then
      echo x >>'${dir}/docker-hung'
      while [ -d '${dir}' ] && [ ! -e '${dir}/test-over' ]; do sleep 0.05; done
      exit 1
    fi
    ls '${dir}/containers' ;;
  'run '*) touch '${dir}/containers/'"$2" ;;
  'rm --force') shift 3; for c in "$@"; do rm '${dir}/containers/'"$c"; done ;;
  'volume ls') ;;
  'network prune') ;;
  *) echo "docker: unknown command: $*" >&2; exit 1 ;;
esac
`

/**
 * The clock of the group's process, for its one limit: that time passes, for every timer that runs, with each line the test
 * adds to `limits`. Loaded before the script; every other timer is the real one.
 */
const CLOCK = (dir: string) => `
import { existsSync, readFileSync } from 'node:fs'
if (process.argv[1]?.endsWith('/mac-docker-group.mts')) {
  const real = globalThis.setTimeout
  const passed = () => (existsSync('${dir}/limits') ? readFileSync('${dir}/limits', 'utf8').length : 0)
  globalThis.setTimeout = (fn, ms, ...args) => {
    if (ms !== ${KERNEL_REVIEW_CHILD_TIMEOUT_MS}) return real(fn, ms, ...args)
    const before = passed()
    const timer = setInterval(() => {
      if (passed() === before) return
      clearInterval(timer)
      fn(...args)
    }, 20)
    return timer
  }
}
`

export interface RigOptions {
  /** More fields of the Mac's pool entry. */
  readonly mac?: Readonly<Record<string, unknown>>
}

export function macRig(
  t: TestContext,
  suites: Readonly<Record<string, string>>,
  o: RigOptions = {},
) {
  const dir = mkdtempSync(join(tmpdir(), 'mac-docker-'))
  const at = (p: string) => join(dir, p)
  const read = (p: string) => (existsSync(at(p)) ? readFileSync(at(p), 'utf8') : '')
  const linesOf = (p: string) => read(p).split('\n').filter(Boolean)
  t.after(async () => {
    writeFileSync(at('test-over'), '')
    // What a killed check left ends by itself; the directory goes after it.
    await until(t, () => read('vm-state').trim() !== 'Running')
    rmSync(dir, { recursive: true, force: true, maxRetries: 5 })
  })
  for (const d of [
    'local/tests',
    'local/worker',
    'local/scripts/lib',
    'state',
    'bin',
    'mac',
    'mac-bin',
    'vm',
    'vm-bin',
  ])
    mkdirSync(at(d), { recursive: true })
  for (const d of ['tmp', 'containers']) mkdirSync(at(d))
  const git = (cwd: string, ...args: string[]) => {
    const id = ['-c', 'user.name=t', '-c', 'user.email=t@t', '-c', 'commit.gpgsign=false']
    const r = spawnSync('git', [...id, ...args], { cwd, encoding: 'utf8' })
    assert.equal(r.status, 0, `git ${args.join(' ')}: ${r.stderr}`)
    return r.stdout.trim()
  }
  const local = at('local')
  const put = (p: string, text: string) => writeFileSync(join(local, p), text)
  git(local, 'init', '-q', '-b', 'main')
  // A suite only waits for the pool in a repo the pool serves: one that has the genesis commit.
  const objects = git(ROOT, 'rev-parse', '--path-format=absolute', '--git-path', 'objects')
  appendFileSync(join(local, '.git/objects/info/alternates'), `${objects}\n`)
  git(local, 'cat-file', '-e', `${POOL_REPO_GENESIS}^{commit}`)
  git(local, 'commit', '-q', '--allow-empty', '-m', 'first')
  const first = git(local, 'rev-parse', 'HEAD')
  put('.gitignore', 'node_modules\njunk-ignored\n')
  put('package-lock.json', '{}\n')
  put('worker/package-lock.json', '{}\n')
  put('mise.toml', `[tools]\nnode = "${process.versions.node}"\n`)
  put('scripts/lib/docker-owner-sweep.mts', '')
  git(local, 'add', '-A')
  git(local, 'commit', '-qm', 'base')
  const main = git(local, 'rev-parse', 'HEAD')
  git(dir, 'clone', '-q', local, 'remote')
  /** Commit these files on top; the new tip. */
  const commit = (files: Readonly<Record<string, string>>) => {
    for (const [p, text] of Object.entries(files)) put(p, text)
    git(local, 'add', '-A')
    git(local, 'commit', '-qm', 'branch')
    return git(local, 'rev-parse', 'HEAD')
  }
  let tip = commit(suites)

  fakeTool(at('bin/docker'), 'exit 1\n')
  fakeTool(at('bin/ssh'), SSH(dir))
  writeFileSync(at('ssh-relay.mjs'), SSH_RELAY(dir))
  writeFileSync(at('clock.mjs'), CLOCK(dir))
  fakeTool(
    at('bin/scp'),
    'while [ "$1" != -- ]; do shift; done\nshift\nexec cp "${1#*:}" "${2#*:}"\n',
  )
  fakeBashTool(at('mac-bin/limactl'), LIMACTL(dir))
  fakeTool(at('mac-bin/ci-busy'), `[ ! -e '${dir}/ci-runs' ]  && exit 1; exit 0\n`)
  fakeBashTool(at('vm-bin/docker'), DOCKER(dir))
  fakeTool(at('vm-bin/npm'), `echo "$*" >>'${dir}/npm'; mkdir -p node_modules\n`)
  fakeTool(at('vm-bin/findmnt'), `cat '${dir}/mounts'\n`)
  const nodeBin = at(`vm/.local/share/mise/installs/node/${process.versions.node}/bin`)
  mkdirSync(nodeBin, { recursive: true })
  symlinkSync(process.execPath, join(nodeBin, 'node'))
  writeFileSync(at('mounts'), '/ ext4\n/mnt/lima-rosetta virtiofs\n')
  writeFileSync(at('vm-state'), 'Stopped\n')

  const mac = { name: MAC, testsOnly: true, os: 'darwin', dockerVm: VM, ...o.mac }
  const env: NodeJS.ProcessEnv = {
    ...process.env,
    ...{ HOME: dir, KOVO_STATE_DIR: at('state'), KOVO_TMPDIR: at('tmp'), KOVO_POOL_OFF: '' },
    ...{ TMPDIR: at('tmp'), OPENROUTER_API_KEY: 'a-provider-key', GH_TOKEN: 'a-login' },
    KOVO_POOL_LEASES_PATH: at('state/pool-leases.json'),
    KOVO_POOL_EVENTS_PATH: at('state/pool-events.jsonl'),
    KOVO_COMPUTE_POOL: JSON.stringify({
      nodes: [{ name: 'local', disabled: true }, { name: WORKER, repoDir: at('remote') }, mac],
    }),
    KOVO_POOL_PROBE_FIXTURE: probeFixture({ [WORKER]: IDLE_PROBE, [MAC]: IDLE_PROBE }),
    ...{ KOVO_SSH_BIN: at('bin/ssh'), KOVO_SCP_BIN: at('bin/scp') },
    NODE_OPTIONS: `${process.env.NODE_OPTIONS ?? ''} --import=${at('clock.mjs')}`,
    PATH: `${at('bin')}:${process.env.PATH}`,
  }
  for (const key of ['NODE_TEST_CONTEXT', 'KOVO_JOB_PRIORITY']) delete env[key]

  /** The Docker lane of a check; `linux`: what each suite does on a Linux worker. Its process group is `group()`. */
  const lane = (who: 'landing' | 'pre-queue', linux = 'exit 0', over: NodeJS.ProcessEnv = {}) => {
    const own = mkdtempSync(at('lane-'))
    const cmd = `echo x >>'${own}/linux'; ${linux}`
    const script = `set -u
echo $$ >'${own}/shell'
ms='${join(ROOT, 'scripts/merge-stream.sh')}'; SCRIPT_DIR='${join(ROOT, 'scripts')}'
eval "$(awk '/^DOCKER_FIDELITY_TEST=/{p=1} p{print} p&&/^}$/{exit}' "$ms")"
trap 'echo "gave_way=\${DOCKER_GAVE_WAY:-}"' EXIT
run_docker_fidelity '${local}' '${main}' '${tip}' ${who}`
    const end = spawnAsync(t, 'bash', ['-c', script], {
      cwd: dir,
      env: { ...env, KOVO_MERGE_DOCKER_SUITE_CMD: JSON.stringify(['sh', '-c', cmd]), ...over },
      signal: t.signal,
    }).then(r => ({
      ...{ status: r.status, stderr: r.stderr },
      /** The lane's DOCKER_GAVE_WAY. */
      gaveWay: /^gave_way=(.*)$/m.exec(r.stdout)?.[1],
      /** The one line about the group. */
      group: r.stderr.split('\n').filter(l => l.startsWith('[docker-suite] MAC_DOCKER_GROUP')),
      /** How many suites ran on a Linux worker, and which. */
      onLinux: existsSync(join(own, 'linux'))
        ? readFileSync(join(own, 'linux'), 'utf8').length / 2
        : 0,
      linuxSuites: [
        ...new Set([...r.stderr.matchAll(/^POST_JOB_OFFLOAD .* suite=(\S+)$/gm)].map(m => m[1])),
      ].sort(),
    }))
    return { end, pgid: () => Number(readFileSync(join(own, 'shell'), 'utf8')) }
  }
  return {
    ...{ dir, at, read, linesOf, env, lane, first, main, local, git },
    tip: () => tip,
    change: (files: Readonly<Record<string, string>>) => void (tip = commit(files)),
    /** A switch of the stand-ins: `mac-gone`, `exit-lost`, `no-start`, `ci-runs`, `docker-hangs`. */
    set: (name: string) => writeFileSync(at(name), ''),
    unset: (name: string) => rmSync(at(name)),
    /** The limit of everything the group waits for now is over. */
    passLimit: () => appendFileSync(at('limits'), '\n'),
    leases: () =>
      (
        JSON.parse(read('state/pool-leases.json') || '{"leases":[]}') as {
          leases: { node: string; alone?: boolean; id: string }[]
        }
      ).leases,
    /** Nothing of a group is left on the Mac. */
    assertClean: () => {
      assert.equal(read('vm-state').trim(), 'Stopped')
      assert.deepEqual(readdirSync(at('containers')), [])
      assert.equal(existsSync(at('vm/.kvs')), false, 'the files of the suites')
      if (existsSync(at('vm/.cache/kovo/mac-docker/repo/.git')))
        assert.equal(git(at('vm/.cache/kovo/mac-docker/repo'), 'status', '--porcelain'), '')
    },
  }
}

export async function until(t: TestContext, holds: () => boolean): Promise<void> {
  while (!holds()) await delay(25, undefined, { signal: t.signal })
}
