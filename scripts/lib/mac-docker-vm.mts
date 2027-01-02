/**
 * The Linux VM (Lima) of a Mac, for one group of Docker suites (mac-docker-group.mts): every ssh and `limactl` command of it.
 *
 *   - Hold (`openVm`): one ssh session that starts the VM, cleans it and then waits for the end of its input. At that end it
 *     cleans again and stops the VM. The end comes when the group is done, and just as well when this process is killed or
 *     the line is cut, so a check that was killed hard is cleaned up without anyone asking. A VM that still runs when a
 *     group starts is stopped first, and the hold that left it is ended before (`END_HOLD_SH`): it stops no VM of a later group.
 *   - Limit: the start and the end of a hold have the time a suite has (`KERNEL_REVIEW_CHILD_TIMEOUT_MS`), since a Mac answers
 *     while its VM or the Docker in it hangs. After that, or when the line was cut, a second session ends the hold on the Mac
 *     and stops the VM by force (`stopScript`), in the same time. What is left in the VM goes when the next group starts it.
 *   - Tree (`sendTree`): the VM reaches none of our machines, so the commit goes in as a git pack on the command's input. The
 *     VM keeps its clone, with the whole history, and gets only what it lacks. `npm ci` runs only for other lock files.
 *   - Suite (`runSuite`): the command a Linux worker runs for it (merge-docker-suite.mts `RUN_SUITE`), in an ssh session of
 *     its own. Its exit code is the whole verdict, and never 0: a Mac may report 0 for every ssh command
 *     (pool-node-probe.mts). The codes are ours, so neither `limactl` nor ssh nor the suite's output gives one by chance.
 *
 * Nothing of this host's environment reaches the Mac (`sshSession`), nor the VM (`limactl shell` passes none on). A VM with a
 * folder of the Mac mounted is not used.
 */
import { type ChildProcess, spawn } from 'node:child_process'
import { randomBytes } from 'node:crypto'
import type { Readable } from 'node:stream'
import { DEFAULT_SSH_TIMEOUT_MS } from './pool-ssh-exec.mts'
import { RUN_SUITE } from './merge-docker-suite.mts'
import { INFRA_FAULT_EXIT, SUITE_TIMED_OUT_EXIT } from './merge-infra-verdict.mts'
import { KERNEL_REVIEW_CHILD_TIMEOUT_MS } from './merge-train-kernel-review.mts'
import { ROW_TOOL_DEADLINE_ENV } from './merge-train-manifest-conflict.mts'
import { sshConnectArgs } from './pool-remote-run.mts'
import { SSH_KEEPALIVE_OPTS } from './pool-remote-ship.mts'
import { shellQuote } from './shell-quote.mts'
import { CI_BUSY_SH, lowestPriorityScript, sshSession } from './tests-only-trust.mts'

/** What our own scripts in the VM end with. */
const DONE_EXIT = 87
const SUITE_FAILED_EXIT = 88

const SHA_RE = /^[0-9a-f]{40}$/
/** The hold's one line: the VM is there, or why it is not (said before the VM is stopped again). */
const READY = 'KOVO_MAC_VM_READY'
const REFUSED = 'KOVO_MAC_VM_REFUSED '
/** The last word of a hold, or of the session that ends it: the group is done with the VM, or what state it left it in. */
const DONE = 'KOVO_MAC_VM_DONE'
const LEFT = 'KOVO_MAC_VM_LEFT '
/** Marks the processes of a group, in their environment. */
const GROUP_ENV = 'KOVO_MAC_DOCKER_GROUP'

// --- in the VM (bash) -----------------------------------------------------------------------------------------

/** `tmp` is short: the path of a unix socket in it must fit. */
const VM_HEAD_SH = `set -eu
base="$HOME/.cache/kovo/mac-docker"; repo="$base/repo"; tmp="$HOME/.kvs"
no() { echo "$*" >&2; exit ${INFRA_FAULT_EXIT}; }
as_owner() { git -C "$repo" "$@" 2>/dev/null || sudo -n git -c safe.directory="$repo" -C "$repo" "$@"; }
clean_tree() {
  rm -f "$repo/.git/index.lock"
  as_owner clean -ffdxq -e /node_modules -e /worker/node_modules
  as_owner reset --hard --quiet
}
pinned_node() {
  local pin; pin="$(sed -n 's/^node = "\\([0-9.]*\\)"$/\\1/p' "$repo/mise.toml")"
  PATH="$HOME/.local/share/mise/installs/node/$pin/bin:$PATH"; export PATH
  [ "$(node --version)" = "v$pin" ] || no "the VM has node $(node --version), the repo pins $pin"
}`

/** `$1`: the group whose processes end; '': none can run, the VM has just started. A container may own files as root. */
const CLEAN_SH = `${VM_HEAD_SH}
if [ -n "$1" ]; then
  for at in $(grep -lszxF -e "${GROUP_ENV}=$1" /proc/[0-9]*/environ); do at="\${at%/environ}"; kill -s KILL "\${at#/proc/}" || true; done
fi
# A Mac folder in the VM would be a way out of it; Rosetta's is the system's own.
shared="$(findmnt -rno TARGET,FSTYPE | awk '$2 ~ /^(virtiofs|9p|fuse\\.sshfs)$/ && $1 != "/mnt/lima-rosetta" { print $1 }')"
[ -z "$shared" ] || no "the VM shares a folder with the Mac: $shared"
ids="$(docker ps --all --quiet)"; [ -z "$ids" ] || docker rm --force --volumes $ids
ids="$(docker volume ls --quiet)"; [ -z "$ids" ] || docker volume rm --force $ids
docker network prune --force
rm -rf "$tmp" 2>/dev/null || sudo -n rm -rf "$tmp"
[ ! -d "$repo/.git" ] || clean_tree`

/** The commits it has, one per line: the last tree it was sent, and its base. */
const HAS_SH = `${VM_HEAD_SH}
[ ! -d "$repo/.git" ] || git -C "$repo" for-each-ref --format='%(objectname)' refs/kovo/`

/** `$1` the commit, `$2` its tree, `$3` the base; the pack on stdin. */
const TREE_SH = `${VM_HEAD_SH}
mkdir -p "$repo"; cd "$repo"
[ -d .git ] || git init --quiet
git index-pack --stdin --fix-thin >/dev/null
git update-ref refs/kovo/base "$3"; git update-ref refs/kovo/tip "$1"
git checkout --quiet --force --detach "$1" --
clean_tree
[ "$(git rev-parse 'HEAD^{tree}')" = "$2" ] && [ -z "$(git status --porcelain)" ] || no "the VM does not hold tree $2"
git -c gc.autoDetach=false gc --auto --quiet
pinned_node
lock="$(cat package-lock.json worker/package-lock.json | sha256sum)"
if [ "$(cat "$base/installed" 2>/dev/null)" != "$lock" ]; then
  rm -f "$base/installed"
  npm ci --ignore-scripts --no-audit --no-fund >&2
  npm ci --prefix worker --ignore-scripts --no-audit --no-fund >&2
  echo "$lock" >"$base/installed"
fi
mkdir -p "$tmp"
exit ${DONE_EXIT}`

/** `$1` the tree, `$2` the group, `$3` the suite, `$4..` its images. */
const SUITE_SH = `${VM_HEAD_SH}
tree="$1" group="$2"; shift 2
cd "$repo"
[ "$(git rev-parse 'HEAD^{tree}')" = "$tree" ] && git --no-optional-locks diff --quiet HEAD || no "the VM no longer holds tree $tree"
pinned_node
export ${GROUP_ENV}="$group" TMPDIR="$tmp" KOVO_TMPDIR="$tmp" KOVO_STATE_DIR="$tmp/state" KOVO_DATA_DIR="$tmp/data"
export ${ROW_TOOL_DEADLINE_ENV}=$(( EPOCHSECONDS + ${KERNEL_REVIEW_CHILD_TIMEOUT_MS / 1000} ))
suite="$1"; shift
rc=0; bash -c ${shellQuote(RUN_SUITE)} merge-docker-suite "$suite" 0 0 "$@" || rc=$?
case "$rc" in
  0) exit ${DONE_EXIT} ;;
  1) exit ${SUITE_FAILED_EXIT} ;;
  ${SUITE_TIMED_OUT_EXIT}) exit ${SUITE_TIMED_OUT_EXIT} ;;
  *) exit ${INFRA_FAULT_EXIT} ;;
esac`

// --- on the Mac (sh) ------------------------------------------------------------------------------------------

const MAC_HEAD_SH = 'PATH="/opt/homebrew/bin:/usr/local/bin:$PATH"; export PATH'
const inVm = (vm: string, script: string, args: readonly string[]): string =>
  ['limactl', 'shell', '--workdir', '/', vm, 'bash', '-c', script, 'kovo', ...args]
    .map(shellQuote)
    .join(' ')

/** What a hold and the session that ends it share. `.group`: whose VM it is; `.pid`: the shell of a group's hold. */
const vmHead = (vm: string, group: string): string => `${MAC_HEAD_SH}
vm=${shellQuote(vm)} group=${shellQuote(group)} dir="$HOME/.cache/kovo"
log="$dir/docker-vm-$vm.log" mine="$dir/docker-vm-$vm.group"
state() { limactl list --format '{{.Status}}' "$vm"; }
owner() { cat "$mine" 2>/dev/null; }
${END_HOLD_SH}`

/** End the hold of group `$1`, if it still runs: no command of it follows. Its pid may be another process's by now. */
const END_HOLD_SH = `end_hold() {
  pid="$(cat "$dir/docker-hold-$1.pid" 2>/dev/null)" || return 0
  case "$(ps -ww -o command= -p "$pid")" in *"$1"*) kill -s KILL "$pid" ;; esac
  rm -f "$dir/docker-hold-$1.pid"
}`

/** Its own CI goes first, as before a test shard. An unknown name is refused: `limactl start` would make a VM of it. */
const holdScript = (vm: string, group: string): string => `${vmHead(vm, group)}
trap '' HUP PIPE
mkdir -p "$dir"
echo "$$" >"$dir/docker-hold-$group.pid"
trap 'rm -f "$dir/docker-hold-$group.pid"' EXIT
${CI_BUSY_SH}
no() { echo "${REFUSED}$*"; echo ${DONE}; exit ${INFRA_FAULT_EXIT}; }
[ "$ci" = 1 ] || no "the Mac's own CI runs, or cannot tell ($ci)"
limactl list --quiet 2>/dev/null | grep -qxF -e "$vm" || no "the Mac has no VM $vm"
last="$(owner)"
[ -z "$last" ] || end_hold "$last"
echo "$group" >"$mine"
stop() { limactl stop "$vm" || limactl stop --force "$vm"; }
begin() {
  [ "$(state)" != Running ] || stop || return
  limactl start --tty=false "$vm" && ${inVm(vm, CLEAN_SH, [''])}
}
finish() {
  ${inVm(vm, CLEAN_SH, [group])}
  stop
  [ "$(state)" = Stopped ] && rm -f "$mine"
}
if begin >"$log" 2>&1 </dev/null; then echo ${READY}; cat >/dev/null
else echo "${REFUSED}the VM did not start: $(tail -n 1 "$log")"
fi
if finish >>"$log" 2>&1 </dev/null; then echo ${DONE}; fi`

/** Ends the group's hold, which hangs or has lost its line, and stops the VM if it is still this group's. */
const stopScript = (vm: string, group: string): string => `${vmHead(vm, group)}
end_hold "$group"
if [ "$(owner)" = "$group" ]; then
  limactl stop --force "$vm" >>"$log" 2>&1 </dev/null
  now="$(state 2>/dev/null)"
  [ "$now" = Stopped ] || { echo "${LEFT}$now"; exit ${INFRA_FAULT_EXIT}; }
fi
echo ${DONE}`

// --- here ------------------------------------------------------------------------------------------------------

export interface Commit {
  readonly repo: string
  readonly tip: string
  readonly tree: string
  readonly base: string
}
interface Ended {
  /** null: killed, or it never started. */
  readonly code: number | null
  readonly stdout: string
  /** stdout and stderr, in the order they came. */
  readonly text: string
}
/** `broken`: the session ended without a code of ours, so the Mac or its VM may be gone. */
export type VmSuite =
  | { readonly kind: 'passed' }
  | { readonly kind: 'failed' | 'timed_out'; readonly text: string }
  | { readonly kind: 'no_verdict'; readonly broken: boolean; readonly text: string }

export interface MacVm {
  /** null once the VM runs, clean; else why it cannot be used. */
  readonly ready: Promise<string | null>
  /** null once the commit is there, its packages too; else why not. */
  sendTree(commit: Commit): Promise<string | null>
  runSuite(commit: Commit, suite: string, images: readonly string[]): Promise<VmSuite>
  /** Cleans and stops the VM; resolves once the Mac is done with it, or cannot be reached: to which of them, in words. */
  close(): Promise<string>
}

const lastLine = (text: string) => text.trim().split('\n').at(-1) ?? ''

/** What `work` gives; null once it took longer than a suite may. */
async function inTime<T extends object>(work: Promise<T>): Promise<T | null> {
  let timer: NodeJS.Timeout | undefined
  const late = new Promise<null>(resolve => {
    timer = setTimeout(() => resolve(null), KERNEL_REVIEW_CHILD_TIMEOUT_MS)
  })
  try {
    return await Promise.race([work, late])
  } finally {
    clearTimeout(timer)
  }
}

function ended(child: ChildProcess): Promise<Ended> {
  let [stdout, text] = ['', '']
  child.stdout?.setEncoding('utf8').on('data', (s: string) => ((stdout += s), (text += s)))
  child.stderr?.setEncoding('utf8').on('data', (s: string) => (text += s))
  return new Promise(resolve => {
    child.once('error', err => resolve({ code: null, stdout, text: `${text}${err.message}` }))
    child.once('close', code => resolve({ code, stdout, text }))
  })
}

/** What `commit` has that `has` lacks, as a pack. A commit the VM has and this repository does not is no help. */
function packFor({ repo, tip, base }: Commit, has: readonly string[]): ChildProcess {
  const child = spawn(
    'git',
    ['-C', repo, 'pack-objects', '--revs', '--thin', '--stdout', '--delta-base-offset', '-q'],
    { stdio: ['pipe', 'pipe', 'inherit'] },
  )
  child.stdin?.on('error', () => {}) // it ended early: its exit code says so
  child.stdin?.end([tip, base, ...has.map(sha => `^${sha}`), ''].join('\n'))
  return child
}

/** Start the VM `vm` on `host` for one group. `stop` ends every session but the hold, which `close` ends. */
export function openVm(host: string, vm: string, stop: AbortSignal): MacVm {
  const session = sshSession({ kind: 'tests-only', asksCi: true }, process.env)
  const group = randomBytes(8).toString('hex')
  const ssh = (script: string, detached: boolean): ChildProcess =>
    spawn(
      process.env.KOVO_SSH_BIN || 'ssh',
      [
        // A connection of its own: killing it ends this session and no other.
        ...['-o', 'ControlMaster=no', '-o', 'ControlPath=none', ...SSH_KEEPALIVE_OPTS],
        ...[...session.opts, ...sshConnectArgs(DEFAULT_SSH_TIMEOUT_MS), '--', host, script],
      ],
      { env: session.env, stdio: ['pipe', 'pipe', 'pipe'], detached },
    )
  /** The end of a session, which is killed when it takes too long. */
  const endInTime = async (child: ChildProcess): Promise<Ended> => {
    const end = ended(child)
    if ((await inTime(end)) === null) child.kill('SIGKILL')
    return end
  }
  /** One command in the VM, for at most the time a suite has on a worker. */
  const run = async (script: string, args: readonly string[], input: Readable | null) => {
    const child = ssh(lowestPriorityScript(`${MAC_HEAD_SH}; exec ${inVm(vm, script, args)}`), false)
    child.stdin?.on('error', () => {}) // the command ended without reading it all: its exit code says so
    if (input) input.pipe(child.stdin!)
    else child.stdin?.end()
    const kill = () => void child.kill('SIGKILL')
    stop.addEventListener('abort', kill)
    if (stop.aborted) kill()
    const end = await endInTime(child)
    stop.removeEventListener('abort', kill)
    return end
  }

  // In a process group of its own: whatever ends this process's group, the Mac still sees the end of the input.
  const hold = ssh(lowestPriorityScript(holdScript(vm, group)), true)
  hold.stdin?.on('error', () => {})
  const over = ended(hold)
  const begun = new Promise<string | null>(resolve => {
    let said = ''
    hold.stdout?.on('data', (s: string) => {
      said += s
      for (const line of said.split('\n').slice(0, -1))
        if (line === READY) resolve(null)
        else if (line.startsWith(REFUSED)) resolve(line.slice(REFUSED.length))
    })
    void over.then(({ text }) => resolve(lastLine(text) || 'the Mac gave no answer'))
    const stopped = () => resolve('the check was stopped')
    stop.addEventListener('abort', stopped)
    if (stop.aborted) stopped()
  })
  let hangs = false
  const ready = inTime(begun.then(why => ({ why }))).then(got => {
    if (got) return got.why
    hangs = true
    return 'the VM did not start in time'
  })
  return {
    ready,
    async close() {
      hold.stdin?.end()
      const end = hangs ? null : await inTime(over)
      if (end?.stdout.split('\n').includes(DONE)) return 'the Mac is done with the VM'
      const how = end ? 'its session broke off' : 'its session hung'
      // Detached as the hold is, and `stop` does not end it: it is what gives the Mac back.
      const last = ssh(lowestPriorityScript(stopScript(vm, group)), true)
      last.stdin?.on('error', () => {})
      last.stdin?.end()
      const { stdout, text } = await endInTime(last)
      hold.kill('SIGKILL')
      await over
      const words = stdout.split('\n')
      if (words.includes(DONE)) return `the Mac is done with the VM, stopped by force: ${how}`
      const left = words.find(l => l.startsWith(LEFT))
      if (left !== undefined)
        return `the Mac did not stop the VM (${left.slice(LEFT.length)}), the next group does: ${how}`
      return `the Mac cannot be reached (${lastLine(text) || 'no answer in time'}): ${how}`
    },
    async sendTree(commit) {
      const has = await run(HAS_SH, [], null)
      const shas = has.stdout.split('\n').filter(l => SHA_RE.test(l))
      const known = await Promise.all(
        shas.map(async sha => {
          const args = ['-C', commit.repo, 'cat-file', '-e', `${sha}^{commit}`]
          const { code } = await ended(spawn('git', args, { stdio: ['ignore', 'pipe', 'pipe'] }))
          return code === 0 ? [sha] : []
        }),
      )
      const pack = packFor(commit, known.flat())
      const packed = new Promise<number | null>(resolve => {
        pack.once('error', () => resolve(null))
        pack.once('close', resolve)
      })
      const sent = await run(TREE_SH, [commit.tip, commit.tree, commit.base], pack.stdout)
      pack.stdout?.destroy() // a command that ended early leaves the rest of the pack unread
      if (sent.code !== DONE_EXIT) return lastLine(sent.text) || `exit ${sent.code}`
      return (await packed) === 0 ? null : 'git pack-objects failed'
    },
    async runSuite(commit, suite, images) {
      const { code, text } = await run(SUITE_SH, [commit.tree, group, suite, ...images], null)
      switch (code) {
        case DONE_EXIT:
          return { kind: 'passed' }
        case SUITE_FAILED_EXIT:
          return { kind: 'failed', text }
        case SUITE_TIMED_OUT_EXIT:
          return { kind: 'timed_out', text }
        default:
          return { kind: 'no_verdict', broken: code !== INFRA_FAULT_EXIT, text }
      }
    },
  }
}
