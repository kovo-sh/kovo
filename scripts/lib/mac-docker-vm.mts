/**
 * The Linux VM (Lima) of a Mac, for one group of Docker suites (mac-docker-group.mts): every ssh and `limactl` command of it.
 *
 *   - Hold (`openVm`): one ssh session that starts the VM, cleans it and then waits for the end of its input. At that end it
 *     cleans again and stops the VM. The end comes when the group is done, and just as well when this process is killed or
 *     the line is cut, so a check that was killed hard is cleaned up without anyone asking. A VM that still runs when a
 *     group starts is stopped first. A hold that another group has followed leaves the VM alone (`.group`).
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

/** Its own CI goes first, as before a test shard. An unknown name is refused: `limactl start` would make a VM of it. */
const holdScript = (vm: string, group: string): string => `${MAC_HEAD_SH}
${CI_BUSY_SH}
no() { echo "${REFUSED}$*"; exit ${INFRA_FAULT_EXIT}; }
[ "$ci" = 1 ] || no "the Mac's own CI runs, or cannot tell ($ci)"
vm=${shellQuote(vm)} group=${shellQuote(group)}
limactl list --quiet 2>/dev/null | grep -qxF -e "$vm" || no "the Mac has no VM $vm"
trap '' HUP PIPE
mkdir -p "$HOME/.cache/kovo"
log="$HOME/.cache/kovo/docker-vm-$vm.log" mine="$HOME/.cache/kovo/docker-vm-$vm.group"
echo "$group" >"$mine"
stop() { limactl stop "$vm" || limactl stop --force "$vm"; }
begin() {
  [ "$(limactl list --format '{{.Status}}' "$vm")" != Running ] || stop || return
  limactl start --tty=false "$vm" && ${inVm(vm, CLEAN_SH, [''])}
}
finish() {
  [ "$(cat "$mine")" = "$group" ] || return 0
  ${inVm(vm, CLEAN_SH, [group])}
  stop && rm -f "$mine"
}
if begin >"$log" 2>&1 </dev/null; then echo ${READY}; cat >/dev/null
else echo "${REFUSED}the VM did not start: $(tail -n 1 "$log")"
fi
finish >>"$log" 2>&1 </dev/null`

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
  /** Cleans and stops the VM; resolves once the Mac is done with it, or cannot be reached. */
  close(): Promise<void>
}

const lastLine = (text: string) => text.trim().split('\n').at(-1) ?? ''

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
  /** One command in the VM, for at most the time a suite has on a worker. */
  const run = async (script: string, args: readonly string[], input: Readable | null) => {
    const child = ssh(lowestPriorityScript(`${MAC_HEAD_SH}; exec ${inVm(vm, script, args)}`), false)
    child.stdin?.on('error', () => {}) // the command ended without reading it all: its exit code says so
    if (input) input.pipe(child.stdin!)
    else child.stdin?.end()
    const kill = () => void child.kill('SIGKILL')
    const timer = setTimeout(kill, KERNEL_REVIEW_CHILD_TIMEOUT_MS)
    stop.addEventListener('abort', kill)
    if (stop.aborted) kill()
    const end = await ended(child)
    clearTimeout(timer)
    stop.removeEventListener('abort', kill)
    return end
  }

  // In a process group of its own: whatever ends this process's group, the Mac still sees the end of the input.
  const hold = ssh(lowestPriorityScript(holdScript(vm, group)), true)
  hold.stdin?.on('error', () => {})
  const over = ended(hold)
  const ready = new Promise<string | null>(resolve => {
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
  return {
    ready,
    async close() {
      hold.stdin?.end()
      await over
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
