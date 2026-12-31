// Linux runtime host bedrock: Kovo-owned paths and the injected-`ctx` process / file helpers shared by the rootless
// Docker engine (`linux.mjs`) and its one-time root fixes (`linux-root-fixes.mjs`).
import { join } from 'node:path'
import { canonicalPath } from '../path-containment.mjs'
import { userDockerConfigDir } from './docker-registry-logins.mjs'

/** @typedef {import('./linux.mjs').RuntimeCtx} RuntimeCtx */

export const RESUME_COMMAND = 'kovo setup --json'
export const SERVICE_NAME = 'kovo-docker.service'
/** The slice of the engine's containers. No `-` in the name: that would put it in another slice, which a shutdown stops with it. */
export const LAB_SLICE = 'kovodocker.slice'
export const APPARMOR_PROFILE_NAME = 'kovo-rootlesskit'

const ARCH_ALIASES = Object.freeze({ x86_64: 'x86_64', amd64: 'x86_64', aarch64: 'aarch64', arm64: 'aarch64' })

export const QUERY_TIMEOUT_MS = 10_000

/**
 * `path` with every symlink followed; missing folders at its end stay as named. A path that cannot be followed (a dangling
 * link) comes back as given: the file operation that uses it then says what is wrong.
 * @param {string} path @returns {string}
 */
export function realPath(path) {
  const real = canonicalPath(path)
  return real.kind === 'resolved' ? real.path : path
}

/**
 * All Kovo-owned paths, derived from `ctx.homedir`. Everything under `~/.kovo` is a real path, because these paths go to
 * dockerd, containerd and AppArmor, which refuse or never match one that contains a symlink (Fedora Silverblue's `/home` is
 * a link to `var/home`).
 * @param {string} home @param {Record<string, string | undefined>} [env] `DOCKER_CONFIG` source (default: the process env)
 */
export function linuxPaths(home, env) {
  const kovo = realPath(join(home, '.kovo'))
  const root = realPath(join(kovo, 'runtime', 'docker'))
  const run = join(kovo, 'run')
  return {
    root,
    /** `root` with the symlinks of the home path still in it: an older Kovo started its engine under this name. */
    rootAsGiven: join(home, '.kovo', 'runtime', 'docker'),
    /** The user's own docker config dir (`$DOCKER_CONFIG`, else `~/.docker`), read (never written) for registry logins. */
    userDockerConfig: userDockerConfigDir(home, env),
    bin: join(root, 'bin'),
    docker: join(root, 'bin', 'docker'),
    rootlesskit: join(root, 'bin', 'rootlesskit'),
    dockerd: join(root, 'bin', 'dockerd'),
    dockerdRootless: join(root, 'bin', 'dockerd-rootless.sh'),
    pluginDir: join(root, 'cli-plugins'),
    compose: join(root, 'cli-plugins', 'docker-compose'),
    buildx: join(root, 'cli-plugins', 'docker-buildx'),
    dataRoot: join(root, 'data'),
    /** Engine data an uninstall is deleting: no engine ever starts on half of it. */
    removedData: join(root, 'removed-data'),
    /** An empty data folder, to find out whether the engine starts without its data (`linux-engine-data.mjs`). */
    trialData: join(root, 'trial-data'),
    downloads: join(root, 'downloads'),
    manifest: join(root, 'install.json'),
    run,
    pidfile: join(run, 'dockerd.pid'),
    /** Held by the one command that looks for, starts or repairs the engine. */
    engineLock: join(run, 'dockerd-start.lock'),
    /** RootlessKit's own folder while the engine runs ({@link oneEngineEnv}). */
    rootlesskitState: join(run, 'rootlesskit'),
    /** The background dockerd's XDG_RUNTIME_DIR (its socket's dir), written beside the pidfile. */
    engineDir: join(run, 'dockerd.runtime-dir'),
    xdgFallback: join(run, 'xdg-runtime'),
    enableScript: join(run, 'enable-sandbox.sh'),
    /** Empty until that script ends, which then appends its exit code. */
    enableEnded: join(run, 'enable-sandbox.ended'),
    /** `<manager>:<package>` lines the root script appends for each package it really added. */
    rootLedger: join(run, 'root-packages.txt'),
    /** The user Kovo asked an admin to add to the kvm group. */
    kvmGroupAsked: join(run, 'kvm-group-asked'),
    lingerMarker: join(run, 'linger-enabled-by-kovo'),
    /** The folders for {@link unit} and {@link unitLink} that Kovo made, one per line. */
    unitFoldersMade: join(run, 'systemd-folders-by-kovo'),
    /** Inside WSL 2 (`wsl-guest.mjs`): the keeper's script, the mark of `kovo down`, and what setup last said about it. */
    wslKeeper: join(run, 'wsl-keeper.sh'),
    wslKeeperOff: join(run, 'wsl-keeper.off'),
    wslKeeperTold: join(run, 'wsl-keeper.told'),
    uninstallRootScript: join(home, '.kovo-uninstall-root.sh'),
    dockerdLog: join(kovo, 'logs', 'dockerd.log'),
    unit: join(home, '.config', 'systemd', 'user', SERVICE_NAME),
    /** The slice its containers run in, and the script that stops the labs before the engine (`linux-lab-shutdown.mjs`). */
    sliceUnit: join(home, '.config', 'systemd', 'user', LAB_SLICE),
    labsScript: join(root, 'bin', 'kovo-labs'),
    /** Ends the containers that the last engine left running (`linux-left-containers.mjs`). */
    leftScript: join(root, 'bin', 'kovo-left-containers'),
    /** The containers that script stopped and still has to start again. */
    labsToStart: join(run, 'labs-to-start'),
    /** Kovo turned the engine's service off, and the stop after that may have been interrupted: its next start turns it on again. */
    serviceOff: join(run, 'dockerd-service.off'),
    /** The stop times of the containers that ran when that script began, from then until the next start (`stop-wait.mjs`). */
    stopTimes: join(run, 'container-stop-times'),
    /** What `systemctl --user enable` makes: the link that starts the unit with the user manager. */
    unitLink: join(home, '.config', 'systemd', 'user', 'default.target.wants', SERVICE_NAME),
  }
}

/** Does this `/proc/<pid>/cmdline` name Kovo's engine folder? @param {ReturnType<typeof linuxPaths>} p @param {string} cmdline */
export const isKovoEngine = (p, cmdline) => cmdline.includes(p.root) || cmdline.includes(p.rootAsGiven)

/** The longest path of a unix socket (`sun_path`, without its NUL), and the longest name RootlessKit gives one in its folder. */
const SOCKET_PATH_BYTES = 107
const ROOTLESSKIT_SOCKET = 'gvisortapvsock/tap.sock'

/**
 * The environment that makes a second engine on Kovo's data impossible, whoever starts it: RootlessKit holds a kernel lock in its
 * state folder as long as the engine runs, and ends when another one has it. By default that folder is in the runtime dir, and two
 * engines can have two of those (a login, lingering). A home with a very long path has no room for RootlessKit's sockets: there
 * only the look at the processes is left (`assertDataFree` in `linux-engine-folder.mjs`).
 * @param {ReturnType<typeof linuxPaths>} p @returns {Record<string, string>}
 */
export const oneEngineEnv = ({ rootlesskitState: dir }) =>
  (Buffer.byteLength(join(dir, ROOTLESSKIT_SOCKET)) > SOCKET_PATH_BYTES ? {} : { DOCKERD_ROOTLESS_ROOTLESSKIT_STATE_DIR: dir })

/** The environment of a docker client that asks the engine at `endpoint`; null: the client's own default. */
export function engineEnv(ctx, endpoint) {
  const env = { ...ctx.env }
  if (endpoint !== null) {
    env.DOCKER_HOST = endpoint
    delete env.DOCKER_CONTEXT
  }
  return env
}

/** POSIX single-quote for the human-facing script and commands. */
export function shQuote(s) {
  return /^[\w@%+=:,./-]+$/.test(s) ? s : `'${s.replaceAll("'", `'"'"'`)}'`
}

export async function exists(ctx, path) {
  try {
    await ctx.fs.access(path)
    return true
  } catch {
    return false
  }
}

/**
 * What `read` finds; null when it is missing or closed to this user, or is in the /proc of a process that just ended.
 * @template T @param {() => Promise<T>} read @returns {Promise<T | null>}
 */
async function orNull(read) {
  try {
    return await read()
  } catch (err) {
    // ESRCH: the process ended between the open and the read of its /proc file. EPERM: a /proc mounted with `hidepid=1` closes
    // the files of other users' processes this way.
    if (['ENOENT', 'EACCES', 'EPERM', 'ESRCH'].includes(err?.code)) return null
    throw err
  }
}

/** The text of `path`, or null ({@link orNull}). */
export const readOrNull = (ctx, path) => orNull(() => ctx.fs.readFile(path, 'utf8'))

/**
 * Where the environment of the program in process `pid` ends in memory: '0' while the kernel still sets the program up. Null when
 * the process shows this user no program: it has ended, or it is the kernel's or another user's.
 * @param {Pick<RuntimeCtx, 'fs'>} ctx @param {string} pid @returns {Promise<string | null>}
 */
async function programSetUp(ctx, pid) {
  if ((await orNull(() => ctx.fs.readlink(`/proc/${pid}/exe`))) === null) return null
  const stat = await readOrNull(ctx, `/proc/${pid}/stat`)
  // `env_end` is field 51. `comm` (field 2) may hold spaces and parentheses, so count from its last `)`.
  return stat?.slice(stat.lastIndexOf(')') + 2).split(' ')[48] ?? null
}

/**
 * The command line of process `pid`, '' when it has ended and is not collected yet. A live process has an empty one too while it
 * starts a program (`exec`), and on a busy computer that takes long: it is read again until the program is set up, because
 * "empty" must never pass for "ended". Fails as the read of the file does.
 * @param {Pick<RuntimeCtx, 'fs'>} ctx @param {string} pid @returns {Promise<string>}
 */
export async function commandLine(ctx, pid) {
  let before = '0'
  for (;;) {
    const cmdline = await ctx.fs.readFile(`/proc/${pid}/cmdline`, 'utf8')
    if (cmdline !== '') return cmdline
    const now = await programSetUp(ctx, pid)
    // The same program before and after an empty read: it was started without any argument.
    if (now === null || (now !== '0' && now === before)) return cmdline
    before = now
  }
}

/** {@link commandLine}; null when the process is gone or closed to this user. @param {Pick<RuntimeCtx, 'fs'>} ctx @param {string} pid */
export const commandLineOrNull = (ctx, pid) => orNull(() => commandLine(ctx, pid))

/**
 * {@link commandLine} for a shell script, also one in the guest of Kovo's VM: `command_line <pid>` says it with a space between two
 * arguments, and nothing for a process that is gone.
 */
export const COMMAND_LINE = `command_line() {
  before=0
  while line=$(tr '\\0' ' ' <"/proc/$1/cmdline") && [ -z "$line" ] && readlink "/proc/$1/exe" >/dev/null; do
    now=$(sed 's/.*) //' "/proc/$1/stat" | cut -d ' ' -f 49)
    [ "$now" = 0 ] || [ "$now" != "$before" ] || break
    before=$now
  done
  echo "\${line% }"
}`

/** The names in directory `path`; none when it is missing or unreadable. @param {RuntimeCtx} ctx @param {string} path */
export async function listDir(ctx, path) {
  try {
    return await ctx.fs.readdir(path)
  } catch (err) {
    if (['ENOENT', 'EACCES', 'EPERM'].includes(err?.code)) return []
    throw err
  }
}

/**
 * Write a script as another file: a shell reads its script while that runs, so one under way, of an older Kovo, would go on with
 * lines from the middle of the new text.
 * @param {RuntimeCtx} ctx @param {string} path @param {string} text
 */
export async function writeScript(ctx, path, text) {
  const written = `${path}.new`
  await ctx.fs.writeFile(written, text, { mode: 0o755 })
  await ctx.fs.chmod(written, 0o755)
  await ctx.fs.rename(written, path)
}

export async function run(ctx, cmd, args, env = ctx.env) {
  return ctx.exec(cmd, args, { env, timeoutMs: QUERY_TIMEOUT_MS })
}

/**
 * `PATH` plus the system admin dirs, where iptables and nft live: a non-root user's PATH often lacks them.
 * @param {RuntimeCtx} ctx @returns {string}
 */
export const systemPath = ctx => `${ctx.env.PATH || '/usr/bin:/bin'}:/usr/sbin:/sbin`

/**
 * Where `name` is installed, null when it is not. Looks through {@link systemPath}, the same dirs Kovo's dockerd searches.
 * @param {Pick<RuntimeCtx, 'exec' | 'env'>} ctx @param {string} name @returns {Promise<string | null>}
 */
export async function commandPath(ctx, name) {
  const found = await run(ctx, 'sh', ['-c', 'command -v "$1"', 'sh', name], { ...ctx.env, PATH: systemPath(ctx) })
  return found.code === 0 ? found.stdout.trim() : null
}

/** Is `name` installed? */
export const hasCommand = async (ctx, name) => (await commandPath(ctx, name)) !== null

export async function identity(ctx) {
  const [uid, user] = await Promise.all([run(ctx, 'id', ['-u']), run(ctx, 'id', ['-un'])])
  if (uid.code !== 0 || user.code !== 0) throw new Error(`id failed: ${uid.stderr || user.stderr}`.trim())
  return { uid: uid.stdout.trim(), user: user.stdout.trim() }
}

/** The rootless engine's runtime dir: `$XDG_RUNTIME_DIR`, else `/run/user/<uid>`, else a Kovo-owned dir. */
export async function runtimeDir(ctx, uid) {
  const xdg = ctx.env.XDG_RUNTIME_DIR?.trim()
  if (xdg) return xdg
  const systemDir = `/run/user/${uid}`
  return (await exists(ctx, systemDir)) ? systemDir : linuxPaths(ctx.homedir).xdgFallback
}

/** The distro's own `ID`, then the `ID_LIKE` families it names, closest first; empty without an os-release file. */
export async function distroIds(ctx) {
  const text = (await readOrNull(ctx, '/etc/os-release')) ?? (await readOrNull(ctx, '/usr/lib/os-release')) ?? ''
  const value = key => new RegExp(`^${key}=(["']?)(.*)\\1\\s*$`, 'm').exec(text)?.[2] ?? ''
  return `${value('ID')} ${value('ID_LIKE')}`.split(/\s+/).filter(Boolean)
}

export async function linuxArch(ctx) {
  const res = await run(ctx, 'uname', ['-m'])
  return ARCH_ALIASES[res.stdout.trim()] ?? null
}
