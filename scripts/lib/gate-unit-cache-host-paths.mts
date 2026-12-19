/**
 * Gate unit host paths (GATE-CACHE-S2b-4): the outside-tree reads and non-node children a traced unit may make
 * without becoming uncacheable, each sound for a stated reason, and nothing else (every other path still taints).
 *
 *   keyed:    `/proc/version` (the running kernel build) is a host fact: the trace records that it was read and the
 *             host re-reads it at merge and again at lookup (like a spawned binary's `--version`).
 *   runtime:  `/proc/meminfo` and the `/proc/self` (= `/proc/<own pid>`) leaves below report this process / host
 *             runtime, the same facts `os.freemem()`, `process.memoryUsage()`, `process.argv` or `process.execPath`
 *             expose untraced; plus a metadata probe (`stat` / `exists` / `realpath`, never a listing) of the
 *             `/dev/shm` mount point itself.
 *   link:     `/proc/self/fd/<n>[/rest]` reads through a descriptor whose own `open` was traced: it is classified as
 *             the path the descriptor points at (a pipe / socket / anon inode target taints).
 *   Fail closed: `/proc/self/environ` (the env is traced per var), `cwd`, `root`, `task`, `mem`, any other
 *   `/proc/<pid>`, `/dev/shm/<file>` and every other outside-tree path.
 *
 * Non-node children (`admitGit`, `admitFlock`): a `git` confined to the unit's own dirs, where the first `-C`s set the
 * directory git starts from; `flock` only in its fd form (`flock [-nsxuwE…] <fd>`), which runs no command.
 *
 * Loaded by the tracer in every traced process: `node:` builtins only.
 */
import { createHash } from 'node:crypto'
import { readFileSync } from 'node:fs'
import { isAbsolute, join, resolve as resolvePath, sep } from 'node:path'

/** This module: loaded by the tracer before any resolve hook, so the root tracer notes it as an input itself. */
export const HOST_PATHS_HREF = import.meta.url.replace(/[?#].*$/, '')

/** Host facts a unit may read, keyed by their bytes (re-derived by the host, never trusted from the trace). */
export const HOST_FACTS = ['/proc/version'] as const
export type HostFact = (typeof HOST_FACTS)[number]
export const isHostFact = (x: unknown): x is HostFact => HOST_FACTS.some(f => f === x)

/** How the traced call touches the path: a metadata probe, or its contents / listing. */
export type ReadOp = 'probe' | 'read'

export type HostPath =
  | { readonly kind: 'keyed'; readonly fact: HostFact }
  | { readonly kind: 'runtime' }
  | { readonly kind: 'link'; readonly link: string; readonly rest: string }
  | { readonly kind: 'none' }

const RUNTIME: HostPath = { kind: 'runtime' }
const NONE: HostPath = { kind: 'none' }
/** `/proc/self/<leaf>` files that report this process's own runtime state. */
const RUNTIME_SELF_LEAVES: ReadonlySet<string> = new Set([
  'stat',
  'statm',
  'status',
  'limits',
  'cgroup',
  'mountinfo',
  'mounts',
  'maps',
  'smaps_rollup',
  'cmdline',
  'io',
  'comm',
  'exe',
])

/** The host-path class of the normalized absolute outside-tree path `abs`, read by process `pid` via `op`. */
export function hostPath(abs: string, pid: number, op: ReadOp): HostPath {
  if (abs === '/dev/shm') return op === 'probe' ? RUNTIME : NONE
  if (abs === '/proc/meminfo') return RUNTIME
  if (isHostFact(abs)) return { kind: 'keyed', fact: abs }
  const [empty, proc, who, leaf, ...rest] = abs.split('/')
  if (empty !== '' || proc !== 'proc' || (who !== 'self' && who !== String(pid))) return NONE
  if (leaf === undefined) return op === 'probe' ? RUNTIME : NONE
  const fd = rest[0]
  if (leaf === 'fd' && fd !== undefined && /^\d+$/.test(fd))
    return { kind: 'link', link: `/proc/self/fd/${fd}`, rest: rest.slice(1).join('/') }
  if (leaf === 'ns' && rest.length === 1) return RUNTIME
  return rest.length === 0 && RUNTIME_SELF_LEAVES.has(leaf) ? RUNTIME : NONE
}

/** What a `link` host path reads: the descriptor's target joined with the rest (null: a pipe / socket / anon inode
 * target such as `pipe:[N]`, or a closed descriptor, has no path to classify). */
export function fdLinkTarget(
  readlink: (p: string) => string,
  host: Extract<HostPath, { kind: 'link' }>,
): string | null {
  let target: string
  try {
    target = readlink(host.link)
  } catch (err) {
    const code = (err as NodeJS.ErrnoException).code
    if (code === 'ENOENT' || code === 'EBADF') return null
    throw err
  }
  if (!isAbsolute(target)) return null
  return host.rest === '' ? target : join(target, host.rest)
}

/** The current digest of host fact `fact` (`absent` where the host has none, e.g. no procfs). */
export function hostFactDigest(fact: HostFact): string {
  try {
    return createHash('sha256').update(readFileSync(fact)).digest('hex')
  } catch (err) {
    if ((err as NodeJS.ErrnoException).code === 'ENOENT') return 'absent'
    throw err
  }
}

export const under = (abs: string, dirs: readonly string[]): boolean =>
  dirs.some(d => abs === d || abs.startsWith(d.endsWith(sep) ? d : d + sep))

/** A path `p` git may touch: inside the unit's own dirs, or the null device. */
const gitPathOwned = (p: string, own: readonly string[]): boolean =>
  !isAbsolute(p) || p === '/dev/null' || under(p, own)

/**
 * A git arg or `GIT_*` env value confined to the unit's own dirs (fail closed: anything git might read elsewhere
 * rejects, so the unit re-runs instead of hitting a key that misses an input):
 *   - no `..` path step: no `=` / `:` / `/` / whitespace separated piece ends in `..`, which also catches a value glued
 *     to its option (`-O../f`); a revision range `a..b` is one piece and stays admitted;
 *   - no URL-form remote (`scheme://`, `scheme::`); a `file:` URL counts as its path;
 *   - no scp-form remote: git reads `host:path` (a colon before any slash) as an ssh remote, so such a part rejects;
 *   - no absolute path outside them and no `~` path git would expand, also after a glued option (`-O/abs`, `-O~/x`);
 *     `=`, `:` and whitespace separate paths in `--opt=path`, path lists and commands.
 */
export function gitTokenOwned(token: string, own: readonly string[]): boolean {
  if (token.split(/[=\s:/]/).some(piece => piece.endsWith('..'))) return false
  return token.split(/[=\s]/).every(part => {
    if (/^[A-Za-z][\w+.-]*:(\/\/|:)/.test(part) || part.startsWith('file:')) {
      const url = URL.parse(part)
      return url?.protocol === 'file:' && url.host === '' && under(url.pathname, own)
    }
    const colon = part.indexOf(':')
    const slash = part.indexOf('/')
    if (colon >= 0 && (slash < 0 || colon < slash)) return false
    const glued = part.startsWith('-') ? part.replace(/^-[^/~]*/, '') : part
    return [part, glued].every(v =>
      v.split(':').every(p => !p.startsWith('~') && gitPathOwned(p, own)),
    )
  })
}

/** Git global options that take the next argument as their value. */
const GIT_VALUE_OPTS: ReadonlySet<string> = new Set([
  '-c',
  '-C',
  '--git-dir',
  '--work-tree',
  '--namespace',
  '--config-env',
])

/** The directory git starts in: `cwd` moved by every `-C <path>` among the global options (before the command). */
export function gitStartDir(cwd: string, args: readonly string[]): string {
  let at = resolvePath(cwd)
  for (let i = 0; i < args.length; i++) {
    const a = args[i] as string
    if (!a.startsWith('-')) break
    if (!GIT_VALUE_OPTS.has(a)) continue
    const v = args[++i]
    if (v === undefined) break
    if (a === '-C') at = resolvePath(at, v)
  }
  return at
}

/** `git <args>` from `cwd` under `env` touches only the unit's own dirs. */
export function admitGit(
  args: readonly string[],
  cwd: string,
  env: Readonly<Record<string, string | undefined>>,
  own: readonly string[],
): boolean {
  return (
    under(gitStartDir(cwd, args), own) &&
    args.every(a => gitTokenOwned(a, own)) &&
    // `GIT_DIR` / `GIT_WORK_TREE` (any `GIT_*` value) relocate the repository exactly like a path arg.
    Object.entries(env).every(([k, v]) => !k.startsWith('GIT_') || gitTokenOwned(v ?? '', own))
  )
}

/** `flock` fd-form flags without a value: none runs a command or names a file. */
const FLOCK_FD_FLAGS: ReadonlySet<string> = new Set([
  '-n',
  '--nb',
  '--nonblock',
  '-s',
  '--shared',
  '-x',
  '-e',
  '--exclusive',
  '-u',
  '--unlock',
  '--verbose',
])
/** `flock` fd-form options that take one numeric value, either as the next token or (long form) after `=`. */
const FLOCK_FD_VALUE_OPTS: ReadonlySet<string> = new Set([
  '-w',
  '--wait',
  '--timeout',
  '-E',
  '--conflict-exit-code',
])

/**
 * `flock <args>` is the fd form: a lock on a descriptor the unit opened (traced), never a file or a command. util-linux
 * reads more than one positional as `<file> <command…>` (opens/creates the file, runs the command via PATH), so the
 * args must hold exactly one positional, a descriptor number; every option value is consumed as its own token.
 */
export function admitFlock(args: readonly string[]): boolean {
  const num = (v: string | undefined) => v !== undefined && /^\d+(\.\d+)?$/.test(v)
  let positionals = 0
  for (let i = 0; i < args.length; i++) {
    const a = args[i]!
    if (FLOCK_FD_FLAGS.has(a)) continue
    if (FLOCK_FD_VALUE_OPTS.has(a)) {
      if (!num(args[++i])) return false
      continue
    }
    const eq = a.indexOf('=')
    if (a.startsWith('--') && eq > 0) {
      if (!FLOCK_FD_VALUE_OPTS.has(a.slice(0, eq)) || !num(a.slice(eq + 1))) return false
      continue
    }
    if (!/^\d+$/.test(a)) return false
    positionals++
  }
  return positionals === 1
}
