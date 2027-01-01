/**
 * NO-DEVBOX-WORK a: `kovo-dispatch.mjs --attach <path>` (repeatable; DAG job `"attach": [...]`) ships read-only input
 * files (CSVs, DAG JSONs, reports) to the worker, so ops / research jobs never need `--pool local` to read them.
 *
 *  - Dispatch time (`normalizeAttachments`): every path must be an existing regular file <= 5 MiB with a plain
 *    basename (unique per job), never under a credential root (`~/.config/guardian-fixtures`,
 *    `~/.config/guardian-bench`, `~/.ssh`, or any `credentials/` directory), checked on the resolved AND real path.
 *  - Remote placement (pool-scheduler `remote-exec --attach`, `shipAttachments`): the files are copied into
 *    `$REMOTE_TMP/attachments/<basename>` (removed with REMOTE_TMP by the job's cleanup trap) and the job script
 *    exports `KOVO_ATTACHMENTS_DIR` with that absolute directory.
 *  - The executing node (kovo-dispatch `worker-exec --attach`, `withAttachedFiles`) appends one
 *    `## Attached Input Files` section listing the exact absolute paths the worker reads: the shipped copies on a
 *    remote node, the original files on `local`. A remote node without the shipped directory fails closed.
 */
import { realpathSync, statSync } from 'node:fs'
import { homedir } from 'node:os'
import { basename, join, resolve, sep } from 'node:path'

export const ATTACH_FLAG = '--attach'
export const ATTACH_MAX_BYTES = 5 * 1024 * 1024
export const ATTACHMENTS_DIR_ENV = 'KOVO_ATTACHMENTS_DIR'
export const ATTACHMENTS_SUBDIR = 'attachments'
/** A basename that stays one literal path segment on every node (no quoting, globbing, or option-like names). */
export const ATTACH_NAME_RE = /^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$/
/** Home-relative credential roots an attachment may never come from (AGENTS.md credential custody matrix). */
const SECRET_HOME_ROOTS = ['.config/guardian-fixtures', '.config/guardian-bench', '.ssh'] as const
const SECRET_SEGMENT = 'credentials'

type Env = Readonly<Record<string, string | undefined>>
type UsageErrorClass = new (message: string) => Error

export interface AttachIo {
  readonly realpath: (p: string) => string
  readonly stat: (p: string) => { isFile(): boolean; readonly size: number }
  readonly home: string
}

const defaultIo = (): AttachIo => ({ realpath: realpathSync, stat: statSync, home: homedir() })

function secretRoot(path: string, home: string): string | null {
  if (path.split(sep).includes(SECRET_SEGMENT)) return `a ${SECRET_SEGMENT}/ directory`
  const root = SECRET_HOME_ROOTS.map(r => join(home, r)).find(
    r => path === r || path.startsWith(`${r}${sep}`),
  )
  return root ?? null
}

/** Validate `--attach` / `"attach"` into absolute real paths (unique basenames); throws `UsageError` otherwise. */
export function normalizeAttachments(
  value: unknown,
  o: {
    readonly baseDir: string
    readonly where: string
    readonly UsageError: UsageErrorClass
    readonly io?: AttachIo
  },
): string[] {
  const { where, UsageError } = o
  const io = o.io ?? defaultIo()
  const list = typeof value === 'string' ? [value] : value
  if (
    !Array.isArray(list) ||
    list.length === 0 ||
    !list.every(p => typeof p === 'string' && p.trim())
  ) {
    throw new UsageError(`${where}: attach must be a non-empty path or list of paths`)
  }
  const byName = new Map<string, string>()
  for (const raw of list) {
    const abs = resolve(o.baseDir, raw)
    let real: string
    let size: number
    try {
      real = io.realpath(abs)
      const st = io.stat(real)
      if (!st.isFile()) throw new UsageError(`${where}: attach ${raw} is not a regular file`)
      size = st.size
    } catch (err) {
      if (err instanceof UsageError) throw err
      throw new UsageError(
        `${where}: attach ${raw} is unreadable (${(err as NodeJS.ErrnoException)?.code ?? err})`,
      )
    }
    const secret = secretRoot(abs, io.home) ?? secretRoot(real, io.home)
    if (secret)
      throw new UsageError(
        `${where}: attach ${raw} is under ${secret}; credential files are never shipped`,
      )
    if (size > ATTACH_MAX_BYTES) {
      throw new UsageError(
        `${where}: attach ${raw} is ${size} bytes (max ${ATTACH_MAX_BYTES}); point the brief at a summary`,
      )
    }
    const name = basename(real)
    if (!ATTACH_NAME_RE.test(name)) {
      throw new UsageError(
        `${where}: attach ${raw}: basename ${JSON.stringify(name)} must match ${ATTACH_NAME_RE.source}`,
      )
    }
    const clash = byName.get(name)
    if (clash)
      throw new UsageError(
        `${where}: attach ${raw} and ${clash} share the basename ${name} (rename one)`,
      )
    byName.set(name, raw)
  }
  return list.map(p => io.realpath(resolve(o.baseDir, p)))
}

/**
 * The `## Attached Input Files` section for the prompt on the executing node: `$KOVO_ATTACHMENTS_DIR/<basename>`
 * when the files were shipped, the original paths on `local`. Fails closed on a remote node without the shipment.
 */
export function attachedFilesSection(localPaths: readonly string[], env: Env): string {
  if (localPaths.length === 0) return ''
  const shipped = env[ATTACHMENTS_DIR_ENV]?.trim()
  if (!shipped && env.KOVO_POOL_REMOTE === '1') {
    throw new Error(
      `${ATTACH_FLAG}: remote node has no ${ATTACHMENTS_DIR_ENV} (attachments were not shipped)`,
    )
  }
  const paths = localPaths.map(p => (shipped ? join(shipped, basename(p)) : p))
  return [
    '## Attached Input Files',
    'Read-only input files shipped with this job (not in the repo); read them at these exact paths:',
    ...paths.map(p => `- \`${p}\``),
  ].join('\n')
}

/** `prompt` + the attached-files section (unchanged when nothing is attached). */
export function withAttachedFiles(prompt: string, localPaths: readonly string[], env: Env): string {
  const section = attachedFilesSection(localPaths, env)
  return section ? `${prompt.trimEnd()}\n\n${section}\n` : prompt
}

type ExecResult = {
  readonly code: number | null
  readonly stderr?: string
  readonly error?: string
}

/**
 * Copy `files` into `<remoteTmp>/attachments/` on `host` (one `mkdir -p` over ssh, one scp). `remoteTmp` is the
 * preflight-validated absolute path (pool-scheduler REMOTE_TMP_RE charset) and every basename matched
 * ATTACH_NAME_RE, so both stay single literal path segments. Returns the remote directory, or the transport failure.
 */
export async function shipAttachments(o: {
  readonly host: string
  readonly remoteTmp: string
  readonly files: readonly string[]
  readonly connectSec: string
  readonly sshBin: string
  readonly scpBin: string
  readonly env: Env
  readonly execCmd: (cmd: string, args: string[], opts: { env: Env }) => Promise<ExecResult>
}): Promise<
  { readonly ok: true; readonly dir: string } | { readonly ok: false; readonly detail: string }
> {
  const dir = `${o.remoteTmp}/${ATTACHMENTS_SUBDIR}`
  const ssh = ['-o', `ConnectTimeout=${o.connectSec}`, '-o', 'BatchMode=yes']
  const mk = await o.execCmd(o.sshBin, [...ssh, '--', o.host, `mkdir -p '${dir}'`], { env: o.env })
  if (mk.code !== 0)
    return { ok: false, detail: `attachments mkdir: ${mk.stderr || mk.error || `exit ${mk.code}`}` }
  const cp = await o.execCmd(o.scpBin, ['-q', ...ssh, '--', ...o.files, `${o.host}:${dir}/`], {
    env: o.env,
  })
  if (cp.code !== 0)
    return { ok: false, detail: `attachments scp: ${cp.stderr || cp.error || `exit ${cp.code}`}` }
  return { ok: true, dir }
}
