/**
 * Hosted `KovoScanRuntime` read ports: the realpath-jailed white-box `repo` port, the live + seeded wire-template
 * `vault` port, and the `browser` port (`navigate`: attached page, else an HTTP GET through the broker; `visitPage` /
 * `runSession`: the run's ONE grant-bound `ScopedBrowser` when bound — the same binding as the prove host's `browserPort`).
 * Extracted from `kovo-scan-runtime-adapter.ts`.
 */
import { open, readdir, readFile, realpath } from 'node:fs/promises'
import { isAbsolute, join, relative, resolve, sep } from 'node:path'
import type {
  KovoScanRuntime,
  RuntimeHttpRequest,
  RuntimeHttpResponse,
  RuntimeWireTemplate,
} from '../core/ports/kovo-scan-runtime.ts'
import type { CapturedWireVault } from '../engine/captured-wire-vault.ts'
import type { LiveRoleDenialLedger } from '../engine/live-role-denial-ledger.ts'
import { wireTemplateIdentity } from '../core/coverage/obligation-priority.ts'
import type { HostedRepoPort, RuntimeBrowserPage } from './kovo-scan-runtime-adapter.ts'
import type { RuntimeBrowserBinding } from './kovo-scan-runtime-browser.ts'
import { isSensitiveRepoEntry, isSensitiveRepoRelativePath } from '../safety-primitives.ts'
import { isSensitiveRepoPath } from '../core/repo-sensitive-filter.ts'

const TITLE_RE = /<title[^>]*>([^<]*)<\/title>/i
const REPO_SKIP_DIRS = new Set([
  'node_modules',
  '.git',
  'dist',
  'build',
  '.next',
  '.nuxt',
  'coverage',
  'tmp',
  'vendor',
])
// kovo-cap: physical:REPO_BINARY_SNIFF_WINDOW — leading bytes read per file for the language-agnostic NUL-byte sniff.
const REPO_BINARY_SNIFF_BYTES = 8_000

/** Secret exclusion: union of the `H-39` entry filter and the canonical repo sensitive-path filter (fail closed). */
function isSensitiveRepoFile(relPosixPath: string, name: string): boolean {
  return isSensitiveRepoEntry(relPosixPath, name, false) || isSensitiveRepoPath(relPosixPath)
}

/** Language-agnostic text sniff: a file is binary when its leading window holds a NUL byte. */
async function hasNulByte(absPath: string): Promise<boolean> {
  const fh = await open(absPath, 'r')
  try {
    const buf = Buffer.alloc(REPO_BINARY_SNIFF_BYTES)
    const { bytesRead } = await fh.read(buf, 0, REPO_BINARY_SNIFF_BYTES, 0)
    return buf.subarray(0, bytesRead).includes(0)
  } finally {
    await fh.close()
  }
}

/** Read lines `start..end` (1-based, inclusive) of a file inside `rootDir`; `null` when it resolves outside. */
async function readJailedSlice(rootDir: string, relPath: string, start: number, end: number) {
  if (!Number.isInteger(start) || !Number.isInteger(end) || start < 1 || end < start) {
    throw new RangeError(`repo.readSlice needs 1-based start <= end (got ${start}..${end})`)
  }
  const root = await realpath(resolve(rootDir))
  const abs = await realpath(resolve(root, relPath))
  const rel = relative(root, abs)
  if (rel.startsWith('..') || isAbsolute(rel)) return null
  if (isSensitiveRepoRelativePath(rel.split(sep).join('/')) || isSensitiveRepoPath(rel)) {
    throw Object.assign(new Error(`repo.readSlice refused a secret-bearing path: ${relPath}`), {
      code: 'SENSITIVE_PATH',
    })
  }
  return (await readFile(abs, 'utf8'))
    .split('\n')
    .slice(start - 1, end)
    .join('\n')
}

async function listJailedFiles(
  rootDir: string,
  bump: (name: string, delta?: number) => void,
  prefix?: string,
): Promise<string[]> {
  const root = await realpath(resolve(rootDir))
  const startAbs = prefix ? resolve(root, prefix) : root
  const resolvedStart = await realpath(startAbs).catch(() => null)
  if (!resolvedStart) return []
  const startRel = relative(root, resolvedStart)
  if (startRel.startsWith('..') || isAbsolute(startRel)) return []
  const out: string[] = []
  const walk = async (dir: string): Promise<void> => {
    const entries = await readdir(dir, { withFileTypes: true }).catch(() => [])
    for (const ent of entries) {
      if (REPO_SKIP_DIRS.has(ent.name)) continue
      const full = join(dir, ent.name)
      const rel = relative(root, full).split(sep).join('/')
      if (rel.startsWith('..') || isAbsolute(rel)) continue
      if (ent.isDirectory()) {
        if (isSensitiveRepoEntry(rel, ent.name, true) || isSensitiveRepoPath(rel)) {
          bump('repo.list_sensitive_skipped')
          continue
        }
        await walk(full)
      } else if (ent.isFile()) {
        if (isSensitiveRepoFile(rel, ent.name)) {
          bump('repo.list_sensitive_skipped')
        } else if (await hasNulByte(full)) {
          bump('repo.list_binary_skipped')
        } else {
          out.push(rel)
        }
      }
    }
  }
  await walk(resolvedStart)
  return out.sort()
}

export function createRuntimeRepoPort(
  repoDir: string | null,
  bump: (name: string, delta?: number) => void,
  onRead: (relPath: string) => void,
): HostedRepoPort | null {
  if (repoDir === null) return null
  return {
    rootDir: resolve(repoDir),
    readSlice: async (relPath, startLine, endLine) => {
      const slice = await readJailedSlice(repoDir, relPath, startLine, endLine).catch(err => {
        const code = (err as NodeJS.ErrnoException).code
        if (code === 'SENSITIVE_PATH') bump('repo.sensitive_refused')
        if (code !== 'ENOENT') throw err
        bump('repo.not_found')
        // Stable `code` + repo-relative message: never leak the host's absolute repo path to engines.
        throw Object.assign(new Error(`repo.readSlice: no such file: ${relPath}`), {
          code: 'ENOENT',
        })
      })
      bump(slice === null ? 'repo.jail_refused' : 'repo.slices_read')
      if (slice === null)
        throw new Error(`repo.readSlice refused path outside the jail: ${relPath}`)
      onRead(relPath)
      return slice
    },
    listFiles: async (prefix?: string) => {
      bump('repo.list_files')
      return listJailedFiles(repoDir, bump, prefix)
    },
  }
}

export function createRuntimeVaultPort(
  vault: CapturedWireVault,
  seedTemplates: readonly RuntimeWireTemplate[],
  ledger: LiveRoleDenialLedger,
): KovoScanRuntime['vault'] {
  return {
    listTemplates(limit?: number): readonly RuntimeWireTemplate[] {
      // Keyed by `wireTemplateIdentity`: distinct multiplexed operations on one URL each keep their own row.
      const seen = new Map<string, RuntimeWireTemplate>()
      for (const t of seedTemplates) {
        const key = wireTemplateIdentity(t)
        if (!seen.has(key)) {
          const method = t.method.toUpperCase()
          seen.set(key, {
            method,
            pathTemplate: t.pathTemplate,
            opId: t.opId ?? `${method} ${t.pathTemplate}`,
          })
        }
      }
      for (const f of vault.listTemplates(limit === undefined ? {} : { limit })) {
        const t = { method: f.method, pathTemplate: f.pathTemplate, opId: f.operationKey }
        const key = wireTemplateIdentity(t)
        if (!seen.has(key)) seen.set(key, t)
      }
      const all = [...seen.values()]
      return limit !== undefined && limit >= 0 ? all.slice(0, limit) : all
    },
    roleDenialCount: () => ledger.pairsRecorded,
  }
}

export function createRuntimeBrowserPort(deps: {
  readonly targetUrl: URL
  readonly allowedOriginSet: ReadonlySet<string>
  readonly browserPages?: Readonly<Record<string, RuntimeBrowserPage>>
  readonly send: (persona: string, req: RuntimeHttpRequest) => Promise<RuntimeHttpResponse>
  readonly bump: (name: string, delta?: number) => void
  /** The run's rendered browser: `bound` exposes its `visitPage` / `runSession`; `unavailable` exposes neither. */
  readonly scoped: RuntimeBrowserBinding
}): KovoScanRuntime['browser'] {
  const { scoped } = deps
  return {
    ...(scoped.kind === 'bound'
      ? { visitPage: scoped.port.visitPage, runSession: scoped.port.runSession }
      : {}),
    async navigate(persona: string, url: string) {
      const page = deps.browserPages?.[persona]
      if (page) {
        const abs = new URL(url, deps.targetUrl)
        if (!deps.allowedOriginSet.has(abs.origin)) {
          throw new Error(`browser refused off-scope origin ${abs.origin}`)
        }
        const res = await page.goto(abs.href)
        deps.bump('browser.page_navigations')
        return { status: res?.status() ?? 0, title: await page.title() }
      }
      deps.bump('browser.http_fallback')
      const res = await deps.send(persona, { method: 'GET', url })
      const title = TITLE_RE.exec(res.body)?.[1]?.trim()
      return title ? { status: res.status, title } : { status: res.status }
    },
  }
}
