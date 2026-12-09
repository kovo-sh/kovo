/**
 * Hosted `KovoScanRuntime` read ports: the realpath-jailed white-box `repo` port, the live + seeded wire-template
 * `vault` port, and the `browser` port (attached page, else an HTTP GET through the broker).
 * Extracted from `kovo-scan-runtime-adapter.ts`.
 */
import { readdir, readFile, realpath } from 'node:fs/promises'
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
import type { ResponseExchange } from '../discovery/blackbox/response-frontier-extractor.ts'
import type { HostedRepoPort, RuntimeBrowserPage } from './kovo-scan-runtime-adapter.ts'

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
const REPO_TEXT_EXT_RE =
  /\.(?:ts|tsx|mts|cts|js|jsx|mjs|cjs|rb|py|go|java|kt|php|rs|cs|erb|ejs|hbs|njk|twig|jinja2?|html|sql|graphql|gql|yaml|yml|json)$/i

/** Read lines `start..end` (1-based, inclusive) of a file inside `rootDir`; `null` when it resolves outside. */
async function readJailedSlice(rootDir: string, relPath: string, start: number, end: number) {
  if (!Number.isInteger(start) || !Number.isInteger(end) || start < 1 || end < start) {
    throw new RangeError(`repo.readSlice needs 1-based start <= end (got ${start}..${end})`)
  }
  const root = await realpath(resolve(rootDir))
  const abs = await realpath(resolve(root, relPath))
  const rel = relative(root, abs)
  if (rel.startsWith('..') || isAbsolute(rel)) return null
  return (await readFile(abs, 'utf8'))
    .split('\n')
    .slice(start - 1, end)
    .join('\n')
}

async function listJailedFiles(rootDir: string, prefix?: string): Promise<string[]> {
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
      if (ent.isDirectory()) {
        await walk(full)
      } else if (ent.isFile() && REPO_TEXT_EXT_RE.test(ent.name)) {
        const rel = relative(root, full).split(sep).join('/')
        if (!rel.startsWith('..') && !isAbsolute(rel)) out.push(rel)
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
        if ((err as NodeJS.ErrnoException).code !== 'ENOENT') throw err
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
      return listJailedFiles(repoDir, prefix)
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
  /** Attached-page navigations (HTTP fallbacks are observed by the broker itself). */
  readonly observePage: (exchange: ResponseExchange) => void
}): KovoScanRuntime['browser'] {
  return {
    async navigate(persona: string, url: string) {
      const page = deps.browserPages?.[persona]
      if (page) {
        const abs = new URL(url, deps.targetUrl)
        if (!deps.allowedOriginSet.has(abs.origin)) {
          throw new Error(`browser refused off-scope origin ${abs.origin}`)
        }
        const res = await page.goto(abs.href)
        deps.bump('browser.page_navigations')
        const status = res?.status() ?? 0
        if (page.content) {
          deps.observePage({ url: abs.href, status, headers: {}, body: await page.content() })
        }
        return { status, title: await page.title() }
      }
      deps.bump('browser.http_fallback')
      const res = await deps.send(persona, { method: 'GET', url })
      const title = TITLE_RE.exec(res.body)?.[1]?.trim()
      return title ? { status: res.status, title } : { status: res.status }
    },
  }
}
