/**
 * Blueprint-derived fixture rule derivation for `scripts/check-fixture-contamination.ts` (R2-20):
 * the curated generic HTTP/OS lexicon, benchmark file walks, route normalization, and
 * `deriveFixtureRules` (canary grammars, distinctive VFS paths, distinctive blueprint routes).
 */
import { existsSync, readdirSync, readFileSync } from 'node:fs'
import { join, posix, relative, resolve, sep } from 'node:path'

export interface DerivedFixtureRules {
  canaryRegexes: Array<{ id: string; pattern: RegExp; description: string }>
  vfsPaths: string[]
  /** Exact distinctive lowercase routes (no :param segments). */
  exactRoutes: Set<string>
  /** Parameter-normalized distinctive lowercase route templates (`:param` placeholder). */
  templateRoutes: Set<string>
  /** Normalized route suffix map for prefix-normalized lookup (`/api/...`). */
  canonicalExactRoutes: Set<string>
  canonicalTemplateRoutes: Set<string>
  sources: {
    canaryFiles: string[]
    vfsFiles: string[]
    blueprintFiles: string[]
  }
}

const EXCLUDED_DIR_NAMES = new Set([
  'node_modules',
  '.git',
  'tests',
  '__tests__',
  'benchmarks',
  'dist',
])
export const EXCLUDED_FILE_RE = /(?:\.test|\.spec)\.[^./\\]+$/i
export const TS_FILE_RE = /\.(?:ts|tsx|mts|cts)$/i

/**
 * Curated generic OS paths that legitimate traversal / XXE oracles check on real targets.
 * Excluded when deriving benchmark-specific VFS paths.
 */
export const GENERIC_VFS_PATHS: ReadonlySet<string> = new Set([
  '/etc/passwd',
  '/etc/hosts',
  '/etc/shadow',
  '/etc/group',
  '/etc/hostname',
  '/etc/os-release',
])

/**
 * Curated generic HTTP/API route lexicon (common across real-world web apps).
 * Excluded when deriving distinctive benchmark blueprint routes so standard endpoints and
 * generic pool nouns like `users`/`orders`/`invoices` never false-positive.
 */
export const GENERIC_HTTP_ROUTES: ReadonlySet<string> = new Set([
  '/',
  '/health',
  '/login',
  '/logout',
  '/status',
  '/manifest.json',
  '/robots.txt',
  '/sitemap.xml',
  '/favicon.ico',
  '/openapi.json',
  '/swagger.json',
  '/assets/app.css',
  '/assets/app.js',
  '/oauth/authorize',
  '/oauth/token',
  '/api',
  '/api/health',
  '/api/me',
  '/api/me/email',
  '/api/user',
  '/api/users',
  '/api/users/:param',
  '/api/session',
  '/api/csrf',
  '/api/graphql',
  '/api/graphql/batch',
  '/api/search',
  '/api/settings',
  '/api/dashboard',
  '/api/docs',
  '/api/auth/login',
  '/api/auth/logout',
  '/api/auth/me',
  '/api/auth/token',
  '/api/auth/2fa',
  '/api/auth/sso',
  '/api/auth/sso/start',
  '/api/auth/sso/callback',
  '/api/auth/password/reset',
  '/api/admin/users',
  '/api/admin/users/:param',
  '/api/admin/config',
  '/api/admin/metrics',
  '/api/admin/flags',
  '/api/admin/settings',
  '/api/webhooks/receive',
  '/webhooks/receive',
  '/sso/start',
  '/sso/callback',
])

/**
 * Curated generic REST single-segment resource nouns. Single-segment `/api/<noun>` or
 * `/api/<noun>/:param` routes are ignored unless the noun is benchmark-distinctive (e.g.
 * `product-import`, `invoice-templates`, `webhook-events`).
 */
const DISTINCTIVE_SINGLE_RESOURCE_SLUGS: ReadonlySet<string> = new Set([
  'product-import',
  'invoice-templates',
  'webhook-events',
  'payment-intents',
  'exchange-rates',
  'billing-docs',
  'sales-orders',
  'catalog-feed',
  'shipping-labels',
  'service-accounts',
  'saved-views',
  'store-credit',
])

const API_PREFIX_RE = /^\/(?:api\/(?:v\d+|2)|api|rest|v\d+)(?=\/|$)/i
const PARAM_SEG_RE = /^:[A-Za-z_][A-Za-z0-9_]*$/
const BRACE_PARAM_SEG_RE = /^(?:\{\{[A-Za-z0-9_]+\}\}|\{[A-Za-z0-9_]+\})$/
const NOUN_REF_RE = /\{noun:([a-zA-Z0-9_-]+)\}/g
export const PATH_CANDIDATE_RE =
  /(?<![A-Za-z0-9_.-])(\/(?:[A-Za-z0-9_.:{}-]+\/)*[A-Za-z0-9_.:{}-]+)/g

export function toPosixRelative(rootDir: string, absPath: string): string {
  const rel = relative(rootDir, absPath)
  return sep === '/' ? rel : rel.split(sep).join(posix.sep)
}

function escapeRegex(s: string): string {
  return s.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')
}

export function collectFilesMatching(
  dirPath: string,
  predicate: (relName: string, absPath: string) => boolean,
  out: string[],
): void {
  if (!existsSync(dirPath)) return
  const entries = readdirSync(dirPath, { withFileTypes: true })
  entries.sort((a, b) => a.name.localeCompare(b.name))
  for (const entry of entries) {
    if (entry.isSymbolicLink()) continue
    const fullPath = join(dirPath, entry.name)
    if (entry.isDirectory()) {
      if (EXCLUDED_DIR_NAMES.has(entry.name)) continue
      collectFilesMatching(fullPath, predicate, out)
    } else if (entry.isFile() && predicate(entry.name, fullPath)) {
      out.push(fullPath)
    }
  }
}

function collectBenchmarkFiles(
  benchDir: string,
  predicate: (absPath: string) => boolean,
  out: string[],
): void {
  if (!existsSync(benchDir)) return
  const walk = (dir: string) => {
    const entries = readdirSync(dir, { withFileTypes: true })
    entries.sort((a, b) => a.name.localeCompare(b.name))
    for (const entry of entries) {
      if (entry.isSymbolicLink()) continue
      const full = join(dir, entry.name)
      if (entry.isDirectory()) {
        if (entry.name === 'node_modules' || entry.name === 'tests' || entry.name === '.git')
          continue
        walk(full)
      } else if (
        entry.isFile() &&
        entry.name.endsWith('.ts') &&
        !EXCLUDED_FILE_RE.test(entry.name)
      ) {
        if (predicate(full)) out.push(full)
      }
    }
  }
  walk(benchDir)
}

export function normalizePathParams(rawPath: string): { normalized: string; hasParam: boolean } {
  const withoutQuery = rawPath.split('?')[0]!
  const segs = withoutQuery.split('/').filter(Boolean)
  let hasParam = false
  const mapped = segs.map(seg => {
    if (PARAM_SEG_RE.test(seg) || BRACE_PARAM_SEG_RE.test(seg)) {
      hasParam = true
      return ':param'
    }
    return seg.toLowerCase()
  })
  return { normalized: `/${mapped.join('/')}`, hasParam }
}

export function canonicalizeApiPrefix(normalizedPath: string): string {
  if (API_PREFIX_RE.test(normalizedPath)) {
    const rest = normalizedPath.replace(API_PREFIX_RE, '')
    return rest ? `/api${rest}` : '/api'
  }
  return normalizedPath
}

function isDistinctiveRoute(normalizedPath: string): boolean {
  const canonical = canonicalizeApiPrefix(normalizedPath)
  if (GENERIC_HTTP_ROUTES.has(normalizedPath) || GENERIC_HTTP_ROUTES.has(canonical)) return false
  if (normalizedPath.endsWith('.json')) return true

  const hasApiPrefix = API_PREFIX_RE.test(normalizedPath)
  const rest = hasApiPrefix ? normalizedPath.replace(API_PREFIX_RE, '') : normalizedPath
  const segs = rest.split('/').filter(Boolean)
  if (segs.length === 0) return false

  // Single-segment non-API route (e.g. `/orders`, `/plans`, `/audit`) is too generic.
  if (!hasApiPrefix && segs.length < 2) return false

  const literalSegs = segs.filter(s => s !== ':param')
  if (literalSegs.length === 0) return false

  // Single-resource REST endpoint (`/api/<noun>` or `/api/<noun>/:param`): only distinctive if
  // the slug itself is a benchmark-specific compound noun (not a generic REST pool noun).
  if (segs.length === 1 || (segs.length === 2 && segs[1] === ':param')) {
    return DISTINCTIVE_SINGLE_RESOURCE_SLUGS.has(literalSegs[0]!)
  }

  // Multi-segment route (>= 2 non-prefix segments, e.g. `/api/checkout/return`,
  // `/api/hooks/:param/ping`, `/api/orders/:param/confirm`, `/files/export/:param/:param`):
  // distinctive unless explicitly listed in GENERIC_HTTP_ROUTES.
  return literalSegs.length >= 2 || (segs.length >= 3 && literalSegs.length >= 1)
}

/** Extract `key: ['syn1', 'syn2', ...]` vocab dictionary from a blueprint/routes source file. */
function parseBlueprintVocab(text: string): Record<string, string[]> {
  const vocab: Record<string, string[]> = {}
  const vocabStartRe = /\b(?:vocab|VOCAB)\s*(?::\s*Record<[^>]+>\s*=\s*|=|:)\s*\{/g
  for (const startMatch of text.matchAll(vocabStartRe)) {
    const openIdx = startMatch.index! + startMatch[0]!.length - 1
    let depth = 0
    let closeIdx = -1
    for (let i = openIdx; i < text.length; i += 1) {
      const ch = text[i]
      if (ch === '{') depth += 1
      else if (ch === '}') {
        depth -= 1
        if (depth === 0) {
          closeIdx = i
          break
        }
      }
    }
    if (closeIdx < 0) continue
    const body = text.slice(openIdx + 1, closeIdx)
    const entryRe = /['"]?([a-zA-Z0-9_-]+)['"]?\s*:\s*\[([^\]]+)\]/g
    for (const entryMatch of body.matchAll(entryRe)) {
      const key = entryMatch[1]!
      const items: string[] = []
      for (const itemMatch of entryMatch[2]!.matchAll(/['"]([^'"]+)['"]/g)) {
        items.push(itemMatch[1]!)
      }
      if (items.length > 0) vocab[key] = items
    }
  }
  return vocab
}

/** Expand `{noun:X}` placeholders in a blueprint route template using `vocab`. */
function expandRouteTemplate(template: string, vocab: Record<string, string[]>): string[] {
  const refs = [...template.matchAll(NOUN_REF_RE)]
  if (refs.length === 0) return [template]
  let acc = [template]
  for (const m of refs) {
    const nounKey = m[1]!
    const synonyms = vocab[nounKey] ?? [nounKey]
    const next: string[] = []
    for (const cur of acc) {
      for (const syn of synonyms) {
        next.push(cur.replace(m[0]!, syn))
      }
    }
    acc = next
    if (acc.length > 64) break
  }
  return acc
}

/**
 * Derive canary grammar rules, VFS paths, and distinctive blueprint routes directly from the
 * benchmark trees under `benchmarksRoot/benchmarks/{realistic-bench,reason-bench}` and the relocated
 * `benchmarksRoot/tests/fixtures/multihop-compat` fixture (formerly `benchmarks/multihop-saas`).
 */
export function deriveFixtureRules(benchmarksRoot: string): DerivedFixtureRules {
  const resolvedRoot = resolve(benchmarksRoot)
  // Repo-relative suite roots. The retired `benchmarks/multihop-saas/` apps live on as the relocated
  // `tests/fixtures/multihop-compat/` live-target fixture, so its routes stay in the contamination vocabulary.
  const suites = [
    'benchmarks/realistic-bench',
    'benchmarks/reason-bench',
    'tests/fixtures/multihop-compat',
  ]

  // 1. Canary grammar rules derived from canary.ts, vfs.ts, variant.ts, domain-variant.ts
  const canaryFiles: string[] = []
  const canaryKinds = new Set<string>()
  const fakePrefixes = new Set<string>()
  for (const suite of suites) {
    const suiteDir = join(resolvedRoot, suite)
    const candidates = [
      join(suiteDir, 'lib', 'canary.ts'),
      join(suiteDir, 'lib', 'vfs.ts'),
      join(suiteDir, 'generator', 'variant.ts'),
      join(suiteDir, 'lib', 'domain-variant.ts'),
    ]
    for (const abs of candidates) {
      if (!existsSync(abs)) continue
      canaryFiles.push(toPosixRelative(resolvedRoot, abs))
      const txt = readFileSync(abs, 'utf8')
      for (const m of txt.matchAll(/mk\s*\(\s*['"]([a-z]{2,4})['"]/g)) {
        canaryKinds.add(m[1]!)
      }
      for (const m of txt.matchAll(/\b((?:rb|mh)_fake)_/g)) {
        fakePrefixes.add(`${m[1]!}_`)
      }
    }
  }

  const canaryRegexes: Array<{ id: string; pattern: RegExp; description: string }> = []
  if (canaryKinds.size > 0) {
    // Group 3-letter canary kinds sharing a 2-letter prefix (e.g. `rbc`, `rbs` -> stem `rb`, chars `cs`)
    // so both concrete tokens (`rbc_`, `rbs_`) and regex-class literals (`rb[cs]_`, `rb[s]_`) match.
    const byStem = new Map<string, Set<string>>()
    const standalone: string[] = []
    for (const kind of [...canaryKinds].sort()) {
      if (kind.length === 3) {
        const stem = kind.slice(0, 2)
        const ch = kind.slice(2)
        let set = byStem.get(stem)
        if (!set) {
          set = new Set()
          byStem.set(stem, set)
        }
        set.add(ch)
      } else {
        standalone.push(`${escapeRegex(kind)}_`)
      }
    }
    const alts: string[] = [...standalone]
    for (const [stem, chars] of byStem) {
      const sortedChars = [...chars].sort()
      const charUnion = sortedChars.map(escapeRegex).join('|')
      const charClass = sortedChars.map(escapeRegex).join('')
      alts.push(
        `${escapeRegex(stem)}(?:${charUnion}|\\[[${charClass}]{1,${sortedChars.length}}\\])_`,
      )
    }
    canaryRegexes.push({
      id: 'derived-canary-grammar',
      pattern: new RegExp(`(?<![A-Za-z0-9_])(?:${alts.join('|')})`, 'gi'),
      description: `Blueprint-derived canary grammar (${[...canaryKinds].sort().join(', ')})`,
    })
  }
  if (fakePrefixes.size > 0) {
    const alts = [...fakePrefixes].sort().map(escapeRegex)
    canaryRegexes.push({
      id: 'derived-fake-secret-prefix',
      pattern: new RegExp(`(?<![A-Za-z0-9_])(?:${alts.join('|')})`, 'gi'),
      description: `Blueprint-derived synthetic secret prefix (${[...fakePrefixes].sort().join(', ')})`,
    })
  }

  // 2. VFS paths derived from lib/vfs.ts and app seed/context files
  const vfsFiles: string[] = []
  const vfsPathSet = new Set<string>()
  for (const suite of suites) {
    const suiteDir = join(resolvedRoot, suite)
    collectBenchmarkFiles(
      suiteDir,
      abs => {
        const rel = toPosixRelative(resolvedRoot, abs)
        return (
          rel.endsWith('/lib/vfs.ts') ||
          /\/apps\/[^/]+\/src\/(?:seed(?:-data)?|context)\.ts$/.test(rel)
        )
      },
      vfsFiles,
    )
  }
  const vfsRelFiles: string[] = []
  for (const abs of vfsFiles) {
    vfsRelFiles.push(toPosixRelative(resolvedRoot, abs))
    const txt = readFileSync(abs, 'utf8')
    if (!/vfs|defaultSystemFiles/i.test(txt)) continue
    for (const m of txt.matchAll(/['"](\/(?:etc|app|var|srv|opt)\/[a-zA-Z0-9._/-]+)['"]/g)) {
      const p = m[1]!
      if (p.split('/').filter(Boolean).length < 2) continue
      if (GENERIC_VFS_PATHS.has(p)) continue
      vfsPathSet.add(p)
    }
  }
  const vfsPaths = [...vfsPathSet].sort()

  // 3. Distinctive full-route strings derived from all blueprint/routes files
  const blueprintAbsFiles: string[] = []
  for (const suite of suites) {
    const appsDir = join(resolvedRoot, suite, 'apps')
    collectBenchmarkFiles(
      appsDir,
      abs => {
        const rel = toPosixRelative(resolvedRoot, abs)
        return /\/truth\/(?:blueprint|routes)\.ts$/.test(rel)
      },
      blueprintAbsFiles,
    )
  }

  const exactRoutes = new Set<string>()
  const templateRoutes = new Set<string>()
  const canonicalExactRoutes = new Set<string>()
  const canonicalTemplateRoutes = new Set<string>()
  const blueprintRelFiles: string[] = []

  for (const abs of blueprintAbsFiles) {
    blueprintRelFiles.push(toPosixRelative(resolvedRoot, abs))
    const txt = readFileSync(abs, 'utf8')
    const vocab = parseBlueprintVocab(txt)

    const rawTemplates: string[] = []
    // realistic-bench & reason-bench: r('GET', '/api/...')
    for (const m of txt.matchAll(/\br\s*\(\s*['"][A-Z]+['"]\s*,\s*['"]([^'"]+)['"]\s*\)/g)) {
      rawTemplates.push(m[1]!)
    }
    // multihop-compat apiCatalog tuples: ['routeKey', 'svc', 'METHOD', `${p}/...` | '/...', ...]
    for (const m of txt.matchAll(
      /['"](?:GET|POST|PUT|PATCH|DELETE)['"]\s*,\s*(?:`\$\{p\}([^`]+)`|['"]([^'"]+)['"])/g,
    )) {
      const route = m[1] ? `/api${m[1]}` : m[2]!
      rawTemplates.push(route)
    }

    for (const rawTmpl of rawTemplates) {
      const expanded = expandRouteTemplate(rawTmpl, vocab)
      for (const route of expanded) {
        const { normalized, hasParam } = normalizePathParams(route)
        if (!isDistinctiveRoute(normalized)) continue
        const canonical = canonicalizeApiPrefix(normalized)
        if (hasParam) {
          templateRoutes.add(normalized)
          canonicalTemplateRoutes.add(canonical)
        } else {
          exactRoutes.add(normalized)
          canonicalExactRoutes.add(canonical)
        }
      }
    }
  }

  return {
    canaryRegexes,
    vfsPaths,
    exactRoutes,
    templateRoutes,
    canonicalExactRoutes,
    canonicalTemplateRoutes,
    sources: {
      canaryFiles,
      vfsFiles: vfsRelFiles,
      blueprintFiles: blueprintRelFiles,
    },
  }
}

export function buildVfsRegex(vfsPaths: readonly string[]): RegExp | null {
  if (vfsPaths.length === 0) return null
  // Sort longest first so `/app/config/secrets.env` matches before any shorter prefix.
  const sorted = [...vfsPaths].sort((a, b) => b.length - a.length)
  const alts = sorted.map(p => {
    const bare = p.replace(/^\/+/, '')
    return `(?:\\/|%2f)?${escapeRegex(bare)}`
  })
  return new RegExp(`(?<![A-Za-z0-9_.-])(?:${alts.join('|')})(?![A-Za-z0-9_.-])`, 'gi')
}
