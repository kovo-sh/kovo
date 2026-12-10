/**
 * WB-2 SCA lockfile parsers: deterministic, zero-network extraction of pinned versions from npm-family
 * (`package-lock.json` v1-v3, `pnpm-lock.yaml` v5-v9, `yarn.lock` classic/berry, `package.json` exact pins),
 * Python (`requirements*.txt`, `pyproject.toml`, `poetry.lock`) and Go (`go.mod`) manifests.
 * Used by remediation repo-sync dependency extraction (`remediation/github-repo-sync.ts`).
 */

export interface RawDep { name: string; version: string }

/**
 * A pinned version string (semver, PEP 440, Go module): optional leading `=` runs and one `v`, then a digit. Rejects
 * non-version specifiers (`link:`, `workspace:`, git URLs, `*`) so they never reach advisory matching.
 */
const isVersion = (raw: string): boolean => /^=*[vV]?\d/.test(raw.trim())

const stripQuotes = (s: string): string => {
  const t = s.trim()
  return t.length >= 2 && (t[0] === '"' || t[0] === "'") && t[t.length - 1] === t[0] ? t.slice(1, -1) : t
}
const normalizePyName = (name: string): string => name.trim().toLowerCase().split('_').join('-').split('.').join('-')

// ---------------------------------------------------------------------------------------------------------
// npm-family parsers
// ---------------------------------------------------------------------------------------------------------
export function parsePackageLock(text: string, warnings: string[], label: string): RawDep[] {
  let json: unknown
  try {
    json = JSON.parse(text)
  } catch (err) {
    warnings.push(`${label}: invalid JSON (${(err as Error).message})`)
    return []
  }
  const out: RawDep[] = []
  if (!json || typeof json !== 'object') return out
  const root = json as { packages?: Record<string, unknown>; dependencies?: Record<string, unknown> }
  if (root.packages && typeof root.packages === 'object') {
    for (const [key, raw] of Object.entries(root.packages)) {
      if (!key || !raw || typeof raw !== 'object') continue
      const entry = raw as { name?: unknown; version?: unknown; link?: unknown }
      if (entry.link === true || typeof entry.version !== 'string') continue
      const idx = key.lastIndexOf('node_modules/')
      if (idx < 0) continue
      const name = typeof entry.name === 'string' && entry.name ? entry.name : key.slice(idx + 'node_modules/'.length)
      out.push({ name, version: entry.version })
    }
    return out
  }
  const walk = (deps: Record<string, unknown>, depth: number): void => {
    if (depth > 64) return
    for (const [name, raw] of Object.entries(deps)) {
      if (!raw || typeof raw !== 'object') continue
      const entry = raw as { version?: unknown; dependencies?: unknown }
      if (typeof entry.version === 'string' && isVersion(entry.version)) out.push({ name, version: entry.version })
      if (entry.dependencies && typeof entry.dependencies === 'object') walk(entry.dependencies as Record<string, unknown>, depth + 1)
    }
  }
  if (root.dependencies && typeof root.dependencies === 'object') walk(root.dependencies, 0)
  return out
}

const leadingSpaces = (line: string): number => line.length - line.trimStart().length

function parsePnpmKey(rawKey: string, legacySlashForm: boolean): RawDep | null {
  let k = stripQuotes(rawKey.trim())
  if (k.startsWith('/')) k = k.slice(1)
  let name: string, version: string
  if (legacySlashForm) {
    const underscore = k.indexOf('_', k.lastIndexOf('/') + 1)
    if (underscore > 0) k = k.slice(0, underscore)
    const slash = k.lastIndexOf('/')
    if (slash <= 0) return null
    name = k.slice(0, slash); version = k.slice(slash + 1)
  } else {
    const paren = k.indexOf('(')
    if (paren > 0) k = k.slice(0, paren)
    const at = k.lastIndexOf('@')
    if (at <= 0) return null
    name = k.slice(0, at); version = k.slice(at + 1)
  }
  if (!name || !isVersion(version) || version.includes(':')) return null
  return { name, version }
}

/** Every resolved `packages:` / `snapshots:` entry of a `pnpm-lock.yaml` (v5 slash keys, v6+ `name@version` keys). */
export function parsePnpmLock(text: string): RawDep[] {
  // Top-level (unindented) `lockfileVersion:` key; pnpm writes it first, absent means the current v9 format.
  const versionKey = /^lockfileVersion:\s*['"]?(\d+)/m.exec(text)
  const legacy = (versionKey ? Number(versionKey[1]) : 9) < 6
  const deps = new Map<string, RawDep>()
  let section = ''
  for (const rawLine of text.split('\n')) {
    const line = rawLine.replace(/\r$/, '')
    if (!line.trim() || line.trimStart().startsWith('#')) continue
    const t = line.trim()
    const indent = leadingSpaces(line)
    if (indent === 0) { section = t.endsWith(':') ? t.slice(0, -1) : ''; continue }
    if ((section !== 'packages' && section !== 'snapshots') || indent !== 2 || !t.endsWith(':')) continue
    const parsed = parsePnpmKey(t.slice(0, -1), legacy)
    if (parsed) deps.set(`${parsed.name}@${parsed.version}`, parsed)
  }
  return [...deps.values()]
}

function yarnSpecName(spec: string): string | null {
  const s = stripQuotes(spec.trim())
  const at = s.indexOf('@', 1)
  if (at <= 0) return null
  const range = s.slice(at + 1)
  if (range.startsWith('workspace:') || range.startsWith('link:') || range.startsWith('portal:') || range.startsWith('file:')) return null
  return s.slice(0, at)
}

export function parseYarnLock(text: string): RawDep[] {
  const out: RawDep[] = []
  let names: string[] = []
  for (const rawLine of text.split('\n')) {
    const line = rawLine.replace(/\r$/, '')
    if (!line.trim() || line.startsWith('#')) continue
    if (leadingSpaces(line) === 0) {
      names = []
      if (!line.endsWith(':')) continue
      const uniq = new Set<string>()
      for (const spec of line.slice(0, -1).split(',')) {
        const n = yarnSpecName(spec)
        if (n) uniq.add(n)
      }
      names = [...uniq]
      continue
    }
    if (names.length === 0) continue
    const m = /^\s+version:?\s+"?([^"\s]+)"?\s*$/.exec(line)
    if (!m) continue
    if (isVersion(m[1]) && !m[1].includes('use.local')) for (const name of names) out.push({ name, version: m[1] })
    names = []
  }
  return out
}

/** Exact `x.y.z` pins declared in `package.json` dependency blocks (ranges carry no single resolved version). */
export function parsePackageJson(text: string, warnings: string[], label: string): RawDep[] {
  let json: unknown
  try {
    json = JSON.parse(text)
  } catch (err) {
    warnings.push(`${label}: invalid JSON (${(err as Error).message})`)
    return []
  }
  if (!json || typeof json !== 'object') return []
  const pkg = json as Record<string, unknown>
  const exact: RawDep[] = []
  for (const field of ['dependencies', 'optionalDependencies', 'peerDependencies', 'devDependencies']) {
    const block = pkg[field]
    if (!block || typeof block !== 'object') continue
    for (const [name, spec] of Object.entries(block as Record<string, unknown>)) {
      if (typeof spec !== 'string') continue
      const pinned = spec.trim().startsWith('=') ? spec.trim().slice(1) : spec.trim()
      if (/^\d+\.\d+\.\d+(?:[-+][0-9A-Za-z.\-+]*)?$/.test(pinned)) exact.push({ name, version: pinned })
    }
  }
  return exact
}

// ---------------------------------------------------------------------------------------------------------
// Python / Go parsers
// ---------------------------------------------------------------------------------------------------------
function parsePep508Pin(spec: string): RawDep | null {
  let s = spec
  const semi = s.indexOf(';')
  if (semi >= 0) s = s.slice(0, semi)
  s = s.trim()
  if (!s || s.startsWith('-') || s.includes('://')) return null
  const eq = s.indexOf('==')
  if (eq <= 0) return null
  let name = s.slice(0, eq).trim()
  const bracket = name.indexOf('[')
  if (bracket >= 0) name = name.slice(0, bracket).trim()
  let version = s.slice(eq + 2).trim()
  if (version.startsWith('=')) version = version.slice(1).trim()
  const comma = version.indexOf(',')
  if (comma >= 0) version = version.slice(0, comma).trim()
  if (!name || !/^[A-Za-z0-9][A-Za-z0-9._-]*$/.test(name) || version.includes('*') || !isVersion(version)) return null
  return { name: normalizePyName(name), version }
}

export function parseRequirements(text: string): RawDep[] {
  const out: RawDep[] = []
  for (const rawLine of text.split('\n')) {
    let line = rawLine.replace(/\r$/, '')
    const hash = line.search(/(^|\s)#/)
    if (hash >= 0) line = line.slice(0, hash)
    const pin = parsePep508Pin(line)
    if (pin) out.push(pin)
  }
  return out
}

const isPoetryDepTable = (t: string): boolean =>
  t === 'tool.poetry.dependencies' ||
  t === 'tool.poetry.dev-dependencies' ||
  (t.startsWith('tool.poetry.group.') && t.endsWith('.dependencies'))

export function parsePyproject(text: string): RawDep[] {
  const out: RawDep[] = []
  const pushPins = (s: string): void => {
    for (const m of s.matchAll(/"([^"]+)"|'([^']+)'/g)) {
      const pin = parsePep508Pin(m[1] ?? m[2] ?? '')
      if (pin) out.push(pin)
    }
  }
  let table = '', inArray = false
  for (const rawLine of text.split('\n')) {
    const t = rawLine.replace(/\r$/, '').trim()
    if (!t || t.startsWith('#')) continue
    if (!inArray && t.startsWith('[') && t.endsWith(']')) { table = t.slice(1, -1).trim(); continue }
    if (inArray) {
      pushPins(t)
      if (t.includes(']')) inArray = false
      continue
    }
    const eq = t.indexOf('=')
    if (eq <= 0) continue
    const key = stripQuotes(t.slice(0, eq).trim())
    const value = t.slice(eq + 1).trim()
    const arrayTable =
      (table === 'project' && key === 'dependencies') || table === 'project.optional-dependencies' || table === 'dependency-groups'
    if (arrayTable && value.startsWith('[')) {
      inArray = !value.includes(']')
      pushPins(value)
      continue
    }
    if (!isPoetryDepTable(table) || key.toLowerCase() === 'python') continue
    let spec: string | null = null
    if (value.startsWith('"') || value.startsWith("'")) spec = stripQuotes(value)
    else if (value.startsWith('{')) spec = /\bversion\s*=\s*["']([^"']+)["']/.exec(value)?.[1] ?? null
    if (!spec) continue
    const cleaned = spec.startsWith('==') ? spec.slice(2) : spec.startsWith('=') ? spec.slice(1) : spec
    if (/[\^~<>*,!]/.test(cleaned) || !isVersion(cleaned)) continue
    out.push({ name: normalizePyName(key), version: cleaned.trim() })
  }
  return out
}

export function parsePoetryLock(text: string): RawDep[] {
  const out: RawDep[] = []
  let cur: RawDep | null = null, inPackage = false
  const flush = (): void => { if (cur && cur.name && isVersion(cur.version)) out.push(cur); cur = null }
  for (const rawLine of text.split('\n')) {
    const t = rawLine.replace(/\r$/, '').trim()
    if (t.startsWith('[')) {
      if (t === '[[package]]') { flush(); inPackage = true; cur = { name: '', version: '' } }
      else if (!t.startsWith('[package.')) { flush(); inPackage = false }
      continue
    }
    if (!inPackage || !cur) continue
    const m = /^(name|version)\s*=\s*"([^"]*)"/.exec(t)
    if (!m) continue
    if (m[1] === 'name') cur.name = normalizePyName(m[2])
    else cur.version = m[2]
  }
  flush()
  return out
}

export function parseGoMod(text: string): RawDep[] {
  const out: RawDep[] = []
  let inBlock = false
  for (const raw of text.split('\n')) {
    const commentAt = raw.indexOf('//')
    const t = (commentAt >= 0 ? raw.slice(0, commentAt) : raw).replace(/\r$/, '').trim()
    if (!t) continue
    if (t === 'require (' || t === 'require(') { inBlock = true; continue }
    if (inBlock && t === ')') { inBlock = false; continue }
    let parts: string[] | null = null
    if (inBlock) parts = t.split(/\s+/)
    else if (t.startsWith('require ')) parts = t.slice('require '.length).trim().split(/\s+/)
    if (!parts || parts.length < 2 || !isVersion(parts[1])) continue
    out.push({ name: parts[0], version: parts[1] })
  }
  return out
}
