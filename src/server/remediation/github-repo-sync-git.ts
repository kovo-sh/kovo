/** Hardened git process + metadata/symlink sanitization, clone args, API size preflight (split from `github-repo-sync.ts`). */
import { execFileSync, spawn } from 'node:child_process'
import {
  chmodSync,
  existsSync,
  lstatSync,
  mkdirSync,
  readdirSync,
  readFileSync,
  readlinkSync,
  realpathSync,
  renameSync,
  rmSync,
  writeFileSync,
} from 'node:fs'
import { dirname, join, relative, resolve, sep } from 'node:path'
import { type NamedSecret, redact } from '../redact.ts'
import {
  DEFAULT_CLONE_DEPTH,
  RepoDepthLimitExceededError,
  RepoDiskQuotaExceededError,
} from './github-repo-sync-types.ts'

export const defaultCloneTimeoutMs = 120_000

export function buildHardenedGitCloneArgs(input: {
  repoUrl: string
  stagingDir: string
  depth?: number
  allowLocalFileProtocol?: boolean
  noCheckout?: boolean
}): string[] {
  const depth = Math.max(1, Math.min(Math.floor(input.depth ?? DEFAULT_CLONE_DEPTH), 100))
  const fileProtocolPolicy = input.allowLocalFileProtocol ? 'user' : 'never'
  const args = [
    '-c',
    'core.hooksPath=/dev/null',
    '-c',
    'core.fsmonitor=false',
    '-c',
    'core.symlinks=false',
    '-c',
    `protocol.file.allow=${fileProtocolPolicy}`,
    '-c',
    'protocol.ext.allow=never',
    '-c',
    'submodule.recurse=false',
    '-c',
    'fetch.recurseSubmodules=false',
    'clone',
    '--depth',
    String(depth),
    '--single-branch',
    '--no-tags',
    '--no-recurse-submodules',
  ]
  if (input.noCheckout !== false) {
    args.push('--no-checkout')
  }
  args.push('--', input.repoUrl, input.stagingDir)
  return args
}

export function runGit(
  args: string[],
  env: NodeJS.ProcessEnv,
  secrets: readonly NamedSecret[],
  signal?: AbortSignal,
  timeoutMs = defaultCloneTimeoutMs,
): Promise<{ stdout: string; stderr: string }> {
  signal?.throwIfAborted()
  const deadline = signal
    ? AbortSignal.any([signal, AbortSignal.timeout(timeoutMs)])
    : AbortSignal.timeout(timeoutMs)
  return new Promise((resolvePromise, rejectPromise) => {
    const child = spawn('git', args, {
      env,
      signal: deadline,
      stdio: ['ignore', 'pipe', 'pipe'],
    })
    const outChunks: Buffer[] = []
    const errChunks: Buffer[] = []
    let outLen = 0
    let errLen = 0
    const cap = 256 * 1024
    child.stdout.on('data', (chunk: Buffer) => {
      if (outLen < cap) outChunks.push(chunk.subarray(0, cap - outLen))
      outLen += chunk.length
    })
    child.stderr.on('data', (chunk: Buffer) => {
      if (errLen < cap) errChunks.push(chunk.subarray(0, cap - errLen))
      errLen += chunk.length
    })
    child.once('error', err => {
      if (deadline.aborted) {
        rejectPromise(new Error(`git ${args[0] ?? ''} aborted or timed out.`))
      } else {
        rejectPromise(new Error(redact(err.message, secrets)))
      }
    })
    child.once('close', code => {
      // Chunks are byte-capped for memory before redaction; drop any secret prefix the cap split off.
      const stdout = redactCappedText(
        Buffer.concat(outChunks).toString('utf8'),
        secrets,
        outLen > cap,
      )
      const stderr = redactCappedText(
        Buffer.concat(errChunks).toString('utf8'),
        secrets,
        errLen > cap,
      )
      if (code === 0) {
        resolvePromise({ stdout, stderr })
      } else {
        const detail = (stderr || stdout).trim().slice(0, 300)
        rejectPromise(new Error(`git ${args[0] ?? ''} failed (exit ${code}): ${detail}`))
      }
    })
  })
}

type RedactFn = (text: string, secrets: readonly NamedSecret[]) => string

/**
 * Redact the FULL text, then cap it. Slicing first can split a secret so exact-value matching
 * no longer recognizes the partial and it leaks.
 */
export function redactThenTruncate(
  text: string,
  secrets: readonly NamedSecret[],
  maxChars: number,
  redactFn: RedactFn = redact,
): { content: string; truncated: boolean } {
  const safe = redactFn(text, secrets)
  const truncated = safe.length > maxChars
  return { content: truncated ? safe.slice(0, maxChars) : safe, truncated }
}

/**
 * Redact text that was already capped for memory before redaction. When `capped`, the cap may
 * have split a secret, so a trailing proper prefix of any secret value is dropped after redaction.
 */
export function redactCappedText(
  text: string,
  secrets: readonly NamedSecret[],
  capped: boolean,
  redactFn: RedactFn = redact,
): string {
  const safe = redactFn(text, secrets)
  return capped ? stripTrailingSecretPrefix(safe, secrets) : safe
}

function stripTrailingSecretPrefix(text: string, secrets: readonly NamedSecret[]): string {
  // A byte cap can also split a multi-byte char into U+FFFD after a partial secret.
  const body = text.replace(/\uFFFD+$/, '')
  let cut = 0
  for (const { value } of secrets) {
    if (!value) continue
    for (let i = Math.max(0, body.length - value.length + 1); i < body.length - cut; i += 1) {
      if (body.charCodeAt(i) === value.charCodeAt(0) && value.startsWith(body.slice(i))) {
        cut = body.length - i
        break
      }
    }
  }
  return body.slice(0, body.length - cut)
}

export function chmodTreeReadable(dirPath: string): void {
  try {
    chmodSync(dirPath, 0o755)
    for (const entry of readdirSync(dirPath, { withFileTypes: true })) {
      const fullPath = join(dirPath, entry.name)
      const st = lstatSync(fullPath)
      if (st.isSymbolicLink()) continue
      if (st.isDirectory()) chmodTreeReadable(fullPath)
      else if (st.isFile()) chmodSync(fullPath, 0o644)
    }
  } catch {
    /* best-effort */
  }
}

function stripGitSymlinks(dirPath: string): void {
  let entries
  try {
    entries = readdirSync(dirPath, { withFileTypes: true })
  } catch {
    return
  }
  for (const entry of entries) {
    const fullPath = join(dirPath, entry.name)
    try {
      if (lstatSync(fullPath).isSymbolicLink()) {
        rmSync(fullPath, { force: true })
      } else if (entry.isDirectory()) {
        stripGitSymlinks(fullPath)
      }
    } catch {
      /* best-effort */
    }
  }
}

const NEUTRALIZED_GIT_ATTRIBUTES_CONTENT =
  '* -text -crlf -ident -working-tree-encoding -filter -eol\n'

/**
 * Write `.git/info/attributes` neutralizing every built-in and custom checkout transform
 * (`text`, `crlf`, `ident`, `working-tree-encoding`, `filter`, `eol`) so repo `.gitattributes`
 * cannot amplify checked-out bytes on disk (R4-H-18).
 */
export function writeNeutralizedGitAttributes(gitDir: string): void {
  const infoDir = join(gitDir, 'info')
  try {
    if (existsSync(infoDir)) {
      const st = lstatSync(infoDir)
      if (st.isSymbolicLink() || !st.isDirectory()) {
        rmSync(infoDir, { recursive: true, force: true })
      }
    }
  } catch {
    /* best-effort */
  }
  mkdirSync(infoDir, { recursive: true, mode: 0o755 })
  const attrsPath = join(infoDir, 'attributes')
  try {
    if (existsSync(attrsPath) && lstatSync(attrsPath).isSymbolicLink()) {
      rmSync(attrsPath, { force: true })
    }
  } catch {
    /* best-effort */
  }
  writeFileSync(attrsPath, NEUTRALIZED_GIT_ATTRIBUTES_CONTENT, { mode: 0o644 })
  chmodSync(attrsPath, 0o644)
}

/** Physical ceilings for one local `git config` / `symbolic-ref` child (no network; bounded config file). */
const GIT_CONFIG_TIMEOUT_MS = 5_000
const GIT_CONFIG_MAX_BUFFER_BYTES = 1024 * 1024
type GitObjectFormat = 'sha1' | 'sha256'
type GitRefStorage = 'files' | 'reftable'
/** Fail-closed fallback: a config that cannot be rebuilt from facts keeps nothing from the original file. */
const MINIMAL_GIT_CONFIG = '[core]\n\trepositoryformatversion = 0\n\tbare = false\n'

function gitExitStatus(err: unknown): unknown {
  return err && typeof err === 'object' ? (err as { status?: unknown }).status : undefined
}

/**
 * Every value of `key` in ONE config file, parsed by git itself (`--no-includes`, NUL-separated), so quoting,
 * escapes, and trailing comments never reach a hand-rolled parser. Absent key ⇒ `[]`; any other failure throws.
 */
export function readGitConfigFileValues(
  configPath: string,
  key: string,
  timeoutMs = GIT_CONFIG_TIMEOUT_MS,
): string[] {
  let out: string
  try {
    out = execFileSync(
      'git',
      ['config', '--no-includes', '--file', configPath, '-z', '--get-all', key],
      {
        encoding: 'utf8',
        timeout: timeoutMs,
        maxBuffer: GIT_CONFIG_MAX_BUFFER_BYTES,
        stdio: ['ignore', 'pipe', 'pipe'],
      },
    )
  } catch (err) {
    if (gitExitStatus(err) === 1) return [] // git config: key not present
    throw new Error(
      `git config --get-all ${key} failed for ${configPath}: ${redact(errorText(err))}`,
    )
  }
  return out === '' ? [] : (out.endsWith('\0') ? out.slice(0, -1) : out).split('\0')
}

function errorText(err: unknown): string {
  return err instanceof Error ? err.message : String(err)
}

function readSingleConfigValue(configPath: string, key: string): string | null {
  const values = [...new Set(readGitConfigFileValues(configPath, key))]
  if (values.length > 1) throw new Error(`ambiguous ${key}: ${values.length} distinct values`)
  return values[0] ?? null
}

/** Credential-free remote URL (userinfo, query, fragment dropped); non-URL or exotic transports ⇒ `null`. */
function credentialFreeRemoteUrl(raw: string): string | null {
  let url: URL
  try {
    url = new URL(raw)
  } catch {
    return null // scp-style / bare path: not a sync-created origin, so no remote stanza is rebuilt
  }
  if (!isGitUrlTransport(url.protocol)) return null
  url.username = ''
  url.password = ''
  url.search = ''
  url.hash = ''
  return url.href
}

/** git's own hierarchical URL transports (remote helpers like `ext::` are never rebuilt into the config). */
function isGitUrlTransport(protocol: string): boolean {
  return (
    protocol === 'https:' ||
    protocol === 'http:' ||
    protocol === 'ssh:' ||
    protocol === 'git:' ||
    protocol === 'file:'
  )
}

function narrowObjectFormat(value: string): GitObjectFormat | undefined {
  return value === 'sha1' || value === 'sha256' ? value : undefined
}

function narrowRefStorage(value: string): GitRefStorage | undefined {
  return value === 'files' || value === 'reftable' ? value : undefined
}

interface CloneConfigFacts {
  formatVersion: 0 | 1
  objectFormat: GitObjectFormat | null
  refStorage: GitRefStorage | null
  origin: { url: string; fetchRefspecs: readonly string[] } | null
}

/** A closed-enum extension fact: absent ⇒ `null`; any value git itself would not define fails the rebuild. */
function readClosedFact<T extends string>(
  configPath: string,
  key: string,
  narrow: (value: string) => T | undefined,
): T | null {
  const raw = readSingleConfigValue(configPath, key)
  if (raw === null) return null
  const value = narrow(raw.toLowerCase())
  if (value === undefined) throw new Error(`unsupported ${key}=${JSON.stringify(raw)}`)
  return value
}

function readCloneConfigFacts(configPath: string): CloneConfigFacts {
  const version = readSingleConfigValue(configPath, 'core.repositoryformatversion') ?? '0'
  if (version !== '0' && version !== '1')
    throw new Error(`unsupported core.repositoryformatversion=${version}`)
  // Extensions are only honored (and only rebuilt) under repositoryformatversion 1.
  const extensionFacts = version === '1'
  const objectFormat = extensionFacts
    ? readClosedFact(configPath, 'extensions.objectformat', narrowObjectFormat)
    : null
  const refStorage = extensionFacts
    ? readClosedFact(configPath, 'extensions.refstorage', narrowRefStorage)
    : null
  const rawUrl = readSingleConfigValue(configPath, 'remote.origin.url')
  const url = rawUrl === null ? null : credentialFreeRemoteUrl(rawUrl)
  const fetchRefspecs = readGitConfigFileValues(configPath, 'remote.origin.fetch')
  return {
    formatVersion: version === '1' ? 1 : 0,
    objectFormat,
    refStorage,
    origin: url ? { url, fetchRefspecs } : null,
  }
}

function writeGitConfigEntries(
  configPath: string,
  entries: ReadonlyArray<readonly [string, string]>,
): void {
  for (const [key, value] of entries) {
    execFileSync('git', ['config', '--file', configPath, '--add', key, value], {
      timeout: GIT_CONFIG_TIMEOUT_MS,
      stdio: ['ignore', 'ignore', 'pipe'],
    })
  }
}

/** Current branch of the (already sanitized) repo; detached HEAD ⇒ `null`. */
function readCurrentBranch(gitDir: string): string | null {
  let out: string
  try {
    out = execFileSync(
      'git',
      [
        '--git-dir',
        gitDir,
        '-c',
        'safe.directory=*',
        '-c',
        'core.fsmonitor=false',
        '-c',
        'core.hooksPath=/dev/null',
        'symbolic-ref',
        '-q',
        'HEAD',
      ],
      {
        encoding: 'utf8',
        timeout: GIT_CONFIG_TIMEOUT_MS,
        stdio: ['ignore', 'pipe', 'pipe'],
      },
    ).trim()
  } catch (err) {
    if (gitExitStatus(err) === 1) return null // detached HEAD
    throw err
  }
  return out.startsWith('refs/heads/') ? out.slice('refs/heads/'.length) || null : null
}

/**
 * Replace `.git/config` with a FRESH file written by `git config --file` from typed clone facts (format version,
 * object/ref-storage extensions, credential-free origin URL + fetch refspecs, current-branch stanza). Nothing else
 * from the original survives; any error rewrites the minimal core stanza (fail closed, never the raw file).
 */
function rebuildSanitizedGitConfig(gitDir: string): void {
  const configPath = join(gitDir, 'config')
  const stagedPath = join(gitDir, 'config.kovo-sanitized')
  if (!existsSync(configPath)) return
  try {
    rmSync(stagedPath, { recursive: true, force: true })
    const facts = readCloneConfigFacts(configPath)
    const entries: Array<readonly [string, string]> = [
      ['core.repositoryformatversion', String(facts.formatVersion)],
      ['core.bare', 'false'],
    ]
    if (facts.objectFormat) entries.push(['extensions.objectformat', facts.objectFormat])
    if (facts.refStorage) entries.push(['extensions.refstorage', facts.refStorage])
    if (facts.origin) {
      entries.push(['remote.origin.url', facts.origin.url])
      for (const spec of facts.origin.fetchRefspecs) entries.push(['remote.origin.fetch', spec])
    }
    writeGitConfigEntries(stagedPath, entries)
    renameSync(stagedPath, configPath)
    // Branch facts are read only after the sanitized config is in place, so git never loads the raw file.
    const branch = facts.origin ? readCurrentBranch(gitDir) : null
    if (branch) {
      writeGitConfigEntries(configPath, [
        [`branch.${branch}.remote`, 'origin'],
        [`branch.${branch}.merge`, `refs/heads/${branch}`],
      ])
    }
    chmodSync(configPath, 0o644)
  } catch (err) {
    for (const leftover of [stagedPath, `${stagedPath}.lock`, `${configPath}.lock`, configPath]) {
      rmSync(leftover, { recursive: true, force: true })
    }
    writeFileSync(configPath, MINIMAL_GIT_CONFIG, { mode: 0o644 })
    chmodSync(configPath, 0o644)
    console.warn(
      `[github-repo-sync] ${configPath} reset to a minimal core stanza: ${redact(errorText(err))}`,
    )
  }
}

/** Rebuild `.git/config` from clone facts, neutralize hooks & `.git/info/attributes` before mounting. */
export function sanitizeGitMetadata(gitDir: string): void {
  stripGitSymlinks(gitDir)
  rebuildSanitizedGitConfig(gitDir)
  try {
    writeNeutralizedGitAttributes(gitDir)
  } catch {
    /* best-effort; re-enforced fail-closed before checkout */
  }
  const hooksDir = join(gitDir, 'hooks')
  try {
    if (existsSync(hooksDir)) {
      for (const entry of readdirSync(hooksDir, { withFileTypes: true })) {
        if (entry.isFile()) chmodSync(join(hooksDir, entry.name), 0o644)
      }
    }
  } catch {
    /* best-effort */
  }
}

/** PATH_MAX bound (larger mode-120000 placeholders are escaping); `ls-files` budget sized for the file cap (fail closed). */
const SYMLINK_PLACEHOLDER_MAX_BYTES = 4096
const SYMLINK_INDEX_SCAN_MAX_BUFFER_BYTES = 128 * 1024 * 1024
const SYMLINK_INDEX_SCAN_TIMEOUT_MS = 60_000
const ESCAPING_SYMLINK_WARNING_MAX_PATHS = 5

/**
 * Delete every git mode-120000 placeholder (plain text under `core.symlinks=false`) whose target escapes the root
 * or cannot be proven in-root (oversized, non-regular, unreadable). Fails closed when a `.git` index is unreadable.
 */
function stripEscapingGitSymlinkPlaceholders(
  resolvedRoot: string,
  onEscaping: (relPath: string, removed: boolean) => void,
): void {
  try {
    if (lstatSync(join(resolvedRoot, '.git')).isSymbolicLink()) return
  } catch {
    return
  }
  let lsOut: string
  try {
    lsOut = execFileSync(
      'git',
      [
        '-C',
        resolvedRoot,
        '-c',
        'safe.directory=*',
        '-c',
        'core.fsmonitor=false',
        '-c',
        'core.hooksPath=/dev/null',
        '-c',
        'core.symlinks=false',
        '-c',
        'protocol.file.allow=never',
        '-c',
        'protocol.ext.allow=never',
        'ls-files',
        '-s',
        '-z',
      ],
      {
        encoding: 'utf8',
        timeout: SYMLINK_INDEX_SCAN_TIMEOUT_MS,
        maxBuffer: SYMLINK_INDEX_SCAN_MAX_BUFFER_BYTES,
        stdio: ['ignore', 'pipe', 'ignore'],
      },
    )
  } catch (err) {
    // Fail closed: without the index we cannot prove no escaping mode-120000 placeholder survives.
    throw new Error(
      `Unable to inspect git index for symlink entries: ${err instanceof Error ? err.message : String(err)}`,
    )
  }
  for (const rec of lsOut.split('\0')) {
    const tabIdx = rec.startsWith('120000 ') ? rec.indexOf('\t') : -1
    const relPath = tabIdx < 0 ? '' : rec.slice(tabIdx + 1)
    if (!relPath) continue
    const entryFullPath = resolve(resolvedRoot, relPath)
    // Index path itself escapes the root; never touch anything outside rootDir.
    if (!entryFullPath.startsWith(resolvedRoot + sep)) {
      onEscaping(relPath, false)
      continue
    }
    let st
    try {
      st = lstatSync(entryFullPath)
    } catch {
      continue
    } // Not materialized on disk: nothing to read or index.
    let escapes = true // Oversized, non-regular, or unreadable placeholders cannot be proven in-root.
    if (st.isFile() && st.size <= SYMLINK_PLACEHOLDER_MAX_BYTES) {
      try {
        const logicalTarget = resolve(
          dirname(entryFullPath),
          readFileSync(entryFullPath, 'utf8').trim(),
        )
        escapes = !(logicalTarget === resolvedRoot || logicalTarget.startsWith(resolvedRoot + sep))
      } catch {
        /* unreadable: stays escaping */
      }
    }
    if (!escapes) continue
    rmSync(entryFullPath, { recursive: true, force: true })
    onEscaping(relPath, true)
  }
}

export function isSymlinkEscapingRoot(fullPath: string, resolvedRoot: string): boolean {
  try {
    const rawTarget = readlinkSync(fullPath)
    const logicalTarget = resolve(dirname(fullPath), rawTarget)
    if (!(logicalTarget === resolvedRoot || logicalTarget.startsWith(resolvedRoot + sep)))
      return true
  } catch {
    return true
  }
  try {
    const realTarget = realpathSync(fullPath)
    return !(realTarget === resolvedRoot || realTarget.startsWith(resolvedRoot + sep))
  } catch {
    // Dangling symlink: logicalTarget already checked above; reject dangling relative escapes
    // and treat any unreadable/broken target conservatively as escaping if outside root.
    return false
  }
}

/**
 * Inspect an entire cloned repository tree (including `.git` and dependency dirs):
 * - Unconditionally strips all OS symlinks so read-only mounts and patch tooling never traverse links.
 * - Deletes escaping/unprovable git mode-120000 placeholders (see `stripEscapingGitSymlinkPlaceholders`).
 * - When `rejectEscaping` is true (default), throws if any OS or git-tracked symlink targets outside `rootDir`
 *   (after stripping). When false, callers receive `escapingSymlinks` and must surface a warning.
 */
export function verifyAndStripRepoSymlinks(
  rootDir: string,
  options: { rejectEscaping?: boolean } = {},
): { removedSymlinks: string[]; escapingSymlinks: string[] } {
  const resolvedRoot = realpathSync(rootDir)
  const removedSymlinks: string[] = []
  const escapingSet = new Set<string>() // Insertion-ordered, de-duplicated escaping paths.

  const visit = (currentDir: string, depth: number) => {
    if (depth > 64) {
      throw new RepoDepthLimitExceededError(rootDir, depth, 64, currentDir)
    }
    let entries
    try {
      entries = readdirSync(currentDir, { withFileTypes: true })
    } catch {
      return
    }
    entries.sort((a, b) => a.name.localeCompare(b.name))
    for (const entry of entries) {
      const fullPath = join(currentDir, entry.name)
      let st
      try {
        st = lstatSync(fullPath)
      } catch {
        continue
      }
      if (st.isSymbolicLink()) {
        const relPath = relative(resolvedRoot, fullPath).split(sep).join('/')
        const escaped = isSymlinkEscapingRoot(fullPath, resolvedRoot)
        rmSync(fullPath, { force: true })
        removedSymlinks.push(relPath)
        if (escaped) escapingSet.add(relPath)
        continue
      }
      if (st.isDirectory()) {
        visit(fullPath, depth + 1)
      }
    }
  }

  visit(resolvedRoot, 0)

  stripEscapingGitSymlinkPlaceholders(resolvedRoot, (relPath, removed) => {
    if (removed) removedSymlinks.push(relPath)
    escapingSet.add(relPath)
  })
  const escapingSymlinks = [...escapingSet]

  if (options.rejectEscaping !== false && escapingSymlinks.length > 0) {
    throw new Error(
      // kovo-cap: render:error message names the first 5 escaping symlinks
      `Rejected repository containing symlink escaping checkout root: ${escapingSymlinks.slice(0, 5).join(', ')}`,
    )
  }

  return { removedSymlinks, escapingSymlinks }
}

/** Lenient strip of staging symlinks: escaping links become an actionable sync warning, not an onboarding blocker. */
export function stripStagingRepoSymlinks(stagingDir: string, warnings: string[]): void {
  const { removedSymlinks, escapingSymlinks } = verifyAndStripRepoSymlinks(stagingDir, {
    rejectEscaping: false,
  })
  const escapingSet = new Set(escapingSymlinks)
  for (const link of removedSymlinks)
    if (!escapingSet.has(link)) warnings.push(`Removed symlink: ${link}`)
  if (escapingSymlinks.length === 0) return
  const more = escapingSymlinks.length - ESCAPING_SYMLINK_WARNING_MAX_PATHS
  const list =
    escapingSymlinks.slice(0, ESCAPING_SYMLINK_WARNING_MAX_PATHS).join(', ') +
    (more > 0 ? ` (+${more} more)` : '')
  warnings.push(
    `Stripped ${escapingSymlinks.length} symlink(s) escaping checkout root: ${list}. ` +
      'These paths were deleted from the checkout and are not scanned; commit the target content in-repo if it should be analyzed.',
  )
}

/** Fail-closed preflight failure: unreadable repo size metadata never falls through to `git clone`. */
function repoSizePreflightError(
  fullName: string,
  detail: string,
  status: number,
  cause?: unknown,
): Error & { code: string; status: number } {
  const err = new Error(
    `Repository size preflight failed for "${fullName}": ${detail}; refusing to clone without a verified size.`,
    cause === undefined ? undefined : { cause },
  ) as Error & { code: string; status: number }
  err.code = 'REPO_SIZE_PREFLIGHT_FAILED'
  err.status = status
  return err
}

/**
 * GitHub REST size preflight before any `git clone`. Fails closed on transport errors, timeouts,
 * non-2xx responses (status preserved for `401/403/429` classification), and unparseable or
 * missing `size` metadata; only a verified size at or under `maxRepoDiskBytes` lets the clone run.
 */
export async function checkGithubPreflightRepoSize(input: {
  fullName: string
  pat: string
  apiBase: string
  fetchFn: typeof fetch
  maxRepoDiskBytes: number
  signal?: AbortSignal
}): Promise<void> {
  const timeout = AbortSignal.timeout(10_000)
  const reqSignal = input.signal ? AbortSignal.any([input.signal, timeout]) : timeout
  let res: Response
  let body: string
  try {
    res = await input.fetchFn(`${input.apiBase}/repos/${input.fullName}`, {
      method: 'GET',
      headers: {
        Authorization: `Bearer ${input.pat}`,
        Accept: 'application/vnd.github+json',
        'X-GitHub-Api-Version': '2022-11-28',
        'User-Agent': 'Kovo/2 read-only repo connector',
      },
      signal: reqSignal,
    })
    body = await res.text()
  } catch (err) {
    if (input.signal?.aborted) throw err
    const timedOut = timeout.aborted
    throw repoSizePreflightError(
      input.fullName,
      timedOut ? 'metadata request timed out' : 'metadata request failed',
      timedOut ? 504 : 502,
      err,
    )
  }
  if (!res.ok) {
    throw repoSizePreflightError(
      input.fullName,
      `metadata request returned HTTP ${res.status}`,
      res.status,
    )
  }
  let meta: unknown
  try {
    meta = JSON.parse(body)
  } catch (err) {
    throw repoSizePreflightError(input.fullName, 'metadata response is not valid JSON', 502, err)
  }
  const size = meta && typeof meta === 'object' ? (meta as { size?: unknown }).size : undefined
  if (typeof size !== 'number' || !Number.isFinite(size) || size < 0) {
    throw repoSizePreflightError(input.fullName, 'metadata response has no numeric size', 502)
  }
  const estimatedBytes = Math.round(size * 1024)
  if (estimatedBytes > input.maxRepoDiskBytes) {
    throw new RepoDiskQuotaExceededError(
      'repo',
      input.fullName,
      estimatedBytes,
      input.maxRepoDiskBytes,
    )
  }
}

export function buildHardenedGitCheckoutPrefix(stagingDir: string): string[] {
  return [
    '-C',
    stagingDir,
    '-c',
    'safe.directory=*',
    '-c',
    'core.hooksPath=/dev/null',
    '-c',
    'core.fsmonitor=false',
    '-c',
    'core.symlinks=false',
    '-c',
    'core.attributesFile=/dev/null',
    '-c',
    'core.autocrlf=false',
    '-c',
    'core.eol=lf',
    '-c',
    'core.safecrlf=false',
    '-c',
    'filter.lfs.smudge=',
    '-c',
    'filter.lfs.process=',
    '-c',
    'filter.lfs.required=false',
    '-c',
    'protocol.file.allow=never',
    '-c',
    'protocol.ext.allow=never',
    '-c',
    'submodule.recurse=false',
  ]
}
