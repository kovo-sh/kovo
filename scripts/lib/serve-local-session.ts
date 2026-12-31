/** Local-session / bootstrap / pinned-origin persistence + authorization checks (split from `scripts/serve.ts`). */
import { randomBytes, timingSafeEqual } from 'node:crypto'
import {
  chmodSync,
  mkdirSync,
  readFileSync,
  renameSync,
  rmSync,
  statSync,
  writeFileSync,
} from 'node:fs'
import { join } from 'node:path'

export const bootstrapParam = 'bootstrap'

export function constantTimeEquals(a: string, b: string): boolean {
  if (a.length !== b.length) return false
  return timingSafeEqual(Buffer.from(a), Buffer.from(b))
}

/**
 * The long-lived local session token lives in `<data>/local-session` (owner-only, mode 0600).
 * It is never handed to a request that arrives without an explicit bootstrap handshake.
 */
export function readOrCreateSessionToken(directory: string): string {
  mkdirSync(directory, { recursive: true, mode: 0o700 })
  const file = join(directory, 'local-session')
  try {
    writeFileSync(file, randomBytes(32).toString('hex'), { flag: 'wx', mode: 0o600 })
  } catch (error) {
    if ((error as NodeJS.ErrnoException).code !== 'EEXIST') throw error
  }
  if ((statSync(file).mode & 0o077) !== 0)
    throw new Error('The local session file must have owner-only permissions.')
  const value = readFileSync(file, 'utf8')
  if (!/^[a-f0-9]{64}$/.test(value)) throw new Error('Invalid local session file.')
  return value
}

/**
 * Atomically rotates the long-lived local session token in `<data>/local-session` (mode 0600).
 * Writes a fresh 0600 temp file and renames it into place so the file is never empty or world-readable.
 */
export function rotateSessionToken(directory: string): string {
  mkdirSync(directory, { recursive: true, mode: 0o700 })
  const next = randomBytes(32).toString('hex')
  const file = join(directory, 'local-session')
  const tmp = join(directory, `.local-session.${randomBytes(8).toString('hex')}.tmp`)
  writeFileSync(tmp, next, { flag: 'wx', mode: 0o600 })
  try {
    chmodSync(tmp, 0o600)
    if ((statSync(tmp).mode & 0o077) !== 0)
      throw new Error('The local session file must have owner-only permissions.')
    renameSync(tmp, file)
  } catch (error) {
    rmSync(tmp, { force: true })
    throw error
  }
  return next
}

/**
 * A fresh, single-use bootstrap secret is written for every server start. The operator opens the
 * printed `?bootstrap=` URL (or reads the owner-only file); the secret is consumed after the first
 * successful handshake. A bare HTTP request from another local process does not obtain a session.
 */
export function readOrCreateBootstrapSecret(directory: string): string {
  mkdirSync(directory, { recursive: true, mode: 0o700 })
  const secret = randomBytes(32).toString('hex')
  const file = join(directory, 'bootstrap')
  writeFileSync(file, secret, { mode: 0o600 })
  chmodSync(file, 0o600)
  if ((statSync(file).mode & 0o077) !== 0)
    throw new Error('The bootstrap file must have owner-only permissions.')
  return secret
}

export function consumeBootstrapSecret(directory: string): void {
  rmSync(join(directory, 'bootstrap'), { force: true })
  rmSync(join(directory, 'bootstrap-url'), { force: true })
}

const pinnedOriginFilename = 'pinned-origin'

export function readPinnedOrigin(directory: string): string | undefined {
  const file = join(directory, pinnedOriginFilename)
  let raw: string
  try {
    if ((statSync(file).mode & 0o077) !== 0) return undefined
    raw = readFileSync(file, 'utf8').trim()
  } catch {
    return undefined
  }
  if (!raw) return undefined
  try {
    const parsed = new URL(raw)
    if (parsed.protocol !== 'https:' || parsed.origin !== raw) return undefined
    return parsed.origin
  } catch {
    return undefined
  }
}

export function writePinnedOrigin(directory: string, origin: string): void {
  const parsed = new URL(origin)
  if (parsed.protocol !== 'https:' || parsed.origin !== origin) {
    throw new Error('Pinned origin must be a single HTTPS origin.')
  }
  mkdirSync(directory, { recursive: true, mode: 0o700 })
  const file = join(directory, pinnedOriginFilename)
  const tmp = join(directory, `.${pinnedOriginFilename}.${randomBytes(8).toString('hex')}.tmp`)
  writeFileSync(tmp, `${parsed.origin}\n`, { flag: 'wx', mode: 0o600 })
  try {
    chmodSync(tmp, 0o600)
    if ((statSync(tmp).mode & 0o077) !== 0)
      throw new Error('The pinned origin file must have owner-only permissions.')
    renameSync(tmp, file)
  } catch (error) {
    rmSync(tmp, { force: true })
    throw error
  }
}

/** Who started this server, and so which command gives its owner a sign-in link: the `kovo` CLI, or Docker Compose alone. */
export type ServerStarter = 'kovo-cli' | 'compose'

/** The CLI names itself in the compose overlay it generates (`renderPinFile` in `packages/cli/src/stack-files.mjs`). */
export function serverStarter(env: NodeJS.ProcessEnv): ServerStarter {
  return env.KOVO_STARTED_BY === 'kovo-cli' ? 'kovo-cli' : 'compose'
}

export function formatBootstrapBanner(options: {
  localUrl: string
  secret: string
  startedBy: ServerStarter
  publicOrigin?: string
}): string {
  const lines = [
    '',
    '========================================================================',
    '  Kovo is ready — sign in with your one-time setup link or token',
    '',
    `  Local URL : ${options.localUrl}`,
    `  Token     : ${options.secret}`,
  ]
  if (options.publicOrigin) {
    lines.push(`  Public URL: ${options.publicOrigin}/?${bootstrapParam}=${options.secret}`)
  } else {
    lines.push('')
    lines.push('  Behind an HTTPS proxy (exe.dev, Fly, Tailscale, Caddy)?')
    lines.push('  Open your https://... URL and paste the token above (auto-pins host).')
  }
  lines.push(
    options.startedBy === 'kovo-cli'
      ? '  New sign-in link anytime: kovo login'
      : '  Retrieve anytime: docker compose exec kovo cat /data/bootstrap',
  )
  lines.push('========================================================================')
  lines.push('')
  return lines.join('\n')
}

export function isSessionAuthorized(cookieHeader: string | undefined, token: string): boolean {
  const cookies = cookieHeader?.split(';').map(cookie => cookie.trim()) ?? []
  const value = cookies
    .find(cookie => cookie.startsWith('kovo_local='))
    ?.slice('kovo_local='.length)
  return Boolean(
    value &&
    value.length === token.length &&
    /^[0-9a-f]+$/.test(value) &&
    constantTimeEquals(value, token),
  )
}

export function isBootstrapAuthorized(
  candidate: string | null | undefined,
  secret: string,
): boolean {
  return Boolean(
    candidate && /^[a-f0-9]{64}$/.test(candidate) && constantTimeEquals(candidate, secret),
  )
}

/**
 * `SameSite=Lax`: the browser sends the session when someone clicks a link to Kovo in Slack or an email, and withholds it
 * from cross-site POSTs, fetches, frames and subresources. `isAllowedRequestSite` rejects those on the server as well.
 */
export function sessionCookie(token: string, origin: string): string {
  return `kovo_local=${token}; Path=/; HttpOnly; SameSite=Lax${origin.startsWith('https:') ? '; Secure' : ''}`
}
