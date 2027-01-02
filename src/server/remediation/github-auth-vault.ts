/**
 * GitHub credential vault I/O (split from `src/server/github-auth.ts`): owner-only file
 * reads/writes, token and client-ID validation, GitHub App config, and the observed
 * installation cache. No environment reads live here; the facade owns them.
 */
import { createHash } from 'node:crypto'
import {
  accessSync,
  chmodSync,
  constants,
  existsSync,
  mkdirSync,
  readFileSync,
  statSync,
} from 'node:fs'
import { dirname, join, resolve } from 'node:path'
import type {
  GithubAppInstallationSummary,
  GithubAuthKind,
  GithubPatKind,
  GithubPatStatus,
  StoredGithubVaultCredential,
} from './github-auth-types.ts'
import { kovoCredentialsDir } from '../core/config/kovo-paths.ts'
import { writeFileDurable } from '../core/fs/durable-file.ts'
import { isErr, tryResult } from '../core/fx/result.ts'
import { githubEndpoint } from './github-endpoints.ts'

export const DEFAULT_GITHUB_BASE_URL = 'https://github.com'
export const DEFAULT_GITHUB_API_BASE_URL = 'https://api.github.com'
export const DEFAULT_KOVO_GITHUB_CLIENT_ID = 'Iv23liqXkHdhMBUVcldr'
export const DEFAULT_KOVO_GITHUB_APP_SLUG = 'kovo-security'
const githubAppSlugPattern = /^[a-z0-9-]+$/

function assertValidDataDir(dataDir: string): string {
  if (!dataDir || /[\0,\r\n]/.test(dataDir)) {
    throw new Error('Invalid workspace data directory.')
  }
  return dataDir
}

export function vaultGithubPatPath(dataDir: string): string {
  return join(kovoCredentialsDir(assertValidDataDir(dataDir)), 'github.pat')
}

function vaultGithubAppConfigPath(dataDir: string): string {
  return join(kovoCredentialsDir(assertValidDataDir(dataDir)), 'github-app.json')
}

export function classifyGithubPatKind(token: string): GithubPatKind {
  const trimmed = token.trim()
  if (trimmed.startsWith('github_pat_')) return 'fine_grained'
  if (trimmed.startsWith('ghu_')) return 'github_app'
  if (/^gh[posr]_/.test(trimmed)) return 'classic'
  return 'unknown'
}

export function writeAtomic0600(filePath: string, content: string): void {
  const dir = dirname(filePath)
  mkdirSync(dir, { recursive: true, mode: 0o700 })
  chmodSync(dir, 0o700)
  writeFileDurable(filePath, content)
}

export function validateTokenString(raw: string, label = 'GitHub token'): string {
  const token = raw.trim()
  if (!token || token.length < 10 || token.length > 512 || /[\s\0]/.test(token)) {
    throw new Error(`${label} must be a single non-empty token without whitespace.`)
  }
  return token
}

export function validateGithubClientId(raw: string): string {
  const clientId = raw.trim()
  if (
    !clientId ||
    clientId.length < 6 ||
    clientId.length > 128 ||
    !/^[a-zA-Z0-9._-]+$/.test(clientId)
  ) {
    throw new Error(
      'GitHub App Client ID must be 6–128 alphanumeric, dot, dash, or underscore characters.',
    )
  }
  return clientId
}

function readOwnerOnlyFile(filePath: string, label: string): string {
  const stat = statSync(filePath)
  if (!stat.isFile() || stat.size === 0) {
    throw new Error(`${label} is missing or empty.`)
  }
  if ((stat.mode & 0o077) !== 0) {
    throw new Error(`${label} must have owner-only 0600 permissions.`)
  }
  accessSync(filePath, constants.R_OK)
  return readFileSync(filePath, 'utf8').trim()
}

export function isMissingFile(error: unknown): boolean {
  return (error as NodeJS.ErrnoException).code === 'ENOENT'
}

export function normalizeGithubAppSlug(raw: unknown): string | null {
  if (typeof raw !== 'string') return null
  const trimmed = raw.trim()
  if (!trimmed || trimmed.length > 100 || !githubAppSlugPattern.test(trimmed)) {
    return null
  }
  return trimmed
}

/** Throws when the file exists but cannot be read: only a missing file means "not configured". */
export function readVaultGithubAppConfig(dataDir?: string): {
  clientId?: string
  appSlug?: string
} {
  if (!dataDir) return {}
  let raw: string
  try {
    raw = readOwnerOnlyFile(vaultGithubAppConfigPath(dataDir), 'GitHub App config file')
  } catch (cause) {
    if (isMissingFile(cause)) return {}
    throw cause
  }
  const { clientId, appSlug } = parseGithubAppConfig(raw)
  const slug = normalizeGithubAppSlug(appSlug)
  return {
    ...(clientId === undefined
      ? {}
      : { clientId: validateGithubClientId(typeof clientId === 'string' ? clientId : '') }),
    ...(slug ? { appSlug: slug } : {}),
  }
}

function parseGithubAppConfig(raw: string): { clientId?: unknown; appSlug?: unknown } {
  const parsed = tryResult(
    () => JSON.parse(raw) as unknown,
    () => 'malformed' as const,
  )
  if (isErr(parsed) || typeof parsed.value !== 'object' || parsed.value === null) {
    throw new Error('GitHub App config file contains malformed JSON.')
  }
  return parsed.value
}

export function saveGithubClientId(dataDir: string, rawClientId: string): string {
  const clientId = validateGithubClientId(rawClientId)
  const existing = readVaultGithubAppConfig(dataDir)
  writeAtomic0600(
    vaultGithubAppConfigPath(dataDir),
    `${JSON.stringify({ ...existing, clientId }, null, 2)}\n`,
  )
  return clientId
}

export function githubAppInstallUrl(
  slug: string | null | undefined,
  githubBaseUrl = DEFAULT_GITHUB_BASE_URL,
): string | null {
  const validSlug = normalizeGithubAppSlug(slug)
  if (!validSlug) return null
  return githubEndpoint(
    githubBaseUrl || DEFAULT_GITHUB_BASE_URL,
    `/apps/${validSlug}/installations/new`,
  )
}

export function readVaultGithubClientId(dataDir?: string): string | null {
  if (!dataDir) return null
  const patPath = vaultGithubPatPath(dataDir)
  if (existsSync(patPath)) {
    try {
      const cred = readGithubVaultCredentialAt(patPath)
      if (cred.clientId) {
        const validated = validateGithubClientId(cred.clientId)
        if (validated !== DEFAULT_KOVO_GITHUB_CLIENT_ID) return validated
      }
    } catch {
      // Fall through to github-app.json
    }
  }
  const appClientId = readVaultGithubAppConfig(dataDir).clientId ?? null
  return appClientId && appClientId !== DEFAULT_KOVO_GITHUB_CLIENT_ID ? appClientId : null
}

export function readGithubVaultCredentialAt(patPath: string): StoredGithubVaultCredential {
  const raw = readOwnerOnlyFile(patPath, 'GitHub PAT file')
  if (raw.startsWith('{')) {
    let parsed: Record<string, unknown>
    try {
      parsed = JSON.parse(raw) as Record<string, unknown>
    } catch {
      throw new Error('GitHub credential file contains malformed JSON.')
    }
    if (typeof parsed.accessToken !== 'string') {
      throw new Error('GitHub credential file does not contain a valid access token.')
    }
    const accessToken = validateTokenString(parsed.accessToken, 'GitHub access token')
    const refreshToken =
      typeof parsed.refreshToken === 'string' && parsed.refreshToken.trim()
        ? validateTokenString(parsed.refreshToken, 'GitHub refresh token')
        : undefined
    const expiresAt =
      typeof parsed.expiresAt === 'string' && Number.isFinite(Date.parse(parsed.expiresAt))
        ? parsed.expiresAt
        : undefined
    const refreshTokenExpiresAt =
      typeof parsed.refreshTokenExpiresAt === 'string' &&
      Number.isFinite(Date.parse(parsed.refreshTokenExpiresAt))
        ? parsed.refreshTokenExpiresAt
        : undefined
    const clientId =
      typeof parsed.clientId === 'string' && parsed.clientId.trim()
        ? validateGithubClientId(parsed.clientId)
        : undefined
    const login =
      typeof parsed.login === 'string' && parsed.login.trim()
        ? parsed.login.trim().slice(0, 100)
        : undefined
    const authKind: GithubAuthKind =
      parsed.authKind === 'github_app_device' ? 'github_app_device' : 'pat'
    return {
      accessToken,
      ...(refreshToken ? { refreshToken } : {}),
      ...(expiresAt ? { expiresAt } : {}),
      ...(refreshTokenExpiresAt ? { refreshTokenExpiresAt } : {}),
      ...(clientId ? { clientId } : {}),
      ...(login ? { login } : {}),
      authKind,
    }
  }
  if (!raw || raw.length < 10) {
    throw new Error('GitHub PAT file does not contain a valid token.')
  }
  return {
    accessToken: raw,
    authKind: 'pat',
  }
}

export function readGithubPat(patPath: string): string {
  return readGithubVaultCredentialAt(patPath).accessToken
}

interface ObservedGithubInstallations {
  tokenFingerprint: string
  installations: GithubAppInstallationSummary[]
  needsAppInstall: boolean
  privateRepoCount: number
}

export const observedGithubInstallations = new Map<string, ObservedGithubInstallations>()

export function fingerprintGithubToken(token: string): string {
  return createHash('sha256').update(token).digest('hex').slice(0, 16)
}

export function clearObservedGithubInstallations(filePath: string): void {
  observedGithubInstallations.delete(resolve(filePath))
}

export function saveGithubPat(dataDir: string, rawToken: string): GithubPatStatus {
  const token = validateTokenString(rawToken, 'GitHub PAT')
  const patPath = vaultGithubPatPath(dataDir)
  clearObservedGithubInstallations(patPath)
  writeAtomic0600(patPath, `${token}\n`)
  return {
    configured: true,
    source: 'vault',
    tokenKind: classifyGithubPatKind(token),
  }
}
