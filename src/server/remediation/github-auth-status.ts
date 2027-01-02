/**
 * GitHub credential status and vault-mutation paths (split from `src/server/github-auth.ts`).
 * Environment-dependent lookups are reached through the facade-bound `GithubAuthHost`.
 */
import { existsSync, lstatSync, rmSync, statSync } from 'node:fs'
import { resolve } from 'node:path'
import { err, isErr, isOk, tryResult, unwrapOr } from '../core/fx/result.ts'
import type { Result } from '../core/fx/result.ts'
import type {
  GithubAuthHost,
  GithubAuthStatus,
  GithubPatSource,
  GithubPatStatus,
  GithubVaultFile,
  StoredGithubVaultCredential,
} from './github-auth-types.ts'
import {
  DEFAULT_KOVO_GITHUB_CLIENT_ID,
  classifyGithubPatKind,
  clearObservedGithubInstallations,
  fingerprintGithubToken,
  githubAppInstallUrl,
  isMissingFile,
  observedGithubInstallations,
  readGithubPat,
  saveGithubClientId,
  validateGithubClientId,
  validateTokenString,
  vaultGithubPatPath,
  writeAtomic0600,
} from './github-auth-vault.ts'

export function resolveActiveGithubCredentialPathWith(
  host: GithubAuthHost,
  options: { dataDir?: string; patPath?: string },
): string {
  if (options.patPath) {
    return options.patPath
  }
  if (options.dataDir) {
    const vaultPath = vaultGithubPatPath(options.dataDir)
    if (existsSync(vaultPath)) return vaultPath
    if (host.isLegacyFixtureGithubPatFallbackEnabled()) {
      const fixturePath = host.getDefaultGithubPatPath()
      if (fixturePath) return fixturePath
    }
    throw new Error(
      'GitHub is not connected for this workspace. Connect GitHub or save a PAT in Project Sources.',
    )
  }
  if (host.isLegacyFixtureGithubPatFallbackEnabled()) {
    const fixturePath = host.getDefaultGithubPatPath()
    if (fixturePath) return fixturePath
  }
  throw new Error('GitHub credential path or workspace data directory is required.')
}

export function saveGithubVaultCredentialWith(
  host: GithubAuthHost,
  dataDir: string,
  credential: StoredGithubVaultCredential,
): GithubAuthStatus {
  const accessToken = validateTokenString(credential.accessToken, 'GitHub access token')
  const normalized: StoredGithubVaultCredential = {
    accessToken,
    ...(credential.refreshToken
      ? { refreshToken: validateTokenString(credential.refreshToken, 'GitHub refresh token') }
      : {}),
    ...(credential.expiresAt && Number.isFinite(Date.parse(credential.expiresAt))
      ? { expiresAt: credential.expiresAt }
      : {}),
    ...(credential.refreshTokenExpiresAt &&
    Number.isFinite(Date.parse(credential.refreshTokenExpiresAt))
      ? { refreshTokenExpiresAt: credential.refreshTokenExpiresAt }
      : {}),
    ...(credential.clientId ? { clientId: validateGithubClientId(credential.clientId) } : {}),
    ...(credential.login && credential.login.trim()
      ? { login: credential.login.trim().slice(0, 100) }
      : {}),
    authKind: credential.authKind === 'github_app_device' ? 'github_app_device' : 'pat',
  }
  const patPath = vaultGithubPatPath(dataDir)
  clearObservedGithubInstallations(patPath)
  writeAtomic0600(patPath, `${JSON.stringify(normalized, null, 2)}\n`)
  if (normalized.clientId && normalized.clientId !== DEFAULT_KOVO_GITHUB_CLIENT_ID) {
    saveGithubClientId(dataDir, normalized.clientId)
  }
  return getGithubAuthStatusWith(host, dataDir)
}

export function clearGithubPatWith(
  host: GithubAuthHost,
  dataDir: string,
): { cleared: boolean; status: GithubPatStatus } {
  const patPath = vaultGithubPatPath(dataDir)
  clearObservedGithubInstallations(patPath)
  let cleared = false
  try {
    lstatSync(patPath)
    rmSync(patPath, { force: true })
    cleared = true
  } catch {
    cleared = false
  }
  return { cleared, status: host.getGithubPatStatus(dataDir) }
}

interface ActiveGithubCredential {
  credential: StoredGithubVaultCredential
  path: string
  source: GithubPatSource
}

/** The credential in use. A stored one that cannot be read never falls back to the fixture. */
function readActiveGithubCredential(
  host: GithubAuthHost,
  dataDir?: string,
  explicitPatPath?: string,
): Result<ActiveGithubCredential, 'missing' | 'unreadable'> {
  const read = (path: string, source: GithubPatSource) =>
    tryResult(
      () => ({ credential: host.readGithubVaultCredential(path), path, source }),
      cause => (isMissingFile(cause) ? 'missing' : 'unreadable'),
    )
  const fixturePath = host.getDefaultGithubPatPath()
  if (explicitPatPath) {
    const isFixture = fixturePath && resolve(explicitPatPath) === resolve(fixturePath)
    return read(explicitPatPath, isFixture ? 'fixture' : 'vault')
  }
  if (dataDir) {
    const stored = read(vaultGithubPatPath(dataDir), 'vault')
    if (isOk(stored) || stored.error === 'unreadable') return stored
  }
  if (!host.isLegacyFixtureGithubPatFallbackEnabled() || !fixturePath) return err('missing')
  return read(fixturePath, 'fixture')
}

export function getGithubPatStatusWith(
  host: GithubAuthHost,
  dataDir?: string,
  explicitPatPath?: string,
): GithubPatStatus {
  const active = readActiveGithubCredential(host, dataDir, explicitPatPath)
  if (isErr(active)) return { configured: false, source: null, tokenKind: null }
  const { credential, source } = active.value
  return { configured: true, source, tokenKind: classifyGithubPatKind(credential.accessToken) }
}

export function getGithubAuthStatusWith(
  host: GithubAuthHost,
  dataDir?: string,
  explicitPatPath?: string,
  githubBaseUrl?: string,
): GithubAuthStatus {
  const unreadable = () => 'unreadable' as const
  const client = tryResult(() => host.resolveGithubClientId(dataDir), unreadable)
  const slug = tryResult(() => host.resolveGithubAppSlug(dataDir), unreadable)
  const active = readActiveGithubCredential(host, dataDir, explicitPatPath)
  const unreadableFiles: GithubVaultFile[] = [
    ...(isErr(active) && active.error === 'unreadable' ? (['github.pat'] as const) : []),
    ...(isErr(client) || isErr(slug) ? (['github-app.json'] as const) : []),
  ]

  const resolvedClient = unwrapOr(client, { clientId: null, source: null })
  const clientIdSource =
    resolvedClient.source === 'env' || resolvedClient.source === 'vault'
      ? resolvedClient.source
      : null
  const appSlug = unwrapOr(slug, null)
  const app = { appSlug, installUrl: githubAppInstallUrl(appSlug, githubBaseUrl), unreadableFiles }
  if (isErr(active)) {
    return {
      configured: false,
      source: null,
      tokenKind: null,
      authKind: null,
      login: null,
      expiresAt: null,
      githubDeviceFlowConfigured: Boolean(resolvedClient.clientId),
      clientIdSource,
      ...app,
    }
  }

  const { credential: cred, path, source } = active.value
  const customClient = cred.clientId && cred.clientId !== DEFAULT_KOVO_GITHUB_CLIENT_ID
  const observed = observedGithubInstallations.get(resolve(path))
  const observedMatch =
    observed && observed.tokenFingerprint === fingerprintGithubToken(cred.accessToken)
      ? observed
      : null
  return {
    configured: true,
    source,
    tokenKind: classifyGithubPatKind(cred.accessToken),
    authKind: cred.authKind,
    login: cred.login ?? null,
    expiresAt: cred.expiresAt ?? null,
    githubDeviceFlowConfigured: Boolean(cred.clientId ?? resolvedClient.clientId),
    clientIdSource: customClient ? (clientIdSource ?? 'vault') : clientIdSource,
    ...app,
    ...(observedMatch
      ? {
          installations: observedMatch.installations.map(item => ({ ...item })),
          needsAppInstall: observedMatch.needsAppInstall,
          privateRepoCount: observedMatch.privateRepoCount,
        }
      : {}),
  }
}

export function hasGithubPatWith(
  host: GithubAuthHost,
  patPathOrOptions?: string | { dataDir?: string; patPath?: string },
): boolean {
  if (typeof patPathOrOptions === 'object' && patPathOrOptions !== null) {
    const { dataDir, patPath } = patPathOrOptions
    const active = readActiveGithubCredential(host, dataDir, patPath)
    // An unreadable credential exists: the caller goes on to use it and gets the reason it fails.
    return isOk(active) || active.error === 'unreadable'
  }
  if (typeof patPathOrOptions === 'string') {
    try {
      if (statSync(patPathOrOptions).isDirectory()) {
        return host.getGithubPatStatus(patPathOrOptions).configured
      }
    } catch {
      // May be a nonexistent dataDir or file path; try direct file read below.
    }
    try {
      readGithubPat(patPathOrOptions)
      return true
    } catch {
      return false
    }
  }
  return host.getGithubPatStatus().configured
}
