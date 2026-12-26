/**
 * Persona credential vault facade: project persona CRUD (the only `personas` DB writer here), run-scoped
 * persona resolution, scope admission and the authoritative secret-needle entry point. Pure helpers live in
 * `vault-types.ts`, `vault-bundle.ts`, `vault-credential-files.ts`, `vault-secret-needles.ts` and
 * `session-snapshot-*.ts` and `vault-scope-anchors.ts`; every symbol is re-exported here so importers keep using this module.
 */
import { randomUUID } from 'node:crypto'
import { chmodSync, mkdirSync, readFileSync, renameSync, unlinkSync, writeFileSync } from 'node:fs'
import { join } from 'node:path'
import type { z } from 'zod'
import type {
  PersonaLoginConfig, PersonaPrivilege, PublicPersona, createPersona, deletePersona, updatePersona,
} from '../../../domain.ts'
import { canonicalPersonaLoginAdapter, type PersonaPlantedRow } from '../../../domain.ts'
import type { NamedSecret } from '../../redact.ts'
import { loadKeyring, type KeyringLoad } from '../../core/result/stage-result.ts'
import { readPersonaExtraHeadersFile, writePersonaExtraHeadersFile } from './persona-extra-headers.ts'
import {
  normalizePersonaRoutingHeaders,
  PERSONA_ROUTING_HEADERS_SUFFIX,
  readPersonaRoutingHeadersFile,
  writePersonaRoutingHeadersFile,
} from './persona-routing-headers.ts'
import {
  PERSONA_PLANTED_ROWS_SUFFIX,
  readPersonaPlantedRowsFile,
  writePersonaPlantedRowsFile,
} from './persona-planted-rows.ts'
import { loginHeaderTemplates, resolveLoginPersonaExtraHeaders, withLoginEmailCanary } from './vault-login-headers.ts'
import * as lifecycleFile from './persona-lifecycle-sidecar.ts'
import * as principalFile from './persona-principal-sidecar.ts'
import { assertOriginsWithinProjectScope } from './vault-scope-anchors.ts'
import { withAdmittedSignInOrigins } from './lab-sign-in-providers.ts'
import { registerRunDisposer } from '../../run-disposers.ts'
import type { BoundaryStore as Store } from '../../core/ports/boundary-storage.ts'
import type { PersonaRow, PersonaRowInsert } from '../../core/ports/storage-boundary-ports.ts'
import {
  type BrowserSessionLoginConfig, isBrowserSessionConfig,
  type LoginCredentialFilePayload, type ResolvedPersona,
} from './vault-types.ts'
import {
  normalizeImportedSecret, readLoginCredentialFile, readVerifiedSecretFile,
  readSessionFileState,
} from './vault-credential-files.ts'
import { bundleSecrets, createSecretNeedleBuilder } from './vault-secret-needles.ts'
import { mergeEditedLoginConfig } from './vault-login-config-merge.ts'
import { assertRefreshUrlInScope } from './vault-refresh-url.ts'
import { readRetiredPersonaNeedles, removeRetiredPersonaNeedles, writeRetiredPersonaNeedles } from './vault-retired-needles.ts'
import { captureDocumentOf, type CaptureSnapshot, decodeCapture } from './session-snapshot-codec.ts'
import { captureSecrets, scopeToPersona } from './session-snapshot-scope.ts'
import {
  commitCapturedSession, dropMintedSession, readPersonaCapture, removeSessionFiles, sessionPathOf,
} from './session-snapshot-store.ts'
import { kovoCredentialsDir } from '../../core/config/kovo-paths.ts'
import type { HeaderBag } from '../../core/http/header-read.ts'
export type {
  CaptureDocument, LoginCredentialFilePayload, PlaywrightStorageCookie, PlaywrightStorageOrigin,
  PlaywrightStorageState, BrowserSessionLoginConfig, ResolvedPersona,
} from './vault-types.ts'
export { isBrowserSessionConfig } from './vault-types.ts'
export type {
  PersonaCookieRecord, PersonaOriginAttachment, PersonaStorageSnapshot, PersonaCredentialBundle,
  PersonaCredentialFrame, MintedPersonaSession,
} from './vault-bundle.ts'
export {
  isSessionExpired, normalizePersonaBundle, originMatchesAttachment, frameForSessionOrigin,
} from './vault-bundle.ts'
export {
  normalizeImportedSecret, readLoginCredentialFile, refreshPersonaSecret, refreshPersonaSession,
  buildPersonaHeader,
} from './vault-credential-files.ts'
export { assertOriginsWithinProjectScope } from './vault-scope-anchors.ts'
export { deletePersonaCredentialFiles } from '../../core/ports/storage-upward.ts'
export type { SecretNeedleProvenance, SecretNeedleBuilder } from './vault-secret-needles.ts'
export {
  MIN_PERSONA_SECRET_NEEDLE_LENGTH, MIN_PRIMARY_SECRET_NEEDLE_LENGTH,
  isAcceptablePrimarySecretNeedle, isAcceptableSecretNeedle, isScrubbableDerivedValue,
  createSecretNeedleBuilder, extractScrubbableCookieMapNeedles, bundleSecrets,
} from './vault-secret-needles.ts'
export type { CaptureSnapshot } from './session-snapshot-codec.ts'
export { captureDocumentOf, decodeCapture, normalizePlaywrightStorageState } from './session-snapshot-codec.ts'
export { captureSecrets, scopeToPersona } from './session-snapshot-scope.ts'
export { commitCapturedSession, commitPersonaSessionSnapshot, readPersonaCapture } from './session-snapshot-store.ts'

// Monotonic per-(runId, persona) revocation epochs (only revoked personas get entries; dropped at run cleanup):
// `revokePersona` bumps synchronously (O(1), no I/O), so every holder of an older epoch fails closed.
const personaRevocationEpochs = new Map<string, Map<string, number>>()
registerRunDisposer('custody:persona-revocation-epochs', runId => { personaRevocationEpochs.delete(runId) })
export const personaRevocationEpoch = (runId: string, persona: string): number => personaRevocationEpochs.get(runId)?.get(persona) ?? 0
export function revokePersona(runId: string, persona: string): number {
  const epochs = personaRevocationEpochs.get(runId) ?? personaRevocationEpochs.set(runId, new Map()).get(runId)!
  return epochs.set(persona, (epochs.get(persona) ?? 0) + 1).get(persona)!
}
export const isPersonaRevoked = (runId: string, persona: string, epoch: number): boolean => personaRevocationEpoch(runId, persona) !== epoch

/** Storage-owned projection (`storage/store-facade-personas.ts`) reached via the store session. */
export function listProjectPersonas(storage: Store, projectId: string): PublicPersona[] {
  return storage.session.listProjectPersonas(projectId)
}

/** Best effort: a capture holding nothing for the allowlist still registers; its first refresh signs it in. */
function seedCapturedSession(credentialPath: string, capture: CaptureSnapshot, allowlist: readonly string[]): void {
  try {
    commitCapturedSession(credentialPath, { capture, session: scopeToPersona(capture, allowlist) })
  } catch (err) {
    const error = err instanceof Error ? err.message : String(err)
    console.warn(JSON.stringify({ type: 'custody.capture.unseeded', error }))
  }
}

export function createProjectPersona(
  storage: Store,
  input: z.output<typeof createPersona>,
  extraHeaders?: HeaderBag,
  routingHeaders?: HeaderBag,
  plantedRows: readonly PersonaPlantedRow[] = [],
): { id: string; handle: string } {
  return storage.operate(input, () => {
    const project = storage.project(input.projectId)
    // Fail fast before any credential write: an out-of-scope origin would otherwise fail every run as opaque auth.
    assertOriginsWithinProjectScope(storage, project.id, input.originAllowlist)
    const dir = kovoCredentialsDir(storage.directory)
    mkdirSync(dir, { recursive: true, mode: 0o700 })
    chmodSync(dir, 0o700)
    const credentialId = 'persona-' + randomUUID()
    const path = join(dir, credentialId)

    let canaryMarkers = [...input.canaryMarkers]
    let fileBody: string
    let storedLoginConfig: PersonaLoginConfig | null = null
    let initialCapture: CaptureSnapshot | null = null

    if (input.authKind === 'login') {
      const isBrowserSession = isBrowserSessionConfig(input.loginConfig as { adapter?: string } | undefined)
      const isImported = canonicalPersonaLoginAdapter(input.loginConfig?.adapter) === 'imported'
      if (isBrowserSession) {
        const targetOrigin = input.originAllowlist[0]
        initialCapture = decodeCapture(input.secret, targetOrigin)
        const rawCfg = input.loginConfig as unknown as BrowserSessionLoginConfig
        storedLoginConfig = {
          adapter: 'browser_session' as unknown as PersonaLoginConfig['adapter'],
          ...(rawCfg.verifyPath ? { verifyPath: rawCfg.verifyPath } : {}),
          ...(rawCfg.loginUrl ? { loginUrl: rawCfg.loginUrl } : {}),
          ...(rawCfg.refreshIntervalSec ? { refreshIntervalSec: rawCfg.refreshIntervalSec } : {}),
          ...(rawCfg.refreshUrl ? { refreshUrl: rawCfg.refreshUrl } : {}),
          ...(rawCfg.idpOrigins?.length ? { idpOrigins: rawCfg.idpOrigins } : {}),
        } as PersonaLoginConfig
        assertRefreshUrlInScope(storedLoginConfig, input.originAllowlist)
        fileBody = JSON.stringify(captureDocumentOf(initialCapture))
      } else {
        if (!input.loginConfig || (!isImported && !input.loginConfig.email)) {
          throw new Error('Email and login configuration are required for Email + Password personas.')
        }
        const email = input.loginConfig.email?.trim() ?? ''
        let password = input.secret
        if (isImported) {
          password = normalizeImportedSecret(input.secret)
          if (!password) throw new Error('Paste the imported Cookie header, "Bearer <token>", or JWT.')
        }
        const { email: _omitEmail, ...restLoginConfig } = input.loginConfig
        storedLoginConfig = {
          ...restLoginConfig,
          ...(email ? { email } : {}),
        }
        // Sign-in identity providers come only from the lab's registered vendor state (`lab-sign-in-providers.ts`).
        if (!isImported) {
          storedLoginConfig = withAdmittedSignInOrigins(storage, project.id, storedLoginConfig, input.loginConfig.idpOrigins)
        }
        canaryMarkers = withLoginEmailCanary(storage, input.handle, canaryMarkers, email)
        const payload: LoginCredentialFilePayload = {
          v: 1,
          email,
          password,
        }
        fileBody = JSON.stringify(payload)
      }
    } else {
      fileBody = input.secret.trim()
    }

    const headerTemplates = input.authKind === 'login' ? loginHeaderTemplates(extraHeaders) : (extraHeaders ?? undefined)
    const routing = normalizePersonaRoutingHeaders(routingHeaders, input, headerTemplates)
    writeFileSync(path, fileBody, { mode: 0o600, flag: 'wx' })
    chmodSync(path, 0o600)
    writePersonaExtraHeadersFile(path, headerTemplates)
    writePersonaRoutingHeadersFile(path, routing)
    writePersonaPlantedRowsFile(path, plantedRows)
    lifecycleFile.writePersonaLifecycleFile(path, lifecycleFile.personaCustodyRecordOf(input.lifecycle ?? 'shared', input.custody))
    principalFile.writePersonaPrincipalFile(path, input.principalIdentifier)
    const dedupedAllowlist = [...new Set(input.originAllowlist)]
    if (initialCapture) seedCapturedSession(path, initialCapture, dedupedAllowlist)
    const personaId = randomUUID()
    try {
      storage.boundaryRows.insertPersona({
        id: personaId,
        projectId: project.id,
        handle: input.handle,
        roleLabel: input.roleLabel,
        tenantRef: input.tenantRef ?? null,
        parentTenantRef: input.parentTenantRef ?? null,
        platformScope: input.platformScope ?? false,
        privilege: input.privilege ?? null,
        entitlement: null,
        verifyPath: input.verifyPath || null,
        verifyRequest: null,
        signInCheck: null,
        originAllowlist: dedupedAllowlist,
        authKind: input.authKind,
        headerName: input.authKind === 'header' ? (input.headerName ?? 'X-Api-Key') : null,
        loginConfig: storedLoginConfig,
        credentialId,
        canaryMarkers,
        createdAt: Date.now(),
      })
    } catch (error) {
      removeSessionFiles(path)
      const sidecars = [`${path}.headers`, path + PERSONA_PLANTED_ROWS_SUFFIX,
        path + lifecycleFile.PERSONA_LIFECYCLE_SUFFIX, path + principalFile.PERSONA_PRINCIPAL_SUFFIX]
      for (const p of [path, ...sidecars]) { try { unlinkSync(p) } catch { /* ignore */ } }
      throw error
    }
    storage.event(null, 'persona.created', `Registered persona ${input.handle}.`, {
      projectId: project.id,
      personaId,
      handle: input.handle,
      authKind: input.authKind,
      adapter: storedLoginConfig?.adapter ?? null,
      origins: input.originAllowlist,
    })
    return { id: personaId, handle: input.handle }
  })
}

/** Workspace- and project-scoped `personas` row lookup (custody owns every persona row read/write). */
function findProjectPersonaRow(storage: Store, projectId: string, personaId: string): PersonaRow | undefined {
  return storage.boundaryRows.findProjectPersona(projectId, personaId)
}

/** The single persona-row UPDATE path, scoped to the owning project and workspace. */
function updateProjectPersonaRow(
  storage: Store, projectId: string, personaId: string, patch: Partial<PersonaRowInsert>,
): void {
  storage.boundaryRows.updateProjectPersona(projectId, personaId, patch)
}

/** Read one persona's stored login config; `undefined` when the persona does not exist in this project. */
export function readProjectPersonaLoginConfig(
  storage: Store, projectId: string, personaId: string,
): { loginConfig: PersonaLoginConfig | null } | undefined {
  const row = findProjectPersonaRow(storage, projectId, personaId)
  return row ? { loginConfig: row.loginConfig } : undefined
}

/** Replace one persona's stored login config (browser-session verify/IdP metadata edits). */
export function writeProjectPersonaLoginConfig(
  storage: Store, projectId: string, personaId: string, loginConfig: PersonaLoginConfig,
): void {
  updateProjectPersonaRow(storage, projectId, personaId, { loginConfig })
}

/**
 * Runs that approved a persona rebuild their read-time redaction keyring from its current files. Before an edit
 * retires values (rotated credential file, dropped session), snapshot every needle the persona yields so
 * the `.retired` sidecar keeps them; `null` when no run approves the persona. An unreadable persona fails closed.
 */
function snapshotNeedlesForApprovingRuns(storage: Store, projectId: string, persona: PersonaRow): string[] | null {
  if (storage.boundaryRows.projectRunIdsApprovingPersona(projectId, persona.id).length === 0) return null
  let resolved: Map<string, ResolvedPersona>
  try {
    resolved = resolveRunPersonas(storage, projectId, [persona.id])
  } catch (error) {
    throw new Error(
      `PERSONA_REDACTION_SNAPSHOT_FAILED: persona ${persona.handle} is approved by runs and its current credentials ` +
        `could not be read (${(error as Error).message}); delete those runs first or repair the credential.`,
    )
  }
  return buildPersonaSecretNeedles(resolved, { refreshFromDisk: false }).map(needle => needle.value)
}

export function updateProjectPersona(storage: Store, input: z.output<typeof updatePersona>): { id: string; handle: string } {
  return storage.operate(input, () => {
    storage.project(input.projectId)
    const existing = findProjectPersonaRow(storage, input.projectId, input.personaId)
    if (!existing) throw new Error('Persona not found.')
    assertOriginsWithinProjectScope(storage, input.projectId, input.originAllowlist)

    const dir = kovoCredentialsDir(storage.directory)
    mkdirSync(dir, { recursive: true, mode: 0o700 })
    chmodSync(dir, 0o700)

    const existingIsImported = existing.authKind === 'login' && canonicalPersonaLoginAdapter(existing.loginConfig?.adapter) === 'imported'
    const nextIsImported = input.authKind === 'login' && canonicalPersonaLoginAdapter(input.loginConfig?.adapter) === 'imported'
    const existingIsBrowserSession = existing.authKind === 'login' && isBrowserSessionConfig(existing.loginConfig as { adapter?: string } | null)
    // An omitted patch email keeps the stored one (same adapter), so it also decides browser-session vs login.
    const nextAdapter = input.loginConfig?.adapter
    const keepsEmail = input.loginConfig?.email === undefined && existing.authKind === 'login' &&
      canonicalPersonaLoginAdapter(existing.loginConfig?.adapter) === canonicalPersonaLoginAdapter(nextAdapter)
    const nextEmail = (keepsEmail ? existing.loginConfig?.email : input.loginConfig?.email) ?? undefined
    const nextIsBrowserSession =
      input.authKind === 'login' && isBrowserSessionConfig(nextAdapter ? { adapter: nextAdapter, email: nextEmail } : null)
    const sameAuthKind =
      existing.authKind === input.authKind &&
      existingIsImported === nextIsImported &&
      existingIsBrowserSession === nextIsBrowserSession

    const rawSecret = input.secret ?? ''
    const hasNewSecret = rawSecret.trim().length > 0
    if (!sameAuthKind && !hasNewSecret) {
      throw new Error(
        nextIsBrowserSession
          ? 'A captured or imported browser session (storageState) is required when switching to Browser Session.'
          : nextIsImported
            ? 'Imported cookie or token value is required when switching sign-in method.'
            : 'Credential secret is required when switching sign-in method.',
      )
    }

    const retiredNeedles = snapshotNeedlesForApprovingRuns(storage, input.projectId, existing)
    // The edit payload patches the stored login config (same sign-in method); a method switch starts fresh.
    const mergeBase = sameAuthKind && existing.authKind === 'login' ? existing.loginConfig : null
    let canaryMarkers = [...(input.canaryMarkers ?? existing.canaryMarkers)]
    let storedLoginConfig: PersonaLoginConfig | null = null
    let newFileBody: string | null = null
    let nextCapture: CaptureSnapshot | null = null

    if (input.authKind === 'login') {
      if (!input.loginConfig) throw new Error('Email and login configuration are required for Email + Password personas.')
      if (nextIsBrowserSession) {
        const { verifyPath, loginUrl, refreshIntervalSec, refreshUrl, idpOrigins } = input.loginConfig
        const patch = { adapter: 'browser_session', verifyPath, loginUrl, refreshIntervalSec, refreshUrl, idpOrigins } as const
        storedLoginConfig = mergeEditedLoginConfig(mergeBase, patch)
        assertRefreshUrlInScope(storedLoginConfig, input.originAllowlist)
        if (hasNewSecret) {
          nextCapture = decodeCapture(rawSecret, input.originAllowlist[0])
          newFileBody = JSON.stringify(captureDocumentOf(nextCapture))
        }
      } else {
        storedLoginConfig = mergeEditedLoginConfig(mergeBase, input.loginConfig)
        if (!nextIsImported) {
          const requested = input.loginConfig.idpOrigins ?? undefined
          storedLoginConfig = withAdmittedSignInOrigins(storage, input.projectId, storedLoginConfig, requested)
        }
        const email = storedLoginConfig.email?.trim() ?? ''
        if (!nextIsImported && !email) {
          throw new Error('Email and login configuration are required for Email + Password personas.')
        }
        canaryMarkers = withLoginEmailCanary(storage, existing.handle, canaryMarkers, email)
        if (hasNewSecret) {
          let password = rawSecret
          if (nextIsImported) {
            password = normalizeImportedSecret(rawSecret)
            if (!password) throw new Error('Paste the imported Cookie header, "Bearer <token>", or JWT.')
          }
          const payload: LoginCredentialFilePayload = { v: 1, email, password }
          newFileBody = JSON.stringify(payload)
        } else if (!nextIsImported) {
          // Preserve existing password while keeping stored login email in sync.
          const oldPath = join(dir, existing.credentialId)
          try {
            const parsed = JSON.parse(readFileSync(oldPath, 'utf8')) as Partial<LoginCredentialFilePayload>
            if (parsed && typeof parsed.password === 'string' && parsed.email !== email) {
              const payload: LoginCredentialFilePayload = { v: 1, email, password: parsed.password }
              newFileBody = JSON.stringify(payload)
            }
          } catch {
            throw new Error('Existing credential could not be read; enter a new password.')
          }
        }
      }
    } else if (hasNewSecret) {
      newFileBody = rawSecret.trim()
    }

    const oldBasePath = join(dir, existing.credentialId)
    let nextCredentialId = existing.credentialId
    let rotatedPath: string | null = null

    if (newFileBody !== null) {
      nextCredentialId = 'persona-' + randomUUID()
      rotatedPath = join(dir, nextCredentialId)
      writeFileSync(rotatedPath, newFileBody, { mode: 0o600, flag: 'wx' })
      chmodSync(rotatedPath, 0o600)
    }
    const nextBasePath = rotatedPath ?? oldBasePath

    const dedupedAllowlist = [...new Set(input.originAllowlist)]
    try {
      if (retiredNeedles) writeRetiredPersonaNeedles(nextBasePath, retiredNeedles)
      updateProjectPersonaRow(storage, input.projectId, existing.id, {
        roleLabel: input.roleLabel,
        tenantRef: input.tenantRef !== undefined ? (input.tenantRef ?? null) : existing.tenantRef,
        parentTenantRef: input.parentTenantRef !== undefined ? (input.parentTenantRef ?? null) : existing.parentTenantRef,
        platformScope: input.platformScope ?? existing.platformScope,
        privilege: input.privilege !== undefined ? (input.privilege ?? null) : existing.privilege,
        originAllowlist: dedupedAllowlist,
        authKind: input.authKind,
        headerName: input.authKind === 'header' ? (input.headerName ?? 'X-Api-Key') : null,
        ...(input.authKind === 'login' ? { verifyPath: null } : {}),
        verifyRequest: null,
        signInCheck: null, // like the cached session below: an edited account has not signed in yet
        loginConfig: storedLoginConfig,
        credentialId: nextCredentialId,
        canaryMarkers,
      })
    } catch (error) {
      if (rotatedPath) {
        try { unlinkSync(rotatedPath) } catch { /* ignore */ }
        removeRetiredPersonaNeedles(rotatedPath)
      }
      throw error
    }

    if (!retiredNeedles) removeRetiredPersonaNeedles(nextBasePath)
    if (rotatedPath) {
      removeRetiredPersonaNeedles(oldBasePath)
      principalFile.removePersonaPrincipalFile(oldBasePath) // a rotated jar may belong to another principal
      try { unlinkSync(oldBasePath) } catch { /* ignore */ }
      try { renameSync(oldBasePath + '.headers', rotatedPath + '.headers') } catch { /* no sidecar */ }
      const routingSuffix = PERSONA_ROUTING_HEADERS_SUFFIX
      try { renameSync(oldBasePath + routingSuffix, rotatedPath + routingSuffix) } catch { /* no sidecar */ }
      const plantedSuffix = PERSONA_PLANTED_ROWS_SUFFIX
      try { renameSync(oldBasePath + plantedSuffix, rotatedPath + plantedSuffix) } catch { /* no sidecar */ }
    }
    lifecycleFile.carryPersonaLifecycleFile(oldBasePath, nextBasePath, { lifecycle: input.lifecycle, custody: input.custody })
    // Invalidate any cached minted session when credentials or login config are updated.
    if (rotatedPath) removeSessionFiles(oldBasePath)
    else dropMintedSession(oldBasePath)
    if (nextCapture && rotatedPath) seedCapturedSession(rotatedPath, nextCapture, dedupedAllowlist)

    storage.event(null, 'persona.updated', `Updated persona ${existing.handle}.`, {
      projectId: input.projectId,
      personaId: existing.id,
      handle: existing.handle,
      authKind: input.authKind,
      adapter: storedLoginConfig?.adapter ?? null,
      origins: input.originAllowlist,
      credentialRotated: Boolean(rotatedPath),
    })
    return { id: existing.id, handle: existing.handle }
  })
}

export interface CreateBrowserSessionPersonaInput {
  requestId: string
  projectId: string
  handle: string
  roleLabel: string
  tenantRef?: string | null
  parentTenantRef?: string | null
  platformScope?: boolean
  privilege?: PersonaPrivilege | null
  originAllowlist: string[]
  /** Either a raw Playwright storageState object/JSON string or a `CaptureDocument`. */
  storageState: unknown
  observedHeaders?: HeaderBag
  verifyPath?: string | undefined
  /** Renewal endpoint on an allowlisted or approved `idpOrigins` origin; the refresher may `POST` to exactly it. */
  refreshUrl?: string | undefined
  idpOrigins?: string[] | undefined
  refreshIntervalSec?: number | undefined
  canaryMarkers?: string[] | undefined
}

export function createBrowserSessionPersona(
  storage: Store,
  input: CreateBrowserSessionPersonaInput,
): { id: string; handle: string } {
  const scopedAllowlist = assertOriginsWithinProjectScope(storage, input.projectId, input.originAllowlist)
  const targetOrigin = scopedAllowlist[0]
  const capture = decodeCapture(
    input.storageState,
    targetOrigin,
    input.observedHeaders ?? undefined,
  )
  return createProjectPersona(storage, {
    requestId: input.requestId,
    projectId: input.projectId,
    handle: input.handle,
    roleLabel: input.roleLabel,
    ...(input.tenantRef !== undefined ? { tenantRef: input.tenantRef } : {}),
    ...(input.parentTenantRef !== undefined ? { parentTenantRef: input.parentTenantRef } : {}),
    ...(input.platformScope !== undefined ? { platformScope: input.platformScope } : {}),
    ...(input.privilege !== undefined ? { privilege: input.privilege } : {}),
    originAllowlist: scopedAllowlist,
    authKind: 'login',
    loginConfig: {
      adapter: 'browser_session' as unknown as PersonaLoginConfig['adapter'],
      ...(input.verifyPath ? { verifyPath: input.verifyPath } : {}),
      ...(input.refreshUrl ? { refreshUrl: input.refreshUrl } : {}),
      ...(input.idpOrigins?.length ? { idpOrigins: input.idpOrigins } : {}),
      ...(input.refreshIntervalSec ? { refreshIntervalSec: input.refreshIntervalSec } : {}),
    } as PersonaLoginConfig,
    secret: JSON.stringify(captureDocumentOf(capture)),
    canaryMarkers: input.canaryMarkers ?? [],
  })
}

export interface UpdateBrowserSessionPersonaInput {
  requestId: string
  projectId: string
  personaId: string
  roleLabel: string
  tenantRef?: string | null
  parentTenantRef?: string | null
  platformScope?: boolean
  privilege?: PersonaPrivilege | null
  originAllowlist: string[]
  /** Optional replacement Playwright storageState or `CaptureDocument`; omit to keep existing. */
  storageState?: unknown
  observedHeaders?: HeaderBag
  /** Omitted keeps the stored verify path; `null` clears it. */
  verifyPath?: string | null | undefined
  /** Omitted keeps the stored refresh URL; `null` clears it. */
  refreshUrl?: string | null | undefined
  /** Omitted keeps the stored identity providers; `[]` clears them. */
  idpOrigins?: string[] | undefined
  refreshIntervalSec?: number | undefined
  canaryMarkers?: string[] | undefined
}

export function updateBrowserSessionPersona(
  storage: Store,
  input: UpdateBrowserSessionPersonaInput,
): { id: string; handle: string } {
  const scopedAllowlist = assertOriginsWithinProjectScope(storage, input.projectId, input.originAllowlist)
  const hasReplacement = input.storageState !== undefined && input.storageState !== null && input.storageState !== ''
  const secret = hasReplacement
    ? JSON.stringify(captureDocumentOf(decodeCapture(input.storageState, scopedAllowlist[0], input.observedHeaders ?? undefined)))
    : undefined
  return updateProjectPersona(storage, {
    requestId: input.requestId,
    projectId: input.projectId,
    personaId: input.personaId,
    roleLabel: input.roleLabel,
    ...(input.tenantRef !== undefined ? { tenantRef: input.tenantRef } : {}),
    ...(input.parentTenantRef !== undefined ? { parentTenantRef: input.parentTenantRef } : {}),
    ...(input.platformScope !== undefined ? { platformScope: input.platformScope } : {}),
    ...(input.privilege !== undefined ? { privilege: input.privilege } : {}),
    originAllowlist: scopedAllowlist,
    authKind: 'login',
    // A patch: omitted keys (loginUrl, refresh cadence, verify origin/IdPs) keep their stored values.
    loginConfig: {
      adapter: 'browser_session',
      ...(input.verifyPath !== undefined ? { verifyPath: input.verifyPath } : {}),
      ...(input.refreshUrl !== undefined ? { refreshUrl: input.refreshUrl } : {}),
      ...(input.idpOrigins !== undefined ? { idpOrigins: input.idpOrigins } : {}),
      ...(input.refreshIntervalSec ? { refreshIntervalSec: input.refreshIntervalSec } : {}),
    },
    ...(secret !== undefined ? { secret } : {}),
    ...(input.canaryMarkers ? { canaryMarkers: input.canaryMarkers } : {}),
  })
}

export function deleteProjectPersona(storage: Store, input: z.output<typeof deletePersona>): { id: string } {
  return storage.operate(input, () => {
    storage.project(input.projectId)
    const existing = findProjectPersonaRow(storage, input.projectId, input.personaId)
    if (!existing) throw new Error('Persona not found.')
    // Read-time redaction rebuilds each run's keyring from every persona it EVER approved; removing one a run
    // approved would drop its secret needles from every later read of that run's transcripts/exports.
    const referencingRuns = storage.boundaryRows.projectRunIdsApprovingPersona(input.projectId, existing.id)
    if (referencingRuns.length > 0) {
      throw new Error(
        `PERSONA_REFERENCED_BY_RUNS: persona ${existing.handle} is approved by run(s) ${referencingRuns.join(', ')}; ` +
          'delete those runs first so their redaction keyrings keep this persona\'s secrets.',
      )
    }
    storage.boundaryRows.deletePersona(existing.id)
    const basePath = join(kovoCredentialsDir(storage.directory), existing.credentialId)
    removeSessionFiles(basePath)
    const sidecars = [basePath + '.headers', basePath + PERSONA_PLANTED_ROWS_SUFFIX,
      basePath + lifecycleFile.PERSONA_LIFECYCLE_SUFFIX, basePath + principalFile.PERSONA_PRINCIPAL_SUFFIX]
    for (const p of [basePath, ...sidecars]) { try { unlinkSync(p) } catch { /* ignore */ } }
    removeRetiredPersonaNeedles(basePath)
    storage.event(null, 'persona.deleted', `Removed persona ${existing.handle}.`, { projectId: input.projectId, personaId: existing.id })
    return { id: existing.id }
  })
}

/**
 * The one read-time redaction keyring for a run's personas (worker sessions, run files, exports). Covers every persona
 * the run has EVER approved (append-only `run_persona_keyring`), so a scope edit that narrows the active personas never
 * narrows redaction of transcripts that already hold their secrets. Fails closed (`load_error`) when any of them no
 * longer resolves: a silently smaller keyring would render that persona's secrets unredacted. A run that never
 * approved a persona has a legitimate `empty` keyring.
 */
export function loadRunPersonaKeyring(
  storage: Store,
  run: { readonly id: string; readonly projectId: string },
): KeyringLoad<NamedSecret> {
  return loadKeyring('persona_secrets', () => {
    const everApprovedIds = storage.boundaryRows.runKeyringPersonaIds(run.id)
    const resolved = resolveRunPersonas(storage, run.projectId, everApprovedIds)
    const resolvedIds = new Set([...resolved.values()].map(persona => persona.id))
    const missing = everApprovedIds.filter(id => !resolvedIds.has(id))
    if (missing.length > 0) {
      throw new Error(`approved persona(s) ${missing.join(', ')} no longer resolve; run redaction keyring is incomplete.`)
    }
    return personaSecrets(resolved)
  })
}

export function resolveRunPersonas(storage: Store, projectId: string, approvedPersonaIds: readonly string[]): Map<string, ResolvedPersona> {
  const allowed = new Set(approvedPersonaIds)
  const map = new Map<string, ResolvedPersona>()
  if (!allowed.size) return map
  // Approved order, never SQLite row order.
  const rows = storage.boundaryRows.listProjectPersonaRows(projectId)
    .sort((a, b) => approvedPersonaIds.indexOf(a.id) - approvedPersonaIds.indexOf(b.id))
  for (const row of rows) {
    if (!allowed.has(row.id)) continue
    const path = join(kovoCredentialsDir(storage.directory), row.credentialId)
    const retired = readRetiredPersonaNeedles(path)
    const routing = readPersonaRoutingHeadersFile(path, row)
    const plantedRows = readPersonaPlantedRowsFile(path, row.canaryMarkers)
    const sidecars = {
      ...(retired.length > 0 ? { retiredNeedles: retired } : {}),
      ...(routing ? { routingHeaders: routing } : {}),
      ...(plantedRows.length > 0 ? { plantedRows } : {}),
      ...lifecycleFile.readPersonaLifecycleFile(path),
      ...(row.authKind !== 'login' ? principalFile.readPersonaPrincipalFile(path) : {}),
    }

    if (row.authKind === 'login') {
      const sessionPath = sessionPathOf(path)
      const sessionState = readSessionFileState(sessionPath)
      const sessionRead = sessionState.kind === 'held' ? sessionState : null
      if (isBrowserSessionConfig(row.loginConfig as { adapter?: string } | null)) {
        const { capture, mtimeMs, ino } = readPersonaCapture(path)
        const history: string[] = captureSecrets(capture)
        if (sessionRead) {
          if (sessionRead.session.value && !history.includes(sessionRead.session.value)) {
            history.push(sessionRead.session.value)
          }
          for (const tok of sessionRead.session.scrubTokens ?? []) {
            if (tok && !history.includes(tok)) history.push(tok)
          }
          for (const tok of bundleSecrets(sessionRead.session.bundle)) {
            if (tok && !history.includes(tok)) history.push(tok)
          }
        }
        const extraHeaders = resolveLoginPersonaExtraHeaders(storage, row, path, sessionRead?.session ?? null)
        map.set(row.handle, {
          id: row.id,
          handle: row.handle,
          roleLabel: row.roleLabel,
          tenantRef: row.tenantRef ?? null,
          parentTenantRef: row.parentTenantRef ?? null,
          platformScope: row.platformScope,
          privilege: row.privilege ?? null,
          originAllowlist: row.originAllowlist,
          authKind: row.authKind,
          headerName: row.headerName,
          loginConfig: row.loginConfig ?? null,
          ...(extraHeaders ? { extraHeaders } : {}),
          ...(capture.livenessCalibration ? { livenessCalibration: capture.livenessCalibration } : {}),
          ...(capture.custodyManifest ? { custodyManifest: capture.custodyManifest } : {}),
          credentialId: row.credentialId,
          secret: sessionRead?.session.value || history[0] || 'browser_session',
          canaryMarkers: row.canaryMarkers,
          secretPath: path,
          secretMtimeMs: mtimeMs,
          secretIno: ino,
          secretHistory: history,
          sessionPath,
          sessionMtimeMs: sessionRead?.stamp.mtimeMs,
          sessionIno: sessionRead?.stamp.ino,
          session: sessionRead?.session ?? null,
          ...sidecars,
        })
        continue
      }

      const allowEmptyEmail = canonicalPersonaLoginAdapter(row.loginConfig?.adapter) === 'imported'
      const { password, mtimeMs, ino } = readLoginCredentialFile(path, { allowEmptyEmail })
      const history: string[] = [password]
      const extraHeaders = resolveLoginPersonaExtraHeaders(storage, row, path, sessionRead?.session ?? null)
      if (sessionRead) {
        if (sessionRead.session.value && !history.includes(sessionRead.session.value)) {
          history.push(sessionRead.session.value)
        }
        for (const tok of sessionRead.session.scrubTokens ?? []) {
          if (tok && !history.includes(tok)) history.push(tok)
        }
        for (const tok of bundleSecrets(sessionRead.session.bundle)) {
          if (tok && !history.includes(tok)) history.push(tok)
        }
      }
      map.set(row.handle, {
        id: row.id,
        handle: row.handle,
        roleLabel: row.roleLabel,
        tenantRef: row.tenantRef ?? null,
        parentTenantRef: row.parentTenantRef ?? null,
        platformScope: row.platformScope,
        privilege: row.privilege ?? null,
        originAllowlist: row.originAllowlist,
        authKind: row.authKind,
        headerName: row.headerName,
        loginConfig: row.loginConfig ?? null,
        ...(sessionRead?.session.custodyManifest
          ? { custodyManifest: sessionRead.session.custodyManifest }
          : {}),
        credentialId: row.credentialId,
        secret: password,
        canaryMarkers: row.canaryMarkers,
        secretPath: path,
        secretMtimeMs: mtimeMs,
        secretIno: ino,
        secretHistory: history,
        sessionPath,
        sessionMtimeMs: sessionRead?.stamp.mtimeMs,
        sessionIno: sessionRead?.stamp.ino,
        session: sessionRead?.session ?? null,
        ...(extraHeaders ? { extraHeaders } : {}),
        ...sidecars,
      })
      continue
    }

    const { secret, mtimeMs, ino } = readVerifiedSecretFile(path)
    const extraHeaders = readPersonaExtraHeadersFile(path)
    map.set(row.handle, {
      id: row.id,
      handle: row.handle,
      roleLabel: row.roleLabel,
      tenantRef: row.tenantRef ?? null,
      parentTenantRef: row.parentTenantRef ?? null,
      platformScope: row.platformScope,
      privilege: row.privilege ?? null,
      originAllowlist: row.originAllowlist,
      authKind: row.authKind,
      headerName: row.headerName,
      loginConfig: row.loginConfig ?? null,
      credentialId: row.credentialId,
      secret,
      canaryMarkers: row.canaryMarkers,
      secretPath: path,
      secretMtimeMs: mtimeMs,
      secretIno: ino,
      secretHistory: [secret],
      ...(extraHeaders ? { extraHeaders } : {}),
      ...sidecars,
    })
  }
  return map
}

/**
 * Builds provenance-tiered exact-scrub secret needles for a resolved persona map (R4-H-2).
 * Shared authoritative entry point for both `personaSecrets` and WS-3 (`getKernelSecrets`).
 */
export function buildPersonaSecretNeedles(
  resolved: ReadonlyMap<string, ResolvedPersona>,
  options: {
    placeholderFor?: (persona: ResolvedPersona) => string
    refreshFromDisk?: boolean
  } = {},
): NamedSecret[] {
  const builder = createSecretNeedleBuilder()
  for (const persona of resolved.values()) {
    builder.addPersona(persona, {
      ...(options.placeholderFor ? { placeholder: options.placeholderFor(persona) } : {}),
      refreshFromDisk: options.refreshFromDisk,
    })
  }
  return builder.build()
}

export function personaSecrets(resolved: ReadonlyMap<string, ResolvedPersona>): NamedSecret[] {
  return buildPersonaSecretNeedles(resolved)
}
