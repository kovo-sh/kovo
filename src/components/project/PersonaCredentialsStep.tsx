import type { Dispatch, SetStateAction } from 'react'
import { HTTP_HEADER_NAME_PATTERN } from '../../domain.ts'
import type { PersonaLoginAdapter } from '../../domain.ts'
import { cn } from '../../lib/cn.ts'
import type { useAction } from '../common.tsx'
import { Icon } from '../run/icons.tsx'
import { Badge } from '../ui/badge.tsx'
import { Button } from '../ui/button.tsx'
import { Disclosure, DisclosureContent, DisclosureTrigger } from '../ui/disclosure.tsx'
import { Input, NativeSelect, Textarea } from '../ui/input.tsx'
import { parseOriginList, STEP_PANEL_MOTION } from './persona-form-model.ts'
import type {
  CaptureSummary,
  StaticCredentialKind,
  UniversalAuthMode,
  personaSaveGate,
} from './persona-form-model.ts'
import { LOGIN_URL_PLACEHOLDERS, safeHost } from './types.ts'

type SetString = Dispatch<SetStateAction<string>>

export interface PersonaCredentialsStepProps {
  stepDirection: 1 | -1
  authMode: UniversalAuthMode
  personaAction: Pick<ReturnType<typeof useAction>, 'pending'>
  keepingSameAuthKind: boolean
  saveGate: ReturnType<typeof personaSaveGate>
  // Browser Session capture / storageState import
  captureBusy: boolean
  captureError: string
  capturedSummary: CaptureSummary | null
  startingHostOptions: readonly string[]
  effectiveStartOrigin: string
  setSelectedStartOrigin: SetString
  handleStartInteractiveCapture: () => Promise<void>
  importOpen: boolean
  setImportOpen: Dispatch<SetStateAction<boolean>>
  importJsonText: string
  setImportJsonText: SetString
  importNote: string
  validateAndStageStorageStateJson: (rawText: string) => void
  // Header / Cookie / cURL and Automated Login credentials
  curlPaste: string
  setCurlPaste: SetString
  curlNote: string
  applyCurlParse: (rawText: string) => void
  staticKind: StaticCredentialKind
  setStaticKind: Dispatch<SetStateAction<StaticCredentialKind>>
  headerName: string
  setHeaderName: SetString
  secret: string
  setSecret: SetString
  secretError: string
  setSecretError: SetString
  isImported: boolean
  loginEmail: string
  setLoginEmail: SetString
  // Advanced configuration
  advancedOpen: boolean
  setAdvancedOpen: Dispatch<SetStateAction<boolean>>
  verifyOrigin: string
  setVerifyOrigin: SetString
  verifyPath: string
  setVerifyPath: SetString
  idpOriginsText: string
  setIdpOriginsText: SetString
  loginAdapter: PersonaLoginAdapter
  setLoginAdapter: Dispatch<SetStateAction<PersonaLoginAdapter>>
  loginUrl: string
  setLoginUrl: SetString
  origins: string
  setOrigins: SetString
}

/** Step 3: per-method credentials (live capture / storageState, header-cookie-cURL, automated login) + Advanced. */
export function PersonaCredentialsStep({
  stepDirection,
  authMode,
  personaAction,
  keepingSameAuthKind,
  saveGate,
  captureBusy,
  captureError,
  capturedSummary,
  startingHostOptions,
  effectiveStartOrigin,
  setSelectedStartOrigin,
  handleStartInteractiveCapture,
  importOpen,
  setImportOpen,
  importJsonText,
  setImportJsonText,
  importNote,
  validateAndStageStorageStateJson,
  curlPaste,
  setCurlPaste,
  curlNote,
  applyCurlParse,
  staticKind,
  setStaticKind,
  headerName,
  setHeaderName,
  secret,
  setSecret,
  secretError,
  setSecretError,
  isImported,
  loginEmail,
  setLoginEmail,
  advancedOpen,
  setAdvancedOpen,
  verifyOrigin,
  setVerifyOrigin,
  verifyPath,
  setVerifyPath,
  idpOriginsText,
  setIdpOriginsText,
  loginAdapter,
  setLoginAdapter,
  loginUrl,
  setLoginUrl,
  origins,
  setOrigins,
}: PersonaCredentialsStepProps) {
  return (
    <div
      data-slot="persona-step-panel"
      data-step="3"
      className={cn(
        STEP_PANEL_MOTION,
        stepDirection > 0 ? 'starting:translate-x-2' : 'starting:-translate-x-2',
      )}
    >
      {/* Mode 1: Universal Browser Session (Embedded Live-Login Browser + storageState.json Fallback) */}
      {authMode === 'browser_session' &&
        (() => {
          const reviewVerifyOrigin =
            verifyOrigin.trim() ||
            capturedSummary?.verifyOrigin ||
            capturedSummary?.targetOrigin ||
            ''
          const reviewVerifyPath = verifyPath.trim() || capturedSummary?.verifyPath || '/'
          const reviewVerifyUrl = reviewVerifyOrigin
            ? `${reviewVerifyOrigin}${reviewVerifyPath.startsWith('/') ? reviewVerifyPath : `/${reviewVerifyPath}`}`
            : ''
          const reviewScopeHosts = [
            ...new Set(parseOriginList(origins).map(safeHost).filter(Boolean)),
          ]
          const reviewIdpHosts = [
            ...new Set(parseOriginList(idpOriginsText).map(safeHost).filter(Boolean)),
          ]
          const reviewPillText = [
            reviewVerifyUrl ? `Verify at ${reviewVerifyUrl}` : '',
            reviewScopeHosts.length > 0 ? `Scope: ${reviewScopeHosts.join(', ')}` : '',
            reviewIdpHosts.length > 0 ? `IdP: ${reviewIdpHosts.join(', ')}` : '',
          ]
            .filter(Boolean)
            .join(' · ')
          return (
            <div className="grid gap-3 rounded-[9px] border border-line-2 bg-sunk p-3.5">
              <p className="m-0 text-[12px] leading-[18px] text-fg-muted">
                Open a live sign-in browser to capture session cookies and storage after you log in,
                or import an existing Playwright{' '}
                <code className="font-mono text-[11.5px] text-fg">storageState.json</code> file.
              </p>
              <div className="flex flex-wrap items-center justify-between gap-2">
                <div className="flex min-w-0 flex-wrap items-center gap-2">
                  {startingHostOptions.length > 0 && (
                    <NativeSelect
                      aria-label="Starting host"
                      name="startingHost"
                      className="h-[28px] w-auto min-w-[160px] max-w-[240px] font-mono text-[11.5px]"
                      value={effectiveStartOrigin}
                      disabled={captureBusy || personaAction.pending}
                      onChange={e => setSelectedStartOrigin(e.target.value)}
                    >
                      {startingHostOptions.map(originOption => (
                        <option key={originOption} value={originOption}>
                          {safeHost(originOption)}
                        </option>
                      ))}
                    </NativeSelect>
                  )}
                  <Button
                    type="button"
                    variant="outline"
                    className="h-[28px] shrink-0 px-3"
                    disabled={captureBusy || personaAction.pending}
                    onClick={() => void handleStartInteractiveCapture()}
                  >
                    <Icon name="globe" size={14} />
                    {captureBusy ? 'Launching browser…' : 'Sign in with browser'}
                  </Button>
                  <Button
                    type="button"
                    variant="outline"
                    className="h-[28px] shrink-0"
                    disabled={captureBusy || personaAction.pending}
                    onClick={() => setImportOpen(prev => !prev)}
                  >
                    {importOpen ? 'Hide storageState import' : 'Import storageState.json'}
                  </Button>
                </div>
                {capturedSummary && (
                  <Badge variant="ok">
                    Captured {capturedSummary.cookieCount} cookie
                    {capturedSummary.cookieCount === 1 ? '' : 's'}
                    {capturedSummary.originCount > 0
                      ? ` · ${capturedSummary.originCount} origin${capturedSummary.originCount === 1 ? '' : 's'}`
                      : ''}
                    {capturedSummary.hasAuthorizationHeader ? ' · Bearer' : ''}
                  </Badge>
                )}
                {!capturedSummary && keepingSameAuthKind && (
                  <span className="text-[11.5px] text-fg-subtle">
                    Leave blank to keep existing secret (or re-capture to refresh cookies).
                  </span>
                )}
              </div>

              {!saveGate.allowed && (
                <p
                  className="m-0 flex items-start gap-1.5 text-[11.5px] leading-4 text-fg-muted"
                  data-slot="capture-required"
                >
                  <Icon name="lock" size={12} className="mt-0.5 flex-none text-fg-subtle" />
                  <span>
                    Saving unlocks after you sign in with the browser and capture the session (or
                    stage a storageState.json import).
                  </span>
                </p>
              )}

              {capturedSummary && reviewPillText && (
                <div
                  data-testid="captured-session-review"
                  className="flex min-w-0 items-center justify-between gap-2 rounded-[7px] border border-ok/35 bg-ok-soft px-2.5 py-1.5 text-[11.5px] text-fg"
                >
                  <div className="flex min-w-0 flex-1 items-center gap-1.5">
                    <Icon name="check" size={13} className="shrink-0 text-ok" />
                    <span
                      className="min-w-0 flex-1 truncate font-mono text-[11.5px]"
                      title={reviewPillText}
                    >
                      {reviewPillText}
                    </span>
                  </div>
                  <button
                    type="button"
                    className="h-auto shrink-0 cursor-pointer whitespace-normal border-0 bg-transparent px-1 py-0 text-[11.5px] font-medium text-accent shadow-none hover:underline"
                    onClick={() => setAdvancedOpen(true)}
                  >
                    Edit
                  </button>
                </div>
              )}

              {importOpen && (
                <div className="grid gap-2 border-t border-line pt-3">
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <span className="text-[12px] font-medium text-fg-muted">
                      Import Playwright <code className="font-mono">storageState.json</code>
                    </span>
                    <label className="cursor-pointer text-[11.5px] font-medium text-accent hover:underline">
                      Choose .json file
                      <input
                        type="file"
                        accept=".json,application/json"
                        className="sr-only"
                        onChange={e => {
                          const file = e.target.files?.[0]
                          if (!file) return
                          void file.text().then(text => {
                            setImportJsonText(text)
                            validateAndStageStorageStateJson(text)
                          })
                        }}
                      />
                    </label>
                  </div>
                  <Textarea
                    className="w-full font-mono text-[11.5px]"
                    rows={4}
                    value={importJsonText}
                    onChange={e => setImportJsonText(e.target.value)}
                    placeholder='{"cookies": [...], "origins": [...]}'
                  />
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <span className="min-w-0 flex-1 text-[11.5px] text-fg-subtle">
                      {importNote}
                    </span>
                    <Button
                      type="button"
                      variant="outline"
                      disabled={!importJsonText.trim()}
                      onClick={() => validateAndStageStorageStateJson(importJsonText)}
                    >
                      Validate JSON
                    </Button>
                  </div>
                </div>
              )}

              {captureError && (
                <p className="m-0 text-[12px] text-danger" role="alert">
                  {captureError}
                </p>
              )}
            </div>
          )
        })()}

      {/* Mode 2: Header / Cookie / cURL */}
      {authMode === 'header_cookie' && (
        <div className="grid gap-3">
          <div className="grid gap-1.5">
            <span className="text-[12px] font-medium text-fg-muted">Quick paste (optional)</span>
            <div className="flex items-center gap-2">
              <Input
                className="min-w-0 flex-1 font-mono text-[12px]"
                aria-label="Paste cURL or auth header"
                value={curlPaste}
                onChange={e => setCurlPaste(e.target.value)}
                onPaste={e => {
                  const pasted = e.clipboardData.getData('text')
                  if (pasted) {
                    e.preventDefault()
                    applyCurlParse(pasted)
                  }
                }}
                placeholder="Paste DevTools Copy as cURL, Cookie:, or Authorization: Bearer header…"
              />
              <Button
                type="button"
                variant="outline"
                className="h-[28px] shrink-0"
                onClick={() => applyCurlParse(curlPaste)}
                disabled={!curlPaste.trim()}
              >
                Paste from cURL
              </Button>
            </div>
            {curlNote && <span className="text-[11.5px] text-fg-subtle">{curlNote}</span>}
          </div>

          <label className="grid gap-1.5 text-[12px] font-medium text-fg-muted">
            Credential type
            <NativeSelect
              className="w-full"
              name="authKind"
              value={staticKind}
              onChange={e => setStaticKind(e.target.value as StaticCredentialKind)}
            >
              <option value="cookie">Session cookie (Cookie: …)</option>
              <option value="bearer">Bearer token (Authorization: Bearer …)</option>
              <option value="header">Custom request header</option>
            </NativeSelect>
          </label>

          {staticKind === 'header' ? (
            <div className="grid grid-cols-1 items-start gap-3 sm:grid-cols-2">
              <label className="grid gap-1.5 text-[12px] font-medium text-fg-muted">
                Header name
                <Input
                  className="w-full font-mono text-[12px]"
                  name="headerName"
                  required
                  pattern={HTTP_HEADER_NAME_PATTERN}
                  placeholder="X-Api-Key"
                  value={headerName}
                  onChange={e => setHeaderName(e.target.value)}
                />
              </label>
              <label className="grid gap-1.5 text-[12px] font-medium text-fg-muted">
                Credential secret
                <Input
                  className="w-full"
                  name="secret"
                  type="password"
                  maxLength={4096}
                  autoComplete="off"
                  aria-invalid={secretError ? true : undefined}
                  aria-describedby={secretError ? 'persona-secret-err' : undefined}
                  value={secret}
                  onChange={e => {
                    setSecret(e.target.value)
                    if (secretError) setSecretError('')
                  }}
                  placeholder={
                    keepingSameAuthKind
                      ? 'Leave blank to keep existing secret'
                      : 'Never displayed back after saving'
                  }
                />
                {secretError && (
                  <p id="persona-secret-err" className="form-error m-0 text-[11.5px] font-normal">
                    {secretError}
                  </p>
                )}
              </label>
            </div>
          ) : (
            <label className="grid gap-1.5 text-[12px] font-medium text-fg-muted">
              Credential secret
              <Input
                className="w-full"
                name="secret"
                type="password"
                maxLength={4096}
                autoComplete="off"
                aria-invalid={secretError ? true : undefined}
                aria-describedby={secretError ? 'persona-secret-err' : undefined}
                value={secret}
                onChange={e => {
                  setSecret(e.target.value)
                  if (secretError) setSecretError('')
                }}
                placeholder={
                  keepingSameAuthKind
                    ? 'Leave blank to keep existing secret'
                    : 'Never displayed back after saving'
                }
              />
              {secretError && (
                <p id="persona-secret-err" className="form-error m-0 text-[11.5px] font-normal">
                  {secretError}
                </p>
              )}
            </label>
          )}
        </div>
      )}

      {/* Mode 3: Automated Login (CI / Staging) */}
      {authMode === 'automated_login' &&
        (isImported ? (
          <div className="grid gap-3">
            <label className="grid gap-1.5 text-[12px] font-medium text-fg-muted">
              Imported cookie or token
              <Input
                className="w-full font-mono text-[12px]"
                name="secret"
                type="password"
                maxLength={4096}
                autoComplete="off"
                aria-invalid={secretError ? true : undefined}
                aria-describedby={secretError ? 'persona-secret-err' : undefined}
                value={secret}
                onChange={e => {
                  setSecret(e.target.value)
                  if (secretError) setSecretError('')
                }}
                placeholder={
                  keepingSameAuthKind
                    ? 'Leave blank to keep existing secret'
                    : 'Cookie header (name=value; …), Bearer <token>, or a JWT'
                }
              />
              {secretError && (
                <p id="persona-secret-err" className="form-error m-0 text-[11.5px] font-normal">
                  {secretError}
                </p>
              )}
              <small className="text-[11.5px] font-normal text-fg-subtle">
                JWT credentials refresh on their own <code>exp</code>; re-import when the credential
                expires.
              </small>
            </label>
          </div>
        ) : (
          <div className="grid grid-cols-1 items-start gap-3 sm:grid-cols-2">
            <label className="grid gap-1.5 text-[12px] font-medium text-fg-muted">
              Email
              <Input
                className="w-full"
                name="loginEmail"
                type="email"
                required
                maxLength={320}
                autoComplete="off"
                value={loginEmail}
                onChange={e => setLoginEmail(e.target.value)}
                placeholder="test-a@example.com"
              />
            </label>
            <label className="grid gap-1.5 text-[12px] font-medium text-fg-muted">
              Password
              <Input
                className="w-full"
                name="secret"
                type="password"
                maxLength={4096}
                autoComplete="off"
                aria-invalid={secretError ? true : undefined}
                aria-describedby={secretError ? 'persona-secret-err' : undefined}
                value={secret}
                onChange={e => {
                  setSecret(e.target.value)
                  if (secretError) setSecretError('')
                }}
                placeholder={
                  keepingSameAuthKind
                    ? 'Leave blank to keep existing secret'
                    : 'Encrypted on your machine'
                }
              />
              {secretError && (
                <p id="persona-secret-err" className="form-error m-0 text-[11.5px] font-normal">
                  {secretError}
                </p>
              )}
            </label>
          </div>
        ))}

      <Disclosure
        open={advancedOpen}
        onOpenChange={setAdvancedOpen}
        className="border-t border-line pt-3"
      >
        <DisclosureTrigger className="h-auto bg-transparent px-0 py-1 text-fg-muted shadow-none hover:bg-transparent hover:text-fg">
          Advanced configuration
        </DisclosureTrigger>
        <DisclosureContent className="grid gap-3 pt-2.5">
          {authMode === 'browser_session' && (
            <div className="grid gap-3">
              <div className="grid grid-cols-1 items-start gap-3 sm:grid-cols-2">
                <label className="grid gap-1.5 text-[12px] font-medium text-fg-muted">
                  Verify origin (optional)
                  <Input
                    className="w-full font-mono text-[12px]"
                    name="verifyOrigin"
                    maxLength={253}
                    autoComplete="off"
                    value={verifyOrigin}
                    onChange={e => setVerifyOrigin(e.target.value)}
                    placeholder={effectiveStartOrigin || 'https://app.example.com'}
                  />
                </label>
                <label className="grid gap-1.5 text-[12px] font-medium text-fg-muted">
                  Auto-refresh path (optional)
                  <Input
                    className="w-full font-mono text-[12px]"
                    name="verifyPath"
                    maxLength={256}
                    autoComplete="off"
                    value={verifyPath}
                    onChange={e => setVerifyPath(e.target.value)}
                    placeholder="/ (e.g. /dashboard or /app)"
                  />
                </label>
              </div>
              <label className="grid gap-1.5 text-[12px] font-medium text-fg-muted">
                Approved IdP / SSO origins (optional, one per line)
                <Textarea
                  className="w-full font-mono text-[12px]"
                  name="idpOrigins"
                  rows={2}
                  value={idpOriginsText}
                  onChange={e => setIdpOriginsText(e.target.value)}
                  placeholder="https://idp.example.com"
                />
                <small className="text-[11.5px] font-normal text-fg-subtle">
                  Auto-captured from your interactive sign-in; permitted during unattended
                  background token refresh.
                </small>
              </label>
            </div>
          )}

          {authMode === 'automated_login' && (
            <div className="grid grid-cols-1 items-start gap-3 sm:grid-cols-2">
              <label className="grid gap-1.5 text-[12px] font-medium text-fg-muted">
                Auth adapter
                <NativeSelect
                  className="w-full"
                  name="loginAdapter"
                  value={loginAdapter}
                  onChange={e => setLoginAdapter(e.target.value as PersonaLoginAdapter)}
                >
                  <option value="browser_session">Browser login</option>
                  <option value="json">JSON API (headless)</option>
                  <option value="imported">Imported cookie / token</option>
                </NativeSelect>
              </label>
              <label className="grid gap-1.5 text-[12px] font-medium text-fg-muted">
                Login URL (optional)
                <Input
                  className="w-full"
                  name="loginUrl"
                  type="url"
                  maxLength={500}
                  autoComplete="off"
                  value={loginUrl}
                  onChange={e => setLoginUrl(e.target.value)}
                  placeholder={LOGIN_URL_PLACEHOLDERS[loginAdapter]}
                />
              </label>
            </div>
          )}

          <label className="grid gap-1.5 text-[12px] font-medium text-fg-muted">
            Allowed sites (one per line or comma-separated)
            <Textarea
              className="w-full font-mono text-[12px]"
              name="originAllowlist"
              rows={2}
              value={origins}
              onChange={e => setOrigins(e.target.value)}
            />
          </label>
        </DisclosureContent>
      </Disclosure>
    </div>
  )
}
