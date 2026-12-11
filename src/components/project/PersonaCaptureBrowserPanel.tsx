import { cn } from '../../lib/cn.ts'
import { Icon } from '../run/icons.tsx'
import { Badge } from '../ui/badge.tsx'
import { Button } from '../ui/button.tsx'
import { DialogTitle } from '../ui/dialog.tsx'
import type { ActiveCaptureSession } from './persona-form-model.ts'
import type { PersonaCaptureBrowser } from './usePersonaCaptureBrowser.ts'

/** Embedded live sign-in browser: window chrome, omnibox toolbar, streamed canvas viewport and status footer. */
export function PersonaCaptureBrowserPanel({
  capture,
  activeCapture,
  roleLabel,
}: {
  capture: PersonaCaptureBrowser
  activeCapture: ActiveCaptureSession
  roleLabel: string
}) {
  const {
    captureUrlInput,
    setCaptureUrlInput,
    currentRemoteUrl,
    hasReceivedFrame,
    navFlags,
    captureBusy,
    captureError,
    browserNavError,
    setBrowserNavError,
    canvasRef,
    addressInputRef,
    isEditingUrlRef,
    lastSyncedRemoteUrlRef,
    cancelActiveCaptureSession,
    handleCompleteInteractiveCapture,
    handleAddressBarNavigate,
    handleHistoryStep,
    handleBrowserReload,
    handleCanvasMouse,
    handleCanvasWheel,
    handleCanvasKeyDown,
    handleCanvasKeyUp,
    handleCanvasPaste,
  } = capture
  const captureVp = activeCapture?.viewport ?? { width: 1280, height: 800 }
  const isSecureRemoteUrl = currentRemoteUrl.startsWith('https://')

  return (
    <div className="flex min-h-0 flex-1 flex-col bg-panel transition-opacity duration-150 ease-kovo starting:opacity-0 motion-reduce:transition-none">
      {/* Browser Window Title Chrome */}
      <div className="flex shrink-0 flex-wrap items-center justify-between gap-2.5 border-b border-line bg-raise px-3.5 py-2">
        <div className="flex min-w-0 items-center gap-2.5">
          <span className="flex shrink-0 items-center gap-1.5" aria-hidden="true">
            <span className="size-2.5 rounded-full bg-danger/70" />
            <span className="size-2.5 rounded-full bg-warn/70" />
            <span className="size-2.5 rounded-full bg-ok/70" />
          </span>
          <div className="flex min-w-0 items-center gap-1.5">
            <Icon name="globe" size={13} className="shrink-0 text-fg-subtle" />
            <DialogTitle className="truncate text-[12.5px] font-semibold text-fg">
              Sign-in browser · {roleLabel.trim() || 'Test account'}
            </DialogTitle>
          </div>
          <Badge variant="accent" className="hidden sm:inline-flex">
            Live session
          </Badge>
        </div>
        <div className="flex shrink-0 items-center gap-2">
          <Button
            type="button"
            variant="default"
            className="h-[28px] px-3"
            disabled={captureBusy}
            onClick={() => void handleCompleteInteractiveCapture()}
          >
            <Icon name="check" size={13} />
            {captureBusy ? 'Capturing…' : "I'm signed in — capture session"}
          </Button>
          <Button
            type="button"
            variant="ghost"
            className="h-[28px]"
            disabled={captureBusy}
            onClick={() => void cancelActiveCaptureSession()}
          >
            Cancel
          </Button>
        </div>
      </div>

      {/* Browser Navigation + Omnibox Toolbar */}
      <div className="flex shrink-0 items-center gap-1.5 border-b border-line bg-sunk px-3 py-2">
        <div className="flex shrink-0 items-center gap-0.5">
          <Button
            type="button"
            variant="ghost"
            size="icon"
            className="size-[28px] rounded-full"
            disabled={captureBusy || !navFlags.canBack}
            onClick={() => handleHistoryStep(-1)}
            aria-label="Back"
            title="Back"
          >
            <Icon name="arrowL" size={13} />
          </Button>
          <Button
            type="button"
            variant="ghost"
            size="icon"
            className="size-[28px] rounded-full"
            disabled={captureBusy || !navFlags.canForward}
            onClick={() => handleHistoryStep(1)}
            aria-label="Forward"
            title="Forward"
          >
            <Icon name="arrowR" size={13} />
          </Button>
          <Button
            type="button"
            variant="ghost"
            size="icon"
            className="size-[28px] rounded-full"
            disabled={captureBusy}
            onClick={handleBrowserReload}
            aria-label="Reload"
            title="Reload"
          >
            <svg className="ico block size-3.5" viewBox="0 0 16 16" fill="none" aria-hidden="true">
              <path d="M13.25 8a5.25 5.25 0 1 1-1.35-3.5" />
              <path d="M13.25 2.75v2.5h-2.5" />
            </svg>
          </Button>
        </div>

        <div className="flex h-[32px] min-w-0 flex-1 items-center gap-1.5 rounded-full border border-line-2 bg-panel pl-3 pr-1.5 transition-colors focus-within:border-accent-line focus-within:ring-2 focus-within:ring-accent-soft">
          <Icon
            name={isSecureRemoteUrl ? 'lock' : 'globe'}
            size={13}
            className={cn('shrink-0', isSecureRemoteUrl ? 'text-ok' : 'text-fg-subtle')}
          />
          <input
            ref={addressInputRef}
            type="text"
            name="browserAddressBar"
            aria-label="Browser address bar"
            autoComplete="off"
            spellCheck={false}
            className="h-full min-w-0 flex-1 border-0 bg-transparent px-1 font-mono text-[12px] text-fg shadow-none focus:shadow-none focus:outline-none"
            value={captureUrlInput}
            onFocus={() => {
              isEditingUrlRef.current = true
            }}
            onBlur={() => {
              isEditingUrlRef.current = false
            }}
            onChange={e => {
              isEditingUrlRef.current = true
              setCaptureUrlInput(e.target.value)
            }}
            onKeyDown={e => {
              if (e.key === 'Enter') {
                e.preventDefault()
                handleAddressBarNavigate(captureUrlInput)
                return
              }
              if (e.key === 'Escape') {
                e.preventDefault()
                isEditingUrlRef.current = false
                setCaptureUrlInput(lastSyncedRemoteUrlRef.current || activeCapture.targetOrigin)
                addressInputRef.current?.blur()
              }
            }}
            placeholder="Enter URL (e.g. https://app.example.com/login)"
          />
          {captureUrlInput.length > 0 && (
            <Button
              type="button"
              variant="ghost"
              size="icon"
              className="size-[22px] shrink-0 rounded-full text-fg-subtle hover:text-fg"
              aria-label="Clear address bar"
              title="Clear URL"
              onMouseDown={e => e.preventDefault()}
              onClick={() => {
                isEditingUrlRef.current = true
                setCaptureUrlInput('')
                addressInputRef.current?.focus()
              }}
            >
              <Icon name="close" size={11} />
            </Button>
          )}
        </div>

        <Button
          type="button"
          variant="outline"
          className="h-[30px] shrink-0 rounded-full px-3"
          disabled={captureBusy || !captureUrlInput.trim()}
          onMouseDown={e => e.preventDefault()}
          onClick={() => handleAddressBarNavigate(captureUrlInput)}
        >
          Go
        </Button>
      </div>

      {browserNavError && (
        <div
          role="alert"
          data-testid="capture-nav-error"
          className="flex shrink-0 items-center justify-between gap-2.5 border-b border-danger/35 bg-danger-soft px-3.5 py-2 text-[12px] text-fg"
        >
          <div className="flex min-w-0 flex-1 items-center gap-2">
            <Icon name="alert" size={14} className="shrink-0 text-danger" />
            <span className="min-w-0 flex-1 whitespace-normal break-words leading-snug">
              {browserNavError}
            </span>
          </div>
          <div className="flex shrink-0 items-center gap-1.5">
            <Button
              type="button"
              variant="outline"
              className="h-[24px] px-2 text-[11.5px]"
              disabled={captureBusy}
              onClick={handleBrowserReload}
            >
              Retry
            </Button>
            <Button
              type="button"
              variant="ghost"
              size="icon"
              className="size-[24px]"
              aria-label="Dismiss navigation error"
              onClick={() => setBrowserNavError('')}
            >
              <Icon name="close" size={12} />
            </Button>
          </div>
        </div>
      )}

      {/* Live Browser Viewport Canvas */}
      <div
        className="relative flex min-h-0 flex-1 items-center justify-center overflow-hidden bg-sunk"
        style={{ containerType: 'size' }}
      >
        <canvas
          ref={canvasRef}
          width={captureVp.width}
          height={captureVp.height}
          tabIndex={0}
          aria-label="Interactive sign-in browser"
          className="block cursor-pointer border-x border-line-2 bg-white shadow-surface outline-none focus-visible:ring-2 focus-visible:ring-accent"
          style={{
            width: `min(100cqw, calc(100cqh * ${captureVp.width} / ${captureVp.height}))`,
            height: `min(100cqh, calc(100cqw * ${captureVp.height} / ${captureVp.width}))`,
          }}
          onMouseDown={e => handleCanvasMouse('mousePressed', e)}
          onMouseUp={e => handleCanvasMouse('mouseReleased', e)}
          onMouseMove={e => handleCanvasMouse('mouseMoved', e)}
          onWheel={handleCanvasWheel}
          onKeyDown={handleCanvasKeyDown}
          onKeyUp={handleCanvasKeyUp}
          onPaste={handleCanvasPaste}
          onContextMenu={e => e.preventDefault()}
        />
        {!hasReceivedFrame && !browserNavError && (
          <div className="pointer-events-none absolute inset-0 flex flex-col items-center justify-center gap-1.5 bg-sunk/90 px-4 text-center text-[12.5px] text-fg-muted">
            <span className="font-medium text-fg">Connecting to live sign-in browser…</span>
            <span className="font-mono text-[11.5px] text-fg-subtle">
              {activeCapture.targetOrigin}
            </span>
          </div>
        )}
      </div>

      {/* Slim Browser Status Footer */}
      <div className="flex shrink-0 flex-wrap items-center justify-between gap-2 border-t border-line bg-raise px-3.5 py-2 text-[11.5px]">
        {captureError ? (
          <p className="m-0 flex min-w-0 flex-1 items-center gap-1.5 text-danger" role="alert">
            <Icon name="alert" size={13} className="shrink-0" />
            <span className="truncate">{captureError}</span>
          </p>
        ) : (
          <p className="m-0 flex min-w-0 flex-1 items-center gap-2 text-fg-muted">
            <span className="size-2 shrink-0 rounded-full bg-ok" aria-hidden="true" />
            <span>
              Sign in below — Kovo captures cookies &amp; storage automatically when you click{' '}
              <strong className="font-semibold text-fg">
                I&apos;m signed in — capture session
              </strong>
              .
            </span>
          </p>
        )}
        <span className="shrink-0 font-mono text-[11px] text-fg-subtle">
          SSO · Passkeys · MFA · CAPTCHA
        </span>
      </div>
    </div>
  )
}
