/** Passive `dialog_nonce_seen` observer split out of `scoped-browser-attestor.ts` (which re-exports it). */
// --- Passive `dialog_nonce_seen` observer (diagnostic telemetry only; never an attestation channel) ---
/** Run-event kind of one dialog whose message carried a watched host-minted nonce. */
export const DIALOG_NONCE_SEEN_EVENT = 'browser.dialog_nonce_seen'
/** The Playwright `Dialog` surface the observer reads and settles. */
export interface ObservedDialog {
  type(): string
  message(): string
  defaultValue(): string
  accept(promptText?: string): Promise<void>
  dismiss(): Promise<void>
}

/** Diagnostic only: a dialog has no host-bound execution context, so it never feeds C-8 / `isolated_binding`. */
export interface DialogNonceSeen {
  readonly kind: 'dialog_nonce_seen'
  readonly dialogType: string
  readonly observedAtMs: number
}

/** Script dialog listeners run after the passive record (never racing the host); settling is their job. */
export interface PassiveDialogObserver {
  addListener(listener: (dialog: ObservedDialog) => unknown): void
}

/**
 * The page's ONE Playwright `dialog` listener: records {@link DialogNonceSeen} on a watched nonce, awaits every script
 * listener, then host-dismisses ONLY an unsettled dialog. Listener failures go to `onListenerError`; it still settles.
 */
export function attachPassiveDialogObserver(
  page: { on(event: 'dialog', listener: (dialog: ObservedDialog) => void): unknown },
  options: {
    /** The watched nonces, read at each dialog: a page may open before the round mints one. */
    readonly nonces: () => readonly string[]
    readonly onNonceSeen: (seen: DialogNonceSeen) => void
    readonly onListenerError: (error: unknown) => void
  },
): PassiveDialogObserver {
  const listeners: Array<(dialog: ObservedDialog) => unknown> = []
  const observe = async (dialog: ObservedDialog): Promise<void> => {
    const message = dialog.message()
    if (options.nonces().some(nonce => nonce.length >= 16 && message.includes(nonce)))
      options.onNonceSeen({
        kind: 'dialog_nonce_seen',
        dialogType: dialog.type(),
        observedAtMs: Date.now(),
      })
    let settled = false
    const tracked: ObservedDialog = {
      type: () => dialog.type(),
      message: () => message,
      defaultValue: () => dialog.defaultValue(),
      accept: async promptText => {
        settled = true
        await dialog.accept(promptText)
      },
      dismiss: async () => {
        settled = true
        await dialog.dismiss()
      },
    }
    for (const outcome of await Promise.allSettled(
      listeners.map(l => Promise.resolve().then(() => l(tracked))),
    ))
      if (outcome.status === 'rejected') options.onListenerError(outcome.reason)
    if (!settled) await dialog.dismiss().catch(options.onListenerError)
  }
  page.on('dialog', dialog => void observe(dialog).catch(options.onListenerError))
  return { addListener: listener => void listeners.push(listener) }
}
