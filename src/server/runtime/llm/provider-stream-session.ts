// ---------------------------------------------------------------------------
// Session affinity headers
// ---------------------------------------------------------------------------

/**
 * Sets `x-session-id` for prompt-cache routing when a session id exists, plus any transport-hook
 * headers (`runProviderBeforeRequestHooks` already drops credential headers). Never overwrites.
 */
export function applySessionAffinityHeaders(
  headers: Headers,
  affinity: { readonly sessionId?: string; readonly headers?: Readonly<Record<string, string>> },
): void {
  const effective = affinity.sessionId?.trim() ?? ''
  if (effective && !headers.has('x-session-id')) headers.set('x-session-id', effective)
  for (const [name, value] of Object.entries(affinity.headers ?? {})) {
    if (!headers.has(name)) headers.set(name, value)
  }
}
