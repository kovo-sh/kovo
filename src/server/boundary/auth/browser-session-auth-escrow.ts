/**
 * Server-side capture escrow and the interactive capture registry (split from `browser-session-auth.ts`).
 *
 * Completed `CaptureSnapshot` secrets stay in a process-local, TTL-bounded, single-use escrow so raw
 * cookies, localStorage values, and Authorization headers never leave the server during interactive login
 * capture. TTLs and sizes are `INTERACTIVE_CAPTURE_BUDGET`.
 */
import { randomBytes } from 'node:crypto'
import { INTERACTIVE_CAPTURE_BUDGET } from '../../core/budgets/run-safety-budgets-auth.ts'
import { constantTimeStringEqual } from '../../safety-primitives.ts'
import type { CaptureSnapshot } from '../custody/vault.ts'
import type { SignInGeneration } from './issued-session-header-proof.ts'
import type { StartInteractiveCaptureOptions } from './browser-session-auth.ts'
import { startInteractiveLoginCapture } from './browser-session-auth-capture.ts'
import { summarizeCapture } from './browser-session-auth-interactive.ts'
import type {
  EscrowedCapture,
  InteractiveCaptureMetadata,
  InteractiveLoginCaptureSession,
} from './browser-session-auth-types.ts'
import { reportCustodyFailure } from '../browser/browser-custody-failure.ts'

interface CaptureEscrowRecord {
  readonly projectId: string
  readonly bundle: CaptureSnapshot
  readonly metadata: InteractiveCaptureMetadata
  /** Set when the capture asked for a second sign-in of its account ({@link CaptureEscrowStore.firstSignInOf}). */
  readonly firstSignIn: SignInGeneration | null
  readonly createdAt: number
  readonly expiresAt: number
  readonly timer: ReturnType<typeof setTimeout>
}

/**
 * Process-local server-side escrow holding completed `CaptureSnapshot` secrets so raw
 * cookies, localStorage values, and Authorization headers NEVER leave the server during
 * interactive login capture.
 */
export class CaptureEscrowStore {
  private readonly entries = new Map<string, CaptureEscrowRecord>()
  private readonly defaultTtlMs: number
  private readonly maxEntries: number
  private readonly now: () => number

  constructor(options: { ttlMs?: number; maxEntries?: number; now?: () => number } = {}) {
    const { escrowTtlMs, maxEscrowEntries } = INTERACTIVE_CAPTURE_BUDGET
    this.defaultTtlMs = Math.max(
      1_000,
      Math.min(escrowTtlMs, Math.floor(options.ttlMs ?? escrowTtlMs)),
    )
    this.maxEntries = Math.max(1, Math.floor(options.maxEntries ?? maxEscrowEntries))
    this.now = options.now ?? Date.now
  }

  private deleteKey(token: string): void {
    const existing = this.entries.get(token)
    if (!existing) return
    clearTimeout(existing.timer)
    this.entries.delete(token)
  }

  pruneExpired(): number {
    const currentMs = this.now()
    let removed = 0
    for (const [token, record] of this.entries) {
      if (record.expiresAt <= currentMs) {
        this.deleteKey(token)
        removed += 1
      }
    }
    return removed
  }

  get size(): number {
    this.pruneExpired()
    return this.entries.size
  }

  has(captureToken: string): boolean {
    this.pruneExpired()
    const entry = this.entries.get(captureToken)
    return Boolean(entry && entry.expiresAt > this.now())
  }

  store(params: {
    projectId: string
    bundle: CaptureSnapshot
    metadata?: Partial<InteractiveCaptureMetadata>
    firstSignIn?: SignInGeneration | null
    ttlMs?: number
  }): EscrowedCapture {
    const projectId = params.projectId.trim()
    if (!projectId) {
      throw new Error('projectId is required to escrow a captured browser session.')
    }
    this.pruneExpired()
    while (this.entries.size >= this.maxEntries) {
      const oldest = this.entries.keys().next().value
      if (oldest === undefined) break
      this.deleteKey(oldest)
    }

    const ttlMs = Math.max(
      1_000,
      Math.min(
        INTERACTIVE_CAPTURE_BUDGET.escrowTtlMs,
        Math.floor(params.ttlMs ?? this.defaultTtlMs),
      ),
    )
    const createdAt = this.now()
    const expiresAt = createdAt + ttlMs
    const captureToken = `cap_tok_${randomBytes(32).toString('hex')}`
    const timer = setTimeout(() => {
      this.deleteKey(captureToken)
    }, ttlMs)
    timer.unref?.()

    const firstSignIn = params.firstSignIn ?? null
    const summary = summarizeCapture(params.bundle, params.metadata, firstSignIn)
    const metadata: InteractiveCaptureMetadata = {
      verifyOrigin: summary.verifyOrigin,
      verifyPath: summary.verifyPath,
      capturedAppOrigins: summary.capturedAppOrigins,
      capturedIdpOrigins: summary.capturedIdpOrigins,
    }

    this.entries.set(captureToken, {
      projectId,
      bundle: params.bundle,
      metadata,
      firstSignIn,
      createdAt,
      expiresAt,
      timer,
    })

    return {
      captureToken,
      projectId,
      expiresAt,
      summary,
    }
  }

  redeemWithMetadata(
    captureToken: string,
    projectId: string,
  ): { bundle: CaptureSnapshot; metadata: InteractiveCaptureMetadata } {
    const { token, entry } = this.liveEntry(captureToken, projectId)
    // Single-use: delete immediately before returning the bundle.
    this.deleteKey(token)
    return { bundle: entry.bundle, metadata: entry.metadata }
  }

  /**
   * The header values of an escrowed capture that asked for a second sign-in, to compare the next capture with. The
   * operator names the capture, so two accounts signed in one after the other are never taken for one. It stays escrowed.
   */
  firstSignInOf(captureToken: string, projectId: string): SignInGeneration | null {
    return this.liveEntry(captureToken, projectId).entry.firstSignIn
  }

  private liveEntry(
    captureToken: string,
    projectId: string,
  ): { readonly token: string; readonly entry: CaptureEscrowRecord } {
    this.pruneExpired()
    const token = captureToken.trim()
    const requestedProjectId = projectId.trim()
    if (!/^cap_tok_[a-f0-9]{64}$/.test(token)) {
      throw new Error(
        'Captured browser session token is invalid, already used, or expired. Sign in again.',
      )
    }
    const entry = this.entries.get(token)
    if (!entry || entry.expiresAt <= this.now()) {
      this.deleteKey(token)
      throw new Error(
        'Captured browser session token is invalid, already used, or expired. Sign in again.',
      )
    }
    if (!requestedProjectId || !constantTimeStringEqual(entry.projectId, requestedProjectId)) {
      throw new Error('Captured browser session token does not belong to this project.')
    }
    return { token, entry }
  }

  clear(): void {
    for (const token of [...this.entries.keys()]) {
      this.deleteKey(token)
    }
  }
}

const CAPTURE_ESCROW_SYMBOL = Symbol.for('kovo.authCaptureEscrowStore')

/**
 * Process-wide shared escrow singleton (bridging `scripts/serve.ts` and `build/server/server.js`).
 */
export function getCaptureEscrowStore(): CaptureEscrowStore {
  const g = globalThis as Record<symbol, CaptureEscrowStore | undefined>
  let store = g[CAPTURE_ESCROW_SYMBOL]
  if (!store) {
    store = new CaptureEscrowStore()
    g[CAPTURE_ESCROW_SYMBOL] = store
  }
  return store
}

// ---------------------------------------------------------------------------
// Capture Registry (Single-Use IDs, Bounded Concurrency, Guaranteed Cleanup)
// ---------------------------------------------------------------------------

export class BrowserCaptureManager {
  private readonly sessions = new Map<string, InteractiveLoginCaptureSession>()
  /** Slots reserved synchronously by in-flight `startCapture` calls; counted against `maxConcurrent`. */
  private pendingStarts = 0
  /** Bumped by `disposeAll` so a start that resolves after disposal is torn down instead of registered. */
  private disposeEpoch = 0
  private readonly maxConcurrent: number
  readonly escrow: CaptureEscrowStore

  constructor(options: { maxConcurrent?: number; escrow?: CaptureEscrowStore } = {}) {
    this.maxConcurrent = Math.max(
      1,
      options.maxConcurrent ?? INTERACTIVE_CAPTURE_BUDGET.maxConcurrentCaptures,
    )
    this.escrow = options.escrow ?? getCaptureEscrowStore()
  }

  get activeCount(): number {
    this.pruneInactive()
    return this.sessions.size
  }

  private pruneInactive(): void {
    for (const [id, session] of this.sessions) {
      if (session.state !== 'active') this.sessions.delete(id)
    }
  }

  async startCapture(
    options: Omit<StartInteractiveCaptureOptions, 'onClosed'>,
  ): Promise<InteractiveLoginCaptureSession> {
    this.pruneInactive()
    if (this.sessions.size + this.pendingStarts >= this.maxConcurrent) {
      throw new Error(
        `Maximum concurrent browser sign-in sessions (${this.maxConcurrent}) reached. Close an existing capture first.`,
      )
    }
    // Reserve the slot synchronously (before the first await) so concurrent callers observe it; the
    // reservation is released on every exit path, and the success path registers the session in the
    // same synchronous continuation so no caller can slip in between release and registration.
    this.pendingStarts += 1
    const epoch = this.disposeEpoch
    let session: InteractiveLoginCaptureSession
    try {
      session = await startInteractiveLoginCapture({
        ...options,
        onClosed: id => {
          this.sessions.delete(id)
        },
      })
    } finally {
      this.pendingStarts -= 1
    }
    if (epoch !== this.disposeEpoch) {
      await session.dispose()
      throw new Error(
        'Browser sign-in capture manager was disposed while the session was starting.',
      )
    }
    this.sessions.set(session.id, session)
    return session
  }

  get(id: string): InteractiveLoginCaptureSession | null {
    this.pruneInactive()
    const session = this.sessions.get(id)
    if (!session || session.state !== 'active') {
      this.sessions.delete(id)
      return null
    }
    return session
  }

  async completeToEscrow(id: string, options?: { ttlMs?: number }): Promise<EscrowedCapture> {
    const session = this.get(id)
    if (!session) throw new Error('Capture session not found or already closed.')
    const projectId = session.projectId
    // Remove immediately to guarantee single-use semantics even under concurrent calls.
    this.sessions.delete(id)
    const bundle = await session.completeCapture()
    const metadata = session.captureMetadata()
    return this.escrow.store({
      projectId,
      bundle,
      metadata,
      firstSignIn: session.needsSecondSignIn(),
      ...(options?.ttlMs !== undefined ? { ttlMs: options.ttlMs } : {}),
    })
  }

  async cancel(id: string): Promise<boolean> {
    const session = this.sessions.get(id)
    if (!session) return false
    this.sessions.delete(id)
    await session.cancelCapture()
    return true
  }

  async disposeAll(): Promise<void> {
    this.disposeEpoch += 1
    const active = [...this.sessions.values()]
    this.sessions.clear()
    await Promise.all(active.map(s => s.dispose().catch(reportCustodyFailure('session_dispose'))))
  }
}
