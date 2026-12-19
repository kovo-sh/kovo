/**
 * Deterministic hydration + settled latch for Playwright UI tests.
 *
 * Replaces `waitForLoadState('networkidle')`, which always burns a fixed >=500ms silence window per call and
 * says nothing about React. The latch resolves on the readiness the assertions actually depend on:
 *
 * 1. React has committed hydration: every root seen by the DevTools commit hook has `isDehydrated === false`
 *    and no pending lanes (no scheduled render, no suspended or still-dehydrated boundary).
 * 2. No `fetch` is in flight (counted from call until the response body has fully arrived), so post-hydration
 *    effect fetches and the renders they trigger are included.
 * 3. The document has loaded and webfonts are ready.
 * 4. Commits, post-commit passive-effect flushes, and fetch starts all stayed unchanged for two consecutive
 *    animation frames, which gives passive effects a frame to run and start any follow-up fetches.
 *
 * Install once per context with `installHydrationLatch(context)` before opening pages; call
 * `waitHydratedAndSettled(page)` after a navigation or an in-page action.
 */
import type { BrowserContext, Page } from '@playwright/test'

const LATCH_TIMEOUT_MS = 20_000
const STABLE_FRAMES = 2

/** Runs in the page before any app script (serialized by Playwright; keep it self-contained). */
function hydrationLatchInitScript(): void {
  interface FiberRootLike {
    pendingLanes: number
    current?: { memoizedState?: { isDehydrated?: boolean } | null } | null
  }
  const w = globalThis as unknown as Record<string, unknown>
  const roots = new Set<FiberRootLike>()
  const state = { commits: 0, postCommits: 0, fetchStarts: 0, inflight: 0 }
  if (w.__REACT_DEVTOOLS_GLOBAL_HOOK__ === undefined) {
    const renderers = new Map<number, unknown>()
    w.__REACT_DEVTOOLS_GLOBAL_HOOK__ = {
      supportsFiber: true,
      renderers,
      inject(renderer: unknown) {
        const id = renderers.size + 1
        renderers.set(id, renderer)
        return id
      },
      onCommitFiberRoot(_id: number, root: FiberRootLike) {
        roots.add(root)
        state.commits += 1
      },
      onPostCommitFiberRoot() {
        state.postCommits += 1
      },
      onCommitFiberUnmount() {},
      checkDCE() {},
    }
  }
  const originalFetch = globalThis.fetch
  globalThis.fetch = function latchedFetch(this: unknown, ...args: Parameters<typeof fetch>) {
    state.fetchStarts += 1
    state.inflight += 1
    let open = true
    const done = () => {
      if (open) {
        open = false
        state.inflight -= 1
      }
    }
    let pending: Promise<Response>
    try {
      pending = originalFetch.apply(this, args)
    } catch (error) {
      done()
      throw error
    }
    // Count the request until its body has fully arrived (a teed clone), not just the response headers.
    pending.then(res => res.clone().arrayBuffer().then(done, done), done)
    return pending
  } as typeof fetch

  const hydrated = () =>
    roots.size > 0 &&
    [...roots].every(r => r.pendingLanes === 0 && r.current?.memoizedState?.isDehydrated !== true)
  const snapshot = () => ({
    readyState: document.readyState,
    roots: roots.size,
    hydrated: hydrated(),
    pendingLanes: [...roots].map(r => r.pendingLanes),
    ...state,
  })
  w.__kovoHydrationLatch = {
    snapshot,
    async wait(timeoutMs: number, stableFrames: number): Promise<void> {
      const started = performance.now()
      await document.fonts?.ready
      let stable = 0
      let last = ''
      for (;;) {
        await new Promise(resolve => requestAnimationFrame(resolve))
        const quiet = document.readyState === 'complete' && state.inflight === 0 && hydrated()
        const signature = `${state.commits}:${state.postCommits}:${state.fetchStarts}`
        stable = quiet && signature === last ? stable + 1 : 0
        last = signature
        if (stable >= stableFrames) return
        if (performance.now() - started > timeoutMs) {
          throw new Error(
            `hydration latch did not settle in ${timeoutMs}ms: ${JSON.stringify(snapshot())}`,
          )
        }
      }
    },
  }
}

/** Install the latch probe on every page this context opens (must run before the first navigation). */
export async function installHydrationLatch(context: BrowserContext): Promise<void> {
  await context.addInitScript(hydrationLatchInitScript)
}

/** Resolve once React has hydrated, no fetch is in flight, and commits/fetches stayed quiet for two frames. */
export async function waitHydratedAndSettled(
  page: Page,
  timeoutMs = LATCH_TIMEOUT_MS,
): Promise<void> {
  await page.evaluate(
    ([timeout, frames]) => {
      const latch = (
        globalThis as unknown as {
          __kovoHydrationLatch?: { wait(t: number, f: number): Promise<void> }
        }
      ).__kovoHydrationLatch
      if (!latch)
        throw new Error(
          'hydration latch not installed: call installHydrationLatch(context) before page.goto',
        )
      return latch.wait(timeout, frames)
    },
    [timeoutMs, STABLE_FRAMES] as const,
  )
}
