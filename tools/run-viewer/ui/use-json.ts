import { useEffect, useState } from 'react'

export type Loaded<T> =
  | { readonly kind: 'loading' }
  | { readonly kind: 'failed'; readonly message: string }
  | { readonly kind: 'ready'; readonly data: T }

interface Load<T> {
  /** Asked before every request. */
  readonly path: () => string
  /** Asks again this often while the page is visible; null: once. */
  readonly everyMs: number | null
  /** False: the answer no longer fits what is shown, so it is dropped and asked for again at once. */
  readonly onData: (data: T, path: string) => boolean
  /** The newest answer is still the right one. */
  readonly onUnchanged: () => void
  readonly onProblem: (message: string) => void
}

/** Loads one of the viewer's answers until the returned function is called. An answer it has already is not sent again. */
export function loadJson<T>({ path, everyMs, onData, onUnchanged, onProblem }: Load<T>) {
  const abort = new AbortController()
  const { signal } = abort
  let timer: ReturnType<typeof setTimeout> | undefined
  /** Names the newest answer. Kept here, not by the browser, which must not store what a run says. */
  let etag: string | null = null
  const ask = async (): Promise<void> => {
    const asked = path()
    const headers: Record<string, string> = etag === null ? {} : { 'if-none-match': etag }
    const response = await fetch(asked, { signal, headers, cache: 'no-store' })
    if (response.status === 401) location.reload() // the server answers with its sign-in page
    if (response.status === 304) {
      if (!signal.aborted) onUnchanged()
      return
    }
    const body = (await response.json()) as T & { error?: string }
    if (!response.ok) throw new Error(body.error ?? `The server answered ${response.status}.`)
    if (signal.aborted) return
    if (!onData(body, asked)) return ask()
    etag = response.headers.get('etag')
  }
  const load = async () => {
    try {
      await ask()
    } catch (error) {
      if (!signal.aborted) onProblem(error instanceof Error ? error.message : String(error))
    }
    if (everyMs !== null && !signal.aborted) timer = setTimeout(tick, everyMs)
  }
  const tick = () => {
    if (document.visibilityState === 'visible') void load()
    else timer = setTimeout(tick, everyMs ?? 0)
  }
  void load()
  return () => {
    abort.abort()
    clearTimeout(timer)
  }
}

/** One of the viewer's answers, asked for once. */
export function useJson<T>(path: string): Loaded<T> {
  const [state, setState] = useState<Loaded<T>>({ kind: 'loading' })
  useEffect(() => {
    setState({ kind: 'loading' })
    return loadJson<T>({
      path: () => path,
      everyMs: null,
      onData: data => {
        setState({ kind: 'ready', data })
        return true
      },
      onUnchanged: () => {},
      onProblem: message => setState({ kind: 'failed', message }),
    })
  }, [path])
  return state
}
