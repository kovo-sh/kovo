import { useEffect, useState } from 'react'

export type Loaded<T> =
  | { readonly kind: 'loading' }
  | { readonly kind: 'failed'; readonly message: string }
  /** `problem`: why the newest refresh failed while older data is still shown. */
  | { readonly kind: 'ready'; readonly data: T; readonly problem: string | null }

/** One of the viewer's answers, asked for again every `everyMs` while the page is visible; null: once. */
export function useJson<T>(path: string, everyMs: number | null): Loaded<T> {
  const [state, setState] = useState<Loaded<T>>({ kind: 'loading' })
  useEffect(() => {
    const abort = new AbortController()
    let timer: ReturnType<typeof setTimeout> | undefined
    const load = async () => {
      let next: (previous: Loaded<T>) => Loaded<T>
      try {
        const response = await fetch(path, { signal: abort.signal })
        if (response.status === 401) location.reload() // the server answers with its sign-in page
        const body = (await response.json()) as T & { error?: string }
        if (!response.ok) throw new Error(body.error ?? `The server answered ${response.status}.`)
        next = () => ({ kind: 'ready', data: body, problem: null })
      } catch (error) {
        const message = error instanceof Error ? error.message : String(error)
        next = previous =>
          previous.kind === 'ready'
            ? { ...previous, problem: message }
            : { kind: 'failed', message }
      }
      if (abort.signal.aborted) return
      setState(next)
      if (everyMs !== null) timer = setTimeout(tick, everyMs)
    }
    const tick = () => {
      if (document.visibilityState === 'visible') void load()
      else timer = setTimeout(tick, everyMs ?? 0)
    }
    setState({ kind: 'loading' })
    void load()
    return () => {
      abort.abort()
      clearTimeout(timer)
    }
  }, [path, everyMs])
  return state
}
