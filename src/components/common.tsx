import { useRouter } from '@tanstack/react-router'
import { useState } from 'react'

export function useAction(refresh?: () => Promise<void>) {
  const router = useRouter()
  const [pending, setPending] = useState(false)
  const [error, setError] = useState('')
  async function submit<T>(action: () => Promise<T>, onSuccess?: (result: T) => void | Promise<void>) {
    if (pending) return
    setError('')
    setPending(true)
    try {
      const result = await action()
      if (refresh) await refresh()
      // `sync: true` makes the revalidation blocking: a plain invalidate() reloads mounted (success)
      // matches in the background (stale-while-revalidate) and resolves BEFORE the fresh loader data
      // commits, so `onSuccess` notices painted beside stale loader-derived UI for a frame or two.
      // With `sync`, the promise resolves only after the router's render acknowledgement for the
      // refreshed matches (following any superseding load), so the notice commits after them.
      else await router.invalidate({ sync: true })
      await onSuccess?.(result)
    } catch (failure) {
      setError(failure instanceof Error ? failure.message : 'Kovo could not complete the action.')
    } finally {
      setPending(false)
    }
  }
  return { pending, error, submit }
}

export function FormError({ error }: { error: string }) {
  return error ? <p role="alert" className="form-error">{error}</p> : null
}
