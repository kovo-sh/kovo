import type { Handler } from './app.ts'

/** What the app does with a delivery before it reads the event in it. */
export type Admission =
  | { readonly kind: 'take' }
  | { readonly kind: 'answer'; readonly status: number; readonly body: object }
export type Admit = (headers: Headers, body: Uint8Array) => Admission

export const RECEIVED = { received: true }

class MalformedEvent extends Error {}

/** The value at a path in an event. */
export function at(value: unknown, ...path: readonly (string | number)[]): unknown {
  return path.reduce<unknown>(
    (inner, key) => (inner as Record<string | number, unknown> | null | undefined)?.[key],
    value,
  )
}
export function textAt(value: unknown, ...path: readonly (string | number)[]): string {
  const found = at(value, ...path)
  if (typeof found !== 'string') throw new MalformedEvent(`${path.join('.')} is not a text`)
  return found
}

export function receiveEvents(admit: Admit, apply: (type: string, data: unknown) => void): Handler {
  return async request => {
    const body = new Uint8Array(await request.arrayBuffer())
    const admission = admit(request.headers, body)
    if (admission.kind === 'answer')
      return Response.json(admission.body, { status: admission.status })
    try {
      const event: unknown = JSON.parse(new TextDecoder().decode(body))
      apply(textAt(event, 'type'), at(event, 'data'))
      return Response.json(RECEIVED)
    } catch (error) {
      if (error instanceof SyntaxError || error instanceof MalformedEvent)
        return Response.json({ error: 'malformed event' }, { status: 400 })
      throw error
    }
  }
}
