/**
 * The two signed-out reads the host sends once an anonymous create held every other rule (`brokerVisitorReads`): the create's
 * own path and the control's object, both refused for want of a sign-in. Hand-written transcripts of a create that only
 * members read back carry them like a recorded round does.
 */
const REFUSED = { status: 401, body: '{"error":"Unauthorized"}' } as const
const JSON_TYPE = { 'content-type': 'application/json' } as const

/** The first `id` / `_id` in an answer, in document order. */
function mintedIdOf(body: string): string | null {
  const walk = (value: unknown): string | null => {
    if (typeof value !== 'object' || value === null) return null
    for (const [key, inner] of Object.entries(value)) {
      if (/^_?id$/.test(key) && typeof inner === 'string') return inner
      const found = walk(inner)
      if (found !== null) return found
    }
    return null
  }
  try {
    return walk(JSON.parse(body))
  } catch {
    return null
  }
}

function targetsOf(pathAndQuery: string, body: string | undefined): readonly string[] {
  const id = mintedIdOf(body ?? '')
  const path = pathAndQuery.split('?')[0]!
  return id === null ? [pathAndQuery] : [pathAndQuery, `${path}/${id}`]
}

interface ScriptExchange {
  readonly exchangeId: string
  readonly origin: string
  readonly pathAndQuery: string
  readonly body?: string
  readonly seq?: number
}

/** `exchanges` of an agent script, followed by the refused signed-out reads of the object `controlId` created. */
export function withRefusedVisitorReads<E extends ScriptExchange>(
  exchanges: readonly E[],
  controlId = 'ex-ctl',
): E[] {
  const control = exchanges.find(e => e.exchangeId === controlId)
  if (control === undefined) return [...exchanges]
  const last = Math.max(...exchanges.map(e => e.seq ?? 0))
  const reads = targetsOf(control.pathAndQuery, control.body).map((pathAndQuery, i) => ({
    ...{ exchangeId: `ex-visitor-${i}`, method: 'GET', pathAndQuery, origin: control.origin },
    ...{ personaHandle: null, actorRoleLabel: null, seq: last + 1 + i },
    ...{ ...REFUSED, requestHeaders: {}, responseHeaders: JSON_TYPE },
  }))
  return [...exchanges, ...(reads as unknown as E[])]
}

interface StepEntry {
  readonly exchangeId: string
  readonly origin?: string
  readonly endedAt?: number
  readonly step: { readonly pathAndQuery?: unknown; readonly body?: unknown }
}

/** {@link withRefusedVisitorReads} over kernel transcript entries. */
export function withRefusedVisitorEntries(
  entries: readonly object[],
  controlId = 'c',
): readonly object[] {
  const control = (entries as readonly StepEntry[]).find(e => e.exchangeId === controlId)
  if (control === undefined) return entries
  const { pathAndQuery, body } = control.step
  // A host-stamped round stamps these reads too, after everything else.
  const ends = (entries as readonly StepEntry[]).flatMap(e => e.endedAt ?? [])
  const clockOf = (i: number) => {
    const startedAt = Math.max(...ends) + 10 * (i + 1)
    return control.endedAt === undefined ? {} : { startedAt, endedAt: startedAt + 5 }
  }
  const reads = targetsOf(String(pathAndQuery), String(body)).map((target, i) => ({
    exchangeId: `visitor-${i}`,
    ...clockOf(i),
    origin: control.origin,
    step: {
      ...{ id: `visitor-${i}`, arm: 'setup', method: 'GET', pathAndQuery: target, ...REFUSED },
      ...{ json: JSON.parse(REFUSED.body), requestHeaders: {}, responseHeaders: JSON_TYPE },
      actor: { handle: null, role: null, tenant: null, auth: 'unknown' },
    },
  }))
  return [...entries, ...reads]
}
