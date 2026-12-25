/**
 * Hermetic stand-in for the request broker's per-session cookie jar on a fake wire: Set-Cookie writes go through the
 * broker's own parser (`parseSetCookieHeaderEntries`) and each hop carries exactly the entries the broker's eligibility
 * predicate (`selectEligibleJarCookies`) sends. Handshake tests that never build a real broker still see RFC-6265
 * custody (`Domain`, `Path`, `Secure`, `Max-Age=0`) on the wire, never a caller-set `Cookie` header.
 */
import type { JarCookieEntry } from '../../src/server/boundary/transport/broker-jar.ts'
import { parseSetCookieHeaderEntries } from '../../src/server/boundary/transport/broker-jar-cookies.ts'
import { selectEligibleJarCookies } from '../../src/server/broker-session-isolation.ts'
import { setCookieLines } from '../../src/server/core/http/html-wire-codec.ts'
import type {
  RoundlessHttpRequest,
  RuntimeHttpResponse,
} from '../../src/server/core/ports/kovo-scan-runtime.ts'

export interface BrokerSessionJarWire {
  /** `req` as the broker sends it under `jarKey`: the jar's eligible cookies as its only `Cookie` header. */
  readonly attach: (jarKey: string, req: RoundlessHttpRequest) => RoundlessHttpRequest
  /** Records the response's Set-Cookie writes into `jarKey`'s jar (deletions included). */
  readonly record: (jarKey: string, url: string, res: RuntimeHttpResponse) => void
  /** Live entries of `jarKey`'s jar. */
  readonly entries: (jarKey: string) => readonly JarCookieEntry[]
}

export function brokerSessionJarWire(): BrokerSessionJarWire {
  const jars = new Map<string, Map<string, JarCookieEntry>>()
  const jarOf = (jarKey: string): Map<string, JarCookieEntry> => {
    const jar = jars.get(jarKey) ?? new Map<string, JarCookieEntry>()
    jars.set(jarKey, jar)
    return jar
  }
  return {
    attach: (jarKey, req) => {
      const headers = Object.fromEntries(
        Object.entries(req.headers ?? {}).filter(([k]) => k.toLowerCase() !== 'cookie'),
      )
      const riding = selectEligibleJarCookies({
        cookies: jarOf(jarKey).values(),
        url: new URL(req.url),
        isCrossOriginHop: false,
        activeMethod: req.method,
      })
      if (riding.size > 0)
        headers['cookie'] = [...riding.values()]
          .map(({ cookie: c }) => `${c.name}=${c.value}`)
          .join('; ')
      return { ...req, headers }
    },
    record: (jarKey, url, res) => {
      const raw = Object.entries(res.headers ?? {}).find(([k]) => k.toLowerCase() === 'set-cookie')
      if (raw === undefined) return
      const jar = jarOf(jarKey)
      const writes = parseSetCookieHeaderEntries(
        { 'set-cookie': setCookieLines(raw[1]) },
        new URL(url),
      )
      for (const { action, entry } of writes) {
        if (action === 'delete') jar.delete(entry.key)
        else jar.set(entry.key, entry)
      }
    },
    entries: jarKey => [...jarOf(jarKey).values()],
  }
}
