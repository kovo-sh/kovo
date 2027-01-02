/** The system's name lookup, answered by a test: what `defaultResolveHost` asks (`node:dns/promises`). */
import dnsPromises from 'node:dns/promises'
import { syncBuiltinESMExports } from 'node:module'
import type { TestContext } from 'node:test'

export const dnsError = (code: string) => Object.assign(new Error(`getaddrinfo ${code}`), { code })

/** Replaces the system lookup for one test: a string is the address, an `Error` the failure. */
export function systemDns(t: TestContext, answer: string | Error): string[] {
  const asked: string[] = []
  const mocked = t.mock.method(dnsPromises, 'lookup', async (host: string) => {
    asked.push(host)
    if (answer instanceof Error) throw answer
    return [{ address: answer, family: 4 }]
  })
  syncBuiltinESMExports()
  t.after(() => {
    mocked.mock.restore()
    syncBuiltinESMExports()
  })
  return asked
}
