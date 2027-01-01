/**
 * Gives host names such as `shop.example` a public address from the system's lookup, so a test can run a command against
 * `https://shop.example`; every other name has none. The test leads the addresses to its own servers with a proxy
 * (`KOVO_EGRESS_PROXY`).
 */
import dnsPromises from 'node:dns/promises'
import { syncBuiltinESMExports } from 'node:module'

/** `addresses` holds the address of each host name; the returned function undoes it. */
export function givePublicAddresses(addresses: Readonly<Record<string, string>>): () => void {
  const { lookup } = dnsPromises
  const answerWith = (answer: unknown): void => {
    Object.assign(dnsPromises, { lookup: answer })
    syncBuiltinESMExports()
  }
  answerWith(async (name: string) => {
    if (!Object.hasOwn(addresses, name)) throw new Error(`the test knows no address of ${name}`)
    return [{ address: addresses[name], family: 4 }]
  })
  return () => answerWith(lookup)
}
