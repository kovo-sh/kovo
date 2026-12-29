/**
 * No test of the CLI asks another computer. The lab's and the setup's jobs use the global `fetch` (`setup-jobs.mjs`), and what
 * asks a registry for the size of an image takes any failure for "nobody told the size" (`imageDownloadMb`), so a refused
 * request alone would stay unseen. Importing this file refuses every request that leaves this computer, and fails the test
 * that made it, with the address. `cli-setup-harness.ts` and `lab-egress-engine.ts` import it; a test whose lab downloads an
 * image gives the lab a registry (`fake-registry.mjs`).
 */
import assert from 'node:assert/strict'
import { afterEach } from 'node:test'

const onThisComputer = globalThis.fetch
const asked: string[] = []

const isOutside = ({ protocol, hostname }: URL): boolean =>
  ['http:', 'https:'].includes(protocol) && !/^(localhost|127(\.\d+){3}|\[::1\])$/.test(hostname)

globalThis.fetch = async (input, init) => {
  const url = new URL(input instanceof Request ? input.url : input)
  if (!isOutside(url)) return onThisComputer(input, init)
  // Without the query, which may hold a token.
  asked.push(`${url.origin}${url.pathname}`)
  throw new TypeError(`A test of the CLI may not ask ${url.origin}`)
}

afterEach(() => {
  assert.deepEqual(asked.splice(0), [], 'this test asked another computer')
})
