/**
 * An aborted discovery pass must report its real coverage: anchors never reached are absent from
 * `queriedApexes` and named in an explicit warning.
 */
import assert from 'node:assert/strict'
import { test } from 'node:test'
import {
  discoverSubdomainsForOrigins,
  type SubdomainDnsResolver,
} from '../src/server/discovery/surface/subdomain-discovery.ts'

const NXDOMAIN = { cnames: [], addresses: [] }
const nxdomainDns: SubdomainDnsResolver = async () => NXDOMAIN
const emptyFetch: typeof fetch = async () => new Response('[]', { status: 200 })

function abortWarnings(warnings: readonly string[]): string[] {
  return warnings.filter(w => w.startsWith('Subdomain discovery aborted'))
}

test('abort during the first apex: later apexes are not reported as queried', async () => {
  const controller = new AbortController()
  const ctQueries: string[] = []
  const res = await discoverSubdomainsForOrigins(
    ['https://abort-a.example', 'https://abort-b.example', 'https://abort-c.example'],
    {
      fetchImpl: async input => {
        ctQueries.push(String(input))
        controller.abort()
        throw new DOMException('This operation was aborted', 'AbortError')
      },
      dnsResolver: nxdomainDns,
      signal: controller.signal,
    },
  )
  assert.ok(ctQueries.length > 0 && ctQueries.every(url => url.includes('abort-a.example')))
  assert.deepEqual(res.queriedApexes, ['abort-a.example'])
  assert.deepEqual(abortWarnings(res.warnings), [
    'Subdomain discovery aborted; coverage is incomplete ' +
      '(abort-a.example only partially queried; not queried: abort-b.example, abort-c.example).',
  ])
})

test('abort during an apex wildcard probe: that apex was never queried', async () => {
  const controller = new AbortController()
  let fetches = 0
  const res = await discoverSubdomainsForOrigins(
    ['https://probe-a.example', 'https://probe-b.example'],
    {
      fetchImpl: async () => {
        fetches += 1
        return new Response('[]', { status: 200 })
      },
      dnsResolver: async host => {
        if (host.endsWith('probe-b.example')) controller.abort()
        return NXDOMAIN
      },
      signal: controller.signal,
    },
  )
  assert.equal(fetches, 3, 'only the three passive sources of the first apex')
  assert.deepEqual(res.queriedApexes, ['probe-a.example'])
  assert.deepEqual(abortWarnings(res.warnings), [
    'Subdomain discovery aborted; coverage is incomplete (not queried: probe-b.example).',
  ])
})

test('abort before the sweep starts still surfaces the coverage gap', async () => {
  const res = await discoverSubdomainsForOrigins(['https://early.example'], {
    fetchImpl: emptyFetch,
    dnsResolver: nxdomainDns,
    signal: AbortSignal.abort(),
  })
  assert.deepEqual(res.queriedApexes, [])
  assert.deepEqual(abortWarnings(res.warnings), [
    'Subdomain discovery aborted; coverage is incomplete (not queried: early.example).',
  ])
})

test('a completed pass reports every apex and no abort warning', async () => {
  const res = await discoverSubdomainsForOrigins(
    ['https://done-a.example', 'https://done-b.example'],
    {
      fetchImpl: emptyFetch,
      dnsResolver: nxdomainDns,
      signal: new AbortController().signal,
    },
  )
  assert.deepEqual(res.queriedApexes, ['done-a.example', 'done-b.example'])
  assert.deepEqual(abortWarnings(res.warnings), [])
})
