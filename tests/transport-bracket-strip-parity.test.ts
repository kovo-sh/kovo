/**
 * C75 M4 part 2: the transport bracket-strip copies (proxy-h1 pinned origin, broker validation URL, WS SNI
 * IP-literal check, egress-proxy host parse) now route through the shared `stripBracketsAndZone`. Pin parity
 * with the retired inline `.replace(/^\[|\]$/g, '')` on every URL-derived hostname shape, the proxy-h1 zone
 * split, and the observable `normalizeProxy` host for IPv4 / bracketed IPv6 / hostnames.
 */
import assert from 'node:assert/strict'
import { isIP } from 'node:net'
import { describe, test } from 'node:test'

import { stripBracketsAndZone } from '../src/server/core/ports/floor-and-load.ts'
import {
  normalizeProxy,
  TransportConfigError,
} from '../src/server/boundary/transport/transport-config.ts'

const legacyStrip = (host: string): string => host.replace(/^\[|\]$/g, '')
const legacyStripAndZone = (host: string): string => legacyStrip(host).split('%', 1)[0]!

const URL_HOSTS = [
  'http://127.0.0.1:8080/',
  'http://[::1]/',
  'https://[2001:db8::1]:8443/',
  'wss://[::ffff:10.0.0.1]/',
  'http://example.test/',
  'https://Sub.Example.TEST./',
  'http://0x7f.1/',
]

describe('transport bracket-strip parity', () => {
  test('URL hostnames: shared helper matches the retired inline strip (incl. ws SNI isIP decision)', () => {
    for (const raw of URL_HOSTS) {
      const { hostname } = new URL(raw)
      assert.equal(stripBracketsAndZone(hostname), legacyStrip(hostname), raw)
      assert.equal(isIP(stripBracketsAndZone(hostname)), isIP(legacyStrip(hostname)), raw)
    }
  })

  test('resolved addresses: shared helper matches proxy-h1 strip + zone split', () => {
    for (const address of [
      '10.0.0.1',
      '::1',
      '[2001:db8::1]',
      'fe80::1%eth0',
      '[fe80::1%25]',
      'host',
    ]) {
      assert.equal(stripBracketsAndZone(address), legacyStripAndZone(address), address)
    }
    assert.equal(stripBracketsAndZone('fe80::1%eth0'), 'fe80::1')
  })

  test('normalizeProxy host: IPv4, bracketed IPv6, and hostnames keep their canonical form', () => {
    assert.equal(normalizeProxy('http://10.1.2.3:3128').host, '10.1.2.3')
    assert.equal(normalizeProxy('http://[2001:db8::7]:3128').host, '2001:db8:0:0:0:0:0:7')
    assert.equal(normalizeProxy('socks5://Proxy.Example.TEST.').host, 'proxy.example.test')
    assert.throws(() => normalizeProxy('http://[fe80::1]:3128'), TransportConfigError)
  })

  test('normalizeProxy fails closed on a socks5 opaque host carrying `%` (no silent zone-strip rewrite)', () => {
    for (const raw of [
      'socks5://proxy.example.test%41other:1080',
      'socks5://10.1.2.3%eth0:1080',
      'socks5://proxy.example%2etest:1080',
    ]) {
      assert.ok(new URL(raw).hostname.includes('%'), raw)
      assert.throws(() => normalizeProxy(raw), TransportConfigError, raw)
    }
  })
})
