/**
 * @kernel Which addresses count as private (`app_stated_limits` reads this for its egress check), and the
 * `xff_ratelimit_bypass` quota trace behind fixed trailing hops: its Tier-1 oracle is deleted, so no tail confirms.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import { canonicalizeIp, isPrivateOrLocalIp } from '../src/server/kernel/support/client-ip.ts'
import { createHostVerifiedExchangeWitness } from '../src/server/kernel/support/host-exchange-witness.ts'
import { assertXffCaseUnconfirmable } from './helpers/unregistered-xff-pointer.ts'

/** One quota trace from a private socket: only the address left of the fixed `tail` rotates. */
function traceBehind(tail: string, header = 'x-forwarded-for') {
  const arm = (id: string, n: number, remaining: number) => {
    const client = id.startsWith('s') ? '9.9.9.8' : '9.9.9.7'
    const value = header === 'forwarded' ? `for=${client}, ` : `${client}, `
    return {
      hostWitness: createHostVerifiedExchangeWitness(id, 'broker_transcript', 'd'.repeat(64)),
      signedExchangeId: id,
      origin: 'https://app.example.test',
      method: 'GET',
      path: '/api/search',
      status: 200,
      ts: 1_796_169_600_000 + n * 500,
      actor: 'anon',
      credentialFingerprint: 'a'.repeat(64),
      requestBodyHash: '1'.repeat(64),
      egressIp: '10.0.0.2',
      requestHeaders: { [header]: value + tail },
      responseHeaders: {
        'ratelimit-limit': '10',
        'ratelimit-remaining': String(remaining),
        'ratelimit-reset': '60',
      },
    }
  }
  return {
    baseline: [arm('b1', 0, 9), arm('b2', 1, 8), arm('b3', 2, 7)],
    spoofed: arm('s1', 3, 9),
    spoofedFollowUp: arm('s2', 4, 8),
    postSpoofControl: arm('c1', 5, 6),
  }
}

describe('xff_ratelimit_bypass fixed trailing hops', () => {
  it('classifies the edges of every special-purpose block', () => {
    const nonPublic = `0.0.0.1 10.0.0.1 100.64.0.1 100.127.255.255 127.0.0.1 169.254.1.1 172.16.0.1 172.31.255.255
      192.0.0.1 192.0.2.1 192.88.99.1 192.168.1.1 198.18.0.1 198.19.255.255 198.51.100.1 203.0.113.255 224.0.0.1
      239.255.255.255 240.0.0.1 255.255.255.255 ::ffff:203.0.113.1 :: ::1 64:ff9b::808:808 100::1 2001::1 2001:1ff::1
      2001:db8::1 2001:db8:ffff::1 2002:808:808::1 3fff::1 3fff:fff::1 fc00::1 fdff::1 fe80::1 ff02::1`
    const ordinary = `1.1.1.1 9.255.255.255 11.0.0.1 100.63.255.255 100.128.0.1 128.0.0.1 169.253.1.1 172.15.0.1
      172.32.0.1 192.0.1.1 192.0.3.1 192.88.98.1 192.167.1.1 198.17.255.255 198.20.0.1 198.51.98.7 198.51.99.1
      198.51.101.1 203.0.112.1 203.0.114.1 223.255.255.255 2001:200::1 2001:db7::1 2001:db9::1 2003::1 2606:4700::1111
      3fff:1000::1`
    for (const [list, expected] of [
      [nonPublic, true],
      [ordinary, false],
    ] as const)
      for (const ip of list.split(/\s+/)) {
        assert.equal(isPrivateOrLocalIp(canonicalizeIp(ip)!), expected, ip)
      }
  })

  it('no tail reaches a kernel verdict: ordinary public hops, whatever the IP version, or a private one', () => {
    assertXffCaseUnconfirmable(traceBehind('8.8.8.3, 8.8.8.2, 8.8.8.1'))
    assertXffCaseUnconfirmable(traceBehind('8.8.8.3, 8.8.8.2, 2606:4700::abcd'))
    assertXffCaseUnconfirmable(traceBehind('8.8.8.3, 198.51.100.1, 8.8.8.2'))
    const forwarded = 'for=8.8.8.3, for=8.8.8.2, for="8.8.8.1:443"'
    assertXffCaseUnconfirmable(traceBehind(forwarded, 'forwarded'))
  })
})
