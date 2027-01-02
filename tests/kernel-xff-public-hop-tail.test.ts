/**
 * @kernel The three fixed trailing hops of `xff_ratelimit_bypass` from a private socket: each one must be an ordinary
 * public address, written the same way on every arm. Every case is the same quota trace; only the tail changes.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import {
  createHostVerifiedExchangeWitness,
  evaluateXffRateLimitBypass,
  type XffRateLimitExchange,
} from '../src/server/kernel/oracles/xff-ratelimit-bypass.ts'
import { canonicalizeIp, isPrivateOrLocalIp } from '../src/server/kernel/support/client-ip.ts'

const UNTRUSTED = 'xff_private_egress_untrusted_proxy_chain'
type Tails = Partial<Record<'b1' | 'b2' | 'b3' | 's1' | 's2' | 'c1', string>>

function verdict(tail: string, respelled: Tails = {}, header = 'x-forwarded-for') {
  const arm = (id: keyof Tails, n: number, remaining: number): XffRateLimitExchange => {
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
      requestHeaders: { [header]: value + (respelled[id] ?? tail) },
      responseHeaders: {
        'ratelimit-limit': '10',
        'ratelimit-remaining': String(remaining),
        'ratelimit-reset': '60',
      },
    }
  }
  return evaluateXffRateLimitBypass({
    baseline: [arm('b1', 0, 9), arm('b2', 1, 8), arm('b3', 2, 7)],
    spoofed: arm('s1', 3, 9),
    spoofedFollowUp: arm('s2', 4, 8),
    postSpoofControl: arm('c1', 5, 6),
  })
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

  it('confirms on three ordinary public hops, whatever the IP version', () => {
    assert.equal(verdict('8.8.8.3, 8.8.8.2, 8.8.8.1').confirmed, true)
    assert.equal(
      verdict('for=8.8.8.3, for=8.8.8.2, for="8.8.8.1:443"', {}, 'forwarded').confirmed,
      true,
    )
    assert.equal(verdict('8.8.8.3, 8.8.8.2, 2606:4700::abcd').confirmed, true)
  })

  it('rejects a tail that holds a hop a standard library calls private', () => {
    for (const hop of [
      '198.51.100.1',
      '192.0.2.1',
      '203.0.113.1',
      '198.18.0.1',
      '2001:db8::1',
      '::ffff:8.8.8.1',
    ])
      assert.equal(verdict(`8.8.8.3, ${hop}, 8.8.8.2`).rejectedBy, UNTRUSTED, hop)
  })

  it('rejects one address in two spellings', () => {
    for (const [header, base, other] of [
      ['x-forwarded-for', '8.8.8.3, 8.8.8.2, 8.8.8.1', '8.8.8.3, 8.8.8.2, ::ffff:8.8.8.1'],
      ['x-forwarded-for', '8.8.8.3, 8.8.8.2, 2606:4700::1', '8.8.8.3, 8.8.8.2, 2606:4700:0:0::1'],
      ['x-forwarded-for', '8.8.8.3, 8.8.8.2, 2606:4700::abcd', '8.8.8.3, 8.8.8.2, 2606:4700::ABCD'],
      [
        'x-forwarded-for',
        '8.8.8.3, 8.8.8.2, 2606:4700::abcd',
        '8.8.8.3, 8.8.8.2,  2606:4700::abcd',
      ],
      ['x-forwarded-for', '8.8.8.3, 8.8.8.2, 8.8.8.1', '8.8.8.3, 8.8.8.2 , 8.8.8.1'],
      [
        'forwarded',
        'for=8.8.8.3, for=8.8.8.2, for=8.8.8.1',
        'for=8.8.8.3, for=8.8.8.2, for="8.8.8.1:80"',
      ],
      [
        'forwarded',
        'for=8.8.8.3, for=8.8.8.2, for="[2606:4700::abcd]"',
        'for=8.8.8.3, for=8.8.8.2, for="[2606:4700::ABCD]"',
      ],
      [
        'forwarded',
        'for=8.8.8.3, for=8.8.8.2, for=8.8.8.1',
        'for=8.8.8.3, for=8.8.8.2 , for=8.8.8.1',
      ],
    ] as const) {
      for (const arms of [['s1', 's2'], ['b2', 'b3'], ['s2'], ['c1']] as const) {
        const respelled = Object.fromEntries(arms.map(id => [id, other]))
        assert.equal(
          verdict(base, respelled, header).rejectedBy,
          UNTRUSTED,
          `${arms.join()} ${other}`,
        )
      }
    }
  })
})
