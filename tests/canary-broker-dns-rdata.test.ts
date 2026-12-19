// C75-M5: canary DNS A/AAAA RDATA encodes provider literals via ipaddr byte arrays; invalid literals are NODATA.
import assert from 'node:assert/strict'
import { test } from 'node:test'
import {
  buildDnsResponse,
  buildDnsResponseWithAnswer,
  parseDnsQuery,
  type ParsedDnsQuestion,
} from '../src/server/boundary/transport/canary-broker-dns.ts'
import type { CanaryDnsAnswer } from '../src/server/boundary/transport/canary-broker-types.ts'

function query(qname: string, qtype: number): { raw: Buffer; parsed: ParsedDnsQuestion } {
  const header = Buffer.from([0x12, 0x34, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0])
  const labels = qname
    .split('.')
    .flatMap(label => [Buffer.from([label.length]), Buffer.from(label, 'ascii')])
  const tail = Buffer.alloc(4)
  tail.writeUInt16BE(qtype, 0)
  tail.writeUInt16BE(1, 2)
  const raw = Buffer.concat([header, ...labels, Buffer.from([0]), tail])
  const parsed = parseDnsQuery(raw)
  assert.ok(parsed)
  return { raw, parsed }
}

/** Returns `{ type, rdata }` of the single answer RR, or null when ANCOUNT is 0 (NODATA). */
function answerRr(
  response: Buffer,
  parsed: ParsedDnsQuestion,
): { type: number; rdata: string } | null {
  assert.equal(response.readUInt16BE(2) & 0x000f, 0, 'RCODE must be NOERROR')
  if (response.readUInt16BE(6) === 0) {
    assert.equal(response.length, parsed.questionEndOffset)
    return null
  }
  const rr = parsed.questionEndOffset
  const rdlength = response.readUInt16BE(rr + 10)
  const rdata = response.subarray(rr + 12, rr + 12 + rdlength)
  assert.equal(rr + 12 + rdlength, response.length)
  return { type: response.readUInt16BE(rr + 2), rdata: rdata.toString('hex') }
}

function provider(type: 'A' | 'AAAA', value: string): { type: number; rdata: string } | null {
  const { raw, parsed } = query('tok.canary.test', type === 'A' ? 1 : 28)
  const answer = { type, value } as CanaryDnsAnswer
  return answerRr(buildDnsResponseWithAnswer(raw, parsed, answer), parsed)
}

test('AAAA provider answers encode compressed and full IPv6 literals as 16 network-order bytes', () => {
  assert.deepEqual(provider('AAAA', '2001:db8::1'), {
    type: 28,
    rdata: '20010db8000000000000000000000001',
  })
  assert.deepEqual(provider('AAAA', 'fd00::42'), {
    type: 28,
    rdata: 'fd000000000000000000000000000042',
  })
  assert.deepEqual(provider('AAAA', '::1'), { type: 28, rdata: '00000000000000000000000000000001' })
  assert.deepEqual(provider('AAAA', '2001:0db8:85a3:0000:0000:8a2e:0370:7334'), {
    type: 28,
    rdata: '20010db885a3000000008a2e03707334',
  })
})

test('invalid, zone-scoped, and IPv4 literals in AAAA answers are NODATA, never ::1', () => {
  for (const value of [
    'not-an-ip',
    'zz::1',
    '1:2:3:4:5:6:7:8:9',
    'fe80::1%eth0',
    '192.0.2.10',
    '',
  ]) {
    assert.equal(provider('AAAA', value), null, value)
  }
})

test('A provider answers require strict dotted-quad and are NODATA otherwise, never loopback', () => {
  assert.deepEqual(provider('A', '192.0.2.10'), { type: 1, rdata: 'c000020a' })
  assert.deepEqual(provider('A', '10.0.0.1'), { type: 1, rdata: '0a000001' })
  for (const value of [
    '1.2.3.256',
    '127.1',
    '0x7f.0.0.1',
    '010.0.0.1',
    ' 192.0.2.10',
    '::1',
    'host.example',
  ]) {
    assert.equal(provider('A', value), null, value)
  }
})

test('sinkIp default path is unchanged: configured sink A record and ::1 AAAA', () => {
  const a = query('tok.canary.test', 1)
  assert.deepEqual(answerRr(buildDnsResponse(a.raw, a.parsed, true, '192.0.2.7'), a.parsed), {
    type: 1,
    rdata: 'c0000207',
  })
  assert.deepEqual(answerRr(buildDnsResponse(a.raw, a.parsed, true, 'bogus'), a.parsed), {
    type: 1,
    rdata: '7f000001',
  })
  const aaaa = query('tok.canary.test', 28)
  assert.deepEqual(
    answerRr(buildDnsResponse(aaaa.raw, aaaa.parsed, true, '192.0.2.7'), aaaa.parsed),
    {
      type: 28,
      rdata: '00000000000000000000000000000001',
    },
  )
})
