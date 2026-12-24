/**
 * Binary multipart transport ladder: non-UTF-8 binary parts transit the real brokered multipart wire bit-for-bit
 * and emit `verify.transport.binary_multipart_sent` telemetry.
 *
 * Defensive QA verification only: every exchange is a host-chosen benign canary through the brokered transport.
 */
import assert from 'node:assert/strict'
import { createServer } from 'node:http'
import type { AddressInfo } from 'node:net'
import { describe, test } from 'node:test'
import { RequestBroker, type Grant } from '../src/server/boundary/transport/broker.ts'

// The brokered multipart loopback lab needs the explicit local-lab allowance.
process.env.KOVO_ALLOW_LOCAL_LAB = '1'

const ORIGIN_PORT_PLACEHOLDER = 'http://127.0.0.1'

function makeGrant(origin: string): Grant {
  return {
    origin,
    tier: 3,
    maxRpsPerOrigin: 30,
    allowLocalLab: true,
    canRead: o => o === origin,
    isStateChangeApproved: () => ({ kind: 'approved' as const }),
    audit: () => {},
  }
}

/** Minimal store that captures emitted run events for the binary-multipart telemetry assertion. */
function makeEventStore() {
  const events: Array<{ type: string; payload: Record<string, unknown> }> = []
  return {
    events,
    store: {
      event: (
        _run: string | null,
        type: string,
        _msg: string,
        payload: Record<string, unknown>,
      ) => {
        events.push({ type, payload })
      },
    },
  }
}

/** Parse one multipart body and return the raw bytes + headers of the named filename part. */
function multipartPart(
  body: Buffer,
  boundary: string,
  headerNeedle: string,
): { bytes: Buffer; headers: string } | null {
  const delimiter = Buffer.from(`--${boundary}`)
  const ranges: number[] = []
  let from = 0
  for (;;) {
    const at = body.indexOf(delimiter, from)
    if (at < 0) break
    ranges.push(at)
    from = at + delimiter.length
  }
  for (let i = 0; i < ranges.length - 1; i += 1) {
    const start = ranges[i]! + delimiter.length + 2 // CRLF after the boundary
    const end = ranges[i + 1]!
    const chunk = body.subarray(start, end - 2) // strip CRLF before the next boundary
    const split = chunk.indexOf('\r\n\r\n')
    if (split < 0) continue
    const headers = chunk.subarray(0, split).toString('utf8')
    if (!headers.includes(headerNeedle)) continue
    return { bytes: Buffer.from(chunk.subarray(split + 4)), headers }
  }
  return null
}

describe('binary multipart transport', () => {
  test('binary parts transit the real brokered multipart wire bit-for-bit (loopback HTTP)', async t => {
    process.env.KOVO_ALLOW_LOCAL_LAB = '1'
    const received: { body: Buffer; contentType: string }[] = []
    const server = createServer((req, res) => {
      const chunks: Buffer[] = []
      req.on('data', chunk => chunks.push(chunk as Buffer))
      req.on('end', () => {
        received.push({
          body: Buffer.concat(chunks),
          contentType: String(req.headers['content-type'] ?? ''),
        })
        res.writeHead(201, { 'content-type': 'application/json' })
        res.end('{"ok":true}')
      })
    })
    await new Promise<void>(resolve => server.listen(0, '127.0.0.1', resolve))
    t.after(() => server.close())
    const origin = `${ORIGIN_PORT_PLACEHOLDER}:${(server.address() as AddressInfo).port}`

    // Every byte value 0x00-0xff (invalid UTF-8 sequences included) so any text re-encoding would mangle it.
    const allBytes = Buffer.from(Array.from({ length: 256 }, (_, i) => i))
    const zip = { bytes: Buffer.concat([Buffer.from('PK\x03\x04', 'latin1'), allBytes]) }
    const tar = { bytes: Buffer.concat([Buffer.from(allBytes).reverse(), Buffer.alloc(512 - 256)]) }
    const { events, store } = makeEventStore()
    const broker = new RequestBroker({ rejectUnauthorized: false, storage: store as never })
    const result = await broker.executeHttp(
      {
        hopCustody: 'host_choreography',
        egress: { plane: 'script_http', roundId: null },
        origin,
        method: 'POST',
        pathAndQuery: '/api/uploads',
        multipartParts: [
          { name: 'note', contentType: 'text/plain', content: 'benign note' },
          {
            name: 'zip',
            filename: 'canary.zip',
            contentType: 'application/zip',
            contentBase64: zip.bytes.toString('base64'),
          },
          {
            name: 'tar',
            filename: 'canary.tar',
            contentType: 'application/x-tar',
            contentBase64: tar.bytes.toString('base64'),
          },
        ],
      },
      makeGrant(origin),
      AbortSignal.timeout(15_000),
    )
    assert.equal(result.status, 201)
    assert.equal(received.length, 1)
    const boundary = /boundary=([^;]+)/.exec(received[0]!.contentType)?.[1]
    assert.ok(boundary, 'wire content-type must carry the generated multipart boundary')
    const zipPart = multipartPart(received[0]!.body, boundary, 'filename="canary.zip"')
    const tarPart = multipartPart(received[0]!.body, boundary, 'filename="canary.tar"')
    const notePart = multipartPart(received[0]!.body, boundary, 'name="note"') ?? null
    assert.ok(zipPart && tarPart)
    assert.deepEqual(
      zipPart.bytes,
      zip.bytes,
      'ZIP bytes must arrive byte-identical (no UTF-8 mangling)',
    )
    assert.deepEqual(tarPart.bytes, tar.bytes, 'TAR bytes must arrive byte-identical')
    assert.equal(zipPart.headers.includes('Content-Type: application/zip'), true)
    assert.equal(notePart?.headers.includes('name="note"'), true)
    assert.ok(events.some(e => e.type === 'verify.transport.binary_multipart_sent'))
    const binaryEvent = events.find(e => e.type === 'verify.transport.binary_multipart_sent')!
    assert.equal(binaryEvent.payload.binaryPartCount, 2)
  })
})
