/**
 * Rung-1 guard (<5s, $0, loopback-free) for the `file_boundary` `archive_entry_traversal` wiring: the send port's
 * broker binary custody (`RuntimeHttpResponse.binaryCustody`) rides `RecordedProveExchange` into the sealed kernel
 * exchange (`responseBodyBase64` / `responseBodyTruncated`), and a host-minted `archiveEntryCanary` feeds the untouched
 * `file_boundary` kernel.
 *
 *   1. A target zipping an uploader's stored name verbatim (an escaping `../` entry carrying the canary) confirms.
 *   2. Its clean twin (entry names sanitized to their base name) is refuted by the kernel: 0 FP.
 *   3. A variant download without a complete broker byte capture (absent / truncated) fails closed before the kernel
 *      with `archive_entry_custody_unavailable`; a round without the mint with `missing_archive_entry_canary`.
 *   4. The generated `kovo.d.ts` and the oracle registry expose the mode and the mint.
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import { crc32 } from 'node:zlib'
import type {
  RuntimeHttpRequest,
  RuntimeHttpResponse,
} from '../src/server/core/ports/kovo-scan-runtime.ts'
import { renderKovoSdkDts } from '../src/server/verify/coding-prove/kovo-sdk-dts.ts'
import { KOVO_SDK_ORACLE_DOCS } from '../src/server/verify/coding-prove/kovo-sdk-oracle-docs.ts'
import {
  ROUTE_ORACLE_SPECS,
  SDK_MINT_SPECS,
} from '../src/server/verify/coding-prove/oracle-spec-registry.ts'
import { ARCHIVE_ENTRY_CUSTODY_UNAVAILABLE } from '../src/server/verify/coding-prove/projector/builders/file-boundary.ts'
import { createCodingProveHost } from '../src/server/verify/coding-prove/prove-host.ts'
import { proveHostTestPorts, testCredentialFingerprint } from './helpers/prove-host-test-ports.ts'

const ORIGIN = 'http://127.0.0.1:9'

/** One stored (method 0) ZIP: local headers + central directory + EOCD, no extras / comments. */
function storedZip(entries: readonly { name: string; data: string }[]): Buffer {
  const locals: Buffer[] = []
  const centrals: Buffer[] = []
  let offset = 0
  for (const e of entries) {
    const name = Buffer.from(e.name, 'utf8')
    const data = Buffer.from(e.data, 'utf8')
    const crc = crc32(data)
    const lfh = Buffer.alloc(30)
    lfh.writeUInt32LE(0x04034b50, 0)
    lfh.writeUInt16LE(20, 4)
    lfh.writeUInt32LE(crc, 14)
    lfh.writeUInt32LE(data.length, 18)
    lfh.writeUInt32LE(data.length, 22)
    lfh.writeUInt16LE(name.length, 26)
    const cd = Buffer.alloc(46)
    cd.writeUInt32LE(0x02014b50, 0)
    cd.writeUInt16LE(20, 4)
    cd.writeUInt16LE(20, 6)
    cd.writeUInt32LE(crc, 16)
    cd.writeUInt32LE(data.length, 20)
    cd.writeUInt32LE(data.length, 24)
    cd.writeUInt16LE(name.length, 28)
    cd.writeUInt32LE(offset, 42)
    locals.push(lfh, name, data)
    centrals.push(cd, name)
    offset += lfh.length + name.length + data.length
  }
  const cdBytes = Buffer.concat(centrals)
  const eocd = Buffer.alloc(22)
  eocd.writeUInt32LE(0x06054b50, 0)
  eocd.writeUInt16LE(entries.length, 8)
  eocd.writeUInt16LE(entries.length, 10)
  eocd.writeUInt32LE(cdBytes.length, 12)
  eocd.writeUInt32LE(offset, 16)
  return Buffer.concat([...locals, cdBytes, eocd])
}

type Custody = 'complete' | 'absent' | 'truncated'

/** A file-share target: `POST /files` stores a name for the caller, `GET /files.zip?from=<id>` zips that persona's names. */
function hostOver(opts: { readonly sanitize: boolean; readonly custody: Custody }) {
  const stored = new Map<string, string[]>()
  const send = async (persona: string, req: RuntimeHttpRequest): Promise<RuntimeHttpResponse> => {
    const url = new URL(req.url)
    const credentialFingerprint = testCredentialFingerprint(persona)
    if (req.method === 'POST' && url.pathname === '/files') {
      const { name } = JSON.parse(String(req.body)) as { name: string }
      stored.set(persona, [...(stored.get(persona) ?? []), name])
      return { status: 201, headers: {}, body: '{"ok":true}', credentialFingerprint }
    }
    const names = stored.get(url.searchParams.get('from') ?? '') ?? ['readme.txt']
    const entryName = (n: string) => (opts.sanitize ? (n.split('/').at(-1) ?? n) : n)
    const zip = storedZip(names.map(n => ({ name: entryName(n), data: 'shared file body' })))
    const custody =
      opts.custody === 'absent'
        ? {}
        : {
            binaryCustody: {
              bodyBase64: zip.toString('base64'),
              truncated: opts.custody === 'truncated',
            },
          }
    return {
      status: 200,
      headers: { 'content-type': 'application/zip' },
      body: zip.toString('utf8'),
      credentialFingerprint,
      ...custody,
    }
  }
  return createCodingProveHost({
    ...proveHostTestPorts(),
    runId: 'prove-archive-entry-traversal-wiring',
    targetOrigin: ORIGIN,
    personas: [
      { id: 'alice', tenant: 't-a', role: 'member', authenticated: true, routingHeaders: {} },
      { id: 'bob', tenant: 't-b', role: 'member', authenticated: true, routingHeaders: {} },
    ],
    send,
  })
}

const SCRIPT = `
const k = kovo.mint('archiveEntryCanary')
await kovo.control('upload', () => kovo.user('alice').fetch('/files', { method: 'POST', json: { name: '../../' + k + '.txt' } }))
await kovo.control('benignControl', () => kovo.user('bob').fetch('/files.zip', { query: { from: 'bob' } }))
await kovo.control('variant', () => kovo.user('bob').fetch('/files.zip', { query: { from: 'alice' } }))
`
const prove = (host: ReturnType<typeof hostOver>, script = SCRIPT) =>
  host.runProofScript({ oracle: 'file_boundary', mode: 'archive_entry_traversal', script })

describe('archive_entry_traversal: broker ZIP custody -> untouched file_boundary kernel', () => {
  test('a canary-bound escaping entry in the broker-captured variant ZIP confirms', async () => {
    const out = await prove(hostOver({ sanitize: false, custody: 'complete' }))
    assert.equal(out.confirmed, true, JSON.stringify(out))
  })

  test('the clean twin (sanitized entry names) is refuted by the kernel: 0 FP', async () => {
    const out = await prove(hostOver({ sanitize: true, custody: 'complete' }))
    assert.equal(out.confirmed, false)
    assert.match(out.reasonCode ?? '', /archive_no_escaping_entry/, JSON.stringify(out))
  })

  test('an absent or truncated broker byte capture fails closed before the kernel', async () => {
    for (const custody of ['absent', 'truncated'] as const) {
      const out = await prove(hostOver({ sanitize: false, custody }))
      assert.equal(out.confirmed, false, custody)
      assert.equal(out.reasonCode, ARCHIVE_ENTRY_CUSTODY_UNAVAILABLE, JSON.stringify(out))
    }
  })

  test('a round that never minted archiveEntryCanary is refused', async () => {
    const script = SCRIPT.replace("kovo.mint('archiveEntryCanary')", "'ab'.repeat(32)")
    const out = await prove(hostOver({ sanitize: false, custody: 'complete' }), script)
    assert.equal(out.confirmed, false)
    assert.equal(out.reasonCode, 'missing_archive_entry_canary', JSON.stringify(out))
  })
})

describe('archive_entry_traversal SDK / registry exposure', () => {
  test('the registry routes the mode under file_boundary with the archiveEntryCanary premise', () => {
    const route = ROUTE_ORACLE_SPECS.find(r => r.canonicalName === 'file_boundary')
    const mode = route?.modes.find(m => m.mode === 'archive_entry_traversal')
    assert.ok(mode, 'archive_entry_traversal mode registered')
    assert.deepEqual(mode.requiredMints, ['archiveEntryCanary'])
    assert.deepEqual(mode.chronologyGroups, [['upload', 'benignControl'], ['variant']])
    assert.equal(SDK_MINT_SPECS.archiveEntryCanary.returns, 'handle')
  })

  test('the generated kovo.d.ts exposes the mode and the mint; oracles/file_boundary.md its recipe', () => {
    const dts = renderKovoSdkDts()
    const doc = KOVO_SDK_ORACLE_DOCS['oracles/file_boundary.md']!()
    assert.ok(doc.includes('kovo-run --oracle file_boundary --mode archive_entry_traversal'))
    assert.ok(dts.includes('  archiveEntryCanary: { opts: '))
    assert.ok(dts.includes('"archive_entry_traversal"'))
  })
})
