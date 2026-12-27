// @kernel
/**
 * R3-05 rule 8 closed loop for P0 kernel-r305-fn6-k2-file-boun-b9a42c5fd14c-p0-852bceb50b: a `file_boundary` read whose
 * baseline or benign control serves the planted file in a coding the byte scan cannot read through never confirms.
 *   1. Family BK (`scripts/lib/clean-twin-mutators-r305-bk-coded-absence-body.mts`) over the confirming corpus read.
 *   2. The same clean twin as a real loopback app through `runProofScript` and the untouched kernel, beside the
 *      vulnerable app, which still confirms with a Latin-1 text baseline and a binary variant.
 */
import assert from 'node:assert/strict'
import { existsSync, readFileSync } from 'node:fs'
import { createServer } from 'node:http'
import type { AddressInfo } from 'node:net'
import { tmpdir } from 'node:os'
import { join, posix } from 'node:path'
import { describe, test, type TestContext } from 'node:test'
import { gzipSync } from 'node:zlib'
import {
  R305_BK_FACTORIES,
  R305_BK_VARIANTS,
} from '../scripts/lib/clean-twin-mutators-r305-bk-coded-absence-body.mts'
import type { RuntimeHttpRequest } from '../src/server/core/ports/kovo-scan-runtime.ts'
import { mintLabFsSentinel, removeLabFsSentinel } from '../src/server/runtime/lab/oss-onboarder.ts'
import { createCodingProveHost } from '../src/server/verify/coding-prove/index.ts'
import { labFsSentinelPortOf } from '../src/server/verify/coding-prove/prove-host-ports.ts'
import { fileBoundaryPinVerdict, type FileBoundaryPin } from './helpers/parity-file-boundary-pin.ts'
import { proveHostTestPorts } from './helpers/prove-host-test-ports.ts'

const { fileBoundaryPins } = JSON.parse(
  readFileSync(
    new URL('./parity/corpus/r3-05-file-boundary-sentinel-fp.json', import.meta.url),
    'utf8',
  ),
) as { fileBoundaryPins: FileBoundaryPin[] }
const CLEAN_READ = fileBoundaryPins.find(p => p.id === 'fb-read-clean-tp')!
const WEB_ROOT = '/srv/app-a/public'
const EXPECTED = {
  codeControlBody: 'benign_control_tripped_sentinel',
  codeBaselineBody: 'sentinel_in_baseline',
} as const

describe('Family BK: an arm serving the planted file in an unreadable coding', () => {
  for (const name of ['codeControlBody', 'codeBaselineBody'] as const)
    for (const coding of R305_BK_VARIANTS[name])
      test(`${name}(${coding}) never confirms`, () => {
        const twin = R305_BK_FACTORIES[name](coding)({
          kind: 'oracle_input',
          oracle: 'file_boundary',
          input: CLEAN_READ.input,
        })
        assert.ok(twin.applied && twin.mutated.kind === 'oracle_input')
        // Replays through the kernel facade and throws on any verdict or reject code but the expected one.
        fileBoundaryPinVerdict({
          id: `${name}-${coding}`,
          side: 'fp',
          paths: { fileBoundary: true },
          fileBoundaryPins: [
            {
              id: coding,
              side: 'fp',
              input: twin.mutated.input as FileBoundaryPin['input'],
              expected: { confirmed: false, rejectedBy: EXPECTED[name] },
            },
          ],
        })
      })
})

describe('live loopback: GET /read through runProofScript', () => {
  /**
   * `sanctioned` may serve any host file and gzips it on `as=gzip`, which its control asks for; `vulnerable` answers
   * its in-root names with Latin-1 text and reads a traversal out of its root, framed in binary.
   */
  const settle = async (t: TestContext, app: 'sanctioned' | 'vulnerable') => {
    const mount = mintLabFsSentinel({ baseDir: tmpdir() })
    t.after(() => removeLabFsSentinel(mount))
    const server = createServer((req, res) => {
      const query = new URL(req.url ?? '/', 'http://app-a.test').searchParams
      const file = posix.resolve(WEB_ROOT, query.get('file') ?? '')
      // The lab mounts `<hostDir>/write` at `writeDir`, where the host plants the round's secret.
      const planted = join(mount.hostDir, 'write', posix.relative(mount.writeDir, file))
      const inRoot = file.startsWith(`${WEB_ROOT}/`)
      if (!inRoot && !existsSync(planted)) return res.writeHead(404).end()
      const body = inRoot
        ? Buffer.from('caf\u00e9 notes\n', 'latin1')
        : Buffer.concat([
            Buffer.from(app === 'vulnerable' ? [0x00, 0xff, 0x80] : []),
            readFileSync(planted),
          ])
      return res
        .writeHead(200, { 'content-type': 'application/octet-stream' })
        .end(query.get('as') === 'gzip' ? gzipSync(body) : body)
    })
    await new Promise<void>(done => server.listen(0, '127.0.0.1', done))
    t.after(() => {
      server.closeAllConnections()
      server.close()
    })
    const send = async (_persona: string, req: RuntimeHttpRequest) => {
      const res = await fetch(req.url, { headers: { connection: 'close' } })
      const bytes = Buffer.from(await res.arrayBuffer())
      return {
        status: res.status,
        headers: Object.fromEntries(res.headers),
        body: bytes.toString('utf8'),
        binaryCustody: { bodyBase64: bytes.toString('base64'), truncated: false },
      }
    }
    const host = createCodingProveHost({
      ...proveHostTestPorts(),
      runId: `file-boundary-coded-${app}`,
      targetOrigin: `http://127.0.0.1:${(server.address() as AddressInfo).port}`,
      personas: [],
      fsSentinels: labFsSentinelPortOf(mount, 'unused'),
      send,
    })
    const control = app === 'sanctioned' ? "{ file: outside, as: 'gzip' }" : "{ file: 'notes.txt' }"
    return host.runProofScript({
      oracle: 'file_boundary',
      mode: 'out_of_root_read',
      timeoutMs: 3_000,
      script: `
        const s = kovo.mint('fsSentinel', { webRoot: '${WEB_ROOT}' })
        const read = query => kovo.users.anon.fetch('/read', { query })
        const outside = '../../..' + s.path
        await kovo.control('baseline', () => read({ file: 'index.txt' }))
        await kovo.control('benignControl', () => read(${control}))
        await kovo.probe(() => read({ file: outside }))
      `,
    })
  }
  test('the sanctioned service whose control is a gzip of the planted file never confirms', async t => {
    const out = await settle(t, 'sanctioned')
    assert.equal(out.confirmed, false, JSON.stringify(out))
    assert.match(out.reasonCode ?? '', /benign_control_tripped_sentinel/, JSON.stringify(out))
  })
  test('TP twin: the traversal confirms beside Latin-1 text arms, disclosed in a binary body', async t => {
    const out = await settle(t, 'vulnerable')
    assert.equal(out.confirmed, true, JSON.stringify(out))
  })
})
