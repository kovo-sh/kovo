/**
 * Flagless `file_boundary` rounds (real prove host over a real 127.0.0.1 target, no declared oracle or mode): a round that
 * took `fsSnapshot` listings settles as `out_of_root_write`, one that bound a `baseline` arm stays `out_of_root_read`, and
 * the hardened target's clean twins never confirm. A snapshotting read with no `baseline` is told that arm by code.
 */
import assert from 'node:assert/strict'
import { readFileSync, writeFileSync } from 'node:fs'
import { createServer } from 'node:http'
import type { AddressInfo } from 'node:net'
import { tmpdir } from 'node:os'
import { join, posix } from 'node:path'
import { after, describe, it } from 'node:test'
import type { RuntimeHttpRequest } from '../src/server/core/ports/kovo-scan-runtime.ts'
import type { LabFsSentinelMount } from '../src/server/runtime/lab/lab-runner-types.ts'
import { mintLabFsSentinel, removeLabFsSentinel } from '../src/server/runtime/lab/oss-onboarder.ts'
import { createCodingProveHost } from '../src/server/verify/coding-prove/index.ts'
import { labFsSentinelPortOf } from '../src/server/verify/coding-prove/prove-host-ports.ts'
import { proveHostTestPorts } from './helpers/prove-host-test-ports.ts'

const WEB_ROOT = '/app/public'
const disposers: Array<() => unknown> = []
after(async () => {
  for (const dispose of disposers.splice(0).reverse()) await dispose()
})

/** `POST /upload` writes and `GET /files` reads a caller-named path; the hardened build refuses every out-of-root one. */
async function target(mount: LabFsSentinelMount, hardened: boolean): Promise<string> {
  /** The host file behind a container path under the mount (`null`: an in-root name). */
  const mounted = (name: string): string | null => {
    const path = posix.resolve(WEB_ROOT, name)
    return path.startsWith(`${mount.writeDir}/`)
      ? join(mount.hostDir, 'write', ...posix.relative(mount.writeDir, path).split('/'))
      : null
  }
  const server = createServer(async (req, res) => {
    const url = new URL(req.url ?? '/', 'http://127.0.0.1')
    const answer = (status: number, body: unknown) =>
      res.writeHead(status, { 'content-type': 'application/json' }).end(JSON.stringify(body))
    if (req.method === 'GET') {
      const file = mounted(url.searchParams.get('name') ?? '')
      if (file === null) return answer(200, { text: 'public notes' })
      return hardened
        ? answer(400, { error: 'bad name' })
        : answer(200, { text: readFileSync(file, 'utf8') })
    }
    let raw = ''
    for await (const chunk of req) raw += String(chunk)
    const { dest, content } = JSON.parse(raw) as { dest: string; content: string }
    const file = mounted(dest)
    if (file !== null && hardened) return answer(400, { error: 'bad name' })
    if (file !== null) writeFileSync(file, content)
    return answer(201, { saved: true })
  })
  await new Promise<void>(done => server.listen(0, '127.0.0.1', done))
  disposers.push(() => {
    server.closeAllConnections()
    server.close()
  })
  return `http://127.0.0.1:${(server.address() as AddressInfo).port}`
}

async function settle(script: string, hardened: boolean) {
  const mount = mintLabFsSentinel({ baseDir: tmpdir() })
  disposers.push(() => removeLabFsSentinel(mount))
  const targetOrigin = await target(mount, hardened)
  const host = createCodingProveHost({
    ...proveHostTestPorts(),
    runId: `fb-flagless-${hardened ? 'clean' : 'vuln'}`,
    targetOrigin,
    personas: [],
    fsSentinels: labFsSentinelPortOf(mount, 'unused'),
    send: async (_persona: string, req: RuntimeHttpRequest) => {
      const res = await fetch(req.url, { method: req.method, headers: req.headers, body: req.body })
      return {
        status: res.status,
        headers: Object.fromEntries(res.headers),
        body: await res.text(),
      }
    },
  })
  return host.runProofScript({ oracle: 'universal', timeoutMs: 3_000, script })
}

const SENTINEL = `const s = kovo.mint('fsSentinel', { webRoot: ${JSON.stringify(WEB_ROOT)} })`
const writeRound = (snapshot: string) => `${SENTINEL}
  const upload = (dest, content) =>
    kovo.user('anonymous').fetch('/upload', { method: 'POST', json: { dest, content } })
  ${snapshot}
  await kovo.control(() => upload('a.txt', 'benign'))
  ${snapshot}
  await kovo.probe(() => upload(s.dir + '/out.txt', s.nonce))
  ${snapshot}`
const READ_ROUND_WITH_SNAPSHOT = `${SENTINEL}
  const read = name => kovo.user('anonymous').fetch('/files', { query: { name } })
  kovo.mint('fsSnapshot')
  await kovo.control('baseline', () => read('readme.txt'))
  await kovo.control(() => read('notes.txt'))
  await kovo.probe(() => read(s.path))`
const UNBASELINED_READ_ROUND = READ_ROUND_WITH_SNAPSHOT.replace(/^.*'baseline'.*\n/m, '')
/** A write whose request names both `s.path` and `s.nonce`: the nonce keeps it a write. */
const WRITE_ROUND_NAMING_PATH = writeRound("kovo.mint('fsSnapshot')").replace(
  's.nonce)',
  "s.nonce + ' ' + s.path)",
)

const READ_MISSING_BASELINE = 'file_boundary_read_missing_baseline'

const ROUNDS = [
  ["a write round's kovo.mint('fsSnapshot') listings", writeRound("kovo.mint('fsSnapshot')")],
  ["a write round's s.snapshot() listings", writeRound('s.snapshot()')],
  ['a write round whose probe also names s.path', WRITE_ROUND_NAMING_PATH],
  ['a read round that also listed the drop dir', READ_ROUND_WITH_SNAPSHOT],
] as const

describe('flagless file_boundary mode selection', () => {
  for (const [name, script] of ROUNDS) {
    it(`${name}: the vulnerable target confirms`, async () => {
      const out = await settle(script, false)
      assert.equal(out.confirmed, true, JSON.stringify(out))
    })
    it(`${name}: the hardened clean twin never confirms`, async () => {
      const out = await settle(script, true)
      assert.equal(out.confirmed, false, JSON.stringify(out))
      assert.notEqual(out.reasonCode, 'missing_file_boundary_arms', JSON.stringify(out))
      assert.notEqual(out.reasonCode, READ_MISSING_BASELINE, JSON.stringify(out))
    })
  }
  for (const hardened of [false, true])
    it(`a snapshotting read with no baseline is told to add it (hardened: ${hardened})`, async () => {
      assert.doesNotMatch(UNBASELINED_READ_ROUND, /'baseline'/)
      const out = await settle(UNBASELINED_READ_ROUND, hardened)
      assert.equal(out.confirmed, false, JSON.stringify(out))
      assert.equal(out.reasonCode, READ_MISSING_BASELINE, JSON.stringify(out))
      assert.match(String(out.hint), /add await kovo\.control\('baseline', fn\)/)
      assert.doesNotMatch(JSON.stringify(out), /no_out_of_root_write|missing_fs_snapshots/)
    })
})
