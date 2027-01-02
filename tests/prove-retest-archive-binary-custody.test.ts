/**
 * Both persisted-proof retest send ports (Verify-Fix replay `retestPersistedProveArtifact` and the Gate-6
 * `gate6ProveRetestDeps`) carry the broker's binary custody (`rawResponseBodyBase64` + `bodyTruncated`, projected by the
 * ONE `responseBinaryCustodyOf`) onto `RuntimeHttpResponse.binaryCustody`, so a confirmed `archive_entry_traversal`
 * finding re-settles through the untouched `file_boundary` kernel instead of always failing closed with
 * `archive_entry_custody_unavailable` (inconclusive). Real `RequestBroker` -> 127.0.0.1 ZIP target (< 5s):
 * the vulnerable target is `reproduced`, its sanitizing patch is `fixed` (0 FP), on both ports.
 */
import assert from 'node:assert/strict'
import { createServer } from 'node:http'
import { describe, test } from 'node:test'
import { crc32 } from 'node:zlib'
import type { ResolvedPersona } from '../src/server/boundary/custody/vault-types.ts'
import type { Grant } from '../src/server/boundary/transport/broker.ts'
import { responseBinaryCustodyOf } from '../src/server/boundary/transport/broker-response-custody.ts'
import { gate6ProveRetestDeps } from '../src/server/remediation/patch-workflow-gate6-prove.ts'
import {
  buildPersistedProveArtifact,
  proveArtifactStorageRow,
  type PersistedProveArtifact,
} from '../src/server/verify/coding-prove/prove-artifact.ts'
import { retestProveScript } from '../src/server/verify/coding-prove/retest-prove-script.ts'
import {
  provePersonasOfGrant,
  retestPersistedProveArtifact,
} from '../src/server/verify/replay/replay-prove-retest.ts'
import type { VerifyReplaySpecParams } from '../src/server/verify/replay/replay-verifier.ts'
import { withEnv } from './helpers/with-env.ts'
import { SealedRunBroker } from './helpers/sealed-run-broker.ts'
import { realRunStore } from './helpers/real-run-store.ts'
import { SOURCE_REPO_DIR, mountSourceRepo } from './helpers/source-repo.ts'
import { projectReposDir } from '../src/server/remediation/github-connector.ts'

const SCRIPT = `
const k = kovo.mint('archiveEntryCanary')
await kovo.control('upload', () => kovo.user('alice').fetch('/files', { method: 'POST', json: { name: '../../' + k + '.txt' } }))
await kovo.control('benignControl', () => kovo.user('bob').fetch('/files.zip', { query: { from: 'bob' } }))
await kovo.control('variant', () => kovo.user('bob').fetch('/files.zip', { query: { from: 'alice' } }))
`

/** One stored (method 0) ZIP whose entry data carries a non-UTF-8 byte, so the broker preserves the raw bytes. */
function storedZip(names: readonly string[]): Buffer {
  const locals: Buffer[] = []
  const centrals: Buffer[] = []
  let offset = 0
  for (const n of names) {
    const name = Buffer.from(n, 'utf8')
    const data = Buffer.from([0x73, 0x68, 0xff, 0xfe, 0x0a])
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
  eocd.writeUInt16LE(names.length, 8)
  eocd.writeUInt16LE(names.length, 10)
  eocd.writeUInt32LE(cdBytes.length, 12)
  eocd.writeUInt32LE(offset, 16)
  return Buffer.concat([...locals, cdBytes, eocd])
}

/** File-share target: `POST /files` stores a name for the bearer, `GET /files.zip?from=<handle>` zips that handle's names. */
async function zipTarget(t: test.TestContext) {
  const state = { sanitize: false }
  const stored = new Map<string, string[]>()
  const srv = createServer((req, res) => {
    const url = new URL(req.url ?? '/', 'http://localhost')
    const caller = /^Bearer tok-(\w+)$/.exec(String(req.headers.authorization ?? ''))?.[1]
    if (!caller) return void res.writeHead(401).end()
    if (req.method === 'POST' && url.pathname === '/files') {
      let raw = ''
      req.on('data', c => (raw += String(c)))
      req.on('end', () => {
        const { name } = JSON.parse(raw) as { name: string }
        stored.set(caller, [...(stored.get(caller) ?? []), name])
        res.writeHead(201, { 'content-type': 'application/json' }).end('{"ok":true}')
      })
      return
    }
    if (req.method !== 'GET' || url.pathname !== '/files.zip') return void res.writeHead(404).end()
    const names = stored.get(url.searchParams.get('from') ?? '') ?? ['readme.txt']
    const zip = storedZip(names.map(n => (state.sanitize ? (n.split('/').at(-1) ?? n) : n)))
    res.writeHead(200, { 'content-type': 'application/zip' }).end(zip)
  })
  await new Promise<void>(resolve => srv.listen(0, '127.0.0.1', resolve))
  t.after(
    () =>
      new Promise<void>(resolve => {
        srv.closeAllConnections()
        srv.close(() => resolve())
      }),
  )
  const addr = srv.address()
  assert.ok(addr && typeof addr !== 'string')
  return { origin: `http://127.0.0.1:${addr.port}`, state }
}

function persona(origin: string, handle: string, tenantRef: string): ResolvedPersona {
  return {
    id: `p-${handle}`,
    handle,
    roleLabel: 'member',
    tenantRef,
    originAllowlist: [origin],
    authKind: 'bearer',
    headerName: 'Authorization',
    secret: `tok-${handle}`,
    canaryMarkers: [],
  }
}

function grantFor(origin: string): Grant {
  return {
    origin,
    tier: 2,
    allowLocalLab: true,
    canRead: o => o === origin,
    audit: () => undefined,
    personas: new Map([
      ['alice', persona(origin, 'alice', 'org-a')],
      ['bob', persona(origin, 'bob', 'org-b')],
    ]),
  }
}

function artifactFor(origin: string, grant: Grant): PersistedProveArtifact {
  return buildPersistedProveArtifact({
    proof: {
      oracle: 'file_boundary',
      mode: 'archive_entry_traversal',
      script: SCRIPT,
      hypothesis: 'stored upload names are zipped verbatim',
    },
    targetOrigin: origin,
    personas: provePersonasOfGrant(grant),
    createdAt: Date.now(),
  })
}

/** Verify-Fix replay entry point over the run store that keeps the finding's artifact. */
async function replayRetest(
  t: test.TestContext,
  origin: string,
  grant: Grant,
  artifact: PersistedProveArtifact,
) {
  const [runId, findingId] = ['retest-archive-custody', 'finding-archive-custody']
  const { store: storage, projectId } = realRunStore(close => t.after(close), { runs: [runId] })
  mountSourceRepo(storage.directory, projectId)
  storage.findingsRepo.recordProveArtifact(runId, findingId, proveArtifactStorageRow(artifact))
  const params: VerifyReplaySpecParams = {
    spec: { kind: 'http_chain', origin, steps: [] },
    broker: new SealedRunBroker({ rejectUnauthorized: false }),
    grant,
    signal: AbortSignal.timeout(4_000),
    storage,
    runId,
    findingId,
    reposDir: projectReposDir(storage.directory, projectId),
  }
  const out = await retestPersistedProveArtifact(params)
  assert.ok(out, 'artifact loaded')
  return { verdict: out.verdict, reasonCode: String(out.replay.evidencePayload.reasonCode) }
}

/** Gate-6 entry point: the trial's scoped broker + grant bound through `gate6ProveRetestDeps`. */
async function gate6Retest(grant: Grant, artifact: PersistedProveArtifact) {
  const deps = gate6ProveRetestDeps({
    runId: 'g6-archive-custody',
    broker: new SealedRunBroker({ rejectUnauthorized: false }),
    grant,
    artifact,
    sanitizedRepoDir: SOURCE_REPO_DIR,
  })
  const out = await retestProveScript(artifact, deps)
  return { verdict: out.verdict, reasonCode: out.reasonCode }
}

describe('persisted archive_entry_traversal retest: broker binary custody reaches the kernel', () => {
  test('responseBinaryCustodyOf projects only broker-preserved bytes, with the ceiling cut', () => {
    assert.deepEqual(responseBinaryCustodyOf({ bodyTruncated: false }), {})
    assert.deepEqual(
      responseBinaryCustodyOf({ rawResponseBodyBase64: 'AAE=', bodyTruncated: true }),
      { binaryCustody: { bodyBase64: 'AAE=', truncated: true } },
    )
  })

  for (const [port, run] of [
    ['replay', replayRetest],
    [
      'gate6',
      (_t: test.TestContext, _o: string, g: Grant, a: PersistedProveArtifact) => gate6Retest(g, a),
    ],
  ] as const) {
    test(`${port} send port: vulnerable target reproduces, sanitizing patch is fixed`, async t => {
      const env = withEnv({ KOVO_ALLOW_LOCAL_LAB: '1' })
      t.after(() => env[Symbol.dispose]())
      const target = await zipTarget(t)
      const grant = grantFor(target.origin)
      const artifact = artifactFor(target.origin, grant)

      const reproduced = await run(t, target.origin, grant, artifact)
      assert.equal(reproduced.verdict, 'reproduced', JSON.stringify(reproduced))

      target.state.sanitize = true
      const fixed = await run(t, target.origin, grant, artifact)
      assert.equal(fixed.verdict, 'fixed', JSON.stringify(fixed))
      assert.match(fixed.reasonCode, /^kernel_refuted:/)
    })
  }
})
