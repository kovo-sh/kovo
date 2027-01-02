/**
 * Patch-verification request-byte parity: a proof whose script uploads multipart parts or raw binary bodies replays the
 * same bytes on both retest send ports (Verify-Fix `retestPersistedProveArtifact` and the Gate-6
 * `gate6ProveRetestDeps`), and its facts record what the broker sent. Real `RequestBroker` -> 127.0.0.1 upload target
 * (< 5s): the vulnerable target is `reproduced`, its ownership patch is `fixed` (0 FP), on both ports.
 */
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import { createServer } from 'node:http'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { describe, test } from 'node:test'
import type { ResolvedPersona } from '../src/server/boundary/custody/vault-types.ts'
import type { Grant } from '../src/server/boundary/transport/broker.ts'
import type { RuntimeHttpRequest } from '../src/server/core/ports/kovo-scan-runtime.ts'
import { gate6ProveRetestDeps } from '../src/server/remediation/patch-workflow-gate6-prove.ts'
import {
  buildPersistedProveArtifact,
  proveArtifactStorageRow,
  type PersistedProveArtifact,
} from '../src/server/verify/coding-prove/prove-artifact.ts'
import { retestProveScript } from '../src/server/verify/coding-prove/retest-prove-script.ts'
import { RETEST_WIRE_BODY_RECORDED } from '../src/server/verify/replay/broker-prove-hop.ts'
import {
  provePersonasOfGrant,
  retestPersistedProveArtifact,
} from '../src/server/verify/replay/replay-prove-retest.ts'
import type { VerifyReplaySpecParams } from '../src/server/verify/replay/replay-verifier.ts'
import { withEnv } from './helpers/with-env.ts'
import { SealedRunBroker } from './helpers/sealed-run-broker.ts'
import { openPrimedStore } from './helpers/store-template.ts'
import { setupApprovedRun } from './v4-tier-helpers.ts'
import { SOURCE_REPO_DIR } from './helpers/source-repo.ts'
import { projectReposDir } from '../src/server/remediation/github-connector.ts'

/** Never valid UTF-8, with a NUL and a CRLF inside: any text round trip changes it. */
const OCTETS = Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x00, 0xff, 0xfe, 0xc3, 0x28, 0x0a])
const OCTETS_B64 = OCTETS.toString('base64')

/** Alice's document title rides a multipart upload; bob is refused it and a signed-out caller reads it. */
const UPLOAD_READ = `
const c = kovo.mint('victimCanary')
const created = await kovo.setup(() => kovo.user('alice').fetch('/docs', { method: 'POST', multipart: [{ name: 'title', value: c }] }))
const { id } = await created.json()
await kovo.user('anonymous').fetch('/docs', { method: 'POST', multipart: [{ name: 'title', value: 'draft' }] })
await kovo.user('bob').fetch('/docs/' + id)
await kovo.probe(() => kovo.user('anonymous').fetch('/docs/' + id))
`
/** The same proof, whose round also sends a binary multipart file part and a raw binary body. */
const BINARY_UPLOADS = `${UPLOAD_READ}
await kovo.user('alice').fetch('/scan', { method: 'POST', multipart: [
  { name: 'file', filename: 'scan.png', contentType: 'image/png', contentBase64: '${OCTETS_B64}' },
] })
await kovo.user('alice').fetch('/avatar', { method: 'POST', bodyBase64: '${OCTETS_B64}' })
`

interface ReceivedPart {
  readonly head: string
  readonly content: Buffer
}

/** The parts of one received RFC 2046 body, split on its declared boundary over the raw octets. */
function partsOf(contentType: string, body: Buffer): ReceivedPart[] {
  const boundary = /boundary=(\S+)$/.exec(contentType)?.[1]
  assert.ok(boundary, `no multipart boundary on the wire: ${contentType}`)
  const wire = body.toString('latin1')
  const chunks = `\r\n${wire}`.split(`\r\n--${boundary}`)
  assert.equal(chunks.at(-1), '--\r\n', 'the envelope is closed')
  return chunks.slice(1, -1).map(chunk => {
    const at = chunk.indexOf('\r\n\r\n')
    return { head: chunk.slice(2, at), content: Buffer.from(chunk.slice(at + 4), 'latin1') }
  })
}

/** `POST /docs` stores a multipart `title`, `GET /docs/<id>` serves it to its owner and, unless `patched`, signed out; other POSTs take any body. */
async function uploadTarget(t: test.TestContext) {
  const state = { patched: false }
  const received: { path: string; contentType: string; body: Buffer }[] = []
  const docs = new Map<string, { id: string; owner: string; title: string }>()
  const srv = createServer((req, res) => {
    const json = (status: number, value: unknown) =>
      void res.writeHead(status, { 'content-type': 'application/json' }).end(JSON.stringify(value))
    const path = req.url ?? '/'
    const caller = /^Bearer tok-(\w+)$/.exec(String(req.headers.authorization ?? ''))?.[1]
    if (!caller && req.method !== 'GET') {
      received.push({ path, contentType: '', body: Buffer.alloc(0) })
      return json(401, { error: 'unauthorized' })
    }
    if (caller && req.method === 'POST') {
      const chunks: Buffer[] = []
      req.on('data', (c: Buffer) => chunks.push(c))
      req.on('end', () => {
        const contentType = String(req.headers['content-type'] ?? '')
        const body = Buffer.concat(chunks)
        received.push({ path, contentType, body })
        if (path !== '/docs') return json(201, { ok: true })
        const title = partsOf(contentType, body).find(p => p.head.includes('name="title"'))
        const doc = { id: randomUUID(), owner: caller, title: String(title?.content ?? '') }
        docs.set(doc.id, doc)
        json(201, doc)
      })
      return
    }
    const doc = docs.get(path.slice('/docs/'.length))
    if (!doc) return json(404, { error: 'not_found' })
    const isHole = !state.patched && !caller
    if (!isHole && doc.owner !== caller) return json(403, { error: 'forbidden' })
    json(200, doc)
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
  return { origin: `http://127.0.0.1:${addr.port}`, state, received }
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
    tier: 3, // multipart uploads are admitted in Tier 3 only
    allowLocalLab: true,
    canRead: o => o === origin,
    audit: () => undefined,
    personas: new Map([
      ['alice', persona(origin, 'alice', 'org-a')],
      ['bob', persona(origin, 'bob', 'org-b')],
    ]),
  }
}

function artifactFor(origin: string, grant: Grant, script: string): PersistedProveArtifact {
  return buildPersistedProveArtifact({
    proof: {
      oracle: 'tenancy_canary',
      mode: 'read',
      script,
      hypothesis: 'an uploaded document is served across tenants',
    },
    targetOrigin: origin,
    personas: provePersonasOfGrant(grant),
    createdAt: Date.now(),
  })
}

interface Retest {
  readonly verdict: string
  readonly reasonCode: string
  /** `retest.prove_hop.wire_body_recorded` activations. */
  readonly wireBodies: number
}
type Run = (origin: string, grant: Grant, artifact: PersistedProveArtifact) => Promise<Retest>

/** Verify-Fix over the artifact persisted in a real primed `Store`. */
const replayRetest: Run = async (origin, grant, artifact) => {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-retest-upload-bytes-'))
  const storage = openPrimedStore(join(dir, 'data'))
  try {
    const { runId, projectId } = await setupApprovedRun(storage, {
      seeds: [origin],
      environment: 'local-lab',
    })
    const findingId = randomUUID()
    storage.findingsRepo.recordProveArtifact(runId, findingId, proveArtifactStorageRow(artifact))
    const params: VerifyReplaySpecParams = {
      spec: { kind: 'http_chain', origin, steps: [] },
      broker: new SealedRunBroker({ rejectUnauthorized: false }),
      grant,
      signal: AbortSignal.timeout(30_000),
      storage,
      runId,
      findingId,
      reposDir: projectReposDir(storage.directory, projectId),
    }
    const out = await retestPersistedProveArtifact(params)
    assert.ok(out, 'artifact loaded')
    return {
      verdict: out.verdict,
      reasonCode: String(out.replay.evidencePayload.reasonCode),
      wireBodies: storage.eventsAfter(runId, 0).filter(e => e.kind === RETEST_WIRE_BODY_RECORDED)
        .length,
    }
  } finally {
    storage.close()
    rmSync(dir, { recursive: true, force: true })
  }
}

function gate6Deps(grant: Grant, artifact: PersistedProveArtifact, counters: string[]) {
  return gate6ProveRetestDeps({
    runId: 'g6-upload-bytes',
    broker: new SealedRunBroker({ rejectUnauthorized: false }),
    grant,
    artifact,
    sanitizedRepoDir: SOURCE_REPO_DIR,
    onCounter: name => void counters.push(name),
  })
}

const gate6Retest: Run = async (_origin, grant, artifact) => {
  const counters: string[] = []
  const out = await retestProveScript(artifact, gate6Deps(grant, artifact, counters))
  return {
    verdict: out.verdict,
    reasonCode: out.reasonCode,
    wireBodies: counters.filter(c => c === RETEST_WIRE_BODY_RECORDED).length,
  }
}

const labEnv = (t: test.TestContext): void => {
  const env = withEnv({ KOVO_ALLOW_LOCAL_LAB: '1' })
  t.after(() => env[Symbol.dispose]())
}

describe('patch-verification replay sends multipart and binary request bodies byte-exact', () => {
  for (const [port, run] of [
    ['replay', replayRetest],
    ['gate6', gate6Retest],
  ] as const) {
    test(`${port}: a multipart upload proof reproduces, its ownership patch is fixed`, async t => {
      labEnv(t)
      const target = await uploadTarget(t)
      const grant = grantFor(target.origin)
      const artifact = artifactFor(target.origin, grant, UPLOAD_READ)

      const reproduced = await run(target.origin, grant, artifact)
      assert.equal(reproduced.verdict, 'reproduced', JSON.stringify(reproduced))
      assert.ok(reproduced.wireBodies > 0, 'the wire body recording activated')
      assert.equal(reproduced.wireBodies, target.received.length, 'once per upload hop')

      target.state.patched = true
      const fixed = await run(target.origin, grant, artifact)
      assert.equal(fixed.verdict, 'fixed', JSON.stringify(fixed))
      assert.match(fixed.reasonCode, /^kernel_refuted:/)
    })

    test(`${port}: binary file parts and raw binary bodies reach the target byte-exact`, async t => {
      labEnv(t)
      const target = await uploadTarget(t)
      const grant = grantFor(target.origin)
      const out = await run(target.origin, grant, artifactFor(target.origin, grant, BINARY_UPLOADS))
      // The kernel cannot read opaque octets, so this proof never credits; a vulnerable target is never `fixed`.
      assert.notEqual(out.verdict, 'fixed', JSON.stringify(out))
      assert.equal(out.wireBodies, target.received.length)

      const raw = target.received.filter(r => r.path === '/avatar')
      const uploads = target.received.filter(r => r.path === '/scan')
      assert.ok(raw.length > 0 && uploads.length > 0)
      for (const r of raw) {
        assert.equal(r.contentType, 'application/octet-stream')
        assert.deepEqual(r.body, OCTETS)
      }
      for (const u of uploads) {
        const [file] = partsOf(u.contentType, u.body)
        assert.match(file?.head ?? '', /filename="scan\.png"\r\nContent-Type: image\/png$/)
        assert.deepEqual(file?.content, OCTETS)
      }
    })
  }
})

describe('the retest fact records the upload the broker sent', () => {
  async function sendAndRecord(t: test.TestContext, body: Partial<RuntimeHttpRequest>) {
    labEnv(t)
    const target = await uploadTarget(t)
    const grant = grantFor(target.origin)
    const deps = gate6Deps(grant, artifactFor(target.origin, grant, UPLOAD_READ), [])
    const res = await deps.send(
      'alice',
      {
        method: 'POST',
        url: `${target.origin}/avatar`,
        hopCustody: 'isolated_prove',
        round: { kind: 'no_round', reason: 'test' },
        ...body,
      },
      AbortSignal.timeout(4_000),
    )
    if (deps.evidence.kind !== 'recorded') throw new Error('gate6 evidence is recorded')
    const fact = deps.evidence.factLog.getExchange(res.headers['x-kovo-exchange-id'] ?? '')
    assert.ok(fact, 'hop recorded')
    const [wire] = target.received
    assert.ok(wire, 'hop reached the target')
    return { fact, wire }
  }

  test('a text multipart envelope is recorded byte-identical under its wire boundary', async t => {
    const { fact, wire } = await sendAndRecord(t, {
      headers: { 'Content-Type': 'multipart/form-data; boundary=stale' },
      multipartParts: [{ name: 'title', value: 'caf\u00e9 a%20b' }],
    })
    assert.equal(fact.rawRequestBody, wire.body.toString('utf8'))
    const types = Object.entries(fact.requestHeaders ?? {}).filter(
      ([k]) => k.toLowerCase() === 'content-type',
    )
    assert.deepEqual(
      types.map(([, v]) => v),
      [wire.contentType],
      'only the boundary on the wire is recorded',
    )
  })

  test('binary parts stay a digest, and only the round canary they carry is attested', async t => {
    const carried = 'upload-slug-4f1c9a7be2d8'
    const absent = 'upload-slug-90ab3e6cd517'
    const bytes = Buffer.concat([OCTETS, Buffer.from(` ${carried} `), OCTETS])
    const { fact, wire } = await sendAndRecord(t, {
      multipartParts: [
        { name: 'file', filename: 'a.bin', contentBase64: bytes.toString('base64') },
      ],
      roundMints: [carried, absent],
    })
    assert.deepEqual(partsOf(wire.contentType, wire.body)[0]?.content, bytes)
    assert.ok(fact.rawRequestBody?.includes('filename="a.bin"'))
    assert.ok(!fact.rawRequestBody?.includes(carried), 'raw upload bytes never reach the fact')
    const attested = fact.binaryUploadCanariesCarried
    assert.equal(attested?.kind, 'scanned')
    assert.deepEqual(attested?.kind === 'scanned' ? attested.canaries : null, [carried])
  })

  test('a UTF-8 raw body is recorded as the observed text, a non-UTF-8 one as a digest', async t => {
    const text = await sendAndRecord(t, {
      bodyBase64: Buffer.from('{"id":9007199254740993}').toString('base64'),
    })
    assert.equal(text.wire.body.toString('utf8'), '{"id":9007199254740993}')
    assert.equal(text.fact.rawRequestBody, '{"id":9007199254740993}')
    const binary = await sendAndRecord(t, { bodyBase64: OCTETS_B64 })
    assert.deepEqual(binary.wire.body, OCTETS)
    assert.ok(binary.fact.rawRequestBody, 'the body is recorded, never dropped as absent')
    assert.ok(!binary.fact.rawRequestBody.includes(OCTETS.toString('latin1')))
  })

  test('conflicting body shapes are refused before any send', async t => {
    await assert.rejects(
      sendAndRecord(t, { body: 'a=1', multipartParts: [{ name: 'a', value: '1' }] }),
      /mutually exclusive/,
    )
  })
})
