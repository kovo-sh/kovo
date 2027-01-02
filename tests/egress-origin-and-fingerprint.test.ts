/**
 * EP-W1 M4c: live egress telemetry stamps (origin kind + immutable historical credential custody), the scrubbed-binary
 * fail-closed capture flag, and the kernel `ExchangeOriginKind` fence of `scripts/check-layer-boundaries.ts`.
 *
 * Real loopback: a production `RequestBroker` behind `createV9BrokerTransport` against one host-owned HTTP fixture, and
 * the real layer-boundary script spawned against a temp fixture repo. Defensive QA verification only.
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { createServer } from 'node:http'
import type { AddressInfo } from 'node:net'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { after, before, describe, test, type TestContext } from 'node:test'
import { fileURLToPath } from 'node:url'
import { gzipSync } from 'node:zlib'

import { kernelOriginKindReferences } from '../scripts/lib/kernel-origin-kind-fence.ts'
import type { BrokerExchangeResult } from '../src/server/boundary/transport/broker.ts'
import type { SeamCounter } from '../src/server/core/ports/run-graph.ts'
import type { ExchangeOriginKind } from '../src/server/evidence-provenance.ts'
import { createV9BrokerTransport } from '../src/server/engine/live-egress.ts'
import {
  LIVE_EGRESS_STAMP_EVENT,
  stampLiveEgressExchange,
  type LiveEgressStamp,
  type LiveEgressStampSink,
} from '../src/server/engine/live-egress-witness-fields.ts'
import type { HostExchangeFact } from '../src/server/host-fact-log.ts'
import { sealFactCustodyView } from '../src/server/kernel/evidence-view/custody-view.ts'
import { buildEvidenceFactGraph } from '../src/server/kernel/fact-graph/builder.ts'
import {
  factCredentialCustodyOf,
  factCredentialFingerprintOf,
} from '../src/server/verify/fact-credential-custody.ts'
import { watchedRun } from './helpers/watched-run.ts'
import { answering } from './helpers/result-arms.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

const REPO_ROOT = resolve(fileURLToPath(new URL('..', import.meta.url)))
const SECRET = 'canary-secret-7f3a9c'
const JSON_BODY = '{"items":[1,2,3]}'
// Non-UTF-8 bytes (0xff is never valid UTF-8) carrying an effective secret: the broker masks it in place.
const PLAIN_SECRET_BIN = Buffer.concat([
  Buffer.from([0xff, 0xfe, 0x00]),
  Buffer.from(SECRET),
  Buffer.from([0x80, 0x81]),
])
// The same bytes in a gzip, whose checksum an in-place mask would break: the broker must scrub and flag it.
const SECRET_BIN = gzipSync(PLAIN_SECRET_BIN)

const server = createServer((req, res) => {
  // The fixture wire must be byte-identical across sends: Node's auto `Date` header is wall-clock and flips when
  // sequential sends straddle a second boundary, which breaks the verdict-invariance comparison under load.
  res.sendDate = false
  if (req.url === '/blob' || req.url === '/plain-blob') {
    const body = req.url === '/blob' ? SECRET_BIN : PLAIN_SECRET_BIN
    res.writeHead(200, {
      'content-type': 'application/octet-stream',
      'content-length': body.length,
    })
    res.end(body)
    return
  }
  res.writeHead(200, { 'content-type': 'application/json' })
  res.end(JSON_BODY)
})
let origin = ''
const TEMP_ROOTS: string[] = []

before(async () => {
  await new Promise<void>(r => server.listen(0, '127.0.0.1', r))
  origin = `http://127.0.0.1:${(server.address() as AddressInfo).port}`
})
after(async () => {
  for (const d of TEMP_ROOTS) rmSync(d, { recursive: true, force: true })
  server.closeAllConnections()
  await new Promise<void>(r => server.close(() => r()))
})

/** What the broker reports of a binary body: one it had to cut, and one it could mask. */
const BINARY_REPORTS: Readonly<Record<string, readonly string[]>> = {
  '/blob': ['broker.response.binary_secret_scrub_checked'],
  '/plain-blob': ['broker.response.binary_secret_scrub_checked', 'broker.response.binary_masked'],
}

async function sendOnce(t: TestContext, path: string, originKind: ExchangeOriginKind | undefined) {
  // `SECRET` is the credential of an account of the run; the hop itself is anonymous.
  const { run, egress } = watchedRun(
    t,
    { origins: [origin], personas: [{ handle: 'holder', authKind: 'bearer', secret: SECRET }] },
    { reports: BINARY_REPORTS[path] ?? [] },
  )
  const res = await answering(createV9BrokerTransport(egress))({
    round: { kind: 'no_round', reason: 'test' },
    hopCustody: 'isolated_prove',
    origin,
    method: 'GET',
    path,
    headers: {},
    ...(originKind ? { originKind } : {}),
  })
  const fact = egress.factLog.getExchange(res.exchangeId)
  assert.ok(fact, 'the exchange reached the host fact log')
  const graph = buildEvidenceFactGraph({
    exchanges: [
      {
        exchangeId: fact.exchangeId,
        seq: 1,
        origin: fact.origin,
        method: fact.method,
        pathAndQuery: fact.pathAndQuery,
        status: fact.status,
        requestHeaders: fact.requestHeaders,
        responseHeaders: fact.responseHeaders,
        responseBody: fact.rawResponseBody,
      },
    ],
  })
  const view = sealFactCustodyView(graph.exchanges)
  assert.ok(view, 'the custody view sealed')
  const events = run.stored.events()
  const counts = run.graph.trace
  return { res, fact, events, counts, sealedText: view.responseText(graph.exchanges[0]!) }
}

/**
 * The fact fields a verdict reads (host-order / clock / id fields differ per send and carry no origin). Each send mints
 * its own `RequestBroker`, so the arm identity's `HmacDomainId` (a commitment to that broker's random run key) differs
 * per send by construction: it is checked for its 64-hex shape and normalized, while its principal and atoms stay in
 * the compared plane.
 */
function verdictPlane(fact: Readonly<HostExchangeFact>) {
  const {
    exchangeId: _i,
    seq: _s,
    startedAt: _a,
    endedAt: _e,
    durationMs: _d,
    timestampMs: _t,
    armIdentity,
    ...rest
  } = fact
  assert.ok(armIdentity, 'the broker minted the arm identity at egress')
  if (armIdentity.kind !== 'attested') return { ...rest, armIdentity }
  assert.match(armIdentity.domain, /^[0-9a-f]{64}$/, 'HmacDomainId is a 64-hex key commitment')
  return { ...rest, armIdentity: { ...armIdentity, domain: '<per-broker-domain>' } }
}

describe('live egress origin-kind stamp (telemetry only)', () => {
  test('stamps the hop origin beside the fact and counts it; the fact itself never carries it', async t => {
    const { fact, events, counts } = await sendOnce(t, '/items', 'prove_round')
    const stamps = events.filter(e => e.kind === LIVE_EGRESS_STAMP_EVENT)
    assert.equal(stamps.length, 1)
    assert.deepEqual(stamps[0]!.detail, {
      exchangeId: fact.exchangeId,
      factLogSeq: fact.seq,
      originKind: 'prove_round',
      credentialCustody: { kind: 'anonymous' },
    })
    assert.ok(counts.get('fact_log.origin_kind.stamped') > 0)
    assert.equal(counts.get('fact_log.origin_kind.unstamped'), 0)
    assert.equal(
      JSON.stringify(fact).includes('prove_round'),
      false,
      'origin kind never enters the fact',
    )
    assert.equal(fact.sessionRole, 'probe', 'the kernel-read arm stays the arm')
    assert.deepEqual(
      verdictPlane(fact).armIdentity,
      {
        kind: 'attested',
        domain: '<per-broker-domain>',
        principal: { kind: 'anonymous' },
        atoms: [],
        negotiation: [],
      },
      'a credential-free anonymous hop is attested anonymous with zero atoms',
    )
  })

  test('verdict invariance: the same wire under every origin tag yields identical fact and sealed planes', async t => {
    const kinds: readonly (ExchangeOriginKind | undefined)[] = [
      'explore',
      'prove_round',
      'watchdog',
      undefined,
    ]
    const sends = []
    for (const k of kinds) sends.push(await sendOnce(t, '/items', k))
    const [first, ...rest] = sends
    for (const s of rest) {
      assert.deepEqual(verdictPlane(s.fact), verdictPlane(first!.fact))
      assert.equal(s.sealedText, first!.sealedText)
    }
    assert.equal(first!.sealedText, JSON_BODY)
    const unstamped = sends.at(-1)!
    assert.equal(
      unstamped.counts.get('fact_log.origin_kind.unstamped'),
      1,
      'an untagged hop is counted, never guessed',
    )
  })
})

describe('historical credential custody snapshot', () => {
  const FP_A = 'a'.repeat(64)
  const FP_B = 'b'.repeat(64)
  const personaHop = (fp: string, vaultHeaderNames: string[]) =>
    ({
      personaHandle: 'alice',
      credentialFingerprint: fp,
      wireCredentialProvenance: { authenticated: true, vaultHeaderNames },
    }) as unknown as BrokerExchangeResult

  /** A frozen run fact: the stamp reads its `seq` and keys the per-fact custody record on its identity. */
  const factAt = (seq: number) => Object.freeze({ seq }) as unknown as HostExchangeFact

  function sink() {
    const stamps: LiveEgressStamp[] = []
    const counts: SeamCounter[] = []
    const s: LiveEgressStampSink = {
      runId: 'run-fp',
      trace: { count: c => counts.push(c) },
      storage: { event: (_r, _k, _m, detail) => stamps.push(detail as unknown as LiveEgressStamp) },
    }
    return { s, stamps, counts }
  }

  test('a persona re-login never mutates the fingerprint stamped on an earlier exchange', () => {
    const { s, stamps, counts } = sink()
    const names = ['authorization']
    const before = personaHop(FP_A, names)
    const firstFact = factAt(1)
    stampLiveEgressExchange(s, {
      exchangeId: 'x1',
      fact: firstFact,
      originKind: 'explore',
      usePersona: true,
      res: before,
    })
    // Re-login: the broker's live provenance rotates (new header set), and the next hop rides a new fingerprint.
    names.push('cookie')
    const after = personaHop(FP_B, ['cookie'])
    const second = factAt(2)
    stampLiveEgressExchange(s, {
      exchangeId: 'x2',
      fact: second,
      originKind: 'explore',
      usePersona: true,
      res: after,
    })
    assert.deepEqual(stamps[0]!.credentialCustody, {
      kind: 'attested',
      fingerprint: FP_A,
      vaultHeaderNames: ['authorization'],
    })
    assert.deepEqual(stamps[1]!.credentialCustody, {
      kind: 'attested',
      fingerprint: FP_B,
      vaultHeaderNames: ['cookie'],
    })
    const first = stamps[0]!.credentialCustody
    assert.ok(Object.isFrozen(first))
    assert.ok(first.kind === 'attested' && Object.isFrozen(first.vaultHeaderNames))
    assert.throws(() => {
      ;(first as { fingerprint: string }).fingerprint = FP_B
    }, TypeError)
    assert.equal(counts.filter(c => c === 'fact_log.historical_credential_fp.stamped').length, 2)
    // EP-PROBE-ISO P0-2: the snapshot is recorded on each fact (write-once), the identity `priorRunGrants` read.
    assert.deepEqual(factCredentialCustodyOf(firstFact), { kind: 'recorded', snapshot: first })
    assert.equal(factCredentialFingerprintOf(factCredentialCustodyOf(second)), FP_B)
    stampLiveEgressExchange(s, {
      exchangeId: 'x1',
      fact: firstFact,
      originKind: 'explore',
      usePersona: true,
      res: after,
    })
    assert.equal(factCredentialFingerprintOf(factCredentialCustodyOf(firstFact)), FP_A)
  })

  test('a non-persona or unauthenticated hop stamps anonymous (no fingerprint is ever synthesized)', () => {
    const { s, stamps, counts } = sink()
    stampLiveEgressExchange(s, {
      exchangeId: 'x1',
      fact: factAt(1),
      originKind: 'explore',
      usePersona: false,
      res: personaHop(FP_A, ['authorization']),
    })
    const unauth = {
      ...personaHop(FP_A, []),
      wireCredentialProvenance: { authenticated: false, vaultHeaderNames: [] },
    }
    stampLiveEgressExchange(s, {
      exchangeId: 'x2',
      fact: factAt(2),
      originKind: 'explore',
      usePersona: true,
      res: unauth as unknown as BrokerExchangeResult,
    })
    assert.deepEqual(
      stamps.map(x => x.credentialCustody),
      [{ kind: 'anonymous' }, { kind: 'anonymous' }],
    )
    assert.equal(counts.includes('fact_log.historical_credential_fp.stamped'), false)
  })
})

describe('non-UTF-8 binary custody fails closed when scrubbed', () => {
  test('a secret-bearing binary body is flagged cut on every custody plane and never seals as complete', async t => {
    const { res, fact, sealedText } = await sendOnce(t, '/blob', 'explore')
    assert.equal(res.bodyTruncated, true, 'the lossy scrubbed capture is flagged, never silent')
    assert.equal(res.binaryCustody, undefined, 'no base64 of secret-bearing bytes')
    assert.equal(fact.responseHeaders['x-kovo-truncated'], '1')
    assert.equal(
      sealedText,
      null,
      'the sealed view reads a cut capture, never the complete wire body',
    )
  })

  test('an uncompressed binary body is masked in place: whole on every custody plane, the secret on none', async t => {
    const { res, fact, sealedText } = await sendOnce(t, '/plain-blob', 'explore')
    const stars = '*'.repeat(SECRET.length)
    const masked = Buffer.from(PLAIN_SECRET_BIN)
    masked.write(stars, masked.indexOf(SECRET), 'latin1')
    assert.equal(res.bodyTruncated, false)
    assert.equal(res.binaryCustody?.bodyBase64, masked.toString('base64'))
    assert.equal(fact.responseHeaders['x-kovo-truncated'], undefined)
    assert.equal(sealedText, `??\0${stars}??`)
    assert.equal(JSON.stringify([res, fact]).includes(SECRET), false)
  })

  test('clean twin: a UTF-8 body carries no truncation flag and seals as complete', async t => {
    const { res, fact, sealedText } = await sendOnce(t, '/items', 'explore')
    assert.equal(res.bodyTruncated, false)
    assert.equal(fact.responseHeaders['x-kovo-truncated'], undefined)
    assert.equal(sealedText, JSON_BODY)
  })
})

describe('kernel ExchangeOriginKind fence', () => {
  function put(root: string, rel: string, content: string): void {
    mkdirSync(dirname(join(root, rel)), { recursive: true })
    writeFileSync(join(root, rel), content)
  }

  test('AST scan flags aliased, type-query and re-export references; comments and strings never trip it', () => {
    const texts: Record<string, string> = {
      'src/server/kernel/a.ts':
        "import type { ExchangeOriginKind as K } from '../evidence-provenance.ts'\nexport type X = K\n",
      'src/server/kernel/b.ts':
        "export type Y = import('../evidence-provenance.ts').ExchangeOriginKind\n",
      'src/server/kernel/c.ts':
        "export type { ExchangeOriginKind } from '../evidence-provenance.ts'\n",
      'src/server/kernel/d.ts':
        "// ExchangeOriginKind is telemetry only\nexport const s = 'ExchangeOriginKind'\n",
      'src/server/engine/e.ts':
        "import type { ExchangeOriginKind } from '../evidence-provenance.ts'\n",
    }
    const refs = kernelOriginKindReferences(Object.keys(texts), f => texts[f]!)
    assert.deepEqual(
      refs.map(r => [r.file, r.line]),
      [
        ['src/server/kernel/a.ts', 1],
        ['src/server/kernel/b.ts', 1],
        ['src/server/kernel/c.ts', 1],
      ],
    )
  })

  function fixtureRepo(kernelSource: string): string {
    const root = mkdtempSync(join(tmpdir(), 'kovo-origin-fence-'))
    TEMP_ROOTS.push(root)
    const seams = (
      JSON.parse(readFileSync(join(REPO_ROOT, 'scripts/layer-map.json'), 'utf8')) as {
        seams: unknown
      }
    ).seams
    put(
      root,
      'scripts/layer-map.json',
      JSON.stringify({
        version: 1,
        layers: {
          shared: { rank: 0, globs: ['src/shared/**'], forbidNodeBuiltins: true },
          kernel: { rank: 1, globs: ['src/server/kernel/**', 'src/server/evidence-provenance.ts'] },
          worker: { globs: ['worker/**'], isolated: true },
        },
        allow: {
          shared: { value: ['shared'], typeOnly: [] },
          kernel: { value: ['shared', 'kernel'], typeOnly: [] },
          worker: { value: ['worker'], typeOnly: [] },
        },
        workerProtocol: {
          file: 'worker/protocol.ts',
          typeOnlyImporters: ['src/server/runtime/sandbox/**'],
        },
        legacyAssign: {},
        entrypoints: ['worker/**'],
        seams,
        fileCaps: { default: 2000, data: [] },
        maxFlatServerFiles: 1,
      }),
    )
    put(
      root,
      'scripts/layer-baseline.json',
      JSON.stringify({ version: 1, forbiddenEdges: [], layerCycles: [] }),
    )
    put(
      root,
      'src/server/evidence-provenance.ts',
      "export type ExchangeOriginKind = 'explore' | 'prove_round'\n",
    )
    put(root, 'src/server/kernel/oracle.ts', kernelSource)
    put(root, 'worker/protocol.ts', 'export interface Msg { id: string }\n')
    return root
  }

  const runCheck = (root: string) =>
    spawnSync(
      process.execPath,
      [join(REPO_ROOT, 'scripts/check-layer-boundaries.ts'), '--json', '--root', root],
      {
        encoding: 'utf8',
        timeout: 30_000,
      },
    )

  test('the real script fails a kernel file importing ExchangeOriginKind', () => {
    const r = runCheck(
      fixtureRepo(
        "import type { ExchangeOriginKind } from '../evidence-provenance.ts'\nexport const pick = (k: ExchangeOriginKind): string => k\n",
      ),
    )
    assert.equal(r.status, 1, r.stderr)
    const report = JSON.parse(r.stdout) as { violations: { kind: string; file?: string }[] }
    assert.deepEqual(
      report.violations.map(v => [v.kind, v.file]),
      [
        ['kernel-origin-kind-reference', 'src/server/kernel/oracle.ts'],
        ['kernel-origin-kind-reference', 'src/server/kernel/oracle.ts'],
      ],
    )
  })

  test('clean twin: the real script passes a kernel file that never names it', () => {
    const r = runCheck(fixtureRepo('export const pick = (k: string): string => k\n'))
    assert.equal(r.status, 0, `${r.stdout}\n${r.stderr}`)
  })
})
