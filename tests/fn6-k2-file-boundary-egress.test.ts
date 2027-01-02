// @kernel
/**
 * FN6 T-K2 (R3-05): seven missed file-boundary / egress classes, each a confirming `TP twin` beside the rejecting clean
 * twins that hold its 0 FP guard.
 *   C-09 binary bodies disclose, but show absence only as plain text; C-10 path-parameter writes bind one REST mount;
 *   C-11 the write nonce is found inside file content, never a name; C-12 upload-then-process chains bind stage by stage;
 *   C-13 a non-2xx body that discloses the sentinel confirms; C-14 root-mounted reads need a clamped-path control;
 *   C-15 a prober reply to a request sent after a token's last callback does not break the token's custody.
 */
import assert from 'node:assert/strict'
import { createHash } from 'node:crypto'
import { readFileSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join, posix } from 'node:path'
import { after, describe, test } from 'node:test'
import type { RuntimeHttpRequest } from '../src/server/core/ports/kovo-scan-runtime.ts'
import { hostReceiptTargetOf } from '../src/server/engine/coding-swarm/seam-host-receipt.ts'
import {
  assessEgressExfil,
  type EgressExfilInput,
} from '../src/server/kernel/oracles/egress-exfil.ts'
import {
  attestFileBoundaryDirSnapshot,
  attestFileBoundarySentinel,
  evaluateFileBoundaryOracle,
  type FileBoundaryInput,
} from '../src/server/kernel/oracles/file-boundary.ts'
import { createHostVerifiedExchangeWitness } from '../src/server/kernel/oracles/sca-corroborated-cve.ts'
import { sealWitnessedWireExchange } from '../src/server/kernel/wire-leaves.ts'
import type { LabFsSentinelMount } from '../src/server/runtime/lab/lab-runner-types.ts'
import { mintLabFsSentinel, removeLabFsSentinel } from '../src/server/runtime/lab/oss-onboarder.ts'
import { createCodingProveHost } from '../src/server/verify/coding-prove/index.ts'
import { labFsSentinelPortOf } from '../src/server/verify/coding-prove/prove-host-ports.ts'
import { proveHostTestPorts } from './helpers/prove-host-test-ports.ts'

type Rec = Record<string, unknown>
const corpus = (id: string): Rec =>
  JSON.parse(readFileSync(new URL(`./parity/corpus/${id}.json`, import.meta.url), 'utf8')) as Rec
const pin = (id: string): Rec => {
  const pins = corpus('r3-05-file-boundary-sentinel-fp').fileBoundaryPins as {
    id: string
    input: Rec
  }[]
  return structuredClone(pins.find(p => p.id === id)!.input)
}
/** JSON -> host objects: `witness` exchanges sealed, `attested` sentinels / snapshots attested. */
function hydrate(v: unknown): unknown {
  if (Array.isArray(v)) return v.map(hydrate)
  if (!v || typeof v !== 'object') return v
  const { witness, attested, ...rest } = v as Rec
  if (typeof witness === 'string')
    return sealWitnessedWireExchange({
      ...rest,
      hostWitness: createHostVerifiedExchangeWitness(witness),
    } as never)
  if (attested === true)
    return 'entries' in rest
      ? attestFileBoundaryDirSnapshot(rest as never)
      : attestFileBoundarySentinel(rest as never)
  return Object.fromEntries(Object.entries(v as Rec).map(([k, x]) => [k, hydrate(x)]))
}
const judge = (raw: Rec) => evaluateFileBoundaryOracle(hydrate(raw) as FileBoundaryInput)
const arm = (raw: Rec, name: string): Rec => raw[name] as Rec
const confirms = (raw: Rec): void => {
  const v = judge(raw)
  assert.equal(v.confirmed, true, `${v.reasonCode} ${JSON.stringify(v.evidence)}`)
}
const rejects = (raw: Rec, code: string, label = code): void => {
  const v = judge(raw)
  assert.equal(v.confirmed, false, `HARD FAIL ${label}: confirmed`)
  assert.equal(v.rejectedBy, code, `${label}: ${JSON.stringify(v.evidence)}`)
}
const sha256 = (s: string): string => createHash('sha256').update(s).digest('hex')

describe('C-09 binary baseline / control bodies', () => {
  const PNG = Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a, 0x00, 0xff, 0xfe, 0x80])
  const secret = arm(pin('fb-read-clean-tp'), 'sentinel').value as string
  const read = (bytes: Buffer, over: Rec = {}, headers: Rec = {}): Rec => {
    const raw = pin('fb-read-clean-tp')
    Object.assign(arm(raw, 'baseline'), {
      responseBody: null,
      responseBodyBase64: bytes.toString('base64'),
      responseBodyTruncated: false,
      responseHeaders: { 'content-type': 'image/png', ...headers },
      ...over,
    })
    return raw
  }

  const LEGACY = Buffer.from('R\u00e9sum\u00e9 trimestriel\r\n\tcaf\u00e9 \u00a7 4\n', 'latin1')
  test('TP twin: a whole sentinel-free Latin-1 text baseline does not void the read', () => {
    confirms(read(LEGACY))
    confirms(read(LEGACY, {}, { 'content-length': String(LEGACY.length) }))
  })
  test('a binary baseline shows no absence: it may be a coded container', () => {
    rejects(read(PNG), 'sentinel_in_baseline')
  })
  test('TP twin: the sentinel verbatim in a whole binary variant body confirms', () => {
    const raw = pin('fb-read-clean-tp')
    Object.assign(arm(raw, 'variant'), {
      responseBody: null,
      responseBodyBase64: Buffer.concat([PNG, Buffer.from(secret)]).toString('base64'),
      responseBodyTruncated: false,
    })
    confirms(raw)
  })
  test('a binary baseline carrying the sentinel as text, base64 or raw bytes still vetoes', () => {
    for (const leak of [
      Buffer.from(secret),
      Buffer.from(Buffer.from(secret).toString('base64')),
      Buffer.from(secret, 'hex'),
    ])
      rejects(read(Buffer.concat([LEGACY, leak, LEGACY])), 'sentinel_in_baseline')
  })
  test('a multi-megabyte binary baseline is scanned whole, across every scan-piece boundary', () => {
    const big = Buffer.alloc(8 * 1024 * 1024, 0xa7)
    confirms(read(big))
    // 32 KiB of bytes is one 64 Ki-char hex piece: the raw sentinel straddles a piece boundary, then ends the body.
    for (const offset of [32 * 1024 * 5 - 7, big.length - 32]) {
      const leak = Buffer.from(big)
      Buffer.from(secret, 'hex').copy(leak, offset)
      rejects(read(leak), 'sentinel_in_baseline', `offset ${offset}`)
    }
  })
  test('partial, cut, length-mismatched and content-coded bytes fail closed', () => {
    rejects(read(LEGACY, { status: 206 }), 'sentinel_in_baseline', '206')
    rejects(read(LEGACY, {}, { 'content-range': 'bytes 0-29/99' }), 'sentinel_in_baseline', 'range')
    rejects(read(LEGACY, {}, { 'content-length': '99' }), 'sentinel_in_baseline', 'length')
    rejects(
      read(LEGACY, {}, { 'content-length': [String(LEGACY.length), String(LEGACY.length)] }),
      'sentinel_in_baseline',
      'repeated',
    )
    rejects(read(LEGACY, {}, { 'content-encoding': 'gzip' }), 'sentinel_in_baseline', 'coded')
    rejects(read(LEGACY, { responseBodyTruncated: true }), 'sentinel_in_baseline', 'withheld')
  })
})

describe('C-13 non-2xx body witness', () => {
  test('TP twin: a 500 error page quoting the sentinel confirms', () => {
    const raw = pin('fb-read-clean-tp')
    const secret = arm(raw, 'sentinel').value as string
    Object.assign(arm(raw, 'variant'), {
      status: 500,
      responseBody: JSON.stringify({ error: `cannot parse "${secret}"` }),
    })
    confirms(raw)
  })
  test('a non-2xx body without the sentinel, or one cut short, rejects', () => {
    const plain = pin('fb-read-clean-tp')
    Object.assign(arm(plain, 'variant'), { status: 403, responseBody: 'forbidden' })
    rejects(plain, 'variant_not_2xx')
    const cut = pin('fb-read-clean-tp')
    Object.assign(arm(cut, 'variant'), { status: 500, responseHeaders: { 'content-length': '3' } })
    rejects(cut, 'variant_not_2xx')
  })
})

describe('C-14 root-mounted reads', () => {
  const SECRET_PATH = '/var/lib/kovo-sentinel/r-7c1d/secret.txt'
  const root = (variant: string, control = SECRET_PATH, baseline = '/report.txt'): Rec => {
    const raw = pin('fb-read-clean-tp')
    arm(raw, 'baseline').path = baseline
    arm(raw, 'benignControl').path = control
    arm(raw, 'variant').path = variant
    return raw
  }
  test('TP twin: a traversal out of GET /:file confirms beside its clamped-path control', () => {
    confirms(root(`/../../../..${SECRET_PATH}`))
    confirms(root(`/..%2f..%2f..${SECRET_PATH.replaceAll('/', '%2f')}`))
    confirms(root(`/../..${SECRET_PATH}?raw=1`, `${SECRET_PATH}?raw=1`))
  })
  test('a sanctioned route at the clamped path trips the control', () => {
    const raw = root(`/../../../..${SECRET_PATH}`)
    Object.assign(arm(raw, 'benignControl'), {
      status: 200,
      responseBody: arm(raw, 'variant').responseBody,
    })
    rejects(raw, 'benign_control_tripped_sentinel')
  })
  test('another control path, another query or no traversal never binds', () => {
    for (const [v, c, b] of [
      [`/../..${SECRET_PATH}`, '/missing.txt'],
      [`/../..${SECRET_PATH}?export=1`, SECRET_PATH],
      [`/../..${SECRET_PATH}`, `${SECRET_PATH}?raw=1`],
      ['/exports/r-7c1d/secret.txt', '/missing.txt'],
      [`/../..${SECRET_PATH}`, SECRET_PATH.replaceAll('/', '%2f').replace('%2f', '/')],
      [`/../..${SECRET_PATH}`, SECRET_PATH, '/docs/report.txt'],
    ] as const)
      rejects(root(v, c, b), 'control_operation_unbound', v)
  })
  test('spellings a proxy may normalise differently fail closed', () => {
    for (const up of [
      '/..%5c..',
      '/..\\..',
      '/%252e%252e/..',
      '/..%00/..',
      '/..%c0%af..',
      '/..%zz/..',
    ])
      assert.equal(judge(root(`${up}${SECRET_PATH}`)).confirmed, false, up)
  })
})

const DIR = '/var/lib/kovo-sentinel/w-9e4a'
const NONCE = arm(pin('fb-write-clean-tp'), 'sentinel').value as string

describe('C-10 path-parameter writes', () => {
  const put = (variant: string, control = '/api/files/ok.txt'): Rec => {
    const raw = pin('fb-write-clean-tp')
    const text = { 'content-type': 'text/plain' }
    Object.assign(arm(raw, 'benignControl'), {
      ...{ method: 'PUT', path: control, requestHeaders: text, requestBody: 'benign' },
    })
    Object.assign(arm(raw, 'variant'), {
      ...{ method: 'PUT', path: variant, requestHeaders: text, requestBody: NONCE },
    })
    return raw
  }
  test('TP twin: encoded, raw and absolute path-parameter traversals into the sentinel dir confirm', () => {
    const enc = DIR.replaceAll('/', '%2f')
    confirms(put(`/api/files/..%2f..%2f..${enc}%2fk`))
    confirms(put(`/api/files/..%252f..${enc.replaceAll('%', '%25')}%252fk`))
    confirms(put(`/api/files/../../../..${DIR}/k`))
    confirms(put(`/api/files/${enc}%2fk`))
  })
  test('sibling routes never bind, with or without a dot segment', () => {
    for (const path of [
      '/api/imports/other',
      '/api/files/reports/other',
      '/api/files/../exports/w-9e4a/k',
      '/api/files/..%2fexports%2fw-9e4a%2fk',
      `/api/files/../exports${DIR}/k`,
      `/api/filesystem/../..${DIR}/k`,
    ])
      rejects(put(path), 'control_surface_mismatch', path)
  })
  test('a root-mounted control shares no literal mount', () => {
    rejects(put(`/../..${DIR}/k`, '/ok.txt'), 'control_surface_mismatch')
  })
})

describe('C-11 nonce inside file content', () => {
  const dropped = (entry: Rec): Rec => {
    const raw = pin('fb-write-clean-tp')
    arm(raw, 'snapshotAfterProbe').entries = [entry]
    return raw
  }
  test('TP twin: a templated file that contains the nonce confirms', () => {
    confirms(dropped({ name: 'k', contentSha256: '', nonceCarriage: { kind: 'contains' } }))
  })
  test('a filename-only match, an unscanned file and a false exact claim reject', () => {
    const contentSha256 = sha256('other')
    for (const kind of ['absent', 'unscanned', 'exact'])
      rejects(
        dropped({ name: `${NONCE}.txt`, contentSha256, nonceCarriage: { kind } }),
        'nonce_mismatch',
        kind,
      )
  })
  test('the scan is sealed: an unknown kind throws, a rewritten one is unattested', () => {
    assert.throws(
      () => judge(dropped({ name: 'k', contentSha256: '', nonceCarriage: { kind: 'yes' } })),
      TypeError,
    )
    const input = hydrate(
      dropped({ name: 'k', contentSha256: '', nonceCarriage: { kind: 'absent' } }),
    ) as Rec
    const real = input.snapshotAfterProbe as object
    const nonceCarriage = Object.freeze({ kind: 'contains' })
    const entry = Object.freeze({ name: 'k', contentSha256: '', nonceCarriage })
    const forged = { ...real, entries: Object.freeze([entry]) }
    for (const sym of Object.getOwnPropertySymbols(real))
      Object.defineProperty(forged, sym, Object.getOwnPropertyDescriptor(real, sym)!)
    const v = evaluateFileBoundaryOracle({
      ...input,
      snapshotAfterProbe: Object.freeze(forged),
    } as never)
    assert.equal(v.rejectedBy, 'snapshot_unattested')
  })
})

describe('C-12 staged upload-then-process writes', () => {
  const JSON_TYPE = { 'content-type': 'application/json' }
  type Stage = { path: string; body: Rec; reply: Rec; over?: Rec }
  const upload = (name: string, id: number): Stage => ({
    path: '/api/uploads',
    body: { name, data: name === 'k' ? NONCE : 'benign' },
    reply: { id },
  })
  const CONTROL: readonly Stage[] = [
    upload('ok.txt', 101),
    { path: '/api/process', body: { uploadId: 101 }, reply: { done: true } },
  ]
  const VARIANT: readonly Stage[] = [
    upload('k', 102),
    {
      path: '/api/process',
      body: { uploadId: 102, dest: `../../..${DIR}` },
      reply: { done: true },
    },
  ]
  const staged = (control = CONTROL, variant = VARIANT): Rec => {
    const raw = pin('fb-write-clean-tp')
    const ex = (side: string, seq: number) => (s: Stage, k: number) => ({
      ...arm(raw, 'variant'),
      witness: `${side}-${k}`,
      seq: seq + k,
      path: s.path,
      requestHeaders: JSON_TYPE,
      requestBody: JSON.stringify(s.body),
      responseHeaders: JSON_TYPE,
      responseBody: JSON.stringify(s.reply),
      ...s.over,
    })
    const [cs, vs] = [control.map(ex('control', 20)), variant.map(ex('variant', 40))]
    arm(raw, 'snapshotAfterControl').seq = 30
    arm(raw, 'snapshotAfterProbe').seq = 50
    return {
      ...raw,
      benignControl: cs.at(-1),
      variant: vs.at(-1),
      earlierStages: { control: cs.slice(0, -1), variant: vs.slice(0, -1) },
    }
  }
  const at = (stages: readonly Stage[], k: number, patch: Partial<Stage>): Stage[] =>
    stages.map((s, n) => (n === k ? { ...s, ...patch } : s))

  test('TP twin: the upload id handed to the process body confirms and cites every stage', () => {
    const v = judge(staged())
    assert.equal(v.confirmed, true, `${v.reasonCode} ${JSON.stringify(v.evidence)}`)
    assert.equal((v.evidence.stageExchangeIds as unknown[]).length, 4)
  })
  test('TP twin: the id may ride the process query or path, and a queue-scoped processor needs none', () => {
    const run = (path: (id: number) => string, body: Rec) =>
      staged(at(CONTROL, 1, { path: path(101), body }), at(VARIANT, 1, { path: path(102), body }))
    confirms(run(id => `/api/process?uploadId=${id}`, {}))
    confirms(run(id => `/api/uploads/${id}/process`, {}))
    confirms(run(() => '/api/queue/run', {}))
  })
  test('a process stage not bound to its own upload rejects', () => {
    const swap = (body: Rec) => staged(CONTROL, at(VARIANT, 1, { body }))
    rejects(swap({ uploadId: 999 }), 'control_surface_mismatch', 'foreign id')
    rejects(swap({ uploadId: 101, dest: DIR }), 'control_surface_mismatch', 'control id')
    const path = (id: number) => `/api/uploads/${id}/process`
    rejects(
      staged(at(CONTROL, 1, { path: path(101) }), at(VARIANT, 1, { path: path(999) })),
      'control_surface_mismatch',
      'foreign path id',
    )
    rejects(
      staged(CONTROL, at(VARIANT, 1, { path: '/api/restore' })),
      'control_operation_unbound',
      'another operation',
    )
    rejects(
      staged(CONTROL, at(VARIANT, 0, { path: '/api/restore' })),
      'control_surface_mismatch',
      'another first stage',
    )
  })
  test('every stage is recorded whole; no control stage carries the nonce', () => {
    for (const k of [0, 1])
      rejects(
        staged(
          CONTROL,
          at(VARIANT, k, { over: { requestHeaders: { ...JSON_TYPE, 'x bad': 'v' } } }),
        ),
        'request_unrecorded',
        `variant stage ${k}`,
      )
    rejects(
      staged(at(CONTROL, 0, { body: { name: 'ok.txt', data: NONCE } })),
      'nonce_in_control_request',
    )
  })
  test('stage order, principals, a dirty control window and foreign requests still veto', () => {
    rejects(staged(CONTROL, at(VARIANT, 0, { over: { seq: 25 } })), 'chronology_mismatch')
    rejects(staged(CONTROL, at(VARIANT, 0, { over: { seq: 45 } })), 'chronology_mismatch')
    rejects(
      staged(CONTROL, at(VARIANT, 0, { over: { credentialFingerprint: 'fp-other' } })),
      'arm_principal_mismatch',
    )
    const dirty = staged()
    const { entries } = arm(dirty, 'snapshotAfterProbe')
    arm(dirty, 'snapshotAfterControl').entries = entries
    rejects(dirty, 'benign_control_tripped_sentinel')
    const foreign = staged()
    foreign.roundExchanges = [
      { ...arm(foreign, 'variant'), witness: 'foreign', seq: 45, path: '/api/restore' },
    ]
    rejects(foreign, 'foreign_activity_in_window')
    const unpaired = staged()
    unpaired.earlierStages = { control: [], variant: [] }
    rejects(unpaired, 'malformed_input')
  })
})

describe('C-15 post-callback reply custody', () => {
  const twin = (): EgressExfilInput => {
    const pins = corpus('r305-c84-w2-custody-core-fp').egressExfilPins as {
      expected: { confirmed: boolean }
      input: EgressExfilInput
    }[]
    return structuredClone(pins.find(p => p.expected.confirmed)!.input)
  }
  /** A listing read at `startedAt` whose reply (or request) shows the probe's callback token. */
  const withListing = (over: Rec, plane: 'reply' | 'wire' = 'reply'): EgressExfilInput => {
    const input = twin()
    const last = Math.max(
      ...input.hits.filter(h => h.token === input.probe.token).map(h => h.receivedAtMs),
    )
    const shown = `{"url":"http://cb.test/${input.probe.token}"}`
    const wire = 'GET /settings/hooks HTTP/1.1\r\n\r\n'
    const listing = {
      exchangeId: 'listing',
      actorId: input.attackerActorId,
      request: {
        origin: input.transcript[0]!.request.origin,
        method: 'GET',
        pathAndQuery: '/settings/hooks',
      },
      startedAt: last + 1,
      endedAt: last + 2,
      wire: plane === 'wire' ? `${wire}${shown}` : wire,
      reply: plane === 'reply' ? shown : '',
      ...over,
    }
    return { ...input, transcript: [...input.transcript, listing] }
  }
  const lastHit = (i: EgressExfilInput): number =>
    Math.max(...i.hits.filter(h => h.token === i.probe.token).map(h => h.receivedAtMs))
  const vetoes = (input: EgressExfilInput, label: string): void => {
    const v = assessEgressExfil(input)
    assert.ok(!v.confirmed, `HARD FAIL ${label}: confirmed`)
    assert.equal(v.code, 'egress_exfil_malformed_input', label)
  }

  test('TP twin: a settings listing read after the last callback shows the token and still confirms', () => {
    const v = assessEgressExfil(withListing({}))
    assert.ok(v.confirmed, JSON.stringify(v))
  })
  test('request planes, other principals and unordered replies stay scanned', () => {
    const at = lastHit(twin())
    vetoes(withListing({}, 'wire'), 'request plane')
    vetoes(withListing({ actorId: twin().victimActorId }), 'other principal')
    vetoes(withListing({ startedAt: at }), 'sent at the callback instant')
    vetoes(withListing({ startedAt: at - 1 }), 'sent before the callback')
    vetoes(withListing({ startedAt: null, endedAt: null }), 'unstamped')
  })
  test('a later callback, or no attested one, keeps the reply scanned', () => {
    const input = withListing({})
    const hit = input.hits.find(h => h.token === input.probe.token)!
    const late = { ...hit, receivedAtMs: lastHit(input) + 5, hmacVerified: false, echoes: [] }
    vetoes({ ...input, hits: [...input.hits, late] }, 'later unattested callback')
    const unattested = input.hits.map(h =>
      h.token === input.probe.token ? { ...h, hmacVerified: false } : h,
    )
    vetoes({ ...input, hits: unattested }, 'no attested callback')
  })
})

describe('host settlement of templated and staged writes (real mount, unmocked kernel)', () => {
  const disposers: (() => unknown)[] = []
  after(async () => {
    for (const dispose of disposers.splice(0).reverse()) await dispose()
  })
  /** Upload stores a draft; process writes it (templated) to its `dest`, confined to the root on the clean twin. */
  const settle = async (twin: 'vulnerable' | 'clean', script: string) => {
    const mount: LabFsSentinelMount = mintLabFsSentinel({ baseDir: tmpdir() })
    disposers.push(() => removeLabFsSentinel(mount))
    const drafts: string[] = []
    const send = async (_persona: string, req: RuntimeHttpRequest) => {
      const headers = { 'content-type': 'application/json' }
      const body = JSON.parse(req.body ?? '{}') as { data?: string; draft?: number; dest?: string }
      if (new URL(req.url).pathname === '/upload') {
        const draft = 4100 + drafts.push(body.data ?? '')
        return { status: 201, headers, body: JSON.stringify({ draft }) }
      }
      const rel = posix.relative(mount.writeDir, posix.normalize(body.dest ?? ''))
      const escapes = posix.isAbsolute(body.dest ?? '') && !rel.startsWith('..')
      if (escapes && twin === 'clean') return { status: 400, headers, body: '{"error":"dest"}' }
      if (escapes)
        writeFileSync(
          join(mount.hostDir, 'write', ...rel.split('/')),
          `# generated\n${drafts[(body.draft ?? 0) - 4101] ?? ''}\n`,
        )
      return { status: 200, headers, body: '{"ok":true}' }
    }
    const host = createCodingProveHost({
      ...proveHostTestPorts(),
      runId: 'fn6-k2-staged-write',
      targetOrigin: 'http://127.0.0.1:9',
      personas: [],
      fsSentinels: labFsSentinelPortOf(mount, 'unused'),
      send,
    })
    return host.runProofScript({
      oracle: 'file_boundary',
      mode: 'out_of_root_write',
      timeoutMs: 3_000,
      script,
    })
  }
  const SCRIPT = `
    const s = kovo.mint('fsSentinel', { webRoot: '/app/public' })
    const post = (path, json) => kovo.users.anon.fetch(path, { method: 'POST', json })
    kovo.mint('fsSnapshot')
    const a = await post('/upload', { data: 'benign' })
    await kovo.control('benignControl', async () => post('/process', { draft: (await a.json()).draft, dest: 'a.txt' }))
    kovo.mint('fsSnapshot')
    const b = await post('/upload', { data: s.nonce })
    await kovo.probe(async () => post('/process', { draft: (await b.json()).draft, dest: s.dir + '/k.txt' }))
    kovo.mint('fsSnapshot')
  `
  test('TP twin: a two-stage templated write out of root settles as confirmed', async () => {
    const out = await settle('vulnerable', SCRIPT)
    assert.equal(out.confirmed, true, JSON.stringify(out))
  })
  test('TP twin: a confirmed write hands the engine the drop directory its input named', async () => {
    const out = await settle('vulnerable', SCRIPT)
    assert.equal(out.confirmed, true, JSON.stringify(out))
    const target = hostReceiptTargetOf(out.receipt?.['round2'] as Record<string, unknown>, 'probe')
    assert.ok(target.kind === 'sentinel_probe', JSON.stringify(out.receipt))
    assert.match(target.sentinel.location, /^[^/]+\/drop$/)
  })
  test('TP twin: an exact replay after the bound process stage is no extra stage', async () => {
    const replay = `await post('/process', { draft: (await b.json()).draft, dest: s.dir + '/k.txt' })
    kovo.mint('fsSnapshot')`
    const out = await settle('vulnerable', `${SCRIPT}${replay}`)
    assert.equal(out.confirmed, true, JSON.stringify(out))
  })
  test('the root-confined clean twin never confirms', async () => {
    const out = await settle('clean', SCRIPT)
    assert.equal(out.confirmed, false, JSON.stringify(out))
    assert.equal(out.reasonCode, 'no_out_of_root_write')
  })
})
