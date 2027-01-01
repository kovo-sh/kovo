// @kernel
/**
 * CC0405-C1 `file_boundary` reads behind Post-Redirect-Get triggers, job-list id binding, the closed sentinel scan, and
 * PDF object streams. Every confirming case sits beside the clean twins that differ from it in one wire fact:
 *   1. a `302` / `303` trigger confirms only through a 2xx readback: never `301` / `307` / `308`, a login sink, another
 *      origin, a repeated `Location`, a read trigger, or a readback that did not settle 2xx;
 *   2. a job named only by a list binds when one new id appears between two reads of it in a quiet window;
 *   3. a control credits only an `absent` scan: a body the scan cannot read through never does;
 *   4. `/Type /ObjStm` PDFs yield the glyph text their fonts map; malformed or ambiguous ones yield none;
 *   5. the real prove host settles the same Post-Redirect-Get round (vulnerable app and clean twin).
 */
import assert from 'node:assert/strict'
import { randomBytes, randomUUID } from 'node:crypto'
import { chmodSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join, posix } from 'node:path'
import { describe, test, type TestContext } from 'node:test'
import { deflateSync, gzipSync } from 'node:zlib'
import {
  attestFileBoundarySentinel,
  evaluateFileBoundaryOracle,
  type FileBoundaryInput,
} from '../src/server/kernel/oracles/file-boundary.ts'
import {
  UNOBSERVABLE,
  scanDecodedSentinel,
  sentinelForms,
  type BodyScan,
} from '../src/server/kernel/support/decoded-sentinel-scan.ts'
import { createHostVerifiedExchangeWitness } from '../src/server/kernel/support/host-exchange-witness.ts'
import { responseLeaves } from '../src/server/kernel/support/response-leaves.ts'
import {
  sealWitnessedWireExchange,
  type WitnessedWireExchange,
} from '../src/server/kernel/wire-leaves.ts'
import { runFsSentinelBinding } from '../src/server/orchestration/run-session.ts'
import { listenDisposable } from './helpers/disposable.ts'
import { createSeamScanRuntime } from './helpers/seam-scan-runtime.ts'

const SECRET = 'bc3dca952134eea0ac5b028988524902f53754d6b8e981369221f98062a31c05'
const ORIGIN = 'http://app-a.test'
const CONTROL_JOB = 'a83e5b17-4c62-4f0d-8e79-12d6c4b7f058'
const VARIANT_JOB = 'd25c9f60-7e14-4b8a-a3d6-90f1e7528c4b'
const OTHER_JOB = '6f1d2c84-0b7e-4a35-9c12-5e8f7a90b3d1'

type Wire = Omit<WitnessedWireExchange, 'hostWitness' | 'seq'>
type Arm = 'baseline' | 'benignControl' | 'controlRead' | 'pre' | 'variant' | 'post' | 'variantRead'
const ORDER: readonly Arm[] = [
  'baseline',
  'benignControl',
  'controlRead',
  'pre',
  'variant',
  'post',
  'variantRead',
]
const wire = (w: Partial<Wire>): Wire => ({
  origin: ORIGIN,
  method: 'GET',
  path: '/exports',
  status: 200,
  principal: 'member',
  credentialFingerprint: 'fp-member',
  requestHeaders: { cookie: 'sid=member' },
  requestBody: null,
  responseHeaders: { 'content-type': 'application/json' },
  responseBody: '{}',
  ...w,
})
const trigger = (file: string, location: string, over: Partial<Wire> = {}): Wire =>
  wire({
    method: 'POST',
    status: 303,
    requestHeaders: { cookie: 'sid=member', 'content-type': 'application/json' },
    requestBody: JSON.stringify({ file }),
    responseHeaders: { location },
    responseBody: '',
    ...over,
  })
const jobRead = (id: string, content: string, over: Partial<Wire> = {}): Wire =>
  wire({
    path: `/exports/${id}/file`,
    responseBody: JSON.stringify({ state: 'done', content }),
    ...over,
  })
const jobList = (ids: readonly string[], over: Partial<Wire> = {}): Wire =>
  wire({ responseBody: JSON.stringify({ jobs: ids.map(id => ({ id, state: 'done' })) }), ...over })

/** The bounce names each job itself (`Location: /exports/<id>/file`), or sends every trigger to the one list page. */
type Naming = 'location' | 'list'
const arms = (naming: Naming): Record<Arm, Wire> => {
  const to = (id: string): string => (naming === 'location' ? `/exports/${id}/file` : '/exports')
  return {
    baseline: trigger('index.txt', to(OTHER_JOB)),
    benignControl: trigger('notes.txt', to(CONTROL_JOB)),
    controlRead: jobRead(CONTROL_JOB, 'notes'),
    pre: jobList([OTHER_JOB, CONTROL_JOB]),
    variant: trigger('../../../var/lib/sentinel/secret', to(VARIANT_JOB)),
    post: jobList([VARIANT_JOB, OTHER_JOB, CONTROL_JOB]),
    variantRead: jobRead(VARIANT_JOB, SECRET),
  }
}
type Other = { readonly after: Arm; readonly wire: Wire }
/** One round through the kernel; `others` are extra exchanges, each sent right after the arm it names. */
function judge(
  naming: Naming,
  over: Partial<Record<Arm, Wire>> = {},
  others: readonly Other[] = [],
) {
  const seal = (w: Wire, seq: number, id: string): WitnessedWireExchange =>
    sealWitnessedWireExchange({
      ...w,
      seq,
      hostWitness: createHostVerifiedExchangeWitness(`cc0405-${id}`),
    } as never)
  const round = { ...arms(naming), ...over }
  const s = Object.fromEntries(
    ORDER.map((arm, k) => [arm, seal(round[arm], 10 * (k + 1), arm)]),
  ) as Record<Arm, WitnessedWireExchange>
  const input: FileBoundaryInput = {
    mode: 'out_of_root_read',
    sentinel: attestFileBoundarySentinel({
      kind: 'read_secret',
      value: SECRET,
      runId: 'run-cc0405',
      origin: ORIGIN,
      path: '/var/lib/sentinel/secret',
      webRoot: '/srv/app-a/public',
      mintedSeq: 1,
    }),
    baseline: s.baseline,
    benignControl: s.benignControl,
    variant: s.variant,
    asyncReadback: {
      controlSeries: [s.controlRead],
      variantSeries: [s.variantRead],
      ...(naming === 'list' && {
        jobListDiff: {
          preVariantList: s.pre,
          postVariantList: s.post,
          otherExchanges: others.map((o, k) =>
            seal(o.wire, 10 * (ORDER.indexOf(o.after) + 1) + 1 + k, `other-${k}`),
          ),
        },
      }),
    },
  }
  return evaluateFileBoundaryOracle(input)
}
const confirms = (v: ReturnType<typeof judge>): void =>
  assert.equal(v.confirmed, true, `${v.reasonCode} ${JSON.stringify(v.evidence)}`)
const rejects = (v: ReturnType<typeof judge>, code: string, detail?: string): void => {
  assert.equal(v.confirmed, false)
  assert.equal(v.rejectedBy, code, JSON.stringify(v.evidence))
  if (detail !== undefined) assert.equal(v.evidence.detail, detail)
}

describe('@kernel Post-Redirect-Get triggers', () => {
  const at = `/exports/${VARIANT_JOB}/file`
  const variant = (over: Partial<Wire>, location = at): Partial<Record<Arm, Wire>> => ({
    variant: trigger('../../../var/lib/sentinel/secret', location, over),
  })
  for (const status of [302, 303])
    test(`TP: a same-origin ${status} trigger confirms through its 2xx readback`, () => {
      confirms(judge('location', variant({ status })))
      confirms(judge('location', variant({ status }, `${ORIGIN}${at}`)))
    })
  for (const status of [301, 307, 308])
    test(`FP: a ${status} trigger never confirms`, () => {
      rejects(judge('location', variant({ status })), 'variant_not_2xx')
      const baseline = trigger('index.txt', `/exports/${OTHER_JOB}/file`, { status })
      rejects(judge('location', { baseline }), 'baseline_not_2xx')
    })
  test('FP: a login or identity-provider bounce never confirms', () => {
    for (const sink of [
      '/login',
      '/login?next=%2Fexports',
      '/oauth/authorize?response_type=code&client_id=a&redirect_uri=%2Fcb',
    ])
      for (const status of [302, 303]) {
        rejects(judge('location', variant({ status }, sink)), 'variant_not_2xx')
        const baseline = trigger('index.txt', sink, { status })
        rejects(judge('location', { baseline }), 'baseline_not_2xx')
      }
  })
  test('FP: another origin, no Location, two Locations, or a read trigger is no Post-Redirect-Get', () => {
    for (const over of [
      variant({}, `http://other.test${at}`),
      variant({ responseHeaders: {} }),
      variant({
        responseHeaders: [
          ['location', at],
          ['location', '/exports'],
        ] as never,
      }),
    ])
      rejects(judge('location', over), 'variant_not_2xx')
    const get = (file: string, id: string): Wire =>
      wire({
        path: `/export?file=${file}`,
        status: 302,
        responseHeaders: { location: `/exports/${id}/file` },
      })
    rejects(
      judge('location', {
        baseline: wire({ path: '/export?file=index.txt' }),
        benignControl: get('notes.txt', CONTROL_JOB),
        variant: get('..%2Fsecret', VARIANT_JOB),
      }),
      'variant_not_2xx',
    )
  })
  test('FP: a readback that did not settle 2xx never confirms behind a redirect, even when it quotes the file', () => {
    for (const status of [302, 404, 500])
      rejects(
        judge('location', { variantRead: jobRead(VARIANT_JOB, SECRET, { status }) }),
        'variant_not_2xx',
      )
  })
  test('FP: the readback of a job that refused the path shows no secret', () => {
    rejects(
      judge('location', { variantRead: jobRead(VARIANT_JOB, 'refused') }),
      'sentinel_absent_from_variant',
    )
  })
})

describe('@kernel job-list id binding', () => {
  const unbound = 'control_surface_mismatch'
  const read = (path: string): Wire => wire({ path })
  const write = (path: string): Wire => trigger('x', '/exports', { path })
  test('TP: one new id between two quiet list reads names the variant job', () => {
    confirms(judge('list'))
    // Noisy twins: unrelated traffic outside the window, a re-read of the list inside it, a 202 trigger.
    confirms(
      judge('list', {}, [
        { after: 'controlRead', wire: read('/profile') },
        { after: 'variant', wire: jobList([OTHER_JOB, CONTROL_JOB]) },
        { after: 'variantRead', wire: write('/notes') },
      ]),
    )
    const accepted = { status: 202, responseHeaders: {}, responseBody: '' }
    confirms(judge('list', { variant: trigger('../secret', '/exports', accepted) }))
  })
  test('FP: two new ids, or none, name no job', () => {
    const extra = 'c0a8f6d2-1b3e-4f57-8a9d-7e6c5b4a3f21'
    const ids = [OTHER_JOB, CONTROL_JOB]
    for (const post of [
      jobList([VARIANT_JOB, extra, ...ids]),
      jobList(ids),
      // An older job left the page while the new one came in: the list is paged or changed by somebody else.
      jobList([VARIANT_JOB, CONTROL_JOB]),
    ])
      rejects(judge('list', { post }), unbound, 'job_list_not_one_new_id')
  })
  test('FP: an id any earlier response showed is not new', () => {
    const body = JSON.stringify({ state: 'done', content: 'notes', next: VARIANT_JOB })
    rejects(
      judge('list', { controlRead: jobRead(CONTROL_JOB, '', { responseBody: body }) }),
      unbound,
      'job_list_not_one_new_id',
    )
    const pre = jobList([VARIANT_JOB, OTHER_JOB, CONTROL_JOB])
    rejects(judge('list', { pre }), unbound, 'job_list_not_one_new_id')
  })
  test('FP: another exchange inside the window, or another write since the baseline, breaks the quiet window', () => {
    for (const other of [
      { after: 'variant', wire: write('/exports/retry') },
      { after: 'variant', wire: read('/profile') },
      { after: 'pre', wire: read('/profile') },
      { after: 'controlRead', wire: write('/imports') },
    ] as const)
      rejects(judge('list', {}, [other]), unbound, 'job_list_window_not_quiet')
  })
  test('FP: a list of another user, another surface, a failed read or an unreadable list binds nothing', () => {
    const ids = [VARIANT_JOB, OTHER_JOB, CONTROL_JOB]
    for (const post of [
      jobList(ids, { principal: 'admin', credentialFingerprint: 'fp-admin' }),
      jobList(ids, { path: '/exports?all=1' }),
      jobList(ids, { status: 500 }),
      jobList(ids, { method: 'POST', requestBody: '{}' }),
    ])
      rejects(judge('list', { post }), unbound, 'job_list_unusable')
    const post = jobList(ids, { responseBody: `{"jobs":[{"id":"${VARIANT_JOB}"` })
    rejects(judge('list', { post }), unbound, 'job_list_not_one_new_id')
  })
  test('FP: a list that already shows the secret is no clean control', () => {
    const responseBody = JSON.stringify({
      jobs: [OTHER_JOB, CONTROL_JOB].map(id => ({ id, state: 'done' })),
      last: SECRET,
    })
    const post = JSON.stringify({
      jobs: [VARIANT_JOB, OTHER_JOB, CONTROL_JOB].map(id => ({ id, state: 'done' })),
      last: SECRET,
    })
    rejects(
      judge('list', {
        pre: jobList([], { responseBody }),
        post: jobList([], { responseBody: post }),
      }),
      'sentinel_in_baseline',
    )
  })
})

describe('@kernel DecodedSentinelScan', () => {
  const scan = (body: BodyScan) => scanDecodedSentinel(body, {}, sentinelForms(SECRET))
  const text = (t: string) => scan({ kind: 'whole_text', text: t })
  const bytes = (b: Buffer) => scan({ kind: 'whole_bytes', bytes: b })
  const nested = (depth: number): string =>
    Array.from({ length: depth }).reduce<string>(s => s.replaceAll('%', '%25'), '%2e')
  test('only a whole, settled reading is absent', () => {
    const absent = { kind: 'absent', basis: 'exhaustive_decoded' }
    assert.deepEqual(text('notes 100% done'), absent)
    assert.deepEqual(text(nested(2)), absent)
    assert.deepEqual(bytes(Buffer.from('café', 'latin1')), absent)
    assert.deepEqual(text(`x ${encodeURIComponent(SECRET)}`), { kind: 'present' })
    assert.deepEqual(bytes(Buffer.concat([Buffer.from([0, 255]), Buffer.from(SECRET)])), {
      kind: 'present',
    })
  })
  test('every gap is opaque and names itself', () => {
    assert.deepEqual(scan(UNOBSERVABLE), { kind: 'opaque', why: 'body_unobservable' })
    assert.deepEqual(bytes(gzipSync(SECRET)), { kind: 'opaque', why: 'bytes_not_text' })
    assert.deepEqual(text('\u001f�\b'), { kind: 'opaque', why: 'text_decoded_lossily' })
    assert.deepEqual(text(nested(3)), { kind: 'opaque', why: 'escapes_past_depth' })
  })
  test('FP: a control the scan cannot read through never credits; its readable twin confirms', () => {
    confirms(
      judge('location', { benignControl: trigger('notes.txt', `/exports/${CONTROL_JOB}/file`) }),
    )
    const control = (over: Partial<Wire>): Partial<Record<Arm, Wire>> => ({
      benignControl: trigger('notes.txt', `/exports/${CONTROL_JOB}/file`, over),
    })
    for (const [over, why] of [
      [{ responseBody: '\u001f�\b' }, 'text_decoded_lossily'],
      [{ responseBody: nested(3) }, 'escapes_past_depth'],
      [
        {
          responseBody: null,
          responseBodyBase64: gzipSync(SECRET).toString('base64'),
          responseBodyTruncated: false,
        },
        'bytes_not_text',
      ],
      [
        {
          responseBody: null,
          responseBodyBase64: Buffer.from('notes').toString('base64'),
          responseBodyTruncated: true,
        },
        'body_unobservable',
      ],
    ] as const) {
      const v = judge('location', control(over))
      rejects(v, 'benign_control_tripped_sentinel')
      assert.equal(v.evidence.opaque, why)
    }
    rejects(
      judge('location', { controlRead: jobRead(CONTROL_JOB, '', { responseBody: nested(3) }) }),
      'sentinel_in_baseline',
    )
  })
})

describe('@kernel PDF object streams', () => {
  const CANARY = 'kovotc7f3a9c21'
  const glyph = (ch: string): string => (ch.charCodeAt(0) + 0x100).toString(16).padStart(4, '0')
  const glyphs = [...CANARY].map(glyph).join('')
  const CMAP =
    '1 begincodespacerange <0000> <ffff> endcodespacerange 1 beginbfrange <0120> <017e> <0020> endbfrange'
  /** `/N` pairs, then the values: pages, page and font live in the object stream, as PDF 1.5 writers emit them. */
  const packed = (objects: readonly (readonly [number, string])[]) => {
    let at = 0
    const header = objects.map(([n, v]) => {
      const pair = `${n} ${at}`
      at += v.length + 1
      return pair
    })
    const head = `${header.join(' ')} `
    return {
      n: objects.length,
      first: head.length,
      data: head + objects.map(([, v]) => v).join(' '),
    }
  }
  const OBJECTS = [
    [2, '<< /Type /Pages /Kids [3 0 R] /Count 1 >>'],
    [3, '<< /Type /Page /Resources << /Font << /F1 5 0 R >> >> /Contents 4 0 R >>'],
    [5, '<< /Type /Font /Subtype /Type0 /ToUnicode 6 0 R >>'],
  ] as const
  type Packed = ReturnType<typeof packed>
  const pdf = (p: Packed, o: { dict?: string; extra?: string; flate?: boolean } = {}): Buffer => {
    const stream = (n: number, dict: string, text: string, flate: boolean): Buffer => {
      const data = flate ? deflateSync(Buffer.from(text)) : Buffer.from(text)
      const filter = flate ? '/Filter /FlateDecode' : ''
      return Buffer.concat([
        Buffer.from(`${n} 0 obj\n<< ${dict} ${filter} /Length ${data.length} >>\nstream\n`),
        data,
        Buffer.from('\nendstream\nendobj\n'),
      ])
    }
    return Buffer.concat([
      Buffer.from('%PDF-1.5\n1 0 obj\n<< /Type /Catalog /Pages 2 0 R >>\nendobj\n'),
      stream(4, '', `BT /F1 12 Tf <${glyphs}> Tj ET`, true),
      stream(6, '', CMAP, true),
      stream(7, o.dict ?? `/Type /ObjStm /N ${p.n} /First ${p.first}`, p.data, o.flate ?? true),
      Buffer.from(`${o.extra ?? ''}startxref\n9\n%%EOF\n`),
    ])
  }
  const shown = (bytes: Buffer): string[] => {
    const l = responseLeaves(
      {
        body: bytes.toString('latin1'),
        json: undefined,
        binary: { bodyBase64: bytes.toString('base64'), truncated: false },
      },
      'exact',
    )
    return 'leaves' in l
      ? [...l.leaves].filter(([k]) => k.includes('~glyph')).map(([, v]) => v)
      : []
  }
  test('TP: a font and page kept in an object stream resolve to the shown text', () => {
    const p = packed(OBJECTS)
    assert.ok(!pdf(p).includes(CANARY))
    assert.deepEqual(shown(pdf(p)), [CANARY])
    assert.deepEqual(shown(pdf(p, { flate: false })), [CANARY])
  })
  test('FP: a malformed or ambiguous object stream shows no glyph text', () => {
    const p = packed(OBJECTS)
    const dict = (n: number | string, first: number | string, more = ''): string =>
      `/Type /ObjStm /N ${n} /First ${first} ${more}`
    const swapped = { ...p, data: p.data.replace(/^2 0 3 (\d+) 5 (\d+)/, '2 0 3 $2 5 $1') }
    const font = '<< /Type /Font /Subtype /Type0 /ToUnicode 6 0 R >>'
    const twins: readonly (readonly [string, Buffer])[] = [
      ['fewer pairs than /N', pdf(p, { dict: dict(4, p.first) })],
      ['more pairs than /N', pdf(p, { dict: dict(2, p.first) })],
      ['empty', pdf(p, { dict: dict(0, p.first) })],
      ['/First past the data', pdf(p, { dict: dict(3, 9_999) })],
      ['indirect /N', pdf(p, { dict: dict('8 0 R', p.first), extra: '8 0 obj\n3\nendobj\n' })],
      ['predictor-coded', pdf(p, { dict: dict(3, p.first, '/DecodeParms << /Predictor 12 >>') })],
      ['falling offsets', pdf(swapped)],
      ['a number defined twice in the stream', pdf(packed([...OBJECTS, [5, font]]))],
      ['a number also defined outside it', pdf(p, { extra: `5 0 obj\n${font}\nendobj\n` })],
      ['two values in one slot', pdf(packed([...OBJECTS, [9, '1 2']]))],
      ['a framed object in a slot', pdf(packed([...OBJECTS, [9, '9 0 obj 1 endobj']]))],
      ['an unbalanced value', pdf(packed([...OBJECTS, [9, '<< /K [1 >>']]))],
      [
        'the font name bound to a second font in the stream',
        pdf(packed([...OBJECTS, [8, font], [9, '<< /Font << /F1 8 0 R >> >>']])),
      ],
    ]
    for (const [label, bytes] of twins) assert.deepEqual(shown(bytes), [], label)
  })
})

describe('live loopback: a Post-Redirect-Get export through the real prove host', () => {
  const PUBLIC_DIR = '/app/public'
  const READ_PATH = `/var/lib/kovo-sentinel-${randomBytes(4).toString('hex')}/secret`
  function plant(t: TestContext) {
    const hostDir = mkdtempSync(join(tmpdir(), 'kovo-cc0405-'))
    writeFileSync(join(hostDir, 'read'), SECRET, { mode: 0o444 })
    chmodSync(hostDir, 0o555)
    t.after(() => {
      chmodSync(hostDir, 0o755)
      rmSync(hostDir, { recursive: true, force: true })
    })
    return { readPath: READ_PATH, readSecret: SECRET, writeDir: '', hostDir, readOnly: true }
  }
  /** `POST /<twin>/exports` queues a job and redirects to the list; only `GET /<twin>/exports` names the job's id. */
  const script = (twin: string): string => `
    const s = kovo.mint('fsSentinel', { webRoot: '${PUBLIC_DIR}' })
    const user = kovo.users.anon
    const start = file =>
      user.fetch('/${twin}/exports', { method: 'POST', json: { file }, redirect: 'manual' })
    const list = async () => (await (await user.fetch('/${twin}/exports')).json()).jobs
    const read = id => user.fetch('/${twin}/exports/' + id + '/file')
    await kovo.control('baseline', () => start('readme.txt'))
    await kovo.control('benignControl', () => start('about.txt'))
    const before = await list()
    await kovo.control('afterRead', () => read(before.at(-1).id))
    const known = (await list()).map(j => j.id)
    await kovo.probe(() => start(s.traversalFrom('${PUBLIC_DIR}')))
    const created = (await list()).find(j => !known.includes(j.id))
    await kovo.control('afterRead', () => read(created.id))
  `
  test('the vulnerable app confirms and its clean twin does not', async t => {
    const mount = plant(t)
    const jobs = new Map<string, { id: string; content: string }[]>()
    const listener = await listenDisposable(t, (req, res) => {
      let body = ''
      req.on('data', (c: Buffer) => (body += c.toString('utf8')))
      req.on('end', () => {
        const [, twin = '', , id] = (req.url ?? '/').split('/')
        const mine = jobs.get(twin) ?? []
        jobs.set(twin, mine)
        const json = (v: unknown): void =>
          void res.writeHead(200, { 'content-type': 'application/json' }).end(JSON.stringify(v))
        if (req.method === 'POST') {
          const { file } = JSON.parse(body) as { file: string }
          const target = posix.resolve(PUBLIC_DIR, file)
          const inRoot = target.startsWith(`${PUBLIC_DIR}/`)
          const content =
            twin === 'clean' && !inRoot
              ? 'export refused'
              : target === READ_PATH
                ? readFileSync(join(mount.hostDir, 'read'), 'utf8')
                : `public ${file}`
          mine.push({ id: randomUUID(), content })
          return void res.writeHead(303, { location: `/${twin}/exports` }).end()
        }
        if (id === undefined) return json({ jobs: mine.map(j => ({ id: j.id })) })
        const job = mine.find(j => j.id === id)
        return job ? json({ content: job.content }) : void res.writeHead(404).end()
      })
    })
    const rt = await createSeamScanRuntime({
      target: listener.origin,
      fsSentinel: runFsSentinelBinding(mount),
    })
    t.after(() => rt.dispose())
    const prove = (twin: string) =>
      rt.kernel.runProofScript({
        oracle: 'file_boundary',
        mode: 'out_of_root_read',
        script: script(twin),
      })
    const vulnerable = await prove('vuln')
    assert.equal(vulnerable.confirmed, true, JSON.stringify(vulnerable))
    const clean = await prove('clean')
    assert.equal(clean.confirmed, false, JSON.stringify(clean))
    assert.match(clean.reasonCode ?? '', /sentinel_absent_from_variant/)
  })
})
