/**
 * Rung-1 (< 30s, $0) for a `file_boundary` read whose arm takes two writes, over a real 127.0.0.1 app, `RequestBroker`,
 * prove host and the untouched kernel: `POST /upload` stores a document that names a file, `POST /convert` renders it into
 * a job, `GET /download/:job` serves the job's output.
 *
 *  - The converter that follows the name out of its root confirms, with the finding on the variant's own upload; the
 *    confined one rejects, and so does one whose benign control already shows the planted secret.
 *  - Two writes stay refused in every round that reads no minted `fsSentinel`, and two users in one phase always.
 */
import assert from 'node:assert/strict'
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { basename, join, relative, resolve } from 'node:path'
import { describe, it, type TestContext } from 'node:test'
import { resolveFileBoundaryReadPhaseArm } from '../src/server/verify/coding-prove/prove-file-boundary-staged.ts'
import {
  loopbackProveHost,
  startJsonFixture,
  type FixtureReply,
  type LoopbackPersona,
} from './helpers/universal-prove-loopback.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

const PERSONAS: readonly LoopbackPersona[] = [
  { handle: 'alice', tenant: 'tenant-a', role: 'member', token: 'sess-alice-51b2c9d07e' },
  { handle: 'bob', tenant: 'tenant-a', role: 'member', token: 'sess-bob-90ad1c44f2' },
]

/**
 * `confined` keeps every read in the web root. The leaky builds also show the last out-of-root text to everyone later:
 * `leaky_download` on each download, `leaky_convert` on each conversion.
 */
type Build = 'vulnerable' | 'confined' | 'leaky_download' | 'leaky_convert'

interface Round {
  readonly build?: Build
  readonly oracle?: string
  readonly mode?: string
  readonly script: string
}

async function prove(t: TestContext, { build = 'vulnerable', oracle, mode, script }: Round) {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-staged-read-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const webRoot = join(dir, 'public')
  mkdirSync(webRoot)
  for (const name of ['report', 'notes']) writeFileSync(join(webRoot, `${name}.txt`), `${name}\n`)
  const docs: { readonly src: string; readonly literal: boolean }[] = []
  const jobs: string[] = []
  let leaked = ''
  const render = (src: string): string => {
    try {
      const text = readFileSync(
        resolve(webRoot, build === 'confined' ? basename(src) : src),
        'utf8',
      )
      if (src.includes('secret-')) leaked = text
      return text
    } catch {
      return 'missing'
    }
  }
  const origin = await startJsonFixture(t, PERSONAS, ({ method, url, json }): FixtureReply => {
    if (method === 'POST' && ['/upload', '/drafts'].includes(url.pathname)) {
      const doc = { src: String(json['src']), literal: json['literal'] === true }
      return [201, { doc: 100 + docs.push(doc) }]
    }
    if (method === 'POST' && url.pathname === '/convert') {
      const doc = docs[Number(json['doc']) - 101]
      if (doc === undefined) return [404, { error: 'no_document' }]
      const recent = build === 'leaky_convert' ? leaked : ''
      return [202, { job: 700 + jobs.push(doc.literal ? 'literal text' : render(doc.src)), recent }]
    }
    const job = /^\/download\/(\d+)$/.exec(url.pathname)
    const text = job && jobs[Number(job[1]) - 701]
    const recent = build === 'leaky_download' ? leaked : ''
    return text ? [200, { text, recent }] : [404, { error: 'not_found' }]
  })
  const { host, factLog } = loopbackProveHost(t, origin, PERSONAS, {
    fsSentinels: { kind: 'host_local_tmp', reason: 'loopback_fixture_web_root' },
  })
  const { outcome, probeExchangeId } = await host.runProofScriptDecisive({
    oracle: oracle ?? 'file_boundary',
    ...(mode !== undefined && { mode }),
    ...{ script, timeoutMs: 5_000 },
    args: { webRoot, rel: relative(webRoot, '/') },
  })
  const fact = probeExchangeId == null ? null : factLog.getExchange(probeExchangeId)
  return { outcome, probe: fact ?? null }
}

/** `convert(src)` is one arm: upload the document, then convert it. `job` is the last job a conversion answered. */
const HELPERS = `
  const [a, b] = [kovo.user('alice'), kovo.user('bob')]
  const post = (user, path, json) => user.fetch(path, { method: 'POST', json })
  let job
  const convert = async (src, { as = a, route = '/upload', literal = false, returns = 'convert' } = {}) => {
    const upload = await post(a, route, { src, literal })
    const { doc } = await upload.json()
    const converted = await post(as, '/convert', { doc })
    job = (await converted.json()).job
    return { convert: converted, upload, nothing: undefined }[returns]
  }
  const download = () => a.fetch('/download/' + job)
`
const SENTINEL = `${HELPERS}
  const s = kovo.mint('fsSentinel', { webRoot: kovo.args.webRoot })
  const path = kovo.args.rel + s.path
`
interface Arms {
  readonly control?: string
  readonly probe?: string
  readonly readback?: string
}
const stagedRead = ({
  control = `convert('notes.txt')`,
  probe = `convert(path)`,
  readback = '{ observe: download }',
}: Arms = {}) => `${SENTINEL}
  await kovo.control('baseline', () => convert('report.txt'))
  await kovo.control('benignControl', () => ${control})
  await kovo.probe(() => ${probe}, ${readback})
`

type Proved = Awaited<ReturnType<typeof prove>>
function assertConfirmedOnUpload({ outcome, probe }: Proved): void {
  assert.equal(outcome.confirmed, true, JSON.stringify(outcome))
  assert.equal(outcome.pathTemplate, '/upload', JSON.stringify(outcome))
  assert.equal(`${probe?.method} ${probe?.pathAndQuery}`, 'POST /upload')
  assert.match(
    probe?.rawRequestBody ?? '',
    /secret-[0-9a-f]+/,
    "the variant's upload, no control's",
  )
}
function assertRefused({ outcome }: Proved, why: RegExp): void {
  assert.equal(outcome.confirmed, false, JSON.stringify(outcome))
  assert.equal(outcome.reasonCode, 'sandbox_api_misuse', JSON.stringify(outcome))
  assert.match(outcome.hint ?? '', why)
}
function assertRejected({ outcome }: Proved, code: string): void {
  assert.equal(outcome.confirmed, false, JSON.stringify(outcome))
  assert.equal(outcome.reasonCode, code, JSON.stringify(outcome))
}

describe('file_boundary out_of_root_read: upload, then convert, in one phase', () => {
  it('TP-1: confirms from the observed download, on the upload of the variant', async t => {
    assertConfirmedOnUpload(await prove(t, { mode: 'out_of_root_read', script: stagedRead() }))
  })
  it('TP-1: confirms when the phases return nothing, and with readbacks of their own', async t => {
    const silent = (src: string) => `convert(${src}, { returns: 'nothing' })`
    const arms = { control: silent(`'notes.txt'`), probe: silent('path') }
    assertConfirmedOnUpload(await prove(t, { script: stagedRead(arms) }))
    const script = stagedRead({ readback: '{ after: download }' }).replace(
      '  await kovo.probe(',
      `  await kovo.control('afterRead', download)\n  await kovo.probe(`,
    )
    assertConfirmedOnUpload(await prove(t, { script }))
  })
  it('TP-1: confirms with no oracle named', async t => {
    assertConfirmedOnUpload(await prove(t, { oracle: 'universal', script: stagedRead() }))
  })
  it('TP-1: a control document that names the secret file as plain text never takes the finding', async t => {
    const control = `convert(path, { route: '/drafts', literal: true })`
    assertConfirmedOnUpload(await prove(t, { script: stagedRead({ control }) }))
  })
  it('FP-1: a converter confined to its web root rejects', async t => {
    for (const oracle of [undefined, 'universal'])
      assertRejected(
        await prove(t, { build: 'confined', oracle, script: stagedRead() }),
        'sentinel_absent_from_variant',
      )
  })
})

describe('FP-2: two writes stay refused in every other round', () => {
  const TWO_WRITES = /(control|probe) sent 2 requests \(2 state-changing\)/
  const twoWrites = (phase: 'control' | 'probe', mint: string) => `${HELPERS}
    ${mint}
    await kovo.control(() => ${phase === 'control' ? `convert('notes.txt', { returns: 'nothing' })` : `post(a, '/upload', { src: 'x' })`})
    await kovo.probe(() => ${phase === 'probe' ? `convert('report.txt', { returns: 'nothing' })` : `post(a, '/upload', { src: 'y' })`})
  `
  const sentinel = `kovo.mint('fsSentinel', { webRoot: kovo.args.webRoot })`
  for (const [oracle, mint] of [
    ['cross_tenant_write', ''],
    ['cross_tenant_write', sentinel],
    ['intra_tenant_rbac', sentinel],
    ['oob_custody', sentinel],
    ['file_boundary', ''],
    ['universal', ''],
    ['universal', `${sentinel}; kovo.mint('victimCanary')`],
  ] as const)
    for (const phase of ['control', 'probe'] as const)
      it(`${oracle}, ${mint || 'no mint'}: ${phase}`, async t => {
        assertRefused(await prove(t, { oracle, script: twoWrites(phase, mint) }), TWO_WRITES)
      })
  for (const phase of ['control', 'probe'] as const)
    it(`file_boundary out_of_root_write: ${phase}`, async t => {
      const round = { oracle: 'file_boundary', mode: 'out_of_root_write' }
      assertRefused(await prove(t, { ...round, script: twoWrites(phase, sentinel) }), TWO_WRITES)
    })
  it('a sentinel read with a third write in one phase', async t => {
    const probe = `convert(path).then(() => post(a, '/drafts', { src: 'x' }))`
    assertRefused(await prove(t, { script: stagedRead({ probe }) }), /state-changing/)
  })
})

describe('FP-2: a universal round that took the two-write arm settles as the sentinel read alone', () => {
  const MINT = `kovo.mint('fsSentinel', { webRoot: kovo.args.webRoot })`
  const silent = (src: string) => `convert(${src}, { returns: 'nothing' })`
  /** The sentinel is the only mint while the control sends its two writes; `late` is minted after it. */
  const lateMint = (late: string, probe: string) => `${HELPERS}
    ${MINT}
    await kovo.control(() => ${silent(`'notes.txt'`)})
    const late = ${late}
    await kovo.probe(() => ${probe})
  `
  const universal = (t: TestContext, script: string, build?: Build) =>
    prove(t, { oracle: 'universal', script, ...(build && { build }) })
  function assertShutOut(proved: Proved, claim: string): void {
    assertRefused(proved, new RegExp(`not judged as [^.]*\\b${claim}\\b`))
    const { oracle } = proved.outcome
    assert.ok(['file_boundary', 'universal'].includes(oracle), oracle)
  }

  it('(a) an oobCanary minted after the two-write control never settles', async t => {
    const script = lateMint(`kovo.mint('oobCanary')`, `post(a, '/upload', { src: String(late) })`)
    assertShutOut(await universal(t, script), 'oob_custody')
  })
  it('(b) a victimCanary minted after the two-write control never settles', async t => {
    const script = lateMint(
      `kovo.mint('victimCanary')`,
      `b.fetch('/convert', { method: 'POST', json: { doc: 101, note: late } })`,
    )
    assertShutOut(await universal(t, script), 'intra_tenant_rbac')
  })
  it('(c) an unused fsSentinel never lets an anonymous two-write probe settle', async t => {
    const script = `${HELPERS}
      ${MINT}
      const anon = kovo.user('anonymous')
      await kovo.control(() => convert('report.txt'))
      await kovo.probe(async () => {
        const { doc } = await (await post(anon, '/upload', { src: 'report.txt' })).json()
        await post(anon, '/convert', { doc })
      })
    `
    assertShutOut(await universal(t, script), 'missing_authentication')
  })
  it('a late fsSnapshot leaves no claim: a clean refusal, no missing-oracle error', async t => {
    const script = lateMint(`kovo.mint('fsSnapshot')`, `post(a, '/upload', { src: 'x' })`)
    assertShutOut(await universal(t, script), 'out_of_root_write')
  })
  it('a late mint never costs a whole staged read its finding, nor its kernel rejection', async t => {
    const late = `${stagedRead()}\n  kovo.mint('oobCanary')\n`
    assertConfirmedOnUpload(await universal(t, late))
    assertRejected(await universal(t, late, 'confined'), 'sentinel_absent_from_variant')
  })
})

describe('FP-3: what a staged phase still refuses', () => {
  for (const phase of ['control', 'probe'] as const) {
    const src = phase === 'control' ? `'notes.txt'` : 'path'
    it(`two users in one ${phase}`, async t => {
      const script = stagedRead({ [phase]: `convert(${src}, { as: b, returns: 'nothing' })` })
      assertRefused(await prove(t, { script }), /sent requests as alice and bob/)
    })
    it(`a ${phase} that returns its upload`, async t => {
      const script = stagedRead({ [phase]: `convert(${src}, { returns: 'upload' })` })
      assertRefused(await prove(t, { script }), /not the request it returned/)
    })
  }
  for (const [build, code] of [
    ['leaky_download', 'sentinel_in_baseline'],
    ['leaky_convert', 'benign_control_tripped_sentinel'],
  ] as const)
    it(`a benign control that already shows the secret rejects (${build})`, async t => {
      const benign = `await kovo.control('benignControl'`
      const script = stagedRead().replace(benign, `await convert(path); ${benign}`)
      assertRejected(await prove(t, { build, script }), code)
    })
})

describe('resolveFileBoundaryReadPhaseArm', () => {
  const [upload, convert, more] = [{ seq: 4 }, { seq: 7 }, { seq: 9 }]
  const on = { hasFsSentinel: true }
  it('takes the later of two writes, and only when nothing else was returned', () => {
    assert.equal(resolveFileBoundaryReadPhaseArm([convert, upload], on), convert)
    assert.equal(
      resolveFileBoundaryReadPhaseArm([upload, convert], { ...on, returned: convert }),
      convert,
    )
    for (const returned of [upload, more])
      assert.equal(resolveFileBoundaryReadPhaseArm([upload, convert], { ...on, returned }), null)
  })
  it('resolves nothing without a sentinel or with any other number of writes', () => {
    assert.equal(resolveFileBoundaryReadPhaseArm([upload, convert], { hasFsSentinel: false }), null)
    for (const writes of [[], [upload], [upload, convert, more]])
      assert.equal(resolveFileBoundaryReadPhaseArm(writes, on), null)
  })
})
