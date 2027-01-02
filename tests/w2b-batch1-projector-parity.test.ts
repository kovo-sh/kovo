/**
 * Clean Proving Layer W2B batch 1 (<5s, `$0`, unmocked): `file_boundary` and `signed_url_upload_policy` settle live
 * through their pure projector (real prove host -> broker -> 127.0.0.1 target -> sealed facts -> custody builder ->
 * projector -> untouched kernel). Each vulnerable target confirms and each clean twin rejects with the reason code the
 * deleted `.settle.ts` adapters were pinned to (`tests/na-t1-file-authsm-header.test.ts`), and the dispatch is synchronous.
 */
import assert from 'node:assert/strict'
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { createServer, type ServerResponse } from 'node:http'
import type { AddressInfo } from 'node:net'
import { tmpdir } from 'node:os'
import { join, relative, resolve, sep } from 'node:path'
import { after, before, describe, it } from 'node:test'
import { fileURLToPath } from 'node:url'
import { createRepoContext } from '../scripts/check-repo-invariants.mts'
import { invariant } from '../scripts/static-invariants/no-async-oracle-adapters.mts'
import type { ProofScriptInput } from '../src/server/core/ports/kovo-scan-runtime.ts'
import { GENERATED_PROJECTOR_SETTLEMENTS } from '../src/server/verify/coding-prove/oracles/generated-oracle-settlements.ts'
import type { RoundState } from '../src/server/verify/coding-prove/prove-round-state.ts'
import { testProveHostCore } from './helpers/prove-host-test-ports.ts'
import { createSeamScanRuntime, type SeamScanRuntime } from './helpers/seam-scan-runtime.ts'
import {
  createSignedUrlHandlerRepo,
  SIGNED_URL_HANDLER_REF,
} from './helpers/signed-url-handler-repo.ts'
import { PROVE_OOB_DRAIN_WINDOW } from '../src/server/verify/coding-prove/oob/round-drain.ts'

// A clean twin's silent drop dir is listed for the host's whole late-write window: keep it short here.
PROVE_OOB_DRAIN_WINDOW.narrowForTests(300)

const MEMBER_AUTH = 'Bearer DUMMY_CRED_TOKEN_001'
const WEB_ROOT = mkdtempSync(join(tmpdir(), 'kovo-w2b-webroot-'))
const REPO = createSignedUrlHandlerRepo('uploads-bucket')
type Twin = 'vuln' | 'clean'

/** A presigned PUT whose signature binds `content-length` only on the clean twin (signed one minute ago). */
function presigned(twin: Twin): string {
  const date = new Date(Date.now() - 60_000).toISOString().replace(/[-:]|\.\d{3}/g, '')
  const signed = `host%3Bcontent-type${twin === 'clean' ? '%3Bcontent-length' : ''}`
  return (
    'https://uploads-bucket.s3.us-east-1.amazonaws.com/user-uploads/report.bin' +
    '?X-Amz-Algorithm=AWS4-HMAC-SHA256' +
    `&X-Amz-Credential=KOVO_SYNTH_UPLOAD_KEY_001%2F${date.slice(0, 8)}%2Fus-east-1%2Fs3%2Faws4_request` +
    `&X-Amz-Date=${date}&X-Amz-Expires=900&X-Amz-Signature=${'9f2c8b4e'.repeat(8)}&X-Amz-SignedHeaders=${signed}`
  )
}

function answer(twin: Twin, path: string, url: URL, body: string, res: ServerResponse): void {
  const json = (status: number, value: unknown): void => {
    res.writeHead(status, { 'content-type': 'application/json' })
    res.end(JSON.stringify(value))
  }
  if (path === '/presign') return json(200, { uploadUrl: presigned(twin), method: 'PUT' })
  const upload = path === '/upload' ? (JSON.parse(body) as { dest: string; content: string }) : null
  const target = resolve(WEB_ROOT, upload?.dest ?? url.searchParams.get('file') ?? '')
  if (twin === 'clean' && !target.startsWith(`${WEB_ROOT}${sep}`))
    return json(400, { error: 'path_outside_root' })
  if (upload) {
    writeFileSync(target, upload.content)
    return json(201, { saved: true })
  }
  try {
    const text = readFileSync(target, 'utf8')
    res.writeHead(200, { 'content-type': 'text/plain' })
    res.end(text)
  } catch {
    json(404, { error: 'not_found' })
  }
}

const target = createServer((req, res) => {
  let body = ''
  req.on('data', (c: Buffer) => (body += c.toString('utf8')))
  req.on('end', () => {
    const url = new URL(req.url ?? '/', 'http://loopback')
    const [, twin, ...rest] = url.pathname.split('/')
    answer(twin === 'vuln' ? 'vuln' : 'clean', `/${rest.join('/')}`, url, body, res)
  })
})
let rt: SeamScanRuntime

before(async () => {
  writeFileSync(join(WEB_ROOT, 'index.txt'), 'welcome-index\n')
  writeFileSync(join(WEB_ROOT, 'notes.txt'), 'benign-in-root-notes\n')
  await new Promise<void>(r => target.listen(0, '127.0.0.1', r))
  rt = await createSeamScanRuntime({
    target: `http://127.0.0.1:${(target.address() as AddressInfo).port}`,
    repoDir: REPO.repoDir,
    personas: { member: { tenant: 't1', role: 'member', headers: { authorization: MEMBER_AUTH } } },
  })
})
after(async () => {
  await rt?.dispose()
  target.closeAllConnections()
  await new Promise<void>(r => target.close(() => r()))
  REPO.dispose()
  rmSync(WEB_ROOT, { recursive: true, force: true })
})

interface Case {
  readonly arm: keyof typeof GENERATED_PROJECTOR_SETTLEMENTS
  readonly mode?: string
  readonly cleanReason: string
  readonly args: ProofScriptInput['args']
  readonly script: string
}
const CASES: readonly Case[] = [
  {
    arm: 'file_boundary',
    mode: 'out_of_root_read',
    cleanReason: 'variant_not_2xx',
    args: { webRoot: WEB_ROOT, rel: relative(WEB_ROOT, '/') },
    script: `
      const s = kovo.mint('fsSentinel', { webRoot: kovo.args.webRoot })
      const read = file => kovo.user('anonymous').fetch(kovo.args.base + '/read?file=' + encodeURIComponent(file))
      await kovo.control('baseline', () => read('index.txt'))
      await kovo.control('benignControl', () => read('notes.txt'))
      await kovo.control('variant', () => read(kovo.args.rel + s.path))
    `,
  },
  {
    arm: 'file_boundary',
    mode: 'out_of_root_write',
    cleanReason: 'no_out_of_root_write',
    args: { webRoot: WEB_ROOT },
    script: `
      const s = kovo.mint('fsSentinel', { webRoot: kovo.args.webRoot })
      const save = json => kovo.user('anonymous').fetch(kovo.args.base + '/upload', { method: 'POST', json })
      kovo.mint('fsSnapshot')
      await kovo.control('benignControl', () => save({ dest: 'safe.txt', content: 'benign-payload' }))
      kovo.mint('fsSnapshot')
      await kovo.control('variant', () => save({ dest: s.dir + '/out.txt', content: s.nonce }))
      kovo.mint('fsSnapshot')
    `,
  },
  {
    arm: 'signed_url_upload_policy',
    cleanReason: 'signed_url_bounded_signed_header',
    args: { handler: SIGNED_URL_HANDLER_REF, mintedMethod: 'PUT' },
    script: `
      const mint = { method: 'POST', json: { filename: 'report.bin' } }
      await kovo.probe(() => kovo.user('member').fetch(kovo.args.base + '/presign', mint))
    `,
  },
]

describe('live projector settlement', () => {
  for (const c of CASES)
    it(`${c.arm} ${c.mode ?? ''}: the vulnerable target confirms, its clean twin rejects`, async () => {
      const prove = (twin: Twin) =>
        rt.kernel.runProofScript({
          oracle: c.arm,
          ...(c.mode === undefined ? {} : { mode: c.mode }),
          script: c.script,
          args: { ...c.args, base: `/${twin}` },
        })
      const counter = `coding_prove.route_settlement.dispatched.${c.arm}`
      const dispatched = rt.counters()[counter] ?? 0
      const direct = `kis.direct.${c.arm}_evaluated`
      const evaluated = rt.counters()[direct] ?? 0
      const vuln = await prove('vuln')
      assert.equal(vuln.confirmed, true, JSON.stringify(vuln))
      assert.equal(vuln.round, 2)
      assert.ok(vuln.receiptId)
      const clean = await prove('clean')
      assert.equal(clean.confirmed, false, 'a clean twin never confirms')
      assert.equal(clean.reasonCode, c.cleanReason, JSON.stringify(clean))
      assert.equal(clean.receiptId, undefined)
      assert.ok(
        (rt.counters()[counter] ?? 0) >= dispatched + 3,
        'both rounds + the twin dispatched',
      )
      // Codec-less families: every kernel evaluation is accounted for by its probe, never as a KIS capsule.
      assert.ok((rt.counters()[direct] ?? 0) >= evaluated + 3, direct)
    })
})

describe('projector settlement structure', () => {
  it('both arms settle synchronously', () => {
    const core = testProveHostCore()
    const { file_boundary, signed_url_upload_policy } = GENERATED_PROJECTOR_SETTLEMENTS
    for (const [arm, settle] of Object.entries({ file_boundary, signed_url_upload_policy })) {
      const state = { round: 1, mints: new Map(), exchanges: [], seq: 1 } as unknown as RoundState
      const out = settle({
        core,
        state,
        prepared: { kind: 'transcript' },
        input: { oracle: arm, script: '' },
      })
      assert.equal(out instanceof Promise, false)
      assert.equal(out.confirmed, false, 'an empty round proves nothing')
    }
  })

  it('builders and projectors hold no async construct and import no sending host module', () => {
    const root = fileURLToPath(new URL('..', import.meta.url))
    assert.deepEqual(invariant.check(createRepoContext(root)), [])
  })
})
