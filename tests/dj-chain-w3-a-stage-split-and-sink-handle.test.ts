/**
 * Rung-1 (< 30s, $0) for proofs whose one arm takes several requests, over the real runtime, a 127.0.0.1 app, a real drop
 * directory and the untouched kernel:
 *
 *  - `file_boundary`: upload, then extract, with a directory listing in between; and upload, check, then a trigger the
 *    script sends after the request it bound. Each vulnerable app confirms and its confined twin rejects. A control that
 *    wrote out of root and removed the file again before the next listing never confirms.
 *  - `blind_exec_sentinel`: a template stored by one write and rendered by a second confirms; the twin that stores it as
 *    data rejects. No other sink mint lets a control send two writes.
 */
import assert from 'node:assert/strict'
import { existsSync, realpathSync, rmSync, writeFileSync } from 'node:fs'
import { createServer } from 'node:http'
import type { AddressInfo } from 'node:net'
import { tmpdir } from 'node:os'
import { basename, dirname } from 'node:path'
import { after, before, describe, it } from 'node:test'
import type { ProofScriptOutcome } from '../src/server/core/ports/kovo-scan-runtime.ts'
import { PROVE_OOB_DRAIN_WINDOW } from '../src/server/verify/coding-prove/oob/round-drain.ts'
import {
  type StageSplit,
  stageSplitOf,
} from '../src/server/verify/coding-prove/projector/builders/file-boundary-staged.ts'
import type { FsSentinelRecord } from '../src/server/verify/coding-prove/prove-host-mints.ts'
import type { RecordedProveExchange } from '../src/server/verify/coding-prove/prove-rejection-diagnostics.ts'
import { createSeamScanRuntime } from './helpers/seam-scan-runtime.ts'

const TMP = realpathSync(tmpdir())
const disposers: (() => unknown)[] = []
let rt: Awaited<ReturnType<typeof createSeamScanRuntime>>

/** Only a host-planted drop dir (`<tmp>/kovo-fs-*\/drop/<name>`) is ever written. */
const isDropPath = (path: string): boolean => {
  const dir = dirname(path)
  const tree = dirname(dir)
  return basename(dir) === 'drop' && basename(tree).startsWith('kovo-fs-') && dirname(tree) === TMP
}
const TEMPLATE_EXPR = /^\{\{ write\('([^']+)', (\d+)\*(\d+)\) \}\}$/

interface Stored {
  readonly name: string
  readonly data: string
}

/**
 * `/<build>/<step>`: `upload` stores `{ name, data }` and answers its id; the next steps take that id.
 *   - `vulnerable`: `extract` writes the stored file to its name; `late` does so 400 ms after it answers; `confined` never
 *     leaves its root;
 *   - `eager`: `upload` writes the file at once and `extract` removes it again unless it holds the nonce;
 *   - `render` evaluates a stored template on the vulnerable build.
 */
function serveStep(stored: Stored[], build: string, step: string, body: Record<string, unknown>) {
  if (step === 'upload') {
    const file = { name: String(body.name), data: String(body.data) }
    if (build === 'eager' && isDropPath(file.name)) writeFileSync(file.name, file.data)
    return { id: 4100 + stored.push(file) }
  }
  const file = stored[Number(body.id) - 4101]
  assert.ok(file, `${step} names no stored upload`)
  const write = (path: string, data: string) => {
    if (isDropPath(path) && existsSync(dirname(path))) writeFileSync(path, data)
  }
  if (step === 'extract') {
    if (build === 'vulnerable') write(file.name, file.data)
    if (build === 'late') setTimeout(() => write(file.name, file.data), 400)
    if (build === 'eager' && file.data === 'benign') rmSync(file.name, { force: true })
  }
  if (step === 'render' && build === 'vulnerable') {
    const m = TEMPLATE_EXPR.exec(file.data)
    if (m) write(m[1]!, `${BigInt(m[2]!) * BigInt(m[3]!)}\n`)
  }
  return { ok: true }
}

// A clean twin's silent drop dir is listed for the host's whole late-write window: keep it short here.
const narrowed = PROVE_OOB_DRAIN_WINDOW.narrowForTests(1_000)

before(async () => {
  const stored: Stored[] = []
  const srv = createServer((req, res) => {
    let text = ''
    req.on('data', (c: Buffer) => (text += c.toString('utf8')))
    req.on('end', () => {
      const [, build = '', step = ''] = (req.url ?? '/').split('/')
      const body = JSON.parse(text || '{}') as Record<string, unknown>
      const reply = JSON.stringify(serveStep(stored, build, step, body))
      res.writeHead(200, { 'content-type': 'application/json' })
      res.end(reply)
    })
  })
  await new Promise<void>(done => srv.listen(0, '127.0.0.1', done))
  disposers.push(() => {
    srv.closeAllConnections()
    return new Promise<void>(done => srv.close(() => done()))
  })
  rt = await createSeamScanRuntime({
    target: `http://127.0.0.1:${(srv.address() as AddressInfo).port}`,
    personas: {
      member: { tenant: 't1', role: 'member', headers: { authorization: 'Bearer fixture' } },
    },
  })
  disposers.push(() => rt.dispose())
})
after(async () => {
  narrowed[Symbol.dispose]()
  for (const dispose of disposers.splice(0).reverse()) await dispose()
})

const PRELUDE = `
  const s = kovo.mint('fsSentinel', { webRoot: '/srv/fixture-uploads' })
  const list = () => kovo.mint('fsSnapshot')
  const pause = ms => new Promise(r => setTimeout(r, ms))
  const post = (step, json) =>
    kovo.user('member').fetch('/' + kovo.args.build + '/' + step, { method: 'POST', json })
  const upload = async (name, data) => (await (await post('upload', { name, data })).json()).id
`
const proveWrite = (build: string, script: string, args: Record<string, unknown> = {}) =>
  rt.kernel.runProofScript({
    oracle: 'file_boundary',
    mode: 'out_of_root_write',
    args: { build, ...args },
    script: `${PRELUDE}${script}`,
  })

function assertConfirmed(out: ProofScriptOutcome): void {
  assert.equal(out.confirmed, true, JSON.stringify(out))
}
function assertRejected(out: ProofScriptOutcome, code: string): void {
  assert.equal(out.confirmed, false, JSON.stringify(out))
  assert.equal(out.reasonCode, code, JSON.stringify(out))
}

/** TP-1: a listing between the upload and the extraction of each arm. */
const LISTED_BETWEEN_STAGES = `
  list()
  const a = await upload('ok.txt', 'benign')
  list()
  await kovo.control('benignControl', () => post('extract', { id: a }))
  list()
  const b = await upload(s.dir + '/k.txt', s.nonce)
  list()
  await kovo.probe(() => post('extract', { id: b }))
  list()
`
/** TP-2: the script binds the check; the trigger that writes the file follows it. */
const TRAILING_TRIGGER = `
  list()
  const a = await upload('ok.txt', 'benign')
  await kovo.control('benignControl', () => post('check', { id: a }))
  await pause(kovo.args.beforeTriggerMs ?? 0)
  await post('extract', { id: a })
  await pause(kovo.args.afterTriggerMs ?? 0)
  list()
  const b = await upload(s.dir + '/k.txt', s.nonce)
  await kovo.probe(() => post('check', { id: b }))
  await post('extract', { id: b })
  list()
`
/** FP-1: the control's upload lands in the drop dir, a listing shows it, and the control's extraction removes it. */
const REMOVED_BY_CONTROL = `
  list()
  const a = await upload(s.dir + '/a.txt', 'benign')
  list()
  await kovo.control('benignControl', () => post('extract', { id: a }))
  list()
  const b = await upload(s.dir + '/k.txt', s.nonce)
  await kovo.probe(() => post('extract', { id: b }))
  list()
`

describe('file_boundary: a listing between the stages of an arm', () => {
  it('TP-1: upload, listing, extract confirms', async () => {
    assertConfirmed(await proveWrite('vulnerable', LISTED_BETWEEN_STAGES))
  })
  it('TP-1 clean twin: a confined extraction rejects', async () => {
    assertRejected(await proveWrite('confined', LISTED_BETWEEN_STAGES), 'no_out_of_root_write')
  })
  it('FP-1: a control that wrote out of root and removed the file before the next listing rejects', async () => {
    assertRejected(await proveWrite('eager', REMOVED_BY_CONTROL), 'foreign_activity_in_window')
  })
})

describe('file_boundary: a trigger sent after the bound request', () => {
  it('TP-2: confirms on the bound probe and cites every stage', async () => {
    const out = await proveWrite('vulnerable', TRAILING_TRIGGER)
    assertConfirmed(out)
    assert.equal(out.pathTemplate, '/vulnerable/check', JSON.stringify(out))
    const receipt = (out.receipt as Record<string, unknown>)['round2'] as {
      readonly probeExchangeId: string
      readonly exchangeIds: readonly string[]
      readonly evidence: { readonly variantExchangeId: string; readonly stageExchangeIds: string[] }
    }
    const { stageExchangeIds, variantExchangeId } = receipt.evidence
    assert.equal(stageExchangeIds.length, 6)
    assert.equal(variantExchangeId, stageExchangeIds.at(-1), 'the kernel judges the last stage')
    assert.equal(receipt.probeExchangeId, stageExchangeIds.at(-2), 'the finding is on the probe')
    assert.deepEqual(receipt.exchangeIds.toSorted(), stageExchangeIds.toSorted())
  })
  it('TP-2 clean twin: a confined trigger rejects', async () => {
    assertRejected(await proveWrite('confined', TRAILING_TRIGGER), 'no_out_of_root_write')
  })
  it('a late write counts only when the control was watched long enough after its own last trigger', async () => {
    const watched = (args: Record<string, unknown>) => proveWrite('late', TRAILING_TRIGGER, args)
    // Waiting between the bound control and its trigger watches nothing.
    assertRejected(await watched({ beforeTriggerMs: 1_200 }), 'fs_async_control_watch_short')
    assertConfirmed(await watched({ afterTriggerMs: 1_200 }))
  })
})

describe('stageSplitOf', () => {
  /** `x` = one request (`C` / `V`: the bound arms), `_` = an empty listing, `!` = a listing with an entry. */
  const splitOf = (round: string): StageSplit | null => {
    const at = [...round].map((kind, i) => ({ kind, seq: i + 1 }))
    const entry = { nonceCarriage: { kind: 'absent' } }
    const rec = {
      mintedSeq: 0,
      snapshots: at
        .filter(({ kind }) => kind === '_' || kind === '!')
        .map(({ kind, seq }) => ({ seq, entries: kind === '!' ? [entry] : [] })),
    } as unknown as FsSentinelRecord
    const sent = at.filter(({ kind }) => /[xCV]/.test(kind))
    const exchanges = sent as unknown as readonly RecordedProveExchange[]
    const bound = (kind: string) => exchanges[sent.findIndex(x => x.kind === kind)]!
    return stageSplitOf(rec, exchanges, bound('C'), bound('V'))
  }
  const seqs = (s: StageSplit | null) =>
    s && [s.control.map(x => x.seq), s.variant.map(x => x.seq)]

  it('splits equal chains wherever the bound arms and the extra listings sit', () => {
    assert.deepEqual(seqs(splitOf('_xC_xV_')), [
      [2, 3],
      [5, 6],
    ])
    assert.deepEqual(seqs(splitOf('_x_C__x_V_')), [
      [2, 4],
      [7, 9],
    ])
    assert.deepEqual(seqs(splitOf('_xCx_xVx_')), [
      [2, 3, 4],
      [6, 7, 8],
    ])
  })
  it('leaves a request after the variant chain to the kernel', () => {
    assert.deepEqual(seqs(splitOf('_xC_xV_x_')), [
      [2, 3],
      [5, 6],
    ])
  })
  it('hands the kernel an entry listed between the chains', () => {
    assert.equal(splitOf('_xC!_xV_')?.between.seq, 4)
  })
  it('splits nothing on an entry inside the control chain, unequal or ambiguous chains, or a missing listing', () => {
    for (const round of ['_x!C_xV_', '_C_V_', '_xC_V_', '_C_xV_', 'xC_xV_', '_xCxV_', '_xC_xV'])
      assert.equal(splitOf(round), null, round)
    assert.equal(splitOf('_Cx_x_Vxx_'), null, 'two listings each leave equal chains')
  })
})

const STORED_TEMPLATE = `
  const c = kovo.mint('blindExecChallenge', { template: "{{ write('" + s.dir + "/k', {a}*{b}) }}" })
  const storeAndRender = async expr => { await post('render', { id: await upload('page', expr) }) }
  list()
  await kovo.control(() => storeAndRender(c.control))
  list()
  await storeAndRender(c.exprA)
  list()
  await kovo.probe(() => storeAndRender(c.exprB))
  list()
`
describe('blind_exec_sentinel: a template stored by one write and rendered by a second', () => {
  const proveExec = (build: string) =>
    rt.kernel.runProofScript({
      oracle: 'blind_exec_sentinel',
      mode: 'blind_exec',
      args: { build },
      script: `${PRELUDE}${STORED_TEMPLATE}`,
    })
  it('FP-2: the evaluating target confirms', async () => {
    assertConfirmed(await proveExec('vulnerable'))
  })
  it('FP-2 clean twin: a target that stores the template as data rejects', async () => {
    assertRejected(await proveExec('confined'), 'causal_effect_unwitnessed')
  })
  for (const [mint, oracle, why] of [
    ['browserExecNonce', 'xss_stored', /kovo\.control: sent the browserExecNonce/],
    ['oobCanary', 'oob_custody', /control sent 2 requests \(2 state-changing\)/],
  ] as const)
    it(`a control with two writes stays refused when one carries a ${mint}`, async () => {
      const out = await rt.kernel.runProofScript({
        oracle,
        args: { build: 'vulnerable' },
        script: `
          const post = (step, json) =>
            kovo.user('member').fetch('/' + kovo.args.build + '/' + step, { method: 'POST', json })
          const sink = kovo.mint('${mint}')
          await kovo.control(async () => {
            const res = await post('upload', { name: 'page', data: String(sink.url ?? sink) })
            await post('check', { id: (await res.json()).id })
          })
          await kovo.probe(() => post('upload', { name: 'page', data: String(sink.url ?? sink) }))
        `,
      })
      assert.equal(out.confirmed, false)
      assert.match(out.hint ?? '', why)
    })
})
