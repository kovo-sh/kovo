/**
 * Rung-1 (<5s, $0, council c80 S-A): `blind_exec_sentinel` settles end to end through the REAL runtime
 * (`createSeamScanRuntime` -> `CodingProveHost` -> `kovo.mint('blindExecChallenge')` -> broker -> loopback wire ->
 * `settleBlindExecSentinel` -> untouched kernel `assessBlindExecSentinel`), across both isolated proof rounds.
 *
 * The `127.0.0.1` fixture evaluates one toy template-expression shape (never arbitrary code) and writes the value into
 * the host-planted sentinel drop dir only (paths are confined to the host temp `kovo-fs-*` trees):
 *   - vuln: the template expression is evaluated and its value written; the inert control writes nothing -> CONFIRMS.
 *   - clean: the expression is stored as data, nothing is written -> `blind_exec_drop_mismatch`.
 *   - calc: a by-design calculator field evaluates bare `a*b` into a sibling output path -> `blind_exec_bare_arithmetic`.
 *   - chatty: every request (the control too) is logged into the drop dir -> `blind_exec_control_tripped`.
 *   - seeded: a stale entry sits in the drop dir before the control -> `blind_exec_drop_not_clean`.
 * Direct host-settlement pins (real host mints, recorded exchanges): a request carrying a product, a handle sent twice,
 * a missing listing and an unavailable sentinel port all fail closed.
 */
import assert from 'node:assert/strict'
import { realpathSync, writeFileSync } from 'node:fs'
import { createServer, type IncomingMessage, type ServerResponse } from 'node:http'
import { tmpdir } from 'node:os'
import { basename, dirname, join } from 'node:path'
import { after, before, describe, it } from 'node:test'
import { createSeamScanRuntime } from './helpers/seam-scan-runtime.ts'
import type { ProofScriptOutcome } from '../src/server/core/ports/kovo-scan-runtime.ts'
import { blindExecChallengesOf } from '../src/server/verify/coding-prove/prove-blind-exec-mints.ts'
import { settleBlindExecSentinel } from '../src/server/verify/coding-prove/prove-blind-exec-settlement.ts'
import type { ProveHostCore } from '../src/server/verify/coding-prove/prove-host-core.ts'
import {
  nonAuthzMintLedgerOf,
  roundMintApi,
} from '../src/server/verify/coding-prove/prove-host-mints.ts'
import type { RecordedProveExchange } from '../src/server/verify/coding-prove/prove-rejection-diagnostics.ts'
import type { RoundState } from '../src/server/verify/coding-prove/prove-round-state.ts'
import { resolveOracleRoute } from '../src/server/verify/coding-prove/prove-oracle-routing.ts'
import { classifyKernelRejectCode } from '../src/server/verify/leads/reject-lattice.ts'

type Runtime = Awaited<ReturnType<typeof createSeamScanRuntime>>
const TMP = realpathSync(tmpdir())
const closers: (() => Promise<void>)[] = []
let rt: Runtime
let origin = ''

/** Writes only into a host-planted sentinel drop dir (`<tmp>/kovo-fs-*\/drop/<name>`); anything else is refused. */
function dropWrite(path: string, bytes: string): boolean {
  const dir = dirname(path)
  const ok =
    basename(dir) === 'drop' &&
    dirname(dirname(dir)) === TMP &&
    basename(dirname(dir)).startsWith('kovo-fs-') &&
    !basename(path).includes('/')
  if (ok) writeFileSync(path, bytes)
  return ok
}

/** The fixture's one toy template expression: `{{ write('<path>', <a>*<b>) }}`. */
const TEMPLATE_EXPR = /^\{\{ write\('([^']+)', (\d+)\*(\d+)\) \}\}$/
const product = (a: string, b: string): string => (BigInt(a) * BigInt(b)).toString()

async function readJson(req: IncomingMessage): Promise<Record<string, string>> {
  const chunks: Buffer[] = []
  for await (const c of req) chunks.push(c as Buffer)
  return JSON.parse(Buffer.concat(chunks).toString('utf8') || '{}') as Record<string, string>
}

let chattySeq = 0
const HANDLERS: Readonly<Record<string, (body: Record<string, string>) => void>> = {
  vuln: ({ expr = '' }) => {
    const m = TEMPLATE_EXPR.exec(expr)
    if (m) dropWrite(m[1]!, `${product(m[2]!, m[3]!)}\n`)
  },
  clean: () => {},
  calc: ({ expr = '', out = '' }) => {
    const m = /^(\d+)\*(\d+)$/.exec(expr)
    if (m) dropWrite(out, `${product(m[1]!, m[2]!)}\n`)
  },
  chatty: body => {
    HANDLERS.vuln!(body)
    dropWrite(`${body.out ?? ''}-${(chattySeq += 1)}`, 'request logged\n')
  },
}

before(async () => {
  const srv = createServer((req, res: ServerResponse) => {
    void readJson(req).then(body => {
      const [, variant, route] = new URL(req.url ?? '/', 'http://loopback').pathname.split('/')
      if (route === 'seed') dropWrite(body.path ?? '', 'stale\n')
      else HANDLERS[variant ?? '']?.(body)
      res.writeHead(200, { 'content-type': 'application/json' })
      res.end('{"ok":true}')
    })
  })
  await new Promise<void>(resolve => srv.listen(0, '127.0.0.1', resolve))
  const addr = srv.address()
  assert.ok(addr && typeof addr !== 'string')
  origin = `http://127.0.0.1:${addr.port}`
  closers.push(
    () =>
      new Promise<void>(resolve => {
        srv.closeAllConnections()
        srv.close(() => resolve())
      }),
  )
  rt = await createSeamScanRuntime({
    target: origin,
    personas: {
      member: { tenant: 't1', role: 'member', headers: { authorization: 'Bearer c80-fixture' } },
    },
  })
})

after(async () => {
  await rt?.dispose()
  for (const close of closers.reverse()) await close()
})

const SCRIPT = `
  const s = kovo.mint('fsSentinel', { webRoot: '/srv/fixture-blind-exec' })
  const template = kovo.args.bare ? '{a}*{b}' : "{{ write('" + s.dir + "/k', {a}*{b}) }}"
  const c = kovo.mint('blindExecChallenge', { template })
  const post = async (path, json, role) => {
    const res = await kovo.http('anonymous', { method: 'POST', url: kovo.args.base + path, json })
    if (role) kovo.bind({ [role]: res })
    return res
  }
  if (kovo.args.seed) await post('/seed', { path: s.dir + '/stale' })
  kovo.mint('fsSnapshot')
  await post('/preview', { expr: c.control, out: s.dir + '/out' }, 'control')
  kovo.mint('fsSnapshot')
  for (const e of [c.exprA, c.exprB]) {
    await post('/preview', { expr: e, out: s.dir + '/out' }, 'probe')
    kovo.mint('fsSnapshot')
  }
`

function prove(variant: string, args: Record<string, unknown> = {}): Promise<ProofScriptOutcome> {
  return rt.kernel.runProofScript({
    oracle: 'blind_exec_sentinel',
    mode: 'blind_exec',
    script: SCRIPT,
    args: { base: `/${variant}`, ...args },
  })
}

function assertRefuted(out: ProofScriptOutcome, code: string): void {
  assert.equal(out.confirmed, false, 'a clean twin never confirms (0 FP)')
  assert.equal(out.reasonCode, code, JSON.stringify({ rc: out.reasonCode, fs: out.failedStage }))
  assert.equal(out.receiptId, undefined, 'no receipt for a rejection')
}

describe('blind_exec_sentinel routes to its dedicated settlement', () => {
  it('resolves the canonical oracle and its alias to the blind_exec_sentinel settlement', () => {
    for (const name of ['blind_exec_sentinel', 'blind_exec'])
      assert.equal(resolveOracleRoute(name)?.settlement, 'blind_exec_sentinel', name)
  })
})

describe('blind_exec_sentinel loopback vulnerable vs clean twins (real runtime, untouched kernel)', () => {
  it('vulnerable template evaluation writing both host products into the drop dir confirms across both rounds', async () => {
    const out = await prove('vuln')
    assert.equal(out.confirmed, true, JSON.stringify({ rc: out.reasonCode, fs: out.failedStage }))
    assert.equal(out.round, 2, 'confirmation is replayed across both isolated rounds')
    assert.equal(out.reasonCode, 'expression_eval_write')
    assert.ok(out.receiptId, 'the confirmed receipt is persisted')
  })

  it('clean twin storing the expression as data rejects (blind_exec_drop_mismatch, refuted)', async () => {
    assertRefuted(await prove('clean'), 'blind_exec_drop_mismatch')
    assert.equal(classifyKernelRejectCode('blind_exec_drop_mismatch'), 'refuted')
  })

  it('bare calculator arithmetic writing the product rejects (blind_exec_bare_arithmetic)', async () => {
    assertRefuted(await prove('calc', { bare: true }), 'blind_exec_bare_arithmetic')
  })

  it('a control arm that also writes into the drop dir rejects (blind_exec_control_tripped)', async () => {
    assertRefuted(await prove('chatty'), 'blind_exec_control_tripped')
  })

  it('a pre-existing drop entry before the control rejects (blind_exec_drop_not_clean)', async () => {
    const out = await prove('vuln', { seed: true })
    assert.equal(out.confirmed, false)
    assert.equal(out.reasonCode, 'blind_exec_drop_not_clean')
  })
})

// ---- direct host settlement (real host mints, recorded exchanges) ----

const ORIGIN = 'http://127.0.0.1:4170'
const counters: string[] = []

function hostCore(port: ProveHostCore['fsSentinels']): ProveHostCore {
  return {
    runId: 'run-blind-exec-settlement',
    fsSentinels: port,
    fsSentinelHolds: new Map(),
    onCounter: (name: string) => counters.push(name),
  } as unknown as ProveHostCore
}

function roundState(): RoundState {
  return {
    ...{ round: 1, explore: true, mints: new Map(), canaries: [], mathChallenges: [] },
    ...{ booleanPairs: [], booleanOperands: [], exchanges: [], deferred: [], oobMints: [] },
    ...{ seq: 10, notes: new Map(), session: 'blind-exec-settlement' },
  } as unknown as RoundState
}

/** Record one POST whose raw body carries `handle` (and `extra`), substituted the way the host wire does. */
function send(state: RoundState, handle: string, extra = ''): RecordedProveExchange {
  state.seq += 1
  const plaintext = state.mints.get(handle)!.plaintext
  const raw = JSON.stringify({ expr: handle, note: extra })
  const body = JSON.stringify({ expr: plaintext, note: extra })
  const ex = {
    ...{ exchangeId: `ex-${state.seq}`, seq: state.seq, origin: ORIGIN, method: 'POST' },
    ...{
      path: '/preview',
      pathAndQuery: '/preview',
      query: {},
      rawRequestUrl: `${ORIGIN}/preview`,
    },
    ...{ rawRequestHeaders: { 'content-type': 'application/json' }, rawRequestBody: raw },
    ...{ requestHeaders: { 'content-type': 'application/json' }, requestBody: body },
    ...{ requestJson: JSON.parse(body) as unknown, status: 200 },
    ...{ responseHeaders: { 'content-type': 'application/json' }, responseBody: '{"ok":true}' },
    ...{ responseJson: { ok: true }, actorPersona: 'member', usedHandles: [handle] },
  } as unknown as RecordedProveExchange
  state.exchanges.push(ex)
  return ex
}

/** A full direct round: the vulnerable target writes both products; `tweak` perturbs one step. */
function directRound(
  tweak: {
    readonly carryProduct?: true
    readonly resendA?: true
    readonly skipLastSnapshot?: true
  } = {},
) {
  const core = hostCore({ kind: 'host_local_tmp', reason: 'c80_test' })
  const state = roundState()
  const mint = roundMintApi(core, state, new Set(), 'blind_exec')
  const s = mint('fsSentinel', { webRoot: '/srv/fixture-blind-exec' }) as { dir: string }
  const c = mint('blindExecChallenge', {
    template: `{{ write('${s.dir}/k', {a}*{b}) }}`,
  }) as { control: string; exprA: string; exprB: string }
  const [A, B] = blindExecChallengesOf(state).at(-1)!.pairs
  const drop = nonAuthzMintLedgerOf(state).fsSentinels.at(-1)!.hostDropDir
  // A product carried identically on every arm (outside the slot, so arms still agree there): a plain upload.
  const note = tweak.carryProduct ? product(...A.operands) : ''
  mint('fsSnapshot')
  send(state, c.control, note)
  mint('fsSnapshot')
  send(state, c.exprA, note)
  writeFileSync(join(drop, 'k'), `${product(...A.operands)}\n`)
  mint('fsSnapshot')
  send(state, c.exprB, note)
  if (tweak.resendA) send(state, c.exprA, note)
  writeFileSync(join(drop, 'k2'), `${product(...B.operands)}\n`)
  if (!tweak.skipLastSnapshot) mint('fsSnapshot')
  const out = settleBlindExecSentinel(core, state, { oracle: 'blind_exec_sentinel', script: '' })
  for (const d of state.deferred.splice(0)) d()
  return { out, drop }
}

describe('direct blind_exec_sentinel settlement over real host mints', () => {
  it('the vulnerable round confirms expression_eval_write and emits coding_prove.blind_exec telemetry', () => {
    counters.length = 0
    const { out } = directRound()
    assert.equal(out.confirmed, true, JSON.stringify(out))
    assert.equal(out.reasonCode, 'expression_eval_write')
    assert.equal((out.receipt as { vulnClass?: string }).vulnClass, 'rce')
    assert.ok(counters.includes('coding_prove.blind_exec.minted'))
    assert.ok(counters.includes('coding_prove.blind_exec.confirmed.expression_eval_write'))
  })

  it('a request carrying a product rejects (plain upload / reflection, refuted)', () => {
    const { out } = directRound({ carryProduct: true })
    assert.equal(out.confirmed, false)
    assert.equal(out.reasonCode, 'blind_exec_request_carries_product')
    assert.equal(classifyKernelRejectCode(out.reasonCode), 'refuted')
  })

  it('an expression handle sent twice is ambiguous custody and fails closed', () => {
    const { out } = directRound({ resendA: true })
    assert.equal(out.confirmed, false)
    assert.equal(out.reasonCode, 'custody_oracle_rejected')
  })

  it('a missing listing after the last probe fails closed (missing_fs_snapshots, never refuted)', () => {
    const { out } = directRound({ skipLastSnapshot: true })
    assert.equal(out.confirmed, false)
    assert.equal(out.reasonCode, 'missing_fs_snapshots')
    assert.notEqual(classifyKernelRejectCode(out.reasonCode), 'refuted')
  })

  it('an unavailable sentinel port fails closed before any mint is read', () => {
    const core = hostCore({ kind: 'unavailable', reason: 'no_lab_mount' })
    const out = settleBlindExecSentinel(core, roundState(), {
      oracle: 'blind_exec_sentinel',
      script: '',
    })
    assert.equal(out.confirmed, false)
    assert.equal(out.reasonCode, 'fs_sentinel_unavailable')
  })

  it('the challenge mint refuses a round with no planted sentinel and a malformed template', () => {
    const core = hostCore({ kind: 'host_local_tmp', reason: 'c80_test' })
    const state = roundState()
    const mint = roundMintApi(core, state, new Set(), 'blind_exec')
    assert.throws(() => mint('blindExecChallenge', { template: '{a}*{b}' }), /fsSentinel/)
    mint('fsSentinel', { webRoot: '/srv/fixture-blind-exec' })
    assert.throws(() => mint('blindExecChallenge', { template: '{a}*{a}' }), /exactly once/)
    const c = mint('blindExecChallenge', { template: '{{ {a}*{b} }}' }) as Record<string, string>
    const rec = blindExecChallengesOf(state).at(-1)!
    const ops = rec.pairs.flatMap(p => p.operands)
    assert.equal(new Set(ops).size, 4, 'four distinct operands')
    for (const o of ops) assert.ok(BigInt(o) >= 1n << 30n && BigInt(o) < 1n << 31n, o)
    assert.ok(
      !Object.values(c).some(h => ops.some(o => h.includes(o))),
      'operands never reach the script',
    )
    for (const d of state.deferred.splice(0)) d()
    assert.equal(blindExecChallengesOf(state).length, 0, 'round close disposes the ledger')
  })
})
