/**
 * Rung-1 (<5s, $0, council c80 S-A; P2-2B-Pre-1 causal cutover): `blind_exec_sentinel` settles end to end through the
 * REAL runtime (`createSeamScanRuntime` -> `CodingProveHost` -> `kovo.mint('blindExecChallenge')` -> broker -> loopback
 * wire -> `preparations/blind-exec-sentinel.ts` -> its builder -> `prove-causal-blind-exec-producer.ts` -> `kernel.evaluateCausalProof`
 * `family: 'blind_exec'`), across both isolated proof rounds.
 *
 * The `127.0.0.1` fixture evaluates one toy template-expression shape (never arbitrary code) and writes the value into
 * the host-planted sentinel drop dir only (paths are confined to the host temp `kovo-fs-*` trees):
 *   - vuln: the template expression is evaluated and its value written; the inert control writes nothing -> CONFIRMS.
 *   - seeded: a stale unrelated entry sits in the drop dir before the control -> still CONFIRMS (only fresh host
 *     products credit; a stale file is no evidence either way).
 *   - clean: the expression is stored as data, nothing is written -> `causal_effect_unwitnessed`.
 *   - calc: a by-design calculator field evaluates bare `a*b` into a sibling output path -> `causal_boundary_uncontrolled`.
 *   - echo: every request's raw field (the control literal too) is logged into the drop dir ->
 *     `causal_boundary_uncontrolled` (the literal control fired).
 *   - shell: the 64-bit-safe slots in `$((...))`, evaluated by the real `/bin/sh` -> CONFIRMS; `shell-literal` writes the
 *     same expression unevaluated -> `causal_effect_unwitnessed`.
 *   - withheld: the product lands beside an entry the host may not retain -> `causal_effect_unwitnessed`, naming it.
 * Direct host-settlement pins (real host mints, recorded exchanges): a handle sent twice, a round with no host fact log
 * and an unavailable sentinel port all fail closed; the mint draws 96-bit operands and refuses a script control.
 */
import assert from 'node:assert/strict'
import { execFileSync } from 'node:child_process'
import { createHash } from 'node:crypto'
import { realpathSync, writeFileSync } from 'node:fs'
import { createServer, type IncomingMessage, type ServerResponse } from 'node:http'
import { tmpdir } from 'node:os'
import { basename, dirname, join } from 'node:path'
import { after, before, describe, it, mock } from 'node:test'
import { createSeamScanRuntime } from './helpers/seam-scan-runtime.ts'
import { testProveHostCore } from './helpers/prove-host-test-ports.ts'
import { settlePrepared } from './helpers/settle-prepared-arm.ts'
import { HostFactLog } from '../src/server/host-fact-log.ts'
import type { WireBindingHmac } from '../src/server/core/ports/kernel-host-ports.ts'
import type { ProofScriptOutcome } from '../src/server/core/ports/kovo-scan-runtime.ts'
import { blindExecChallengesOf } from '../src/server/verify/coding-prove/prove-blind-exec-mints.ts'
import { unwrapOrThrow } from '../src/server/core/fx/result.ts'
import { mintLabFsSentinel, removeLabFsSentinel } from '../src/server/runtime/lab/oss-onboarder.ts'
import { markerOnHost } from '../src/server/verify/coding-prove/prove-fork-sentinel.ts'
import { labFsSentinelPortOf } from '../src/server/verify/coding-prove/prove-host-ports.ts'
import { On } from '../src/server/verify/coding-prove/prove-round-universe-machine.ts'
import { enterScopeCopy } from './helpers/round-universes.ts'
import type { ProveHostCore } from '../src/server/verify/coding-prove/prove-host-core.ts'
import {
  nonAuthzMintLedgerOf,
  roundMintApi,
} from '../src/server/verify/coding-prove/prove-host-mints.ts'
import type { RecordedProveExchange } from '../src/server/verify/coding-prove/prove-rejection-diagnostics.ts'
import {
  newRoundExecLedgers,
  type RoundState,
} from '../src/server/verify/coding-prove/prove-round-state.ts'
import { PROVE_OOB_DRAIN_WINDOW } from '../src/server/verify/coding-prove/oob/custody-session.ts'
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
const WITHHELD_BYTES = Buffer.from([0xff, 0xfe, 0x00])
const product = (a: string, b: string): string => (BigInt(a) * BigInt(b)).toString()

async function readJson(req: IncomingMessage): Promise<Record<string, string>> {
  const chunks: Buffer[] = []
  for await (const c of req) chunks.push(c as Buffer)
  return JSON.parse(Buffer.concat(chunks).toString('utf8') || '{}') as Record<string, string>
}

/** The silent clean twin waits 200 ms for an async product instead of the production 15 s (restored in `after`). */
const drainWindow = PROVE_OOB_DRAIN_WINDOW.narrowForTests(200)

/** The one shell command the fixture runs: three joined products into one file. Anything else is refused. */
const SHELL_EXPR =
  /^; echo (\$\(\( \d+ \* \d+ \)\)\$\(\( \d+ \* \d+ \)\)\$\(\( \d+ \* \d+ \)\)) > (\/[\w./-]+)$/

let echoSeq = 0
const HANDLERS: Readonly<Record<string, (body: Record<string, string>) => void>> = {
  vuln: ({ expr = '' }) => {
    const m = TEMPLATE_EXPR.exec(expr)
    if (m) dropWrite(m[1]!, `${product(m[2]!, m[3]!)}\n`)
  },
  // The value inside a longer rendered page: past the bare product's length, within the host's retained bytes.
  page: ({ expr = '' }) => {
    const m = TEMPLATE_EXPR.exec(expr)
    if (m) dropWrite(m[1]!, `<p>${'rendered '.repeat(20)}${product(m[2]!, m[3]!)}</p>\n`)
  },
  clean: () => {},
  shell: ({ expr = '' }) => {
    const m = SHELL_EXPR.exec(expr)
    if (m) dropWrite(m[2]!, execFileSync('/bin/sh', ['-c', `echo ${m[1]!}`], { encoding: 'utf8' }))
  },
  'shell-literal': ({ expr = '' }) => {
    const m = SHELL_EXPR.exec(expr)
    if (m) dropWrite(m[2]!, `${m[1]!}\n`)
  },
  // The evaluated write lands beside an entry whose bytes the host never retains.
  withheld: body => {
    HANDLERS.vuln!(body)
    if (body.expr?.startsWith('{{')) writeFileSync(`${body.out ?? ''}.bin`, WITHHELD_BYTES)
  },
  calc: ({ expr = '', out = '' }) => {
    const m = /^(\d+)\*(\d+)$/.exec(expr)
    if (m) dropWrite(out, `${product(m[1]!, m[2]!)}\n`)
  },
  // Logs every plain (non-template) field value verbatim beside the evaluated output: the control literal lands too.
  echo: body => {
    HANDLERS.vuln!(body)
    const expr = body.expr ?? ''
    if (!expr.startsWith('{{')) dropWrite(`${body.out ?? ''}-${(echoSeq += 1)}`, `${expr}\n`)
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
  drainWindow[Symbol.dispose]()
  await rt?.dispose()
  for (const close of closers.reverse()) await close()
})

const SCRIPT = `
  const s = kovo.mint('fsSentinel', { webRoot: '/srv/fixture-blind-exec' })
  const shell = '; echo $(( {a1} * {b1} ))$(( {a2} * {b2} ))$(( {a3} * {b3} )) > ' + s.dir + '/k'
  const template = kovo.args.shell ? shell : kovo.args.bare ? '{a}*{b}' : "{{ write('" + s.dir + "/k', {a}*{b}) }}"
  const c = kovo.mint('blindExecChallenge', { template })
  const post = (path, json) => kovo.user('member').fetch(kovo.args.base + path, { method: 'POST', json })
  const preview = expr => post('/preview', { expr, out: s.dir + '/out' })
  if (kovo.args.seed) await post('/seed', { path: s.dir + '/stale' })
  kovo.mint('fsSnapshot')
  await kovo.control(() => preview(c.control))
  kovo.mint('fsSnapshot')
  await preview(c.exprA)
  kovo.mint('fsSnapshot')
  await kovo.probe(() => preview(c.exprB))
  kovo.mint('fsSnapshot')
`

function prove(variant: string, args: Record<string, unknown> = {}): Promise<ProofScriptOutcome> {
  return rt.kernel.runProofScript({
    oracle: 'blind_exec_sentinel',
    mode: 'blind_exec',
    script: SCRIPT,
    args: { base: `/${variant}`, ...args },
  })
}

/** A clean twin's rejection: the kernel's causal code plus the exact UNSAT locus it relayed. */
function assertRefuted(out: ProofScriptOutcome, code: string, locus: string): void {
  assert.equal(out.confirmed, false, 'a clean twin never confirms (0 FP)')
  assert.equal(out.reasonCode, code, JSON.stringify({ rc: out.reasonCode, hint: out.hint }))
  assert.ok(out.hint?.includes(`(${locus})`), JSON.stringify(out.hint))
  assert.equal(out.receiptId, undefined, 'no receipt for a rejection')
}

describe('blind_exec_sentinel routes to its dedicated settlement', () => {
  it('resolves the canonical oracle and its alias to the blind_exec_sentinel settlement', () => {
    for (const name of ['blind_exec_sentinel', 'blind_exec'])
      assert.equal(resolveOracleRoute(name)?.settlement, 'blind_exec_sentinel', name)
  })
})

function assertConfirmed(out: ProofScriptOutcome): void {
  assert.equal(out.confirmed, true, JSON.stringify({ rc: out.reasonCode, hint: out.hint }))
  assert.equal(out.round, 2, 'confirmation is replayed across both isolated rounds')
  assert.equal(out.reasonCode, 'expression_eval_write')
  assert.ok(out.receiptId, 'the confirmed receipt is persisted')
}

describe('blind_exec_sentinel loopback vulnerable vs clean twins (real runtime, causal kernel)', () => {
  it('vulnerable template evaluation writing both host products into the drop dir confirms across both rounds', async () => {
    assertConfirmed(await prove('vuln'))
  })

  it('a stale unrelated drop entry before the control does not block the fresh host products', async () => {
    assertConfirmed(await prove('vuln', { seed: true }))
  })

  it('clean twin storing the expression as data rejects (causal_effect_unwitnessed, never refuted)', async () => {
    const captured = () => rt.counters()['kis.projector.blind_exec_captured'] ?? 0
    const before = captured()
    const out = await prove('clean')
    assert.equal(captured() - before, 2, 'both rejected pairs reach the causal KIS codec')
    assertRefuted(out, 'causal_effect_unwitnessed', 'primitive:blind_exec_not_observed')
    assert.notEqual(classifyKernelRejectCode(out.reasonCode ?? ''), 'refuted')
  })

  it('a product inside a longer rendered file confirms across both rounds', async () => {
    assertConfirmed(await prove('page'))
  })

  it('the 64-bit-safe slots evaluated by a real POSIX shell confirm across both rounds', async () => {
    assertConfirmed(await prove('shell', { shell: true }))
  })

  it('clean twin writing the shell expression unevaluated rejects', async () => {
    assertRefuted(
      await prove('shell-literal', { shell: true }),
      'causal_effect_unwitnessed',
      'primitive:blind_exec_not_observed',
    )
  })

  it('a withheld drop entry rejects, and the rejection names the entry and the reason', async () => {
    const out = await prove('withheld')
    assertRefuted(out, 'causal_effect_unwitnessed', 'primitive:blind_exec_observation_truncated')
    assert.match(out.hint ?? '', /could not read whole: non_utf8: "out\.bin"/)
  })

  it('bare calculator arithmetic writing the product rejects (causal_boundary_uncontrolled)', async () => {
    assertRefuted(
      await prove('calc', { bare: true }),
      'causal_boundary_uncontrolled',
      'adapter:bare_arithmetic',
    )
  })

  it('a target logging the control literal into the drop dir rejects (causal_boundary_uncontrolled)', async () => {
    assertRefuted(
      await prove('echo'),
      'causal_boundary_uncontrolled',
      'primitive:blind_exec_literal_control_fired',
    )
  })
})

// ---- direct host settlement (real host mints, recorded exchanges) ----

const ORIGIN = 'http://127.0.0.1:4170'
const counters: string[] = []

function hostCore(port: ProveHostCore['fsSentinels']): ProveHostCore {
  return testProveHostCore({
    runId: 'run-blind-exec-settlement',
    fsSentinels: port,
    onCounter: name => counters.push(name),
  })
}

function roundState(): RoundState {
  return {
    ...newRoundExecLedgers(),
    ...{ round: 1, explore: true, mints: new Map(), canaries: [], mathChallenges: [] },
    ...{ booleanPairs: [], booleanOperands: [], exchanges: [], deferred: [], oobMints: [] },
    ...{ seq: 10, notes: new Map(), session: 'blind-exec-settlement' },
    signal: new AbortController().signal,
  } as unknown as RoundState
}

/** Record one POST whose raw body carries `handle`, substituted the way the host wire does. */
function send(state: RoundState, handle: string): RecordedProveExchange {
  state.seq += 1
  const plaintext = state.mints.get(handle)!.plaintext
  const raw = JSON.stringify({ expr: handle })
  const body = JSON.stringify({ expr: plaintext })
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
async function directRound(tweak: { readonly resendA?: true } = {}) {
  const core = hostCore({ kind: 'host_local_tmp', reason: 'c80_test' })
  const state = roundState()
  const mint = roundMintApi(core, state, new Set(), 'blind_exec')
  const s = mint('fsSentinel', { webRoot: '/srv/fixture-blind-exec' }) as { dir: string }
  const c = mint('blindExecChallenge', {
    template: `{{ write('${s.dir}/k', {a}*{b}) }}`,
  }) as { control: string; exprA: string; exprB: string }
  const [A, B] = blindExecChallengesOf(state).at(-1)!.pairs
  const drop = nonAuthzMintLedgerOf(state).fsSentinels.at(-1)!.dir
  send(state, c.control)
  send(state, c.exprA)
  writeFileSync(join(drop, 'k'), `${A.evaluated}\n`)
  send(state, c.exprB)
  if (tweak.resendA) send(state, c.exprA)
  writeFileSync(join(drop, 'k2'), `${B.evaluated}\n`)
  const out = await settlePrepared(core, state, {
    oracle: 'blind_exec_sentinel',
    script: '',
  })
  for (const d of state.deferred.splice(0)) d()
  return { out, drop }
}

/** The one credential every direct send carries, as the broker's vault seals it. */
const MEMBER_ATOM = createHash('sha256').update('atom:member').digest('hex') as WireBindingHmac

/**
 * A direct vulnerable round whose sends are sealed on the host fact log, 30 / 20 / 10 ms before settlement. After every
 * drop listing the host is descheduled for `stallMs`: its clock has moved on by the time it reads what the listing held.
 */
async function stalledRound(
  stallMs: number,
  {
    port = { kind: 'host_local_tmp', reason: 'stall_test' } as ProveHostCore['fsSentinels'],
    /** What happens to the round between its closing listing and its judgement. */
    beforeJudged = (_state: RoundState): void => {},
  } = {},
) {
  const factLog = new HostFactLog()
  const recordedIds = new Set<string>()
  const core = {
    ...hostCore(port),
    evidence: { kind: 'recorded', factLog, recordedIds } as const,
  }
  const state = roundState()
  const mint = roundMintApi(core, state, new Set(), 'blind_exec')
  const s = mint('fsSentinel', { webRoot: '/srv/fixture-blind-exec' }) as { dir: string }
  const c = mint('blindExecChallenge', {
    template: `{{ write('${s.dir}/k', {a}*{b}) }}`,
  }) as { control: string; exprA: string; exprB: string }
  const rec = nonAuthzMintLedgerOf(state).fsSentinels.at(-1)!
  const settledAt = Date.now()
  for (const [handle, agoMs] of [
    [c.control, 30],
    [c.exprA, 20],
    [c.exprB, 10],
  ] as const) {
    const ex = send(state, handle)
    factLog.recordExchange({
      ...{ exchangeId: ex.exchangeId, method: ex.method, origin: ex.origin },
      ...{ pathAndQuery: ex.pathAndQuery, status: ex.status, actor: ex.actorPersona },
      ...{ requestHeaders: ex.requestHeaders, rawRequestBody: ex.requestBody ?? null },
      ...{ responseHeaders: ex.responseHeaders, rawResponseBody: ex.responseBody },
      ...{ startedAt: settledAt - agoMs, endedAt: settledAt - agoMs + 1 },
      wireAuthCustody: {
        wireCredentialAtoms: [{ carrier: 'header', name: 'authorization', valueHmac: MEMBER_ATOM }],
        setCookieTransitions: [],
        livenessAblatedAtomHmac: null,
        hostPersonaBinding: {
          kind: 'persona',
          personaHandle: ex.actorPersona,
          atomHmacs: [MEMBER_ATOM],
        },
      },
    })
    recordedIds.add(ex.exchangeId)
  }
  const [A, B] = blindExecChallengesOf(state).at(-1)!.pairs
  const { hostDir, entry } = unwrapOrThrow(
    markerOnHost(rec.place, { kind: 'lab' }).drop,
    () => new Error('a planted marker has a folder'),
  )
  writeFileSync(join(hostDir, entry, 'k'), `${A.evaluated}\n${B.evaluated}\n`)
  const realNow = Date.now.bind(Date)
  let stalledMs = 0
  const clock = mock.method(Date, 'now', () => realNow() + stalledMs)
  const listings = rec.snapshots
  Object.assign(listings, {
    push: (...taken: typeof listings): number => {
      stalledMs += stallMs
      return Array.prototype.push.apply(listings, taken)
    },
  })
  try {
    const input = { oracle: 'blind_exec_sentinel', script: '' }
    return await settlePrepared(core, state, input, () => beforeJudged(state))
  } finally {
    clock.mock.restore()
    for (const d of state.deferred.splice(0)) d()
  }
}

describe('direct blind_exec_sentinel settlement over real host mints', () => {
  for (const stallMs of [0, 1_000])
    it(`a host descheduled ${stallMs}ms after a drop listing still lists past the control window`, async () => {
      const out = await stalledRound(stallMs)
      assert.equal(out.confirmed, true, JSON.stringify(out))
    })

  describe('the folder was writable in the world the round is on', () => {
    const judged = (beforeJudged: (state: RoundState) => void) => {
      const mount = mintLabFsSentinel({ baseDir: tmpdir() })
      closers.push(async () => removeLabFsSentinel(mount))
      return stalledRound(0, { port: labFsSentinelPortOf(mount, 'unused'), beforeJudged })
    }
    const ownDir = { kind: 'private_write_dir', hostDir: '/srv/fork-1' } as const

    it('a round still on its copy, or that left it with listings, confirms', async () => {
      const still = await judged(({ fork }) => enterScopeCopy(fork, 'fork-1', ownDir))
      assert.equal(still.confirmed, true, JSON.stringify(still))
      const left = await judged(({ fork }) => {
        enterScopeCopy(fork, 'fork-1', ownDir)
        fork.send(On.ScopeForkEnded())
      })
      assert.equal(left.confirmed, true, JSON.stringify(left))
    })

    it('a copy without the folder confirms nothing, though the folder of the lab is writable', async () => {
      const out = await judged(({ fork }) => enterScopeCopy(fork, 'fork-1', { kind: 'not_armed' }))
      assert.equal(out.confirmed, false, JSON.stringify(out))
    })
  })

  it('a round without a host fact log fails closed before the kernel (no host-ms spans to seal)', async () => {
    counters.length = 0
    const { out } = await directRound()
    assert.equal(out.confirmed, false)
    assert.equal(out.reasonCode, 'custody_oracle_rejected')
    assert.match((out as { hint: string }).hint, /no host fact log/)
    assert.ok(counters.includes('coding_prove.blind_exec.minted'))
    assert.ok(counters.includes('coding_prove.blind_exec.rejected.custody_oracle_rejected'))
  })

  it('an expression handle sent twice is ambiguous custody and fails closed', async () => {
    const { out } = await directRound({ resendA: true })
    assert.equal(out.confirmed, false)
    assert.equal(out.reasonCode, 'custody_oracle_rejected')
    assert.match((out as { hint: string }).hint, /exactly one request/)
  })

  it('an unavailable sentinel port fails closed before any mint is read', async () => {
    const core = hostCore({ kind: 'unavailable', reason: 'no_lab_mount' })
    const out = await settlePrepared(core, roundState(), {
      oracle: 'blind_exec_sentinel',
      script: '',
    })
    assert.equal(out.confirmed, false)
    assert.equal(out.reasonCode, 'fs_sentinel_unavailable')
  })

  it('the challenge mint draws 96-bit operands, >= 128-bit products and a 128-bit host literal', () => {
    const core = hostCore({ kind: 'host_local_tmp', reason: 'c80_test' })
    const state = roundState()
    const mint = roundMintApi(core, state, new Set(), 'blind_exec')
    assert.throws(() => mint('blindExecChallenge', { template: '{a}*{b}' }), /fsSentinel/)
    mint('fsSentinel', { webRoot: '/srv/fixture-blind-exec' })
    assert.throws(() => mint('blindExecChallenge', { template: '{a}*{a}' }), /exactly once/)
    assert.throws(
      () => mint('blindExecChallenge', { template: '{{ {a}*{b} }}', control: 'hello' }),
      /unsupported option\(s\) control/,
    )
    const c = mint('blindExecChallenge', { template: '{{ {a}*{b} }}' }) as Record<string, string>
    const rec = blindExecChallengesOf(state).at(-1)!
    assert.ok(rec.channel.kind === 'fs_sentinel_drop', 'a planted sentinel keeps the drop channel')
    const ops = rec.pairs.flatMap(p => p.operands)
    assert.equal(new Set(ops).size, 4, 'four distinct operands')
    for (const o of ops) assert.ok(BigInt(o) >= 1n << 96n && BigInt(o) < 1n << 97n, o)
    for (const p of rec.pairs) {
      assert.equal(p.evaluated, product(p.operands[0]!, p.operands[1]!))
      assert.ok(BigInt(p.evaluated) >= 1n << 192n, 'a product above the 128-bit causal floor')
      assert.ok(
        !p.operands.some(o => p.evaluated.includes(o)),
        'operands disjoint from the product',
      )
    }
    assert.match(rec.controlLiteral, /^kovo-inert-[0-9a-f]{32}$/)
    assert.ok(
      !Object.values(c).some(h => ops.some(o => h.includes(o))),
      'operands never reach the script',
    )
    for (const d of state.deferred.splice(0)) d()
    assert.equal(blindExecChallengesOf(state).length, 0, 'round close disposes the ledger')
  })

  it('the drop channel takes the shell slots, and refuses 96-bit operands in $((...)) before any send', () => {
    const core = hostCore({ kind: 'host_local_tmp', reason: 'c80_test' })
    const state = roundState()
    const mint = roundMintApi(core, state, new Set(), 'blind_exec')
    mint('fsSentinel', { webRoot: '/srv/fixture-blind-exec' })
    const held = state.mints.size
    for (const template of ['echo $(({a}*{b}))', 'echo $(( 1 ))$(( ({a}) * {b} ))'])
      assert.throws(
        () => mint('blindExecChallenge', { template }),
        /overflows the 64-bit POSIX \$\(\(\.\.\.\)\).*\{a1\} \* \{b1\}.*python3/s,
      )
    for (const template of ['$(({a1}*{b1}))', '$(({a1}*{b1}))$(({a2}*{b2}))$(({a3}*{b3})) {a}'])
      assert.throws(() => mint('blindExecChallenge', { template }), /exactly once/)
    assert.equal(state.mints.size, held, 'a refused template mints nothing')
    mint('blindExecChallenge', { template: `echo $((1+1)); python3 -c 'print({a}*{b})'` })
    mint('blindExecChallenge', { template: 'echo $(({a1}*{b1}))$(({a2}*{b2}))$(({a3}*{b3}))' })
    const rec = blindExecChallengesOf(state).at(-1)!
    assert.equal(rec.channel.kind, 'fs_sentinel_drop')
    for (const p of rec.pairs) {
      assert.ok(p.entropyBits >= 128, 'the kernel host-minted floor')
      assert.equal(p.operands.length, 6)
      assert.ok(!p.operands.some(o => p.evaluated.includes(o)), 'fragments disjoint from the value')
      const shell = execFileSync('/bin/sh', ['-c', p.expr], { encoding: 'utf8' })
      assert.equal(shell, `${p.evaluated}\n`, 'POSIX 64-bit arithmetic yields the exact value')
      assert.match(p.evaluated, /^\d{57}$/)
    }
    for (const d of state.deferred.splice(0)) d()
  })
})
