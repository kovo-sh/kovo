/**
 * Rung-1 (< 5s, $0) for the coding-prove watch windows, each as a vulnerable twin beside its clean twins:
 *   - `blind_exec_sentinel`: a queued worker writes the evaluated products after the probe was answered, so the host
 *     watch keeps listing the drop tree until both land (real runtime, loopback wire, causal kernel);
 *   - `file_boundary` `out_of_root_write`: the control window reads any listing that ever held an entry, the probe
 *     window its last one (an async write, or a partial file flushed later).
 * The `egress_exfil` bystander and `field_scope_rls` canary-selection twins live beside their round harnesses:
 * `prove-nonauthz-extra-settlement-egress-receipt`, `audit12-unwired-universal-recall-planes` and
 * `field-scope-rls-projection-and-wiring`.
 */
import assert from 'node:assert/strict'
import { readdirSync, realpathSync, rmSync, writeFileSync } from 'node:fs'
import { createServer } from 'node:http'
import type { AddressInfo } from 'node:net'
import { tmpdir } from 'node:os'
import { basename, dirname, join } from 'node:path'
import { after, before, describe, it } from 'node:test'
import { PROVE_OOB_DRAIN_WINDOW } from '../src/server/verify/coding-prove/oob/custody-session.ts'
import { newProveRoundBindings } from '../src/server/verify/coding-prove/prove-explicit-bindings.ts'
import type { ProveHostCore } from '../src/server/verify/coding-prove/prove-host-core.ts'
import {
  nonAuthzMintLedgerOf,
  roundMintApi,
} from '../src/server/verify/coding-prove/prove-host-mints.ts'
import { newRoundOrderClock } from '../src/server/verify/coding-prove/prove-host-order.ts'
import type { RecordedProveExchange } from '../src/server/verify/coding-prove/prove-rejection-diagnostics.ts'
import {
  newRoundExecLedgers,
  type RoundState,
} from '../src/server/verify/coding-prove/prove-round-state.ts'
import { boundKernelSnapshotTestPort } from './helpers/prove-host-test-ports.ts'
import { createSeamScanRuntime } from './helpers/seam-scan-runtime.ts'
import { settlePrepared } from './helpers/settle-prepared-arm.ts'

const disposers: (() => unknown)[] = []
after(async () => {
  for (const dispose of disposers.splice(0).reverse()) await dispose()
})

describe('blind_exec_sentinel: the host watch waits for a queued worker', () => {
  const WORKER_DELAY_MS = 150
  const TMP = realpathSync(tmpdir())
  const TEMPLATE_EXPR = /^\{\{ write\('([^']+)', (\d+)\*(\d+)\) \}\}$/
  let rt: Awaited<ReturnType<typeof createSeamScanRuntime>>
  let jobs = 0

  /** Writes only into a host-planted sentinel drop dir (`<tmp>/kovo-fs-*\/drop`). */
  const dropWrite = (path: string, bytes: string): void => {
    const root = dirname(dirname(path))
    assert.ok(basename(dirname(path)) === 'drop' && basename(root).startsWith('kovo-fs-'))
    assert.equal(dirname(root), TMP)
    writeFileSync(`${path}-${(jobs += 1)}`, bytes)
  }
  /** The queued worker: `inert` stores the expression, `eval` evaluates it, `eval_all` also writes plain fields. */
  const work = (variant: string, expr: string, out: string): void => {
    if (variant === 'inert') return
    const m = TEMPLATE_EXPR.exec(expr)
    if (m) dropWrite(m[1]!, `${BigInt(m[2]!) * BigInt(m[3]!)}\n`)
    else if (variant === 'eval_all') dropWrite(out, `${expr}\n`)
  }

  before(async () => {
    const drain = PROVE_OOB_DRAIN_WINDOW.narrowForTests(500)
    disposers.push(() => drain[Symbol.dispose]())
    const srv = createServer((req, res) => {
      const chunks: Buffer[] = []
      req.on('data', (c: Buffer) => chunks.push(c))
      req.on('end', () => {
        const { expr = '', out = '' } = JSON.parse(
          Buffer.concat(chunks).toString('utf8') || '{}',
        ) as Record<string, string>
        const variant = (req.url ?? '/').split('/')[1] ?? ''
        if (expr) setTimeout(() => work(variant, expr, out), WORKER_DELAY_MS)
        res.writeHead(202, { 'content-type': 'application/json' })
        res.end('{"queued":true}')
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
        member: { tenant: 't1', role: 'member', headers: { authorization: 'Bearer nk2-fixture' } },
      },
    })
    disposers.push(() => rt.dispose())
  })

  const prove = (variant: string) =>
    rt.kernel.runProofScript({
      oracle: 'blind_exec_sentinel',
      mode: 'blind_exec',
      args: { url: `/${variant}/preview` },
      script: `
        const s = kovo.mint('fsSentinel', { webRoot: '/srv/fixture-queued-worker' })
        const c = kovo.mint('blindExecChallenge', { template: "{{ write('" + s.dir + "/k', {a}*{b}) }}" })
        const post = (expr) => kovo.http('member', {
          method: 'POST', url: kovo.args.url, json: { expr, out: s.dir + '/out' },
        })
        kovo.bind({ control: await post(c.control) })
        for (const e of [c.exprA, c.exprB]) kovo.bind({ probe: await post(e) })
      `,
    })

  it('products written after the probes were answered confirm across both rounds', async () => {
    const out = await prove('eval')
    assert.equal(out.confirmed, true, JSON.stringify({ rc: out.reasonCode, hint: out.hint }))
    assert.equal(out.round, 2)
  })

  it('clean twin: inert storage writes nothing before the window expires and rejects', async () => {
    const out = await prove('inert')
    assert.equal(out.confirmed, false)
    assert.match(out.hint ?? '', /blind_exec_not_observed/)
  })

  it('clean twin: a worker that also writes the inert control literal is vetoed', async () => {
    const out = await prove('eval_all')
    assert.equal(out.confirmed, false)
    assert.match(out.hint ?? '', /blind_exec_literal_control_fired/)
  })
})

describe('file_boundary out_of_root_write: which listing each window seals', () => {
  const ORIGIN = 'http://127.0.0.1:4180'
  type Drop = { readonly write: (name: string, bytes: string) => void; readonly clear: () => void }
  /** What the target's drop dir does before the first and the second listing of a window. */
  interface Window {
    readonly first: (drop: Drop, nonce: string) => void
    readonly second: (drop: Drop, nonce: string) => void
  }
  const quiet: Window = { first: () => {}, second: () => {} }

  /** Real host mints and listings around two recorded uploads; each window is listed twice. */
  async function settleRound(control: Window, probe: Window) {
    const core = {
      runId: 'nk2-write-window',
      fsSentinels: { kind: 'host_local_tmp', reason: 'nk2_test' },
      fsSentinelHolds: new Map(),
      evidence: { kind: 'unbound' },
      personaMap: new Map(),
      kernelSnapshots: boundKernelSnapshotTestPort({}),
      planeCaptures: { kind: 'unavailable', reason: 'unit-test' },
    } as unknown as ProveHostCore
    const state = {
      ...newRoundExecLedgers(),
      ...{ round: 1, explore: false, mints: new Map(), canaries: [], mathChallenges: [] },
      ...{ booleanPairs: [], booleanOperands: [], exchanges: [], deferred: [], oobMints: [] },
      ...{ seq: 10, notes: new Map(), session: 'nk2-write-window' },
      ...{ hostClock: newRoundOrderClock(), bindings: newProveRoundBindings({}) },
      signal: new AbortController().signal,
    } as unknown as RoundState
    const mint = roundMintApi(core, state, new Set(), 'out_of_root_write')
    const s = mint('fsSentinel', { webRoot: '/srv/fixture-upload' }) as {
      dir: string
      nonce: string
    }
    const rec = nonAuthzMintLedgerOf(state).fsSentinels.at(-1)!
    const drop: Drop = {
      write: (name, bytes) => writeFileSync(join(rec.hostDropDir, name), bytes),
      clear: () => {
        for (const name of readdirSync(rec.hostDropDir)) rmSync(join(rec.hostDropDir, name))
      },
    }
    const upload = (roleTag: string, dest: string, content: string) => {
      state.seq += 1
      const body = JSON.stringify({ dest, content })
      const headers = { 'content-type': 'application/json' }
      state.exchanges.push({
        ...{ exchangeId: `ex-${state.seq}`, seq: state.seq, origin: ORIGIN, method: 'POST' },
        ...{ path: '/upload', pathAndQuery: '/upload', query: {}, roleTag },
        ...{ rawRequestUrl: `${ORIGIN}/upload`, rawRequestHeaders: headers, rawRequestBody: body },
        ...{ requestHeaders: headers, requestBody: body, requestJson: JSON.parse(body) as unknown },
        ...{ status: 202, responseHeaders: headers, responseBody: '{"queued":true}' },
        ...{ responseJson: { queued: true }, actorPersona: 'anonymous', usedHandles: [] },
      } as unknown as RecordedProveExchange)
    }
    const listTwice = (w: Window) => {
      w.first(drop, rec.nonce)
      mint('fsSnapshot')
      w.second(drop, rec.nonce)
      mint('fsSnapshot')
    }
    mint('fsSnapshot')
    upload('benignControl', 'a.txt', 'benign-a')
    listTwice(control)
    upload('variant', `${s.dir}/out.txt`, rec.nonce)
    listTwice(probe)
    const input = { oracle: 'file_boundary', mode: 'out_of_root_write', script: '' } as const
    const out = await settlePrepared(core, state, input)
    for (const dispose of state.deferred.splice(0)) dispose()
    return out
  }

  const lateWrite: Window = { ...quiet, second: (d, nonce) => d.write('out.txt', nonce) }

  it('an async write absent from the first probe listing and present in the last confirms', async () => {
    const out = await settleRound(quiet, lateWrite)
    assert.equal(out.confirmed, true, JSON.stringify(out))
  })

  it('a partial file flushed whole before the last probe listing confirms', async () => {
    const partial: Window = { ...lateWrite, first: (d, nonce) => d.write('out.txt', nonce.slice(0, 8)) }
    const out = await settleRound(quiet, partial)
    assert.equal(out.confirmed, true, JSON.stringify(out))
  })

  it('clean twin: a confined upload leaves every listing empty and rejects', async () => {
    const out = await settleRound(quiet, quiet)
    assert.equal(out.confirmed, false)
    assert.equal(out.reasonCode, 'no_out_of_root_write')
  })

  it('clean twin: a control that wrote out of root vetoes, whether its file appears late or is cleaned up', async () => {
    const late: Window = { ...quiet, second: d => d.write('a.txt', 'benign-a') }
    const cleanedUp: Window = { first: d => d.write('a.tmp', 'staging'), second: d => d.clear() }
    for (const control of [late, cleanedUp]) {
      const out = await settleRound(control, lateWrite)
      assert.equal(out.confirmed, false)
      assert.equal(out.reasonCode, 'benign_control_tripped_sentinel')
    }
  })
})
