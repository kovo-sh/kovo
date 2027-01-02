/**
 * Rung-1 (< 5s, $0) for the coding-prove watch windows, each as a vulnerable twin beside its clean twins:
 *   - `blind_exec_sentinel`: a queued worker writes the evaluated products after the probe was answered, so the host
 *     watch keeps listing the drop tree until both land (real runtime, loopback wire, causal kernel);
 *   - `file_boundary` `out_of_root_write`: both windows before the probe read any listing that ever held an entry, the
 *     probe window its latest strongest witness (an async write, or a partial file flushed later).
 * The `egress_exfil` bystander and `field_scope_rls` canary-selection twins live beside their round harnesses:
 * `prove-nonauthz-extra-settlement-egress-receipt`, `audit12-unwired-universal-recall-planes` and
 * `field-scope-rls-projection-and-wiring`.
 */
import assert from 'node:assert/strict'
import { existsSync, readdirSync, realpathSync, rmSync, writeFileSync } from 'node:fs'
import { createServer } from 'node:http'
import type { AddressInfo } from 'node:net'
import { tmpdir } from 'node:os'
import { basename, dirname, join, posix } from 'node:path'
import { after, before, describe, it } from 'node:test'
import type { RuntimeHttpRequest } from '../src/server/core/ports/kovo-scan-runtime.ts'
import { mintLabFsSentinel, removeLabFsSentinel } from '../src/server/runtime/lab/oss-onboarder.ts'
import { createCodingProveHost } from '../src/server/verify/coding-prove/index.ts'
import { PROVE_OOB_DRAIN_WINDOW } from '../src/server/verify/coding-prove/oob/custody-session.ts'
import { labFsSentinelPortOf } from '../src/server/verify/coding-prove/prove-host-ports.ts'
import { proveHostTestPorts } from './helpers/prove-host-test-ports.ts'
import { createSeamScanRuntime } from './helpers/seam-scan-runtime.ts'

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
        const post = (expr) => kovo.user('member').fetch(kovo.args.url, {
          method: 'POST', json: { expr, out: s.dir + '/out' },
        })
        await kovo.control(() => post(c.control))
        await post(c.exprA)
        await kovo.probe(() => post(c.exprB))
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
  type Target =
    | 'async'
    | 'partial_then_flush'
    | 'confined'
    | 'pre_control_quiet'
    | 'pre_control_cleaned_up'
    | 'control_late'
    | 'control_cleaned_up'
    | 'wrong_content_then_reaped'
    | 'nonce_then_reaped'

  /**
   * An upload target answering `202` before its worker ran: each request first drains the jobs earlier requests queued.
   * An exact replay of the variant (the one foreign request the kernel admits) thus advances the worker between two
   * listings of one window.
   */
  async function prove(target: Target) {
    const mount = mintLabFsSentinel({ baseDir: tmpdir() })
    disposers.push(() => removeLabFsSentinel(mount))
    const writeRoot = join(mount.hostDir, 'write')
    const inDropTree = (dest: string) =>
      join(writeRoot, posix.relative(mount.writeDir, posix.normalize(dest)))
    /** The live round's drop dir: the mount holds one sentinel tree at a time. */
    const stagingFile = () => {
      const [tree] = readdirSync(writeRoot).filter(name => name.startsWith('kovo-fs-'))
      assert.ok(tree, 'a sentinel tree is planted')
      return join(writeRoot, tree, 'drop', 'upload.tmp')
    }
    const queue: { readonly path: string; readonly run: () => void }[] = []
    const enqueueWrite = (path: string, bytes: string) =>
      queue.push({ path, run: () => writeFileSync(path, bytes) })
    /** A staging file the next request's drain removes again. */
    const stageThenReap = (bytes = 'staging'): void => {
      const path = stagingFile()
      writeFileSync(path, bytes)
      queue.push({ path, run: () => rmSync(path) })
    }
    const replaysBeforeControl =
      target === 'pre_control_quiet' || target === 'pre_control_cleaned_up'
    /** Probe deliveries per write nonce: a proof runs two rounds, each with its own nonce. */
    const deliveries = new Map<string, number>()
    const accept = (dest: string, content: string): void => {
      if (!posix.isAbsolute(dest)) {
        if (target === 'control_late') enqueueWrite(stagingFile(), 'staging')
        if (target === 'control_cleaned_up') stageThenReap()
        return
      }
      const delivery = (deliveries.get(content) ?? 0) + 1
      deliveries.set(content, delivery)
      if (target === 'confined') return
      if (target === 'wrong_content_then_reaped' || target === 'nonce_then_reaped') {
        if (delivery === 1) stageThenReap(target === 'nonce_then_reaped' ? content : 'staging')
        return
      }
      // The two replays before the control write no nonce: every later listing is that of a vulnerable write.
      if (replaysBeforeControl && delivery <= 2) {
        if (target === 'pre_control_cleaned_up' && delivery === 1) stageThenReap()
        return
      }
      const path = inDropTree(dest)
      if (target === 'partial_then_flush' && !existsSync(path))
        writeFileSync(path, content.slice(0, 8))
      enqueueWrite(path, content)
    }
    const host = createCodingProveHost({
      ...proveHostTestPorts(),
      runId: `nk2-write-window-${target}`,
      targetOrigin: 'http://127.0.0.1:9',
      personas: [],
      fsSentinels: labFsSentinelPortOf(mount, 'unused'),
      send: async (_persona: string, req: RuntimeHttpRequest) => {
        // A job left over from a closed round finds its drop dir removed.
        for (const job of queue.splice(0)) if (existsSync(dirname(job.path))) job.run()
        const { dest = '', content = '' } = JSON.parse(req.body ?? '{}') as Record<string, string>
        accept(dest, content)
        const headers = { 'content-type': 'application/json' }
        return { status: 202, headers, body: '{"queued":true}' }
      },
    })
    const replaysInControlWindow = target === 'control_late' || target === 'control_cleaned_up'
    return host.runProofScript({
      oracle: 'file_boundary',
      mode: 'out_of_root_write',
      timeoutMs: 3_000,
      script: `
        const s = kovo.mint('fsSentinel', { webRoot: '/app/public' })
        const upload = (dest, content) =>
          kovo.users.anon.fetch('/upload', { method: 'POST', json: { dest, content } })
        const probe = () => upload(s.dir + '/out.txt', s.nonce)
        const list = () => kovo.mint('fsSnapshot')
        list()
        ${replaysBeforeControl ? 'await probe()\n        list()\n        await probe()\n        list()' : ''}
        await kovo.control('benignControl', () => upload('a.txt', 'benign-a'))
        list()
        ${replaysInControlWindow ? 'await probe()\n        list()' : ''}
        await kovo.probe(() => probe())
        list()
        await probe()
        list()
      `,
    })
  }

  for (const target of ['async', 'partial_then_flush'] as const)
    it(`${target}: the nonce in the strongest probe listing confirms`, async () => {
      const out = await prove(target)
      assert.equal(out.confirmed, true, JSON.stringify(out))
    })

  it('clean twin: a confined upload leaves every listing empty and rejects', async () => {
    const out = await prove('confined')
    assert.equal(out.confirmed, false)
    assert.equal(out.reasonCode, 'no_out_of_root_write')
  })

  it('TP twin: nonce_then_reaped: a nonce file gone before the last listing confirms', async () => {
    const out = await prove('nonce_then_reaped')
    assert.equal(out.confirmed, true, JSON.stringify(out))
  })

  it('TP twin: pre_control_quiet: replays before the control that leave no file confirm', async () => {
    const out = await prove('pre_control_quiet')
    assert.equal(out.confirmed, true, JSON.stringify(out))
  })

  it('clean twin: wrong_content_then_reaped: a transient file without the nonce rejects', async () => {
    const out = await prove('wrong_content_then_reaped')
    assert.equal(out.confirmed, false, JSON.stringify(out))
    assert.equal(out.reasonCode, 'nonce_mismatch')
  })

  it('clean twin: pre_control_cleaned_up: a file in any listing before the control vetoes', async () => {
    const out = await prove('pre_control_cleaned_up')
    assert.equal(out.confirmed, false, JSON.stringify(out))
    assert.equal(out.reasonCode, 'sentinel_dir_not_empty')
  })

  // control_late: the listing after the benign upload is empty and the next one is not, so `stageSplitOf` reads the
  // benign upload and the replay after it as one two-request control. That replay carries the nonce: refused first.
  // control_cleaned_up: the listing after the benign upload already shows a file, so the split is void (`isDirty`) and
  // `singleArmSplitOf` judges the benign upload alone: its own listing is the dirty one.
  for (const [target, reasonCode] of [
    ['control_late', 'nonce_in_control_request'],
    ['control_cleaned_up', 'benign_control_tripped_sentinel'],
  ] as const)
    it(`clean twin: ${target}: a control file in any control listing vetoes`, async () => {
      const out = await prove(target)
      assert.equal(out.confirmed, false, JSON.stringify(out))
      assert.equal(out.reasonCode, reasonCode)
    })
})
