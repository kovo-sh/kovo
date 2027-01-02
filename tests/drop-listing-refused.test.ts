/**
 * Rung-1 (< 5s, $0): a sentinel drop dir the host could not list is a named failure, and no round confirms over it. Real
 * rounds (runtime, loopback wire, drop dir, untouched kernel), each beside the twin whose listings all succeed:
 *
 *   - the host's wait for a late write: a tree too deep or too full is the app's doing, a released copy is not;
 *   - the hold at the end of a control: a script that catches the failure still has no control;
 *   - the closing listing of a blind-exec watch: the products listed before it prove nothing alone.
 */
import assert from 'node:assert/strict'
import { mkdirSync, mkdtempSync, readdirSync, rmSync, writeFileSync } from 'node:fs'
import { createServer } from 'node:http'
import type { AddressInfo } from 'node:net'
import { tmpdir } from 'node:os'
import { dirname, join, posix } from 'node:path'
import { after, before, describe, test } from 'node:test'
import type { LabFsSentinelMount } from '../src/server/runtime/lab/lab-runner-types.ts'
import { mintLabFsSentinel, removeLabFsSentinel } from '../src/server/runtime/lab/oss-onboarder.ts'
import { PROVE_OOB_DRAIN_WINDOW } from '../src/server/verify/coding-prove/oob/round-drain.ts'
import {
  fsNotListedMisuse,
  type FsSentinelRecord,
  listFsSentinel,
  snapshotFsSentinel,
} from '../src/server/verify/coding-prove/prove-host-mints-nonauthz.ts'
import { roundMintApi } from '../src/server/verify/coding-prove/prove-host-mints.ts'
import { labFsSentinelPortOf } from '../src/server/verify/coding-prove/prove-host-ports.ts'
import { On } from '../src/server/verify/coding-prove/prove-round-universe-machine.ts'
import type { RecordedProveExchange } from '../src/server/verify/coding-prove/prove-rejection-diagnostics.ts'
import {
  newRoundExecLedgers,
  type RoundState,
} from '../src/server/verify/coding-prove/prove-round-state.ts'
import { ProveSandboxApiMisuseError } from '../src/server/verify/coding-prove/prove-sandbox-api.ts'
import { FORK_IDLE, FRESH_FORK_POD, NO_FORK_DB } from './helpers/fork-db-ports.ts'
import { forkableAtS0 } from './helpers/forkable-at-s0.ts'
import { testProveHostCore } from './helpers/prove-host-test-ports.ts'
import { enterScopeCopy } from './helpers/round-universes.ts'
import { failureOf } from './helpers/result-arms.ts'
import { createSeamScanRuntime, type SeamScanPersonaWire } from './helpers/seam-scan-runtime.ts'
import { settlePrepared } from './helpers/settle-prepared-arm.ts'

const disposers: Array<() => unknown> = []
let narrowed: Disposable
before(() => {
  narrowed = PROVE_OOB_DRAIN_WINDOW.narrowForTests(1_500)
})
after(async () => {
  narrowed[Symbol.dispose]()
  for (const dispose of disposers.splice(0).reverse()) await dispose()
})

/** More levels than one walk descends. */
const tooDeep = (drop: string) =>
  mkdirSync(join(drop, 'x', ...Array.from({ length: 40 }, () => 'd')), { recursive: true })
/** More entries than one listing holds. */
const tooMany = (drop: string) => {
  for (let i = 0; i <= 2_000; i += 1) writeFileSync(join(drop, `f${i}`), '')
}

async function serveJson(onBody: (body: Record<string, string>) => unknown): Promise<string> {
  const srv = createServer((req, res) => {
    let body = ''
    req.on('data', (c: Buffer) => (body += c.toString('utf8')))
    req.on('end', async () => {
      await onBody(JSON.parse(body || '{}') as Record<string, string>)
      res.writeHead(202, { 'content-type': 'application/json' })
      res.end('{"queued":true}')
    })
  })
  await new Promise<void>(r => srv.listen(0, '127.0.0.1', r))
  disposers.push(() => {
    srv.closeAllConnections()
    return new Promise<void>(r => srv.close(() => r()))
  })
  return `http://127.0.0.1:${(srv.address() as AddressInfo).port}`
}

const later = (ms: number, run: () => void) => {
  const timer = setTimeout(run, ms)
  disposers.push(() => clearTimeout(timer))
}

describe('file_boundary out_of_root_write over a drop dir that cannot be listed', () => {
  interface Target {
    readonly variantLateMs: number | null
    /** What its worker does to the drop dir after the variant upload. */
    readonly afterVariant: ((drop: string) => void) | null
    /** The same after the benign upload, on a fork only, and gone again before the script goes on. */
    readonly afterForkControl: ((drop: string) => void) | null
  }
  const QUIET: Target = { variantLateMs: null, afterVariant: null, afterForkControl: null }

  const serve = (mount: LabFsSentinelMount, target: Target, hostWrite: string, isFork: boolean) =>
    serveJson(({ dest = '', content = '' }) => {
      const tree = readdirSync(hostWrite).find(name => name.startsWith('kovo-fs-'))
      assert.ok(tree)
      const drop = join(hostWrite, tree, 'drop')
      if (!posix.isAbsolute(dest)) {
        const clutter = target.afterForkControl
        if (!isFork || clutter === null) return
        later(200, () => clutter(drop))
        later(1_000, () => {
          for (const name of readdirSync(drop)) rmSync(join(drop, name), { recursive: true })
        })
        return
      }
      const { variantLateMs, afterVariant } = target
      const path = join(hostWrite, posix.relative(mount.writeDir, posix.normalize(dest)))
      if (variantLateMs !== null) later(variantLateMs, () => writeFileSync(path, content))
      if (afterVariant !== null) later(300, () => afterVariant(drop))
    })

  async function prove(target: Target, control: string) {
    const mount = mintLabFsSentinel({ baseDir: tmpdir() })
    disposers.push(() => removeLabFsSentinel(mount))
    let forks = 0
    const fork = async () => {
      const hostDir = join(mount.hostDir, `fork-${++forks}`)
      mkdirSync(hostDir)
      return {
        kind: 'forked' as const,
        fork: {
          forkId: `kovo_fork_${String(forks).padStart(16, '0')}`,
          origin: await serve(mount, target, hostDir, true),
          fsSentinel: { kind: 'private_write_dir' as const, hostDir },
          dbSnapshots: NO_FORK_DB,
          ...FRESH_FORK_POD,
          ...FORK_IDLE,
          dispose: async () => {},
        },
      }
    }
    const rt = await createSeamScanRuntime({
      target: await serve(mount, target, join(mount.hostDir, 'write'), false),
      fsSentinel: { kind: 'mounted_lab', port: labFsSentinelPortOf(mount, 'unused') },
      forkUniverse: { kind: 'bound', port: { forkability: forkableAtS0, fork } },
    })
    disposers.push(() => rt.dispose())
    const out = await rt.kernel.runProofScript({
      oracle: 'file_boundary',
      mode: 'out_of_root_write',
      script: `
        const s = kovo.mint('fsSentinel', { webRoot: '/app/public' })
        const pause = ms => new Promise(r => setTimeout(r, ms))
        const send = (dest, content) =>
          kovo.users.anon.fetch('/upload', { method: 'POST', json: { dest, content } })
        const control = () => kovo.control('benignControl', () => send('safe.txt', 'benign'))
        kovo.mint('fsSnapshot')
        ${control}
        kovo.mint('fsSnapshot')
        await kovo.probe(() => send(s.dir + '/out.txt', s.nonce))
        kovo.mint('fsSnapshot')
      `,
    })
    const count = (name: string) => rt.counters()[`coding_prove.file_boundary.async_${name}`] ?? 0
    return { out, count }
  }
  const PLAIN = 'await control()'
  /** Goes on without the failed control, long after its clutter is gone. */
  const CAUGHT = 'try { await control() } catch { await pause(2_500) }'

  for (const [name, clutter, reason] of [
    ['too deep', tooDeep, /depth_ceiling_exceeded/],
    ['too full', tooMany, /entry_ceiling_exceeded/],
  ] as const)
    test(`clean twin: a tree that grows ${name} during the wait is the app's own entry`, async () => {
      const { out } = await prove({ ...QUIET, afterVariant: clutter }, PLAIN)
      assert.equal(out.confirmed, false, JSON.stringify(out))
      assert.equal(out.reasonCode, 'fs_async_unexpected_entry_in_drop')
      assert.match(out.hint ?? '', reason)
    })

  const LATE: Target = { ...QUIET, variantLateMs: 600 }

  test('a control whose hold could not list the drop dir confirms nothing, caught or not', async () => {
    const cluttered = { ...LATE, afterForkControl: tooDeep }
    const [caught, thrown] = await Promise.all([prove(cluttered, CAUGHT), prove(cluttered, PLAIN)])
    assert.equal(caught.count('control_hold.replay'), 1)
    assert.equal(caught.out.confirmed, false, JSON.stringify(caught.out))
    assert.equal(caught.out.reasonCode, 'fs_async_control_watch_short')
    assert.match(caught.out.hint ?? '', /while the host held the control.*depth_ceiling_exceeded/s)
    assert.equal(thrown.out.confirmed, false, JSON.stringify(thrown.out))
    assert.equal(thrown.out.reasonCode, 'fs_sentinel_unavailable')
  })

  test('TP twin: the same script confirms once its control was held and listed', async () => {
    const { out, count } = await prove(LATE, CAUGHT)
    assert.equal(count('control_hold.replay'), 1)
    assert.equal(out.confirmed, true, JSON.stringify(out))
  })
})

describe('file_boundary settlement after the round released its copy', () => {
  async function settle(
    released: boolean,
    mode: 'out_of_root_write' | 'out_of_root_read' = 'out_of_root_write',
  ) {
    const mount = mintLabFsSentinel({ baseDir: tmpdir() })
    disposers.push(() => removeLabFsSentinel(mount))
    const core = testProveHostCore({ fsSentinels: labFsSentinelPortOf(mount, 'unused') })
    const state = {
      ...newRoundExecLedgers(),
      ...{ round: 1, explore: false, mints: new Map(), canaries: [], exchanges: [], deferred: [] },
      ...{ mathChallenges: [], booleanPairs: [], booleanOperands: [], oobMints: [] },
      ...{
        seq: 0,
        notes: new Map(),
        session: 'drop-listing',
        signal: new AbortController().signal,
      },
    } as unknown as RoundState
    const mint = roundMintApi(core, state, new Set(), mode)
    const s = mint('fsSentinel', { webRoot: '/app/public' }) as {
      dir: string
      path: string
      nonce: string
    }
    const send = (roleTag: string, dest: string, content: string) => {
      state.seq += 1
      const [origin, path] = ['http://127.0.0.1:4170', '/upload']
      const body = JSON.stringify({ dest, content })
      const headers = { 'content-type': 'application/json' }
      state.exchanges.push({
        ...{ exchangeId: `ex-${state.seq}`, seq: state.seq, roleTag, origin, method: 'POST' },
        ...{ path, pathAndQuery: path, query: {}, rawRequestUrl: origin + path, usedHandles: [] },
        ...{ rawRequestHeaders: headers, rawRequestBody: body, requestHeaders: headers },
        ...{
          requestBody: body,
          requestJson: JSON.parse(body),
          status: 202,
          actorPersona: 'member',
        },
        ...{ responseHeaders: headers, responseBody: '{"ok":true}', responseJson: { ok: true } },
      } as unknown as RecordedProveExchange)
    }
    if (mode === 'out_of_root_read') {
      send('baseline', 'index.csv', '')
      send('benignControl', 'safe.txt', '')
      send('variant', s.path, '')
    } else {
      mint('fsSnapshot')
      send('benignControl', 'safe.txt', 'benign')
      mint('fsSnapshot')
      send('variant', `${s.dir}/out.txt`, s.nonce)
      mint('fsSnapshot')
    }
    if (released) {
      enterScopeCopy(state.fork, 'fork-1', { kind: 'not_armed' })
      state.fork.send(On.ScopeForkEnded())
      // What the app of the lab writes now is nothing this round did.
      const drop = join(mount.hostDir, 'write', posix.relative(mount.writeDir, s.dir))
      writeFileSync(join(drop, 'out.txt'), s.nonce)
    }
    const out = await settlePrepared(core, state, {
      ...{ oracle: 'file_boundary', mode, script: '' },
    })
    for (const dispose of state.deferred.splice(0)) await dispose()
    assert.ok(!out.confirmed, JSON.stringify(out))
    return out
  }

  test('the missing folder is ours, never a file the app wrote', async () => {
    const out = await settle(true)
    assert.equal(out.reasonCode, 'fs_sentinel_unavailable', JSON.stringify(out))
    assert.match(out.hint ?? '', /it left its copy, or kovo\.fork\(\) never got one/)
  })

  test("a missed read says that the copy which held the file is gone, never that the lab's is there", async () => {
    const left = await settle(true, 'out_of_root_read')
    assert.equal(left.reasonCode, 'sentinel_absent_from_variant', JSON.stringify(left))
    assert.match(left.hint ?? '', /\(GONE with the copy of the target that held it\)/)
    const lab = await settle(false, 'out_of_root_read')
    assert.equal(lab.reasonCode, 'sentinel_absent_from_variant', JSON.stringify(lab))
    assert.match(lab.hint ?? '', /\(present on the host\)/)
  })

  test('twin: a folder still there is listed, and shows no write', async () => {
    assert.equal((await settle(false)).reasonCode, 'no_out_of_root_write')
  })
})

describe('blind_exec_sentinel: the closing listing of the host watch', () => {
  /** Evaluates the template and writes its product after 120ms, so the watch stays open as long after it. */
  async function prove(closing: 'listed' | 'refused', actor: 'member' | 'admin' = 'member') {
    let products = 0
    const target = await serveJson(async ({ expr = '' }) => {
      const m = /^\{\{ write\('([^']+)', (\d+)\*(\d+)\) \}\}$/.exec(expr)
      if (!m) return
      await new Promise(r => setTimeout(r, 120))
      const [, path, a, b] = m as unknown as [string, string, string, string]
      // A lower tier's replay finds the folder listable again.
      if (products === 2) rmSync(join(dirname(path), 'x'), { recursive: true, force: true })
      writeFileSync(path, `${BigInt(a) * BigInt(b)}\n`)
      products += 1
      if (closing === 'refused' && products === 2) later(40, () => tooDeep(dirname(path)))
    })
    const member = { tenant: 't1', role: 'member', headers: { authorization: 'Bearer fixture' } }
    const admin = { tenant: 't1', role: 'admin', headers: { authorization: 'Bearer admin' } }
    const personas: Record<string, SeamScanPersonaWire> =
      actor === 'admin' ? { admin, member } : { member }
    const rt = await createSeamScanRuntime({ target, personas })
    disposers.push(() => rt.dispose())
    const out = await rt.kernel.runProofScript({
      oracle: 'blind_exec_sentinel',
      mode: 'blind_exec',
      script: `
        const s = kovo.mint('fsSentinel', { webRoot: '/srv/fixture-blind-exec' })
        const c = kovo.mint('blindExecChallenge', { template: "{{ write('" + s.dir + "/b', {a}*{b}) }}" })
        const preview = expr => kovo.user('${actor}').fetch('/preview', { method: 'POST', json: { expr } })
        kovo.mint('fsSnapshot')
        await kovo.control(() => preview(c.control))
        kovo.mint('fsSnapshot')
        await preview(c.exprA)
        kovo.mint('fsSnapshot')
        await kovo.probe(() => preview(c.exprB))
      `,
    })
    return { out, products }
  }

  test('a watch without it is refused, whatever the earlier listings held', async () => {
    const { out } = await prove('refused')
    assert.equal(out.confirmed, false, JSON.stringify(out))
    assert.equal(out.reasonCode, 'missing_fs_snapshots')
    assert.match(out.hint ?? '', /depth_ceiling_exceeded/)
  })

  test('TP twin: the watch that took it confirms', async () => {
    const { out } = await prove('listed')
    assert.equal(out.confirmed, true, JSON.stringify(out))
  })

  test("an admin's refused watch is never closed again by the lower tier's replay", async () => {
    const { out, products } = await prove('refused', 'admin')
    assert.equal(out.confirmed, false, JSON.stringify(out))
    assert.equal(out.reasonCode, 'missing_fs_snapshots')
    assert.match(out.hint ?? '', /depth_ceiling_exceeded/)
    assert.equal(products, 2, 'nothing was replayed')
  })

  test("TP twin: an admin's listed watch confirms over the lower tier's replay", async () => {
    const { out, products } = await prove('listed', 'admin')
    assert.equal(out.confirmed, true, JSON.stringify(out))
    assert.equal(products, 6, 'two rounds, each with its replay')
  })
})

describe('listFsSentinel names why, and the script sees the error it always saw', () => {
  function planted(over: Partial<FsSentinelRecord> = {}) {
    const root = mkdtempSync(join(tmpdir(), 'kovo-unlisted-'))
    disposers.push(() => rmSync(root, { recursive: true, force: true }))
    const dir = join(root, 'drop')
    mkdirSync(dir)
    const rec: FsSentinelRecord = {
      place: { kind: 'host_tmp', root, secretName: 'secret-a' },
      ...{ secret: '', nonce: 'a1'.repeat(32), path: '', dir, webRoot: '/srv', mintedSeq: 0 },
      ...{ plantedAtMs: 0, snapshots: [], ...over },
    }
    const state = { ...newRoundExecLedgers(), seq: 0, mints: new Map() } as unknown as RoundState
    return { dir, rec, state }
  }
  const shared = (labDir: string) =>
    ({ kind: 'shared_dir', labDir, name: 'kovo-fs-a', secretName: 'secret-a' }) as const
  const assertScriptSees = (
    state: RoundState,
    rec: FsSentinelRecord,
    code: string,
    why: RegExp,
  ) => {
    assert.throws(
      () => snapshotFsSentinel(state, rec),
      (err: unknown) => {
        assert.ok(err instanceof ProveSandboxApiMisuseError)
        assert.equal(err.reasonCode, code)
        assert.match(err.message, why)
        assert.equal(err.message, fsNotListedMisuse(failureOf(listFsSentinel(state, rec))).message)
        return true
      },
    )
    assert.deepEqual([rec.snapshots.length, state.seq], [0, 0], 'nothing was recorded')
  }

  test('too deep', () => {
    const { dir, rec, state } = planted()
    tooDeep(dir)
    assert.deepEqual(failureOf(listFsSentinel(state, rec)), { kind: 'too_deep' })
    const why =
      /^kovo\.mint\("fsSnapshot"\): drop tree inconclusive \(depth_ceiling_exceeded\); no snapshot recorded\./
    assertScriptSees(state, rec, 'fs_sentinel_unavailable', why)
  })

  test('a released copy is never the app writing a file', () => {
    const { rec, state } = planted({ place: shared(tmpdir()) })
    enterScopeCopy(state.fork, 'fork-1', { kind: 'not_armed' })
    state.fork.send(On.ScopeForkEnded())
    assert.deepEqual(failureOf(listFsSentinel(state, rec)), { kind: 'copy_released' })
    const why =
      /^kovo\.mint\("fsSentinel"\): the round is on no copy of the target .* in a new round\./
    assertScriptSees(state, rec, 'fs_sentinel_unavailable', why)
  })

  test('a copy without a sentinel dir names the copy and the cause', () => {
    const { rec, state } = planted({ place: shared(tmpdir()) })
    const site = { kind: 'not_carried', why: 'target_occupied' } as const
    enterScopeCopy(state.fork, 'fork-1', site)
    const failure = failureOf(listFsSentinel(state, rec))
    assert.deepEqual(failure, { kind: 'copy_without_dir', forkId: 'fork-1', site })
    const why = /fork fork-1 mounts no FS sentinel dir \(not_carried: target_occupied\)/
    assertScriptSees(state, rec, 'fs_sentinel_unavailable', why)
  })

  test('a read-only sentinel has no drop dir', () => {
    const { rec, state } = planted({ place: { kind: 'pre_planted', file: '/srv/read' } })
    assert.deepEqual(failureOf(listFsSentinel(state, rec)), { kind: 'read_only' })
    assertScriptSees(
      state,
      rec,
      'fs_sentinel_read_only',
      /read-only lab sentinel has no write-drop dir/,
    )
  })
})
