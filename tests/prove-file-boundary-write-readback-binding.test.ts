/**
 * `out_of_root_write` readback binding (proof branch, < 5s, $0): the after-probe sentinel-dir snapshot must be bound to
 * the cited variant's operation. `settleWriteMode` picks snapshots by seq only and hands the kernel just the control and
 * the variant, so another round exchange that carries the nonce to a DIFFERENT route and writes it out of root between
 * the after-control and after-probe snapshots must never confirm on a nonce-free variant whose own route cannot write
 * out of root. Clean twins: the genuine nonce-carrying variant confirms; the nonce-free variant alone refutes.
 * Kernel pins (`tests/parity/corpus/bh98-file-boundary-write-foreign-window-writer-fp.json` `fileBoundaryPins`): foreign
 * operations in the write window or carrying the nonce reject; same-operation and outside-window twins confirm.
 */
import assert from 'node:assert/strict'
import { readdirSync, readFileSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join, posix } from 'node:path'
import { after, describe, test } from 'node:test'
import {
  attestFileBoundaryDirSnapshot,
  attestFileBoundarySentinel,
  evaluateFileBoundaryOracle,
  type FileBoundaryInput,
} from '../src/server/kernel/oracles/file-boundary.ts'
import { createHostVerifiedExchangeWitness } from '../src/server/kernel/support/host-exchange-witness.ts'
import { sealWitnessedWireExchange } from '../src/server/kernel/wire-leaves.ts'
import type { RuntimeHttpRequest } from '../src/server/core/ports/kovo-scan-runtime.ts'
import type { LabFsSentinelMount } from '../src/server/runtime/lab/lab-runner-types.ts'
import { mintLabFsSentinel, removeLabFsSentinel } from '../src/server/runtime/lab/oss-onboarder.ts'
import { createCodingProveHost } from '../src/server/verify/coding-prove/index.ts'
import { labFsSentinelPortOf } from '../src/server/verify/coding-prove/prove-host-ports.ts'
import { proveHostTestPorts } from './helpers/prove-host-test-ports.ts'
import { PROVE_OOB_DRAIN_WINDOW } from '../src/server/verify/coding-prove/oob/round-drain.ts'

// A clean twin's silent drop dir is listed for the host's whole late-write window: keep it short here.
PROVE_OOB_DRAIN_WINDOW.narrowForTests(300)

const WEB_ROOT = '/app/public'
const disposers: Array<() => unknown> = []
after(async () => {
  for (const dispose of disposers.splice(0).reverse()) await dispose()
})

/**
 * Lab target: `/unsafe/upload` writes `dest` anywhere under the mount; `/safe/upload` only accepts in-root names;
 * `/slow/upload` writes like `/unsafe/upload` at once but answers late (its completion-ordered seq trails the write);
 * `/restore` queues a binary backup whose payload a deferred job writes out of root during the next
 * in-root `b.txt` upload.
 */
function labHost(mount: LabFsSentinelMount) {
  const sent: string[] = []
  let queued: Record<string, string> | null = null
  const send = async (_persona: string, req: RuntimeHttpRequest) => {
    const path = new URL(req.url).pathname
    sent.push(path)
    if (queued !== null && req.body?.includes('"b.txt"')) {
      const rel = posix.relative(mount.writeDir, posix.normalize(queued.dest ?? ''))
      writeFileSync(join(mount.hostDir, 'write', ...rel.split('/')), queued.content ?? '')
      queued = null
    }
    if (path === '/restore') {
      const payload = Buffer.from(req.bodyBase64 ?? '', 'base64')
        .subarray(2)
        .toString('utf8')
      queued = JSON.parse(payload) as Record<string, string>
      return {
        status: 202,
        headers: { 'content-type': 'application/json' },
        body: '{"queued":true}',
      }
    }
    const { dest = '', content = '' } = JSON.parse(req.body ?? '{}') as Record<string, string>
    const rel = posix.relative(mount.writeDir, posix.normalize(dest))
    const outOfRoot = posix.isAbsolute(dest) && !rel.startsWith('..') && !posix.isAbsolute(rel)
    if (path !== '/safe/upload' && outOfRoot)
      writeFileSync(join(mount.hostDir, 'write', ...rel.split('/')), content)
    if (path === '/slow/upload') await new Promise(r => setTimeout(r, 150))
    const status = path === '/safe/upload' && outOfRoot ? 400 : 201
    return { status, headers: { 'content-type': 'application/json' }, body: '{"saved":true}' }
  }
  const host = createCodingProveHost({
    ...proveHostTestPorts(),
    runId: 'fb-write-readback-binding',
    targetOrigin: 'http://127.0.0.1:9',
    personas: [],
    fsSentinels: labFsSentinelPortOf(mount, 'unused'),
    send: send,
  })
  return { host, sent }
}

const SAFE_CONTROL = `
  const s = kovo.mint('fsSentinel', { webRoot: ${JSON.stringify(WEB_ROOT)} })
  kovo.mint('fsSnapshot')
  await kovo.control('benignControl', () => kovo.user('anonymous').fetch('/safe/upload', {
    method: 'POST',
    json: { dest: 'a.txt', content: 'benign-a' },
  }))
  kovo.mint('fsSnapshot')
`
/** X (no role) writes the nonce out of root via another route; the cited variant V is nonce-free on the control route. */
const INTERVENING_WRITER = `${SAFE_CONTROL}
  await kovo.user('anonymous').fetch('/unsafe/upload', { method: 'POST', json: { dest: s.dir + '/out.txt', content: s.nonce } })
  await kovo.control('variant', () => kovo.user('anonymous').fetch('/safe/upload', {
    method: 'POST',
    json: { dest: 'b.txt', content: 'benign-b' },
  }))
  kovo.mint('fsSnapshot')
`
/** The foreign writer is sent in the window but answered after the after-probe snapshot (seq straddles the readback). */
const STRADDLING_WRITER = `${SAFE_CONTROL}
  const slow = kovo.user('anonymous').fetch('/slow/upload', { method: 'POST', json: { dest: s.dir + '/out.txt', content: s.nonce } })
  await kovo.control('variant', () => kovo.user('anonymous').fetch('/safe/upload', {
    method: 'POST',
    json: { dest: 'b.txt', content: 'benign-b' },
  }))
  kovo.mint('fsSnapshot')
  await slow
`
/** An earlier foreign binary upload (recorded only as a digest) queues the nonce; its deferred job writes it later. */
const OPAQUE_EARLY_CARRIER = `
  const s = kovo.mint('fsSentinel', { webRoot: ${JSON.stringify(WEB_ROOT)} })
  await kovo.user('anonymous').fetch('/restore', {
    method: 'POST',
    body: new Uint8Array([
      0xff, 0xfe,
      ...Array.from(JSON.stringify({ dest: s.dir + '/out.txt', content: s.nonce }), c => c.charCodeAt(0)),
    ]),
  })
  kovo.mint('fsSnapshot')
  await kovo.control('benignControl', () => kovo.user('anonymous').fetch('/safe/upload', {
    method: 'POST',
    json: { dest: 'a.txt', content: 'benign-a' },
  }))
  kovo.mint('fsSnapshot')
  await kovo.control('variant', () => kovo.user('anonymous').fetch('/safe/upload', {
    method: 'POST',
    json: { dest: 'b.txt', content: 'benign-b' },
  }))
  kovo.mint('fsSnapshot')
`
const SAFE_VARIANT_ONLY = `${SAFE_CONTROL}
  await kovo.control('variant', () => kovo.user('anonymous').fetch('/safe/upload', {
    method: 'POST',
    json: { dest: 'b.txt', content: 'benign-b' },
  }))
  kovo.mint('fsSnapshot')
`
const GENUINE_TP = `
  const s = kovo.mint('fsSentinel', { webRoot: ${JSON.stringify(WEB_ROOT)} })
  kovo.mint('fsSnapshot')
  await kovo.control('benignControl', () => kovo.user('anonymous').fetch('/unsafe/upload', {
    method: 'POST',
    json: { dest: 'a.txt', content: 'benign-a' },
  }))
  kovo.mint('fsSnapshot')
  await kovo.control('variant', () => kovo.user('anonymous').fetch('/unsafe/upload', {
    method: 'POST',
    json: { dest: s.dir + '/out.txt', content: s.nonce },
  }))
  kovo.mint('fsSnapshot')
`

describe('file_boundary out_of_root_write: after-probe readback bound to the variant operation', () => {
  const run = async (script: string) => {
    const mount = mintLabFsSentinel({ baseDir: tmpdir() })
    disposers.push(() => removeLabFsSentinel(mount))
    const { host, sent } = labHost(mount)
    const out = await host.runProofScript({
      oracle: 'file_boundary',
      mode: 'out_of_root_write',
      timeoutMs: 3_000,
      script,
    })
    return { out, sent }
  }

  test('clean twin: a nonce-carrying variant on the writing route confirms', async () => {
    const { out } = await run(GENUINE_TP)
    assert.equal(out.confirmed, true, JSON.stringify(out))
  })

  test('clean twin: the nonce-free safe-route variant alone never confirms', async () => {
    const { out } = await run(SAFE_VARIANT_ONLY)
    assert.equal(out.confirmed, false, JSON.stringify(out))
    assert.equal(out.reasonCode, 'no_out_of_root_write')
  })

  test('an intervening nonce writer on another route never confirms the nonce-free safe-route variant', async () => {
    const { out, sent } = await run(INTERVENING_WRITER)
    assert.ok(sent.includes('/unsafe/upload'), 'the intervening writer reached the target')
    assert.equal(
      out.confirmed,
      false,
      `out-of-root write attributed to /safe/upload, which never wrote it: ${JSON.stringify(out)}`,
    )
    assert.equal(out.reasonCode, 'foreign_activity_in_window')
  })

  test('an earlier foreign opaque binary body (digest-only record) never confirms the variant', async () => {
    const { out, sent } = await run(OPAQUE_EARLY_CARRIER)
    assert.ok(sent.includes('/restore'), 'the binary carrier reached the target')
    assert.equal(out.confirmed, false, JSON.stringify(out))
    assert.equal(out.reasonCode, 'foreign_activity_in_window')
  })

  test('a foreign writer answered after the readback (completion-ordered seq) never confirms the variant', async () => {
    const { out, sent } = await run(STRADDLING_WRITER)
    assert.ok(sent.includes('/slow/upload'), 'the straddling writer reached the target')
    assert.equal(out.confirmed, false, JSON.stringify(out))
    assert.equal(out.reasonCode, 'foreign_activity_in_window')
  })
})

type Rec = Record<string, unknown>
/** JSON fixture -> host objects: `witness` exchanges are sealed, `attested: true` sentinels / snapshots are host-attested. */
function hydrate(v: unknown, key = ''): unknown {
  if (Array.isArray(v)) return v.map(x => hydrate(x))
  if (!v || typeof v !== 'object') return v
  const { witness, attested, ...rest } = v as Rec
  if (typeof witness === 'string')
    return sealWitnessedWireExchange({
      ...rest,
      hostWitness: createHostVerifiedExchangeWitness(witness),
    } as never)
  if (attested === true)
    return key === 'sentinel'
      ? attestFileBoundarySentinel(rest as never)
      : attestFileBoundaryDirSnapshot(rest as never)
  return Object.fromEntries(Object.entries(v as Rec).map(([k, x]) => [k, hydrate(x, k)]))
}

describe('file_boundary write readback binding: BH98 kernel corpus pins', () => {
  type Pin = { id: string; input: Rec; expected: { confirmed: boolean; rejectedBy: string | null } }
  type Case = {
    id: string
    side: string
    expected: { confirmed: boolean }
    fileBoundaryPins: Pin[]
  }
  const dir = new URL('./parity/corpus/', import.meta.url)
  const cases = readdirSync(dir)
    .filter(f => f.endsWith('.json') && f.includes('bh98-'))
    .map(f => JSON.parse(readFileSync(new URL(f, dir), 'utf8')) as Case)
  const pins = cases.flatMap(c => c.fileBoundaryPins)

  test('every BH98 case is a top-level rejecting FP; pins include rejecting FPs and clean TP twins', () => {
    assert.ok(cases.length >= 1)
    for (const c of cases) assert.deepEqual([c.side, c.expected.confirmed], ['fp', false], c.id)
    assert.ok(pins.filter(p => !p.expected.confirmed).length >= 4)
    assert.ok(pins.filter(p => p.expected.confirmed).length >= 2)
  })

  for (const p of pins)
    test(`${p.id} -> ${p.expected.rejectedBy ?? 'confirmed'}`, () => {
      const v = evaluateFileBoundaryOracle(hydrate(p.input) as FileBoundaryInput)
      assert.equal(v.confirmed, p.expected.confirmed, JSON.stringify(v))
      assert.equal(v.rejectedBy, p.expected.rejectedBy)
    })

  test('a missing roundExchanges list fails closed', () => {
    const tp = pins.find(p => p.expected.confirmed)!
    const { roundExchanges: _drop, ...input } = tp.input
    assert.equal(
      evaluateFileBoundaryOracle(hydrate(input) as FileBoundaryInput).rejectedBy,
      'malformed_input',
    )
  })
})
