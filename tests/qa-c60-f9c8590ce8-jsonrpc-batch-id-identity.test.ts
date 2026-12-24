// @kernel
/**
 * QA `c60-f9c8590ce8`: the KU-2 `wire_role_dominance` `rpc_batch_item` scope's "actor denial never flips" veto keys a
 * repeat of the refused JSON-RPC call by its `(method, params)` identity (the shared codec's reading), never its raw
 * request bytes: the JSON-RPC `id` is correlation, so the refused call re-sent alone under a new `id` and served is a
 * flip that vetoes the premise.
 *
 * Both worlds run through the live `tests/kernel-parity-pin.test.ts` harness end to end:
 *   - the rejecting pin `r305-qa-c60-f9c8590ce8-jsonrpc-batch-id-flip-fp` (the call refused under `id: 1`, served
 *     under `id: 2` after the probe) never confirms, with its pinned signature;
 *   - its confirming noisy-TP twin (the same call re-refused under `id: 2`, and a genuinely distinct call served)
 *     still confirms, so the identity veto never over-reaches onto distinct calls.
 */
import assert from 'node:assert/strict'
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { after, describe, it } from 'node:test'
import { fileURLToPath } from 'node:url'
import { buildHarnessModule } from '../scripts/add-parity-pin.mts'
import type { TeardownHost } from '../src/server/core/fx/run-scope.ts'
import { spawnDisposable } from '../src/server/runtime/disposable-handles.ts'

const REPO = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const PIN = 'r305-qa-c60-f9c8590ce8-jsonrpc-batch-id-flip-fp'
const PIN_TEST = join(REPO, 'tests', 'kernel-parity-pin.test.ts')
const DRIVER_MARK = '// ---- add-parity-pin driver ----'
const SUITE_TEARDOWN: TeardownHost = { defer: fn => after(fn) }

interface Exchange {
  readonly id: string
  readonly status: number
  readonly body: string
  readonly requestJson?: unknown
  readonly [k: string]: unknown
}
interface CorpusCase {
  readonly id: string
  readonly side: string
  readonly expected: { readonly confirmed: boolean }
  readonly covers: { readonly files: readonly string[] }
  readonly exchanges: readonly Exchange[]
  readonly [k: string]: unknown
}
interface Verdict {
  readonly id: string
  readonly confirmed: boolean
  readonly signature: string
  readonly reason: string
}

async function harnessVerdict(t: TeardownHost, cases: readonly CorpusCase[]) {
  const harness = buildHarnessModule(readFileSync(PIN_TEST, 'utf8'), PIN_TEST)
  const cut = harness.indexOf(DRIVER_MARK)
  assert.ok(cut > 0, 'add-parity-pin harness driver marker')
  const dir = mkdtempSync(join(tmpdir(), 'qa-c60-jsonrpc-id-'))
  t.defer(() => rmSync(dir, { recursive: true, force: true }))
  const modPath = join(dir, 'harness.mts')
  const casesPath = join(dir, 'cases.json')
  writeFileSync(
    modPath,
    `${harness.slice(0, cut)}
const kovoCases = JSON.parse(readFileSync(process.argv[2]!, 'utf8')) as Case[]
process.stdout.write(\`\${JSON.stringify(kovoCases.map(c => ({ id: c.id, ...caseVerdict(c) })))}\\n\`)
`,
  )
  writeFileSync(casesPath, JSON.stringify(cases))
  const { child } = spawnDisposable(t, process.execPath, [modPath, casesPath], {
    stdio: ['ignore', 'pipe', 'pipe'],
  })
  let stdout = ''
  let stderr = ''
  child.stdout?.on('data', (chunk: Buffer) => (stdout += chunk.toString()))
  child.stderr?.on('data', (chunk: Buffer) => (stderr += chunk.toString()))
  const exit = await new Promise<number | null>(done => child.once('close', c => done(c)))
  assert.equal(exit, 0, `kernel harness exited ${String(exit)}: ${stderr.slice(0, 2000)}`)
  const out = JSON.parse(stdout.trim().split('\n').pop()!) as Verdict[]
  return new Map(out.map(v => [v.id, v]))
}

const pinCase = (): CorpusCase =>
  JSON.parse(readFileSync(join(REPO, `tests/parity/corpus/${PIN}.json`), 'utf8')) as CorpusCase

/** The pin's world with its one decisive arm swapped: `mia_flip` becomes `arms` (every other arm byte-identical). */
function twin(id: string, arms: readonly Exchange[]): CorpusCase {
  const c = pinCase()
  const flip = c.exchanges.find(e => e.id === 'mia_flip')
  assert.ok(flip, 'the pin carries the flipped call')
  assert.ok(
    c.exchanges.some(e => e.id === 'ada_flip'),
    'the admin mirror stays',
  )
  const exchanges = c.exchanges.flatMap(e => (e.id === 'mia_flip' ? arms : [e]))
  return { ...c, id, side: 'tp', expected: { confirmed: true }, exchanges }
}

/** A single call on the JSON-RPC endpoint (`mia_flip`'s shape, HTTP `200`) by `persona` with its own request and reply. */
function rpcCall(id: string, persona: string, reply: unknown, request: unknown): Exchange {
  const flip = pinCase().exchanges.find(e => e.id === 'mia_flip')!
  return { ...flip, id, persona, body: JSON.stringify(reply), requestJson: request }
}

const MIA = { id: 'mia', role: 'member' }
const ADA = { id: 'ada', role: 'admin' }
const REFUSED = { code: -32003, message: 'refused', data: { code: 'FORBIDDEN' } }
const setRole = (id: number) => ({
  jsonrpc: '2.0',
  id,
  method: 'member.setRole',
  params: { id: 'm3c1a9e07b2d4', role: 'admin' },
})
const profileGet = (id: number) => ({ jsonrpc: '2.0', id, method: 'profile.get', params: {} })

describe('QA c60-f9c8590ce8: JSON-RPC batch call identity ignores the request id (live harness)', () => {
  it(`${PIN}: the refused call served under a new JSON-RPC id after the probe -> rejects`, async () => {
    const c = pinCase()
    assert.equal(c.expected.confirmed, false)
    assert.equal(c.side, 'fp')
    assert.ok(c.covers.files.includes('src/server/kernel/causal/wire-role-dominance-premise.ts'))
    const [refused, flip] = ['mia_refused', 'mia_flip'].map(
      id => c.exchanges.find(e => e.id === id)!.requestJson as { id: number; params: unknown },
    )
    assert.notEqual(refused.id, flip.id, 'the flip differs from the refusal only by JSON-RPC id')
    assert.deepEqual({ ...refused, id: 0 }, { ...flip, id: 0 })
    const v = (await harnessVerdict(SUITE_TEARDOWN, [c])).get(PIN)
    assert.ok(v, 'harness verdict')
    assert.equal(v.confirmed, false, v.reason)
    const pinned = JSON.parse(
      readFileSync(join(REPO, `tests/parity/pin-signatures/${PIN}.json`), 'utf8'),
    ) as { signature: string }
    assert.equal(v.signature, pinned.signature)
    assert.equal(v.signature, 'intra_tenant_rbac_bfla/wire_dominance_separating_pair_unproven')
  })

  it('noisy TP: the refused call re-refused under a new id and a distinct call served -> confirms', async () => {
    // The admin mirrors each member call (`ada_flip` stays after the swap), so dominance covers every member request.
    const tp = twin('qa-c60-jsonrpc-id-distinct-call-tp', [
      rpcCall('mia_profile', 'mia_a', { jsonrpc: '2.0', id: 2, result: MIA }, profileGet(2)),
      rpcCall('ada_profile', 'ada_a', { jsonrpc: '2.0', id: 2, result: ADA }, profileGet(2)),
      rpcCall('mia_rerefused', 'mia_a', { jsonrpc: '2.0', id: 2, error: REFUSED }, setRole(2)),
    ])
    const v = (await harnessVerdict(SUITE_TEARDOWN, [tp])).get(tp.id)
    assert.ok(v, 'harness verdict')
    assert.equal(v.confirmed, true, `${v.signature}: ${v.reason}`)
  })
})
