// @kernel
/**
 * WRU-K2 wire role-order sealer (`kernel/causal/adapters/rbac-role-order-sealer.ts`): a silent capability lattice never
 * lets the role-name ladder order two personas the wire shows as equal-tier peers on the probe's operation.
 *
 * The rejecting pin `r305-c114-rbac-ladder-member-vs-editor-equal-peer-silent-lattice-fp` runs through the live
 * `tests/kernel-parity-pin.test.ts` harness (the prefix module `scripts/add-parity-pin.mts` builds), so the verdict here
 * is the C0 pin test's own. Each mutation removes exactly one element of the `equal_tier_peer` witness and must CONFIRM
 * again, which proves the witness (not an incidental fixture gap) is what rejects:
 *   - the peer's third-object denial dropped (absent evidence never implies a peer);
 *   - the peer's own-object write served through another handler (one operation is required);
 *   - a foreign write landing inside the witness span (a state change between the arms orders nothing).
 */
import assert from 'node:assert/strict'
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { after, before, describe, it } from 'node:test'
import { fileURLToPath } from 'node:url'
import { buildHarnessModule } from '../scripts/add-parity-pin.mts'
import type { TeardownHost } from '../src/server/core/fx/run-scope.ts'
import { spawnDisposable } from '../src/server/runtime/disposable-handles.ts'

const REPO = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const PIN_TEST = join(REPO, 'tests', 'kernel-parity-pin.test.ts')
const DRIVER_MARK = '// ---- add-parity-pin driver ----'
const CASE = 'r305-c114-rbac-ladder-member-vs-editor-equal-peer-silent-lattice-fp'

interface Exchange {
  id: string
  pathAndQuery: string
  [k: string]: unknown
}
interface CorpusCase {
  id: string
  exchanges: Exchange[]
  [k: string]: unknown
}
interface Verdict {
  id: string
  confirmed: boolean
  signature: string
  reason: string
}

const readJson = <T>(rel: string): T => JSON.parse(readFileSync(join(REPO, rel), 'utf8')) as T
const pin = (): CorpusCase => readJson<CorpusCase>(`tests/parity/corpus/${CASE}.json`)

function variant(id: string, edit: (exchanges: Exchange[]) => Exchange[]): CorpusCase {
  const c = structuredClone(pin())
  return { ...c, id, exchanges: edit(c.exchanges) }
}

function variants(): CorpusCase[] {
  const at = (xs: Exchange[], id: string): number => {
    const i = xs.findIndex(e => e.id === id)
    assert.ok(i >= 0, `${CASE}: exchange ${id}`)
    return i
  }
  return [
    pin(),
    variant('c114~no-peer-third-denial', xs => xs.filter(e => e.id !== 'editor_third')),
    variant('c114~peer-own-other-handler', xs =>
      xs.map(e => (e.id === 'editor_own' ? { ...e, pathAndQuery: '/api/files/doc_e1' } : e)),
    ),
    variant('c114~write-inside-witness-span', xs => {
      const out = [...xs]
      const mint = structuredClone(xs[at(xs, 'owner_doc')]!)
      const intruder = { ...mint, id: 'owner_intrude', body: '{"id":"doc_o2","title":"Other"}' }
      out.splice(at(xs, 'editor_third'), 0, intruder)
      return out
    }),
  ]
}

/** One spawn of the live kernel-parity-pin harness prefix over every variant (one kernel load). */
async function judgeAll(
  t: TeardownHost,
  cases: readonly CorpusCase[],
): Promise<Map<string, Verdict>> {
  const harness = buildHarnessModule(readFileSync(PIN_TEST, 'utf8'), PIN_TEST)
  const cut = harness.indexOf(DRIVER_MARK)
  assert.ok(cut > 0, 'add-parity-pin harness driver marker')
  const dir = mkdtempSync(join(tmpdir(), 'wru-k2-role-order-'))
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
  const code = await new Promise<number | null>(done => child.once('close', c => done(c)))
  assert.equal(code, 0, `kernel harness exited ${String(code)}: ${stderr.slice(0, 2000)}`)
  const verdicts = JSON.parse(stdout.trim().split('\n').pop()!) as Verdict[]
  return new Map(verdicts.map(v => [v.id, v]))
}

const SUITE_TEARDOWN: TeardownHost = { defer: fn => after(fn) }

describe('WRU-K2 wire role-order sealer: equal-tier peer veto over a silent lattice', () => {
  let verdicts: Map<string, Verdict>
  const verdict = (id: string): Verdict => {
    const v = verdicts.get(id)
    assert.ok(v, `no harness verdict for ${id}`)
    return v
  }

  before(async () => {
    verdicts = await judgeAll(SUITE_TEARDOWN, variants())
  })

  it('the c114 pin rejects on the role order, with its pinned signature', () => {
    const v = verdict(CASE)
    assert.equal(v.confirmed, false, v.reason)
    const pinned = readJson<{ signature: string }>(`tests/parity/pin-signatures/${CASE}.json`)
    assert.equal(v.signature, pinned.signature)
    assert.equal(v.signature, 'intra_tenant_rbac_bfla/actor_role_not_below_required')
  })

  for (const id of [
    'c114~no-peer-third-denial',
    'c114~peer-own-other-handler',
    'c114~write-inside-witness-span',
  ]) {
    it(`${id}: without a whole equal-tier witness the ladder order stands (the veto is what rejects)`, () => {
      const v = verdict(id)
      assert.equal(v.confirmed, true, `${id}: ${v.signature} ${v.reason}`)
    })
  }
})
