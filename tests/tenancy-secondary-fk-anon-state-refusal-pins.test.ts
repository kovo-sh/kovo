// @kernel
/**
 * R3-05 fix-forward pins for the GEN10 P1 anon state refusal (`anonStateRefusal`, `kernel/oracles/tenancy-secondary-fk.ts`):
 * the public veto waives only the soft refusal of an anonymous replay OF THE PROBE (same concrete target, operation and
 * origin), and only a refusal: a `202 Accepted` or a bodiless `2xx` anonymous write / delete keeps its veto.
 *
 * Each `side: "fp"` corpus pin runs through the real `tests/kernel-parity-pin.test.ts` harness prefix (the module that
 * `scripts/add-parity-pin.mts` builds), so the verdict and signature asserted here are the ones the C0 pin test computes.
 * Each pin is paired with a 1-change twin that CONFIRMS, so the changed element is what rejects it.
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
const CORPUS = join(REPO, 'tests', 'parity', 'corpus')
const PINS = join(REPO, 'tests', 'parity', 'pin-signatures')
const DRIVER_MARK = '// ---- add-parity-pin driver ----'

interface Exchange {
  id: string
  status: number
  body: string
  mediaType?: string
  responseHeaders: Record<string, string>
}
interface CorpusCase {
  id: string
  side: string
  expected: { confirmed: boolean }
  exchanges: Exchange[]
}
interface Verdict {
  id: string
  confirmed: boolean
  signature: string
  reason: string
}

const LISTING = 'r305-gen10-p1-anon-listing-not-probe-replay-703a315618cf-fp'
const ACCEPTED = 'r305-gen10-p1-anon-delete-202-accepted-703a315618cf-fp'
const SIGN_IN = {
  status: 200,
  mediaType: 'text/html',
  responseHeaders: { 'content-type': 'text/html; charset=utf-8' },
  body: '<!doctype html><html><body><h1>Sign in</h1></body></html>',
}

const loadCase = (id: string): CorpusCase =>
  JSON.parse(readFileSync(join(CORPUS, `${id}.json`), 'utf8')) as CorpusCase
const pinnedSignature = (id: string): string =>
  (JSON.parse(readFileSync(join(PINS, `${id}.json`), 'utf8')) as { signature: string }).signature

function withExchange(
  c: CorpusCase,
  id: string,
  exId: string,
  patch: (ex: Exchange) => Exchange,
): CorpusCase {
  const copy = structuredClone(c)
  const at = copy.exchanges.findIndex(e => e.id === exId)
  assert.ok(at >= 0, `${c.id}: corpus exchange ${exId}`)
  copy.exchanges[at] = patch(copy.exchanges[at]!)
  return { ...copy, id }
}

/** Variant id -> [base pin, changed exchange, change, expected confirmed]. */
const VARIANTS: Record<string, readonly [string, string, (ex: Exchange) => Exchange, boolean]> = {
  // The listing is refused to the anonymous caller: no public sighting remains, the soft-200 DELETE stays inert.
  'listing~401': [
    LISTING,
    'anon_list',
    ex => ({ ...ex, status: 401, body: '{"error":"authentication_required"}' }),
    true,
  ],
  // The anonymous DELETE serves a sign-in page instead of accepting the deletion: a soft refusal.
  'accepted~sign-in': [ACCEPTED, 'anon_same_object', ex => ({ ...ex, ...SIGN_IN }), true],
  // A bodiless 204 / 200 is a plain success, never a refusal page: the veto stays.
  'accepted~204-empty': [ACCEPTED, 'anon_same_object', ex => ({ ...ex, status: 204 }), false],
  'accepted~200-empty': [ACCEPTED, 'anon_same_object', ex => ({ ...ex, status: 200 }), false],
}

/** One spawn of the live kernel-parity-pin harness prefix over every case (one kernel load). */
async function judgeAll(
  t: TeardownHost,
  cases: readonly CorpusCase[],
): Promise<Map<string, Verdict>> {
  const harness = buildHarnessModule(readFileSync(PIN_TEST, 'utf8'), PIN_TEST)
  const cut = harness.indexOf(DRIVER_MARK)
  assert.ok(cut > 0, 'add-parity-pin harness driver marker')
  const dir = mkdtempSync(join(tmpdir(), 'sfk-anon-state-'))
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

describe('GEN10 P1 anon state refusal: only a refused replay of the probe is waived', () => {
  let verdicts: Map<string, Verdict>
  const verdict = (id: string): Verdict => {
    const v = verdicts.get(id)
    assert.ok(v, `no harness verdict for ${id}`)
    return v
  }

  before(async () => {
    const cases = [loadCase(LISTING), loadCase(ACCEPTED)]
    for (const [id, [base, exId, patch]] of Object.entries(VARIANTS))
      cases.push(withExchange(loadCase(base), id, exId, patch))
    verdicts = await judgeAll(SUITE_TEARDOWN, cases)
  })

  for (const id of [LISTING, ACCEPTED]) {
    it(`${id} rejects with its pinned signature`, () => {
      const c = loadCase(id)
      assert.equal(c.side, 'fp')
      assert.equal(c.expected.confirmed, false)
      const v = verdict(id)
      assert.equal(v.confirmed, false, `${id} confirmed: ${v.reason}`)
      assert.equal(v.signature, pinnedSignature(id))
    })
  }

  for (const [id, [, , , want]] of Object.entries(VARIANTS)) {
    it(`${id} ${want ? 'confirms' : 'keeps the public veto'}`, () => {
      const v = verdict(id)
      assert.equal(v.confirmed, want, `${id}: ${v.signature} ${v.reason}`)
      if (!want) assert.equal(v.signature, 'tenancy_canary/public_route_or_anon_canary_leak')
    })
  }
})
