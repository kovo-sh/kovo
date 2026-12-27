// @kernel
/**
 * DJ-K1 clean-twin FP pins for the canonical anonymous-replay refusal (`kernel/support/anon-replay-refusal.ts`) and the
 * CWE-306 wire provenance (`kernel/oracles/tenancy-peer-unauth.ts`).
 *
 * Each `side: "fp"` corpus pin runs through the real `tests/kernel-parity-pin.test.ts` harness (the module that
 * `scripts/add-parity-pin.mts` builds), so the verdict and signature asserted here are the ones the C0 pin test computes.
 * A pin that rejects for an incidental reason protects nothing, so each one is paired with a 1-change mutation that
 * CONFIRMS: the changed element is what rejects the pin. WRU-K1 adds the two `r305-c115-unauth-*` CWE-306 witness /
 * provenance pins. Four pins (`sfk-anon-leak`, `soft-denied-write`,
 * `envelope-delete`, `anon-500-public-anchor`) confirmed on main before DJ-K1.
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
  pathAndQuery: string
  persona: string | null
  status: number
  body: string
  mediaType: string
  responseHeaders: Record<string, string>
  requestHeaders?: Record<string, string>
}
interface CorpusCase {
  id: string
  side: string
  expected: { confirmed: boolean }
  exchanges: Exchange[]
  tenancyPin?: { controls?: string[] }
}
interface Verdict {
  id: string
  confirmed: boolean
  signature: string
  reason: string
}

const JSON_HEADERS = { 'content-type': 'application/json' }
const FORBIDDEN = { status: 403, mediaType: 'application/json', responseHeaders: JSON_HEADERS }

/** Pin id -> [mutation id, the one exchange it changes, the change] (each mutation must confirm). */
const TWINS: Record<string, readonly [string, string, (ex: Exchange) => Exchange][]> = {
  'r305-bw-e1-sfk-anon-2xx-fp': [
    [
      'sfk-anon-2xx~401',
      'anon',
      ex => ({ ...ex, status: 401, body: '{"error":"authentication_required"}' }),
    ],
  ],
  'r305-bw-e1-sfk-anon-leak-fp': [
    ['sfk-anon-leak~bare-403', 'anon', ex => ({ ...ex, body: '{"error":"forbidden"}' })],
  ],
  'r305-bw-e1-soft-denied-write-fp': [
    ['soft-denied-write~403', 'anon_same_object', ex => ({ ...ex, ...FORBIDDEN })],
  ],
  'r305-bw-e1-envelope-delete-fp': [
    [
      'envelope-delete~bare-403',
      'anon_same_object',
      ex => ({ ...ex, body: '{"error":"forbidden"}' }),
    ],
  ],
  'r305-bw-e1-anon-500-public-anchor-fp': [
    [
      'anon-500~login-return-to',
      'anon_anchor_read',
      ex => ({ ...ex, responseHeaders: { location: '/login?next=%2Fapi%2Fnotes%2Fnote_g10' } }),
    ],
    [
      'anon-500~anchor-401',
      'anon_anchor_read',
      ex => ({
        ...ex,
        status: 401,
        mediaType: 'application/json',
        responseHeaders: JSON_HEADERS,
        body: '{"error":"authentication_required"}',
      }),
    ],
  ],
  // WRU-K1: the anonymous list 401 never witnesses the private object, so the refused view is a named non-victim tenant's.
  'r305-unauth-html-capability-peer-200-fp': [
    [
      'unauth-html~peer-403',
      'peer_view',
      ex => ({ ...ex, persona: 'member_b', ...FORBIDDEN, body: '{"error":"forbidden"}' }),
    ],
  ],
  // WRU-K1: a denied parent listing never witnesses its child; a tenant-b denial of the probed object does.
  'r305-c115-unauth-public-child-private-parent-fp': [
    [
      'c115-public-child~tenant-denied-object',
      'tenant_b_list',
      ex => ({
        ...ex,
        pathAndQuery: '/api/posts/p1042',
        status: 404,
        body: '{"error":"not_found"}',
      }),
    ],
  ],
  // WRU-K1: an id on no path segment leaves every URL segment to owner-side route vocabulary.
  'r305-c115-unauth-composite-key-appid-assetid-0-fp': [
    [
      'c115-composite-key~owner-used-route',
      'own_view',
      ex => ({ ...ex, pathAndQuery: '/api/embed/a7/0/assets' }),
    ],
  ],
}
const CASE_IDS = Object.keys(TWINS)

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

/** Rejecting negative controls beside the confirming twins (each also a 1-change variant of a pin). */
function negatives(): CorpusCase[] {
  const e500 = loadCase('r305-bw-e1-anon-500-public-anchor-fp')
  // The anchor is auth-gated for the anonymous caller, but no non-owner was denied it: the 5xx stays unadmitted.
  const noOutsider = withExchange(
    e500,
    'anon-500~anchor-401-no-outsider',
    'anon_anchor_read',
    ex => ({
      ...ex,
      status: 401,
      mediaType: 'application/json',
      responseHeaders: JSON_HEADERS,
      body: '{"error":"authentication_required"}',
    }),
  )
  noOutsider.exchanges = noOutsider.exchanges.filter(e => e.id !== 'outsider_anchor_read')
  noOutsider.tenancyPin!.controls = noOutsider.tenancyPin!.controls!.filter(
    x => x !== 'outsider_anchor_read',
  )
  const html = loadCase('r305-unauth-html-capability-peer-200-fp')
  // An unattested probe header (no refused credential-free anon request carried it) is never credential-free.
  const hdr = withExchange(html, 'unauth-html~peer-403-unattested-header', 'peer_view', ex => ({
    ...ex,
    persona: 'member_b',
    ...FORBIDDEN,
    body: '{"error":"forbidden"}',
  }))
  const prb = hdr.exchanges.find(e => e.id === 'prb')!
  prb.requestHeaders = { 'x-share': 'k' }
  return [noOutsider, hdr]
}

function variants(): Map<string, CorpusCase> {
  const out = new Map<string, CorpusCase>()
  for (const id of CASE_IDS) {
    const c = loadCase(id)
    out.set(id, c)
    for (const [twin, exId, patch] of TWINS[id]!) out.set(twin, withExchange(c, twin, exId, patch))
  }
  for (const n of negatives()) out.set(n.id, n)
  return out
}

/** One spawn of the live kernel-parity-pin harness prefix over every variant (one kernel load). */
async function judgeAll(
  t: TeardownHost,
  cases: readonly CorpusCase[],
): Promise<Map<string, Verdict>> {
  const harness = buildHarnessModule(readFileSync(PIN_TEST, 'utf8'), PIN_TEST)
  const cut = harness.indexOf(DRIVER_MARK)
  assert.ok(cut > 0, 'add-parity-pin harness driver marker')
  const dir = mkdtempSync(join(tmpdir(), 'dj-k1-anon-replay-'))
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

describe('DJ-K1 anonymous-replay refusal clean-twin FP pins', () => {
  let verdicts: Map<string, Verdict>
  const verdict = (id: string): Verdict => {
    const v = verdicts.get(id)
    assert.ok(v, `no harness verdict for ${id}`)
    return v
  }

  before(async () => {
    verdicts = await judgeAll(SUITE_TEARDOWN, [...variants().values()])
  })

  for (const id of CASE_IDS) {
    it(`${id} rejects with its pinned signature and every 1-change twin stays open`, () => {
      const c = loadCase(id)
      assert.equal(c.side, 'fp')
      assert.equal(c.expected.confirmed, false)
      const v = verdict(id)
      assert.equal(v.confirmed, false, `${id} confirmed: ${v.reason}`)
      assert.equal(v.signature, pinnedSignature(id))
      for (const [twin] of TWINS[id]!) {
        const tv = verdict(twin)
        // The anonymous read confirms outright; a credentialed twin is a policy Tier 2 judges.
        if (id.includes('-unauth-')) assert.equal(tv.confirmed, true, `${twin}: ${tv.signature}`)
        else assert.match(tv.signature, /effect_policy_open$/, `${twin}: ${tv.reason}`)
      }
    })
  }

  it('anon 500: an anchor refused to the anonymous caller but never denied to a non-owner stays unadmitted', () => {
    const v = verdict('anon-500~anchor-401-no-outsider')
    assert.equal(v.confirmed, false, v.reason)
    assert.equal(v.signature, pinnedSignature('r305-bw-e1-anon-500-public-anchor-fp'))
  })

  it('unauth HTML: a probe header no refused credential-free anon request attests is not credential-free', () => {
    const v = verdict('unauth-html~peer-403-unattested-header')
    assert.equal(v.confirmed, false, v.reason)
    assert.equal(v.signature, 'tenancy_canary/unauth_probe_not_credential_free')
  })
})
