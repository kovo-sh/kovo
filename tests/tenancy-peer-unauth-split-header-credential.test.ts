// @kernel
/**
 * DJ-K1 post-merge P0 (R3-05): CWE-306 probe header provenance never unions header pairs across anonymous controls.
 *
 * A teammate authenticates with a two-header client credential. The anonymous probe sends exactly that pair. Each half
 * rode a different credential-free anonymous request the server refused `401`, so a per-pair union credited the probe as
 * credential-free and then exempted the teammate's header values from the secrets veto. Only ONE refused request that
 * carried every probe header pair together attests the probe. Runs through the real `tests/kernel-parity-pin.test.ts`
 * harness (the module `scripts/add-parity-pin.mts` builds), so the verdict is the one the C0 pin test computes.
 * R3-05 review: one `401` control carrying the whole pair still never exempts a principal's host-custodied credential
 * headers from the secrets veto (a route-scoped credential is refused elsewhere); the confirming twin is the same joint
 * `401` witness over headers no principal holds in host custody, so the split and the custody are what reject.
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
const PIN_ID = 'r305-dj-k1-unauth-split-header-credential-44306b0c31a8-fp'
const CUSTODY_ID = 'r305-review-dj-k1-unauth-joint-401-custodied-credential-fp'
const DRIVER_MARK = '// ---- add-parity-pin driver ----'

interface Exchange {
  id: string
  requestHeaders?: Record<string, string>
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

const load = (dir: string, id: string): unknown =>
  JSON.parse(readFileSync(join(REPO, 'tests', 'parity', dir, `${id}.json`), 'utf8'))
const pin = load('corpus', PIN_ID) as CorpusCase
const custodyPin = load('corpus', CUSTODY_ID) as CorpusCase

function variant(id: string, patch: (c: CorpusCase) => void): CorpusCase {
  const c = structuredClone(pin)
  patch(c)
  return { ...c, id }
}
const exchange = (c: CorpusCase, id: string): Exchange => {
  const ex = c.exchanges.find(e => e.id === id)
  assert.ok(ex, `${c.id}: corpus exchange ${id}`)
  return ex
}
const probeHeaders = (c: CorpusCase): Record<string, string> => exchange(c, 'prb').requestHeaders!

/**
 * One `401` control carries the whole probe header set, which the teammate also sends but outside its host custody (a
 * client build tag beside its custodied credential pair): attested, and the custodied pair still never reaches the probe.
 */
const BUILD = { 'x-client-build': 'build_9f3k2m7q4w' }
/**
 * WRU-K1: the anonymous parent-list `401` no longer witnesses a private child, so the twin carries the CWE-306
 * private-object witness: a named non-victim tenant denied `404` on the probed object after setup.
 */
const OUTSIDER = {
  handle: 'outsider_b',
  roleLabel: 'member (tenant-b)',
  role: 'member',
  tenant: 'tenant-b',
  auth: 'bearer',
  headerName: 'authorization',
  headerValue: 'Bearer parity-djk1-split-outsider-b',
}
const jointTwin = {
  ...structuredClone(custodyPin),
  id: 'split-header~joint-401-uncustodied',
  personas: [
    ...(structuredClone(custodyPin) as unknown as { personas: unknown[] }).personas,
    OUTSIDER,
  ],
  exchanges: [
    ...custodyPin.exchanges.map(e =>
      e.id === 'prb' || e.id === 'anon_list'
        ? { ...e, requestHeaders: { ...BUILD } }
        : e.id === 'peer_view'
          ? { ...e, requestHeaders: { ...e.requestHeaders, ...BUILD } }
          : e,
    ),
    {
      ...structuredClone(exchange(custodyPin, 'peer_view')),
      id: 'outsider_denied',
      persona: OUTSIDER.handle,
      status: 404,
      body: JSON.stringify({ error: 'not_found' }),
      requestHeaders: {},
    },
  ],
}
/** Both halves on each control, but the controls disagree on the secret: still no single witness of the probe pair. */
const mismatchedJoint = variant('split-header~joint-401-other-secret', c => {
  const h = probeHeaders(c)
  const [[idName, idValue], [secretName]] = Object.entries(h)
  exchange(c, 'anon_setup').requestHeaders = { [idName!]: idValue!, [secretName!]: 'aks_other' }
  exchange(c, 'anon_list').requestHeaders = { [secretName!]: h[secretName!]! }
})

async function judgeAll(
  t: TeardownHost,
  cases: readonly CorpusCase[],
): Promise<Map<string, Verdict>> {
  const harness = buildHarnessModule(readFileSync(PIN_TEST, 'utf8'), PIN_TEST)
  const cut = harness.indexOf(DRIVER_MARK)
  assert.ok(cut > 0, 'add-parity-pin harness driver marker')
  const dir = mkdtempSync(join(tmpdir(), 'dj-k1-split-header-'))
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

describe('CWE-306 probe header provenance: one refused control must carry the whole probe header set', () => {
  let verdicts: Map<string, Verdict>
  const verdict = (id: string): Verdict => {
    const v = verdicts.get(id)
    assert.ok(v, `no harness verdict for ${id}`)
    return v
  }
  before(async () => {
    verdicts = await judgeAll({ defer: fn => after(fn) }, [
      pin,
      custodyPin,
      jointTwin,
      mismatchedJoint,
    ])
  })

  it('a credential pair whose halves rode different 401 controls is not credential-free', () => {
    assert.equal(pin.side, 'fp')
    assert.equal(pin.expected.confirmed, false)
    const v = verdict(PIN_ID)
    assert.equal(v.confirmed, false, v.reason)
    assert.equal(v.signature, 'tenancy_canary/unauth_probe_not_credential_free')
    const signed = load('pin-signatures', PIN_ID) as { signature: string }
    assert.equal(v.signature, signed.signature)
  })

  it('controls that each carry another value for a probe header never attest the probe pair', () => {
    const v = verdict('split-header~joint-401-other-secret')
    assert.equal(v.confirmed, false, v.reason)
    assert.equal(v.signature, 'tenancy_canary/unauth_probe_not_credential_free')
  })

  it("one 401 control carrying the whole pair never un-custodies a principal's attested credential", () => {
    assert.equal(custodyPin.side, 'fp')
    assert.deepEqual(exchange(custodyPin, 'anon_list').requestHeaders, probeHeaders(custodyPin))
    const v = verdict(CUSTODY_ID)
    assert.equal(v.confirmed, false, v.reason)
    const signed = load('pin-signatures', CUSTODY_ID) as { signature: string }
    assert.equal(v.signature, signed.signature)
  })

  it('twin: one 401 control carrying the whole probe pair, outside any principal custody, confirms', () => {
    const v = verdict('split-header~joint-401-uncustodied')
    assert.equal(v.confirmed, true, `${v.signature} ${v.reason}`)
  })
})
