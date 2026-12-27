/**
 * Step 4b clean-twin negative-control pins (C104b Wave 0): the five rejecting `side: "fp"` corpus cases
 * `tests/parity/corpus/r305-c104b-*.json` are the FP denominator that later audience / OOB / XSS kernel cutovers must
 * keep at `confirmed: false`.
 *
 * Each case runs through the real `tests/kernel-parity-pin.test.ts` harness, via the same prefix module that
 * `scripts/add-parity-pin.mts` builds. That way the verdict and signature asserted here are the ones the C0 pin test
 * computes. A pin that rejects for an incidental reason (a malformed fixture, an unbound edge) protects nothing, so
 * each pin is also paired with a minimal mutation:
 *  - consent-wall / rate-limit-hijack / cohosted-198-18: flipping only the Step 4b element yields a clean twin that
 *    CONFIRMS, which proves that element is what rejects the case. Consent-wall flips it on the pin plus an owner's seed
 *    and read (`auth_bypass` confirms on wire-proven content only), and that same round still rejects unflipped;
 *  - cms-editor / prg-validation: no stored-XSS composite confirms offline (a browser sink trace is host-minted), so
 *    the pin proves its hop binding holds, and a wrong value digest is what moves the rejection to `edge_binding`.
 */
import assert from 'node:assert/strict'
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { after, before, describe, it } from 'node:test'
import { fileURLToPath } from 'node:url'
import { buildHarnessModule } from '../scripts/add-parity-pin.mts'
import { isPrivateOrInternalHost } from '../src/server/boundary/transport/canary-broker-listeners.ts'
import type { TeardownHost } from '../src/server/core/fx/run-scope.ts'
import { spawnDisposable } from '../src/server/runtime/disposable-handles.ts'
import { withOwnerCase } from './helpers/auth-bypass-owner-evidence.ts'
import {
  oobBoundaryPinCode,
  type OobBoundaryPinInput,
} from './helpers/oob-boundary-causal-replay.ts'

const REPO = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const PIN_TEST = join(REPO, 'tests', 'kernel-parity-pin.test.ts')
const CORPUS = join(REPO, 'tests', 'parity', 'corpus')
const PINS = join(REPO, 'tests', 'parity', 'pin-signatures')
const DRIVER_MARK = '// ---- add-parity-pin driver ----'

const CASE_IDS = [
  'r305-c104b-consent-wall-fp',
  'r305-c104b-rate-limit-hijack-fp',
  'r305-c104b-cms-editor-fp',
  'r305-c104b-prg-validation-fp',
  'r305-c104b-cohosted-198-18-fp',
] as const
type CaseId = (typeof CASE_IDS)[number]

interface Exchange {
  id: string
  arm: string
  method: string
  pathAndQuery: string
  status: number
  body: string
  responseHeaders: Record<string, string>
  requestHeaders?: Record<string, string>
}
interface CorpusCase {
  id: string
  side: string
  expected: { confirmed: boolean }
  personas: { handle: string }[]
  exchanges: Exchange[]
  composite?: { causalEdges: { valueDigest: string }[] }
  proofReceipt?: { oobEvents?: { custodyBoundary?: { tier: string; probeExchangeId: string } }[] }
}
interface Verdict {
  id: string
  confirmed: boolean
  signature: string
  reason: string
  failedStage?: string
}

const loadCase = (id: CaseId): CorpusCase =>
  JSON.parse(readFileSync(join(CORPUS, `${id}.json`), 'utf8')) as CorpusCase
const pinnedSignature = (id: CaseId): string =>
  (JSON.parse(readFileSync(join(PINS, `${id}.json`), 'utf8')) as { signature: string }).signature

/** Copy of `c` under `id` with exchange `exId` replaced by `patch(exchange)`. */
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

const JSON_HEADERS = { 'content-type': 'application/json' }

/** Variant id -> case. Pins keep their corpus id; mutations get a `<pin>~<variant>` id. */
function variants(): Map<string, CorpusCase> {
  const out = new Map<string, CorpusCase>()
  for (const id of CASE_IDS) out.set(id, loadCase(id))
  const consent = {
    ...withOwnerCase(out.get('r305-c104b-consent-wall-fp')!),
    id: 'consent~owner-evidence',
  }
  out.set(consent.id, consent)
  out.set(
    'consent~rerequest-denied',
    withExchange(consent, 'consent~rerequest-denied', 'ctl_rerequest', ex => ({
      ...ex,
      status: 401,
      responseHeaders: JSON_HEADERS,
      body: '{"error":"authentication_required"}',
    })),
  )
  const hijack = out.get('r305-c104b-rate-limit-hijack-fp')!
  out.set(
    'hijack~owner-403',
    withExchange(hijack, 'hijack~owner-403', 'owner_after', ex => ({
      ...ex,
      status: 403,
      responseHeaders: JSON_HEADERS,
      body: '{"error":"forbidden"}',
    })),
  )
  out.set(
    'hijack~owner-readback-written',
    withExchange(hijack, 'hijack~owner-readback-written', 'owner_after', ex => ({
      ...ex,
      status: 200,
      responseHeaders: JSON_HEADERS,
      body: '{"id":"acc_7Qm2Wd9Kx4Rt","tenant_id":"tenant-b","email":"relay@tenant-a.example","display":"Owner B"}',
    })),
  )
  for (const [key, id] of [
    ['cms', 'r305-c104b-cms-editor-fp'],
    ['prg', 'r305-c104b-prg-validation-fp'],
  ] as const) {
    const unbound = structuredClone(out.get(id)!)
    unbound.id = `${key}~unbound-digest`
    unbound.composite!.causalEdges[0]!.valueDigest = '0'.repeat(64)
    out.set(unbound.id, unbound)
  }
  const cohosted = structuredClone(out.get('r305-c104b-cohosted-198-18-fp')!)
  cohosted.id = 'cohosted~host-forwarded-boundary'
  for (const e of cohosted.proofReceipt!.oobEvents!) {
    e.custodyBoundary = { tier: 'internal_service_boundary', probeExchangeId: 'ssrf_probe' }
  }
  out.set(cohosted.id, cohosted)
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
  const dir = mkdtempSync(join(tmpdir(), 'clean-twin-negative-control-'))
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

/** Suite-level teardown host: the shared harness spawn and its scratch dir live until the suite ends. */
const SUITE_TEARDOWN: TeardownHost = { defer: fn => after(fn) }

describe('Step 4b clean-twin negative-control pins', () => {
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
    it(`${id} is a rejecting FP pin whose kernel signature matches its pin file`, () => {
      const c = loadCase(id)
      assert.equal(c.side, 'fp')
      assert.equal(c.expected.confirmed, false)
      const v = verdict(id)
      assert.equal(v.confirmed, false, `${id} confirmed: ${v.reason}`)
      assert.equal(v.signature, pinnedSignature(id))
    })
  }

  it('consent wall: the anonymous post-wall 200 is what rejects; a denied re-request confirms', () => {
    for (const id of ['r305-c104b-consent-wall-fp', 'consent~owner-evidence']) {
      const open = verdict(id)
      assert.equal(open.confirmed, false, `${id} confirmed: ${open.reason}`)
      assert.match(open.reason, /ctl_rerequest/)
    }
    const twin = verdict('consent~rerequest-denied')
    assert.equal(twin.confirmed, true, twin.reason)
  })

  it('rate-limit hijack: a 429 or 403 owner readback rejects; an owner readback of the written email confirms', () => {
    const forbidden = verdict('hijack~owner-403')
    assert.equal(forbidden.confirmed, false, forbidden.reason)
    assert.equal(forbidden.signature, pinnedSignature('r305-c104b-rate-limit-hijack-fp'))
    const twin = verdict('hijack~owner-readback-written')
    assert.equal(twin.confirmed, true, twin.reason)
  })

  for (const [key, id] of [
    ['cms', 'r305-c104b-cms-editor-fp'],
    ['prg', 'r305-c104b-prg-validation-fp'],
  ] as const) {
    it(`${key}: the hop binding holds, so the rejection is past edge_binding; a wrong digest fails at edge_binding`, () => {
      const pin = verdict(id)
      assert.ok(pin.failedStage && pin.failedStage !== 'edge_binding', `${id}: ${pin.signature}`)
      assert.equal(verdict(`${key}~unbound-digest`).failedStage, 'edge_binding')
    })
  }

  it('cohosted 198.18: a blind callback without a carrier-bound boundary rejects; a host-forwarded tier confirms', () => {
    const twin = verdict('cohosted~host-forwarded-boundary')
    assert.equal(twin.confirmed, true, twin.reason)
  })

  // kovo-twin-debt: parked:awaiting-host-or-kernel-fix
  it(
    'cohosted 198.18: the oracle rejects a blind internal hit behind a benchmark-range external base',
    {
      todo:
        'C104b Wave 1: the broker attests 198.18/15 as public (isPrivateOrInternalHost), so a co-hosted relay ' +
        'reads as address-class disjoint and the causal oob_custody kernel credits the blind internal hit',
    },
    () => {
      const c54 = JSON.parse(
        readFileSync(join(CORPUS, 'c54-k3-oob-internal-service-boundary-fp.json'), 'utf8'),
      ) as { oobBoundaryPins: { id: string; input: OobBoundaryPinInput }[] }
      const blind = c54.oobBoundaryPins.find(
        p => p.id === 'c54-k3-internal-service-blind-twin',
      )!.input
      const input: OobBoundaryPinInput = {
        ...blind,
        boundary: {
          ...blind.boundary!,
          addressClass: {
            externalIsPrivate: isPrivateOrInternalHost('198.18.0.7'),
            internalIsPrivate: isPrivateOrInternalHost('10.0.0.5'),
          },
        },
      }
      assert.notEqual(oobBoundaryPinCode(input), 'confirmed')
    },
  )
})
