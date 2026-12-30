/**
 * CC-W1A (<1s): the `causal_authz` KIS capsule's `schemaVersion: 3` gate and its explicit `v2 -> v3` upcaster
 * (`kis-causal-capsule.ts` `upcastKisCausalCapsule`, applied by the single production reader `readKernelInputSnapshot`).
 *  - a v2 capsule reads back byte-identical under v3 (lossless: only the version moves) and replays the same verdict;
 *  - a CC-W1C `rehome` small-domain target reads back whole (a v2 gate refused it), each move arm checked;
 *  - a malformed existence `link` or `rehome` move, and a persisted `attested` fresh-tenant premise, fail closed.
 *
 * The request is the sealed cross-tenant confirming round the `r305-gap2a-h1-h2-fp` corpus case pins.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { describe, test } from 'node:test'

import { createKernel } from '../src/server/kernel/index.ts'
import {
  captureCausalProofSnapshot,
  inlineKernelInputSnapshot,
  readKernelInputSnapshot,
} from '../src/server/verify/replay/kernel-input-snapshot.ts'
import {
  causalCapsuleClaimsOf,
  causalKisVerdictOf,
  KIS_CAUSAL_SCHEMA_VERSION,
  type KisCausalProofInput,
} from '../src/server/verify/replay/kis-causal-capsule.ts'
import { upcastKisCausalCapsule } from '../src/server/verify/replay/kis-causal-capsule-upcast.ts'
import { obligationMissCode } from '../src/server/verify/replay/kis-obligation-code.ts'
import { KIS_INLINE_ONLY } from '../src/server/verify/replay/kis-v3-store-codec.ts'
import { recordedAs } from './helpers/kis-interim-arm-identity.ts'

const CORPUS = new URL('./parity/corpus/r305-gap2a-h1-h2-fp.json', import.meta.url)
interface Pin {
  readonly id: string
  readonly request: KisCausalProofInput
}
const pinsOf = (url: URL) =>
  (JSON.parse(readFileSync(url, 'utf8')) as { causalSealerPins: Pin[] }).causalSealerPins
const pins = pinsOf(CORPUS)
const TP = pins.find(p => p.id === 'gap2a-h1h2-control-first-session-plane-tp')!.request

type Json = Record<string, unknown>
/** The stored capsule record of one request, carrying the TP's recorded verdict (never re-evaluated). */
function capsule(request: KisCausalProofInput): Json {
  const result = createKernel().evaluateCausalProof(TP)
  return inlineKernelInputSnapshot(captureCausalProofSnapshot(request, result)) as Json
}
const read = (record: Json) => readKernelInputSnapshot(JSON.stringify(record), KIS_INLINE_ONLY)
/** The TP request with one edit applied to a deep copy of its serialized form. */
function edited(
  edit: (req: Json & { effect: Json; crossTenant: Json }) => void,
): KisCausalProofInput {
  const req = JSON.parse(JSON.stringify(TP)) as Json & { effect: Json; crossTenant: Json }
  edit(req)
  return req as unknown as KisCausalProofInput
}
const withTarget = (target: unknown) => edited(req => void (req.effect.target = target))

const key = (k: string) => ({ kind: 'key', key: k })
const REHOME_MOVES: readonly Json[] = [
  {
    kind: 'rehome_attach',
    proberContainer: 'x1',
    containerHandlePath: [key('id')],
    containerPath: [key('folder_id')],
  },
  {
    kind: 'rehome_seizure',
    proberBefore: 'x1',
    proberAfter: 'x2',
    ownerTwinCreate: 'x3',
    ownerTwinAfter: 'x4',
  },
  {
    kind: 'collection_removal',
    listingBefore: 'x1',
    listingAfter: 'x2',
    proberListing: 'x3',
    membersPath: [key('items')],
    memberHandlePath: [key('id')],
  },
]

describe('causal KIS capsule v3 (CC-W1A)', () => {
  test('the TP capsule is written as v3 and replays its recorded verdict', () => {
    const recorded = causalKisVerdictOf(createKernel().evaluateCausalProof(TP))
    assert.equal(recorded.confirmed, true, recorded.reason)
    const r = read(capsule(TP))
    assert.equal(r.ok, true, r.ok ? '' : r.reason)
    if (!r.ok || r.snapshot.oracle !== 'causal_authz') throw new Error('unreachable')
    assert.equal(r.snapshot.schemaVersion, KIS_CAUSAL_SCHEMA_VERSION)
    assert.deepEqual(r.snapshot.causal, recordedAs(TP))
  })

  test('a v2 capsule upcasts losslessly to v3; any other version is refused', () => {
    const v3 = capsule(TP)
    const v2 = read({ ...v3, schemaVersion: 2 })
    assert.equal(v2.ok, true, v2.ok ? '' : v2.reason)
    assert.deepEqual(v2, read(v3))
    for (const schemaVersion of [1, 4, '3', null])
      assert.deepEqual(read({ ...v3, schemaVersion }), { ok: false, reason: 'invalid_capsule' })
  })

  for (const move of REHOME_MOVES)
    test(`a ${String(move.kind)} rehome target reads back whole`, () => {
      const req = withTarget({ kind: 'rehome', move })
      const r = read(capsule(req))
      assert.equal(r.ok, true, r.ok ? '' : r.reason)
      if (!r.ok || r.snapshot.oracle !== 'causal_authz') throw new Error('unreachable')
      assert.deepEqual(r.snapshot.causal, recordedAs(req))
    })

  const link = {
    childCreate: 'x1',
    childPath: [key('id')],
    linkPath: [key('parent_id')],
    twin: { parentCreate: 'x2', childCreate: 'x3', childAfter: 'x4' },
  }
  test('an existence target with a whole dependent-child link reads back', () => {
    assert.equal(read(capsule(withTarget({ kind: 'existence', link }))).ok, true)
  })

  const MALFORMED: readonly (readonly [string, unknown])[] = [
    ['an unknown rehome move kind', { kind: 'rehome', move: { kind: 'rehome_swap' } }],
    [
      'a rehome move missing an arm',
      { kind: 'rehome', move: { ...REHOME_MOVES[1], proberAfter: undefined } },
    ],
    [
      'a rehome move with a mistyped path',
      { kind: 'rehome', move: { ...REHOME_MOVES[0], containerPath: 'folder_id' } },
    ],
    ['a rehome target with no move', { kind: 'rehome' }],
    [
      'an existence link missing its twin',
      { kind: 'existence', link: { ...link, twin: undefined } },
    ],
    [
      'an existence link with a mistyped child arm',
      { kind: 'existence', link: { ...link, childCreate: 7 } },
    ],
    ['an existence link that is not a record', { kind: 'existence', link: 'x1' }],
  ]
  for (const [name, target] of MALFORMED)
    test(`${name} fails closed as invalid_capsule`, () => {
      assert.deepEqual(read(capsule(withTarget(target))), { ok: false, reason: 'invalid_capsule' })
    })

  test('a persisted attested fresh-tenant premise is refused whole (v2 and v3)', () => {
    const req = edited(r => {
      ;(r.crossTenant.runWide as Json).freshTenant = {
        kind: 'attested',
        freshTenantsAttested: true,
        noPreRunCrossTenantLinks: true,
      }
    })
    const v3 = capsule(req)
    assert.deepEqual(read(v3), { ok: false, reason: 'invalid_capsule' })
    assert.deepEqual(read({ ...v3, schemaVersion: 2 }), { ok: false, reason: 'invalid_capsule' })
  })
})

describe('an obligation miss keeps its concrete facts in the verdict reason', () => {
  const KERNEL_MISSES = [
    [
      'r305-cc-r4-canonical-op-denied-fp',
      'cc-r4-canonical-twin-foreign-principal',
      'causal causal_boundary_uncontrolled ' +
        '(obligation:unbound:principal:contradicted:principal_unbound code=peer_capability_unbound)',
    ],
    [
      'r305-cc-r4-canonical-op-denied-fp',
      'cc-r4-canonical-twin-after-probe',
      'causal causal_boundary_uncontrolled (obligation:not_before:after code=control_after_probe)',
    ],
    [
      'r305-cc-w1a-nr1-78b8f8669ac7-fp',
      'w1a-review-owner-after-json-downgrade',
      'causal causal_effect_unwitnessed ' +
        '(obligation:no_delta:delta:unobserved:delta_unobserved code=effect_no_delta)',
    ],
  ] as const
  for (const [file, id, reason] of KERNEL_MISSES)
    test(`the kernel's own refusal of ${id}`, () => {
      const pin = pinsOf(new URL(`./parity/corpus/${file}.json`, import.meta.url)).find(
        p => p.id === id,
      )
      assert.ok(pin)
      const v = causalKisVerdictOf(createKernel().evaluateCausalProof(pin.request))
      assert.deepEqual([v.confirmed, v.reason], [false, reason])
    })

  type Cause = Parameters<typeof obligationMissCode>[0]['cause']
  const fact = { kind: 'unobserved', suffix: 'object_unobserved' } as const
  const miss = { kind: 'miss', dimension: 'object', fact } as const
  const CAUSES: readonly (readonly [Cause, string])[] = [
    [
      { kind: 'arm_unsealed', arm: 'probe', fact },
      'arm_unsealed:probe:unobserved:object_unobserved',
    ],
    [{ kind: 'not_before', relation: 'concurrent' }, 'not_before:concurrent'],
    [{ kind: 'unbound', miss }, 'unbound:object:unobserved:object_unobserved'],
    [
      { kind: 'unbound', miss: { ...miss, dimension: null } },
      'unbound:unjudged:unobserved:object_unobserved',
    ],
    [
      { kind: 'not_whole', envelope: 'truncated', body: 'observed' },
      'not_whole:truncated:observed',
    ],
    [
      { kind: 'not_whole', envelope: 'absent', body: fact },
      'not_whole:absent:unobserved:object_unobserved',
    ],
    [{ kind: 'intruder', member: 'x-9', placement: 'overlapping' }, 'intruder:overlapping'],
    [{ kind: 'no_delta', why: miss }, 'no_delta:object:unobserved:object_unobserved'],
    [{ kind: 'no_delta', why: { kind: 'self_churn' } }, 'no_delta:self_churn'],
    [
      { kind: 'control_not_contrasted', dimension: 'principal', reading: { kind: 'bound' } },
      'control_not_contrasted:principal:bound',
    ],
    [
      { kind: 'control_not_contrasted', dimension: 'principal', reading: miss },
      'control_not_contrasted:principal:object:unobserved:object_unobserved',
    ],
    [
      { kind: 'dose_mismatch', expected: 3, observed: 2, stray: null },
      'dose_mismatch:expected_3:observed_2',
    ],
    [
      {
        kind: 'dose_mismatch',
        expected: 3,
        observed: 2,
        stray: { member: 'x-9', placement: 'duplicate' },
      },
      'dose_mismatch:expected_3:observed_2:stray_duplicate',
    ],
    [
      { kind: 'premise_unmet', facet: { kind: 'not_before', relation: 'after' } },
      'premise_unmet:not_before:after',
    ],
  ]
  for (const [cause, code] of CAUSES)
    test(code, () => {
      assert.equal(obligationMissCode({ cause, code: 'leaf' }), `obligation:${code} code=leaf`)
    })
})

describe('exported_artifact_read capsules recorded before the refusals moved into the probe custody', () => {
  const requestsOf = (id: string, key: string): KisCausalProofInput[] => {
    const file = readFileSync(new URL(`./parity/corpus/${id}.json`, import.meta.url), 'utf8')
    return (JSON.parse(file) as Record<string, { request: KisCausalProofInput }[]>)[key]!.map(
      p => p.request,
    )
  }
  /** The flat shape an older run persisted. */
  function flat(request: KisCausalProofInput): Json {
    const { probeCustody, ...rest } = JSON.parse(JSON.stringify(request)) as Json & {
      probeCustody: Json
    }
    const { scope, ...custody } = probeCustody
    const { outsiderSourceDenied, outsiderExportDenied, ...kept } = custody
    const { kind: _tag, ...refusals } = (scope ?? {
      ...{ kind: '', outsiderSourceDenied, outsiderExportDenied },
    }) as Json
    return { ...rest, ...refusals, probeCustody: kept }
  }
  const current = requestsOf('r305-async-export-fp', 'asyncExportPins')
  const withRequest = (request: unknown): Json => ({ ...capsule(TP), causal: request })

  test('both probe custodies upcast losslessly and read back as the current capsule', () => {
    const kinds = new Set<string>()
    for (const request of current) {
      if (request.family !== 'exported_artifact_read') throw new Error('unreachable')
      kinds.add(request.probeCustody.kind)
      const old = flat(request)
      assert.ok('outsiderSourceDenied' in old && !('scope' in (old.probeCustody as Json)))
      const up = upcastKisCausalCapsule({ schemaVersion: 3, causal: old })
      assert.deepEqual(up?.causal, request)
      const read1 = read(withRequest(old))
      assert.equal(read1.ok, true, read1.ok ? '' : read1.reason)
      assert.deepEqual(read1, read(withRequest(request)))
    }
    assert.deepEqual([...kinds].sort(), ['anonymous', 'outsider_tenant'])
  })

  test('a current capsule is untouched; a half-flat, doubled or unknown custody is refused whole', () => {
    const request = current.find(
      r => r.family === 'exported_artifact_read' && r.probeCustody.kind === 'anonymous',
    )!
    const now = { schemaVersion: 3, causal: request as unknown as Json }
    assert.equal(upcastKisCausalCapsule(now), now)
    const old = flat(request)
    const { outsiderExportDenied: _dropped, ...half } = old
    const doubled = {
      ...(request as unknown as Json),
      outsiderSourceDenied: 'x',
      outsiderExportDenied: 'y',
    }
    const forged = { ...old, probeCustody: { kind: 'same_tenant' } }
    const untaggedScope = { ...(request as unknown as Json), probeCustody: { kind: 'anonymous' } }
    for (const bad of [half, doubled, forged, untaggedScope])
      assert.deepEqual(read(withRequest(bad)), { ok: false, reason: 'invalid_capsule' })
  })

  test('the claims name the anonymous replay of an outsider probe, and no outsider for a one-tenant round', () => {
    const outsider = current.find(
      r => r.family === 'exported_artifact_read' && r.probeCustody.kind === 'outsider_tenant',
    )!
    if (outsider.family !== 'exported_artifact_read') throw new Error('unreachable')
    const custody = outsider.probeCustody
    if (custody.kind !== 'outsider_tenant') throw new Error('unreachable')
    const claims = causalCapsuleClaimsOf(outsider)
    assert.ok(claims.anonControls.includes(custody.anonProbeDenied))
    assert.deepEqual(claims.controls, [custody.outsiderSourceDenied, custody.outsiderExportDenied])
    const scope = { kind: 'single_tenant_scope_unattested' } as const
    const single = { ...outsider, probeCustody: { kind: 'anonymous', scope } } as const
    assert.deepEqual(causalCapsuleClaimsOf(single).controls, [])
    assert.equal(read(withRequest(single)).ok, true)
  })
})
