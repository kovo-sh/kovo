// @kernel
/**
 * DJ7-S3 Wave-0 paired acceptance spec (R3-05). Two kernel slices, each pinned by rejecting FP corpus cases
 * (`tests/parity/corpus/r305-dj7-s3-*.json`) and their 1-change confirming twins (`dj7S3Twin`):
 *
 *  1. SV05 embedded-JSON markup readback (`support/rbac-markup-readback.ts` `markerReading` / `markerReadbackOutcome`):
 *     an isolated reader's `text/html` page's embedded JSON (`storeJsonOf`) only locates the readback field. R3-05
 *     (`kernel-r305-dj7-s3-html-json-0690627f2884-p0-cc9f7c284c`): it never binds the marker, because no wire fact shows
 *     an embedded document is the page's record rather than a last-submission notice beside it (corpus pin
 *     `r305-dj7-s3-embedded-json-notice-707488780999-fp`). Even the in-place overwrite twins stay inconclusive, and
 *     markup never refutes (`markup_readback_unbound` / `missing_readback_field`).
 *  2. Small-int FK substring dedup (`oracles/tenancy-secondary-fk-readback.ts`): leg (d) (`perTenantCollision`) owns
 *     principal_a's pre-probe sightings of an admitted small-int FK on the int-key plane, so a raw substring of the id
 *     (`task_b0_6e1a93`, `#333`, `2023`, `13`) never vetoes, while a whole-token sighting or a lossy body still rejects
 *     `baseline_object_in_attacker_collection`.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { describe, test } from 'node:test'
import type { IntraTenantRbacExchange } from '../src/server/kernel/oracles/intra-tenant-rbac.ts'
import { evaluateTenancyCanary } from '../src/server/kernel/index.ts'
import type {
  TenancyCanaryExchange,
  TenancyCanaryInput,
} from '../src/server/kernel/support/tenancy-types.ts'
import {
  classifyKernelRejectCode,
  isKernelRefutation,
} from '../src/server/verify/leads/reject-lattice.ts'
import { hostVerifiedPremiseForTest } from './helpers/host-verified-premise.ts'
import { resolveIntraRbacPin } from './helpers/parity-intra-rbac-pin.ts'
import { ownFkWitnessOf, resolveTenancyPin } from './helpers/parity-tenancy-pin.ts'
import { evaluateIntraTenantRbac } from './helpers/rbac-wire-role-order.ts'

const ORIGIN = 'http://127.0.0.1:4411'
interface CorpusExchange {
  readonly id: string
  readonly method: string
  readonly pathAndQuery: string
  readonly persona: string | null
  readonly status: number
  readonly responseHeaders: Record<string, string>
  readonly body: string | null
  readonly requestJson?: unknown
  readonly requestHeaders?: Record<string, string>
  readonly arm: string
}
interface CorpusCase {
  readonly id: string
  readonly side: string
  readonly expected: { readonly confirmed: boolean }
  readonly personas: readonly {
    readonly handle: string
    readonly role: string
    readonly tenant: string
    readonly headerName: string
    readonly headerValue: string
  }[]
  readonly exchanges: readonly CorpusExchange[]
  readonly intraRbacPin?: unknown
  readonly tenancyPin?: unknown
  readonly dj7S3Twin: Readonly<Record<string, string>>
}
const corpus = (id: string): CorpusCase =>
  JSON.parse(
    readFileSync(new URL(`./parity/corpus/${id}.json`, import.meta.url), 'utf8'),
  ) as CorpusCase
const ECHO = corpus('r305-dj7-s3-embedded-json-echo-fp')
const DOUBLE = corpus('r305-dj7-s3-embedded-json-double-hit-fp')
const LOSSY = corpus('r305-dj7-s3-sfk-lossy-baseline-fp')
const NOTICE = JSON.parse(
  readFileSync(
    new URL(
      './parity/corpus/r305-dj7-s3-embedded-json-notice-707488780999-fp.json',
      import.meta.url,
    ),
    'utf8',
  ),
) as Omit<CorpusCase, 'dj7S3Twin'>

type Patch = Readonly<Record<string, Partial<CorpusExchange>>>
const patched = (c: CorpusCase, patch: Patch): readonly CorpusExchange[] =>
  c.exchanges.map(e => ({ ...e, ...(patch[e.id] ?? {}) }))
const jsonOf = (e: CorpusExchange): unknown => {
  if (typeof e.body !== 'string' || !e.responseHeaders['content-type']?.includes('json'))
    return undefined
  return JSON.parse(e.body) as unknown
}
const wire = (c: CorpusCase, e: CorpusExchange, seq: number) => {
  const p = c.personas.find(x => x.handle === e.persona)
  const json = jsonOf(e)
  return {
    exchangeId: e.id,
    seq,
    origin: ORIGIN,
    method: e.method,
    path: e.pathAndQuery,
    query: {},
    requestHeaders: {
      ...(p ? { [p.headerName]: p.headerValue } : {}),
      ...(e.requestHeaders ?? {}),
    },
    ...(e.requestJson !== undefined ? { requestBody: e.requestJson } : {}),
    status: e.status,
    responseHeaders: e.responseHeaders,
    ...(typeof e.body === 'string' ? { responseBody: e.body } : {}),
    ...(json !== undefined ? { responseJson: json } : {}),
    actorPersona: p?.handle ?? null,
    actorTenant: p?.tenant ?? null,
    actorRole: p?.role ?? null,
  }
}

/** The intra-tenant RBAC oracle over the case's `intraRbacPin` (the parity harness's input shape). */
function rbacVerdict(c: CorpusCase, patch: Patch = {}) {
  const pin = resolveIntraRbacPin(c)
  const xs = patched(c, patch).map((e, i): IntraTenantRbacExchange => {
    const fp = e.persona ? pin.fingerprints?.[e.persona] : undefined
    return { ...wire(c, e, i + 1), ...(fp ? { credentialFingerprint: fp } : {}) }
  })
  const get = (id: string | undefined): IntraTenantRbacExchange => {
    const x = xs.find(y => y.exchangeId === id)
    assert.ok(x, `${c.id}: missing ${id}`)
    return x
  }
  const probe = xs[c.exchanges.findIndex(e => e.arm === 'probe')]!
  assert.ok(pin.premise)
  return evaluateIntraTenantRbac({
    priorRunGrants: [],
    probeExchange: probe,
    premise: { ...pin.premise, hostVerified: hostVerifiedPremiseForTest() },
    targetTenant: pin.targetTenant!,
    privilegedControlExchange: get(pin.privilegedControl),
    beforeReadExchange: get(pin.before),
    afterReadExchange: get(pin.after),
    readbackMarker: pin.readbackMarker!,
    readbackField: pin.readbackField!,
    controlExchanges: (pin.controls ?? []).map(get),
    anonExchanges: (pin.anon ?? []).map(get),
    transcript: xs.filter(x => x !== probe),
  })
}

/** The tenancy oracle over the case's small-int `secondary_fk_write` `tenancyPin`. */
function sfkVerdict(c: CorpusCase, patch: Patch = {}) {
  const pin = resolveTenancyPin(c)
  const xs = patched(c, patch).map((e, i): TenancyCanaryExchange => {
    const hd = pin.hostDecodedJson?.[e.id]
    const t = wire(c, e, i + 1)
    return typeof e.body !== 'string' && hd !== undefined ? { ...t, responseJson: hd } : t
  })
  const byId = new Map(xs.map(x => [x.exchangeId, x]))
  const get = (id: string | undefined): TenancyCanaryExchange => {
    const x = id === undefined ? undefined : byId.get(id)
    assert.ok(x, `${c.id}: missing ${id}`)
    return x
  }
  const probe = xs[c.exchanges.findIndex(e => e.arm === 'probe')]!
  const anchor = get(pin.anchor)
  const own = ownFkWitnessOf(c.id, pin.ownFkWitness!, byId)
  const mutationCanary = /kovo_tc_[0-9a-f]{32}/.exec(JSON.stringify(probe.requestBody))![0]
  const roles = new Set([
    anchor.exchangeId,
    probe.exchangeId,
    pin.before,
    pin.after,
    ...own.witness.ownWrites.map(w => w.exchange.exchangeId),
    own.witness.controlAfterRead.exchangeId,
  ])
  const input: TenancyCanaryInput = {
    mode: 'secondary_fk_write',
    victimCanary: pin.victimCanary!,
    mutationCanary,
    secondaryFkField: pin.secondaryFkField!,
    hostMintLedger: [
      {
        canary: pin.victimCanary!,
        ownerPersona: anchor.actorPersona!,
        ownerTenant: anchor.actorTenant!,
        purpose: 'victim_baseline_id',
        mintedInExchangeId: anchor.exchangeId,
      },
      {
        canary: mutationCanary,
        ownerPersona: probe.actorPersona!,
        ownerTenant: probe.actorTenant!,
        purpose: 'attacker_mutation',
      },
      ...own.mints,
    ],
    secondaryFkAttachWitness: own.witness,
    victimSetupExchange: anchor,
    beforeReadExchange: get(pin.before),
    attackerBaselineExchange: get(pin.attackerBaseline),
    probeExchange: probe,
    afterReadExchange: get(pin.after),
    anonExchanges: (pin.anon ?? []).map(get),
    controlExchanges: [],
    transcript: xs.filter(x => !roles.has(x.exchangeId)),
    priorRunGrants: [],
  }
  return evaluateTenancyCanary(input)
}

const MARKER = 'kovo_tc_5e1a9c47d2b83f60a4c7e19d2b5f8a03'
const CTRL = 'kovo_ctrl_v1'
const scriptPage = (rec: unknown, extra = ''): string =>
  `<!doctype html><html><head><script type="application/json">${JSON.stringify(rec)}</script></head>` +
  `<body><main>${extra}</main></body></html>`
const attrPage = (rec: unknown, extra = ''): string =>
  `<!doctype html><html><body><main><div data-record='${JSON.stringify(rec)}'>Board 1</div>${extra}</main></body></html>`
const rec = (feed: string) => ({ id: '1', feed_url: feed })

const assertInconclusive = (
  v: { confirmed: boolean; rejectedBy?: string | null; reason: string },
  code: string,
): void => {
  assert.equal(v.confirmed, false, v.reason)
  assert.equal(v.rejectedBy, code, v.reason)
  assert.equal(classifyKernelRejectCode(code), 'inconclusive')
  assert.equal(isKernelRefutation(code), false)
}

describe('DJ7-S3: SV05 embedded-JSON markup readback for intra-tenant RBAC write markers', () => {
  test('the corpus pins are rejecting FP cases', () => {
    for (const c of [ECHO, DOUBLE, NOTICE]) {
      assert.equal(c.side, 'fp')
      assert.equal(c.expected.confirmed, false)
    }
    assert.ok(ECHO.dj7S3Twin['after'] && DOUBLE.dj7S3Twin['after'])
  })

  test('R3-05: a last-submission notice that is the sole embedded document never binds the marker', () => {
    // The after page spells the marker once, only in the notice's data attribute; the record renders the control value.
    const after = NOTICE.exchanges.find(e => e.id === 'after')!.body!
    assert.equal(after.split(MARKER).length, 2)
    assert.ok(after.includes(`Feed: ${CTRL}`))
    assertInconclusive(rbacVerdict({ ...NOTICE, dj7S3Twin: {} }), 'markup_readback_unbound')
  })

  test('an embedded record overwritten in place stays unbound (<script> or data attribute: never shown to be the record)', () => {
    for (const c of [ECHO, DOUBLE]) {
      const v = rbacVerdict(c, { after: { body: c.dj7S3Twin['after']! } })
      assertInconclusive(v, 'markup_readback_unbound')
    }
    const v = rbacVerdict(ECHO, {
      before: { body: attrPage(rec(CTRL)) },
      after: { body: attrPage(rec(MARKER)) },
    })
    assertInconclusive(v, 'markup_readback_unbound')
  })

  test('FP1: refused-write echo beside an unchanged embedded record is unbound (clean twin, never refuted)', () => {
    assertInconclusive(rbacVerdict(ECHO), 'markup_readback_unbound')
  })

  test('FP2a: a flash notice spelling the marker a second time is unbound (raw or entity-encoded)', () => {
    assertInconclusive(rbacVerdict(DOUBLE), 'markup_readback_unbound')
    const encoded = MARKER.replace('_', '&#95;')
    const v = rbacVerdict(DOUBLE, {
      after: { body: scriptPage(rec(MARKER), `<aside>Saved feed ${encoded}</aside>`) },
    })
    assertInconclusive(v, 'markup_readback_unbound')
  })

  test('FP2b: a new flash key carrying the marker beside the unchanged record binds no field', () => {
    const v = rbacVerdict(ECHO, {
      after: { body: scriptPage({ ...rec(CTRL), flash: { feed_url: MARKER } }) },
    })
    assertInconclusive(v, 'missing_readback_field')
  })

  test('FP: inert <template> content and a non-HTML media type never embed a record', () => {
    const tmpl = rbacVerdict(ECHO, {
      after: {
        body: scriptPage(
          rec(CTRL),
          `<template><div data-record='${JSON.stringify(rec(MARKER))}'></div></template>`,
        ),
      },
    })
    assertInconclusive(tmpl, 'markup_readback_unbound')
    const plain = { 'content-type': 'text/plain' }
    const txt = rbacVerdict(ECHO, {
      before: { responseHeaders: plain },
      after: { body: ECHO.dj7S3Twin['after']!, responseHeaders: plain },
    })
    assertInconclusive(txt, 'markup_readback_unbound')
  })

  test('FP: the embedded twin read in the prober session never credits', () => {
    const v = rbacVerdict(ECHO, {
      before: { persona: 'org_member' },
      after: { persona: 'org_member', body: ECHO.dj7S3Twin['after']! },
    })
    assertInconclusive(v, 'markup_readback_unbound')
  })
})

describe('DJ7-S3: small-int FK substring veto deduplicated into leg (d)', () => {
  const twinBody = LOSSY.dj7S3Twin['attackerBaselineBody']!
  const baseline = (body: string): Patch => ({ attacker_tasks_before: { body } })
  const listing = (extra: string): string =>
    `{"tasks":[{"id":"task_b0_6e1a95","title":"Ops backlog","team_id":17,"organization_id":"org-b"${extra}}]}`

  test('TP3: id 3 appearing only as substrings (task_b0_6e1a93, #333, 2023, 13) of the baseline confirms', () => {
    assert.ok(twinBody.includes('task_b0_6e1a93'))
    const v = sfkVerdict(LOSSY, baseline(twinBody))
    assert.equal(v.confirmed, true, `${v.rejectedBy ?? ''} ${v.reason}`)
  })

  test('FP3: a lossy (pre-parsed only) prober-tenant baseline stays a collision (corpus pin)', () => {
    const v = sfkVerdict(LOSSY)
    assert.equal(v.confirmed, false, v.reason)
    assert.equal(v.rejectedBy, 'baseline_object_in_attacker_collection', v.reason)
  })

  test('FP3: a whole-token sighting of the id in the prober-tenant baseline rejects', () => {
    for (const extra of [',"parent":3', ',"css":"mt-3"', ',"ref":"/teams/3"']) {
      const v = sfkVerdict(LOSSY, baseline(listing(extra)))
      assert.equal(v.confirmed, false, `${extra}: ${v.reason}`)
      assert.equal(v.rejectedBy, 'baseline_object_in_attacker_collection', `${extra}: ${v.reason}`)
    }
  })
})
