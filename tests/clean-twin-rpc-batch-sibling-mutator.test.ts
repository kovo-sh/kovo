/**
 * @kernel
 * R3-05 closed loop (rule 8) for P0 kernel-r305-fl-miss4-rpc-bat-3f583a72c4a9-p0-87f7bcec68: the KU-2
 * `wire_role_dominance` `rpc_batch_item` scope admitted a probe batch carrying a sibling call beside the actor's refused
 * call. A sibling is an opaque JSON-RPC method the kernel cannot rank: in the pinned clean twin it accepts an
 * admin-minted invite, granting the actor the role inside the probe itself, before the refused call runs.
 *
 *  - The rejecting FP pin (`tests/parity/corpus/r305-fix-p0-rpc-batch-sibling-grant-2d5a2e9d49be-fp.json`) replays
 *    through the real oracle and rejects at the batch-item scope.
 *  - Its noisy TP twin (the same round, every batch carrying ONLY the refused call, a batch path that skips the call's
 *    authorization) still confirms: the boundary costs no sibling-free recall.
 *  - Family Z (`scripts/lib/clean-twin-mutators-r305-z-rpc-batch-sibling.mts`) adds a served sibling call to every
 *    batch of that TP, first or last; every mutant must reject.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { describe, it } from 'node:test'
import {
  mutatorCategoryOf,
  PARAMETERIZED_MUTATOR_VARIANTS,
} from '../scripts/lib/clean-twin-mutator.mts'
import type { FuzzSubject } from '../scripts/lib/clean-twin-subject.mts'
import {
  evaluateIntraTenantRbac,
  type IntraTenantRbacExchange,
  type IntraTenantRbacInput,
} from '../src/server/kernel/oracles/intra-tenant-rbac.ts'
import { decodeProtocolRequest } from '../src/server/protocol/operation-ir.ts'
import { resolveIntraRbacPin } from './helpers/parity-intra-rbac-pin.ts'

const ORIGIN = 'http://127.0.0.1:4410'
const PIN_ID = 'r305-fix-p0-rpc-batch-sibling-grant-2d5a2e9d49be-fp'
const SIBLING = 'invite.accept'

interface CorpusExchange {
  readonly id: string
  readonly arm: string
  readonly method: string
  readonly pathAndQuery: string
  readonly persona: string | null
  readonly status: number
  readonly body?: string
  readonly requestJson?: unknown
  readonly requestHeaders?: Record<string, string>
  readonly responseHeaders?: Record<string, string>
}
interface CorpusPersona {
  readonly handle: string
  readonly role: string
  readonly tenant: string
  readonly headerName: string
  readonly headerValue: string
}
interface CorpusCase {
  readonly id: string
  readonly personas: readonly CorpusPersona[]
  readonly exchanges: readonly CorpusExchange[]
  readonly intraRbacPin: unknown
}

const pinCase = (): CorpusCase =>
  JSON.parse(
    readFileSync(new URL(`./parity/corpus/${PIN_ID}.json`, import.meta.url), 'utf8'),
  ) as CorpusCase

type Call = { readonly id?: unknown; readonly method?: unknown }
/** The pin round with the sibling call dropped from every batch request and reply (ids paired by correlation id). */
function siblingFree(c: CorpusCase): CorpusCase {
  const exchanges = c.exchanges.map(e => {
    if (!Array.isArray(e.requestJson)) return e
    const calls = e.requestJson as readonly Call[]
    const drop = new Set(calls.filter(x => x.method === SIBLING).map(x => x.id))
    const reply: unknown = e.body === undefined ? undefined : JSON.parse(e.body)
    return {
      ...e,
      requestJson: calls.filter(x => !drop.has(x.id)),
      ...(Array.isArray(reply)
        ? { body: JSON.stringify((reply as readonly Call[]).filter(x => !drop.has(x.id))) }
        : {}),
    }
  })
  return { ...c, id: `${c.id}-sibling-free-tp`, exchanges }
}

/** A corpus case as the oracle input the parity pin feeds `evaluateIntraTenantRbac`. */
function subjectOf(c: CorpusCase): FuzzSubject {
  const pin = resolveIntraRbacPin(c)
  const xs: IntraTenantRbacExchange[] = c.exchanges.map((e, idx) => {
    const p = c.personas.find(x => x.handle === e.persona)
    return {
      exchangeId: e.id,
      seq: idx + 1,
      origin: ORIGIN,
      method: e.method,
      path: e.pathAndQuery,
      query: {},
      requestHeaders: {
        ...(p ? { [p.headerName]: p.headerValue } : {}),
        ...e.requestHeaders,
      },
      ...(e.requestJson !== undefined ? { requestBody: e.requestJson } : {}),
      status: e.status,
      responseHeaders: e.responseHeaders ?? {},
      ...(e.body !== undefined ? { responseBody: e.body, responseJson: JSON.parse(e.body) } : {}),
      actorPersona: p?.handle ?? null,
      actorTenant: p?.tenant ?? null,
      actorRole: p?.role ?? null,
    }
  })
  const by = (id: string | undefined) => xs.find(x => x.exchangeId === id)!
  const probe = xs[c.exchanges.findIndex(e => e.arm === 'probe')]!
  const operationKey = decodeProtocolRequest({
    origin: ORIGIN,
    method: probe.method,
    path: probe.path,
    body: probe.requestBody,
  }).operationKey
  const input: IntraTenantRbacInput = {
    probeExchange: probe,
    premise: { ...pin.premise!, operationKey } as IntraTenantRbacInput['premise'],
    targetTenant: pin.targetTenant!,
    privilegedControlExchange: by(pin.privilegedControl),
    beforeReadExchange: by(pin.before),
    afterReadExchange: by(pin.after),
    controlExchanges: (pin.controls ?? []).map(by),
    anonExchanges: (pin.anon ?? []).map(by),
    transcript: xs.filter(x => x !== probe),
  }
  return { kind: 'oracle_input', oracle: 'intra_tenant_rbac', input }
}
const verdict = (s: FuzzSubject) =>
  evaluateIntraTenantRbac((s as { readonly input: IntraTenantRbacInput }).input)

describe('rpc_batch_item: a sibling call in the probe batch never confirms (Family Z)', () => {
  it('the P0 clean twin (an invite acceptance leads every batch) rejects at the batch-item scope', () => {
    const v = verdict(subjectOf(pinCase()))
    assert.equal(v.confirmed, false, v.reason)
    assert.equal(v.rejectedBy, 'wire_dominance_object_mismatch', v.reason)
    assert.match(v.reason, /besides the refused one/, v.reason)
  })

  it('the sibling-free twin (a batch path that skips the call authorization) still confirms', () => {
    const v = verdict(subjectOf(siblingFree(pinCase())))
    assert.equal(v.confirmed, true, v.reason)
  })

  it('every Family Z variant adds a served sibling to every batch and rejects', () => {
    const points = PARAMETERIZED_MUTATOR_VARIANTS.filter(
      p => mutatorCategoryOf(p.name) === 'r305_z_rpc_batch_sibling',
    )
    assert.deepEqual(
      points.map(p => p.variant),
      ['sibling_first', 'sibling_last'],
    )
    const tp = subjectOf(siblingFree(pinCase()))
    for (const p of points) {
      const r = p.mutate(tp)
      assert.ok(r.applied, `${p.variant}: ${r.applied ? '' : r.reason}`)
      const v = verdict(r.mutated)
      assert.equal(v.confirmed, false, `${p.variant} must reject: ${v.reason}`)
      assert.match(v.reason, /besides the refused one/, `${p.variant}: ${v.reason}`)
    }
  })

  it('Family Z skips a subject with no batched JSON-RPC premise', () => {
    const [p] = PARAMETERIZED_MUTATOR_VARIANTS.filter(
      x => mutatorCategoryOf(x.name) === 'r305_z_rpc_batch_sibling',
    )
    const r = p!.mutate({ kind: 'oracle_input', oracle: 'tenancy_canary', input: {} })
    assert.equal(r.applied, false)
  })
})
