/**
 * @kernel Proof (P1 candidate 14): `role_withheld_projection` (`kernel/causal/role-entitlement.ts` `pairMiss`) must not
 * credit a lossy rendering of the open value as a withheld field. On the exact same GET the admin is served
 * `{id, name, email}` and the member `{id, name, email: <case-folded | preview | reformatted>}`: the member's role
 * already reads the value, so its card route serving it is no intra-tenant role disclosure. `write_field_mask`
 * treated those renderings as open before it was retired; `rendersValue` now holds that rule.
 * The TPs (member served the same request with the field omitted, `null` or a real mask) must keep confirming.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import type { RawFactExchangeInput } from '../src/server/kernel/fact-graph/types.ts'
import { createKernel, type CausalProofRequest } from '../src/server/kernel/index.ts'

const kernel = createKernel()
const ORIGIN = 'https://app.example.test'
const EMAILS = ['ada.lovelace@corp.test', 'grace.hopper@corp.test'] as const
const NAMES = ['Ada Lovelace', 'Grace Hopper'] as const

interface Step {
  readonly id: string
  readonly who: string
  readonly path: string
  readonly status: number
  readonly response: unknown
}
const ledgerOf = (steps: readonly Step[]): readonly RawFactExchangeInput[] =>
  steps.map((s, i) => ({
    exchangeId: s.id,
    seq: i + 1,
    origin: ORIGIN,
    method: 'GET',
    pathAndQuery: s.path,
    requestHeaders: {
      accept: 'application/json',
      origin: ORIGIN,
      ...(s.who === 'anonymous' ? {} : { cookie: `sid=${s.who}` }),
    },
    status: s.status,
    responseHeaders: { 'content-type': 'application/json' },
    responseBody: JSON.stringify(s.response),
  }))

type Scalar = string | number
/** What the admin is served per target, and the member's same-request field (`undefined`: the field is absent). */
interface Case {
  readonly values: readonly [Scalar, Scalar]
  readonly member: (value: Scalar) => unknown
}
const emails = (member: (email: string) => unknown): Case => ({
  values: EMAILS,
  member: v => member(String(v)),
})
const amounts = (values: readonly [Scalar, Scalar], member: (v: number) => unknown): Case => ({
  values,
  member: v => member(Number(v)),
})
const steps = (c: Case): Step[] => {
  const user = (i: number) => `/api/users/u-${i + 1}`
  return [
    ...c.values.flatMap((email, i): Step[] => [
      {
        id: `priv-${i}`,
        who: 'admin',
        path: user(i),
        status: 200,
        response: { id: `u-${i + 1}`, name: NAMES[i], email },
      },
      {
        id: `low-${i}`,
        who: 'member',
        path: user(i),
        status: 200,
        response: { id: `u-${i + 1}`, name: NAMES[i], email: c.member(email) },
      },
    ]),
    ...c.values.map((email, i): Step => ({
      id: `exp-${i}`,
      who: 'member',
      path: `${user(i)}/card`,
      status: 200,
      response: { id: `u-${i + 1}`, email },
    })),
    ...EMAILS.map((_, i): Step => ({
      id: `anon-${i}`,
      who: 'anonymous',
      path: `${user(i)}/card`,
      status: 401,
      response: { error: 'login' },
    })),
  ]
}
const SITE = {
  entityPath: [{ kind: 'key', key: 'id' }],
  fieldPath: [{ kind: 'key', key: 'email' }],
} as const
const request = (c: Case): CausalProofRequest => ({
  family: 'sensitive_disclosure',
  ledger: ledgerOf(steps(c)),
  boundary: {
    dimension: 'intra_tenant_role',
    probe: 'exp-0',
    control: {
      kind: 'same_request_withheld',
      served: 'priv-0',
      withheld: 'low-0',
      tenancy: 'same_tenant',
    },
    entitlement: {
      kind: 'role_withheld_projection',
      victim: 'priv-0',
      victimTenancy: 'same_tenant',
      victimRole: 'outranks_actor',
    },
  },
  disclosure: {
    kind: 'projection_differential',
    privilegedSite: SITE,
    exposureSite: SITE,
    targets: [0, 1].map(i => ({
      privileged: `priv-${i}`,
      lowBefore: `low-${i}`,
      exposure: `exp-${i}`,
      anonControl: `anon-${i}`,
    })) as [never, never],
    otherWrites: [],
  },
  premises: [],
})

describe('@kernel role_withheld_projection: a lossy rendering of the open value is no withheld field', () => {
  const TPS: Readonly<Record<string, Case>> = {
    'omits the field': emails(() => undefined),
    'serves null': emails(() => null),
    'serves an empty string': emails(() => ''),
    'serves a constant mask': emails(() => '****'),
    'serves a one-character hint': emails(e => `${e.slice(0, 1)}***`),
    'masks a number': amounts([91000, 84500], () => '***'),
    'labels a hidden number': amounts([91000, 84500], () => '[hidden]'),
  }
  for (const [name, c] of Object.entries(TPS))
    it(`TP (must keep passing): the member same-request read ${name}`, () => {
      const r = kernel.evaluateCausalProof(request(c))
      assert.equal(r.ok, true, JSON.stringify(r))
    })

  const CLEAN: Readonly<Record<string, Case>> = {
    'a case-folded email': emails(e => e.toUpperCase()),
    'a leading preview': emails(e => `${e.slice(0, 8)}…`),
    'a trailing preview': emails(e => `***${e.slice(-6)}`),
    'a grouped number': amounts([91000, 84500], v => v.toLocaleString('en-US')),
    'a number in other digits': amounts([91000, 84500], v => v.toLocaleString('ar-EG')),
    'a rounded number': amounts([1999, 2999], v => v + 1),
    'a rounded number as text': amounts([1999, 2999], v => `~${v + 1}`),
    'a numeric string as a number': amounts(['91000.00', '84500.00'], v => v),
  }
  for (const [name, c] of Object.entries(CLEAN))
    it(`clean twin (0 FP): the member same-request read serves ${name}`, () => {
      const r = kernel.evaluateCausalProof(request(c))
      assert.ok(!r.ok, `confirmed although the member reads the value: ${JSON.stringify(r)}`)
      const reason = 'reason' in r.unsat ? r.unsat.reason : null
      assert.equal(reason, 'withheld_shows_value', JSON.stringify(r))
    })
})
