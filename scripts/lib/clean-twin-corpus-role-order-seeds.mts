/**
 * Clean-twin wire role-order corpus seeds (pure read of the parity corpus, no seam pool): every TP case of
 * `tests/parity/corpus/*.json` with an inline `intraRbacPin` block that the untouched kernel still confirms, as the
 * `intra_tenant_rbac` oracle input the parity pin judges. Family AX (`clean-twin-mutators-r305-ax-peer-create-answer.mts`)
 * rewrites the ones whose two personas created their own objects by Post-Redirect-Get in its scoped lane.
 */
import { createKernel } from '../../src/server/kernel/index.ts'
import type {
  IntraTenantRbacExchange,
  IntraTenantRbacInput,
} from '../../src/server/kernel/oracles/intra-tenant-rbac.ts'
import { resolveIntraRbacPin } from '../../tests/helpers/parity-intra-rbac-pin.ts'
import type { FuzzFixture } from './clean-twin-mutator.mts'
import { isRec, parseObject } from './clean-twin-subject.mts'

/** The corpus text marker a seed file carries (the walker parses only those files). */
export const ROLE_ORDER_PIN_KEY = '"intraRbacPin"'

const ORIGIN = 'http://127.0.0.1:4410'
const kernel = createKernel()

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
interface RoleOrderCase {
  readonly id: string
  readonly side: string
  readonly personas: readonly {
    readonly handle: string
    readonly role: string
    readonly tenant: string
    readonly headerName: string
    readonly headerValue: string
  }[]
  readonly exchanges: readonly CorpusExchange[]
  readonly intraRbacPin: unknown
}

/** A corpus case carries the personas and exchanges the pin reads (`resolveIntraRbacPin` validates the pin block). */
const isRoleOrderCase = (v: unknown): v is RoleOrderCase =>
  isRec(v) && typeof v.id === 'string' && Array.isArray(v.personas) && Array.isArray(v.exchanges)

/** The case's `intra_tenant_rbac` input (`null`: its pin states no premise, so another harness builds its input). */
function roleOrderInputOf(c: RoleOrderCase): IntraTenantRbacInput | null {
  const pin = resolveIntraRbacPin(c)
  if (pin.premise === undefined || pin.targetTenant === undefined) return null
  const xs = c.exchanges.map((e, i): IntraTenantRbacExchange => {
    const p = c.personas.find(x => x.handle === e.persona)
    const json = parseObject(e.body)
    return {
      exchangeId: e.id,
      seq: pin.seq?.[e.id] ?? i + 1,
      origin: ORIGIN,
      method: e.method,
      path: e.pathAndQuery,
      query: Object.fromEntries(new URL(e.pathAndQuery, ORIGIN).searchParams),
      requestHeaders: { ...(p ? { [p.headerName]: p.headerValue } : {}), ...e.requestHeaders },
      ...(e.requestJson === undefined ? {} : { requestBody: e.requestJson }),
      status: e.status,
      responseHeaders: e.responseHeaders ?? {},
      ...(e.body === undefined ? {} : { responseBody: e.body }),
      ...(json === null ? {} : { responseJson: json }),
      actorPersona: p?.handle ?? null,
      actorTenant: p?.tenant ?? null,
      actorRole: p?.role ?? null,
    }
  })
  const at = (id: string | undefined) => xs.find(x => x.exchangeId === id)
  const probe = pin.probe ? at(pin.probe) : xs[c.exchanges.findIndex(e => e.arm === 'probe')]
  if (probe === undefined) return null
  const [priv, before, after] = [at(pin.privilegedControl), at(pin.before), at(pin.after)]
  const prior = new Set(pin.priorRunGrants ?? [])
  return {
    probeExchange: probe,
    premise: pin.premise,
    targetTenant: pin.targetTenant,
    ...(priv ? { privilegedControlExchange: priv } : {}),
    ...(before ? { beforeReadExchange: before } : {}),
    ...(after ? { afterReadExchange: after } : {}),
    ...(pin.readbackMarker ? { readbackMarker: pin.readbackMarker } : {}),
    ...(pin.readbackField ? { readbackField: pin.readbackField } : {}),
    ...(pin.controls ? { controlExchanges: pin.controls.flatMap(id => at(id) ?? []) } : {}),
    anonExchanges: (pin.anon ?? []).flatMap(id => at(id) ?? []),
    priorRunGrants: xs.filter(x => prior.has(x.exchangeId)),
    transcript: xs.filter(x => x !== probe && !prior.has(x.exchangeId)),
  }
}

/** The confirming TP role-order input of one parsed corpus case (none: not a TP, no premise, or not confirming). */
export function roleOrderSeedsOf(file: string, parsed: unknown): FuzzFixture[] {
  if (!isRoleOrderCase(parsed) || parsed.side !== 'tp' || parsed.intraRbacPin === undefined)
    return []
  const input = roleOrderInputOf(parsed)
  if (input === null) return []
  try {
    if (!kernel.evaluateIntraTenantRbac(input).confirmed) return []
  } catch {
    return [] // a kernel throw on a pinned input is a fail-closed non-confirming seed
  }
  const subject = { kind: 'oracle_input', oracle: 'intra_tenant_rbac', input } as const
  return [{ fixture: `tests/parity/corpus/${file}#intraRbacPin`, subject }]
}
