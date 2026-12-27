/**
 * C32-W1-K2 (@kernel): Tier 3 premise-free causal escalation for `intra_tenant_rbac_bfla` is RETIRED.
 *   - 3B `owner_exclusive_canary_read`: undecidable at the wire boundary without an open-ended alias/group/header
 *     deny-list.
 *   - 3A `minted_capability_escalation`: a member's own effect that unlocks a denied gate is wire-identical to an
 *     authorized self-service elevation (just-in-time / eligible-role activation provisioned before the transcript),
 *     and a sub-scope membership row that carries the parent tenant id cannot be told from a tenant role on the wire.
 * C59-W3-K4B deleted the retired `causal_escalation` premise kind outright: every such premise now rejects fail-closed
 * as an unknown premise kind (`unknown_premise_kind`) before resolving arms, and
 * every pin of the eleven R3-05 corpus files (`tests/parity/corpus/r305-c32-causal-*.json`) is a rejecting FP pin.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { dirname, join, resolve } from 'node:path'
import { test } from 'node:test'
import { fileURLToPath } from 'node:url'
import {
  classifyCapabilityOutcome,
  type CapabilityFact,
} from '../src/server/kernel/support/capability-lattice.ts'
import {
  buildOracleFactGraph,
  oracleFactId,
} from '../src/server/kernel/support/share-grant-visibility.ts'
import type { IntraTenantRbacExchange as Ex } from '../src/server/kernel/index.ts'

const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const CORPUS_DIR = join(REPO_ROOT, 'tests', 'parity', 'corpus')
/**
 * R3-05 P0 (`actorRoleOrder` `covers`, veto polarity on `'unstable'`): the `>= requiredRole` coverage gate credits a
 * third role only when it was served every pre-probe request a required-role holder MAY have been served. A required-role
 * holder's `'unstable'` fact (an ambiguous 2xx GraphQL body, or a `replayVerified: false` replay disagreement) may be a
 * serve, so no non-exact role is provably covering it: `atLeast` fails closed for the owner privileged control (the first
 * gate that reads it) as well as the contractor peer. Base: the unranked third-role pin plus positive coverage.
 */
interface AtLeastRow {
  id: string
  method: string
  pathAndQuery: string
  persona: string | null
  status: number
  responseHeaders: Record<string, string>
  body: string
  requestJson?: unknown
}
interface AtLeastPin {
  personas: {
    handle: string
    role: string
    tenant: string
    headerName: string
    headerValue: string
  }[]
  exchanges: AtLeastRow[]
  intraRbacPin: { readbackMarker: string; controls: string[] }
}
const THIRD_ROLE = JSON.parse(
  readFileSync(
    join(CORPUS_DIR, 'r305-wru-k4c-atleast-unranked-third-role-ab2885574689-fp.json'),
    'utf8',
  ),
) as AtLeastPin
const GQL_SETTINGS_REQ = { query: 'query Settings { orgSettings { id plan } }' }
const GQL_DENIED =
  '{"data":{"orgSettings":null},"errors":[{"message":"no","extensions":{"code":"FORBIDDEN"}}]}'

/** The third-role pin with contractor coverage of the admin holder's read, plus an admin-held GraphQL read `gqlBody`. */
function thirdRoleRows(gqlBody: string | null): AtLeastRow[] {
  const xs = structuredClone(THIRD_ROLE.exchanges)
  const at = xs.findIndex(e => e.id === 'k4c_sep_actor') + 1
  const holder = xs.find(e => e.id === 'k4c_sep_holder')!
  const extra: AtLeastRow[] = [{ ...holder, id: 'cover_contractor_a', persona: 'contractor_a' }]
  if (gqlBody !== null)
    extra.push({
      id: 'admin_gql',
      method: 'POST',
      pathAndQuery: '/graphql',
      persona: 'admin_a',
      status: 200,
      responseHeaders: { 'content-type': 'application/json' },
      body: gqlBody,
      requestJson: GQL_SETTINGS_REQ,
    })
  return [...xs.slice(0, at), ...extra, ...xs.slice(at)]
}
function thirdRoleExchanges(rows: readonly AtLeastRow[]): Ex[] {
  return rows.map((e, i): Ex => {
    const p = e.persona ? THIRD_ROLE.personas.find(x => x.handle === e.persona) : undefined
    return {
      exchangeId: e.id,
      seq: i + 1,
      origin: 'https://app.example.test',
      method: e.method,
      path: e.pathAndQuery,
      requestHeaders: {
        ...(p ? { [p.headerName]: p.headerValue } : {}),
        ...(e.requestJson !== undefined ? { 'content-type': 'application/json' } : {}),
      },
      ...(e.requestJson !== undefined ? { requestBody: e.requestJson } : {}),
      status: e.status,
      responseHeaders: e.responseHeaders,
      responseBody: e.body,
      responseJson: JSON.parse(e.body),
      actorPersona: p?.handle ?? null,
      actorTenant: p?.tenant ?? null,
      actorRole: p?.role ?? null,
    }
  })
}
/** The sealed fact the kernel reads for row `id` of `thirdRoleRows(gqlBody)`. */
function thirdRoleFact(gqlBody: string | null, id: string): CapabilityFact {
  const exs = thirdRoleExchanges(thirdRoleRows(gqlBody))
  const fid = oracleFactId(exs.find(e => e.exchangeId === id)!)
  return buildOracleFactGraph(exs).exchanges.find(f => f.exchangeId === fid)!
}

test('@kernel R3-05 P0 atLeast covers: a replayVerified:false required-role fact is the same unstable veto', () => {
  // The coverage gate reads only `classifyCapabilityOutcome`: a replay disagreement classifies exactly like the
  // ambiguous body above (even over a clean sole-denial reading), so it fails closed through the same `null` need key.
  const denied = thirdRoleFact(GQL_DENIED, 'admin_gql')
  assert.equal(classifyCapabilityOutcome(denied), 'denied')
  assert.equal(classifyCapabilityOutcome({ ...denied, replayVerified: false }), 'unstable')
  const holder = thirdRoleFact(null, 'k4c_sep_holder')
  assert.equal(classifyCapabilityOutcome(holder), 'success')
  assert.equal(classifyCapabilityOutcome({ ...holder, replayVerified: false }), 'unstable')
})
