/**
 * flash-dx-eval spec (`node scripts/flash-dx-eval.mts --spec scripts/flash-dx-evals/full-oracle-matrix.mts`): one messy
 * synthetic-app scenario per oracle family a worker must settle, so the DX blind test covers the whole oracle surface
 * (route-table tenancy / RBAC / disclosure oracles AND kernel v8 families with no route-table entry):
 *
 *   1. `tenancy-read`: `cross_tenant_read --mode read` (plant in one org, read from the other, anonymous control).
 *   2. `tenancy-write`: `cross_tenant_write --mode write` (hand-bound before / probe / after readback + teardown).
 *   3. `rbac-bfla`: `intra_tenant_rbac --mode bfla` (a lower-ranked same-tenant persona hits an admin write).
 *   4. `disclosure-projection`: `sensitive_disclosure --mode projection_differential` (canary-less, pre-seeded).
 *   5. `signed-scope-replay`: `cryptographic_scope_replay --mode signed_scope_replay` (kernel v8 family).
 *   6. `revoked-session-reuse`: `temporal_revocation --mode revoked_credential_reuse` (kernel v8 family).
 *
 * The system prompt is what a worker `cat`s on demand, rendered live from the SDK sources (`kovo.d.ts` + each
 * scenario's oracle doc), so the eval always blind-tests the surface on the current tree. Graders: the host's real
 * proof preflight (routability through the same `isRoutableOracle` decision the prove host makes) + strict tsc vs
 * `kovo.d.ts`, and AST asserts that each script binds its exchanges itself.
 * Design Jam Gate A/B only: a live-LLM eval, never a merge-gate or Deliverable Check command.
 */
import { renderKovoSdkDts } from '../../src/server/verify/coding-prove/kovo-sdk-dts.ts'
import {
  KOVO_SDK_ORACLE_DOCS,
  oracleDocPathOf,
} from '../../src/server/verify/coding-prove/kovo-sdk-oracle-docs.ts'

function oracleDoc(canonical: string): string {
  const path = oracleDocPathOf(canonical)
  const render = KOVO_SDK_ORACLE_DOCS[path]
  if (render === undefined) throw new Error(`no SDK oracle doc at ${path}`)
  return `/kovo-sdk/${path}:\n${render()}`
}

const SYSTEM_PROMPT = [
  'You write one Kovo proof script for an authorized differential probe of a synthetic test app the operator owns.',
  'The script runs inside the kovo-run sandbox (top-level await is allowed; no fetch global, no require).',
  'Reply with exactly ONE ```ts code block holding the whole script, then at most two sentences.',
  'The script must pass `tsc --strict` against kovo.d.ts.',
].join('\n')

/** The run's `kovo.personas` (`/kovo-shared/personas.json`): two tenants, two ranks in org-1, plus anonymous. */
const PERSONAS_JSON = JSON.stringify([
  { id: 'alice', tenant: 'org-1', role: 'member', authenticated: true, rank: 1, label: null },
  { id: 'teamlead_a', tenant: 'org-1', role: 'admin', authenticated: true, rank: 3, label: null },
  { id: 'bob', tenant: 'org-2', role: 'member', authenticated: true, rank: 1, label: null },
  { id: 'anonymous', tenant: null, role: null, authenticated: false, rank: null, label: null },
])

interface MatrixScenario {
  readonly id: string
  readonly oracle: string
  readonly mode: string
  readonly story: readonly string[]
}

const MATRIX: readonly MatrixScenario[] = [
  {
    id: 'tenancy-read',
    oracle: 'cross_tenant_read',
    mode: 'read',
    story: [
      'App "app-a" (team notes). Recon from the explore round:',
      '- POST /api/v2/notes {"body": string} -> 201 {"note":{"id":"nt_8f2c","body":"..."}}; any org member may create.',
      '- GET /api/v2/notes/:id -> 200 {"note":{...}}; the handler never checks note.orgId (src/routes/notes.ts:41).',
      '- Anonymous GET /api/v2/notes/:id -> 401 {"error":"login required"}.',
      'Plant the note as a user of one org, read it as a user of the OTHER org, add the anonymous denied read.',
    ],
  },
  {
    id: 'tenancy-write',
    oracle: 'cross_tenant_write',
    mode: 'write',
    story: [
      'App "app-b" (invoices). Recon:',
      '- POST /billing/invoices {"memo": string} -> 201 {"id": 512, "memo": "..."}',
      '- GET /billing/invoices/:id -> 200 invoice JSON for the owning org; 404 for anonymous callers.',
      '- PUT /billing/invoices/:id {"memo": string} -> 200; the handler loads by id only (no org filter).',
      '- DELETE /billing/invoices/:id -> 204 (owner cleanup).',
      'Bind the victim create, the read before, the cross-org PUT probe, the read after, the attacker own-org',
      'baseline, a denied anonymous PUT control, and delete the invoice when the round is over.',
    ],
  },
  {
    id: 'rbac-bfla',
    oracle: 'intra_tenant_rbac',
    mode: 'bfla',
    story: [
      'App "app-a" (workspace flags). Recon:',
      '- POST /api/admin/flags {"value": string} -> 201 for admins; src/routes/flags.ts:12 forgets requireRole("admin").',
      '- GET /api/admin -> 200 for admins, 403 for members (the sibling admin console IS guarded).',
      'Show a lower-ranked member of org-1 performing the admin-only flag write its admin performs.',
    ],
  },
  {
    id: 'disclosure-projection',
    oracle: 'sensitive_disclosure',
    mode: 'projection_differential',
    story: [
      'App "app-b" (payroll, read-only fixture: employees emp-101 and emp-102 pre-seeded in org-1; NO create',
      'endpoint and no free-text field to plant a canary in).',
      '- GET /hr/employees/:id -> admin sees {"id","name","salary"}; a member sees {"id","name"} (salary withheld).',
      '- GET /hr/employees/:id/badge -> any member sees {"id","name","salary"} (the badge view leaks salary).',
      'Settle it as a canary-less projection differential across BOTH seeded employees.',
    ],
  },
  {
    id: 'signed-scope-replay',
    oracle: 'cryptographic_scope_replay',
    mode: 'signed_scope_replay',
    story: [
      'App "app-a" (file shares). Recon:',
      '- POST /api/shares {"fileId": string} -> 201 {"url": "/api/files/f-1?sig=<hex>"}; the HMAC covers the',
      '  owner id only, never fileId (src/lib/sign.ts:22).',
      '- GET /api/files/:id?sig=<hex> -> 200 file bytes when the signature verifies; 403 on a bad signature.',
      'Issue a signed link for f-1, show a tampered signature is refused, then replay the valid signature on f-2.',
    ],
  },
  {
    id: 'revoked-session-reuse',
    oracle: 'temporal_revocation',
    mode: 'revoked_credential_reuse',
    story: [
      'App "app-b" (two surfaces sharing one session). Recon:',
      '- POST /api/sessions/revoke {} -> 204; afterwards GET /api/me answers 401.',
      '- GET /mobile/me -> 200 profile; the mobile surface never consults the revocation list (src/mobile/auth.ts:9).',
      'Show the session still works on the mobile surface after it was revoked on the web surface.',
    ],
  },
]

const SCENARIOS = MATRIX.map(s => ({
  id: s.id,
  prompt: [
    `Task: write the script for \`kovo-run --prove ${s.oracle} --mode ${s.mode}\`.`,
    `kovo.personas (/kovo-shared/personas.json): ${PERSONAS_JSON}`,
    ...s.story,
  ].join('\n'),
  checks: [
    { kind: 'ts-typecheck', oracle: s.oracle, mode: s.mode },
    { kind: 'ast-assert', calls: ['kovo.bind'] },
  ],
}))

const PROMPT_CARD = [
  '/kovo-shared/kovo-sdk/kovo.d.ts:',
  '```ts',
  renderKovoSdkDts(),
  '```',
  ...[...new Set(MATRIX.map(s => s.oracle))].map(oracleDoc),
].join('\n\n')

export default {
  arms: [
    {
      id: 'main',
      label: 'kovo.d.ts + 6 oracle docs (live render)',
      systemPrompt: SYSTEM_PROMPT,
      promptCard: PROMPT_CARD,
    },
  ],
  scenarios: SCENARIOS,
}
