/**
 * QA c60-9ec9e66aef (duplicate-key fold, 2nd hit after c60-6ed8a9dd98): a confirmation-kernel module never reads a
 * fact exchange's last-wins `responseJson` record to decide a refusal, a commit or a served root. The builder folds the
 * response wire text with `JSON.parse`, so a body that repeats a key (`{"data":{<served root>},"data":null,"errors":[..]}`)
 * reads only its last copy: the canonical refusal reading filed a served GraphQL read as an `auth_denied` control and
 * the C47 commit reading dropped a served mutation from the intervening-mutation window. Kernel code reads response JSON
 * through the ONE sealed reader, `sealedResponseJsonReadings` in `src/server/kernel/support/principal-planes.ts` (both
 * readings of a repeated key; a cut wire text fails closed), or walks the raw wire through the sealed EvidenceView.
 *
 * Flagged under `src/server/kernel/**` (AST, comments and strings ignored): every `.responseJson` / `['responseJson']`
 * read and every `responseJson` destructuring binding, outside the builder that produces the record and the sealed
 * reader. Untouched legacy readers live in the inline shrink-only {@link LEGACY_RESPONSE_JSON_ALLOWLIST}: a listed live file
 * that no longer reads the record is stale and must be dropped from the list.
 */
import ts from 'typescript-v6'
import type { RepoInvariant, RepoInvariantContext } from '../check-repo-invariants.mts'

const ROOT = 'src/server/kernel'
const MEMBER = 'responseJson'
/** The record's producer and the ONE sealed reader. */
const SEALED_READERS: ReadonlySet<string> = new Set([
  `${ROOT}/fact-graph/builder.ts`,
  `${ROOT}/support/principal-planes.ts`,
])
/** Shrink-only: untouched legacy last-wins readers, each a follow-up stream (never add a file). */
const LEGACY_RESPONSE_JSON_ALLOWLIST: ReadonlySet<string> = new Set([
  'src/server/kernel/causal/adapters/auth-lifecycle-causal-adapter.ts',
  'src/server/kernel/causal/adapters/authz-causal-bridge-cross-tenant.ts',
  'src/server/kernel/causal/adapters/authz-wire-helpers.ts',
  'src/server/kernel/causal/adapters/tenancy-visibility-gates.ts',
  'src/server/kernel/causal/count-dose.ts',
  'src/server/kernel/causal/effects/read-disclosure-effect.ts',
  'src/server/kernel/causal/rbac-dynamic-premise-eval.ts',
  'src/server/kernel/causal/sealed-owner-read.ts',
  'src/server/kernel/causal/visibility-denial.ts',
  'src/server/kernel/evidence-view/seal.ts',
  'src/server/kernel/fact-graph/oracle-fact-adapter.ts',
  'src/server/kernel/fact-graph/predicates.ts',
  'src/server/kernel/oracles/anti-abuse-parity.ts',
  'src/server/kernel/oracles/boundary-witness.ts',
  'src/server/kernel/oracles/conservation.ts',
  'src/server/kernel/oracles/field-scope-rls.ts',
  'src/server/kernel/oracles/identity-binding.ts',
  'src/server/kernel/oracles/intra-tenant-rbac-settlement.ts',
  'src/server/kernel/oracles/intra-tenant-rbac-twin.ts',
  'src/server/kernel/oracles/intra-tenant-rbac-write-marker.ts',
  'src/server/kernel/oracles/missing-authentication-unauth-read.ts',
  'src/server/kernel/oracles/missing-authentication-unauth-tokens.ts',
  'src/server/kernel/oracles/protocol-state-helpers.ts',
  'src/server/kernel/oracles/protocol-state-mixed-race.ts',
  'src/server/kernel/oracles/protocol-state-readback.ts',
  'src/server/kernel/oracles/protocol-state-reauth.ts',
  'src/server/kernel/oracles/protocol-state.ts',
  'src/server/kernel/oracles/resource-scoped-rbac.ts',
  'src/server/kernel/oracles/same-tenant-refused-then-done.ts',
  'src/server/kernel/oracles/self-role-grant.ts',
  'src/server/kernel/oracles/signed-url-upload-policy.ts',
  'src/server/kernel/oracles/tenancy-canary-probe.ts',
  'src/server/kernel/oracles/tenancy-canary-settlement.ts',
  'src/server/kernel/oracles/tenancy-context-swap.ts',
  'src/server/kernel/oracles/tenancy-control-audience.ts',
  'src/server/kernel/oracles/tenancy-derived-copy.ts',
  'src/server/kernel/oracles/tenancy-handle-squat.ts',
  'src/server/kernel/oracles/tenancy-handle-veto.ts',
  'src/server/kernel/oracles/tenancy-location-id.ts',
  'src/server/kernel/oracles/tenancy-peer-isolation.ts',
  'src/server/kernel/oracles/tenancy-peer-midtier.ts',
  'src/server/kernel/oracles/tenancy-prior-grant-scope.ts',
  'src/server/kernel/oracles/tenancy-secondary-fk-admission.ts',
  'src/server/kernel/oracles/tenancy-secondary-fk-primitives.ts',
  'src/server/kernel/oracles/tenancy-secondary-fk-readback.ts',
  'src/server/kernel/oracles/tenancy-secondary-fk-settlement.ts',
  'src/server/kernel/oracles/tenancy-visibility-wire-control.ts',
  'src/server/kernel/oracles/tenancy-visibility.ts',
  'src/server/kernel/support/anti-abuse-envelope.ts',
  'src/server/kernel/support/anti-abuse-readback-control.ts',
  'src/server/kernel/support/bare-object-action-get.ts',
  'src/server/kernel/support/capability-lattice.ts',
  'src/server/kernel/support/handle-veto-pre-anchor.ts',
  'src/server/kernel/support/html-store-readback.ts',
  'src/server/kernel/support/missing-authentication-lifecycle.ts',
  'src/server/kernel/support/object-binding-id-plane.ts',
  'src/server/kernel/support/prior-round-mint-slot.ts',
  'src/server/kernel/support/rbac-enum-subject-state.ts',
  'src/server/kernel/support/rbac-markup-readback.ts',
  'src/server/kernel/support/rbac-probe-marker.ts',
  'src/server/kernel/support/rbac-wire-premise-kit.ts',
  'src/server/kernel/support/rbac-wire-principal.ts',
  'src/server/kernel/support/rbac-wire-read-premise.ts',
  'src/server/kernel/support/rbac-wire-readback.ts',
  'src/server/kernel/support/rbac-wire-soft-denial.ts',
  'src/server/kernel/support/rbac-wire-visibility-calibration.ts',
  'src/server/kernel/support/refusal-request-echo.ts',
  'src/server/kernel/support/response-body-names.ts',
  'src/server/kernel/support/scoped-capability-lattice.ts',
  'src/server/kernel/support/secondary-fk-own-witness.ts',
  'src/server/kernel/support/signed-url-exchange.ts',
  'src/server/kernel/support/tenancy-anchor-volatile-records.ts',
  'src/server/kernel/support/tenancy-grant-provenance.ts',
  'src/server/kernel/support/tenancy-grant-scope-helpers.ts',
  'src/server/kernel/support/tenancy-grant-seat-bounce.ts',
  'src/server/kernel/support/tenancy-sealed-run.ts',
  'src/server/kernel/support/tenancy-sibling-read-slot.ts',
  'src/server/kernel/support/tenancy-third-party-reach.ts',
  'src/server/kernel/support/tenancy-visibility-defaults.ts',
  'src/server/kernel/support/tenancy-wire-primitives.ts',
  'src/server/kernel/support/typed-outcome.ts',
  'src/server/kernel/support/unauth-denial-parity.ts',
])

const isWriteTarget = (n: ts.Node): boolean =>
  ts.isBinaryExpression(n.parent) &&
  n.parent.left === n &&
  n.parent.operatorToken.kind === ts.SyntaxKind.EqualsToken

function isUnsealedRead(n: ts.Node): boolean {
  if (ts.isPropertyAccessExpression(n)) return n.name.text === MEMBER && !isWriteTarget(n)
  if (ts.isElementAccessExpression(n)) {
    const arg = n.argumentExpression
    return ts.isStringLiteralLike(arg) && arg.text === MEMBER && !isWriteTarget(n)
  }
  if (ts.isBindingElement(n) && ts.isObjectBindingPattern(n.parent)) {
    const key = n.propertyName ?? n.name
    return (ts.isIdentifier(key) || ts.isStringLiteralLike(key)) && key.text === MEMBER
  }
  return false
}

function readLines(sf: ts.SourceFile): number[] {
  const out: number[] = []
  const visit = (n: ts.Node): void => {
    if (isUnsealedRead(n)) out.push(sf.getLineAndCharacterOfPosition(n.getStart(sf)).line + 1)
    ts.forEachChild(n, visit)
  }
  visit(sf)
  return out
}

function check(ctx: RepoInvariantContext): string[] {
  const out: string[] = []
  const readers = new Set<string>()
  for (const rel of ctx.files(ROOT)) {
    if (!rel.endsWith('.ts') || SEALED_READERS.has(rel) || !ctx.read(rel).includes(MEMBER)) continue
    const lines = readLines(ctx.sourceFile(rel))
    if (lines.length === 0) continue
    readers.add(rel)
    if (!LEGACY_RESPONSE_JSON_ALLOWLIST.has(rel))
      out.push(
        `${rel}:${lines.join(',')} reads the last-wins \`responseJson\` record (a repeated JSON key hides a ` +
          'reading); read `sealedResponseJsonReadings(f)` (src/server/kernel/support/principal-planes.ts) and fold ' +
          'every reading, a `cut` one fail closed',
      )
  }
  for (const rel of LEGACY_RESPONSE_JSON_ALLOWLIST)
    if (!readers.has(rel) && ctx.exists(rel))
      out.push(
        `stale LEGACY_RESPONSE_JSON_ALLOWLIST entry '${rel}': it no longer reads responseJson, drop it`,
      )
  return out
}

const CLEAN_ORACLE = [
  "import { sealedResponseJsonReadings } from '../support/principal-planes.ts'",
  '/** Doc comments may name f.responseJson freely. */',
  'export function refused(f, p) {',
  '  const sealed = sealedResponseJsonReadings(f)',
  "  return sealed.kind === 'read' && sealed.readings.every(p)",
  '}',
  "export const label = 'f.responseJson'",
  'export const record = (json) => ({ responseJson: json })',
  '',
].join('\n')
const VIOLATING_ORACLE = [
  'export const refused = (f, p) => p(f.responseJson)',
  "export const servedRoot = (f) => f['responseJson']?.data != null",
  'export const pick = ({ responseJson }) => responseJson',
  '',
].join('\n')

export const invariant: RepoInvariant = {
  id: 'no-unsealed-response-json-read',
  description:
    'confirmation-kernel modules read response JSON through the sealed readings, never the last-wins responseJson fold',
  check,
  fixtures: {
    clean: { [`${ROOT}/oracles/refusal.ts`]: CLEAN_ORACLE },
    violating: { [`${ROOT}/oracles/refusal.ts`]: VIOLATING_ORACLE },
  },
}
