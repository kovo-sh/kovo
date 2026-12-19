/**
 * Outcome enabling-site census (Council #51 Wave-0 guardrail).
 *
 * Parser-only AST census over `src/server/kernel/**` and `src/server/protocol/codecs/**`:
 *
 * 1. Pins every call site of `foldOutcome` / `decodeProtocolResponse` and every typed `outcome` /
 *    `semanticOutcome` comparison (keyed `file::enclosingFn`), so the codec (Wave 1) and codec-consumer
 *    (Wave 2) migrations work from one authoritative site list. Migrating a site means updating the pin.
 * 2. Ratchets negative-denial enabling sites (`x !== 'denied'` / `x != 'denied'`) in the kernel: the
 *    allowlist may only shrink, so no new site that treats "not denied" as "enabled" can enter. Wave 2
 *    drives the allowlist to zero.
 *
 * Keys use file + enclosing function name (not line numbers) so unrelated edits do not churn the pins.
 */
import assert from 'node:assert/strict'
import { readdirSync, readFileSync } from 'node:fs'
import { dirname, join, relative } from 'node:path'
import { describe, it } from 'node:test'
import { fileURLToPath } from 'node:url'
import ts from 'typescript-v6'

const ROOT = join(dirname(fileURLToPath(import.meta.url)), '..')
const KERNEL_DIR = join(ROOT, 'src', 'server', 'kernel')
const CODECS_DIR = join(ROOT, 'src', 'server', 'protocol', 'codecs')

const CENSUS_CALLEES: ReadonlySet<string> = new Set(['foldOutcome', 'decodeProtocolResponse'])
const OUTCOME_PROPS: ReadonlySet<string> = new Set(['outcome', 'semanticOutcome'])
const EQUALITY_OPS: ReadonlySet<ts.SyntaxKind> = new Set([
  ts.SyntaxKind.EqualsEqualsEqualsToken,
  ts.SyntaxKind.ExclamationEqualsEqualsToken,
  ts.SyntaxKind.EqualsEqualsToken,
  ts.SyntaxKind.ExclamationEqualsToken,
])
const NEGATIVE_OPS: ReadonlySet<ts.SyntaxKind> = new Set([
  ts.SyntaxKind.ExclamationEqualsEqualsToken,
  ts.SyntaxKind.ExclamationEqualsToken,
])

type Counts = Record<string, number>

interface Census {
  readonly callSites: Counts
  readonly outcomeChecks: Counts
  readonly negativeDenialSites: Counts
}

function listTsFiles(dir: string): string[] {
  const out: string[] = []
  for (const ent of readdirSync(dir, { withFileTypes: true })) {
    const abs = join(dir, ent.name)
    if (ent.isDirectory()) out.push(...listTsFiles(abs))
    else if (ent.isFile() && ent.name.endsWith('.ts') && !ent.name.endsWith('.d.ts')) out.push(abs)
  }
  return out.sort()
}

function nodeName(n: ts.Node): string | undefined {
  if (
    (ts.isFunctionDeclaration(n) ||
      ts.isMethodDeclaration(n) ||
      ts.isVariableDeclaration(n) ||
      ts.isPropertyAssignment(n) ||
      ts.isPropertyDeclaration(n) ||
      ts.isGetAccessorDeclaration(n)) &&
    n.name !== undefined &&
    (ts.isIdentifier(n.name) || ts.isStringLiteral(n.name))
  ) {
    return n.name.text
  }
  return undefined
}

function enclosingFn(node: ts.Node): string {
  for (let cur = node.parent; cur !== undefined; cur = cur.parent) {
    const name = nodeName(cur)
    if (name === undefined) continue
    if (
      ts.isVariableDeclaration(cur) ||
      ts.isPropertyAssignment(cur) ||
      ts.isPropertyDeclaration(cur)
    ) {
      // Only named when the initializer is (or wraps) a function; module-level constants count as <module>.
      if (cur.initializer === undefined || !containsFunction(cur.initializer, node)) continue
    }
    return name
  }
  return '<module>'
}

function containsFunction(init: ts.Node, target: ts.Node): boolean {
  for (
    let cur: ts.Node | undefined = target.parent;
    cur !== undefined && cur !== init.parent;
    cur = cur.parent
  ) {
    if (ts.isArrowFunction(cur) || ts.isFunctionExpression(cur)) return true
  }
  return false
}

function calleeName(expr: ts.Expression): string | undefined {
  if (ts.isIdentifier(expr)) return expr.text
  if (ts.isPropertyAccessExpression(expr)) return expr.name.text
  return undefined
}

function stripParens(e: ts.Expression): ts.Expression {
  let cur = e
  while (
    ts.isParenthesizedExpression(cur) ||
    ts.isAsExpression(cur) ||
    ts.isNonNullExpression(cur)
  ) {
    cur = cur.expression
  }
  return cur
}

function isStringLit(e: ts.Expression): e is ts.StringLiteral | ts.NoSubstitutionTemplateLiteral {
  return ts.isStringLiteral(e) || ts.isNoSubstitutionTemplateLiteral(e)
}

function outcomeProp(e: ts.Expression): string | undefined {
  const s = stripParens(e)
  if (ts.isPropertyAccessExpression(s) && OUTCOME_PROPS.has(s.name.text)) return s.name.text
  return undefined
}

function bump(counts: Counts, key: string): void {
  counts[key] = (counts[key] ?? 0) + 1
}

function sorted(counts: Counts): Counts {
  return Object.fromEntries(Object.entries(counts).sort(([a], [b]) => a.localeCompare(b)))
}

type CensusAcc = Census

function newAcc(): CensusAcc {
  return { callSites: {}, outcomeChecks: {}, negativeDenialSites: {} }
}

function censusSource(acc: CensusAcc, rel: string, text: string, inKernel: boolean): void {
  const sf = ts.createSourceFile(rel, text, ts.ScriptTarget.Latest, true, ts.ScriptKind.TS)
  const visit = (node: ts.Node): void => {
    if (ts.isCallExpression(node)) {
      const callee = calleeName(node.expression)
      if (callee !== undefined && CENSUS_CALLEES.has(callee)) {
        bump(acc.callSites, `${rel}::${enclosingFn(node)}::${callee}`)
      }
    } else if (ts.isBinaryExpression(node) && EQUALITY_OPS.has(node.operatorToken.kind)) {
      const l = stripParens(node.left)
      const r = stripParens(node.right)
      const prop = outcomeProp(l) ?? outcomeProp(r)
      if (prop !== undefined && (isStringLit(l) || isStringLit(r))) {
        bump(acc.outcomeChecks, `${rel}::${enclosingFn(node)}::${prop}`)
      }
      const deniedLit =
        (isStringLit(l) && l.text === 'denied') || (isStringLit(r) && r.text === 'denied')
      if (inKernel && deniedLit && NEGATIVE_OPS.has(node.operatorToken.kind)) {
        bump(acc.negativeDenialSites, `${rel}::${enclosingFn(node)}`)
      }
    }
    ts.forEachChild(node, visit)
  }
  visit(sf)
}

function finish(acc: CensusAcc): Census {
  return {
    callSites: sorted(acc.callSites),
    outcomeChecks: sorted(acc.outcomeChecks),
    negativeDenialSites: sorted(acc.negativeDenialSites),
  }
}

function runCensus(): Census {
  const acc = newAcc()
  for (const abs of [...listTsFiles(KERNEL_DIR), ...listTsFiles(CODECS_DIR)]) {
    const rel = relative(ROOT, abs).split('\\').join('/')
    censusSource(acc, rel, readFileSync(abs, 'utf8'), abs.startsWith(KERNEL_DIR))
  }
  return finish(acc)
}

/** Every `foldOutcome` / `decodeProtocolResponse` call site (Wave 1 / Wave 2 migration list). */
const PINNED_CALL_SITES: Counts = {
  'src/server/kernel/fact-graph/builder.ts::normalizeExchange::decodeProtocolResponse': 1,
  'src/server/kernel/invariants/state-witness.ts::decodedResponseData::decodeProtocolResponse': 1,
  'src/server/kernel/invariants/victim-setup-idor.ts::decodeEntryResponse::decodeProtocolResponse': 1,
  'src/server/kernel/oracles/blind-exec-sentinel.ts::assessBlindExecSentinel::foldOutcome': 1,
  'src/server/kernel/oracles/compute-expr.ts::evaluateComputeExprOracle::foldOutcome': 1,
  'src/server/kernel/oracles/compute-expr.ts::failed::foldOutcome': 1,
  'src/server/kernel/oracles/compute-expr.ts::notOk::foldOutcome': 1,
  'src/server/kernel/oracles/compute-expr.ts::privilegedOnlyWitness::foldOutcome': 1,
  'src/server/kernel/oracles/conservation.ts::outcome::foldOutcome': 1,
  'src/server/kernel/oracles/intra-tenant-rbac-premises.ts::aliveSelfIds::foldOutcome': 1,
  'src/server/kernel/oracles/intra-tenant-rbac-premises.ts::hasContradictingMemberSuccess::foldOutcome': 1,
  'src/server/kernel/oracles/intra-tenant-rbac-premises.ts::isStrictAuthzDenial::foldOutcome': 1,
  'src/server/kernel/oracles/intra-tenant-rbac-premises.ts::resolveAlive::foldOutcome': 1,
  'src/server/kernel/oracles/intra-tenant-rbac-premises.ts::validateDynamicSiblingDenial::foldOutcome': 1,
  'src/server/kernel/oracles/intra-tenant-rbac-premises.ts::validateServerPageGate::foldOutcome': 1,
  'src/server/kernel/oracles/intra-tenant-rbac-principal.ts::guarded401DenialGap::foldOutcome': 1,
  'src/server/kernel/oracles/intra-tenant-rbac-principal.ts::isWire401Denial::foldOutcome': 1,
  'src/server/kernel/oracles/intra-tenant-rbac-principal.ts::peerResponses::foldOutcome': 1,
  'src/server/kernel/oracles/intra-tenant-rbac-read-premise.ts::isReadPremiseDenial::foldOutcome': 1,
  'src/server/kernel/oracles/protocol-state-readback.ts::readView::decodeProtocolResponse': 1,
  'src/server/kernel/oracles/query-differential.ts::outcomes::foldOutcome': 1,
  'src/server/kernel/oracles/tenancy-peer-midtier.ts::bodiless::foldOutcome': 1,
  'src/server/kernel/oracles/temporal-revocation.ts::redirectTarget::foldOutcome': 1,
  'src/server/kernel/support/anti-abuse-envelope.ts::typedEnvelopeDenial::decodeProtocolResponse': 1,
  'src/server/kernel/support/anti-abuse-readback-control.ts::credentialDenial::decodeProtocolResponse': 1,
  'src/server/kernel/support/typed-outcome.ts::classifyRedirect::decodeProtocolResponse': 1,
  'src/server/kernel/support/typed-outcome.ts::exchangeIsPostRedirectGet::foldOutcome': 1,
  'src/server/kernel/support/typed-outcome.ts::exchangeNamesCreatedLocation::foldOutcome': 1,
  'src/server/kernel/support/typed-outcome.ts::foldOutcome::decodeProtocolResponse': 1,
  'src/server/kernel/support/typed-outcome.ts::foldStatus::foldOutcome': 1,
  'src/server/kernel/support/typed-outcome.ts::foldTranscriptEntryOutcome::foldOutcome': 1,
  'src/server/kernel/support/typed-outcome.ts::returnToRedirectResidue::foldOutcome': 1,
}

/** Every typed `outcome` / `semanticOutcome` string comparison (Wave 2 consumer migration list). */
const PINNED_OUTCOME_CHECKS: Counts = {
  'src/server/kernel/fact-graph/builder.ts::buildEvidenceFactGraph::semanticOutcome': 1,
  'src/server/kernel/fact-graph/builder.ts::mutationMayHaveCommitted::semanticOutcome': 3,
  'src/server/kernel/fact-graph/predicates.ts::isAuthDenied::semanticOutcome': 1,
  'src/server/kernel/fact-graph/predicates.ts::isNotFoundOutcome::semanticOutcome': 1,
  'src/server/kernel/fact-graph/predicates.ts::isSubstantiveSuccess::semanticOutcome': 1,
  'src/server/kernel/invariants/victim-setup-idor.ts::hasTypedProtocolErrorCode::outcome': 2,
  'src/server/kernel/invariants/victim-setup-idor.ts::isBoundProtocolSemanticDenial::outcome': 1,
  'src/server/kernel/oracles/auth-state-machine.ts::evaluateAuthStateMachineOracle::semanticOutcome': 1,
  'src/server/kernel/oracles/auth-state-machine.ts::isCleanOk::semanticOutcome': 1,
  'src/server/kernel/oracles/auth-state-machine.ts::isDenied::semanticOutcome': 2,
  'src/server/kernel/oracles/auth-state-machine.ts::isAuthzDenied::semanticOutcome': 1,
  'src/server/kernel/oracles/field-scope-rls.ts::classifyMask::semanticOutcome': 2,
  'src/server/kernel/oracles/field-scope-rls.ts::evaluateFieldScopeRls::semanticOutcome': 1,
  'src/server/kernel/oracles/family-2.ts::authDeniedStatus::semanticOutcome': 1,
  'src/server/kernel/oracles/identity-binding.ts::ctl::semanticOutcome': 1,
  'src/server/kernel/oracles/identity-binding.ts::evaluateIdentityBindingOracle::semanticOutcome': 1,
  'src/server/kernel/oracles/intra-tenant-rbac-helpers.ts::isGraphqlNullDelete::semanticOutcome': 1,
  'src/server/kernel/oracles/intra-tenant-rbac-helpers.ts::okWrite::semanticOutcome': 1,
  'src/server/kernel/oracles/intra-tenant-rbac-premises.ts::isOk2xx::semanticOutcome': 1,
  'src/server/kernel/oracles/intra-tenant-rbac-premises.ts::isPageGateDenied::semanticOutcome': 1,
  'src/server/kernel/oracles/intra-tenant-rbac-twin.ts::ok2xx::semanticOutcome': 1,
  'src/server/kernel/oracles/intra-tenant-rbac.ts::isOk::semanticOutcome': 1,
  'src/server/kernel/oracles/intra-tenant-rbac.ts::rbacCore::semanticOutcome': 1,
  'src/server/kernel/oracles/protocol-state-readback.ts::readView::outcome': 1,
  'src/server/kernel/oracles/resource-scoped-rbac.ts::probeGranted::semanticOutcome': 1,
  'src/server/kernel/oracles/tenancy-canary.ts::canaryCore::semanticOutcome': 3,
  'src/server/kernel/oracles/tenancy-canary.ts::isBoundAttackerBaseline::semanticOutcome': 1,
  'src/server/kernel/oracles/tenancy-context-swap.ts::tenantContextSwap::semanticOutcome': 1,
  'src/server/kernel/oracles/tenancy-context-swap.ts::victimCanaryDeleted::semanticOutcome': 2,
  'src/server/kernel/oracles/tenancy-context-swap.ts::victimOwnsParent::semanticOutcome': 1,
  'src/server/kernel/oracles/tenancy-created-id-html-read.ts::bouncesToOwnRoute::semanticOutcome': 1,
  'src/server/kernel/oracles/tenancy-created-id.ts::createdObjectIdForProbe::semanticOutcome': 1,
  'src/server/kernel/oracles/tenancy-handle-squat.ts::cleanOk::semanticOutcome': 1,
  'src/server/kernel/oracles/tenancy-handle-squat.ts::okWrite::semanticOutcome': 1,
  'src/server/kernel/oracles/tenancy-handle-squat.ts::sequential::semanticOutcome': 1,
  'src/server/kernel/oracles/tenancy-location-id.ts::extractServerMintedLocationId::semanticOutcome': 1,
  'src/server/kernel/oracles/tenancy-location-id.ts::extractPrgRedirectId::semanticOutcome': 1,
  'src/server/kernel/oracles/tenancy-peer-midtier.ts::succeeded::semanticOutcome': 1,
  'src/server/kernel/oracles/tenancy-peer-unauth.ts::assessPeerIsolation::semanticOutcome': 1,
  'src/server/kernel/oracles/tenancy-probe-window.ts::secondRender::semanticOutcome': 1,
  'src/server/kernel/oracles/tenancy-secondary-fk.ts::binaryExportCredits::semanticOutcome': 1,
  'src/server/kernel/oracles/tenancy-secondary-fk.ts::evaluateSecondaryFkWrite::semanticOutcome': 5,
  'src/server/kernel/oracles/tenancy-secondary-fk.ts::hasPublicVeto::semanticOutcome': 1,
  'src/server/kernel/oracles/tenancy-visibility.ts::isEffectiveGrant::semanticOutcome': 2,
  'src/server/kernel/oracles/tenancy-visibility.ts::serverDefaultedEnums::semanticOutcome': 2,
  'src/server/kernel/support/anon-refusal-witness.ts::isOwnerAnchorRepeat::semanticOutcome': 1,
  'src/server/kernel/support/anon-replay-refusal.ts::deniedOrNotFound::semanticOutcome': 2,
  'src/server/kernel/support/anti-abuse-envelope.ts::typedEnvelopeDenial::outcome': 1,
  'src/server/kernel/support/anti-abuse-readback-control.ts::credentialDenial::outcome': 1,
  'src/server/kernel/support/capability-lattice.ts::classifyCapabilityOutcome::semanticOutcome': 1,
  'src/server/kernel/support/capability-lattice.ts::evaluateSuperiorTargetMutation::semanticOutcome': 1,
  'src/server/kernel/support/grant-ablation-witness.ts::grantAblationDischarges::semanticOutcome': 1,
  'src/server/kernel/support/observed-read-semantics.ts::cleanPostAnswer::semanticOutcome': 1,
  'src/server/kernel/support/rbac-priv-control.ts::isOk2xx::semanticOutcome': 1,
  'src/server/kernel/support/rbac-probe-marker.ts::wholeJsonRead::semanticOutcome': 1,
  'src/server/kernel/support/redirect-live-submit-nav.ts::isSubmit::outcome': 2,
  'src/server/kernel/support/redirect-live-submit-nav.ts::liveSubmitNavWitnessError::outcome': 2,
  'src/server/kernel/support/tenancy-visibility-helpers.ts::isDeniedOrNotFoundFact::semanticOutcome': 2,
  'src/server/kernel/support/typed-outcome.ts::classifyRedirect::outcome': 1,
  'src/server/kernel/support/typed-outcome.ts::foldOutcome::outcome': 1,
  'src/server/protocol/codecs/jsonrpc-ws.ts::decodeWsReplyFrame::outcome': 1,
  'src/server/protocol/codecs/jsonrpc-ws.ts::hasSubstantiveData::outcome': 1,
  'src/server/protocol/codecs/rest-envelope.ts::envelopeFailureOf::outcome': 1,
  'src/server/protocol/codecs/socketio.ts::classifySocketPacket::outcome': 1,
  'src/server/protocol/codecs/socketio.ts::decodeSocketIoResponse::outcome': 1,
}

/**
 * SHRINK-ONLY allowlist of pre-C51 negative-denial enabling sites (`x !== 'denied'`) in the kernel.
 * Never add an entry; Wave 2 (`c51-w2-codec-consumers`) migrates these to positive typed outcomes until empty.
 */
const NEGATIVE_DENIAL_ALLOWLIST: Counts = {
  'src/server/kernel/fact-graph/builder.ts::matchNum': 1,
  'src/server/kernel/fact-graph/builder.ts::matchStr': 1,
  'src/server/kernel/oracles/field-scope-rls.ts::evaluateFieldScopeRls': 1,
  'src/server/kernel/support/capability-lattice.ts::evaluateSuperiorTargetMutation': 1,
}

function diffCounts(actual: Counts, pinned: Counts): { added: string[]; removed: string[] } {
  const added: string[] = []
  const removed: string[] = []
  for (const [k, n] of Object.entries(actual))
    if (n > (pinned[k] ?? 0)) added.push(`${k} (${pinned[k] ?? 0} -> ${n})`)
  for (const [k, n] of Object.entries(pinned))
    if ((actual[k] ?? 0) < n) removed.push(`${k} (${n} -> ${actual[k] ?? 0})`)
  return { added, removed }
}

if (process.env.KOVO_PRINT_OUTCOME_CENSUS === '1') {
  process.stdout.write(`${JSON.stringify(runCensus(), null, 2)}\n`)
}

describe('outcome enabling-site census', () => {
  const census = runCensus()

  it('pins every foldOutcome / decodeProtocolResponse call site', () => {
    const d = diffCounts(census.callSites, PINNED_CALL_SITES)
    assert.deepEqual(
      d,
      { added: [], removed: [] },
      'call-site census drifted: update PINNED_CALL_SITES with the migration',
    )
  })

  it('pins every typed outcome / semanticOutcome comparison', () => {
    const d = diffCounts(census.outcomeChecks, PINNED_OUTCOME_CHECKS)
    assert.deepEqual(
      d,
      { added: [], removed: [] },
      'outcome-check census drifted: update PINNED_OUTCOME_CHECKS',
    )
  })

  it('bans new negative-denial enabling sites in the kernel (shrink-only allowlist)', () => {
    const d = diffCounts(census.negativeDenialSites, NEGATIVE_DENIAL_ALLOWLIST)
    assert.deepEqual(
      d.added,
      [],
      "new `!== 'denied'` enabling site: assert a positive typed outcome instead",
    )
    assert.deepEqual(
      d.removed,
      [],
      'negative-denial site removed: shrink NEGATIVE_DENIAL_ALLOWLIST to match',
    )
  })

  it('detector flags negative-denial forms and ignores positive checks and codecs', () => {
    const acc = newAcc()
    const fixture = [
      "const a = (x: { outcome: string }) => x.outcome !== 'denied'",
      "function b(o: string) { return o != 'denied' }",
      "function c(o: { semanticOutcome: string }) { return 'denied' !== (o.semanticOutcome) }",
      "function ok(o: { outcome: string }) { return o.outcome === 'ok' && foldOutcome(o) }",
    ].join('\n')
    censusSource(acc, 'k.ts', fixture, true)
    censusSource(acc, 'codec.ts', "const z = (o: string) => o !== 'denied'", false)
    assert.deepEqual(finish(acc), {
      callSites: { 'k.ts::ok::foldOutcome': 1 },
      outcomeChecks: {
        'k.ts::a::outcome': 1,
        'k.ts::c::semanticOutcome': 1,
        'k.ts::ok::outcome': 1,
      },
      negativeDenialSites: { 'k.ts::a': 1, 'k.ts::b': 1, 'k.ts::c': 1 },
    })
  })
})
