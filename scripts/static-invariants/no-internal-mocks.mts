/**
 * TEST-MOCK-POLICY TM-1: no NEW internal-module mocks in `tests/**\/*.test.{ts,mts}`.
 *
 * A test that swaps out one of Kovo's own `src/` / `worker/` seams (a wire codec, the seal, prove-host, the run
 * engine) proves the fake, not the product. Only the outer edges may be faked: external LLM provider HTTP/streams
 * and `127.0.0.1` loopback targets (a `globalThis.fetch` / `node:http` fake or a test-helper server), the
 * Docker/Podman exec boundary (`node:child_process` or a test-helper shim) and clocks / timers / transport faults
 * (`Date`, `performance`, `AbortSignal`, `mock.timers`, `node:*` builtins).
 *
 * The classification is structural, never a name list: the root binding of every mock target is resolved through
 * the file's own imports, dynamic `import()` and local initializers. A target whose origin is a relative import
 * resolving into `src/` or `worker/` is internal, and so (fail closed) is an untraceable local mock target (a
 * parameter, `this`); a
 * `node:*` / bare-package import, an undeclared global or a relative import outside `src/` / `worker/` (test
 * helpers) is an outer edge. Hit shapes:
 *
 *   - `mock-module`: `mock.module(spec)` / `vi.mock` / `vi.doMock` / `jest.mock` / `jest.doMock` of an internal spec;
 *   - `mock-method`: `mock.method|getter|setter|property(target, ..)` / `vi.spyOn` / `jest.spyOn` on an internal
 *     target;
 *   - `prototype-patch`: `X.prototype.m = ..` with `X` internal;
 *   - `define-property`: `Object.defineProperty(target, ..)` on an internal target;
 *   - `fake-double` (TM-1b): a hand-rolled double declared under a FAKE_DOUBLE_NAMES name that references an internal
 *     import and does not just return a real internal instance (`new RequestBroker({ resolve, transport })`);
 *   - `internal-cast` (TM-1b): `x as unknown as T` with `T` an internal seam type import, or a behavioural object
 *     literal (`{ event: () => {} } as never`) handed as an argument to an internal call or constructor.
 *
 * INTERNAL_MOCK_BASELINE pins the per-file hit count on main when the guard landed (shrink-only): a file absent from
 * it or above its pin fails; a file below its pin (or gone) fails until the pin is lowered or dropped in the same
 * diff, so TM-2 burns the map down to empty.
 */
import { posix } from 'node:path'
import ts from 'typescript-v6'
import type { RepoInvariant, RepoInvariantContext } from '../check-repo-invariants.mts'
import { unwrapExpression } from '../lib/ts-unwrap-expression.mts'

/**
 * Shrink-only per-file internal-mock hit counts on main (TM-1, widened by TM-1b after TM-2 Wave 2 to count fake
 * doubles and internal casts; TM-2 Waves 3-5 burn these to 0), keyed by test stem (`testStem`: the path under
 * `tests/` without `.test.{ts,mts}`): a debt ledger, never a suite selector.
 */
export const INTERNAL_MOCK_BASELINE: Readonly<Record<string, number>> = {
  'abn-live-redeem-post-commit': 1,
  'abn-live-timing-rescale-and-cancel': 1,
  'adjudicator-post-timeout-egress': 1,
  'anon-control-routing-headers': 1,
  'anon-control-write-canary-swap': 1,
  'anon-newpage-isolated-jarref': 1,
  'anti-abuse-form-login-e2e-loopback': 2,
  'arch-w4b1-kernel-registry': 1,
  'asj-c1-kovo-diff-temporal-loopback': 1,
  'asj-c2-temporal-self-grant-fp': 1,
  'asj-c3-protocol-state-causal-fp': 2,
  'asj-c4-rejection-dx-cards': 1,
  'audit-egress-sec': 2,
  'auth-state-machine-straddle-host-timing': 1,
  'auto-armer-shared-families': 1,
  'bl-t1-custody-clock-and-settlement': 1,
  'blind-exec-sentinel-settlement': 1,
  'boolean-pair-sql-breakout-mint': 1,
  'boot-persona-custody-round-sign-in': 1,
  'boundary-operation-ledger': 2,
  'broker-exchange-timestamp-stamp': 1,
  'broker-jar-fork-from-round': 1,
  'broker-quiesce-and-custody-v2': 1,
  'broker-reauth-deadline': 3,
  'broker-round-jar-lazy-isolation': 1,
  'broker-round-jar-vs-session-mint': 1,
  'broker-run-scoped-jar-purge': 1,
  'broker-throttle-pacing-prove-isolation': 1,
  'browser-cswsh-witness-and-wiretap-context': 2,
  'browser-egress-loopback-http': 2,
  'browser-exec-passive-asset-origins': 2,
  'browser-genuine-form-post-navigation': 2,
  'browser-har-scratch-sink': 2,
  'browser-harvest-override-and-chunk-cache': 1,
  'browser-hop-local-lab-recon-custody': 2,
  'browser-live-page-isolation': 3,
  'browser-onjschunk-bundle-archive': 1,
  'browser-passive-subresource-loopback-scope': 2,
  'browser-sso-callback-sender-provenance': 1,
  'browser-visit-raw-length-fidelity': 2,
  'c10v3-rc1-binary-wire-bytes': 1,
  'canaryless-custody-20-falsifiers': 1,
  'causal-role-and-disclosure-entitlements': 1,
  'cc-r3-read-rehome-producers': 1,
  'coding-prove-binary-session-wire': 2,
  'coding-prove-oob-custody-terminal-target': 1,
  'coding-swarm-multi-origin-scope': 2,
  'coding-swarm-wired-workspace': 1,
  'contract-egress-gateway': 2,
  'coordinator-horizon-drain-prefix': 1,
  'cq-13a-redaction-restore': 1,
  'crash-recovery-contract': 4,
  'dag-zero-nonkernel-storage': 2,
  'dbadopt-option-a-async202-and-cta': 1,
  'distilled-v4-boolean-diff-quote-frame': 1,
  'dj-bhw-s3-body-handle-loopback': 1,
  'dj-dbop-g7-batched-canary-locate': 1,
  'dj-dbop-quiesce-cursor-and-replay': 1,
  'dj-rcp-s3-host-plumbing': 1,
  'dj-sdr-s2-soft-denial-rank': 1,
  'dj-ssm-s2-live-submit-nav-dx': 1,
  'dj-ssm-s3-temporal-revocation-custody': 1,
  'dj1-s3-live-kovo-run': 2,
  'dj3-s1-multileaf-targets': 1,
  'dj3-s2-adopted-settlement': 2,
  'djbl5-s3-scaffolds-governor-acceptance': 1,
  'djblh-s1-thin-explore-fork': 1,
  'djblh-w0c-lab-sensors-and-signing': 1,
  'djlogs-sdk-and-wire-parity': 1,
  'durable-sqlite-telemetry-reconciliation': 1,
  'egress-origin-and-fingerprint': 1,
  'engine-progress-and-fairness': 1,
  'engine-terminal-telemetry': 1,
  'explore-recon-custody-isolation': 1,
  'field-scope-rls-projection-and-wiring': 1,
  'fix-coding-swarm-source-lead-persist': 3,
  'fresh-reanchor-grant-slot-eligibility': 1,
  'golden-arch-kis-ceiling-and-rejection-facts': 1,
  'header-contract-obligation-citation-relay': 1,
  'header-contract-open-redirect-http-arms-side-page': 1,
  'header-planes-and-credential-fingerprint': 1,
  'host-all-causal-armers-control-first': 1,
  'host-auto-signin-tenancy-read': 1,
  'host-iso-core-e1-e5-cutover': 3,
  'host-iso-m1-boot-roster-custody': 1,
  'host-iso-m1a-contracts': 1,
  'host-iso-m2-state-plane-quiesce': 1,
  'host-iso-recon-lane-prove-isolation': 1,
  'identity-binding-route-advertised': 1,
  'inspect-s2-join-worker-visit': 1,
  'inspect-s3-join-toolcall-usage': 1,
  'isolation-witness-lock-free-scaling': 1,
  'judged-uncaged-attorney': 1,
  'kernel-c104a-custody-plumb': 1,
  'kernel-identity-binding-structural-custody': 2,
  'kis-causal-replay': 1,
  'kis-formatted-canary-replay': 1,
  'kovo-next-f2-live-opengoal-and-rbac-broker': 2,
  'kovo-next-p5b-wire-fork-router-and-ext-captures': 1,
  'kovo-next-wave1-f4-db-binding-and-custody': 1,
  'lab-boot-timeout-derivation': 1,
  'lab-rpc-inflight-sentinel-race': 1,
  'lab-rpc-stop-during-inflight-boot': 1,
  'live-egress-engine-response-wire-custody': 2,
  'live-egress-truncation-fidelity': 1,
  'live-host-clock-typed-denial-anon-canary': 1,
  'live-role-denial-ledger-visibility-plane': 1,
  'llm-first-page-bundle-discovery': 2,
  'matrix-wire-part1-lab-startup-plant': 1,
  'nonauthz-oracle-menu-and-hints': 1,
  'ob-r5-bracket-and-prober-scope': 2,
  'ob-r7-bracket-credit': 1,
  'oob-receipt-citations-and-drain': 1,
  'oracle-fact-adapter-custody-principal-parity': 1,
  'origin-liveness-multi-origin-and-exec-board': 1,
  'origin-quiesce-anti-abuse-exclusive': 1,
  'p2-2d4a1-algebraic-eval-adapter': 1,
  'p2-2d4a2-observational-quotient-adapter': 1,
  'p26-w2-live-source-modules-and-boot-openapi': 1,
  'password-canary-isolated-persona-mint': 1,
  'patch-retest-oob-drain-budget': 1,
  'patch-workflow-gate6-fail-closed': 2,
  'persona-auth-session-hardening': 2,
  'persona-sign-in-defaults': 1,
  'personas-expose-role-label': 1,
  'pgi-w111-custody-and-derived-copy': 1,
  'phase0-spa-harvest-redirect': 1,
  'platform-scope-cli-seed-and-automx-outranking': 1,
  'prove-anti-abuse-parity-settlement': 1,
  'prove-app-stated-limits-route-loopback': 2,
  'prove-auth-handshake-vault-wiring': 1,
  'prove-auto-matrix-outranking-guard': 1,
  'prove-browser-render-sweep-wiring': 1,
  'prove-browser-round-quiesce-lease': 1,
  'prove-canaryless-host-dispatch': 1,
  'prove-canaryless-read-settlement': 1,
  'prove-canaryless-write-planted-row-custody': 1,
  'prove-canaryless-write-seeded-anchor': 1,
  'prove-canaryless-write-settlement-typed-delta': 1,
  'prove-causal-authz-settlement': 1,
  'prove-causal-veto': 1,
  'prove-compute-expr-template-slots': 1,
  'prove-cross-site-settlement-window': 1,
  'prove-db-bracket-scope-attested-identity': 1,
  'prove-db-bracket-scope-retest-identity-port': 1,
  'prove-diff-playwright-attribution': 1,
  'prove-field-scope-settlement-no-membership': 1,
  'prove-file-boundary-archive-traversal': 1,
  'prove-header-contract-settlement-side-page': 1,
  'prove-host-delta-mint': 1,
  'prove-host-evidence-binding': 1,
  'prove-host-explicit-bindings': 1,
  'prove-math-mint-operand-disjoint': 1,
  'prove-mint-reflection-window': 1,
  'prove-mint-reflection-window-disjoint': 1,
  'prove-origin-state-epoch': 1,
  'prove-persona-grant-routing-parity': 1,
  'prove-playwright-round-bridge': 3,
  'prove-quiesce-window-inflight-foreign-mutation': 1,
  'prove-quiesce-window-parked-sibling': 1,
  'prove-rbac-guard-anchor-and-next-move': 1,
  'prove-reject-witness-families': 2,
  'prove-retest-archive-binary-custody': 1,
  'prove-retest-round-session-handle-parity': 1,
  'prove-self-grant-adt-epoch': 1,
  'prove-sensitive-disclosure-route': 1,
  'prove-session-lifecycle-loopback': 1,
  'prove-settlement-hints-pure-v2': 1,
  'prove-settlement-unsat-relay': 1,
  'prove-small-domain-calibrated-bridge': 1,
  'prove-small-domain-command-calibration-bridge': 1,
  'prove-temporal-revocation-settlement': 1,
  'prove-typed-role-premise-facts': 1,
  'prove-xff-ratelimit-anon-custody': 1,
  'prove-xff-ratelimit-live-egress': 2,
  'pulse11-platform-scope-and-nondestructive-recon': 1,
  'pulse13-universal-settle-self-collision': 1,
  'pulse16-s1-auto-matrix-commit-and-span-timeline': 1,
  'pulse4-canaryless-victim-setup-fallback': 1,
  'pulse4-stepup-and-t2-canary': 1,
  'pulse6-recon-isolation-and-persona-projection': 1,
  'pulse7-step-up-contract-and-dbdiff-delete': 2,
  'qa-5a51-d-async-poll-and-route-ledger-retry': 1,
  'qa-9d39-d-swarm-stop-and-round-cancel': 1,
  'qa-p1-systemic-5c6f57584f-hop-custody-required': 1,
  'r4-gate6-retest': 1,
  'rbac-wire-auth-custody-projection': 1,
  'recall-unlock-s2-attach-origin-fork-and-ebpf': 1,
  'recall-unlock-w2-s2-observed-live-mount-prefix': 1,
  'recall-unlock-w2-s3-db-bracket-live-reverify-and-batch': 1,
  'remediation-registry-policy-hops': 1,
  'remediation-repo-exec-sl3': 1,
  'replay-gate2-transcripts': 1,
  'replay-retest-signed-url-source-repo': 1,
  'rsr-final-w0-live-tombstone-attribution': 2,
  'run-session-close-failfast-and-sigusr2': 1,
  'run-session-dispose-attach-fork-teardown': 2,
  'seam-oob-custody-and-arena-listener': 1,
  'seam-origin-circuit-recovery': 1,
  'seam-wire-parity-ws-multipart': 1,
  'seam-workspace-relay-release-exit': 1,
  'seeded-canary-markers-prove-wiring': 1,
  'settlement-quiesce-proof-ex23': 1,
  'signed-url-handler-witness-custody': 1,
  'small-domain-host-planted-custody': 1,
  'small-domain-transition-host-wiring': 1,
  'ssrf-tier-ab-readback-ergonomics': 1,
  'storage-maintenance-staged-repos': 1,
  'suite-v6-auth-paging-and-verify': 1,
  'swarm-floor-concrete-vault-and-preamble': 1,
  'swarm-prompt-persona-topology': 1,
  'sys-q8-patch-retest': 1,
  'temporal-revocation-extended-kinds': 1,
  'temporal-revocation-fresh-login-denied': 1,
  'temporal-revocation-no-auto-reauth': 1,
  'temporal-revocation-replay-straddle': 1,
  'tenancy-anon-state-refusal-peer-baseline-grant-ablation': 1,
  'timing-dose-budget-and-censored-trials': 1,
  'timing-dose-round-budget': 1,
  'transcript-ack-abort': 1,
  'transport-burst-and-login-scope': 1,
  'ui-crawl-benign-seeding': 1,
  'untrusted-compute-pool': 1,
  'v7-cut3e-retire': 1,
  'v9-durable-transcript': 2,
  'v9-phase0-and-multi-origin': 1,
  'verify-worker-persona-canaries': 1,
  'wire-shape-live-egress-parity': 1,
  'wire-tap-denial-reason-code': 2,
  'xff-ratelimit-prove-route': 1,
}

export type InternalMockKind =
  | 'mock-module'
  | 'mock-method'
  | 'prototype-patch'
  | 'define-property'
  | 'fake-double'
  | 'internal-cast'

export interface InternalMockHit {
  readonly kind: InternalMockKind
  readonly line: number
  /** The mocked module specifier or target expression text. */
  readonly target: string
}

const TEST_FILE = /\.test\.(?:ts|mts)$/
const TESTS_DIR = 'tests/'

/** The INTERNAL_MOCK_BASELINE key of a `tests/**\/*.test.{ts,mts}` path. */
export const testStem = (rel: string): string =>
  rel.slice(rel.startsWith(TESTS_DIR) ? TESTS_DIR.length : 0).replace(TEST_FILE, '')
/**
 * TM-1b: the hand-rolled internal fake-double names the TM-2 waves burn down. A declaration under one of these names
 * is a hit only when it impersonates an internal seam (its declaration references a `src/` / `worker/` import) and
 * does not simply hand back a real internal instance (`return new RequestBroker({ resolve, transport })`: the
 * scripted-transport outer edge). Exec-edge hosts that touch no internal import (an installer `fakeHost` over a
 * Windows exec shim) stay outer edges.
 */
const FAKE_DOUBLE_NAMES: ReadonlySet<string> = new Set([
  'fakeHost',
  'fakeBroker',
  'brokerDouble',
  'recordingBroker',
  'throwingBroker',
  'stubBroker',
  'rawCaptureBroker',
  'makeFakeBroker',
  'makeMockLabRunner',
  'fakeUniverse',
])
/** Raw-text prefilter (a superset of every AST seed, never a verdict): a file that cannot hit is never parsed. */
const SEEDS = [
  'mock',
  'spyOn',
  'prototype',
  'defineProperty',
  'as unknown as',
  'as never',
  ...FAKE_DOUBLE_NAMES,
]
/** TM-1b: internal class / port types an `as unknown as T` cast forges (plus every internal `*Seam*` type). */
const INTERNAL_SEAM_TYPES: ReadonlySet<string> = new Set([
  'RequestBroker',
  'Store',
  'LabRunner',
  'CustodyHost',
  'CodingProveHost',
  'LabUniversePort',
  'WorkerBackend',
  'BoundKernel',
  'V9Option7ExecutionSeam',
  'PersonaAuthManager',
  'ScopedBrowserRuntime',
  'HostOobBrokerView',
  'LabContainerStore',
  'ProveHostCore',
  'SeamKernelState',
])
const MODULE_MOCKERS: ReadonlySet<string> = new Set(['mock', 'doMock'])
const MOCK_FRAMEWORKS: ReadonlySet<string> = new Set(['vi', 'jest'])
const NODE_MOCK_TARGETERS: ReadonlySet<string> = new Set(['method', 'getter', 'setter', 'property'])
const INTERNAL_ROOTS = ['src/', 'worker/']

/** `local`: a value born in the test itself (a parameter, `this`, an object literal) whose seam is unknown. */
type Origin = 'internal' | 'local' | 'edge'

const nameOf = (e: ts.Expression): string | null =>
  ts.isIdentifier(e) ? e.text : ts.isPropertyAccessExpression(e) ? e.name.text : null

/** A relative specifier resolving into `src/` / `worker/` is internal; `node:*`, bare packages and helpers are edges. */
function specOrigin(spec: string, relPath: string): Origin {
  if (!spec.startsWith('.')) return 'edge'
  const resolved = posix.normalize(posix.join(posix.dirname(relPath), spec))
  return INTERNAL_ROOTS.some(root => resolved.startsWith(root)) ? 'internal' : 'edge'
}

interface Bindings {
  /** Local name -> module specifier of an import binding. */
  readonly imports: ReadonlyMap<string, string>
  /** Local name -> every initializer bound to that name anywhere in the file. */
  readonly inits: ReadonlyMap<string, readonly ts.Expression[]>
  /** Every name declared in the file (variables, parameters, functions, classes, catch clauses). */
  readonly declared: ReadonlySet<string>
}

function collectBindings(sf: ts.SourceFile): Bindings {
  const imports = new Map<string, string>()
  const inits = new Map<string, ts.Expression[]>()
  const declared = new Set<string>()
  const declareNames = (name: ts.BindingName, init: ts.Expression | undefined): void => {
    if (ts.isIdentifier(name)) {
      declared.add(name.text)
      if (init !== undefined) inits.set(name.text, [...(inits.get(name.text) ?? []), init])
      return
    }
    for (const el of name.elements) if (!ts.isOmittedExpression(el)) declareNames(el.name, init)
  }
  const visit = (n: ts.Node): void => {
    if (ts.isImportDeclaration(n) && ts.isStringLiteral(n.moduleSpecifier)) {
      const spec = n.moduleSpecifier.text
      const clause = n.importClause
      if (clause?.name !== undefined) imports.set(clause.name.text, spec)
      const nb = clause?.namedBindings
      if (nb !== undefined && ts.isNamespaceImport(nb)) imports.set(nb.name.text, spec)
      if (nb !== undefined && ts.isNamedImports(nb))
        for (const el of nb.elements) imports.set(el.name.text, spec)
    } else if (ts.isVariableDeclaration(n) || ts.isParameter(n)) {
      declareNames(n.name, n.initializer)
    } else if ((ts.isFunctionDeclaration(n) || ts.isClassDeclaration(n)) && n.name !== undefined) {
      declared.add(n.name.text)
    } else if (ts.isCatchClause(n) && n.variableDeclaration !== undefined) {
      declareNames(n.variableDeclaration.name, undefined)
    }
    n.forEachChild(visit)
  }
  visit(sf)
  return { imports, inits, declared }
}

/** Origin of the root binding of `expr`, traced through imports, dynamic `import()` and local initializers. */
function originOf(
  expr: ts.Expression,
  b: Bindings,
  relPath: string,
  seen: Set<string> = new Set(),
): Origin {
  const e = unwrapExpression(expr)
  if (ts.isIdentifier(e)) {
    const spec = b.imports.get(e.text)
    if (spec !== undefined) return specOrigin(spec, relPath)
    if (!b.declared.has(e.text)) return 'edge'
    const inits = b.inits.get(e.text)
    if (inits === undefined || seen.has(e.text)) return 'local'
    seen.add(e.text)
    const origins = inits.map(init => originOf(init, b, relPath, seen))
    return origins.includes('internal') ? 'internal' : origins.includes('local') ? 'local' : 'edge'
  }
  if (
    ts.isCallExpression(e) &&
    e.expression.kind === ts.SyntaxKind.ImportKeyword &&
    e.arguments[0] !== undefined &&
    ts.isStringLiteralLike(e.arguments[0])
  )
    return specOrigin(e.arguments[0].text, relPath)
  if (
    ts.isAwaitExpression(e) ||
    ts.isPropertyAccessExpression(e) ||
    ts.isElementAccessExpression(e) ||
    ts.isCallExpression(e) ||
    ts.isNewExpression(e)
  )
    return originOf(e.expression, b, relPath, seen)
  return 'local'
}

/** True for `mock`, `t.mock`, `ctx.mock`: the node:test MockTracker receiver. */
const isNodeMockTracker = (e: ts.Expression): boolean => nameOf(e) === 'mock'

/** An import binding resolving into `src/` / `worker/`. */
const isInternalImport = (name: string, b: Bindings, relPath: string): boolean => {
  const spec = b.imports.get(name)
  return spec !== undefined && specOrigin(spec, relPath) === 'internal'
}

/** True when any identifier under `node` (value or type position) names an internal import binding. */
function referencesInternal(node: ts.Node, b: Bindings, relPath: string): boolean {
  if (ts.isIdentifier(node)) return isInternalImport(node.text, b, relPath)
  return node.forEachChild(c => (referencesInternal(c, b, relPath) ? true : undefined)) === true
}

/** `new X(..)` of an internal class: a real internal instance, never a hand-rolled double. */
const isRealInternalInstance = (e: ts.Expression, b: Bindings, relPath: string): boolean => {
  const u = unwrapExpression(e)
  return ts.isNewExpression(u) && originOf(u.expression, b, relPath) === 'internal'
}

/** Every `return` expression of a function body, skipping nested functions. */
function ownReturns(body: ts.Node): (ts.Expression | undefined)[] {
  const out: (ts.Expression | undefined)[] = []
  const visit = (n: ts.Node): void => {
    if (ts.isReturnStatement(n)) out.push(n.expression)
    else if (!ts.isFunctionLike(n)) n.forEachChild(visit)
  }
  body.forEachChild(visit)
  return out
}

/** A banned fake-double declaration that impersonates an internal seam (see FAKE_DOUBLE_NAMES). */
function isInternalFakeDouble(n: ts.Node, b: Bindings, relPath: string): ts.Identifier | null {
  let name: ts.Identifier | null = null
  let produced: (ts.Expression | undefined)[] = []
  if (ts.isVariableDeclaration(n) || ts.isPropertyDeclaration(n) || ts.isParameter(n)) {
    if (!ts.isIdentifier(n.name)) return null
    name = n.name
    const init = n.initializer
    if (init !== undefined) {
      const u = unwrapExpression(init)
      if (ts.isArrowFunction(u) || ts.isFunctionExpression(u))
        produced = ts.isBlock(u.body) ? ownReturns(u.body) : [u.body]
      else produced = [init]
    }
  } else if (ts.isPropertyAssignment(n) && ts.isIdentifier(n.name)) {
    name = n.name
    produced = [n.initializer]
  } else if (
    (ts.isFunctionDeclaration(n) || ts.isMethodDeclaration(n)) &&
    n.name !== undefined &&
    ts.isIdentifier(n.name) &&
    n.body !== undefined
  ) {
    name = n.name
    produced = ownReturns(n.body)
  }
  if (name === null || !FAKE_DOUBLE_NAMES.has(name.text)) return null
  const real =
    produced.length > 0 &&
    produced.every(e => e !== undefined && isRealInternalInstance(e, b, relPath))
  return !real && referencesInternal(n, b, relPath) ? name : null
}

/** The root identifier of a type reference (`A.B<C>` -> `B`'s binding root `A`, `Seam` -> `Seam`). */
const typeRefRoot = (t: ts.TypeNode): { root: string; leaf: string } | null => {
  if (!ts.isTypeReferenceNode(t)) return null
  let q: ts.EntityName = t.typeName
  const leaf = ts.isIdentifier(q) ? q.text : q.right.text
  while (ts.isQualifiedName(q)) q = q.left
  return { root: q.text, leaf }
}

const isSeamTypeName = (leaf: string): boolean =>
  INTERNAL_SEAM_TYPES.has(leaf) || leaf.includes('Seam')

/** The call / `new` whose argument list holds `n`, peeling object / array literal and paren layers. */
function argumentOwner(n: ts.Node): ts.CallExpression | ts.NewExpression | null {
  let cur: ts.Node = n
  for (;;) {
    const p: ts.Node = cur.parent
    if (
      ts.isParenthesizedExpression(p) ||
      ts.isObjectLiteralExpression(p) ||
      ts.isArrayLiteralExpression(p) ||
      ts.isPropertyAssignment(p) ||
      ts.isSpreadElement(p) ||
      ts.isSpreadAssignment(p)
    ) {
      cur = p
      continue
    }
    if ((ts.isCallExpression(p) || ts.isNewExpression(p)) && p.arguments?.includes(cur as ts.Expression))
      return p
    return null
  }
}

/**
 * An internal-class forge: `x as unknown as T` with `T` an internal seam type import, or `x as never` handed (through
 * object / array literals) as an argument to an internal call or constructor.
 */
function isInternalCast(n: ts.AsExpression, b: Bindings, relPath: string): boolean {
  const inner = unwrapParens(n.expression)
  if (ts.isAsExpression(inner) && inner.type.kind === ts.SyntaxKind.UnknownKeyword) {
    const ref = typeRefRoot(n.type)
    return ref !== null && isSeamTypeName(ref.leaf) && isInternalImport(ref.root, b, relPath)
  }
  if (n.type.kind !== ts.SyntaxKind.NeverKeyword) return false
  const owner = argumentOwner(n)
  return (
    owner !== null &&
    originOf(owner.expression, b, relPath) === 'internal' &&
    isBehavioralObject(n.expression, b, new Set())
  )
}

const isFunctionValue = (e: ts.Expression): boolean => {
  const u = unwrapExpression(e)
  return ts.isArrowFunction(u) || ts.isFunctionExpression(u)
}

/**
 * A hand-rolled object with behaviour (a method, accessor or function-valued member), traced through local
 * initializers: a forged port, never a plain data input (`{ mode } as never`, `'bad_enum' as never`).
 */
function isBehavioralObject(e: ts.Expression, b: Bindings, seen: Set<string>): boolean {
  const u = unwrapExpression(e)
  if (ts.isObjectLiteralExpression(u))
    return u.properties.some(
      p =>
        ts.isMethodDeclaration(p) ||
        ts.isGetAccessorDeclaration(p) ||
        ts.isSetAccessorDeclaration(p) ||
        (ts.isPropertyAssignment(p) && isFunctionValue(p.initializer)),
    )
  if (!ts.isIdentifier(u) || b.imports.has(u.text) || seen.has(u.text)) return false
  seen.add(u.text)
  return (b.inits.get(u.text) ?? []).some(init => isBehavioralObject(init, b, seen))
}

const unwrapParens = (e: ts.Expression): ts.Expression =>
  ts.isParenthesizedExpression(e) ? unwrapParens(e.expression) : e

/** The pure detector: every internal-mock hit in one test file's source text. */
export function scanInternalMockHits(sourceText: string, relPath: string): InternalMockHit[] {
  if (!SEEDS.some(seed => sourceText.includes(seed))) return []
  const sf = ts.createSourceFile(
    relPath,
    sourceText,
    ts.ScriptTarget.Latest,
    true,
    ts.ScriptKind.TS,
  )
  return scanSourceFile(sf, relPath)
}

function scanSourceFile(sf: ts.SourceFile, relPath: string): InternalMockHit[] {
  const b = collectBindings(sf)
  const hits: InternalMockHit[] = []
  const hit = (kind: InternalMockKind, node: ts.Node, target: string): void => {
    hits.push({ kind, line: sf.getLineAndCharacterOfPosition(node.getStart(sf)).line + 1, target })
  }
  /** A mock / patch target fails closed: an internal seam or an untraceable test-local value. */
  const mockable = (e: ts.Expression): boolean => originOf(e, b, relPath) !== 'edge'
  /** `Object.defineProperty` also forges test inputs (getter traps on local objects): only an internal seam counts. */
  const internal = (e: ts.Expression): boolean => originOf(e, b, relPath) === 'internal'
  const visit = (n: ts.Node): void => {
    if (ts.isCallExpression(n) && ts.isPropertyAccessExpression(n.expression)) {
      const method = n.expression.name.text
      const recv = n.expression.expression
      const recvName = nameOf(recv)
      const arg0 = n.arguments[0]
      if (arg0 !== undefined) {
        const frameworkModule =
          recvName !== null && MOCK_FRAMEWORKS.has(recvName) && MODULE_MOCKERS.has(method)
        const nodeModule = method === 'module' && isNodeMockTracker(recv)
        if ((frameworkModule || nodeModule) && ts.isStringLiteralLike(arg0)) {
          if (specOrigin(arg0.text, relPath) === 'internal') hit('mock-module', n, arg0.text)
        } else if (
          ((NODE_MOCK_TARGETERS.has(method) && isNodeMockTracker(recv)) ||
            (method === 'spyOn' && recvName !== null && MOCK_FRAMEWORKS.has(recvName))) &&
          mockable(arg0)
        ) {
          hit('mock-method', n, arg0.getText(sf))
        } else if (
          method === 'defineProperty' &&
          ts.isIdentifier(recv) &&
          recv.text === 'Object' &&
          internal(arg0)
        ) {
          hit('define-property', n, arg0.getText(sf))
        }
      }
    }
    const fake = isInternalFakeDouble(n, b, relPath)
    if (fake !== null) hit('fake-double', fake, fake.text)
    if (ts.isAsExpression(n) && isInternalCast(n, b, relPath)) hit('internal-cast', n, n.getText(sf))
    if (
      ts.isBinaryExpression(n) &&
      n.operatorToken.kind === ts.SyntaxKind.EqualsToken &&
      ts.isPropertyAccessExpression(n.left)
    ) {
      const owner = unwrapExpression(n.left.expression)
      if (
        ts.isPropertyAccessExpression(owner) &&
        owner.name.text === 'prototype' &&
        mockable(owner.expression)
      )
        hit('prototype-patch', n, n.left.getText(sf))
    }
    n.forEachChild(visit)
  }
  visit(sf)
  return hits
}

/**
 * Shrink-only diff of the live per-file hits (keyed by repo path) against a baseline keyed by `testStem` (pure;
 * shared by the rule and its tests). A `.ts` / `.mts` pair sharing a stem shares one pin.
 */
export function internalMockViolations(
  live: ReadonlyMap<string, readonly InternalMockHit[]>,
  baseline: Readonly<Record<string, number>>,
): string[] {
  const byStem = new Map<string, { rels: string[]; hits: InternalMockHit[] }>()
  for (const [rel, hits] of live) {
    const entry = byStem.get(testStem(rel)) ?? { rels: [], hits: [] }
    entry.rels.push(rel)
    entry.hits.push(...hits)
    byStem.set(testStem(rel), entry)
  }
  const out: string[] = []
  for (const stem of [...new Set([...byStem.keys(), ...Object.keys(baseline)])].sort()) {
    const { rels, hits } = byStem.get(stem) ?? { rels: [], hits: [] }
    const pin = baseline[stem] ?? 0
    const where = rels.length > 0 ? rels.join(', ') : `${TESTS_DIR}${stem}`
    if (hits.length > pin) {
      const at = hits.map(h => `${h.kind} L${h.line} ${h.target}`).join('; ')
      out.push(
        `${where}: ${hits.length} internal mock(s) (baseline ${pin}): ${at}. Fake only outer edges (LLM ` +
          'provider HTTP, 127.0.0.1 loopback / exec boundary, clocks/timers); drive internal seams for real',
      )
    } else if (hits.length < pin) {
      out.push(
        `${where}: internal mocks shrank to ${hits.length} (baseline ${pin}): lower or drop its ` +
          `INTERNAL_MOCK_BASELINE['${stem}'] entry in the same diff (shrink-only)`,
      )
    }
  }
  return out
}

function check(ctx: RepoInvariantContext): string[] {
  const live = new Map<string, InternalMockHit[]>()
  for (const rel of ctx.exists('tests') ? ctx.files('tests') : []) {
    if (!TEST_FILE.test(rel)) continue
    const text = ctx.read(rel)
    if (!SEEDS.some(seed => text.includes(seed))) continue
    const hits = scanSourceFile(ctx.sourceFile(rel), rel)
    if (hits.length > 0) live.set(rel, hits)
  }
  return internalMockViolations(live, INTERNAL_MOCK_BASELINE)
}

const SRC_ENGINE = 'export class Engine {\n  start(): void {}\n}\n'
const CLEAN_TEST =
  "import { test } from 'node:test'\nimport { execFile } from 'node:child_process'\n" +
  "import { Engine } from '../src/server/engine.ts'\n" +
  "test('edges only', t => {\n  t.mock.method(Date, 'now', () => 0)\n" +
  "  t.mock.method(globalThis, 'fetch', async () => new Response('{}'))\n" +
  "  t.mock.method(console, 'warn', () => undefined)\n  void execFile\n  new Engine().start()\n})\n"

// Fixture paths are assembled from stems so scripts-test-path-literals never counts them as suite selectors.
const fixtureTest = (stem: string): string => `${TESTS_DIR}${stem}.test.ts`

/** One planted internal hit per pinned count: the clean fixture rebuilds the baseline exactly. */
function cleanTree(): Record<string, string> {
  const files: Record<string, string> = {
    'src/server/engine.ts': SRC_ENGINE,
    [fixtureTest('edges')]: CLEAN_TEST,
  }
  for (const [stem, n] of Object.entries(INTERNAL_MOCK_BASELINE)) {
    const rel = fixtureTest(stem)
    const up = '../'.repeat(rel.split('/').length - 1)
    files[rel] =
      `import { mock } from 'node:test'\nimport { Engine } from '${up}src/server/engine.ts'\n` +
      "mock.method(Engine.prototype, 'start')\n".repeat(n)
  }
  return files
}

const CLEAN: Readonly<Record<string, string>> = cleanTree()

export const invariant: RepoInvariant = {
  id: 'no-internal-mocks',
  description:
    'tests/**/*.test.{ts,mts} never mock internal src/ or worker/ seams (shrink-only INTERNAL_MOCK_BASELINE); ' +
    'only LLM-provider HTTP, loopback / exec-boundary and clock / timer fakes',
  check,
  fixtures: {
    clean: CLEAN,
    violating: {
      ...CLEAN,
      [fixtureTest('internal')]:
        "import { test, mock } from 'node:test'\nimport { Engine } from '../src/server/engine.ts'\n" +
        "mock.module('../src/server/engine.ts', {})\nEngine.prototype.start = () => undefined\n" +
        "test('x', t => {\n  const e = new Engine()\n  t.mock.method(e, 'start')\n})\n",
      [fixtureTest('fake-double')]:
        "import type { RequestBroker } from '../src/server/engine.ts'\n" +
        'const fakeBroker = { executeHttp: async () => null } as unknown as RequestBroker\n',
    },
  },
}
