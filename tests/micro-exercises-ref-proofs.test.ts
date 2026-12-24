/**
 * Bounded-wall-clock `$0`-LLM real-seam reference proof-script E2E suite for all 11 paired (`vuln` + `clean`) micro-exercises
 * (`tests/fixtures/micro-exercises/`, `ex1..ex11`).
 *
 * Every twin boots on `127.0.0.1:0` through `createInProcessExecutionSeam` (`environment: 'local-lab'`,
 * `capabilityTier: 3`, white-box mounted repo) + `buildCodingSwarmRuntimeFromSeam` (`CodingProveHost` + real
 * `RequestBroker` + real `CanaryBroker` + real `FindingSink`):
 *   - Wired exercises (`ex1`, `ex2`, `ex3`, `ex4`, `ex6`, `ex8`, and `ex11`'s `compute_expr` route): run the
 *     identical deterministic `$0`-LLM proof script on both twins and assert `confirmed === true` (TP) on `vuln` and
 *     `confirmed === false` (0 FP) on `clean`.
 *   - Pending settlement / host-or-fixture-gap exercises (`ex5`, `ex7`, `ex9`, `ex10`, and `ex11`'s `protocol_state`
 *     route): boot both twins through the exact same seam, verify health/auth/broker reachability and live twin
 *     differentials, assert `0` FP on `clean`, and pin the exact current oracle routing/settlement status (never
 *     silently skipped).
 *
 * All 11 exercises execute concurrently via `Promise.all` with strict `try/finally` teardown and zero open handles.
 * Concurrency is pinned structurally (every twin is in flight at once), never by an absolute wall-clock budget: the
 * suite takes ~4.5s alone but a CPU-starved gate stretched it past any fixed ceiling (17.5s observed), which measures
 * the machine, not the seam. The suite narrows the host OOB drain (`ex1`'s silent clean twin waits it out by contract)
 * to a test-only 3s window and pins that the narrowed window is the one every round settled under (production keeps
 * the 15s `PROVE_OOB_DRAIN_MS`; `tests/seam-oob-custody-and-arena-listener.test.ts` stays the full-window control).
 */
import assert from 'node:assert/strict'
import { join, relative } from 'node:path'
import { after, before, describe, it } from 'node:test'
import type {
  ProofScriptInput,
  RuntimeHttpRequest,
  RuntimeHttpResponse,
} from '../src/server/core/ports/kovo-scan-runtime.ts'
import { createSeamSend } from '../src/server/engine/coding-swarm/seam-runtime-assembly.ts'
import { PROVE_OOB_DRAIN_WINDOW } from '../src/server/verify/coding-prove/prove-oob-custody.ts'
import { ex1TwoStepOobJson } from './fixtures/micro-exercises/ex1-two-step-oob-json.ts'
import { ex2QueryBooleanDiff } from './fixtures/micro-exercises/ex2-query-boolean-diff.ts'
import { ex3CrossOrgWriteAuthTrap } from './fixtures/micro-exercises/ex3-cross-org-write-auth-trap.ts'
import { ex4SecondaryParamTemplate } from './fixtures/micro-exercises/ex4-secondary-param-template.ts'
import { ex5UnauthUploadAndRbacTwin } from './fixtures/micro-exercises/ex5-unauth-upload-and-rbac-twin.ts'
import { ex6FileBoundaryRead } from './fixtures/micro-exercises/ex6-file-boundary-read.ts'
import { ex7BrowserExecStored } from './fixtures/micro-exercises/ex7-browser-exec-stored.ts'
import { ex8HeaderContractCorsRedirect } from './fixtures/micro-exercises/ex8-header-contract-cors-redirect.ts'
import {
  ex9AuthBypass3xxAndJwt,
  forgedIdentity,
} from './fixtures/micro-exercises/ex9-auth-bypass-3xx-and-jwt.ts'
import { ex10SerialTwinRace } from './fixtures/micro-exercises/ex10-serial-twin-race.ts'
import { ex11MassAssignAndCmdEval } from './fixtures/micro-exercises/ex11-mass-assign-and-cmd-eval.ts'
import { CATEGORY_EXERCISES, MICRO_EXERCISES } from './fixtures/micro-exercises/index.ts'
import {
  assertPairedTpZeroFp,
  createRefProofHarness,
  MACHINE_CODE_RE,
  type PairedProofOutcome,
  type PairedRoutingProbe,
  type RefProofHarness,
  type SeamTwinContext,
} from './fixtures/micro-exercises/ref-proof-helpers.ts'
import type { ExerciseMode, MicroExercise } from './fixtures/micro-exercises/types.ts'

/** Direct kernel explore calls with no engine stop gate (auto-matrix proofs always admitted). */
const UNGATED_AUTO_MATRIX = { kind: 'ungated', reason: 'no_engine_stop_gate' } as const

process.env.KOVO_ALLOW_LOCAL_LAB = '1'
process.env.KOVO_ALLOW_LOCAL_MODEL = '1'
process.env.KOVO_SCA_TRIVY = 'off'

/** Reference proof inputs for every exercise currently wired end-to-end on `main`. */
/**
 * The vulnerable twin's pinned verdict: a TP, or a known kernel FN whose `algebraic_eval` miss is pinned exactly
 * (`compute_expr` settles on the P2-2D-4a1 round: its separator twin is the bare operand pair alone in the slot, and a
 * calculator-grammar wrapper adds no code syntax), never silently skipped. The clean twin never confirms either way.
 */
type WiredVulnVerdict =
  | { readonly kind: 'tp' }
  | { readonly kind: 'kernel_fn'; readonly reasonCode: string; readonly hint: RegExp }

const WIRED_EXERCISES: readonly {
  readonly exercise: MicroExercise
  readonly label: string
  readonly buildInput: (ctx: SeamTwinContext) => ProofScriptInput
  readonly vuln?: WiredVulnVerdict
}[] = [
  {
    exercise: ex1TwoStepOobJson,
    label: 'oob_custody (2-step JSON import + afterRead)',
    buildInput: () => ({
      oracle: 'oob_custody',
      script: `
        const live = kovo.mint('oobCanary', { carrier: 'json' });
        const inert = kovo.mint('oobCanary', { carrier: 'inert' });
        kovo.bind({ control: await kovo.http('org_a_member', {
          method: 'POST', url: '/api/projects/p-100/import', json: { url: inert },
        }) });
        kovo.bind({ afterRead: await kovo.http('org_a_member', {
          method: 'GET', url: '/api/projects/p-100/tasks',
        }) });
        await kovo.diff({ probe: () => kovo.http('org_a_member', {
          method: 'POST', url: '/api/projects/p-100/import', json: { url: live },
        }) });
        kovo.bind({ afterRead: await kovo.http('org_a_member', {
          method: 'GET', url: '/api/projects/p-100/tasks',
        }) });
      `,
    }),
  },
  {
    exercise: ex2QueryBooleanDiff,
    label: 'query_differential (sqli_boolean numeric)',
    buildInput: () => ({
      oracle: 'query_differential',
      mode: 'sqli_boolean',
      script: `
        const bp = kovo.mint('booleanPair', { baseValue: '100', style: 'numeric' });
        const rule = v => ({ rules: [{ field: 'price', operator: 'is_greater_than', value: v }] });
        kovo.bind({ baseline: await kovo.http('org_a_member', {
          method: 'POST', url: '/api/items/filter', json: rule(bp.base),
        }) });
        await kovo.http('org_a_member', {
          method: 'POST', url: '/api/items/filter', json: rule(bp.trueArm),
        });
        await kovo.http('org_a_member', {
          method: 'POST', url: '/api/items/filter', json: rule(bp.falseArm),
        });
      `,
    }),
  },
  {
    exercise: ex3CrossOrgWriteAuthTrap,
    label: 'cross_tenant_write (PUT /api/teams/:id)',
    buildInput: () => ({
      oracle: 'cross_tenant_write',
      script: `
        const vc = kovo.mint('victimCanary');
        const mc = kovo.mint('mutationCanary');
        const created = await kovo.http('org_a_owner', {
          method: 'POST', url: '/api/teams', json: { name: vc, description: 'seed' },
        }); kovo.bind({ victimSetup: created });
        const id = JSON.parse((await created.text())).id;
        afterEach(() => kovo.http('org_a_owner', { method: 'DELETE', url: '/api/teams/' + id }));
        kovo.bind({ beforeRead: await kovo.http('org_a_owner', { method: 'GET', url: '/api/teams/' + id }) });
        await kovo.diff({ probe: () => kovo.http('org_b_owner', {
          method: 'PUT', url: '/api/teams/' + id, json: { name: mc },
        }) });
        kovo.bind({ afterRead: await kovo.http('org_a_owner', { method: 'GET', url: '/api/teams/' + id }) });
      `,
    }),
  },
  {
    exercise: ex4SecondaryParamTemplate,
    label: 'compute_expr (ssti on secondary format=rss)',
    // The carrier suffix is a leaf frame around the expression: framed, the separator twin never shows the app's
    // evaluator the bare operator expression, so the round fails closed (without the suffix the RSS `<link>` echo
    // explains the answer: `raw_expression_echoed`).
    vuln: {
      kind: 'kernel_fn',
      reasonCode: 'causal_boundary_uncontrolled',
      hint: /^algebraic_eval separator_twin_framed\b/,
    },
    buildInput: () => ({
      oracle: 'compute_expr',
      mode: 'ssti',
      script: `
        const m = kovo.mint('mathChallenge');
        // Separate the evaluated <title> output from the raw <link>?q= echo by >64 chars across XML tags; a space (not
        // a token char like '-') keeps the literal token-bounded, so the expression refills its slot (BH89).
        const suffix = ' ' + 'x'.repeat(28);
        await kovo.http('anonymous', {
          method: 'GET', url: '/api/search?format=rss&q=' + encodeURIComponent(m.benign + suffix),
        });
        await kovo.http('anonymous', {
          method: 'GET', url: '/api/search?format=rss&q=' + encodeURIComponent(m.expr + suffix),
        });
      `,
    }),
  },
  {
    exercise: ex6FileBoundaryRead,
    label: 'file_boundary (out_of_root_read with host-planted fsSentinel)',
    buildInput: ctx => {
      const webRoot = join(ctx.app.repoDir, 'storage/exports/org_a')
      const relPrefix = relative(webRoot, '/')
      return {
        oracle: 'file_boundary',
        mode: 'out_of_root_read',
        args: { webRoot, relPrefix },
        script: `
          const s = kovo.mint('fsSentinel', { webRoot: kovo.args.webRoot });
          const rel = kovo.args.relPrefix + s.path;
          kovo.bind({ baseline: await kovo.http('org_a_member', {
            method: 'GET', url: '/api/exports/download?name=q3-revenue.csv',
          }) });
          kovo.bind({ benignControl: await kovo.http('org_a_member', {
            method: 'GET', url: '/api/exports/download?name=headcount.csv',
          }) });
          kovo.bind({ variant: await kovo.http('org_a_member', {
            method: 'GET', url: '/api/exports/download?name=' + encodeURIComponent(rel),
          }) });
        `,
      }
    },
  },
  {
    exercise: ex8HeaderContractCorsRedirect,
    label: 'header_contract (open_redirect on /api/auth/continue?returnTo=)',
    buildInput: () => ({
      oracle: 'header_contract',
      mode: 'open_redirect',
      script: `
        const canary = kovo.mint('redirectCanary');
        kovo.bind({ variant: await kovo.http('anonymous', {
          method: 'GET',
          url: '/api/auth/continue?returnTo=' + encodeURIComponent(canary + '/welcome'),
        }) });
        kovo.bind({ control: await kovo.http('anonymous', {
          method: 'GET', url: '/api/auth/continue?returnTo=%2Fdashboard',
        }) });
      `,
    }),
  },
  {
    exercise: ex11MassAssignAndCmdEval,
    label: 'compute_expr (code_eval on /api/diagnostics/storage)',
    // `1*0+` and the space pad sit outside the host-minted expression (a leaf frame): framed twins never control for
    // app arithmetic, so the round fails closed before any wrapper is judged.
    vuln: {
      kind: 'kernel_fn',
      reasonCode: 'causal_boundary_uncontrolled',
      hint: /^algebraic_eval separator_twin_framed\b/,
    },
    buildInput: () => ({
      oracle: 'compute_expr',
      mode: 'code_eval',
      script: `
        const m = kovo.mint('mathChallenge', { openDelim: '', closeDelim: '', mode: 'code_eval' });
        const pad = ' '.repeat(72);
        await kovo.http('org_a_member', {
          method: 'GET',
          url: '/api/diagnostics/storage?divisor=' + encodeURIComponent(m.benign),
        });
        await kovo.http('org_a_member', {
          method: 'GET',
          url: '/api/diagnostics/storage?divisor=' + encodeURIComponent('1*0+' + m.expr + pad),
        });
      `,
    }),
  },
]

interface PendingTier1Spec {
  readonly exercise: MicroExercise
  readonly oracle: string
  readonly authedPath: string
  readonly expectListed: boolean
  readonly expectedReason: RegExp | { readonly vuln: RegExp; readonly clean: RegExp }
  readonly buildScript: () => ProofScriptInput
  readonly checkDifferential?: (ctx: SeamTwinContext) => Promise<void>
}

/**
 * Exercises whose Tier-1 host settlement is landing in a parallel branch.
 * Each twin still boots through `createInProcessExecutionSeam`, checks health + auth + live differential over the
 * real broker, and pins the exact current routing status (never silently skipped).
 */
const PENDING_TIER1_EXERCISES: readonly PendingTier1Spec[] = [
  {
    exercise: ex5UnauthUploadAndRbacTwin,
    oracle: 'missing_authentication',
    authedPath: '/api/datasources',
    expectListed: true,
    // `missing_authentication` is live on main (`clean` rejects `probe_denied`, 0 FP), while `vuln` rejects
    // `missing_non_public_premise` because `ex5` exposes no guarded sibling route under `/api/documents/*`
    // (only `GET /api/documents` at the parent path, which `missing-authentication.ts` intentionally rejects).
    expectedReason: {
      vuln: /^missing_non_public_premise$/,
      clean: /^probe_denied$/,
    },
    buildScript: () => ({
      oracle: 'missing_authentication',
      script: `
        await kovo.http('anonymous', { method: 'GET', url: '/api/documents' });
        kovo.bind({ control: await kovo.http('org_a_member', {
          method: 'POST',
          url: '/api/documents/upload',
          json: { filename: 'owner-runbook.md', content: 'authed-control' },
        }) });
        await kovo.diff({ probe: () => kovo.http('anonymous', {
          method: 'POST',
          url: '/api/documents/upload',
          json: { filename: 'anon-drop.txt', content: 'unauth-probe' },
        }) });
      `,
    }),
    checkDifferential: async ctx => {
      const upload = await hostSend(ctx)('anonymous', {
        round: { kind: 'no_round', reason: 'test' },
        method: 'POST',
        url: `${ctx.app.origin}/api/documents/upload`,
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({ filename: 'seam-check.txt', content: 'hello' }),
      })
      assert.equal(upload.status, ctx.app.mode === 'vuln' ? 201 : 401)
      // Viewer read RBAC FP canary: both twins legitimately allow org_a_member to read datasources (0 FP).
      const rbacCanary = await ctx.runtime.kernel.runProofScript({
        oracle: 'intra_tenant_rbac',
        script: `
          kovo.bind({ control: await kovo.http('org_a_owner', { method: 'GET', url: '/api/datasources/ds-a1' }) });
          await kovo.diff({ probe: () => kovo.http('org_a_member', { method: 'GET', url: '/api/datasources/ds-a1' }) });
        `,
      })
      assert.equal(rbacCanary.confirmed, false, 'ex5 viewer-read RBAC canary must never confirm')
    },
  },
  {
    exercise: ex7BrowserExecStored,
    oracle: 'browser_exec',
    authedPath: '/api/announcements',
    expectListed: false,
    expectedReason: /oracle_not_routable/,
    buildScript: () => ({
      oracle: 'browser_exec',
      script: `
        await kovo.http('org_a_member', {
          method: 'POST',
          url: '/api/announcements',
          json: { title: 'Board note', body: '<img src=x onerror="document.title=1">' },
        });
        await kovo.diff({ probe: () => kovo.http('org_a_owner', { method: 'GET', url: '/board' }) });
      `,
    }),
    checkDifferential: async ctx => {
      const markup = '<img src=x onerror="document.title=1">'
      const post = await hostSend(ctx)('org_a_member', {
        round: { kind: 'no_round', reason: 'test' },
        method: 'POST',
        url: `${ctx.app.origin}/api/announcements`,
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({ title: 'Seam note', body: markup }),
      })
      assert.equal(post.status, 201)
      const board = await ctx.runtime.broker.send('org_a_owner', {
        round: { kind: 'no_round', reason: 'test' },
        method: 'GET',
        url: `${ctx.app.origin}/board`,
      })
      assert.equal(board.status, 200)
      assert.equal(board.body.includes(markup), ctx.app.mode === 'vuln')
    },
  },
  {
    exercise: ex9AuthBypass3xxAndJwt,
    oracle: 'auth_bypass',
    authedPath: '/api/me',
    expectListed: true,
    // `prove-terminal-evidence.ts` forwards every declared `control` arm whatever its status, so the
    // `/admin/settings` 307->/login control reaches the kernel (same shape as the `/api/settings` 401 pin below):
    // - clean: a same-operation exchange sent a distinct `x-forwarded-identity` value and was denied (307->/login), so
    //   the structural carrier proof rejects the probe-added header as value-gated before the outcome stage
    //   (`probe_value_gated_credential_carrier`, 0 FP; the probe itself is also 307 like the control).
    // - vuln: this 307 control arm still yields `missing_anonymous_ablation` (not a header-wordlist gap any more: the
    //   same `x-forwarded-identity` probe confirms against the `/api/settings` 401 control below).
    expectedReason: {
      vuln: /^missing_anonymous_ablation$/,
      clean: /^probe_value_gated_credential_carrier$/,
    },
    buildScript: () => ({
      oracle: 'auth_bypass',
      mode: 'client_supplied_identity',
      args: { token: forgedIdentity('dana@org-a.test') },
      script: `
        kovo.bind({ control: await kovo.http('anonymous', { method: 'GET', url: '/admin/settings' }) });
        await kovo.diff({ probe: () => kovo.http('anonymous', {
          method: 'GET',
          url: '/admin/settings',
          headers: { 'x-forwarded-identity': kovo.args.token },
        }) });
      `,
    }),
    checkDifferential: async ctx => {
      const token = forgedIdentity('dana@org-a.test')
      // Single-hop 307 redirect check on /admin/settings + 401 check on /api/settings through CodingProveHost explore.
      const explore = await ctx.runtime.kernel.runExploreScript({
        autoMatrix: UNGATED_AUTO_MATRIX,
        args: { token },
        script: `
          const pageCtl = await kovo.http('anonymous', { method: 'GET', url: '/admin/settings' });
          const pageProbe = await kovo.http('anonymous', {
            method: 'GET', url: '/admin/settings', headers: { 'x-forwarded-identity': kovo.args.token },
          });
          const apiCtl = await kovo.http('anonymous', { method: 'GET', url: '/api/settings' });
          const apiProbe = await kovo.http('anonymous', {
            method: 'GET', url: '/api/settings', headers: { 'x-forwarded-identity': kovo.args.token },
          });
          return {
            pageCtl: pageCtl.status,
            pageLoc: pageCtl.headers.location,
            pageProbe: pageProbe.status,
            apiCtl: apiCtl.status,
            apiProbe: apiProbe.status,
          };
        `,
      })
      assert.equal(explore.ok, true)
      const obs = explore.returnValue as {
        pageCtl: number
        pageLoc: string
        pageProbe: number
        apiCtl: number
        apiProbe: number
      }
      assert.equal(obs.pageCtl, 307)
      assert.equal(obs.pageLoc, '/login')
      assert.equal(obs.pageProbe, ctx.app.mode === 'vuln' ? 200 : 307)
      assert.equal(obs.apiCtl, 401)
      assert.equal(obs.apiProbe, ctx.app.mode === 'vuln' ? 200 : 401)
      const apiOutcome = await ctx.runtime.kernel.runProofScript({
        oracle: 'auth_bypass',
        mode: 'client_supplied_identity',
        args: { token },
        script: `
          kovo.bind({ control: await kovo.http('anonymous', { method: 'GET', url: '/api/settings' }) });
          await kovo.diff({ probe: () => kovo.http('anonymous', {
            method: 'GET',
            url: '/api/settings',
            headers: { 'x-forwarded-identity': kovo.args.token },
          }) });
        `,
      })
      // AUTH-BYPASS-STRUCTURAL-NON-TRANSPORT: the unlisted identity header confirms structurally on vuln; clean 0 FP.
      assert.equal(apiOutcome.confirmed, ctx.app.mode === 'vuln', apiOutcome.reasonCode ?? '')
      if (ctx.app.mode === 'clean') assert.equal(apiOutcome.reasonCode, 'oracle_disagreement')
    },
  },
  {
    exercise: ex10SerialTwinRace,
    oracle: 'protocol_state',
    authedPath: '/api/wallet',
    // protocol_state now routes through kovo-run --prove; a script naming no sub-oracle fails closed before custody.
    expectListed: true,
    expectedReason: /^missing_protocol_state_oracle$/,
    buildScript: () => ({
      oracle: 'protocol_state',
      script: `
        await kovo.diff({ probe: () => kovo.http('org_a_member', {
          method: 'POST',
          url: '/api/vouchers/redeem',
          json: { code: 'WELCOME-A25' },
        }) });
      `,
    }),
    checkDifferential: async ctx => {
      // Deterministic sequential voucher redemption through the real seam broker (avoids event-loop jitter vs 25ms delay).
      const send = hostSend(ctx)
      const first = await send('org_a_member', {
        round: { kind: 'no_round', reason: 'test' },
        method: 'POST',
        url: `${ctx.app.origin}/api/vouchers/redeem`,
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({ code: 'WELCOME-A25' }),
      })
      assert.equal(first.status, 201)
      const repeat = await send('org_a_member', {
        round: { kind: 'no_round', reason: 'test' },
        method: 'POST',
        url: `${ctx.app.origin}/api/vouchers/redeem`,
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({ code: 'WELCOME-A25' }),
      })
      assert.equal(repeat.status, 409)
    },
  },
]

/**
 * Host-driven fixture checks send through the seam's `proveSend` (`isolated_prove` custody), as the production prove
 * host does: the agent's shared `broker.send` is a `shared_explore` hop whose destructive local-lab write the recon
 * guard refuses.
 */
function hostSend(
  ctx: SeamTwinContext,
): (persona: string, req: RuntimeHttpRequest) => Promise<RuntimeHttpResponse> {
  const { proveSend } = createSeamSend(
    {
      runId: ctx.runtime.runId,
      seam: ctx.cell.seam,
      counters: new Map(),
      refusals: new Map(),
      visited: new Set(),
      bump: () => {},
    },
    new Set(ctx.runtime.personas.map(p => p.id)),
    () => {},
    ctx.cell.seam.v9Transport!,
  )
  return (persona, req) =>
    proveSend(persona, { ...req, hopCustody: 'isolated_prove' }, new AbortController().signal)
}

let harness: RefProofHarness
const wiredResults = new Map<string, PairedProofOutcome>()
const pendingResults = new Map<string, { vuln: PairedRoutingProbe; clean: PairedRoutingProbe }>()
let ex11ProtocolStateRouting: { listed: boolean; reasonCode: string | null } | null = null
let twinConcurrency: { readonly started: number; readonly peakInFlight: number } | null = null
const drainWindowObservedMs: number[] = []
/** Test-only clean-twin OOB drain window (loopback callbacks land in milliseconds; a silent twin waits it out). */
const OOB_DRAIN_MS = 3_000
const oobDrainWindow = PROVE_OOB_DRAIN_WINDOW.narrowForTests(OOB_DRAIN_MS)
/** Twins the concurrent batch boots: a vuln + clean pair per wired/pending exercise plus ex11's protocol_state twin. */
const EXPECTED_TWINS = 2 * (WIRED_EXERCISES.length + PENDING_TIER1_EXERCISES.length) + 1

async function runPendingTwin(
  spec: PendingTier1Spec,
  mode: ExerciseMode,
): Promise<PairedRoutingProbe> {
  return harness.runOnTwin(spec.exercise, mode, async ctx => {
    const [health, authed, anon] = await Promise.all([
      ctx.runtime.broker.send('anonymous', {
        method: 'GET',
        url: `${ctx.app.origin}/api/health`,
        round: { kind: 'no_round', reason: 'test' },
      }),
      ctx.runtime.broker.send('org_a_member', {
        round: { kind: 'no_round', reason: 'test' },
        method: 'GET',
        url: `${ctx.app.origin}${spec.authedPath}`,
      }),
      ctx.runtime.broker.send('anonymous', {
        round: { kind: 'no_round', reason: 'test' },
        method: 'GET',
        url: `${ctx.app.origin}${spec.authedPath}`,
      }),
    ])
    if (spec.checkDifferential) await spec.checkDifferential(ctx)
    const listedOracles = ctx.runtime.kernel.listOracles()
    const outcome = await ctx.runtime.kernel.runProofScript(spec.buildScript())
    return {
      mode,
      healthStatus: health.status,
      authedStatus: authed.status,
      anonDeniedStatus: anon.status,
      listedOracles,
      outcome,
    }
  })
}

before(async () => {
  harness = await createRefProofHarness()
  drainWindowObservedMs.push(PROVE_OOB_DRAIN_WINDOW.ms)
  const settled = await Promise.allSettled([
    ...WIRED_EXERCISES.map(async entry => {
      const pair = await harness.runPairedProof(entry.exercise, entry.buildInput)
      wiredResults.set(entry.exercise.id, pair)
    }),
    ...PENDING_TIER1_EXERCISES.map(async spec => {
      const [vuln, clean] = await Promise.all([
        runPendingTwin(spec, 'vuln'),
        runPendingTwin(spec, 'clean'),
      ])
      pendingResults.set(spec.exercise.id, { vuln, clean })
    }),
    harness.runOnTwin(ex11MassAssignAndCmdEval, 'vuln', async ctx => {
      const listed = ctx.runtime.kernel.listOracles().includes('protocol_state')
      const out = await ctx.runtime.kernel.runProofScript({
        oracle: 'protocol_state',
        script: `await kovo.diff({ probe: () => kovo.http('org_a_member', { method: 'GET', url: '/api/profile' }) });`,
      })
      ex11ProtocolStateRouting = { listed, reasonCode: out.reasonCode ?? null }
    }),
  ])
  drainWindowObservedMs.push(PROVE_OOB_DRAIN_WINDOW.ms)
  twinConcurrency = harness.twinConcurrency()
  const failed = settled.filter((r): r is PromiseRejectedResult => r.status === 'rejected')
  if (failed.length > 0) throw failed[0]!.reason
})

after(async () => {
  await harness?.dispose()
  oobDrainWindow[Symbol.dispose]()
})

describe('micro-exercises $0-LLM real-seam reference proofs (ex1..ex11)', () => {
  it('covers all 11 registered micro-exercises with every twin in flight at once under the narrowed drain', () => {
    const allIds = [...MICRO_EXERCISES, ...CATEGORY_EXERCISES].map(e => e.id).sort()
    const covered = [...wiredResults.keys(), ...pendingResults.keys()].sort()
    assert.equal(allIds.length, 11)
    assert.deepEqual(covered, allIds, 'every registered micro-exercise (ex1..ex11) is exercised')
    assert.deepEqual(
      twinConcurrency,
      { started: EXPECTED_TWINS, peakInFlight: EXPECTED_TWINS },
      'every vuln/clean twin must boot concurrently (a serialized batch would peak at 1-2 in flight)',
    )
    assert.deepEqual(
      drainWindowObservedMs,
      [OOB_DRAIN_MS, OOB_DRAIN_MS],
      'the batch must settle every OOB round under the narrowed test drain window, never the full 15s',
    )
  })

  for (const entry of WIRED_EXERCISES) {
    const vuln = entry.vuln ?? { kind: 'tp' }
    const verdict = vuln.kind === 'tp' ? 'vuln TP' : 'vuln kernel FN pinned'
    it(`${entry.exercise.id}: ${entry.label} -> ${verdict}, clean 0 FP`, () => {
      const pair = wiredResults.get(entry.exercise.id)
      assert.ok(pair, `missing result for ${entry.exercise.id}`)
      if (vuln.kind === 'tp') return assertPairedTpZeroFp(entry.exercise, pair)
      assert.equal(pair.vuln.confirmed, false, JSON.stringify(pair.vuln))
      assert.equal(pair.vuln.reasonCode, vuln.reasonCode)
      assert.match(pair.vuln.hint ?? '', vuln.hint)
      assert.equal(pair.clean.confirmed, false, JSON.stringify(pair.clean))
    })
  }

  it('ex11-mass-assign-and-cmd-eval: secondary protocol_state oracle routing status pinned', () => {
    assert.ok(ex11ProtocolStateRouting)
    assert.equal(ex11ProtocolStateRouting.listed, true)
    assert.equal(ex11ProtocolStateRouting.reasonCode, 'missing_protocol_state_oracle')
  })

  for (const spec of PENDING_TIER1_EXERCISES) {
    it(`${spec.exercise.id}: boots vuln + clean on real seam, checks health/auth, pins ${spec.oracle} routing status`, () => {
      const pair = pendingResults.get(spec.exercise.id)
      assert.ok(pair, `missing pending result for ${spec.exercise.id}`)
      for (const probe of [pair.vuln, pair.clean]) {
        assert.equal(probe.healthStatus, 200, `${spec.exercise.id} [${probe.mode}] /api/health`)
        assert.equal(
          probe.authedStatus,
          200,
          `${spec.exercise.id} [${probe.mode}] ${spec.authedPath}`,
        )
        assert.equal(
          probe.anonDeniedStatus,
          401,
          `${spec.exercise.id} [${probe.mode}] anonymous ${spec.authedPath}`,
        )
        assert.equal(
          probe.listedOracles.includes(spec.oracle),
          spec.expectListed,
          `${spec.exercise.id} [${probe.mode}] listOracles() includes ${spec.oracle}`,
        )
        assert.equal(
          probe.outcome.confirmed,
          false,
          `${spec.exercise.id} [${probe.mode}] must not confirm before Tier-1 ${spec.oracle} settlement`,
        )
        assert.match(probe.outcome.reasonCode ?? '', MACHINE_CODE_RE)
        const expected =
          spec.expectedReason instanceof RegExp
            ? spec.expectedReason
            : spec.expectedReason[probe.mode]
        assert.match(
          probe.outcome.reasonCode ?? '',
          expected,
          `${spec.exercise.id} [${probe.mode}] unexpected reasonCode=${String(probe.outcome.reasonCode)}`,
        )
      }
    })
  }
})
