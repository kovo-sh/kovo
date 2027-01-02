/**
 * "Did this branch land on main?" has ONE answer: `landedOnMain` (scripts/lib/landed-on-main.mts), which proves own
 * commits, binds the landing to the caller's tip, and vetoes a landing that a live revert (or revert series) on any
 * trusted main ref undid. Bare `git merge-base --is-ancestor <tip> main` is none of those: a fresh cut from main reads
 * landed once main moves, and a reverted landing reads landed forever. Six such ad-hoc landing checks were QA bugs in
 * three cycles (the latest: the merge train's until_landed hold release, merge-train-hold-sweep `gitTipOnMain`).
 *
 * This rule flags every `merge-base --is-ancestor` use in `scripts/**` outside the primitive. Detection is structural:
 * a string / template literal carrying `--is-ancestor` in a `.ts` / `.mts` / `.mjs` / `.js` / `.cjs` module (AST, so
 * comments never count), or a non-comment line of a `.sh` script. Each site is keyed by its file and enclosing scope
 * (the nearest named function / method / variable / property; a shell function; else `<top-level>`) and passes only
 * through `ALLOWED`, where every entry names what the ancestry check decides in one line:
 *   - `not-landing`: ancestry as git mechanics, never a landing judgment (fast-forward / sync safety, build-stamp
 *     staleness, blame bisection, review ordering, or "merging / deleting a sha main already contains is a no-op",
 *     which no later revert changes);
 *   - `landing-debt`: a known ad-hoc landing judgment awaiting its move onto `landedOnMain` (shrink-only: delete the
 *     entry in the change that migrates it; never add one).
 * An entry whose scope no longer holds a site is stale and fails too (judged only on a tree holding the primitive, so
 * fixture trees stay self-contained). Residual: a second site added inside an allowed scope rides on its entry.
 */
import ts from 'typescript-v6'
import type { RepoInvariant, RepoInvariantContext } from '../check-repo-invariants.mts'

const ROOT = 'scripts'
const PRIMITIVE = 'scripts/lib/landed-on-main.mts'
/** Rule modules quote the command text in their fixtures and descriptions; they run no git. */
const RULES_DIR = 'scripts/static-invariants/'
const MARK = '--is-ancestor'
const MODULE_EXTS: readonly string[] = ['.ts', '.mts', '.mjs', '.js', '.cjs']
const SHELL_EXTS: readonly string[] = ['.sh', '.bash']
const TOP = '<top-level>'
/** A shell function header (`name() {` / `function name {`) and a column-0 closing brace (structural, not semantic). */
const SHELL_FN_RE =
  /^\s*(?:function\s+([A-Za-z_][\w-]*)\s*(?:\(\))?|([A-Za-z_][\w-]*)\s*\(\))\s*\{\s*$/
const SHELL_FN_END_RE = /^\}/

type AllowKind = 'not-landing' | 'landing-debt'
interface AllowedScope {
  readonly kind: AllowKind
  readonly reason: string
}

const not = (reason: string): AllowedScope => ({ kind: 'not-landing', reason })
const debt = (reason: string): AllowedScope => ({ kind: 'landing-debt', reason })

/** `<file>#<scope>` -> why its ancestry use is allowed. */
const ALLOWED: ReadonlyMap<string, AllowedScope> = new Map([
  [
    'scripts/bench-ledger.ts#verifyGitShaProvenance',
    not('provenance: a ledger row gitSha must be a real commit in HEAD history'),
  ],
  [
    'scripts/bitter-lesson-factory.mts#waveStatus',
    debt('reports a wave completed once its sha is on the scan checkout HEAD'),
  ],
  [
    'scripts/c103-recall-fuzzer-daemon.mts#streamState',
    debt('reports a council stream branch merged once it is in the main ref'),
  ],
  [
    'scripts/ci-auto-heal.mjs#isAncestor',
    not('supersession: a newer green CI run on a descendant commit retires a red one'),
  ],
  [
    'scripts/fleet-gc.mts#worktreeFacts',
    not('GC safety: a worktree HEAD origin/main contains loses no commit when removed'),
  ],
  [
    'scripts/kovo-pool-sync.mjs#buildDetachedFastForwardScript',
    not('fast-forward guard: a detached remote HEAD must be an ancestor of the target'),
  ],
  [
    'scripts/lib/ci-heal-land.mts#mergeBaseIntoHealBranch',
    not('sync: the heal branch already holding base skips the base->branch merge'),
  ],
  [
    'scripts/lib/ci-heal-local-verify.mts#checkoutAtRunHead',
    not('the local checkout must contain the CI run head before re-running its tests'),
  ],
  [
    'scripts/lib/dispatch-branch-changes.mts#isAncestor',
    not("diff range: picks the pre-merge mainline head that bounds a branch's own commits"),
  ],
  [
    'scripts/lib/dispatch-lease-rules.mts#autofixRegeneratedOutOfLease',
    not('fail closed: a tip main already contains is granted no autofix lease exemption'),
  ],
  [
    'scripts/lib/fingerprint-ledger.mjs#isReachable',
    not('incremental audit: the last audited sha must be in HEAD history for a delta run'),
  ],
  [
    'scripts/lib/kernel-check-offload.mts#remoteCommand',
    not('bundle shipping: a base HEAD lacks is shipped as an extra ref to the remote'),
  ],
  [
    'scripts/lib/kernel-reviewer-sessions.mts#isAncestor',
    not('review-session chains: a prior pass head must be an ancestor of HEAD'),
  ],
  [
    'scripts/lib/kovo-dispatch-dag-early-replay.mts#tipContains',
    not('merge-base choice: whether a job tip holds its start base or the main it already merged'),
  ],
  [
    'scripts/lib/kovo-dispatch-greening.mjs#mainSyncCmd',
    not('sync guard: a round fails when its checkout is behind the base ref'),
  ],
  [
    'scripts/lib/kovo-dispatch-helpers.mjs#isAncestor',
    not('integration-target merge: a contained source is a no-op, else fast-forward CAS'),
  ],
  [
    'scripts/lib/kovo-dispatch-kernel-overlap.mts#isAncestor',
    not('review vouching: the reviewed head equals or descends from the passing review head'),
  ],
  [
    'scripts/lib/kovo-dispatch-kernel-review-session.mts#runAuthorRevision',
    not('history rewrite guard: an author revision must descend from the prior head'),
  ],
  [
    'scripts/lib/kovo-dispatch-kernel-review-guards.mts#reviewerHeadMoveProblem',
    not('history rewrite guard: a head moved during review must descend from its start'),
  ],
  [
    'scripts/lib/kovo-dispatch-resume-placement.mts#landedRepairSkip',
    debt('settles a merge-failed row as already-landed once its tip is on main'),
  ],
  [
    'scripts/lib/kovo-dispatch-target-branch.mts#isAncestor',
    not('upstream sync: drops upstreams the target already contains, fast-forwards the rest'),
  ],
  [
    'scripts/lib/kovo-dispatch-target-ref.mts#isAncestor',
    not('fast-forward guard for advancing a ref; picks the newest gate-range merge base'),
  ],
  [
    'scripts/lib/merge-batch-blame.mts#reaches',
    not("blame bisection: which batch member's sha reaches the blamed commit"),
  ],
  [
    'scripts/lib/merge-batch-blame.mts#inBase',
    not('blame bisection: a blamed commit base already holds belongs to no member'),
  ],
  [
    'scripts/lib/merge-batch-build-cache.mts#buildReusable',
    not('build-stamp staleness: build/ is reusable only from base or an ancestor stamp'),
  ],
  [
    'scripts/lib/merge-batch-landing.mts#contains',
    not('event log: which first-parent commit of old..new brought each ticket in'),
  ],
  [
    'scripts/lib/merge-batch-member-reviews.mts#isIn',
    not('a group member another member already contains: it has no step of its own on the tip'),
  ],
  [
    'scripts/lib/merge-batch-regate.mts#pick',
    not('incremental regate only when base moved linearly from -> to'),
  ],
  [
    'scripts/lib/merge-batch-static-findings-blame.mts#ancestor',
    not('blame bisection for static findings: base vs member ownership of a commit'),
  ],
  [
    'scripts/lib/merge-queue-silent-failures.mts#onMain',
    not(
      'enqueue skip: a sha base already contains makes the merge a no-op whatever later reverts did',
    ),
  ],
  [
    'scripts/lib/merge-train-force-land.mts#checkForceLand',
    not(
      'force-land skip: a sha base already contains makes the merge a no-op whatever later reverts did',
    ),
  ],
  [
    'scripts/lib/merge-train-force-land.mts#isAncestor',
    not('push outcome: origin tip vs pushed sha (rejected vs failed, catch-up push)'),
  ],
  [
    'scripts/lib/merge-train-orphan-lock.mts#ancestry',
    not(
      'orphan requeue / supersede ordering: a sha base already contains makes the merge a no-op whatever later reverts did',
    ),
  ],
  [
    'scripts/lib/merge-train-queued-recheck.mts#planTicket',
    not(
      'queued recheck: a sha base already contains makes the merge a no-op whatever later reverts did',
    ),
  ],
  [
    'scripts/lib/merge-train-red-revert-landing.mts#observeBase',
    not(
      "push outcome: did the no-verdict gate's own revert commit / just-claimed fix-forward head reach the base ref",
    ),
  ],
  [
    'scripts/lib/merge-train-red-revert.mts#isAncestor',
    not('range validity: the landing commit sits inside its landing record before red'),
  ],
  [
    'scripts/lib/merge-train-sibling-rebase.mts#rebaseOne',
    not('rebase need: a sibling already containing main needs no rebase'),
  ],
  [
    'scripts/lib/merge-train-stall.mts#onBase',
    not(
      'stalled ticket settle: a sha base already contains makes the merge a no-op whatever later reverts did',
    ),
  ],
  [
    'scripts/lib/no-commits-outcome.mts#verifyCitedAncestor',
    debt('accepts an ALREADY_ON_MAIN stop line once the cited commit is in the integration ref'),
  ],
  [
    'scripts/lib/pool-remote-job.mts#isAncestor',
    not(
      'job base choice: recovered commits are continued from only when they build on the planned base',
    ),
  ],
  [
    'scripts/lib/post-merge-full-sweep-ledger.mts#containsCommit',
    not('sweep scope: which of local / origin base contains the other'),
  ],
  [
    'scripts/lib/post-merge-review-backlog-p0.mts#filedFinding',
    not('range check: the base a filed finding names must lie before its head'),
  ],
  [
    'scripts/lib/post-merge-review-own-reverts.mts#grewFromBase',
    not('reviewed range: its head must descend from its base before a revert in it is ignored'),
  ],
  [
    'scripts/lib/post-job-remote-session.mts#attachWorktree',
    not('re-attach safety: a detached HEAD is left only when the job branch already holds it'),
  ],
  [
    'scripts/lib/post-job-remote-session.mts#fastForwardPulled',
    not('pull-back of a sha the job branch already holds is a no-op'),
  ],
  [
    'scripts/lib/pre-enqueue-merged-commit.mts#mergedCommit',
    not('merge preview: a tip already containing main is its own merged commit'),
  ],
  [
    'scripts/lib/pre-exit-mechanical-fixer.mts#amendBlocker',
    not('amend safety: never amend a HEAD base already reaches'),
  ],
  [
    'scripts/lib/recall-canary-sync.mts#syncCanaryRemote',
    not('bundle shipping: incremental only when the remote head is an ancestor'),
  ],
  [
    'scripts/lib/remote-bundle-fetch.mts#remoteSharedBuildLinkLines',
    not('build-stamp staleness: link a shared build/ only from an ancestor stamp'),
  ],
  [
    'scripts/lib/session-tests-broker.mts#fetchSnapshot',
    not("request check: the base a session names must be in its own snapshot's history"),
  ],
  [
    'scripts/lib/stale-revert-guard.mts#isAncestor',
    not('range check: is a commit inside a reverted range'),
  ],
  [
    'scripts/lib/sync-priorities-wt-cache.mts#probeWorktreeFacts',
    not('GC safety: a worktree HEAD origin/main contains loses no commit when removed'),
  ],
  [
    'scripts/lib/merge-batch-build-tip.mts#isAncestor',
    not(
      'train tip build: a branch the tip already contains (or that contains the tip) needs no merge commit, whatever later reverts did',
    ),
  ],
  [
    'scripts/merge-batch.mjs#isAncestor',
    not(
      'train push checks and NOOP skip: a sha base already contains makes the merge a no-op whatever later reverts did',
    ),
  ],
  [
    'scripts/merge-batch.mjs#ancestry',
    not(
      'claim settle on release: a sha base already contains makes the merge a no-op whatever later reverts did',
    ),
  ],
  [
    'scripts/merge-stream.sh#<top-level>',
    not(
      'stale CI red on an older base commit; TRAIN_SKIP_NOOP: a sha base already contains makes the merge a no-op whatever later reverts did',
    ),
  ],
  [
    'scripts/merge-stream.sh#red_lock_auto_clear',
    not('red lock: CI on a descendant of the locked sha can clear it'),
  ],
  [
    'scripts/merge-stream.sh#build_stamp_matches',
    not('build-stamp staleness: reuse a build only from an ancestor stamp'),
  ],
  [
    'scripts/merge-stream.sh#build_train_tip',
    not('train tip build: a ref the tip already holds needs no merge'),
  ],
  [
    'scripts/merge-stream.sh#train_process',
    not(
      'single-branch NOOP: a sha base already contains makes the merge a no-op whatever later reverts did',
    ),
  ],
  [
    'scripts/opus-diff-review.mjs#isAncestor',
    not('review lineage: re-review only the delta since a prior BLOCK head'),
  ],
  [
    'scripts/lib/pool-remote-script.mts#buildRemoteJobScript',
    not('bundle shipping: a thin out.bundle when the output descends from base'),
  ],
  [
    'scripts/lib/pool-remote-ship.mts#prepareAndShipBundle',
    not('bundle shipping: which prerequisites / extra refs the node already has'),
  ],
  [
    'scripts/lib/pool-remote-ship.mts#remoteHeadPrerequisite',
    not('bundle shipping: the remote HEAD as an incremental prerequisite'),
  ],
  [
    'scripts/release-resolve-candidate.sh#<top-level>',
    not('release scope: only a commit in origin/main or origin/release/v* history may be released'),
  ],
  [
    'scripts/sync-remote-main.mjs#planSync',
    not('sync planning: incremental fast-forward vs REMOTE_AHEAD (never rewinds)'),
  ],
  [
    'scripts/sync-remote-main.mjs#buildApplyScript',
    not('fast-forward guard: a detached remote HEAD must be an ancestor of the target'),
  ],
  [
    'scripts/sync-warm-farm.sh#<top-level>',
    not('fast-forward guards: incremental bundle vs REMOTE_AHEAD, remote FF-only'),
  ],
  [
    'scripts/worker-self-check.sh#<top-level>',
    not('diff base: a main merged mid-session is newer than, or diverged from, the landing base'),
  ],
])

interface AncestrySite {
  readonly file: string
  readonly line: number
  readonly scope: string
}

const isLiteralText = (
  n: ts.Node,
): n is ts.StringLiteral | ts.NoSubstitutionTemplateLiteral | ts.TemplateLiteralLikeNode =>
  ts.isStringLiteral(n) ||
  ts.isNoSubstitutionTemplateLiteral(n) ||
  ts.isTemplateHead(n) ||
  ts.isTemplateMiddle(n) ||
  ts.isTemplateTail(n)

const isFunctionInit = (e: ts.Expression | undefined): boolean =>
  e !== undefined && (ts.isArrowFunction(e) || ts.isFunctionExpression(e))

/** `p`'s name when it is a function-like declaration (a function, method, or function-valued binding), else null. */
function functionName(p: ts.Node): ts.PropertyName | ts.BindingName | null {
  if (ts.isFunctionDeclaration(p)) return p.name ?? null
  if (ts.isMethodDeclaration(p)) return p.name
  if ((ts.isVariableDeclaration(p) || ts.isPropertyAssignment(p)) && isFunctionInit(p.initializer))
    return p.name
  return null
}

/** The nearest named function-like declaration enclosing `n`. */
function scopeOf(n: ts.Node): string {
  for (let p: ts.Node | undefined = n.parent; p; p = p.parent) {
    const name = functionName(p)
    if (name !== null && (ts.isIdentifier(name) || ts.isStringLiteral(name))) return name.text
  }
  return TOP
}

function moduleSites(ctx: RepoInvariantContext, file: string): AncestrySite[] {
  const sf = ctx.sourceFile(file)
  const out: AncestrySite[] = []
  const visit = (n: ts.Node): void => {
    if (isLiteralText(n) && n.text.includes(MARK)) {
      const line = sf.getLineAndCharacterOfPosition(n.getStart(sf)).line + 1
      out.push({ file, line, scope: scopeOf(n) })
    }
    ts.forEachChild(n, visit)
  }
  visit(sf)
  return out
}

function shellSites(file: string, text: string): AncestrySite[] {
  const out: AncestrySite[] = []
  let scope = TOP
  text.split('\n').forEach((raw, i) => {
    const fn = SHELL_FN_RE.exec(raw)
    if (fn) scope = (fn[1] ?? fn[2])!
    else if (SHELL_FN_END_RE.test(raw)) scope = TOP
    if (!raw.trimStart().startsWith('#') && raw.includes(MARK))
      out.push({ file, line: i + 1, scope })
  })
  return out
}

/** Every `merge-base --is-ancestor` site under `scripts/**` outside the primitive and the rule modules. */
function ancestrySites(ctx: RepoInvariantContext): AncestrySite[] {
  if (!ctx.exists(ROOT)) return []
  return ctx.files(ROOT).flatMap(file => {
    if (file === PRIMITIVE || file.startsWith(RULES_DIR)) return []
    const isModule = MODULE_EXTS.some(e => file.endsWith(e))
    const isShell = SHELL_EXTS.some(e => file.endsWith(e))
    if (!isModule && !isShell) return []
    const text = ctx.read(file)
    if (!text.includes(MARK)) return []
    return isModule ? moduleSites(ctx, file) : shellSites(file, text)
  })
}

const key = (s: { readonly file: string; readonly scope: string }) => `${s.file}#${s.scope}`

/** Violations of `sites` against `allowed` (stale entries only when `judgeStale`). */
function adhocLandedAncestry(
  sites: readonly AncestrySite[],
  allowed: ReadonlyMap<string, AllowedScope>,
  judgeStale: boolean,
): string[] {
  const out = sites
    .filter(s => !allowed.has(key(s)))
    .map(
      s =>
        `${s.file}:${s.line}: \`merge-base --is-ancestor\` in \`${s.scope}\`: judge a landing with \`landedOnMain\` ` +
        '(scripts/lib/landed-on-main.mts: own commits, tip-bound, revert-aware), or, when this ancestry is not a ' +
        'landing judgment, allow-list its scope in scripts/static-invariants/no-adhoc-landed-ancestry.mts with a ' +
        'one-line reason',
    )
  if (!judgeStale) return out
  const live = new Set(sites.map(key))
  for (const [k, a] of allowed)
    if (!live.has(k))
      out.push(
        `${k}: stale ${a.kind} allow-list entry (no \`--is-ancestor\` site left in that scope): delete it`,
      )
  return out
}

const CLEAN = [
  "import { landedOnMain, spawnGitRun } from './landed-on-main.mts'",
  '/** Release a hold once its target landed (the one revert-aware predicate). */',
  'export function targetLanded(repo, branch, tip) {',
  '  const v = landedOnMain(',
  "    { branch, tipRefs: [`refs/heads/${branch}`], mainRefs: ['refs/heads/main'], landingRecords: [],",
  "      witnessedTip: null, freshness: { kind: 'exact-tip', tip } },",
  '    spawnGitRun(repo),',
  '  )',
  "  return v.kind === 'landed'",
  '}',
  '// git merge-base --is-ancestor <tip> main alone is never a landing (a comment is not a site)',
  '',
].join('\n')

const VIOLATING = [
  "import { spawnSync } from 'node:child_process'",
  '/** Release a hold once its target tip is contained in main. */',
  'export function targetLanded(repo, tip) {',
  "  const r = spawnSync('git', ['merge-base', '--is-ancestor', tip, 'main'], { cwd: repo })",
  '  return r.status === 0',
  '}',
  '',
].join('\n')

const VIOLATING_SH = [
  '#!/usr/bin/env bash',
  'landed() {',
  '  git merge-base --is-ancestor "$1" main',
  '}',
  '',
].join('\n')

export const invariant: RepoInvariant = {
  id: 'no-adhoc-landed-ancestry',
  description:
    'scripts/** judges "did it land on main" only through landedOnMain (scripts/lib/landed-on-main.mts); every other ' +
    '`merge-base --is-ancestor` scope is allow-listed with a one-line reason (not-landing, or shrink-only landing-debt)',
  check: ctx => adhocLandedAncestry(ancestrySites(ctx), ALLOWED, ctx.exists(PRIMITIVE)),
  fixtures: {
    clean: { 'scripts/lib/hold-release.mts': CLEAN },
    violating: {
      'scripts/lib/hold-release.mts': VIOLATING,
      'scripts/hold-release.sh': VIOLATING_SH,
    },
  },
}
