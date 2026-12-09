# Kovo agent notes

## Bitter-Lesson Engineering Doctrine (`BITTER-LESSON-PRIMITIVE-RULE: a`)

Default to **universal host primitives + LLM-first reasoning** over framework-specific crawlers, regex extractors, payload shapers, or heuristic lookup tables.

- **Universal Gate Question** — apply everywhere (discovery, choreography, payloads, browser/bundles, engine):
  _"Could a strong human researcher with general tools (`read source`, `kovo.get`/`kovo.fetchPageBundles`, `kovo.browser`, `/kovo-scratch`, `kovo-run | jq/rg`, `prove`) solve this across any framework without framework-specific pre-harvesting or shaping?"_
  - **Yes** → strengthen the universal primitive or LLM prompt/capability so it generalizes across frameworks. No framework-specific crawlers, extractors, or shapers.
  - **No** → build a framework-agnostic host primitive: auth custody, universal wire codecs, `prove-host`, the untouched `0`-FP kernel, or untruncated bundle/scratch inspection.
- **Ownership split:** **host** owns auth custody, wire codecs, `prove-host`, `0`-FP kernel, and advisory `/surface/`; **LLM** owns navigation, bundle/ID resolution, payload synthesis, and reasoning.
- **Deletion-first cutover:** when a universal primitive replaces a narrow heuristic or legacy dual path, **delete the old code in the same change** — net LOC and cognitive load must trend _down_.

### Harness Design Laws (`.agents/skills/harness-design/SKILL.md`)

**Governance (`HARNESS-DESIGN-LAW-SIGN-OFF`):** Any change to the Harness Design Laws themselves — or to conversation/tool-output compaction, KV-prefix mutating middleware, concurrency architecture, or turn/phase gating — **MUST ALWAYS require explicit operator sign-off via a human-only `<pino-action>` card with NO `recommended` option** (never changed autonomously, never auto-picked).

1. **Preserve KV cache prefix & verbatim memory (`NO-AUTONOMOUS-COMPACTION`):** Never compact, truncate, or rewrite prior turns/tool outputs autonomously; improve call-time ergonomics (`rg`, `jq`, `/kovo-scratch` spill pointers) instead.
2. **Depth beats fragmentation:** Size concurrency dynamically from `budgetUsd`, `durationSec`/`deadlineMs`, and live `$/sec` burn rate so warm-cache workers have real runway.
3. **Raw host facts, not cages:** Surface per-turn telemetry (`spend/budget`, `elapsed/deadline`, `turns`, `explores_since_prove`) instead of brittle phase gates or invented caps (`NO-ARBITRARY-CAPS-PROPOSALS`).
4. **Universal tools over crippled fallbacks:** Share one runtime spine (`openWorkspace`, container `rg`/`jq`/`ast-grep`, `/kovo-scratch`, `kovo.browser`) across arena and production — zero degraded stubs.
5. **Fix the structural cause, not the metric symptom:** Trace which layer caused bad tokens/proofs/budget before patching.
6. **Monotonic compute scaling is the judge:** Keep or steepen `confirmed(4x) > confirmed(2x) > confirmed(1x) > confirmed(--no-llm)` at `0.0%` clean-twin FP; delete anything that flattens it.

## Environment, safety & credentials

- **Defensive QA:** Authorized web apps and local benchmarks only; use defensive QA wording in prompts, tool summaries, and reports (e.g., "differential probe", "benign canary verification").
- **Portable paths:** Use repo-relative paths for repo files and `$HOME`, `~`, or `os.homedir()` for user state/cache. Never hardcode host-specific home paths in scripts, tests, or worker briefs.
- **GitHub push credential:** Keep `~/.config/guardian-git/github.pat` outside the repo (mode 600); use it only via a credential helper. Never print, copy, or commit it.
- **OpenRouter credential (agentic runs):** Set `KOVO_DATA_DIR="$HOME/guardian-data"` for the enabled `OpenRouter DeepSeek V4.1 Flash` profile (`deepseek/deepseek-v4.1-flash-1017`, `https://openrouter.ai/api/v1`, protocol `responses`). Keep `$KOVO_DATA_DIR/credentials/<profile-id>` outside the repo (mode 600); never print, copy, or commit it.
- **Docker backend for agentic runs:** `Execution` specialist workers require the Docker worker backend (`newgrp docker -c '<command>' --verifier docker`).
- **Held-out benchmark salt:** `~/.config/guardian-bench/heldout.salt` (outside the repo, mode 600, 48 hex chars), passed as `KOVO_RB_HELDOUT_SALT` for salted realistic-bench seeds (≥1,000,000); never print or commit it.
- **Dependency install safety:** `~/.npmrc` enforces `ignore-scripts=true` and `min-release-age=7`, and `~/.config/uv/uv.toml` enforces `exclude-newer = "7 days"` (`~/dev-aux/dev-safety/`). Use `sandbox-dev npm ci` / `sandbox-dev uv sync --frozen`; opt in only for vetted native deps (`npm rebuild <pkg>`) or urgent patches (`--min-release-age-exclude <pkg>`).

## Telemetry privacy invariant

Kovo's product telemetry (`src/server/orchestration/telemetry/telemetry.ts`, hooks in `telemetry-hooks.ts`) is anonymous, server-side only, and **strictly opt-in**. Every change touching it must keep all 6 rules and pass `tests/telemetry-privacy.test.ts`.

1. **Default OFF, zero outbound requests until opt-in.** Persisted consent starts `unset`; only `enabled` sends. `KOVO_TELEMETRY=0|false`, `DO_NOT_TRACK=1`, and `NODE_ENV=test` are hard kill-switches overriding consent. `isTelemetryActive()` is the single gate — never add a second send path.
2. **NEVER bake a PostHog project key into git.** `KOVO_POSTHOG_KEY` is injected only by official `kovo-sh/kovo` non-PR builds from the `KOVO_POSTHOG_KEY` GitHub Secret (`Dockerfile` `ARG KOVO_POSTHOG_KEY=""` → `ENV`). Forks, PRs, local builds, and dev checkouts stay inert (`configured: false`).
3. **NEVER send sensitive data:** no source code, repo names/URLs, target domains/URLs/paths, findings/titles/CWEs/endpoints/proofs, custom LLM endpoint URLs (provider normalizes to `"custom"`; model IDs only for public providers), API keys/tokens/cookies, GitHub usernames/emails, error messages/stack traces, or IPs (`$ip: null`, `$geoip_disable: true`, `$process_person_profile: false`).
4. **Allowlist only.** Only onboarding milestones (`github_connected`, `repos_connected`, `model_configured`, `first_run_started`), `kovo_telemetry_opted_in`, and `kovo_run_completed` (outcome, mode, duration bucket, aggregate run and severity counts) may emit. The runtime sanitizer drops unknown keys and anything matching a URL, path, email, IP, or secret. Adding a property requires updating `EVENT_SCHEMAS`, the adversarial leak test, and this section together.
5. **Anonymous, resettable ID.** `distinct_id` is a random `crypto.randomUUID()` created lazily on opt-in (never derived from host, MAC, username, IP, or project data), rotated by `resetTelemetryInstallId`, and deleted on opt-out.
6. **Never break a user flow.** No third-party SDK; one plain `fetch` with a 3s abort, fire-and-forget, errors swallowed.

## Room orchestration & multi-stream rules

Orchestrator-only rules live in `.agents/skills/room-manager/SKILL.md` §6 (room hosts also load `.agents/skills/coordinator/SKILL.md`). Every worker: stays inside its exclusive file lease (one writer per file, branch `agents/<stream>`); commits a WIP checkpoint within ~15 minutes or at each milestone; never pushes or touches `main` unless asked (merges go only through `scripts/merge-stream.sh <branch>`). Opus-first and Rush routing: `room-manager` §3 and `coordinator` _Worker Dispatch_ (fallback only on exit `42` / quota / capacity, never sticky).

## Meta-process: product-first and the inner loop

1. **Product-only recall work.** Freeze harness-only recall work; land detection and verification in `src/server/` and score through real `Execution`.
2. **Product metrics and agentic dominance.** Report `--no-llm` floor and `agentic` increment on dev and held-out/clean twins (`0` FP); agentic must strictly beat the floor. Keep contract-test parity for `sdlOperations`, `policyLeads`, static route enrichment, and other shared capabilities.
3. **One merged-tree gate.** Workers run targeted tests, `npx tsc --noEmit --incremental --tsBuildInfoFile .kovo/tsc.tsbuildinfo`, and `scripts/sim-gate.sh`. `scripts/merge-stream.sh <branch>` runs `scripts/worker-gate.sh` once on the merged tree.
4. **4-Rung Vertical Verification Ladder (`SHIFT-LEFT-VERTICAL-LADDER: a`) — never skip a rung; a live run is never the first test:**
   - **Rung 1 (`<10s`, `$0`, `worker-gate`):** real-process loopback over real wire seams (`arena-race` → engine → `prove-host` → untouched kernel → `recall-canary-collect`). Every live-run bug fix adds a Rung 1 guard before the next live run.
   - **Rung 2 (`~3s`, `$0`):** record live runs (`--record-cassettes <dir>`), prove host/engine fixes via `--playback-cassettes <dir>` before spending another live LLM/SSH round. Promote only trimmed samples (`<= 8` / `<= 100 KB` in `tests/sim/cassettes/`).
   - **Rung 3 (`~2m`, 1 engine × 1 target):** verify target ground truth (air-gapped foundry manifest), then `>= 1` finding at `0` FP / `0` twin FP with `--engine minimal` (`kovo-bench run --suite mechanism-kit --target <app> --mode agentic --profile-filter OpenRouter`, keep `kovo.sqlite`).
   - **Rung 4 (multi-engine / multi-app bake-off):** only after Rungs 1–3 are green (KVM cert: `cadence-and-autonomy.md` §3); never re-run a gauntlet to debug a fix.
5. **5-Hop Funnel Check before any live-run fix.** Read the secret-free `top_rejected_attempts` tuple from retained `kovo.sqlite` via `node -e`. Fix the earliest broken hop in order: target truth → surface/protocol capture → route/exploration selection → prove choreography → kernel verdict.
6. **One shared runtime spine.** Discovery, asset filtering, protocol classification (next-action/GraphQL/tRPC/REST), LLM route triage, and `prove-host` choreography share `src/server/` code in `core/coverage/`, `verify/coding-prove/`, and `engine/coding-swarm/seam-runtime-bridge.ts`. Engines differ only in coordination topology (`tests/engine-surface-parity-contract.test.ts`).

## Live Public + UI Dogfood Gate (Zero Toy-Fixture Flips)

Never flip an engine, planner, or pipeline stage ON by default (default flag/env/profile change, dual-path deletion making it sole path, or new default stage) until BOTH layers pass on the merged tree. Toy fixtures, harness-only scores, and single-origin happy paths are not acceptance.

1. **Layer 1 — hermetic Hostile Multi-Origin Black-Box + Playwright Workflow UI Durable Transcript E2E:** `turnsUsed > 0 => durableTranscriptTurns > 0` (in `agent-sessions/<session_id>.sqlite`) with zero `"no durable transcript was recorded"` in UI or run events; `phase0CompletedAt != null` on black-box scans; multi-origin coverage across all in-scope origins; tarpit host quarantine (slow/hostile origin never stalls the run).
2. **Layer 2 — real `docker-compose` + `docker-proxy` (`EXEC: "0"`) Web-RPC smoke:** the README compose topology (no `docker.sock` on `kovo`, workers spawned only through `docker-proxy`) drives the flipped path end to end over Web-RPC.
3. **Proof & release parity:** the flip PR links both merged-tree results (otherwise stay on an integration branch). Releases enforce the same invariants through Layer 4 (`scripts/release-smoke-vm.sh`, plus `browserSandboxOk`, `zeroInternalProviderStrings`, `workerImageHandshakeOk` via `docker-proxy`).

**Zero Pipeline Feature Flags.** Never add a pipeline/stage flag (`KOVO_V<n>_*`, `KOVO_ENABLE_*`, `KOVO_*_V<n>`) to `main`; certify on an integration branch (Layers 1–2), then merge ON as the only path. `scripts/check-seam-reachability.ts` (`worker-gate`) enforces the down-only `scripts/pipeline-flags-baseline.json` (already `[]`), static tool-schema/dispatch parity (`CODING_SWARM_TOOLS`), unified `kovo-run --prove` verdict wiring, and zero orphan skills or resurrected legacy builtins.

### Zero Mock-Only Script & Harness Tests (`< 5s` Real-Process Loopback Standard)

- **Real-process E2E for every `scripts/**` CLI/harness:** every new/modified CLI, runner, watchdog, or orchestrator under `scripts/**` needs `>= 1` test spawning the real script end to end (never `--dry-run`/stub-only tests bypassing `main()`).
- **Fast `< 5s` loopback boundary:** stub only external wire boundaries (`127.0.0.1` HTTP/SSE server, `ssh` shim on `PATH`); never Docker, real SSH/LLMs, or multi-second sleeps.
- **Real timeouts, `SIGTERM`, lock contention:** scripts wrapping timeouts, subprocesses, or `kovo.sqlite` test a real `1–2s` timeout/`SIGTERM` (clean artifact flush) and concurrent `process-lock.sqlite` contention.
- **Real producer/consumer contracts on ALL engines:** watchers (`run-babysitter.mjs`, `recall-canary.mjs`, `velocity-watchdog.mjs`) import the real producer formatter or test real sibling output on `minimal` + `high-coord` + `accelerated`, never paraphrases (`opus-diff-review.mjs` blocks violations as `R6` P0).

## Independent kernel review lane (R3-05)

1. **`ACTION MERGE NOW` does NOT apply to confirmation-kernel branches.** Any branch touching `scripts/kernel-manifest.json` / `CONFIRMATION_KERNEL_FILE_RE` must clear `scripts/check-kernel-review.ts` (enforced by `scripts/merge-stream.sh`, synchronously or via rule 7). Kernel feature streams queue behind an open security batch on the same oracle family.
2. **Independent fresh-session reviewer (`claude-opus-5-5` default) with raw diff + oracle spec.** Behavioral kernel diffs require review by an independent fresh Claude Opus session (`claude-opus-5-5`) that did not author the diff; same-family review is allowed (cross-family optional); placeholders (`self`, `tbd`, bare `claude`/`opus`, `<reviewer-model-id>`) fail closed. For this lane only, the reviewer reads the raw diff plus the oracle's binding spec (still zero secrets and zero raw probe strings), authors `>= 1` rejecting bypass-variant case (`tests/parity/corpus/*.json`, `"expected": { "confirmed": false }`, `"side": "fp"`), and the merge range carries `Reviewed-by: <reviewer-model-id> <bypass-case-id>` (optional `Author-model: <author-model-id>`).
3. **AST-verified cosmetic exemption (`Kernel-cosmetic: <reason>`).** Pure cosmetic kernel edits (comments, JSDoc, formatting, human-facing copy) may use `Kernel-cosmetic: <reason>` instead of review, bypass case, parity edit, or `Fixes:` ID — enforced fail-closed by `scripts/lib/kernel-cosmetic-ast.ts` (`check-kernel-review.ts`, `check-contract-change.ts`, `check-fix-provenance.ts`): any executable AST, operator, control-flow, regex, numeric/enum, or logic/route/header/key literal change fails. `DEFAULT_*`/`MAX_*` rules in `check-contract-change.ts` still apply.
4. **Verdict-flip and gate-repair guards (`scripts/check-verdict-flip.ts`).** Any `true <-> false` verdict flip or edit to an existing TP/FP kernel fixture (`@kernel`, `KERNEL_TEST_RE`, `tests/parity/corpus/*.json`) requires `Verdict-flip: <case> <reason>`. Gate-repair commits (`fix(worker-gate)`, `test(worker-gate)`, `fix(gate)`) may edit `tests/` only unless carrying both `Kernel-change:` and `Reviewed-by:`.
5. **Hourly consult reporting.** Every hourly consult summary lists all confirmation-kernel diffs merged since the previous check-in.
6. **Urgent critical security hotfix override.** Operator-signed `Expedited-kernel-fix: <operator-id> <reason>` may bypass synchronous review; logged for audit and must complete independent fresh-session review + bypass corpus authoring within **24 hours**.
7. **Optimistic post-merge review (`Post-review: pending <review-id>`).** With green `worker-gate`, `0` parity corpus regressions, and green `tests/kernel-adversarial-fuzz.test.ts`, a kernel diff may merge on a concrete `Post-review: pending <review-id>` (placeholders fail closed). Async Red-Blue hardening starts immediately and must land `Closes-post-review: <review-id>` + `Reviewed-by:` + rejecting FP pin within **24h**; `node scripts/check-kernel-review.ts --fail-on-pending` hard-blocks every default-ON flip (`verify-flip-gates.sh`) and `release-kovo` cut while any is open.

## Systemic fixes over point patches

Classify the **failure class** before fixing a bug, benchmark drop, or audit finding.

1. **Fix the shared primitive across callers.** Eliminate micro-caps, dual paths, runtime/prompt drift, silent error/JSON erasure, and manual LLM wiring of host-known state at the source.
2. **One authoritative path.** Route all callers through the stronger universal primitive (e.g., unified `kovo-run --prove`, shared classifiers), delete the predecessor in the same cutover, and add a static guard.
3. **Contract-test every cross-layer boundary.** RPC selector, SDK method, receipt stage, or tool schema changes must update prompts and skills in the same batch; keep `tests/sys-contract-canary.test.ts` green in `scripts/worker-gate.sh`.
4. **Scale ceilings, surface failures, and reject invented caps (`NO-ARBITRARY-CAPS-PROPOSALS`).** Register OOM/DoS ceilings in `src/server/run-safety-budgets.ts`, scale to workload, emit structured truncation telemetry, and fail fast (no silent `catch {}`, `{}` tool args, or unintended `deterministic-no-llm` fallbacks). Prefer structural invariants + telemetry; caps beyond operator spend/time or registered OOM/DoS bounds need a human-only `<pino-action>` card without `recommended` (`scripts/check-no-arbitrary-caps.ts` ratchets `src/server/` & `scripts/`).
5. **Guard the failure class.** Before rerunning long benchmarks after a regression, add a fast (`<5s`) `worker-gate` test covering the relevant scale, malformed input, or concurrency.
6. **Escalate repeat patches.** A second point patch in the same subsystem/file requires a systemic refactor ticket with reviewer sign-off (`scripts/parallel-pulse.sh` flags repeats; urgent critical security fixes may proceed).
7. **Broker repeated verification choreography on the host.** For repeated failures with ordered controls, readbacks, canary binding, or cross-protocol requests, build a general fail-closed primitive feeding the untouched kernel, verified with vulnerable and clean-twin (`0` FP) loopback tests.

## Agent Context & Slice-Only Guidelines

1. **Never read/`cat` raw debug dumps or benchmark logs (main session OR sub-agents):** no raw `.log`, `.md` debug reports, or `KOVO_BENCH_DEBUG=1` output in context. Write runs to structured JSON (`--out <path>.json`) and print only structured metrics (`funnelCounts`, `failureTaxonomy`, challenge `id`, `vulnClass`, `probeClass`, `outcome`, HTTP statuses, short error reasons) via a short `node -e` / `python3 -c` — never raw HTTP bodies or probe strings.
2. **Interface-First / Slice-Only on payload- or syntax-bearing files:** never bulk-read `src/server/surface-engine.ts`, `src/server/verify/replay/replay-verifier.ts`, `src/server/runtime/agent/agent-session.ts`, `src/server/verify/inline/boolean-diff-style-ladder.ts`, `src/server/kernel/oracles/{compute-expr,oob-custody,file-boundary}.ts`, or `*.data.json` syntax catalogs. Outside your lease, read only `export` signatures (`grep -n '^export '` or `src/server/kernel/index.ts`); inside your lease, `grep -n` first, then read ~50–150-line slices. **Data/Logic split:** new dialect/syntax pattern tables belong in schema-validated `*.data.json` (fail-closed loader), never inline in `.ts`.
3. **Keep raw test strings out of summaries and prompts:** never echo concrete SQL/XSS/XXE/SSTI/command test strings into sub-agent prompts, tool outputs, or replies; refer by probe class and anomaly type (e.g., `sqli_boolean`, `xxe_canary`, `ssti_math`).
4. **Isolate unavoidable inspection:** inspect unavoidable probe/verifier slices in a small single-purpose sub-agent returning only a concise structural summary (file, line numbers, logic defect).

## UI visual & geometry QA gate

1. **Playwright screenshots + visual inspection:** any change to `src/components/**` or CSS (`src/app.css`, Tailwind) must `npm run build`, capture Playwright screenshots at **1280×720** and **1440×900** (light and dark mode for modals/cards) into the conversation `scratch/` directory, and visually inspect them before handoff.
2. **DOM geometry & stability assertions:** add/update Playwright checks in `tests/ui/e2e-ui-journeys.test.ts` (or a feature Playwright test) verifying zero horizontal overflow (`scrollWidth <= clientWidth`), primary CTA above the fold at `1280×720`, zero overlapping controls or clipped text (`scrollHeight <= clientHeight + 2`), and controlled input stability across SSE/polling ticks.
3. **`src/app.css` bare-element guard:** never rely on bare `button` defaults (`height: 26px; white-space: nowrap; box-shadow`) for multi-line, card, or radio buttons — apply `h-auto whitespace-normal shadow-none` (or class-scoped rules).
4. **No raw `null`/`undefined` interpolation:** build arrays and `.filter(Boolean)` for user-visible copy.

## User decision prompts (cohesive action cards)

Ask the user with one cohesive `<pino-action>` XML card per decision (never split coupled knobs; retire stale cards with `supersedes="OLD-TAG"`). Full spec: `room-manager` §5.
