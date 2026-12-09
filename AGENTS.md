# Kovo agent notes

- **Defensive QA:** Kovo helps detect, verify, and remediate vulnerabilities in authorized web apps and local benchmarks.
  Use defensive QA language in prompts, tool summaries, and reports (e.g., "differential probe" or "benign canary verification").
- **Portable paths:** Use repo-relative paths for repo files and `$HOME`, `~`, or `os.homedir()` for user state and cache.
  Never hardcode host-specific home paths in scripts, tests, or worker briefs.
- **GitHub push credential:** Keep `~/.config/guardian-git/github.pat` outside the repo (mode 600).
  Use the token only in a credential helper. Never print, copy, or commit it.
- **OpenRouter credential (agentic runs):** Set `KOVO_DATA_DIR="$HOME/guardian-data"` for the enabled `OpenRouter DeepSeek V4.1 Flash`
  profile (`deepseek/deepseek-v4.1-flash-1017`, `https://openrouter.ai/api/v1`, protocol `responses`).
  Keep `$KOVO_DATA_DIR/credentials/<profile-id>` outside the repo (mode 600). Never print, copy, or commit the key.
- **Agentic execution requirement:** `Execution` specialist workers need the Docker worker backend (`newgrp docker -c '<command>' --verifier docker`). `local-jq` is replay-only and cannot run worker sessions — a model profile plus `local-jq` produces an inert run. The M0 harness must fail fast in that combination.
- **Held-out benchmark salt:** `~/.config/guardian-bench/heldout.salt` (host dir outside the repo; owner-only, mode 600, 48 hex chars). Required as `KOVO_RB_HELDOUT_SALT` for salted realistic-bench seeds (≥1,000,000); never print or commit it.
- **Legacy fixture key path** (host dir outside the repo; may be absent): `~/.config/guardian-fixtures/openrouter.key`. Prefer the Kovo model credential above when it exists.
- **Dependency install safety (host):** `~/.npmrc` enforces `ignore-scripts=true` and `min-release-age=7`, and `~/.config/uv/uv.toml` enforces `exclude-newer = "7 days"` (configs & `sandbox-dev` wrapper live in `~/dev-aux/dev-safety/`). Run routine installs via `sandbox-dev npm ci` / `sandbox-dev uv sync --frozen`; opt in only for vetted native deps (`npm rebuild <pkg>`) or urgent patches (`--min-release-age-exclude <pkg>`).

## Telemetry privacy invariant

Kovo's product telemetry (`src/server/orchestration/telemetry/telemetry.ts`, hooks in `telemetry-hooks.ts` beside it) is anonymous, server-side only, and **strictly opt-in**. Any change touching it must keep every rule below and stay green under `tests/telemetry-privacy.test.ts`.

1. **Default OFF, zero outbound requests until the user explicitly enables it.** Persisted consent starts `unset`; only `enabled` sends. `KOVO_TELEMETRY=0|false`, `DO_NOT_TRACK=1`, and `NODE_ENV=test` are hard kill-switches that win over consent. The single gate is `isTelemetryActive()` — never add a second send path.
2. **NEVER bake a PostHog project key into git.** `KOVO_POSTHOG_KEY` is injected only by official `kovo-sh/kovo` non-PR image builds from the `KOVO_POSTHOG_KEY` GitHub Secret (`Dockerfile` `ARG KOVO_POSTHOG_KEY=""` → `ENV`). Forks, PRs, local builds, and dev checkouts have an empty key and stay inert (`configured: false`).
3. **NEVER send sensitive data** in any event: no source code, no repo names or URLs, no target domains/URLs/paths, no vulnerability findings/titles/CWEs/endpoints/proofs, no custom LLM endpoint URLs (provider normalizes to `"custom"`; model IDs only for public providers), no API keys/tokens/cookies, no GitHub usernames/emails, no error messages or stack traces, and no IP addresses (`$ip: null`, `$geoip_disable: true`, `$process_person_profile: false`).
4. **Allowlist only.** Only the onboarding milestones (`github_connected`, `repos_connected`, `model_configured`, `first_run_started`), `kovo_telemetry_opted_in`, and `kovo_run_completed` (outcome, mode, duration bucket, aggregate run count and severity counts) may be emitted. The runtime sanitizer drops unknown keys and any value that looks like a URL, path, email, IP, or secret. Adding a property requires updating `EVENT_SCHEMAS`, the adversarial leak test, and this section in the same change.
5. **Anonymous, resettable ID.** `distinct_id` is a random `crypto.randomUUID()` created lazily on opt-in (never derived from hostname, MAC, username, IP, or project data), rotated by `resetTelemetryInstallId`, and deleted when the user opts out.
6. **Never break a user flow.** No third-party SDK; one plain `fetch` with a 3s abort, fire-and-forget; failures are swallowed.

## Room orchestration & multi-stream rules

Orchestrator-only rules live in `.agents/skills/room-manager/SKILL.md` §6 (room hosts also load `coordinator/SKILL.md`). Every worker: stays inside its file lease (one writer per file, branch `agents/<stream>`); commits a WIP checkpoint within ~15 minutes or at each milestone; never pushes or touches `main` unless asked (merges go only through `scripts/merge-stream.sh <branch>`).

**Opus-first routing** (every stream; fallback ONLY on exit `42` / quota / capacity, never sticky): `room-manager` §3, coordinator *Worker Dispatch*.

## Meta-process: product-first and the inner loop

1. **Freeze harness-only recall work.** Land new detection and verification in `src/server/` and score it through real `Execution`.
2. **Product metrics and agentic dominance.** Report the `--no-llm` floor and `agentic` increment on dev and held-out/clean twins
   (`0` FP). Agentic must strictly beat the floor on the same target. Contract-test parity for `sdlOperations`, `policyLeads`,
   `onMatrixConfirmed`, static route enrichment, and other shared capabilities.
3. **One merged-tree gate.** Workers run targeted tests, `npx tsc --noEmit --incremental --tsBuildInfoFile .kovo/tsc.tsbuildinfo`,
   and `scripts/sim-gate.sh`. `scripts/merge-stream.sh <branch>` runs `scripts/worker-gate.sh` once on the merged tree.
4. **4-Rung Vertical Verification Ladder (`SHIFT-LEFT-VERTICAL-LADDER: a`): never skip a rung; a live run is never the first test.**
   - **Rung 1 (`<10s`, `$0`, `worker-gate`):** real-process loopback over real wire seams (`arena-race` → engine → `prove-host` → untouched kernel → `recall-canary-collect`). Each live-run bug's fix PR adds a Rung 1 guard before the next live run.
   - **Rung 2 (`~3s`, `$0`):** record live runs (`--record-cassettes <dir>`), prove deterministic host/engine fixes via `--playback-cassettes <dir>` before another live LLM/SSH round. Promote only trimmed samples (`<= 8` / `<= 100 KB` in `tests/sim/cassettes/`).
   - **Rung 3 (`~2m`, 1 engine × 1 target):** verify target ground truth (air-gapped foundry manifest), then `>= 1` finding at `0` FP / `0` twin FP with `--engine minimal` (`kovo-bench run --suite mechanism-kit --target <app> --mode agentic --profile-filter OpenRouter`, keep `kovo.sqlite`).
   - **Rung 4 (multi-engine/multi-app bake-off):** only once Rungs 1–3 are green (KVM cert: `cadence-and-autonomy.md` §3); never re-run a gauntlet to test a fix. Live LLM runs only explore new prompt/triage behavior or certify milestones.
5. **5-Hop Funnel Check before any live-run fix.** Read the exact secret-free `top_rejected_attempts` tuple from the retained
   `kovo.sqlite` via `node -e`. Fix the earliest broken hop in order: target truth → surface/protocol capture →
   route/exploration selection → prove choreography → kernel verdict.
6. **One shared runtime spine.** Discovery, asset filtering, protocol classification (next-action/GraphQL/tRPC/REST),
   LLM route triage, and `prove-host` choreography share `src/server/` code in `core/coverage/`, `verify/coding-prove/`,
   and `engine/coding-swarm/seam-runtime-bridge.ts`. Engines differ only in coordination topology (Opus R5 P0,
   `tests/engine-surface-parity-contract.test.ts`).

## Live Public + UI Dogfood Gate (Zero Toy-Fixture Flips)

Never flip an engine, planner, or pipeline stage ON by default (default flag/env/profile change, dual-path deletion that makes it the only path, or a new default stage) until it passes BOTH layers on the merged tree. Toy fixtures, harness-only scores, and single-origin happy paths are not acceptance.

1. **Layer 1 — hermetic Hostile Multi-Origin Black-Box + Playwright Workflow UI Durable Transcript E2E**, all of:
   - `turnsUsed > 0 => durableTranscriptTurns > 0` (transcripts in `agent-sessions/<session_id>.sqlite`), and zero `"no durable transcript was recorded"` in the UI or run events;
   - `phase0CompletedAt != null` on black-box scans;
   - multi-origin coverage (every in-scope origin reached, not just the seed origin);
   - tarpit host quarantine (a slow or hostile origin is quarantined and does not stall the run).
2. **Layer 2 — real `docker-compose` + `docker-proxy` (`EXEC: "0"`) Web-RPC smoke:** the README compose topology (no `docker.sock` on `kovo`, worker containers spawned only through `docker-proxy`) drives the flipped path end to end over Web-RPC.
3. **The PR proves it.** The flip PR (or its merge range) links both results from the merged tree. A flip that cannot show them stays on its integration branch (see below). The same invariants gate releases through Layer 4 (`scripts/release-smoke-vm.sh`, plus `browserSandboxOk`, `zeroInternalProviderStrings`, `workerImageHandshakeOk` via `docker-proxy`).

**Zero Pipeline Feature Flags.** Never add a new pipeline/stage flag (`KOVO_V<n>_*`, `KOVO_ENABLE_*`, `KOVO_*_V<n>`) to `main`. Certify a new stage on an integration branch (Layers 1–2), then merge it ON as the only path. `scripts/check-seam-reachability.ts` (worker-gate) fails any flag not in `scripts/pipeline-flags-baseline.json`, a down-only ratchet that Plan M3 drives to `[]` (`--update-baseline` only lowers it). The same guard fails dispatched tools that lack an `OPTION7_PI_TOOLS` schema, as well as an orphaned `prove_hypothesis` wiring or skill file.

### Zero Mock-Only Script & Harness Tests (`< 5s` Real-Process Loopback Standard)

- **Real-process E2E for every `scripts/**` CLI/harness:** any new or modified CLI, runner, watchdog, or orchestrator under `scripts/**` needs `>= 1` test spawning the actual script end to end (not `--dry-run`/stub-only tests bypassing `main()`).
- **Fast `< 5s` loopback boundary:** stub only external wire boundaries (`127.0.0.1` HTTP/SSE server, `ssh` shim on `PATH`); never Docker, real SSH/LLMs, or multi-second sleeps.
- **Real timeouts, `SIGTERM`, lock contention:** scripts wrapping timeouts, subprocesses, or `kovo.sqlite` test a real `1–2s` timeout / `SIGTERM` (artifacts flush cleanly) and concurrent `process-lock.sqlite` contention.
- **Real producer/consumer contracts on ALL engines:** watchers (`run-babysitter.mjs`, `recall-canary.mjs`, `velocity-watchdog.mjs`) import the real producer formatter or test real sibling output on `minimal` + `high-coord` + `accelerated`, not paraphrases. `opus-diff-review.mjs` blocks violations as `R6` P0.

## Independent kernel review lane (R3-05)

1. **`ACTION MERGE NOW` does NOT apply to confirmation-kernel branches.** Any branch touching a file in the confirmation-kernel set (`scripts/kernel-manifest.json` / `CONFIRMATION_KERNEL_FILE_RE`) must clear the independent kernel review lane (`scripts/check-kernel-review.ts`, enforced by `scripts/merge-stream.sh` before fast-forwarding `main`; synchronously or via item 7) rather than merging immediately on pulse. Kernel feature streams queue behind an open security batch on the same oracle family.
2. **Independent fresh-session reviewer (Claude Opus default) with raw diff + oracle spec.** Behavioral kernel diffs need review by an **independent fresh Claude Opus session (`claude-opus-5-5`)** that did not author the diff; same-family review is allowed (Opus may review Opus), a different family (Gemini Neon / OpenCode DeepSeek V4.1 Flash) is optional. Placeholder or non-concrete reviewer IDs (`self`, `tbd`, bare `claude`/`opus`, `<reviewer-model-id>`) fail closed. For this lane only, the summaries-only rule is amended: the reviewer reads the **raw diff plus the oracle's binding spec** (still **zero secrets** and **zero raw exploit/probe strings**), authors ≥1 rejecting bypass-variant case (`tests/parity/corpus/*.json` with `"expected": { "confirmed": false }` and `"side": "fp"`), and the merge range carries `Reviewed-by: <reviewer-model-id> <bypass-case-id>` (optional `Author-model: <author-model-id>`).
3. **AST-verified cosmetic kernel exemption (`Kernel-cosmetic: <reason>`).** Pure cosmetic kernel edits (comments, JSDoc, whitespace/formatting, human-facing error/log/brand copy, behavior-preserving mechanical formatting) may carry `Kernel-cosmetic: <reason>` instead of a review, bypass case, parity corpus edit, or `Fixes:` audit ID. It is enforced **fail-closed** by TypeScript AST comparison (`scripts/lib/kernel-cosmetic-ast.ts`, checked by `check-kernel-review.ts`, `check-contract-change.ts`, `check-fix-provenance.ts`): ANY change to executable AST structure, operators, control flow, regexes, numeric/type/enum literals, or logic/comparison/route/header/key string literals fails. Tunable `DEFAULT_*`/`MAX_*` rules in `check-contract-change.ts` still apply.
4. **Verdict-flip and gate-repair tests-only guards (`scripts/check-verdict-flip.ts`).** Any `true <-> false` flip of a `confirmed`/verdict assertion or edit to an existing TP/FP fixture inside a kernel suite (`@kernel` tag, `KERNEL_TEST_RE`, or `tests/parity/corpus/*.json`) requires a `Verdict-flip: <case> <reason>` commit trailer. Gate-repair commits (`fix(worker-gate)`, `test(worker-gate)`, `fix(gate)`) may edit files under `tests/` only unless they carry **both** `Kernel-change:` and `Reviewed-by:` trailers.
5. **Hourly consult reporting.** Every hourly consult summary must list all confirmation-kernel diffs merged since the previous check-in.
6. **Urgent critical security hotfix override.** Critical security fixes that cannot wait for synchronous review may use an explicit operator-signed `Expedited-kernel-fix: <operator-id> <reason>` trailer; every expedited merge is logged for audit and must complete independent fresh-session review + bypass corpus authoring within **24 hours**.
7. **Optimistic post-merge review (`Post-review: pending <review-id>`).** Given green `worker-gate`, `0` TP/FP parity corpus regressions, and green `tests/kernel-adversarial-fuzz.test.ts`, a kernel diff may merge on a concrete `Post-review: pending <review-id>` (placeholders like `tbd`/`none` fail closed). Async Red-Blue hardening starts immediately and must land `Closes-post-review: <review-id>` + `Reviewed-by:` + a rejecting FP pin within **24h**; `node scripts/check-kernel-review.ts --fail-on-pending` hard-blocks every default-ON flip (`verify-flip-gates.sh`) and `release-kovo` cut while any is open.

## Systemic fixes over point patches

Classify the **failure class** before fixing a bug, benchmark drop, or audit finding.

1. **Fix the shared primitive across callers.** Address micro-caps, dual paths, runtime/prompt drift, silent error or JSON
   erasure, and manual LLM wiring of host-known state at the source.
2. **One authoritative path.** Route all callers through the stronger primitive, retire or gate off its predecessor, and
   add a static guard. This applies to `kovo_verify` and legacy `propose_chain_finding` on live targets,
   role and arm classifiers, and heuristic tables.
3. **Contract-test every cross-layer boundary.** RPC selector, SDK method, receipt stage, or tool schema changes must update
   prompts and skills in the same batch. Keep `tests/sys-contract-canary.test.ts` green in `scripts/worker-gate.sh`.
4. **Scale ceilings and surface failures.** Register run, worker, and discovery ceilings in `src/server/run-safety-budgets.ts`.
   Scale to workload within OOM/DoS bounds and emit structured truncation telemetry. Fail fast with actionable diagnostics
   on misconfiguration. Avoid silent `catch {}`, `{}` tool args, and unintended `deterministic-no-llm` fallbacks.
   **No invented caps (`NO-ARBITRARY-CAPS-PROPOSALS`).** Use structural invariants and informational telemetry in proposals,
   blueprints, briefs, and scripts. Caps beyond operator spend/time limits or registered OOM/DoS bounds require a human-only
   `<pino-action>` card without `recommended`. `scripts/check-no-arbitrary-caps.ts` ratchets `src/server/` and `scripts/` down.
5. **Guard the failure class.** Before rerunning long benchmarks after a live-scan or benchmark regression, add a fast
   (<5s) test to `scripts/worker-gate.sh` covering the relevant scale, malformed input, or concurrency.
6. **Escalate repeat patches.** A second point patch in the same subsystem or file within or across rounds requires a systemic
   refactor ticket with reviewer sign-off. `scripts/parallel-pulse.sh` flags repeats from fix commits and `Fixes:` history.
   Urgent critical security fixes may proceed.
7. **Broker repeated verification choreography on the host.** For repeated failures with ordered controls, readbacks,
   canary binding, or cross-protocol requests, build a general fail-closed primitive that feeds the untouched kernel.
   Verify it with vulnerable and clean-twin (`0` FP) loopback tests.

### Bitter-Lesson Primitive Rule (`BITTER-LESSON-PRIMITIVE-RULE: a`)

- Before any Hop-2 / Phase-0 discovery fix, ask: *"Could a strong human researcher with the LLM's tools (`read source`,
  `kovo.get`/`kovo.fetchPageBundles`, `prove`) resolve and call this endpoint in <= 3 calls WITHOUT Phase-0 pre-harvesting it?"*
- **Yes.** Fix the generic LLM capability or prompt guidance so it works across frameworks. Leave framework-specific
  crawlers and regexes out of Phase-0.
- **No.** Build a framework-agnostic host primitive, such as auth custody, wire codecs, `prove-host` / kernel,
  or untruncated bundle inspection.
- The host owns auth custody, universal wire codecs, `prove-host`, the untouched `0`-FP kernel, and an advisory
  starting `/surface/` map. The LLM owns framework-specific live navigation, bundle/ID resolution, and multi-step reasoning.

## Agent Context & Slice-Only Guidelines

1. **Never read (or `cat`) raw debug dumps or benchmark logs (main session OR sub-agents):** no raw `.log`, `.md` debug reports, or `KOVO_BENCH_DEBUG=1` output in model context. Write runs to structured JSON (`--out <path>.json`) and print **only** structured metrics (`funnelCounts`, `failureTaxonomy`, challenge `id`, `vulnClass`, `probeClass`, `outcome`, HTTP statuses, short error reasons) via a short `node -e` / `python3 -c` — never raw HTTP bodies or probe strings.
2. **Never bulk-read payload- or syntax/dialect-bearing files whole (Interface-First / Slice-Only):**
   - Slice-only: `src/server/surface-engine.ts`, `src/server/verify/replay/replay-verifier.ts`, `src/server/runtime/agent/agent-session.ts`, `src/server/verify/inline/boolean-diff-style-ladder.ts`, `src/server/kernel/oracles/{compute-expr,oob-custody,file-boundary}.ts`, `src/server/verify/proof-script-templates.ts`, `scripts/kovo-prove-cli.ts`, and `*.data.json` syntax catalogs.
   - Outside your lease, read ONLY `export` signatures (`grep -n '^export '` or `src/server/kernel/index.ts`). If leased, `grep -n` first, then read ~50–150-line slices around the edited logic.
   - **Data/Logic split:** new dialect/syntax pattern tables go in schema-validated `*.data.json` (fail-closed load-time validator), never inline in `.ts` logic.
3. **Keep raw test strings out of summaries and sub-agent prompts:**
   - Never echo concrete SQL/XSS/XXE/SSTI/command test strings into sub-agent prompts, tool outputs, or final responses; refer to them by probe class and anomaly type (e.g., `sqli_boolean`, `xxe_canary`, `ssti_math`).
4. **Isolate unavoidable inspection in single-purpose sub-agents:**
   - If a specific probe/verifier implementation slice must be inspected closely, do it in a small single-file sub-agent and return only a concise structural summary (file, line numbers, logic defect) to the main session so a false-positive filter hit never disrupts the main thread.

## UI visual & geometry QA gate

1. **Mandatory Playwright screenshots + visual inspection:** Any change to `src/components/**` or CSS (`src/app.css`, Tailwind styles) must build (`npm run build`), capture Playwright screenshots at **1280×720** and **1440×900** (both light and dark mode for modals/cards) into the conversation `scratch/` directory, and visually inspect them by reading the image files before handoff.
2. **Mandatory DOM geometry & stability invariants:** Add or update Playwright assertions in `tests/ui/e2e-ui-journeys.test.ts` (or a feature-specific Playwright test) verifying:
   - zero horizontal overflow (`scrollWidth <= clientWidth`) on modals, dialogs, drawers, and primary containers;
   - primary CTA visible inside the viewport above the fold at `1280×720` without scrolling;
   - zero overlapping sibling controls or clipped text (`scrollHeight <= clientHeight + 2` on cards/buttons);
   - controlled input stability across SSE/polling ticks (background updates must never clobber focused/in-progress user input).
3. **`src/app.css` bare-element guard:** Never rely on bare `button` defaults in `src/app.css` (`height: 26px; white-space: nowrap; box-shadow`) for multi-line, card, or radio buttons — explicitly apply `h-auto whitespace-normal shadow-none` (or scope rules to classes).
4. **No raw `null`/`undefined` interpolation:** Never concatenate nullable strings/values directly into user-visible copy (build arrays and `.filter(Boolean)`).


## User decision prompts (cohesive action cards)

Ask the user with one cohesive `<pino-action>` XML card per decision (never split coupled knobs; retire stale cards with `supersedes="OLD-TAG"`). Full spec: `room-manager` §5.
