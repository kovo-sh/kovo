# Kovo agent notes

## Bitter-Lesson Engineering Doctrine (`BITTER-LESSON-PRIMITIVE-RULE: a`)

Default to **universal host primitives + LLM-first reasoning** over framework-specific crawlers, regex extractors, payload shapers, or heuristic tables.

- **Universal Gate Question:** _"Could a strong human researcher with general tools (`read source`, `kovo.get`/`kovo.fetchPageBundles`, `kovo.browser`, `/kovo-scratch`, `kovo-run | jq/rg`, `prove`) solve this across any framework without framework-specific pre-harvesting or shaping?"_
  - **Yes** → strengthen the universal primitive or LLM prompt/capability; no framework-specific crawlers/extractors/shapers.
  - **No** → build a framework-agnostic host primitive (auth custody, wire codecs, `prove-host`, untouched `0`-FP kernel, untruncated bundle/scratch inspection).
- **Ownership & deletion-first cutover:** **host** owns auth custody, wire codecs, `prove-host`, `0`-FP kernel, advisory `/surface/`; **LLM** owns navigation, bundle/ID resolution, payload synthesis, reasoning. Delete replaced heuristics/dual paths in the same change.

### Harness Design Laws (`.agents/skills/harness-design/SKILL.md`)

**Governance (`HARNESS-DESIGN-LAW-SIGN-OFF`):** Changes to these laws — or compaction, KV-prefix middleware, concurrency architecture, or turn/phase gating — **ALWAYS require explicit operator sign-off via a human-only `<pino-action>` card with NO `recommended` option**.

1. **Preserve KV prefix & verbatim memory (`NO-AUTONOMOUS-COMPACTION`):** never compact/truncate/rewrite prior turns or tool outputs; improve call-time ergonomics (`rg`, `jq`, `/kovo-scratch`).
2. **Depth beats fragmentation:** size concurrency dynamically from `budgetUsd`, `durationSec`/`deadlineMs`, and live `$/sec` burn rate.
3. **Raw host facts, not cages:** surface per-turn telemetry (`spend/budget`, `elapsed/deadline`, `turns`, `explores_since_prove`), never phase gates or invented caps (`NO-ARBITRARY-CAPS-PROPOSALS`).
4. **Universal tools over fallbacks:** share one runtime spine (`openWorkspace`, container `rg`/`jq`/`ast-grep`, `/kovo-scratch`, `kovo.browser`) across arena and production.
5. **Fix structural causes, not symptoms:** trace the root layer behind bad tokens/proofs/budget before patching.
6. **Monotonic compute scaling:** keep or steepen `confirmed(4x) > confirmed(2x) > confirmed(1x) > confirmed(--no-llm)` at `0.0%` clean-twin FP.

## Environment, safety & credentials

- **Defensive QA & portable paths:** authorized apps/local benchmarks only; use defensive QA wording ("differential probe", "benign canary verification"). Use repo-relative paths and `$HOME`/`~`/`os.homedir()` — never hardcode host home paths.
- **Credentials & salts (mode 600, outside repo; never print/copy/commit):**
  - GitHub PAT: `~/.config/guardian-git/github.pat` (credential helper only).
  - OpenRouter: `KOVO_DATA_DIR="$HOME/guardian-data"` (`OpenRouter DeepSeek V4.1 Flash`, `deepseek/deepseek-v4.1-flash-1017`, `https://openrouter.ai/api/v1`, `responses`); key in `$KOVO_DATA_DIR/credentials/<profile-id>`.
  - Held-out salt: `~/.config/guardian-bench/heldout.salt` (48 hex chars) via `KOVO_RB_HELDOUT_SALT` (seeds ≥1,000,000).
- **Docker & deps:** `Execution` workers need Docker (`newgrp docker -c '<cmd>' --verifier docker`). `~/.npmrc` (`ignore-scripts=true`, `min-release-age=7`) and `~/.config/uv/uv.toml` (`exclude-newer = "7 days"`) apply (`~/dev-aux/dev-safety/`); use `sandbox-dev npm ci` / `sandbox-dev uv sync --frozen`.

## Systemic fixes over point patches

Classify the **failure class** before fixing any bug, benchmark drop, or audit finding.

1. **Fix shared primitives across callers** — eliminate micro-caps, dual paths, prompt/runtime drift, and silent error/JSON erasure at the source.
2. **One authoritative path** — route callers through the universal primitive (`kovo-run --prove`, shared classifiers), delete predecessors, add a static guard.
3. **Contract-test cross-layer boundaries** — RPC/SDK/receipt/tool schema edits update prompts & skills together (`tests/sys-contract-canary.test.ts`).
4. **Scale ceilings, surface failures, reject invented caps (`NO-ARBITRARY-CAPS-PROPOSALS`)** — register OOM/DoS ceilings in `src/server/run-safety-budgets.ts`, emit truncation telemetry, fail fast (no `catch {}` or `{}` tool args); non-budget caps need a human-only `<pino-action>` card without `recommended` (`scripts/check-no-arbitrary-caps.ts`).
5. **Guard the failure class** — add a `<5s` `worker-gate` test before rerunning long benchmarks.
6. **Escalate repeat patches** — a second point patch in the same file/subsystem requires a systemic refactor ticket + reviewer sign-off (`scripts/parallel-pulse.sh`).
7. **Broker repeated verification choreography on the host** — build a fail-closed primitive feeding the untouched kernel, verified with vulnerable + clean-twin (`0` FP) loopback tests.
8. **Make illegal seam states unrepresentable (`SEAM-ADT-AUDIT: a`)** — never mark port methods (`foo?: () => ...`) or required runtime/control fields (`deadlineMs`, `signal`, `openWorkspace`, policy flags) optional `?` with silent `if (!port.x) return skipped` fallbacks. Use required interface members or explicit discriminated-union ADTs (`{ kind: 'bounded'; deadlineMs: number; signal: AbortSignal } | { kind: 'unbounded_test'; reason: string }`) with exhaustive switches (`assertNever`) and one canonical test factory per port; enforced by `scripts/check-port-optionality.mts`.

**Orchestration & action cards:** stay in your file lease (`agents/<stream>`), commit WIP (~15m), never push/touch `main`, merge only via `scripts/merge-stream.sh <branch>` (hosts: `room-manager` §6, `coordinator`). Ask via one cohesive `<pino-action>` card (`supersedes="OLD-TAG"`; `room-manager` §5).

## Independent kernel review lane (R3-05)

`ACTION MERGE NOW` does NOT apply to kernel branches. Behavioral diffs need an independent fresh-session reviewer (`claude-opus-5-5` default; same-family allowed) reading the raw diff + oracle spec and pinning a rejecting FP bypass case; `Kernel-cosmetic:` is AST-enforced (`scripts/lib/kernel-cosmetic-ast.ts`); `Verdict-flip:`, `Expedited-kernel-fix:`, and `Post-review: pending` apply. Full policy: `.agents/rules/r3-05-kernel-review.md`.

## Modular Rules Index (`.agents/rules/*.md`)

Read the matching rule file **before** editing matching paths (`kovo-dispatch.mjs` auto-injects matching rules on active leases):

| Domain           | Path Globs (`src/server/` unless rooted)                                                                          | Rule File                                    |
| ---------------- | ----------------------------------------------------------------------------------------------------------------- | -------------------------------------------- |
| Telemetry        | `orchestration/telemetry/**`, `storage/repos/telemetry*`, `tests/telemetry-privacy.test.ts`, `Dockerfile*`        | `.agents/rules/telemetry-privacy.md`         |
| UI visual QA     | `src/components/**`, `src/app.css`, `tests/ui/**`                                                                 | `.agents/rules/ui-visual-qa.md`              |
| Kernel (R3-05)   | `kernel/**`, `proof-receipt.ts`, `oracle-invariants.ts`, `tests/parity/corpus/**`, `scripts/kernel-manifest.json` | `.agents/rules/r3-05-kernel-review.md`       |
| Verify & dogfood | `scripts/**`, `engine/**`, `verify/**`, `docker-compose*`                                                         | `.agents/rules/verification-and-dogfood.md`  |
| Context & slices | `verify/**`, `kernel/**`, `surface-engine.ts`, `runtime/agent/**`                                                 | `.agents/rules/context-and-slice-hygiene.md` |
