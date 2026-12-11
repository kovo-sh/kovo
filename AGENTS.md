# Kovo agent notes

## Engineering defaults

- **Bitter-lesson doctrine:** prefer universal host primitives + LLM reasoning over framework-specific crawlers, regex extractors, payload shapers, or heuristic tables. Gate question: _"Could a strong human researcher with general tools (`read source`, `kovo.get`/`kovo.fetchPageBundles`, `kovo.browser`, `/kovo-scratch`, `kovo-run | jq/rg`, `prove`) solve this across any framework without framework-specific pre-harvesting?"_ If yes, strengthen the universal primitive or prompt; if no, build a framework-agnostic host primitive. Host owns auth custody, wire codecs, `prove-host`, the untouched `0`-FP kernel, and advisory `/surface/`; the LLM owns navigation, ID resolution, payload synthesis, and reasoning. Delete replaced heuristics/dual paths in the same change.
- **Harness Design Laws:** every change to `src/server/engine/**`, `src/server/runtime/**`, or `src/server/verify/coding-prove/**` follows the six laws in [`.agents/rules/harness-design-laws.md`](.agents/rules/harness-design-laws.md) (checklist: [`.agents/skills/harness-design/SKILL.md`](.agents/skills/harness-design/SKILL.md)). Bug fixes and Law-enforcing cleanups run autonomously; editing the Laws or introducing/expanding/weakening compaction, KV-prefix mutation, static concurrency cages, or turn/phase gating requires explicit human sign-off.
- **Modular worker rules:** domain rules in [`.agents/rules/`](.agents/rules/) are auto-injected on matching active leases; read any matching rule file before editing those paths.
- **Compression & flush laws:** climb the 4-rung `<20s/$0` compression ladder before `20m` live runs, flush whole failure classes on repeat/structural hits, challenge dual paths before patching bridges, and keep micro-app/benchmark sweeps off-`local` on cheap tiers first (triggers in [`.agents/room-skills/room-manager/rules/compression-and-flush.md`](.agents/room-skills/room-manager/rules/compression-and-flush.md)).

## Environment, safety & credentials

- **Defensive QA & portable paths:** authorized apps and local benchmarks only; use neutral defensive QA wording ("differential probe", "benign canary verification"). Use repo-relative paths and `$HOME`/`~`/`os.homedir()` — never hardcode host home paths.
- **Mandatory sandbox execution (`SANDBOX-RULE`):** benchmark apps, third-party/OSS target apps, and any untrusted code or artifacts MUST NEVER run directly on the host — they MUST run inside a VM/microVM or an unprivileged container (non-root user, user-namespace remap or rootless daemon, `--cap-drop=ALL` plus only strictly required capabilities, `no-new-privileges`, no `docker.sock` mount, no host networking).
- **Credentials & salts (mode 600, outside repo; never print, copy, or commit):**
  - GitHub auth (local-only, never synced to workers): `gh auth login` keyring helper (`!gh auth git-credential`); legacy file PAT `~/.config/guardian-git/github.pat` (helper only), app vault `$KOVO_DATA_DIR/credentials/github.pat`, opt-in fixture fallback `~/.config/kovo-fixtures/github.pat` (`KOVO_ALLOW_FIXTURE_GITHUB_PAT=1`); coordinator provider source keys live in `~/.config/guardian-fixtures/`.
  - OpenRouter: `KOVO_DATA_DIR="$HOME/guardian-data"` (`OpenRouter DeepSeek V4.1 Flash`, `deepseek/deepseek-v4.1-flash-1017`, `https://openrouter.ai/api/v1`, `responses`); key in `$KOVO_DATA_DIR/credentials/<profile-id>`.
  - Held-out salt: `~/.config/guardian-bench/heldout.salt` (48 hex chars) via `KOVO_RB_HELDOUT_SALT` (seeds ≥1,000,000).
- **Docker & deps:** `Execution` workers need Docker (`newgrp docker -c '<cmd>' --verifier docker`). `~/.npmrc` (`ignore-scripts=true`, `min-release-age=7`) and `~/.config/uv/uv.toml` (`exclude-newer = "7 days"`) apply (`~/dev-aux/dev-safety/`); use `sandbox-dev npm ci` / `sandbox-dev uv sync --frozen`.
- **Keep `/tmp` small:** `/tmp` is RAM-backed tmpfs capped at about 1M files, so benchmark runs, reruns, worktrees, and other large output go on disk (`~/runs/<slug>/` or `~/.cache/<project>/`), never `/tmp`; use `/tmp` only for small, short-lived scratch and delete it when the run or task ends; if `df -i /tmp` or `df -h /tmp` is over 80%, clean up your own files first, then tell `@pino`.
- **Fleet & workstation onboarding:** follow [`.agents/skills/pool-onboarding/SKILL.md`](.agents/skills/pool-onboarding/SKILL.md) for coordinator vs headless worker setup, credential custody, Codex local-only policy, and capability preflights.

## Systemic fixes over point patches

Classify the **failure class** before fixing any bug, benchmark drop, or audit finding:

1. **Fix shared primitives across callers** — eliminate micro-caps, dual paths, prompt/runtime drift, and silent error/JSON erasure at the source.
2. **One authoritative path** — route callers through the universal primitive (`kovo-run --prove`, shared classifiers), delete predecessors, and add a static guard.
3. **Contract-test cross-layer boundaries** — RPC/SDK/receipt/tool schema edits update prompts and skills together (`tests/sys-contract-canary.test.ts`).
4. **Scale ceilings, surface failures, reject invented caps** — use only operator budgets and registered OOM/DoS ceilings in `src/server/run-safety-budgets.ts`, emit truncation telemetry, and fail fast (see [`.agents/rules/runtime-caps.md`](.agents/rules/runtime-caps.md)).
5. **Guard the failure class** — add a `<5s` `worker-gate` test before rerunning long benchmarks.
6. **Escalate repeat patches** — a second point patch in the same file/subsystem requires a systemic refactor ticket + reviewer sign-off (`scripts/parallel-pulse.sh`).
7. **Broker repeated verification choreography on the host** — build a fail-closed primitive feeding the untouched kernel, verified with vulnerable + clean-twin (`0` FP) loopback tests.
8. **Make illegal seam states unrepresentable** — never mark port methods or required runtime/control fields optional `?` with silent fallbacks; use required members or discriminated unions with `assertNever` (see [`.agents/rules/seam-port-adts.md`](.agents/rules/seam-port-adts.md)).

**Worker branch hygiene:** stay strictly inside your file lease on `agents/<stream>`, commit WIP roughly every 15 minutes, and never push or touch `main` directly (host orchestration rules live in [`.agents/room-skills/room-manager/SKILL.md`](.agents/room-skills/room-manager/SKILL.md)).

## Independent kernel review lane (R3-05)

`ACTION MERGE NOW` does NOT apply to kernel branches. Behavioral diffs need an independent fresh-session reviewer (`claude-opus-5-5` default; same-family allowed) reading the raw diff + oracle spec and pinning a rejecting FP bypass case; purely `oxfmt`-formatted kernel files auto-skip review fail-closed (`scripts/lib/kernel-format-equivalence.ts`) and `Kernel-cosmetic:` is AST-enforced (`scripts/lib/kernel-cosmetic-ast.ts`); `Verdict-flip:`, `Expedited-kernel-fix:`, and `Post-review: pending` apply. General non-kernel Opus diff review runs post-merge asynchronously in `<state>/post-merge-reviews.jsonl` (open P0s block flips/releases via `scripts/check-post-merge-review.mts --fail-on-open`), while R3-05 confirmation-kernel review stays pre-merge blocking. Full policy: [`.agents/rules/r3-05-kernel-review.md`](.agents/rules/r3-05-kernel-review.md).
