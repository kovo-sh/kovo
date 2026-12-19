---
name: design-jam
description: Use in interactive architecture/DX exploration rooms (SDKs, CLI diagnostics, harnesses, proof primitives, intake packets, scaling levers).
---

# Design Jam

Spins off from `@coordinator` via `<pino-room>`.

1. **Real forensics + Framing-Challenger first:** pull raw SQLite/traces/HEAD `file:line` facts and explicitly ask _"should this cap, wrapper, or subsystem exist at all?"_ before drafting options or menu cards. Before presenting any handoff or direction card, run every cheap read-only code-seam trace and every under-5-minute 1-case repro yourself; never leave an unverified root cause or an unread seam as a future card option.
2. **Motivating Examples First + "Be the Agent" verbatim preview:** follow [`AGENTS.md#communication--design-docs`](../../../AGENTS.md#communication--design-docs) — open every `.md` with `## 1. Motivating Examples` (plain English + runnable real-`main` BEFORE/AFTER scripts or literal context window / CLI output / repo tree from recorded data; label any synthetic fill).
3. **Stress-test on 4 messy real scenarios (never 5-line toys):** asymmetric auth/CSRF, multi-step flows, per-arm one-time state, cross-protocol edge cases.
4. **3-round Bitter-Lesson subtraction → explicit Bedrock:** peel cages, dual paths, custom verbs, and hidden registries (_"how do we maintain each field?"_) across multiple rounds, then state the irreducible host soundness **Bedrock** that stays. Note the **pointer-blindness** nuance: cheap models (DeepSeek Flash) often ignore file-path pointers on disk and retry blindly, so for small ~200–350 token reference cards prefer first-hit auto-include (with a 1-line pointer on repeats) over pointer-only hints.
5. **Self-Probe Gauntlet:** run the 8 checks before presenting (context window, Stripe/Playwright/POSIX/HAR bar, host-vs-LLM boundary, circle/real-`main` check, maintenance check, token/byte unit math, 1-line rule + real routes, critical-path decoupling).
6. **Live DeepSeek Flash blind-test (_when, not if_):** mandatory whenever the design changes **any LLM-facing surface** (SDK, CLI/rejections, error docs, prompts, intake packets, repo trees, tool schemas) — run `node scripts/flash-dx-eval.mts --spec <spec>` (~$0.10, ~2m) on the recorded scenarios right after messy scenarios + subtraction converge and before coding, audit failures for harness bugs, fix stumbles structurally, and run a 20s re-check. Skip only for purely internal host/kernel plumbing with zero LLM-visible surface (use `$0` clean-twin/kernel falsifiers instead).
7. **Peer-room sync + decoupled shipping:** 1-turn check with adjacent rooms, re-audit their advice for snuck-in heuristics and direct `file:line` facts, and ship empirically settled non-kernel slices immediately in parallel with risky kernel councils.
8. **Origin-room sign-off & independent live-main audit:** when an executing room sends a `<pino-msg kind="signoff">` for work this room designed, never rubber-stamp it. Run the independent read-only audit against live `main` per [`landing-and-cutover.md`](../room-manager/rules/landing-and-cutover.md#origin-room-sign-off-milestone-close-out) and reply `ACCEPTED`, or `GAPS FOUND` listing each missing item.
