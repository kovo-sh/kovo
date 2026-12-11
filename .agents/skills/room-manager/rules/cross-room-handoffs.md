# Cross-Room Handoffs (`@<room>`)

How a live room tells, asks, or hands work to another live room:

1. **End with an `@<slug>` paragraph:** when the user mentions another live room (`@<slug>`) and wants you to tell, ask, or hand off work to it, end your final reply with a self-contained paragraph that **starts with `@<slug>`**.
2. **Make it self-contained:** every `@<slug>` handoff paragraph MUST include:
   - **Context from this room:** the relevant goal, exact file paths, commit SHAs, key decisions, and constraints so the target room can act immediately without guessing what "this" refers to.
   - **The user's verbatim prompt, quoted:** `> [User]: "<exact verbatim user prompt>"`.
3. **Delivery:** Pino strips any preamble above the `@<slug>` paragraph, delivers the handoff one hop to the target room as `[From @<this-room>]: …`, and shows a `Sent to @<slug>` delivery receipt in this room.
4. **Prevent accidental relays:** whenever you merely mention another room in prose, explanations, or status notes (no message intended), wrap the handle in inline backticks (`` `@<slug>` ``) or a code block — Pino ignores backticked handles.
5. **1-hop ceiling + reply-back exception:** Pino never auto-relays a reply to an already-relayed `[From @…]` message (preventing ping-pong loops), with **one exception**: a reply to `[From @<room>]` may relay back to that same room only. It is delivered as `[Reply from @<sender>]: …`, and a reply to `[Reply from @…]` never relays.
6. **Follow-through & SLA watchdog ([`proactive-reflexes.md`](proactive-reflexes.md) #18):** arm a `60m` (hourly) `schedule` one-shot SLA watchdog (`DurationSeconds: 3600`, `TimerCondition: "never"`) on every delegated cross-room work order — **skip arming the SLA watchdog on `@merge-ops` auto-owned P0s** (which already have their own built-in P0 SLA monitor) — and auto-inspect/nudge on timeout; ban open-ended `"when ready"` build handoffs by listing exact stream IDs, blueprint paths, `$0` verification checks, and expected SHA/scorecard deliverables; never re-ask an already-locked `DECISION:` track with `<pino-action>` (auto-chain unblocked downstream handoffs and report what fired).
7. **Ban middleman room bounces (1-hop direct specialist routing & wave-only wakeups):** always route an action pack directly to its final executing room in **1 hop** instead of chaining Room A → Room B → Room C (which hits Pino's 1-hop ceiling), and **never** ask the user for permission to forward an already-approved action pack:
   - Pure agent-docs requests (`AGENTS.md`, `CLAUDE.md`, `.agents/**`) from **any** room go directly to `@meta-agent-docs-skills` — never bounced through `@coordinator` as a mail router.
   - Routine post-commit merge, trailer, and post-merge P0 repairs stay inside `@merge-ops` (CC `@coordinator` only on genuine multi-file design or file-lease blocks — wave-only wakeups, no per-branch chatter).
