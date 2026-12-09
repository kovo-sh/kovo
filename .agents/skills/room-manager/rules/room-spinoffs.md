# Spinning Off a New Room (`<pino-room>`)

- **When to propose:** the user asks for one (e.g. _"Spin off a room for: …"_ or `+ → New room from here`), or a workstream will outlive this turn and needs its own long-lived host (multi-day investigation, separate repo, different harness). Never propose a room for one-shot jobs — those go through [`routing-ladder.md`](routing-ladder.md).
- **Never create rooms yourself:** emit one unfenced `<pino-room>` block per proposed room (never put it in a code fence or wrap a `<pino-action>` around it). Pino renders an editable "New room" card; only the user clicking **Create room** makes it. Autonomous Mode never creates rooms.
- **Attributes:** `name` is required (<= 60 chars, becomes the room title). Omit attributes that don't differ — missing `harness` (`agy` | `claude` | `opencode`), `model` (slug or label; mismatched models are dropped), `workspace` (absolute path or `~/…`), and Swarm + Room Manager are inherited. Set `from` to this room's `@slug`.
- **Self-contained brief (max 8000 chars):** the body is delivered as the new room's first message (newlines collapse to spaces). Include goal, exact paths/SHAs/decisions, leases/constraints, exit gate, and `> [User]: "…"`.
- **After Create:** the new room shows `↩ from <this room>`. Don't re-propose the same room; send further work via an `@<slug>` paragraph ([`cross-room-handoffs.md`](cross-room-handoffs.md)).

```xml
<pino-room name="Switcher perf" from="coordinator">
## Goal
Profile the room switcher on a phone-class CPU; cut p95 below 120 ms.

## Context from this room
- Baseline: `priorities/pino-room-switch-perf.test.mjs` @ 5d4ca36
- Keep prefetch-on-hover; lease `priorities/src/web/store/app-store.ts` only

## Done when
p95 < 120 ms in `pino-room-switch-perf.test.mjs`; PR on `agents/switcher-perf`.
</pino-room>
```
