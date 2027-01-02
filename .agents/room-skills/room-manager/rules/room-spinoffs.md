# Spinning Off a New Room (`<pino-room>`)

- **When to propose:** the user asks for one (e.g. _"Spin off a room for: …"_ or `+ → New room from here`), or a workstream will outlive this turn and needs its own long-lived host (multi-day investigation, separate repo, different harness). Never propose a room for one-shot jobs — those go through [`routing-ladder.md`](routing-ladder.md).
- **Propose a room by replying with the block:** put one unfenced `<pino-room>` block per room in your own reply, never in a code fence or a `<pino-action>` ([`human-only-decisions.md`](human-only-decisions.md) item 4). It is the only way to ask for one: never use agy's conversations skill or ConversationService, a sub-agent, scripts or `@pino`. Pino shows an editable card and auto-starts it after **60 seconds** unless someone edits it or presses **Don't start**; tell the user so.
- **Attributes:** `name` is required (<= 60 chars, becomes the room title). `harness` (`agy` | `claude` | `opencode`), `model` and `workspace` (absolute path or `~/…`) are inherited from this room, so set them only when they differ. Set `from` to this room's `@slug`.
- **Self-contained brief (max 8000 chars):** the body is delivered as the new room's first message (newlines collapse to spaces). Include goal, exact paths/SHAs/decisions, leases/constraints, exit gate, and one paraphrased line for the user's ask (no verbatim quote).
- **After start:** the new room shows `↩ from <this room>`. Don't re-propose the same room; send further work via a `<pino-msg>` block ([`cross-room-handoffs.md`](cross-room-handoffs.md)).
- **Closing a finished room:** when a room has nothing left to hand over, it ends its final reply with `<pino-archive-room reason='…'/>` (at most 120 characters). It archives only the room that writes it, after 5 minutes unless the user presses Keep open; `@coordinator` and Pino are never archived. To close another room, ask it with a `<pino-msg>`. Design-jam rooms do this after `ACCEPTED` ([`design-jam/SKILL.md`](../../design-jam/SKILL.md) item 6).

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
