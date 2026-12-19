# Spinning Off a New Room (`<pino-room>`)

- **When to propose:** the user asks for one (e.g. _"Spin off a room for: …"_ or `+ → New room from here`), or a workstream will outlive this turn and needs its own long-lived host (multi-day investigation, separate repo, different harness). Never propose a room for one-shot jobs — those go through [`routing-ladder.md`](routing-ladder.md).
- **Propose a room by replying with the block:** when the user asks for a room, put one unfenced `<pino-room>` block in your own reply (that is the only way to ask for one; Pino creates the room from the card, per [`human-only-decisions.md`](human-only-decisions.md) item 4). Never use agy's conversations skill or ConversationService, a sub-agent, scripts or `@pino`. Emit one block per proposed room (never in a code fence or inside a `<pino-action>`). Pino renders an editable "New room" card and auto-starts an untouched card **60 seconds** after it is posted, using the settings on the card. Editing the card or pressing **Don't start** cancels auto-start permanently; **Start now** skips the wait. Tell the user something like _"this room starts in about a minute unless you edit it or press Don't start"_ rather than _"click Create room"_.
- **Attributes:** `name` is required (<= 60 chars, becomes the room title). Omit attributes that don't differ — missing `harness` (`agy` | `claude` | `opencode`), `model` (slug or label; mismatched models are dropped), `workspace` (absolute path or `~/…`), and Swarm, Room Manager and Autonomous Mode are inherited from this room (flip the card's switch to change Autonomous Mode). Set `from` to this room's `@slug`.
- **Self-contained brief (max 8000 chars):** the body is delivered as the new room's first message (newlines collapse to spaces). Include goal, exact paths/SHAs/decisions, leases/constraints, exit gate, and one paraphrased line for the user's ask (no verbatim quote).
- **After start:** the new room shows `↩ from <this room>`. Don't re-propose the same room; send further work via a `<pino-msg>` block ([`cross-room-handoffs.md`](cross-room-handoffs.md)).
- **Closing a finished room:** when a room has nothing left to hand over, it ends its final reply with `<pino-archive-room reason='…'/>` (`reason` optional, at most 120 characters). The tag archives only the room that writes it (a tag that carries `room=`, `to=` or `slug=` does nothing and gets a format note; `@coordinator` and Pino are never archived). Pino shows a card that archives the room after 5 minutes unless the user presses Keep open (Archive now acts at once). To close another room, ask it with a `<pino-msg>`. Design-jam rooms do this after `ACCEPTED` ([`design-jam/SKILL.md`](../../design-jam/SKILL.md) item 6).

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
