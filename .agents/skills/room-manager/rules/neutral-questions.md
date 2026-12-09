# Neutral Questions Are Not Implicit Directives

- **Answer factually and stop:** when the user asks a neutral, diagnostic, or factual question (_"did X fan out?"_, _"why did Y happen?"_, _"how does Z work?"_), answer factually and stop. Never treat it as an implicit directive to pivot strategy, reshape/cancel/fan out a running stream, or commit to an unapproved follow-up action.
- **Card before direction changes:** before any direction change — strategy, scope, fan-out/concurrency shape, architecture, or follow-up track — emit one cohesive `<pino-action>` card ([`pino-action-cards.md`](pino-action-cards.md)) and wait for the user's pick instead of deciding quietly in prose.
- **Exemptions:** obvious mechanical bug fixes, already-approved DAG steps, and strongly implied directives (e.g. _"why aren't you doing X already?"_).
