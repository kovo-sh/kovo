# BLK-P1: effect-typing protected-leaf precedence (BL-AUDIT-KERNEL Wave 0)

- Date: 2026-12-10
- Scope: `src/server/kernel/oracles/effect-typing.ts` only (no manifest or kernel graph change).
- Framing: defensive verification-kernel QA. The structural effect classifier types each host-observed response as a
  capability mint, a self-scoped ack, or a protected effect.

## Audit IDs

| ID                          | Surface                                   | Defect                                                                                                                                                                  | Guard                                                                                                                                                                        |
| --------------------------- | ----------------------------------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| BLK-P1-EFFECT-TYPING-ORDER  | `classifyTerminalEffect`                  | The allowlisted grant-metadata short-circuit ran before the protected-leaf count, so a GET grant read carrying a non-caller `owner` was typed `capability_mint_only`.   | The allowlist is consulted only when `acc.prot === 0`. Pinned by `tests/arch-w4p1-capability-mint-effect.test.ts` W4P1-9a (caller-self and bare grant reads stay mint-only). |
| BLK-P1-MINT-LEAF-CONTENT    | `mintLeaves` / `isCapabilityMintReadback` | Content and identity leaves (`birth_date`, `login`) matched the volatile-key table and were dropped, so a readback adding new victim fields still matched a cited mint. | Content/identity keys are always kept as leaf pairs. W4P1-9b pins the case; volatile drift (`updated_at`, `last_seen`) still matches.                                        |
| BLK-P1-SENSITIVE-KEY-TOKENS | `SENSITIVE_DATA_KEY_RE`                   | Unanchored substring match (`discarded_at`, `scorecard_id`, `wildcard`) made benign grant reads protected payloads.                                                     | Whole snake-token match after camel/kebab normalization. W4P1-9c pins clean twins and `cardLast4` / `apiKey` / `SSN` true positives.                                         |
