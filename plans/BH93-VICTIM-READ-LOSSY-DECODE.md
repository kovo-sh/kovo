# BH93 bug hunt: victim-setup read proof fails closed on lossy decodes (audit ID ledger)

- Audit ID: `BH93-VICTIM-READ-LOSSY-DECODE`
- Date: 2026-12-11
- Scope: `src/server/kernel/invariants/victim-setup-idor.ts` (`readResponseProvesVictimResource`). Kernel lane (R3-05).
- Framing: defensive verification-kernel QA. A body the host could not decode is missing evidence, never a substring
  match. A value the attacker already saw in any earlier read is not victim-unique. Clean twins still confirm, so the
  clean path has 0 false negatives.

## Audit IDs

| ID | Surface | Defect (false positive) | Guard |
| --- | --- | --- | --- |
| `src/server/kernel/invariants/victim-setup-idor.ts:readResponseProvesVictimResource:lossy-adapter-fail-open` | victim-setup READ IDOR terminal proof | The prior-attacker-visibility set was built only from bodies that decode as JSON, so earlier HTML / text reads added nothing. A terminal body that did not decode (HTML, plain text, or JSON cut short) then fell back to an unbounded `rawBody.includes(v)` match. Short victim values (`high`, `note`) matched page chrome or unrelated text, and values the attacker had already legitimately read in an HTML listing still counted as victim-unique. A truncated JSON terminal and a plain-text terminal both confirmed `victim_setup_idor_read_verified`. | The terminal must decode (`parseJsonBody`); an undecodable or non-JSON body returns `false` (`victim_setup_idor_victim_data_unproven`) and the raw-substring fallback is deleted. Prior visibility is one path: everything a prior same-account 2xx read served counts as seen by substring, namely every decoded leaf with no echo-key / denial-object pruning, or the raw body when it does not decode (over-approximating "seen" is the fail-closed direction). The old exact-match filtered prior set is deleted. A terminal walk that exhausts its budget is missing evidence too. Unit pins: `tests/victim-setup-idor-read-decoded-evidence.test.ts` (truncated JSON / HTML / plain-text terminal, value seen in a prior HTML read; clean twins with JSON or JSON-in-body terminal and an unrelated HTML prior read still confirm). Corpus (all confirm on base, reject on HEAD): `bh93-victim-setup-truncated-json-read-fp`, `bh93-victim-setup-prior-html-read-fp`, plus the R3-05 reviewer's bypass variants `bh93-review-victim-setup-plain-text-read-fp`, `bh93-review-victim-setup-prior-json-html-fragment-read-fp` (value inside a larger prior JSON string leaf), `bh93-review-victim-setup-prior-json-echo-key-read-fp` (value under a pruned echo key) and `bh93-review-victim-setup-terminal-walk-budget-read-fp` (terminal over the JSON walk budget); clean twin `kern-2persona-victim-setup-read-idor-tp`. |

## Notes

- **HTML terminal on base.** The exact prosecutor scenario (same-team HTML terminal) is already vetoed later on base by
  `spa_html_catchall_not_authz_proof` in `composite-receipt.ts`, which needs foreign-tenant data for an HTML terminal.
  The same lossy fallback still confirmed for plain-text and truncated-JSON terminals, which that guard does not cover.
  The HTML case stays as a defense-in-depth unit pin.
- **TP trade-off.** A victim-setup read IDOR whose terminal is HTML or text no longer confirms through this invariant.
  That is the binding spec: without a decoded body the kernel cannot tell victim data from page chrome. No corpus TP
  relies on the raw fallback (`kernel-parity-pin` and `path-parity` green).
- **Review round.** The first draft only added undecoded priors to the seen set. The independent R3-05 review found that
  decoded JSON priors still matched exact, pruned leaves, so a value inside a larger string leaf or under an echo key
  stayed "unique". It also found that an over-budget terminal walk still confirmed. Both are closed in this change.
- **Known fail-closed FN.** A JSON terminal with an anti-hijacking prefix does not decode (`parseJsonBody` needs a
  leading `[` / `{`), so it no longer confirms through this invariant.
- **Residual (out of scope).** `readbackReflectsNewAttackerWrite` (write IDOR readback) keeps a raw-body fallback for
  attacker-written values and ignores undecoded prior reads of the readback path. Those values are attacker-chosen,
  so chrome collisions are less likely, but it is the same failure class. Ticket a follow-up with its own proof.
