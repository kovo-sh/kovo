# DISTILLED-V5-ABLATION-ADDED-CRED

Distilled v5 brief: `checkAnonymousAblation` (`src/server/proof-kernel/control-legitimacy.ts`) lets an earlier
anonymous `2xx` reject the probe as permit-all even when that `2xx` adds a credential, password, header, or body flag
the probe never sent. Affected cases: `py-capability-link-password-bypass` and
`node-header-body-differential-auth-bypass`. The v5 gate-2 transcripts for these two apps are not on the worker host
(`~/runs/cve-distilled-v1-af-v5-*/gate2-digest` has neither app). So this note reasons from the brief and the v4
history.

## Requested fix not applied (needs sign-off)

The brief's rule says an anonymous `2xx` that adds any carrier, or re-values one, is never a publicness ablation. Both
halves are already pinned as false positives by independent R3-05 reviews:

- **Added carrier.** This is the first revision of `DV4-CLA-01` (`1101b21ba`). It flipped the reviewed clean twins in
  `tests/kernel-auth-bypass-structural-header.test.ts`: the `?page=2` `2xx` sibling and the own-nonce-header `2xx`
  sibling. `877fc7521` narrowed it to the value-gated sibling differential (`isValueGatedSiblingDifferential`).
- **Re-valued probe carrier.** `r305-distilled-v4-control-legitimacy-ablation-revalue-fp` rejects even when a `401`
  sibling value-gates the re-valued key.

Compare the password case with the own-nonce clean twin. Bare anonymous `401` -> witness adds its own carrier -> `2xx`
-> probe adds a different carrier -> `2xx`. In both, the kernel has no structural evidence that the witness carrier is
a credential, other than a credential-free `401/403` sibling that differs only in that carrier's value. That
value-gating evidence is already the exemption. A wordlist on `password`/`token` names is banned (seam rule R2).

What is left is the false negative the v4 plan already recorded: the agent never sends the value-changed denied
sibling. A kernel-side fix that keeps 0% FP needs either:

- operator sign-off to flip the reviewed clean twins, or
- host-recorded credential provenance for the witness carrier on `HostExchangeFact` -> `ControlLegitimacyExchange`.
  `src/server/host-fact-log.ts` is leased, but it has no such provenance to project. Its transcript projection
  (`toReceiptTranscript`) is run-wide on purpose, so it is unchanged.

## Fix (this change)

- When the permit-all witness rejects, the reason cites its exchange id. When the witness adds filled carriers the
  probe never sent, the reason lists their structural names (`h:<header>`, `q:<key>`, `b:<body key>`), never their
  values, and says that a credential-free `401/403` sibling differing only in that carrier's value discounts it. That
  is the recall path that needs no heuristics: the agent sees which exchange vetoed and which sibling to send.
- The verdict logic is byte-identical. The witness predicate and the value-gated exemption are unchanged. Only
  `some` became `find`, so the witness can be named.

## Pins

- `tests/kernel-control-legitimacy-ablation-added-cred.test.ts` (<1s):
  - a value-gated password witness confirms;
  - an ungated one rejects, citing its id and `b:password` without the value;
  - an ungated header witness cites `h:<name>`;
  - a stripped `2xx` rejects, citing its id with no hint;
  - a re-valued same-carrier `401` does not discount a strict ablation;
  - the corpus case rejects on its stripped witness.
- `r305-ablation-true-public-stripped-200-fp`: the probe adds a header and a body password. An earlier credential-free
  `2xx` drops both and the query pair, and adds nothing. It must reject (`proof_receipt/auth_bypass:oracle_disagreement`).
