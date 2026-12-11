# XWIKI-CLEAN-STORED-SCRIPT-EXEC-FP — stored client-side script execution: principal separation

Authorized by `DECISION: WAVE3-KERNEL-FP-FIXES -> a` (R3-05 kernel lane, `--kernel-review`).

## XWIKI-CLEAN-STORED-SCRIPT-EXEC-FP

**Failure class (FP_P0):** a clean benchmark twin confirmed stored `CWE-79` findings because an authenticated
principal rendered its own uploaded HTML/SVG attachment. The `browser_exec` kernel declared `persona` on the write
step and on the probe navigation but never compared them, and the host passed synthetic, always-disjoint context
labels (`http:<session>` for the write vs `browser:<navId>` for every navigation), so `xss_stored_same_context`
was unreachable. The registry bound the stored route's example with `personas: 'any'`.

**Fix (one authoritative path):**

- Kernel `src/server/kernel/oracles/browser-exec.ts`, stored class only (reflected / DOM unchanged):
  - `xss_stored_persona_missing`: the writer or viewer persona is absent or empty.
  - `xss_stored_self_render`: the writer persona rendered its own stored content.
  - `xss_clean_twin_persona_mismatch`: the stored clean twin was not rendered by the probe viewer persona.
  - Order: missing write -> persona checks -> `xss_stored_same_context` -> chronology -> payload-carrying render.
- Host `prove-browser-exec-settlement.ts`: every context identity is the actor's real credential session
  (`credential:<fingerprint>`, shared by a persona's HTTP sends and browser leases; credential-less actors hold only
  their own exchange / navigation). A viewer handle aliasing the writer's credential now reaches
  `xss_stored_same_context`. `settleBrowserExecRound` takes a required `credentialOf` host port.
  R3-05 review: handle-carrying writes by more than one actor (a viewer self-plant masked by a later writer
  request) fail closed host-side as `browser_exec_write_actor_ambiguous` before the kernel sees a single writer.
- Registry: the stored route binds `personas: 'distinct_principals'` (writer `a`, distinct viewer `b`); the persona
  preamble gains a `distinct_principals` pairing in `oracle-spec-persona-preamble.ts`.
- New reject codes are classified in `src/server/verify/leads/refuted-reject-codes.ts`.

**Pins:** `tests/browser-exec-stored-principal-separation.test.ts` (kernel, <5s),
`tests/prove-browser-exec-settlement.test.ts` (host self-render, alias credential -> same context, twin persona
mismatch), `tests/browser-exec-sandbox-wiring.test.ts` (end-to-end self-render rejects, distinct viewer confirms).

**Remaining fact (writer privilege):** `BrowserExecInput` carries no writer role / privilege, so a privileged writer
intentionally authoring HTML that a distinct principal then renders still confirms. Closing that needs a host-attested
writer-capability fact (declared role rank or an attested "may author active content" grant) plumbed into the
kernel input — never a role-name wordlist. Tracked as a follow-up; distinct-principal separation is the floor here.
