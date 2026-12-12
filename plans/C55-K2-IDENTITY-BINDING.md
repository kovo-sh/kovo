# C55-K2-IDENTITY-BINDING: structural custody replaces the identity-binding wordlists (kernel lane)

C55 move `K2` (`C55-ORACLE-COVERAGE-CORE: a`). This is a confirmation-kernel change, so the R3-05 independent review
lane applies.

| ID                        | Fix                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                              |
| ------------------------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `C55-K2-IDENTITY-BINDING` | Deletes the lexical regex stems (`CONSENT_RE`, `CONSENT2_RE`, `ACTION_RE`, `BINDING_RE`) and the `isConsentShaped` / `isRecon` exports that coupled `identity-binding.ts` and `auth-state-machine.ts` to English wordlists. It also drops the share/grant path-segment scan from the consent check. The retired identifiers are tombstoned in `scripts/semantic-regex-ratchet.json`, and the `identity-binding.ts` ratchet entry is removed (0 hits). `evaluateIdentityBindingOracle` is wired into coding-prove under the `auth_state_machine` settlement kind. |

## Kernel change (pure, fail-closed, no new reason codes)

- **Inert read (`isInertRead`).** The shared structural primitive is a read operation that is not a `3xx` and carries
  no wire argument. A wire argument is any of: a query or fragment, a decoded selector argument, an ID-shaped or
  templated path, a non-baseline header, or a REST body. An inert read names no target, so it cannot approve, accept,
  or grant anything.
- **Untraced artifact (`untracedArtifact`).** A write is flagged when a query or body value is token-shaped (>= 2
  digits and >= 2 letters, >= 8 chars) or is a principal address (`local@domain`). The flag applies only if the
  actor's own exchanges never received that value on the wire, and it is not a host-minted canary. Such a value is an
  out-of-band grant, such as a device user code, an invite or approval token, or an invited address.
- **`identity_binding` structural post-setup binding** (replaces `BINDING_RE`). F must mint the rotated C' that R
  uses (`rotationAttested`), or both:
  - submit an untraced artifact (`untracedArtifact`); and
  - displace R's identity (`identityDisplaced`). R's root object holds c. At an identifier key (`IDENT_KEYS` / `*id`)
    it holds a victim identifier where the pre-F control's root held a different non-empty value. That value is no
    victim identifier, is gone from R, and appears on no non-attacker exchange.

  Otherwise the oracle rejects at the stable code `binding_not_identity_flow`. The check runs after the pre-F control
  and control-window isolation, so the BH94 confounder pins keep their codes.

  R3-05 review #2 showed that an untraced value alone cannot tell an out-of-band grant from a client mutation id, a
  client tag, or a followed principal's known address. A follow, subscribe or join only adds the victim's content to
  R. The attacker's own self is never replaced.

- **`identity_binding` zero-consent custody** (replaces the consent wordlist loop). Every non-attacker exchange must
  be one of:
  - a host-ledger canary mint (`graph.mintedCanaries`: its own actor's recorded mint exchange carrying the value);
  - an inert read;
  - a self-scoped write (no untraced artifact).

  A redirect, an argument-carrying read, or a write submitting an out-of-band code or address vetoes as
  `victim_consent_present` / `third_party_consent_present`. The structural `granted` veto (writes on the binding
  target) and the hand-off guard are unchanged.

- **`auth_state_machine`.**
  - Confounder: a non-denied attacker exchange in the B..R window is a confounder unless it is an inert read.
  - Foreign consent before R: an inert read consents only on T's own operation. Any other read consents. A write
    consents when it is on T's flow (`bindingTargets`), on T's operation, or carries an untraced artifact. Self-scoped
    writes before the denied B still cannot explain the N/T delta.

## Settlement (`prove-identity-binding-settlement.ts`)

- `roundMintedCanaries(state)`: the host canary ledger. Each sent `victimCanary` plaintext is bound to the first round
  exchange (in seq order) whose request carried its handle, under that exchange's persona. `settleAuthStateMachine`
  now passes it into `buildEvidenceFactGraph` through the shared `roundFactExchanges` helper.
- `settleIdentityBindingRound`: an `auth_state_machine` round whose victim canary was sent by a persona other than
  the `afterRead` persona settles through `evaluateIdentityBindingOracle`:
  - `probe` = F (the binding step);
  - `afterRead` = R (the self-read);
  - a same-shape `baseline` self-read sent after the mint is the kernel's pre-F control.

  A missing step rejects as `missing_identity_binding_steps`.

## Verdict flip

`r305-auth-sm-get-action-link-fp` case `victim-recon-get-on-attacker-id-tp` flips from confirmed to
`victim_consent_present`. Without the action-verb wordlist, a non-attacker argument-carrying GET naming the attacker
ID is structurally identical to the promotion link the same corpus rejects. The fail-closed direction wins, and
`mfa-clean-twin-tp` stays the confirming twin. The commit carries a `Verdict-flip:` trailer.

## Verdict flip (R3-05 review #2)

Content-only binding twins now fail closed at `binding_not_identity_flow`. In these twins the self-read only gains
the victim's content: `{workspace:null}` becomes a populated workspace, or `{items:[]}` gains a post. That covers the
K4 workspace-invite TP, the feed-shaped OAuth-callback twins, and the `{target, grant}` subscribe twin. Each is
wire-identical, apart from wording, to a follow that carries a client nonce. The clean twins keep confirming once
their self-read displaces the attacker's identity (`/me`, current workspace). Every rejecting pin keeps its code.
New rejecting pin: `r305-c55k2-identity-binding-content-only-displacement-fp` (nested, appearing-only and third-party
root displacement under a follow with a client mutation id).

## Pins

- `tests/kernel-identity-binding-structural-custody.test.ts` (<1s, `$0`).
- Rejecting FP corpus `c55-k2-identity-binding-untargeted-binding-fp`, which covers:
  - an argument-free refresh write;
  - an argument-free GET on a binding-vocabulary route that the retired `BINDING_RE` admitted;
  - TP twins: a wording-free route with a wire argument, and an argument-free step minting the rotated session.

## Follow-ups (outside this lease)

- `oracle-spec-registry.ts`: add an `identity_binding` alias and a `selector_free_self_read` mode row (roles
  `baseline > probe > afterRead`, mint `victimCanary`) to the `auth_state_machine` route. Until then, identity-binding
  rounds are selected structurally from the host canary ledger under the existing modes.
- `tests/kernel-m6a-k4-identity-binding.test.ts` `FP(f3)`: the reason text changed (the code is stable). Rename the
  test title from "non-identity op" to "argument-free binding step".

## R3-05 review #3: short / digit-free code hand-off

With the consent wordlists gone, only the cross-principal hand-off guard could veto a code that one principal was issued
and the other principal submitted. It only saw `artifacts`: token-shaped, >= 8 chars, >= 2 digits and >= 2 letters. Two
cases confirmed:

- A letters-only RFC 8628 device user code that the attacker was issued and the victim approved, in both
  `identity_binding` and `auth_state_machine`.
- A 6-char or digits-only join code that the victim was issued and the attacker submitted next to a client nonce.

`handedCode` is the shared reject-side primitive. It vetoes any submitted code-shaped leaf (`[\w-]{6,128}`) that the
other side was issued and the sender never was. `untracedArtifact` (the F accept gate) is not widened. Pin:
`r305-c55k2-identity-binding-short-code-handoff-fp`.

## R3-05 review #4: argument-free accept of an attacker-opened request

Without the consent wordlists, a non-attacker write with no untraced artifact counted as self-scoped. This held even
when it followed an attacker write. A bodyless or flag-only victim accept of a pending request that the attacker opened
earlier carries no wire target, because the server resolves the request from state. So a consented binding confirmed in
`identity_binding`, and the same wire shape passed the `auth_state_machine` consent loop.

`answersAttacker` is the shared reject-side primitive. A non-attacker act that does not surely precede every attacker
write or argument-carrying read may answer that request, whatever its wording. The host-ledger canary mint is the only
exemption. In `identity_binding` it runs after the hand-off guards, so their pins keep their codes. Pin:
`r305-c55k2-identity-binding-argument-free-accept-fp`; its TP twin puts the same victim write before any attacker act.

## Post-review `c55-k2-gate-repair-nested-tenant-envelope` (merge-gate repair #2): pinned, NOT closed

**Status:** `4a2c67b888f9` (nested branch) was retired by `12dbb275c` and the result reviewed in `e98d85f35` (R3-05 #6).

Merge-gate repair #2 lets a non-rotated F confirm through a nested self-read envelope (`{workspace: {...}}`). Besides
holding c and displacing an unseen non-victim identifier, the nested object must also swap the attacker's host-attested
tenant (control `tenant`) for the minted canary's tenant at one key, and the attacker tenant must be gone from R. Pin:
`r305-c55k2-nested-self-envelope-unattested-swap-fp`. It rejects 5 variants:

- no attested control tenant
- a swap to a third party's tenant
- the attacker tenant still in R
- the tenant swap and the identifier swap split across sibling objects
- different key paths in the control and in R

Its TP twin confirms. Mutation-checked: each guard is load-bearing for >= 1 variant.

**Open residual (blocks `Closes-post-review`).** A cross-tenant follow that carries a client mutation id still confirms
when the self-read's single feed item is tenant-labelled. The control has `{latest: {id, org_id: <attacker tenant>}}`
and R has `{latest: {id, org_id: <victim tenant>, body: c}}`. Apart from key names this matches the golden
`domain-claim-cross-org-join-tp` envelope, so no wording-free nested rule can reject the follow and keep that TP. main
rejects the follow (binding-route wordlist). Two ways to resolve it (human / kernel-reviewer call):

- Drop the nested branch, fail the golden TP closed, and add a `Verdict-flip:` (out of this lease:
  `tests/parity/golden-oss-transcripts/**`).
- Find a host-attested witness that the attacker credential's own scope changed (for example a host re-attested tenant
  on R).

## R3-05 review #5: nested self-read item displaced by a follow / open join (closes the residual above)

The reviewer confirmed the open residual: a cross-tenant follow carrying a client mutation id over a tenant-labelled
nested feed item, and a victim flag-only open-join / public-visibility write before the control followed by an opaque
attacker reference, both confirmed through the nested branch while main rejects both. Pin (reviewer):
`r305-c55k2-tenant-labelled-feed-item-follow-fp`.

Resolution (the first option above): `identityDisplaced` only reads the self-read root; the nested recursion and the
attested-tenant-swap gate are deleted. Any nested object holding c fails closed at `binding_not_identity_flow`, at any
depth, with or without an attested tenant swap. Author pin: `r305-c55k2-nested-self-read-item-fails-closed-fp`. It covers
a follow naming a victim address shown on the mint wire, an untraced DNS-name claim over a nested workspace envelope, and
a swap two levels deep, plus a root TP twin. The former nested TP twin of
`r305-c55k2-nested-self-envelope-unattested-swap-fp` now expects a rejection, and that pin gains a root TP twin.

Verdict flip: golden `domain-claim-cross-org-join-tp` shows the victim workspace only in a `{workspace: {...}}`
envelope, so it fails closed (`binding_not_identity_flow`). Its ledger entry returns to `requiredPrimitive: K4` with S4
blocking (`kernelReady` 25 -> 24), and its clean twin still rejects at `binding_not_successful`. It can be promoted again
once a host-attested witness exists that the attacker credential's own scope changed (for example a host re-attested
tenant on R).

## R3-05 review #6: rotation is no binding witness; the canary mint carries no consent

The independent reviewer found two `identity_binding` accept paths that main rejected through the retired wordlists.

- **Rotated F skipped every binding witness.** A rotated C' that F minted and R used confirmed with no untraced argument
  and no identity displacement. A rolling session re-issued on any write mints C' too, so a follow carrying a client
  mutation id or an argument-free session refresh confirmed over a self-read that only gained the victim's content. That
  content was a feed item, or a root field next to the attacker's own unchanged identity. Fix: C' stands in only for the
  untraced F argument. R's root identity must still be displaced (`identityDisplaced`) on both paths.
- **The canary mint skipped the consent scan.** The `hostMinted` exemption also waived `untracedArtifact` for the
  victim's mint write. An out-of-band principal address riding the mint body (a delegation grant) therefore confirmed.
  Fix: the mint is exempt only from the read / redirect shape and from `answersAttacker`. Its write body is still
  scanned; the minted c itself is never untraced.

Pin: `r305-c55k2-rolling-session-follow-fp` has 4 rejecting variants plus a root TP twin. The twin is an argument-free
rotating step after which `/me` swaps the attacker's identity for the victim's. Each rejecting variant confirms on the
pre-fix branch. No existing TP flips.

Advisory (not changed): `auth_state_machine` now treats an argument-free attacker GET in the B..R window as inert,
whatever its route wording. main confounded on action-verb GETs. This relies on RFC 9110 GET safety, so a server that
changes authorization state on an argument-free GET is outside the oracle's model.

## R3-05 review #7: a root latest-item read is no self-read without a host-attested victim self

The reviewer found that `identityDisplaced` accepted any root identifier swap from an unseen non-victim value to a
victim identifier. A selector-free root-shaped single-item read (latest post / top notification) does that after a
plain follow: the control shows the attacker's own latest item (or an unseen third party's), and R then shows the
followed victim's post. Its post id and author id are victim identifiers walked from the mint response. Three
wording-free variants that main rejects all confirmed. Pin (reviewer): `r305-c55k2-root-latest-item-follow-fp`.

Fix: the victim's displacing identity must be host-attested as the caller-resolved self of R's route. The host-ledger
mint of c must be an in-place update (PUT / PATCH, RFC 9110 target-state semantics) of R's exact selector-free REST
route. The mint response root must hold c and, at the displaced key, the very identifier R now shows. A create (POST)
on the route, an update of another route (an object by id), a mint root without that identifier, or a mint that nests
c all fail closed at `binding_not_identity_flow`. Non-REST transports fail closed, because one endpoint serves every
operation there, so route equality attests nothing. Author pin: `r305-c55k2-self-route-mint-witness-fp` has 4
rejecting variants plus a TP twin. Mutation-checked: each guard is load-bearing for exactly one variant.

TP impact: the golden `account-link-unverified-email-merge-tp` (victim `PATCH /api/v1/account`, attacker
`GET /api/v1/account`) still confirms. Synthetic TPs that minted c on a different route than R (`POST /workspaces`
then `/me/workspace`, `PATCH /me` then `/session`, `PATCH /ws/<id>` then `/account/ws`) now mint via an in-place
update of R's route. The nested-pin TP twins are reshaped the same way.

Model assumption (advisory, like the RFC 9110 GET-safety note above): a server whose selector-free route serves a
caller's PUT / PATCH but answers GET with another principal's object (for example, a followed principal's status) is
outside the oracle's model. Such a server breaks resource identity on that route.

## R3-05 review #8: a session context switch is no principal displacement

The reviewer found that the review #7 witness still let a selector-free route returning a session-scoped shared
context (current org / workspace / project) stand in for the caller's self. A member of several contexts who switches
its session's current context (F) sees R's root identifier swap from its own context id to the victim's context id,
which is walked from the mint response, while c sits in the shared context the victim updated in place. Three variants
that main rejects all confirmed: a switch by an id the attacker's own context list showed, by an out-of-band-known slug,
and by a token-shaped ref. The token-ref variant matches the `/me` TP twin on the wire apart from route wording. Pin
(reviewer): `r305-c55k2-session-context-switch-fp`.

Fix: the identifier that displaces R's self must be a **host-attested principal identity**, never a value walked from
the wire. `identityDisplaced` now also requires `attested(now)`. A value is attested when it is in the claim's victim
custody (`victimIdentifiers`: vault login identifier, JWT `sub`), or when its `attestPrincipalValue` digest is in
`attestedPrincipalDigests`. That field is the run fact log's auth custody (`HostFactLog.authCustody()`, bound from the
vault personas' login identifiers or the observed login JWT `sub`). The prove-host settlement forwards those digests;
when no custody is bound it passes `[]`, so the round fails closed at `binding_not_identity_flow`. Matching is exact, so
a case variant of the shown id is not attested. A context id is never a principal identity, so all three reviewer
variants reject. They also reject when custody of the victim principal is present.

Author pin: `r305-c55k2-attested-principal-displacement-fp`. Every rejecting variant carries host custody, so each
rejection follows from what custody attests, not from custody being absent:

- a workspace switch with the victim principal in plaintext custody;
- an org switch with both login digests bound;
- a `/me` swap whose custody attests only the attacker;
- custody that names a case variant of the shown id.

TP twins: the `/me` swap with login-custody digests, and the same swap with plaintext victim custody. Mutation check:
with `attested(now)` dropped, every rejecting variant in the reviewer pin, the author pin and the two flipped nested
cases confirms.

Verdict flips (all fail closed at `binding_not_identity_flow`; each was a root context swap with no principal identity):

- The TP twin `tp-root-self-read-attested-tenant-swap` of `r305-c55k2-nested-self-envelope-unattested-swap-fp` and of
  `r305-c55k2-nested-self-read-item-fails-closed-fp` is a root `/account/workspace` swap (`ws_m_*` -> `ws_a_*`). It is
  now the rejecting case `root-workspace-context-swap-without-principal-identity`. A new TP twin,
  `tp-root-principal-self-read-swap`, swaps the principal on `/account`.
- The synthetic K4 workspace-invite TP (`/me/workspace` swapping workspace ids) now expects a rejection. The metamorphic
  `k4-workspace-invite-binding` case now displaces the principal id. The K4 corpus discrimination twins
  (`displaceTenant`) now displace the victim principal instead of the workspace.
- Every other corpus or unit TP twin gains the victim's host custody (its JWT `sub`, the displaced id) in
  `victimIdentifiers`. Its shape is unchanged.

The metamorphic gate gains a `b:victim_principal_custody` ablation: emptying the custody flips every K4 TP. Golden
`account-link-unverified-email-merge-tp` (whose bindings carry the victim login email, which R now shows at `email`)
still confirms, and so do the out-of-lease K4 suites (`kernel-auth-state-machine`, `identity-binding-control-straddle`).

Audit: every other rejecting identity-binding corpus case still rejects with its pinned code when **every** victim wire
identifier is attested. Those rejections therefore do not depend on custody.

Open residual (advisory, model limit): a shared context whose root carries its owner's login identity at an identifier
key (for example an org `email` equal to the owner's login email) is still wire-identical to a principal self-read after
a context switch. The witness shows that R's root identity became the victim principal's host-attested identity. It
cannot show whether the route returns the caller or the caller's current context. Closing this would need a
session-principal witness bound to the credential (for example, a rotated C' whose attested `sub` is the victim's). The
attacker side of the swap (`was`) is still structural (seen on no non-attacker exchange), because out-of-lease callers
supply victim custody only.

## R3-05 review #9: shared-context root principal reference (closed in review)

The review #8 `attested(now)` gate checked _what_ displaces R's root, not _where_: `identityDisplaced` still admitted any
`*id` reference key. A shared current-org / workspace root carries an attested principal at a reference key (owner,
creator, or last editor right after the victim's own canary write), so a member's legitimate context switch swapped
`updatedById` / `ownerId` / `createdById` from the attacker's attested id to the victim's beside c and confirmed.
Fix (reviewer, minimal): only a principal key (`IDENT_KEYS`, never a `*id` reference) displaces. Pin
`r305-c55k2-shared-context-principal-ref-fp`: 3 rejecting variants (mutation-checked) and 3 TP twins (`/me` at `id`
under digests / custody, and at `userId` beside an unattested reference). The advisory residual above (an `IDENT_KEYS`
key such as an org `email` holding its owner's login identity) stays open as a model limit.

## R3-05 review #10: session-selected principal (pass, residual widened)

No defect beyond the open review #8 / #9 residual. That residual is wider than "an org `email` holding its owner's login
identity". Any selector-free route that returns a session-selected user object is wire-identical to a principal self-read
apart from route wording. Examples are a current-profile view, view-as or admin impersonation, and a delegate or household
account switch. In each, R's root principal key moves from the attacker's own identity to the victim's host-attested one
after a selection step. With a client nonce or a rotated session, and c in the victim's own profile, it still confirms.
The `attested(now)` and `IDENT_KEYS` gates cannot separate it, because the selected object _is_ the victim principal.
main rejects it only when the selection route's wording misses `BINDING_RE`. main confirms it when the wording matches
(for example an RFC 8693 `/token` act-as exchange), so the class is a pre-existing model limit, not a new one. Closing it
needs the session-principal witness named above. Pin `r305-c55k2-session-selected-principal-fp` holds the near-misses
that must keep rejecting: the attacker identity shown on a victim directory read, a traced selector, a canary write on
another route, and custody attesting another identifier. It also holds the `/me` TP twin.

## Post-merge review fix-forward (`pmr-0824aeea0bf1`, `pmr-30c6ef062d23`; `pmr-f1869044544c` open)

- `pmr-0824aeea0bf1` (R3): `submittedCodes` / `walkIdents` used an unregistered local `MAX_ITEMS` (64) / `MAX_DEPTH`
  (6) prefix, so the `handedCode` veto (`identity_binding` and `auth_state_machine`) never saw a code past array index 63. Both walks now run over the registered `walkJsonBounded` budget (no per-array prefix). If the budget runs out they
  fail closed: `handedCode` vetoes, `bindingTargets` marks every exchange as on target, and `victimIdentifiers` rejects
  with `json_walk_budget_exhausted` (`inconclusive`).
- `pmr-30c6ef062d23` (R6): an unbound fact log or unobserved / digest-free auth custody used to reach the kernel as an
  empty digest set. The kernel then refuted it as `binding_not_identity_flow`. The settlement now fails closed first,
  with `fact_log_unbound` (glue) or `principal_custody_unattested` (`inconclusive` host code).
- `pmr-f1869044544c` (R2, `IDENT_KEYS` principal-key gate in `identityDisplaced`): NOT closed. This needs a decision.
  We tried a rule that reads no key names ("whole-root displacement": every changed root value is c or a host-attested
  principal). It rejects the review #9 shared-context pins, but it also flips the pinned TPs whose `/me` root carries an
  unattested `id` beside the attested `email` (e.g. `r305-identity-binding-bh94-*` TP twins). The pinned TP
  `/me {id, email(attested), bio: c}` and the shared-context FP `/org {id, ownerEmail(attested), name: c}` are
  identical on the wire apart from key names. So no rule over (control, R, mint) that ignores key names keeps 0 FP
  without losing that TP class. The closure that ignores key names is the session-principal witness named in review
  #8 (a credential-bound attested `sub`). For opaque-session apps it turns every current TP into
  `confirmed: false`, and that coverage trade needs human sign-off.

## Residual Heuristic (Debt): IDENT_KEYS (pmr-f1869044544c)

- **Authority:** `DECISION: PMR-F1869044544C-IDENT-KEYS: a`. This closes the open `pmr-f1869044544c` item above as
  reviewed debt. No code or kernel file changes.
- **Scope:** `IDENT_KEYS` (`src/server/kernel/oracles/identity-binding.ts`, set at line 66) as the principal-key gate in
  single-read `identityDisplaced` (around line 357).
- **Why kept:** two independent workers showed that the single-read `/me {id, email, bio: c}` TP and the review #9 FP
  `/current-org {id, ownerEmail, name: c}` have wire-identical value transitions on every key. No rule that ignores key
  names can separate them. `IDENT_KEYS` only narrows: it can only veto a displacement, never confirm one. That means
  0.0% FP risk. The cost is false negatives on identity keys that are not listed (for example `principal`).
- **Deletion trigger:** retire `IDENT_KEYS` and single-read `identityDisplaced` together once a multi-session,
  login-attested identity witness replaces the 15 single-read corpus fixtures. That witness is the credential-bound
  session-principal `sub` named in review #8.
