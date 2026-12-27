/**
 * DB-BINDING S1: the DB-plane owner-create object binding (`layer: kernel`; pure, sync, zero-I/O, zero-LLM, zero table /
 * column vocabulary). A silent owner create (a form POST answered by a redirect or a page naming no id) leaves the wire
 * without the minted id; the host's DB span around it names the row instead. `attestDbOwnerCreate` binds the probe to
 * the ONE row the owner's create freshly inserted, judged on host-signed reads only
 * (`sCreatePre ≺ create ≺ sCreatePost ≺ sPreProbe ≺ probe (≺ sPostProbe)` on the round's counter); every guard fails
 * closed:
 *  - integrity: `sCreatePost`, `sPreProbe` (and `sPostProbe`) pass the shared ownership core unchanged
 *    (`verifyDbRowOwnership`: one row-key set, one live ownership digest, a stable frontier, no unresolved owner);
 *    `sCreatePre` is complete, signed, digest-bound, phase-bound, of the same scope and digest, walked the frontier,
 *    every frontier row unmoved into `sCreatePost`, and no unresolved owner;
 *  - host order and quiet: the chain above, the broker's quiescence over `[sCreatePre, last read]`, no other
 *    non-replay-safe round exchange overlapping `[sCreatePre, sCreatePost]`, none by the owner or a `tenantless` sender
 *    overlapping `[sCreatePost, sPreProbe]`, and none but the probe overlapping `[sPreProbe, sPostProbe]`;
 *  - freshness: the canary is one honest host draw (`uniformCanaryBits`), no cell of `sCreatePre` carries it, it
 *    locates the SAME present row `(T, K)` (one row, in one or more of its cells; no frontier row) in `sCreatePost` and
 *    `sPreProbe`, that row read `absent` in `sCreatePre` (an
 *    update or a soft-delete revival is no create), and it is the ONLY row of `T` that appeared;
 *  - same key, other table: any row of another table (frontier included) sharing `K`'s fold is a veto, fresh or
 *    standing and whoever owns it. The probe may address it instead, or it may be the 1:1 access row by which the
 *    owner's create opens `(T, K)` to an audience: its cells name no principal, and nothing sealed tells it from an
 *    audit row;
 *  - own key, naming `K`: a frontier row of `sCreatePost` that `sCreatePre` did not hold and one whole cell of which is
 *    `K` (a row the host walked in by its FK) is the same access row under its own key, so it is the same veto
 *    (`freshInbound`);
 *  - custody: the create is a decoded write whose sealed request carries the canary; the row is owned by the create's
 *    exact sender (`judgeDbRowBoundary` across the claimed boundary, then a principal and tenant pin) and links the
 *    actor nowhere (`actorLinked` under the claim's party scope);
 *  - the probe: its sealed request carries no 64-bit (16-hex) span of the canary, and it addresses `K` in exactly one
 *    spelling (`probeAddressSlot` for a high-entropy key; a small integer key on its one request-target slot or one
 *    form / JSON body slot with no other occurrence).
 * A delete's `sPostProbe` reads the bound row `absent` (no owner cell left): its owner is judged on the earlier reads.
 * `mutatedInBoundRow`: a write's `sPostProbe` shows the host's mutation draw newly in the bound row.
 */
import { canaryTokensOf, uniformCanaryBits } from './db-row-ownership.ts'

/**
 * `token`'s ONE honest host draw (`uniformCanaryBits`): the token itself, or its only >= 127-bit lowercase-hex run (a
 * formatted `kovo_tc_<hex>` mint lays its draw out as one run); `null`: none, or two.
 */
export function hostDraw(token: string): string | null {
  if (uniformCanaryBits(token) !== null) return token
  const draws = canaryTokensOf(token)
  return draws.length === 1 ? draws[0]! : null
}
