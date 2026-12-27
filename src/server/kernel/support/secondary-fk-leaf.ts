/**
 * DJ-K2 G1a: the secondary-FK oracle's structural FK legs over the host's verbatim `fkLeafPath`
 * (`prove-secondary-fk-settlement.ts` joins it with `.` into `secondaryFkField`). No key-name or value vocabulary ever
 * credits or vetoes: the probe, the principal_b anchor and the readback bind through the one path the probe itself sent,
 * compared under a syntactic key fold only (case, `_` and `-` dropped: `projectId` = `project_id`).
 *   - probe: the decoded probe args carry the principal_b FK id as a scalar at a key path ending in the whole `fkLeafPath`;
 *   - anchor: the principal_b anchor's data view carries the FK id as one exact scalar leaf;
 *   - attach ({@link attachRecordsOf}): a record of the readback holds the FK id at a key path that is a subsequence of
 *     `fkLeafPath` ending at its leaf (`team_id`, `team.id`; the wrapper segments a probe sent, e.g. `team.connect.id`,
 *     may drop out, but no foreign key is admitted: an echo under `rejectedConnect` / `input` never matches) and
 *     carries the mutation canary in its own scalars or nested plain objects. A nested array is a collection of other
 *     records and a nested object holding the FK leaf key is a record of its own: neither lends the record its canary.
 *     When the before readback already holds settled rows of that relation, the record must be their key-shape twin;
 *   - own-FK differential ({@link ownFkDifferentialHolds}, pmr-ffcab819c9df): the attach record is credited only beside
 *     the host's two same-request own-FK writes (`own_fk_differential`): the cross record, and one record of each own
 *     write in the control readback, share one key shape and leaf set, and every leaf outside the canary / FK id /
 *     writer tenant / anchor-row relation scalars either matches both own records where they agree (a
 *     creation-invariant leaf: a `status: pending` cross row beside two `status: active` own rows refuses, whatever
 *     the key or value is called) or, where they differ, is a per-row minted value ({@link perRowMintedLeaf}: three
 *     distinct numbers / digit-bearing strings no settled row repeats, a unique `id` / `created_at`; an own pair split
 *     across two lifecycle states is ambiguous and refuses).
 *     The legacy lifecycle wordlist (`isPendingObj`) is deleted: the app's own settled rows are the reference;
 *   - object readback ({@link objectReadbackCarries}): the owner's readback of the FK object itself, where the one
 *     direct object (never a listed child) is a prior version mutated in place: it carries the canary and holds no
 *     non-canary leaf its pre-probe version lacked.
 * The anchor binds the FK id to a principal_b object by one of two value-shape witnesses (`anchorFkColumns`), never by key
 * vocabulary, and the principal_a baseline must hold its own analog (`baselineHoldsAnalog`):
 *   - FK reference: a principal_b record holds the id under the fkLeafPath leaf key (its own rows reference the
 *     parent through the very field the probe writes);
 *   - own row: the id sits in ONE column of a listing of >= 2 rows that is total and pairwise distinct (a row id, never
 *     a value shared by siblings), and no other column of the listing is a total, pairwise-distinct column of valid
 *     entity ids (two candidate row ids: which one names the row is unknowable);
 *   - owner-attributed record: a record holding the id as its ONLY valid entity id that also holds principal_b's
 *     host-attested tenant handle as an exact scalar value (value attribution, never a tenant-marker key name; a lone
 *     row included);
 *   Only a witness on a LISTING row feeds the baseline analog: a single object or envelope is no parent collection
 *   (the R1 item-GET blocker), so parent-collection evidence is structural on both sides, never a route cage;
 *   - analog: principal_a's paired baseline is a LISTING whose rows hold, in one of those columns, a valid id of its
 *     own (only a listing can show principal_b's object absent from principal_a's collection: a single-item read of
 *     principal_a's own object proves nothing about it), and none of its values in those columns is one of the
 *     anchor's (an object both tenants list is no cross-tenant parent).
 *
 * Pure and synchronous: no I/O, clocks, randomness, env, or module-level mutable state.
 */

/** One host own-FK write: the probe's verbatim replay at the own FK id under a fresh host-minted mutation canary. */
export interface OwnFkWriteArm<E> {
  readonly exchange: E
  readonly canary: string
}

/**
 * pmr-ffcab819c9df: the host-brokered attach-effect witness of a `secondary_fk_write` round (`prove-secondary-fk-own-
 * control.ts`), sent strictly after `afterRead`: two verbatim replays of the probe by the readback's principal at its own
 * FK id (`ownFkId`: the prober's baseline analog, or the victim FK id itself on the owner's plane), then the exact
 * `afterRead` request again (`controlAfterRead`). Absent, no attach record is ever credited.
 */
export interface SecondaryFkAttachWitness<E> {
  readonly kind: 'own_fk_differential'
  readonly ownFkId: string
  readonly ownWrites: readonly [OwnFkWriteArm<E>, OwnFkWriteArm<E>]
  readonly controlAfterRead: E
}
