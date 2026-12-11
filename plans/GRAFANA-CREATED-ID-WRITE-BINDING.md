# GRAFANA-CREATED-ID-WRITE-BINDING

Gate-2 Wave-3 autopsy: 22x `tenancy_canary/victim_object_binding_missing` (15 write/delete + 7 read). The
victim create returns `{id, uid}` without echoing the canary, the probe addresses the created `uid` by exact
path segment, and the victim before-read record carries `uid` (not in the innermost-walk `ID_KEY_RE`), so no
victim id was bound. The W10 created-id fallback (`createdObjectIdForProbe`) only ran in `read` mode, where the
anchor is the create itself; in `write`/`delete` mode the anchor is the before-read and the create is the mint.
Scope: the 15 write/delete rejections. The 7 read rejections already reach the fallback and are not addressed here.

## Change (R3-05 kernel lane)

`tenancy-created-id.ts`:

- `createdObjectBinding(graph, mintKey, input)` returns `{id, holds}` or null. It is the single W10
  created-id entry point:
  - `read`: the mint is the anchor create, and the id is `createdObjectIdForProbe`. This is unchanged
    behaviour, because in read mode `mintedFactKey` is the anchor key.
  - `write`/`delete`: the mint's created id binds only when all hold:
    - the mint is the same persona + tenant as the before-read, and precedes it;
    - the before-read is a read on the exact probe path (query-free, no fragment);
    - the id is the LAST path segment and occurs once there (directly after the created collection
      segment, per `createdObjectIdForProbe`); sub-resource tails stay on S6 `createdParentSubresourceId`;
    - `targetsExactObject(before, id, strict)`;
    - the before-read record holds the id and the victim canary.
- `holds(fact, id, canary)` (private `createdRecordHolds`): the id must equal the bound id, and the record must
  be a plain-object root whose own `id|uid|uuid` scalar equals it. A `<collection>` + `id|uid|uuid` key counts
  only when the record has no plain own id. The canary must be in the stripped data subtree.

`tenancy-canary.ts` (wiring only, `canaryCore` net 0 lines):

- `made` is computed only when the claim is not peer, not unauth, and S6 `subId` is null;
- `victimId = innermost walk ?? subId ?? made.id`;
- in write mode, the after-read may bind the mutation canary through `made.holds`. Before this change only
  `objectBoundCanary` could bind it, and that helper does not recognise `uid`;
- delete keeps `victimCanaryDeleted`. The anchor still needs the victim canary in the before-read data.

Every other gate is unchanged: public veto, boundary witness, denied control, anti-reflection, intervening
mutation/grant, and the prior-run grant veto.

## Pins

- `tests/tenancy-canary-created-id.test.ts`:
  - confirmed: write and delete (`uid`, and `<collection>Uid`-only records);
  - clean twins: a caller-scoped write, a foreign after-read record, a non-deleting delete and a public route
    all reject;
  - unbound (`victim_object_binding_missing`) in both modes: collection path, mismatched id,
    superstring/prefix segment, dot segment, query, nested item, before-read on another path, root id
    missing, conflicting plain root id, before-read is a mutation, same-tenant peer create, bearer `key`;
  - each new guard was mutation-checked: removing it flips at least one twin.
- Corpus FP `r3-05-tenancy-created-id-write-foreign-record-fp`: the readback's own `uid` differs and the
  created uid appears only as `folderUid`. Without plain-id precedence this case confirms; with it, it rejects.
