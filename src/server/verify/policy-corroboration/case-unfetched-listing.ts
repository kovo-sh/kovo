/**
 * What the case file says of the parent collection the host chose not to read as the actor: a host fact, so a reader never
 * takes the missing listing for one that lacked the probed object.
 */
import { normalizePathTemplate } from '../../core/url/path-shape.ts'
import { slugSafeParentCollectionOf } from '../coding-prove/choreography/path-parent.ts'
import type { KernelInputSnapshotV1 } from '../replay/kernel-input-snapshot.ts'

/** The route template of the probe's parent collection the host left unread (`null`: none was skipped). */
export function unfetchedListingOf({
  unfetchedListing,
  facts,
}: KernelInputSnapshotV1): string | null {
  const probe = facts.find(f => f.exchangeId === unfetchedListing?.probe)
  const parent = probe === undefined ? null : slugSafeParentCollectionOf(probe.path)
  return parent === null ? null : normalizePathTemplate(parent)
}

export const unfetchedListingLines = (template: string | undefined): readonly string[] =>
  template === undefined
    ? []
    : [
        '',
        `Parent collection listing GET ${template} was not fetched by the host (skipped: counterparty-scoped path).`,
      ]
