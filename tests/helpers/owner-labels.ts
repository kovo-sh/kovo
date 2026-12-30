/**
 * The owner labels of what a Docker test creates: container, network or volume. They name this process, so that the sweep
 * of the Docker lane (`scripts/lib/docker-owner-sweep.mts`) removes the thing once the process is gone, and only then: a
 * test that is stopped midway runs no clean-up of its own.
 *
 * `strangerOwned` for what the lab code under test meets as somebody else's (the app, its database, their network):
 * Kovo takes whatever carries a `dev.kovo.*` label for its own. `kovoOwned` for what stands in for a thing of Kovo's.
 * The sweep leaves a volume with `kovoOwned` alone: it could be a lab's data.
 * A container that belongs to a lab run has `labRunLabels` (`lab-run-labels.ts`), which names the owner too.
 */
import { KOVO_OWNER, ownerLabels, STRANGER_OWNER } from '../../scripts/lib/docker-owner-sweep.mts'

const args = (labels: Readonly<Record<string, string>>): string[] =>
  Object.entries(labels).flatMap(([key, value]) => ['--label', `${key}=${value}`])

/** For a Compose file or an engine request, which take labels as a map. */
export const strangerOwner: Readonly<Record<string, string>> = ownerLabels(STRANGER_OWNER)
/** `--label` arguments. */
export const strangerOwned: readonly string[] = args(strangerOwner)
export const kovoOwned: readonly string[] = args(ownerLabels(KOVO_OWNER))
