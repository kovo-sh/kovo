/**
 * Stage-1 white-box audit lane (C56 W0 M11a): brief-only prose, never a host-forced spawn. When source is mounted the
 * Root brief carries ONE line asking the Root to launch source-only `audit` workers in the same fan-out turn as its
 * `verify` workers (concurrent, never a gate before them and never instead of them), slicing their areas from the
 * `$0` structural index on the run-shared plane and writing each audit brief's hand-offs itself: every concrete lead
 * through `kovo-board lead` (delivered to every sibling worker and the Root) and the area dossier as `kovo-board fact`
 * lines (durably mirrored into the plane's shared-facts file for every worker). The audit worker's own scope stays in
 * its `child_audit` head only (never repeated by the host in a sub-worker brief).
 *
 * A pure render over pointers: zero inline index bytes, zero KV-prefix mutation (the line is part of the Root brief
 * rendered once at boot), zero counts or caps — the Root decides how many audit workers, if any, the live budget affords.
 */
import { STRUCTURAL_INDEX_DOC } from '../../discovery/stage1-structural-index.ts'
import { KOVO_SHARED_DIR, SHARED_FACTS_FILE } from './shared-plane-readme.ts'

/** The Root brief's white-box audit lane line (rendered only when a source mount exists). */
export const STAGE1_AUDIT_LANE_LINE =
  'White-box audit lane (source mounted): in the SAME fan-out turn as your verify workers, also spawn audit ' +
  'workers (mode=audit) on disjoint source slices — concurrently, never instead of verify workers and never as a ' +
  `step before them. Slice their areas from ${KOVO_SHARED_DIR}/${STRUCTURAL_INDEX_DOC} ` +
  `(jq -c 'select(.kind == "route") | [.method, .pathTemplate, .declaredAt, .handlerAt]'; kind spec / schema rows ` +
  `name the declaring spec and schema documents) and ${KOVO_SHARED_DIR}/repo-files.txt. In each audit brief ask ` +
  'for every concrete lead via kovo-board lead <targetArea> <text> (it reaches every sibling worker and you) and the ' +
  `area dossier as kovo-board fact lines (mirrored at ${KOVO_SHARED_DIR}/${SHARED_FACTS_FILE}); route each lead to ` +
  'a verify worker for live proof.'
