/**
 * The registered wall-clock budget of one pre-enqueue remote run (the post-job lease covers the whole fanout). A leaf
 * module (no imports) so light callers such as the deliverable checker (cutover-manifest-check.mts) reuse the one
 * budget without loading the pool / gate transport graph; gate-batch-dispatch.mts re-exports it.
 */
export const PRE_ENQUEUE_REMOTE_TIMEOUT_MS = 20 * 60_000
