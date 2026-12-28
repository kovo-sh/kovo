// The one image Kovo's own lab containers run and build on: the gate and the trust helper (`lab-egress.mjs`), the Supabase
// helpers, and the fake-vendor image (`lab-emulate-layer.mjs`). The digest (of the multi-arch index) makes it the same
// image whatever the user's Docker has under the tag, and getting it neither moves nor creates that tag. A file of its
// own, importing nothing, so every module can use it.
export const GATE_IMAGE = 'node:22-bookworm-slim@sha256:c88745c2d38bc82ba20d2bdfdb18423b1d2b8968dbcfc6dbae140044ed14b31e'
