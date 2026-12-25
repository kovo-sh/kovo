/**
 * The base `kovo.prove` arm keys (`layer: verify`): each oracle projector maps the ones it reads onto its
 * kernel-generated intent keys (`sdkAliases`). Type only; the worker-facing SDK declaration is the coding swarm's.
 */
export type ProveBaseKey = 'probe' | 'control' | 'observe' | 'setup' | 'before' | 'after'
