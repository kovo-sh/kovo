/**
 * Who may answer for one lab fork at the run's canary relay (`layer: core`, types only). `attested`: the full 64-hex
 * engine ids of the fork's app container and of its copies of the app's sibling services, as the host's engine reports
 * them; never its cloned databases, a proxy, the sinkhole, the browser or the runner. `unattributed`: nothing the fork
 * sends out passes a sink of the host that names its sender, so the silence of its callbacks says nothing.
 */
export type ForkOobPeers =
  | { readonly kind: 'attested'; readonly containerIds: ReadonlySet<string> }
  | { readonly kind: 'unattributed'; readonly reason: 'no_egress_sink' }
