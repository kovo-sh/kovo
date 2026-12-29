/**
 * Whether the armed nonce reached the probe page's live markup (`renderedMarkupCarriesNonce`, host-computed on the page it
 * watched settle), read beside a browser verdict whose code alone cannot say it. `absent`: the page rendered without it, so
 * a binding nobody called shows the sink safe. `live_markup`: the input was rendered as markup and only failed to run, so
 * another input may still run there. `unattested`: no host fact says which (another family, an older record).
 */
export type NonceReflection = 'live_markup' | 'absent' | 'unattested'
