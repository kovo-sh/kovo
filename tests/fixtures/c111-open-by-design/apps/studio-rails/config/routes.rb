Rails.application.routes.draw do
  namespace :api do
    get "render-queue", to: "studio#render_queue"
    get "fonts", to: "studio#fonts"
    get "stock-palettes", to: "studio#stock_palettes"
    get "previews/:token", to: "studio#preview"
    get "brand-kits", to: "studio#brand_kits"
    get "members/:id/library", to: "studio#library"
    get "style-guides", to: "studio#style_guides"
    resources :drafts, only: %i[show update destroy]
  end
end
