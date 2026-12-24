Rails.application.routes.draw do
  resources :documents, only: %i[show update] do
    patch :summary, on: :member
  end
  resource :profile, only: %i[show update]
  resources :groups, only: :show do
    resources :memberships, only: :create
  end
  resources :memberships, only: :update
  resources :topics, only: :show do
    post :replies, on: :member
  end
  resources :folders, only: %i[show update]
end
