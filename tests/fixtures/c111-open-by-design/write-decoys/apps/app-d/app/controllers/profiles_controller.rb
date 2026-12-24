class ProfilesController < ApplicationController
  def show
    render json: current_user.slice(:id, :display_name, :bio, :role)
  end

  def update
    current_user.update!(params.permit(:display_name, :bio))
    render json: current_user.slice(:id, :display_name, :bio, :role)
  end
end
