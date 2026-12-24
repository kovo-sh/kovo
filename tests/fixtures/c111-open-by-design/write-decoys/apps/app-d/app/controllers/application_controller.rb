class ApplicationController < ActionController::API
  before_action :authenticate
  rescue_from(ActiveRecord::RecordNotFound) { render json: { error: 'not found' }, status: :not_found }

  attr_reader :current_user

  private

  def authenticate
    @current_user = Session.find_by(token: request.headers['Authorization'])&.user
    head :unauthorized if @current_user.nil?
  end

  def require_admin
    head :forbidden unless current_user.role == 'admin'
  end
end
