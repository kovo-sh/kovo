class DocumentsController < ApplicationController
  before_action :require_admin, only: :update
  before_action :set_document

  def show
    render json: @document
  end

  def update
    @document.update!(params.permit(:title, :body, :summary, :retention_days))
    render json: @document
  end

  def summary
    @document.update!(params.permit(:summary))
    render json: @document.slice(:id, :summary)
  end

  private

  def set_document
    @document = current_user.org.documents.find(params[:id])
  end
end
