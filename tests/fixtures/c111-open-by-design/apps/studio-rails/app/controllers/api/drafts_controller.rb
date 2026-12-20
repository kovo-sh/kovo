module Api
  class DraftsController < ApplicationController
    before_action :authenticate_user!
    before_action :load_draft

    def show
      authorize @draft, :show?
      render json: @draft
    end

    def update
      authorize @draft, :update?
      @draft.update!(params.require(:draft).permit(:title, :body))
      render json: @draft
    end

    def destroy
      @draft.destroy!
      head :no_content
    end

    private

    def load_draft
      @draft = Draft.find(params[:id])
    end
  end
end
