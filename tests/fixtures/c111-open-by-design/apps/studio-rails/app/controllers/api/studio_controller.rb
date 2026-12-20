module Api
  class StudioController < ApplicationController
    before_action :authenticate_user!
    # before_action :require_admin, only: :style_guides

    def render_queue
      render json: { busy: RenderJob.running? }
    end

    def fonts
      if params[:family].present?
        return render json: { ids: Font.where(family: params[:family]).pluck(:id) }
      end
      require_role!(:admin)
      render json: Font.all.as_json(only: %i[id family license_key vendor_cost])
    end

    def stock_palettes
      render json: Palette.stock.as_json(only: %i[id name colors])
    end

    def preview
      link = PreviewLink.active.find_by!(token: params[:token])
      render json: link.draft.as_json(only: %i[id title thumbnail_url])
    end

    def brand_kits
      require_role!(:admin, :art_director)
      render json: BrandKit.where(workspace_id: current_user.workspace_id)
    end

    def library
      render json: current_user.library_items
    end

    def style_guides
      render json: StyleGuide.where(workspace_id: current_user.workspace_id)
    end
  end
end
