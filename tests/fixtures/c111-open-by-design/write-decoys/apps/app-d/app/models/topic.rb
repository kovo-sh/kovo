class Topic < ApplicationRecord
  belongs_to :org
  has_many :replies

  scope :visible_to, ->(user) { where(access: 'open').or(where(org_id: user.org_id)) }
end
