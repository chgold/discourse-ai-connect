# frozen_string_literal: true

# 1.4.0 regression helper (CLI, the bridge's own database only): create / delete an Approved app.
#   ruby tests/app_helper.rb create "Name" "https://cb" "read write" confidential|public
#   ruby tests/app_helper.rb delete app-…
# Prints JSON. Used by tests/mcp_140_live.js; never touches Discourse itself.
require 'json'
require 'logger'
env_file = File.expand_path('../.env', __dir__)
File.readlines(env_file).each do |l|
  next unless (m = l.strip.match(/\A([A-Z0-9_]+)=(.*)\z/))

  ENV[m[1]] ||= m[2].delete_prefix('"').delete_suffix('"')
end
LOGGER = Logger.new(nil) unless defined?(LOGGER)
require_relative '../services/db'
require_relative '../lib/mcp/metadata'
require_relative '../lib/mcp/store'
require_relative '../lib/mcp/cimd'
require_relative '../lib/mcp/approved_apps'

cmd, a, b, c, d = ARGV
out = case cmd
      when 'create' then McpApprovedApps.create(a, [b], c.to_s.split(/\s+/), d == 'confidential', 0)
      when 'delete' then { revoked: McpApprovedApps.delete(a, 0) }
      else { error: 'usage' }
      end
puts JSON.generate(out)
