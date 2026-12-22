# frozen_string_literal: true

# 1.4.0 — the MCP endpoint's way into the ONE tool path of the REST tool endpoint.
#
# ToolGateway.call runs DiscourseAiConnect#gateway_tool_call on the current request: the same run_tool as
# POST /api/ai-connect/v1/tools/:tool (Bearer from the Authorization header, user block, tool exists, scope, per-token
# rate limit, runtime signature, then the module: validation → confirmation gate + grants → the tool's own checks as the
# token owner through Discourse's Guardian) plus the audit row — with channel "mcp" instead of "rest". Nothing here
# decides permissions.
module ToolGateway
  module_function

  # @return [Hash] { status:, body: (parsed JSON or raw), headers: {}, audit_id: }
  def call(app, tool_name, args, channel)
    app.gateway_tool_call(tool_name.to_s, args, channel)
  end
end
