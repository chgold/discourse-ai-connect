# frozen_string_literal: true

module ManifestController
  BASE_URL = ENV.fetch('DISCOURSE_AI_CONNECT_URL', 'http://localhost:8086')

  def self.get(registry: nil, scope: 'read write')
    registry ||= DiscourseAiConnect.settings.module_registry
    payload = {
      schema_version:  '1.0',
      name:            'discourse-plugin',
      version:         DiscourseAiConnect::PLUGIN_VERSION,
      description:     'AI Connect for Discourse — search, read and participate in community discussions via AI agents',
      api_version:     'v1',
      capabilities:    { tools: true, resources: false, prompts: false },
      server:          { url: "#{BASE_URL}/api/ai-connect/v1", description: 'Tool endpoint base' },
      auth: {
        type:                   'oauth2',
        flow:                   'authorization_code',
        pkce_required:          true,
        code_challenge_method:  'S256',
        authorization_url:      "#{BASE_URL}/oauth/authorize",
        token_url:              "#{BASE_URL}/api/ai-connect/token",
        revocation_url:         "#{BASE_URL}/api/ai-connect/revoke",
        scopes: { read: 'Read topics and posts', write: 'Create topics and replies (Pro)', delete: 'Delete content (Pro)' },
        registered_clients:     DB.registered_clients_map,
      },
      tools: registry.all_tools(scope: scope),
    }

    # 1.4.0: the native remote MCP endpoint (servio-mcp-v1)
    payload[:mcp] = McpMetadata.manifest_block([McpServer::MODERN_VERSION, *McpServer::LEGACY_VERSIONS]) if defined?(McpServer) && McpMetadata.enabled?

    # user-confirm-v1 (1.2.7): advertised only when a loaded tool declares confirmation (the Pro package).
    if defined?(AiConnect::Confirmation) && (block = AiConnect::Confirmation.manifest_block(payload[:tools]))
      payload[:capabilities][:confirmation] = true
      payload[:confirmation] = block
      payload[:instructions] = AiConnect::Confirmation::INSTRUCTIONS
    end

    if registry.respond_to?(:brief_metrics)
      metrics = registry.brief_metrics
      lists = registry.respond_to?(:brief_lists) ? registry.brief_lists : []
      if !metrics.empty? || !lists.empty?
        brief = {}
        brief[:metrics] = metrics unless metrics.empty?
        brief[:lists] = lists unless lists.empty?
        payload[:brief] = brief
      end
    end

    payload
  end
end
