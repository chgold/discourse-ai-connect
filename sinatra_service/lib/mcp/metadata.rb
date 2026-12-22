# frozen_string_literal: true

require 'uri'

# 1.4.0 — native remote MCP endpoint (servio-mcp-v1): URLs, OAuth discovery documents, switches.
#
# - MCP endpoint (the address a user pastes into Claude / ChatGPT / n8n): {forum}/api/aiconnect-mcp
# - Protected Resource Metadata (RFC 9728): {forum}/api/ai-connect/mcp/.well-known/oauth-protected-resource
#   (also answered at {endpoint}/.well-known/oauth-protected-resource where the web server routes it to the bridge)
# - Issuer: {forum}/api/ai-connect/oauth; metadata (RFC 8414, OIDC shape) at {issuer}/.well-known/oauth-authorization-server
#   and {issuer}/.well-known/openid-configuration; token endpoint {forum}/api/ai-connect/token; revocation
#   {forum}/api/ai-connect/revoke; authorization endpoint {forum}/oauth/authorize (the consent runs in Discourse).
# Every one of these sits under a path the standard reverse-proxy setup already sends to the bridge.
# Switches (bridge .env): AICONNECT_MCP_ENABLED (default on), AICONNECT_MCP_CIMD (default on), AICONNECT_MCP_CIMD_HOSTS,
# AICONNECT_MCP_ORIGINS (comma / space separated lists). Spec: NATIVE-MCP-ENDPOINT-SPEC.md §2, §4.
module McpMetadata
  SCOPES = %w[read write delete].freeze

  module_function

  def flag(name, default)
    v = ENV[name].to_s.strip
    return default if v.empty?

    !v.match?(/\A(0|false|off|no)\z/i)
  end

  def list(name)
    ENV[name].to_s.split(/[\s,]+/).map { |s| s.strip.downcase.sub(%r{/+\z}, '') }.reject(&:empty?).uniq
  end

  def enabled?
    flag('AICONNECT_MCP_ENABLED', true)
  end

  def cimd_enabled?
    enabled? && flag('AICONNECT_MCP_CIMD', true)
  end

  def site_name
    n = ENV['DISCOURSE_SITE_NAME'].to_s.strip
    n.empty? ? 'Discourse' : n
  end

  def base
    ENV.fetch('DISCOURSE_AI_CONNECT_URL', 'http://localhost:8086').sub(%r{/+\z}, '')
  end

  def endpoint_url = "#{base}/api/aiconnect-mcp"
  def prm_url = "#{base}/api/ai-connect/mcp/.well-known/oauth-protected-resource"
  def issuer = "#{base}/api/ai-connect/oauth"

  def protected_resource
    {
      resource: endpoint_url,
      authorization_servers: [issuer],
      scopes_supported: SCOPES,
      bearer_methods_supported: ['header'],
      resource_name: "Goldnat AI Connect — #{site_name}",
      resource_documentation: 'https://plugins.goldnat.ai/discourse/guide'
    }
  end

  def authorization_server
    {
      issuer: issuer,
      authorization_endpoint: "#{base}/oauth/authorize",
      token_endpoint: "#{base}/api/ai-connect/token",
      revocation_endpoint: "#{base}/api/ai-connect/revoke",
      response_types_supported: ['code'],
      response_modes_supported: ['query'],
      grant_types_supported: %w[authorization_code refresh_token],
      code_challenge_methods_supported: ['S256'],
      token_endpoint_auth_methods_supported: %w[none client_secret_basic client_secret_post],
      revocation_endpoint_auth_methods_supported: ['none'],
      scopes_supported: SCOPES,
      client_id_metadata_document_supported: cimd_enabled?,
      authorization_response_iss_parameter_supported: true,
      service_documentation: 'https://plugins.goldnat.ai/discourse/guide',
      # OIDC discovery parsers require these three; no ID token is ever issued ("openid" is not a scope).
      jwks_uri: "#{issuer}/jwks",
      subject_types_supported: ['public'],
      id_token_signing_alg_values_supported: ['RS256']
    }
  end

  def normalise_url(url)
    u = URI.parse(url.to_s)
    return nil unless u.is_a?(URI::HTTP) && u.host && u.fragment.nil?

    "#{u.scheme.downcase}://#{u.host.downcase}#{u.port == u.default_port ? '' : ":#{u.port}"}#{u.path.to_s.sub(%r{/+\z}, '')}#{u.query ? "?#{u.query}" : ''}"
  rescue URI::Error
    nil
  end

  # RFC 8707: is the resource this forum (its MCP endpoint or base URL)? Empty = not sent = fine.
  def resource_allowed?(resource)
    r = resource.to_s.strip
    return true if r.empty?

    given = normalise_url(r)
    return false unless given

    [endpoint_url, base, "#{base}/api"].any? { |u| normalise_url(u) == given }
  end

  def site_origin
    u = URI.parse(base)
    "#{u.scheme}://#{u.host}#{u.port == u.default_port ? '' : ":#{u.port}"}".downcase
  rescue URI::Error
    ''
  end

  # DNS-rebinding guard: the forum's own origin, or one on the admin's list.
  def origin_allowed?(origin)
    o = origin.to_s.strip.downcase.sub(%r{/+\z}, '')
    return true if o.empty?

    (list('AICONNECT_MCP_ORIGINS') + [site_origin]).include?(o)
  end

  def manifest_block(versions)
    { endpoint: endpoint_url, protocol_versions: versions, protected_resource_metadata: prm_url, issuer: issuer }
  end
end
