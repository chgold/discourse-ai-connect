# frozen_string_literal: true

# name: discourse-ai-connect
# about: Lets AI agents (Claude, ChatGPT, Gemini, etc.) search and read your Discourse forum with OAuth 2.0, as the user who approved them.
# version: 1.4.0
# authors: Chen Gold-Tovi (chgold)
# url: https://github.com/chgold/discourse-ai-connect
# required_version: 2.7.0

enabled_site_setting :ai_connect_enabled

register_asset 'stylesheets/ai-connect.scss'
register_svg_icon 'key'

after_initialize do
  module ::AiConnect
    PLUGIN_NAME = 'discourse-ai-connect'

    class Engine < ::Rails::Engine
      engine_name PLUGIN_NAME
      isolate_namespace AiConnect
    end
  end

  require_relative 'lib/ai_connect/bridge_client'
  require_relative 'lib/ai_connect/proxy_controller'

  Discourse::Application.routes.append do
    mount ::AiConnect::Engine, at: '/ai-connect-plugin'
  end

  AiConnect::Engine.routes.draw do
    # Core
    get  '/'                  => 'proxy#info'
    get  '/manifest'          => 'proxy#manifest'
    get  '/authorize'         => 'proxy#authorize'
    post '/authorize'         => 'proxy#handle_consent'
    post '/generate-token'    => 'proxy#generate_token'

    # User token management (authenticated user sees/revokes their own tokens)
    get    '/tokens'                  => 'proxy#user_tokens'
    delete '/tokens/:prefix'          => 'proxy#revoke_user_token',       constraints: { prefix: /[^\/]+/ }
    post   '/tokens/bulk-revoke'      => 'proxy#bulk_revoke_user_tokens'

    # AI actions waiting for the user's confirmation (user-confirm-v1 1.2.7, v2 1.3.0) — session + CSRF only
    get  '/ai-actions'                     => 'proxy#ai_actions'
    post '/ai-actions/decide'              => 'proxy#ai_actions_decide'
    post '/ai-actions/autonomy/revoke'     => 'proxy#ai_actions_revoke_autonomy'
    get  '/ai-actions/permissions'         => 'proxy#ai_actions_permissions'
    post '/ai-actions/permissions/revoke'  => 'proxy#ai_actions_permissions_revoke'
    post '/ai-actions/permissions/new'     => 'proxy#ai_actions_permissions_new'
    get  '/ai-actions/grant-request'       => 'proxy#ai_actions_grant_request'
    post '/ai-actions/grant-request'       => 'proxy#ai_actions_grant_request_decide'
    get  '/ai-actions/admin'               => 'proxy#ai_actions_admin'
    # 1.4.0: Approved apps (n8n and other OAuth clients) + the MCP address — administrators
    get  '/ai-apps'                        => 'proxy#ai_apps'
    post '/ai-apps'                        => 'proxy#ai_apps_action'
    post '/ai-actions/admin'               => 'proxy#ai_actions_admin_action'

    # Bridge -> Discourse (shared secret, loopback): site settings + the member's rights for the confirmation flow,
    # and the notification on a new standing permission.
    get  '/internal/confirm-context'       => 'proxy#internal_confirm_context'
    post '/internal/grant-notification'    => 'proxy#internal_grant_notification'

    # Admin token management (Discourse admin only)
    get    '/admin/tokens'            => 'proxy#admin_tokens'
    delete '/admin/tokens/:prefix'    => 'proxy#admin_revoke_token',      constraints: { prefix: /[^\/]+/ }
    post   '/admin/tokens/bulk-revoke' => 'proxy#admin_bulk_revoke_tokens'
  end

  on(:user_logged_in) do |user|
    AiConnect::BridgeClient.notify_login(user.id) if SiteSetting.ai_connect_notify_login
  end

  # Add a tab to user preferences: /u/:username/preferences/ai-tokens
  # This is rendered client-side via the Ember.js route defined in the plugin assets.
  add_to_serializer(:user, :ai_connect_tokens_url) do
    "/ai-connect-plugin/tokens"
  end
end
