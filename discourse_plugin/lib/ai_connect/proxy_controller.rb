# frozen_string_literal: true

module AiConnect
  class ProxyController < ::ApplicationController
    requires_plugin AiConnect::PLUGIN_NAME

    PAGE_ACTIONS = %i[ai_actions ai_actions_decide ai_actions_revoke_autonomy ai_actions_permissions
                      ai_actions_permissions_revoke ai_actions_permissions_new ai_actions_grant_request
                      ai_actions_grant_request_decide ai_actions_admin ai_actions_admin_action ai_apps ai_apps_action].freeze
    # 1.4.0: every authorization parameter the bridge checks (resource = RFC 8707, a CIMD URL as client_id, …)
    AUTHORIZE_PARAMS = %i[client_id code_challenge code_challenge_method redirect_uri scope state resource response_type].freeze
    INTERNAL_ACTIONS = %i[internal_confirm_context internal_grant_notification].freeze

    skip_before_action :check_xhr, only: [:info, :manifest, :authorize, :handle_consent, *PAGE_ACTIONS, *INTERNAL_ACTIONS]
    # Bridge -> Discourse calls carry no session: they are authenticated by the shared proxy secret instead
    # (internal_secret!), never by a cookie, so CSRF does not apply to them.
    skip_before_action :verify_authenticity_token, only: INTERNAL_ACTIONS
    skip_before_action :redirect_to_login_if_required, only: INTERNAL_ACTIONS
    before_action :ensure_enabled

    def info
      result = BridgeClient.proxy(:get, '/ai-connect')
      render html: result[:body].to_s.html_safe, status: result[:status]
    rescue BridgeClient::BridgeError => e
      render plain: "AI Connect bridge unavailable: #{e.message}", status: 502
    end

    def manifest
      result = BridgeClient.proxy(:get, '/api/ai-connect/manifest')
      render json: result[:body], status: result[:status]
    rescue BridgeClient::BridgeError => e
      render json: { error: 'bridge_unreachable', message: e.message }, status: 502
    end

    def authorize
      # 1.4.0: the bridge checks the request FIRST (client, CIMD document, redirect_uri, PKCE, resource): a refused request
      # is its 400 error page even for a signed-out browser — never a trip through the login page. A valid request of a
      # signed-out browser answers 401 login_required and goes to the login page (and back here).
      result = BridgeClient.proxy(
        :get,
        '/oauth/authorize',
        user:    current_user,
        params:  params.permit(*AUTHORIZE_PARAMS).to_h,
        # The consent form posts back to this proxy; Discourse's CSRF check
        # must pass, so hand the bridge this session's token to embed.
        headers: { 'X-AI-Connect-CSRF' => form_authenticity_token,
                   # Subfolder installs (relative_url_root): the form must post to
                   # <base_path>/ai-connect-plugin/authorize, not the domain root.
                   'X-AI-Connect-Base-Path' => Discourse.base_path.to_s }
      )
      if result[:status] == 401 && !current_user
        cookies[:destination_url] = request.fullpath
        return redirect_to path('/login')
      end
      render html: result[:body].to_s.html_safe, status: result[:status]
    rescue BridgeClient::BridgeError => e
      render plain: "Bridge unavailable: #{e.message}", status: 502
    end

    def handle_consent
      raise Discourse::NotLoggedIn unless current_user

      result = BridgeClient.proxy(
        :post,
        '/oauth/authorize',
        user: current_user,
        body: params.permit(:client_id, :code_challenge, :redirect_uri, :scope, :state, :approved).to_h
      )
      if (location = result[:headers]['location'])
        redirect_to location, allow_other_host: true
      else
        render plain: result[:body], status: result[:status]
      end
    rescue BridgeClient::BridgeError => e
      render plain: "Bridge unavailable: #{e.message}", status: 502
    end

    # -------------------------------------------------------------------------
    # AI actions — the human step of user-confirm-v1 (1.2.7)
    # A pending destructive action runs only when the signed-in user confirms it
    # here. Requests authenticated by an API key, a user API key or an
    # Authorization header are refused: whoever holds a token (the agent) must
    # never be able to confirm. POSTs are CSRF-checked by Discourse.
    # -------------------------------------------------------------------------

    # GET /ai-connect-plugin/ai-actions[?confirmation_id=...]
    def ai_actions
      return unless page_user!

      proxy_page(:get, '/api/ai-connect/confirmations/page', params: params.permit(:confirmation_id).to_h)
    end

    # POST /ai-connect-plugin/ai-actions/decide
    #   confirmation_id, decision=confirm|reject, remember_duration=once|1h|today|permanent, remember_scope=tool|category,
    #   apply=1 (also approve the other waiting requests the new rule covers), autonomy=1 (1.2.7 form)
    def ai_actions_decide
      page_post!
      proxy_page(:post, '/api/ai-connect/confirmations/decide',
                 body: params.permit(:confirmation_id, :decision, :autonomy, :remember_duration, :remember_scope, :apply).to_h)
    end

    # POST /ai-connect-plugin/ai-actions/autonomy/revoke  (grant_id)
    def ai_actions_revoke_autonomy
      page_post!
      proxy_page(:post, '/api/ai-connect/confirmations/autonomy/revoke', body: params.permit(:grant_id).to_h)
    end

    # GET /ai-connect-plugin/ai-actions/permissions — "My AI agents' permissions"
    def ai_actions_permissions
      return unless page_user!

      proxy_page(:get, '/api/ai-connect/confirmations/permissions')
    end

    def ai_actions_permissions_revoke
      page_post!
      proxy_page(:post, '/api/ai-connect/confirmations/permissions/revoke', body: params.permit(:grant_id).to_h)
    end

    def ai_actions_permissions_new
      page_post!
      proxy_page(:post, '/api/ai-connect/confirmations/permissions/new', body: params.permit(:client_id, :tool, :duration).to_h)
    end

    GRANT_REQUEST_FIELDS = %i[client_id scope tool duration redirect_uri state code_challenge code_challenge_method].freeze

    # GET /ai-connect-plugin/ai-actions/grant-request?client_id&scope&tool&duration&redirect_uri&state&code_challenge&code_challenge_method
    # (the settings toggle of a trusted AI app). The member sees the request and clicks Allow / Don't allow.
    def ai_actions_grant_request
      return unless page_user!

      proxy_page(:get, '/api/ai-connect/confirmations/grant-request', params: params.permit(*GRANT_REQUEST_FIELDS).to_h)
    end

    # POST — the bridge answers a redirect only to a redirect URI registered for the app's own OAuth client (exact
    # match, SEC-22); an invalid request is an error page, never a redirect.
    def ai_actions_grant_request_decide
      page_post!
      proxy_page(:post, '/api/ai-connect/confirmations/grant-request', body: params.permit(*GRANT_REQUEST_FIELDS, :decision).to_h)
    end

    # GET /ai-connect-plugin/ai-actions/admin — administrators: every standing permission / waiting request, events
    def ai_actions_admin
      return unless page_user!
      raise Discourse::InvalidAccess unless current_user.admin?

      proxy_page(:get, '/api/ai-connect/confirmations/admin')
    end

    def ai_actions_admin_action
      page_post!
      raise Discourse::InvalidAccess unless current_user.admin?

      body = params.permit(:op, :grant_id, :confirmation_id).to_h
      ok = proxy_page(:post, '/api/ai-connect/confirmations/admin', body: body)
      if ok
        StaffActionLogger.new(current_user).log_custom(
          body['op'].to_s == 'reject' ? 'ai_connect_request_rejected' : 'ai_connect_permission_revoked',
          { grant_id: body['grant_id'], confirmation_id: body['confirmation_id'] }.compact
        )
      end
    end

    # 1.4.0: Approved apps page — administrators only (session; tokens refused; POST CSRF-checked by Discourse).
    def ai_apps
      return unless page_user!
      raise Discourse::InvalidAccess unless current_user.admin?

      proxy_page(:get, '/api/ai-connect/apps', params: params.permit(:created, :deleted, :error).to_h)
    end

    def ai_apps_action
      page_post!
      raise Discourse::InvalidAccess unless current_user.admin?

      body = params.permit(:op, :client_id, :name, :redirect_uris, :scope_read, :scope_write, :scope_delete, :confidential).to_h
      ok = proxy_page(:post, '/api/ai-connect/apps', body: body)
      if ok
        StaffActionLogger.new(current_user).log_custom(
          body['op'].to_s == 'delete' ? 'ai_connect_app_deleted' : 'ai_connect_app_created',
          { client_id: body['client_id'], name: body['name'] }.compact
        )
      end
    end

    # -------------------------------------------------------------------------
    # Bridge -> Discourse (shared secret). Never reachable with a session alone.
    # -------------------------------------------------------------------------

    # GET /ai-connect-plugin/internal/confirm-context[?uid=N]
    def internal_confirm_context
      internal_secret!
      user = params[:uid].present? ? User.find_by(id: params[:uid].to_i) : nil
      response.headers['Cache-Control'] = 'no-store'
      render json: self.class.confirm_context(user)
    end

    # POST /ai-connect-plugin/internal/grant-notification {uid, label, text, path}
    def internal_grant_notification
      internal_secret!
      user = User.find_by(id: params[:uid].to_i)
      raise Discourse::NotFound unless user

      self.class.notify_grant(user, params[:label], params[:text], params[:path])
      render json: success_json
    end

    # Site settings + the member's rights for the confirmation flow (same shape the bridge reads from the
    # internal endpoint and from the X-AI-Connect-Context header of proxied page requests).
    def self.confirm_context(user)
      out = {
        settings: {
          grants_enabled: SiteSetting.ai_connect_grants_enabled,
          kill_switch: SiteSetting.ai_connect_grants_kill_switch,
          category_enabled: SiteSetting.ai_connect_grants_category,
          permanent_enabled: SiteSetting.ai_connect_grants_permanent,
          never_tools: SiteSetting.ai_connect_grants_never_tools.to_s.split('|').reject(&:blank?),
          trusted_runtimes: SiteSetting.ai_connect_trusted_runtimes.to_s.split('|').reject(&:blank?)
        }
      }
      return out unless user

      tz_name = user.user_option&.timezone.presence
      zone = (tz_name && ActiveSupport::TimeZone[tz_name]) || ActiveSupport::TimeZone['UTC']
      may_grant = user.active? && !user.suspended? && !user.silenced? && !user.staged? && in_grant_groups?(user)
      out[:user] = { id: user.id, admin: user.admin?, may_grant: may_grant, timezone: zone.tzinfo.name,
                     end_of_today: zone.now.end_of_day.to_i, locale: user.effective_locale.to_s }
      out
    end

    # Members of the groups in ai_connect_grant_groups (default: administrators). The automatic staff groups are also
    # matched by role, so an administrator whose automatic group membership has not been refreshed yet still counts.
    def self.in_grant_groups?(user)
      ids = SiteSetting.ai_connect_grant_groups_map
      return true if user.in_any_groups?(ids)

      auto = Group::AUTO_GROUPS
      (user.admin? && ids.include?(auto[:admins])) || (user.moderator? && ids.include?(auto[:moderators])) ||
        (user.staff? && ids.include?(auto[:staff]))
    end

    # A Discourse notification (bell) to the member about a new standing permission. Notification type "custom":
    # Discourse never e-mails it (and skip_send_email makes sure). The text is built by the bridge in the member's
    # language; the plugin's initializer links it to "My AI agents' permissions".
    def self.notify_grant(user, label, text, path)
      path = path.to_s
      path = '/ai-connect-plugin/ai-actions/permissions' unless path.start_with?('/ai-connect-plugin/')
      n = Notification.new(
        notification_type: Notification.types[:custom], user_id: user.id, high_priority: true,
        data: { message: 'discourse_ai_connect.grant', display_username: label.to_s[0, 100], topic_title: text.to_s[0, 400],
                url: "#{Discourse.base_path}#{path}" }.to_json
      )
      n.skip_send_email = true
      n.save!
      n
    end

    def generate_token
      raise Discourse::NotLoggedIn unless current_user

      # Forward the requested scope / client (1.2.6): before this the bridge
      # never saw them and always issued "read write". The bridge still clamps
      # the scope to what this user may hold.
      body = params.permit(:scope, :client_id).to_h.compact
      result = BridgeClient.proxy(:post, '/api/ai-connect/generate-token', user: current_user, body: body)
      render json: result[:body], status: result[:status]
    rescue BridgeClient::BridgeError => e
      render json: { error: 'bridge_unreachable', message: e.message }, status: 502
    end

    # -------------------------------------------------------------------------
    # User token management — proxied to sinatra_service
    # -------------------------------------------------------------------------

    # GET  /ai-connect-plugin/tokens[?filter=...]
    def user_tokens
      raise Discourse::NotLoggedIn unless current_user

      filter = params[:filter].presence
      path   = filter ? "/api/ai-connect/tokens?filter=#{CGI.escape(filter)}" : '/api/ai-connect/tokens'
      result = BridgeClient.proxy(:get, path, user: current_user)
      render json: result[:body], status: result[:status]
    rescue BridgeClient::BridgeError => e
      render json: { error: 'bridge_unreachable', message: e.message }, status: 502
    end

    # DELETE /ai-connect-plugin/tokens/:prefix
    def revoke_user_token
      raise Discourse::NotLoggedIn unless current_user

      prefix = params[:prefix].to_s.strip
      return render json: { error: 'invalid_prefix' }, status: 422 if prefix.empty?

      result = BridgeClient.proxy(:delete, "/api/ai-connect/tokens/#{prefix}", user: current_user)
      render json: result[:body], status: result[:status]
    rescue BridgeClient::BridgeError => e
      render json: { error: 'bridge_unreachable', message: e.message }, status: 502
    end

    # POST /ai-connect-plugin/tokens/bulk-revoke
    # body: { filter: "unused|inactive|all" }
    def bulk_revoke_user_tokens
      raise Discourse::NotLoggedIn unless current_user

      filter = params.require(:filter)
      unless %w[unused inactive all].include?(filter)
        return render json: { error: 'invalid_filter' }, status: 422
      end

      result = BridgeClient.proxy(
        :post,
        '/api/ai-connect/tokens/bulk-revoke',
        user: current_user,
        body: { filter: filter }
      )
      render json: result[:body], status: result[:status]
    rescue BridgeClient::BridgeError => e
      render json: { error: 'bridge_unreachable', message: e.message }, status: 502
    end

    # -------------------------------------------------------------------------
    # Admin token management — proxied to sinatra_service (admin only)
    # -------------------------------------------------------------------------

    # GET  /ai-connect-plugin/admin/tokens[?filter=...]
    def admin_tokens
      raise Discourse::InvalidAccess unless current_user&.admin?

      filter = params[:filter].presence
      path   = filter ? "/api/ai-connect/admin/tokens?filter=#{CGI.escape(filter)}" : '/api/ai-connect/admin/tokens'
      result = BridgeClient.proxy(:get, path, user: current_user)
      render json: result[:body], status: result[:status]
    rescue BridgeClient::BridgeError => e
      render json: { error: 'bridge_unreachable', message: e.message }, status: 502
    end

    # DELETE /ai-connect-plugin/admin/tokens/:prefix
    def admin_revoke_token
      raise Discourse::InvalidAccess unless current_user&.admin?

      prefix = params[:prefix].to_s.strip
      return render json: { error: 'invalid_prefix' }, status: 422 if prefix.empty?

      result = BridgeClient.proxy(:delete, "/api/ai-connect/admin/tokens/#{prefix}", user: current_user)
      render json: result[:body], status: result[:status]
    rescue BridgeClient::BridgeError => e
      render json: { error: 'bridge_unreachable', message: e.message }, status: 502
    end

    # POST /ai-connect-plugin/admin/tokens/bulk-revoke
    # body: { filter: "unused|inactive|all", days: N (optional) }
    def admin_bulk_revoke_tokens
      raise Discourse::InvalidAccess unless current_user&.admin?

      filter = params.require(:filter)
      unless %w[unused inactive all].include?(filter)
        return render json: { error: 'invalid_filter' }, status: 422
      end

      body = { filter: filter }
      body[:days] = params[:days].to_i if params[:days].present?

      result = BridgeClient.proxy(
        :post,
        '/api/ai-connect/admin/tokens/bulk-revoke',
        user: current_user,
        body: body
      )
      render json: result[:body], status: result[:status]
    rescue BridgeClient::BridgeError => e
      render json: { error: 'bridge_unreachable', message: e.message }, status: 502
    end

    private

    def refuse_token_auth!
      token_auth = is_api? || is_user_api? || request.authorization.present? ||
                   request.headers['Api-Key'].present? || request.headers['User-Api-Key'].present? ||
                   params[:api_key].present? || params[:user_api_key].present?
      raise Discourse::InvalidAccess if token_auth
    end

    # GET pages: a token request is refused; a guest goes to the login page and comes back.
    def page_user!
      refuse_token_auth!
      return true if current_user

      cookies[:destination_url] = request.fullpath
      redirect_to path('/login')
      false
    end

    # POST decisions: Discourse already checked the session's CSRF token (SEC-23); tokens are refused.
    def page_post!
      refuse_token_auth!
      raise Discourse::NotLoggedIn unless current_user
    end

    def ai_actions_headers
      ctx = Base64.strict_encode64(self.class.confirm_context(current_user).to_json)
      { 'X-AI-Connect-CSRF' => form_authenticity_token,
        'X-AI-Connect-Base-Path' => Discourse.base_path.to_s,
        'X-AI-Connect-Locale' => current_user.effective_locale.to_s,
        'X-AI-Connect-Context' => ctx }
    end

    # Proxy one page request to the bridge (HTML). Notifications raised there come back in a header and are created
    # here; a redirect is followed only when the bridge answers one (grant request → registered redirect URI).
    # Returns true when the bridge answered 2xx/3xx.
    def proxy_page(method, bridge_path, params: nil, body: nil)
      result = BridgeClient.proxy(method, bridge_path, user: current_user, params: params, body: body, headers: ai_actions_headers)
      deliver_bridge_notifications(result[:headers]['x-ai-connect-notify'])
      response.headers['Cache-Control'] = 'no-store'
      response.headers['X-Frame-Options'] = 'DENY'
      if (location = result[:headers]['location']) && result[:status].between?(300, 399)
        redirect_to location, allow_other_host: true
      else
        render html: result[:body].to_s.html_safe, status: result[:status]
      end
      result[:status] < 400
    rescue BridgeClient::BridgeError => e
      render plain: "Bridge unavailable: #{e.message}", status: 502
      false
    end

    def deliver_bridge_notifications(raw)
      return if raw.blank?

      list = JSON.parse(Base64.strict_decode64(raw.to_s))
      Array(list).first(20).each do |n|
        next unless n.is_a?(Hash) && n['uid'].to_i == current_user.id # only the member of this session

        self.class.notify_grant(current_user, n['label'], n['text'], n['path'])
      end
    rescue ArgumentError, JSON::ParserError => e
      Rails.logger.warn("[AiConnect] bad notification header from the bridge: #{e.class}")
    end

    # Bridge -> Discourse: the shared proxy secret (constant-time compare). Empty secret = refused.
    def internal_secret!
      secret = BridgeClient.proxy_secret.to_s
      given = request.headers['X-AI-Connect-Proxy-Secret'].to_s
      ok = secret.present? && given.present? &&
           ActiveSupport::SecurityUtils.secure_compare(Digest::SHA256.hexdigest(secret), Digest::SHA256.hexdigest(given))
      raise Discourse::InvalidAccess unless ok
    end

    def ensure_enabled
      raise Discourse::NotFound unless SiteSetting.ai_connect_enabled
    end
  end
end
