# frozen_string_literal: true

require 'json'
require 'digest'
require 'cgi'
require 'time'
require_relative 'confirm/policy'
require_relative 'confirm/site_context'
require_relative 'confirm/runtime_signature'
require_relative '../services/confirmation_store'

# Confirmation — the user confirmation flow for Discourse (user-confirm-v1 since 1.2.7, v2 since 1.3.0).
# Contract: /workspace/.specs/CONFIRMATION-FLOW-SPEC.md (Servio §6.5 202 pending_confirmation; v2 §10–§18).
#
# A tool that declares `confirmation:` (destructive / risky moderation) is NOT executed when an agent calls it.
# The gate stores a pending action bound to user + tool + SHA-256 of the canonical arguments + client, and answers
# 202 with a summary for the user and a confirm_url. Only the user decides:
#   * on the page inside Discourse (logged-in session + Discourse CSRF; requests with an API key / token refused), or
#   * v2: on the approval card of a trusted app that SIGNS its requests (servio-runtime-v1, goldnat) — the 202 to a
#     validly signed call carries a one-time confirm secret in a response header; the app re-sends the same call with
#     it + the user's decision. The model never sees the secret.
# v2 also adds standing grants (this tool / all destructive tools — never a financial tool by category; once / 1 h /
# today / this conversation / until revoked), grant tokens (only to signed calls), the grant request, the member's
# permissions page, the administrators' page, a Discourse notification on every new grant (no e-mail) and audit events.
# Re-submitting with confirmation_id never executes — it only reports. A grant or an approval only skips "ask the
# user": scope, validation, the user's Discourse permissions (Guardian, as that user) and the tool's own checks always
# run again.
module AiConnect
  module Confirmation
    FLOW = 'user-confirm-v1'
    # Flow-control keys never reach a tool. Secrets / grant tokens are accepted ONLY as headers; the same names in
    # the arguments are ignored (a model may write arguments, never headers).
    CONTROL_KEYS = %w[confirmation_id confirmation_new confirm confirmed confirm_secret confirmation_secret grant_token
                      servio_grant x_servio_grant x_servio_confirm_secret].freeze
    GRANT_CODE_TTL = 300

    TEXT = {
      'en' => {
        nothing_done: 'Nothing has been done yet. Open the link to confirm or reject it.',
        generic: 'Run the action "%<tool>s"',
        agent_message: 'Not executed. This action needs the confirmation of the user. Show the user the summary ' \
                       'and confirm_url, say that nothing has happened yet, and do not repeat the call on your own. ' \
                       'After the user says they confirmed, send the same call again with confirmation_id, or GET status_url.',
        agent_inline: ' The user can also decide on the approval card of your app.',
        agent_reused: 'Not executed, and NO new request was created: this exact action is already waiting for the user ' \
                      '(same confirmation_id). ',
        already: 'Already executed - the user confirmed this a moment ago; it was not run again. ' \
                 'Send confirmation_new=true only if the user asked to do it again.',
        notify: '%<app>s may now %<what>s without asking you, %<until>s. Open "My AI agents\' permissions" to see or remove it.',
        covers_tool: 'run "%<tool>s"', covers_category: 'run every hard-to-undo action (deleting, suspending, silencing)',
        until_1h: 'for one hour', until_today: 'until the end of today', until_conversation: 'for this conversation (24 hours at most)',
        until_permanent: 'until you remove it'
      },
      'he' => {
        nothing_done: 'עדיין לא בוצע כלום. פתחו את הקישור כדי לאשר או לדחות.',
        generic: 'ביצוע הפעולה "%<tool>s"',
        notify: '%<app>s יכול מעכשיו %<what>s בלי לשאול אותך, %<until>s. אפשר לראות ולבטל בדף "ההרשאות של סוכני ה-AI שלי".',
        covers_tool: 'להפעיל את "%<tool>s"', covers_category: 'לבצע כל פעולה שקשה לבטל (מחיקה, השעיה, השתקה)',
        until_1h: 'למשך שעה', until_today: 'עד סוף היום', until_conversation: 'לשיחה הזאת (24 שעות לכל היותר)',
        until_permanent: 'עד שתבטל'
      }
    }.freeze

    INSTRUCTIONS = 'Some tools change or remove content or punish a user. They are marked "confirmation" in this ' \
                   'manifest. Calling one does NOT execute it: you get HTTP 202 with status=pending_confirmation, a ' \
                   'summary and confirm_url. Show the user the summary and the link, say nothing has happened yet, and ' \
                   'never repeat the call on your own. Only the user can confirm, signed in to the forum (or on the ' \
                   'approval card of a trusted app that signs its requests). After they confirm, send the same call ' \
                   'with confirmation_id (or GET status_url) to read the result. A user may allow an app to run such a ' \
                   'tool without asking for a while; the site decides that, never an argument of the call.'

    # ── admission: only this module can make one ──
    # A gated tool runs only with an admission object created here (registered in a WeakMap): a context built by
    # any other code — even with the right tool + hash — is refused.
    Admission = Struct.new(:how, :tool, :args_hash, :conf_id, :grant_id)
    ADMITTED = ObjectSpace::WeakMap.new

    module_function

    def admission(how, tool, hash, conf_id: nil, grant_id: nil)
      a = Admission.new(how, tool, hash, conf_id, grant_id).freeze
      ADMITTED[a] = true
      a
    end

    def admitted?(obj)
      obj.is_a?(Admission) && ADMITTED.key?(obj)
    end

    # For add-ons: did the core admit exactly this tool + these arguments for this call?
    def admits?(ctx, tool_name, args)
      c = ctx.is_a?(Hash) ? ctx[:confirmation] : nil
      return false unless c.is_a?(Hash) && admitted?(c[:admission])

      c[:admission].tool == tool_name.to_s && c[:admission].args_hash == args_hash(tool_name, args)
    end

    def t(locale, key, **vars)
      str = (TEXT[lang(locale)] || {})[key] || TEXT['en'][key]
      vars.empty? ? str : format(str, **vars)
    end

    def lang(locale)
      l = locale.to_s.downcase.tr('-', '_').split('_').first
      TEXT.key?(l) ? l : 'en'
    end

    def ttl
      Integer(ENV.fetch('AI_CONNECT_CONFIRMATION_TTL', '900')).clamp(60, 86_400)
    rescue ArgumentError
      900
    end

    def duplicate_window
      Integer(ENV.fetch('AI_CONNECT_CONFIRMATION_DUPLICATE_WINDOW', '120')).clamp(0, 3600)
    rescue ArgumentError
      120
    end

    # v1 name, kept: standing grants honoured / offered at all (site settings + the old env switch).
    def autonomy_allowed?
      AiConnect::ConfirmPolicy.grants_on?
    end

    def base_url
      ENV.fetch('DISCOURSE_AI_CONNECT_URL', 'http://localhost:8086').sub(%r{/+\z}, '')
    end

    def confirm_url(id)
      "#{base_url}/ai-connect-plugin/ai-actions?confirmation_id=#{CGI.escape(id)}"
    end

    def status_url(id)
      "#{base_url}/api/ai-connect/v1/confirmations/#{CGI.escape(id)}"
    end

    # ── declaration helpers ──
    def declared?(tool)
      !tool[:confirmation].nil? && tool[:confirmation] != false
    end

    def config(tool)
      c = tool[:confirmation]
      c.is_a?(Hash) ? c : { required: true }
    end

    def mode(tool)
      return nil unless declared?(tool)

      config(tool).fetch(:required, true).respond_to?(:call) ? 'conditional' : 'required'
    end

    def risk(tool)
      r = config(tool)[:risk].to_s
      AiConnect::ConfirmPolicy::RISKS.include?(r) ? r : 'destructive'
    end

    def required?(tool, args)
      return false unless declared?(tool)
      return false if tool[:required_scope].to_s == 'read'

      req = config(tool).fetch(:required, true)
      req.respond_to?(:call) ? (req.call(args) ? true : false) : (req ? true : false)
    end

    def canonical(value)
      case value
      when Hash
        value.each_with_object({}) { |(k, v), h| h[k.to_s] = canonical(v) unless CONTROL_KEYS.include?(k.to_s) }
             .sort.to_h
      when Array then value.map { |v| canonical(v) }
      else value
      end
    end

    def args_hash(tool_name, args)
      Digest::SHA256.hexdigest("#{tool_name}\n#{JSON.generate(canonical(args || {}))}")
    end

    def raw_value(raw, key)
      return nil unless raw.is_a?(Hash)

      raw.key?(key) ? raw[key] : raw[key.to_sym]
    end

    def truthy?(v)
      v == true || v.to_s == 'true' || v.to_s == '1'
    end

    def client_key(ctx_or_id)
      id = ctx_or_id.is_a?(Hash) ? ctx_or_id[:client_id] : ctx_or_id
      "rest:#{id.to_s.empty? ? 'unknown' : id.to_s[0, 100]}"
    end

    # The name the member sees: the signed runtime's label ("goldnat (goldnat.ai)") or the OAuth client's name.
    def client_label(client_id, runtime = nil)
      label = AiConnect::ConfirmPolicy.runtime_label(runtime)
      return label if label
      return 'AI' if client_id.to_s.empty?

      DB.registered_clients_map[client_id.to_s] || client_id.to_s
    rescue StandardError
      client_id.to_s
    end

    def http(ctx)
      ctx[:http].is_a?(Hash) ? ctx[:http] : {}
    end

    def sig_of(ctx)
      s = http(ctx)[:sig]
      s.is_a?(Hash) ? s : { signed: false, reason: 'absent' }
    end

    def resp_headers(ctx)
      ctx[:response_headers] = {} unless ctx[:response_headers].is_a?(Hash)
      ctx[:response_headers]
    end

    def event(ctx, id, name, uid, tool, detail = nil, actor: nil)
      ConfirmationStore.add_event(id, name, uid: uid, actor_uid: actor, tool: tool, client_id: ctx[:client_id], ip: ctx[:ip], detail: detail)
    end

    # ── the gate (called by ModuleBase#execute_tool after scope + validation) ──
    # Returns nil when the tool may run now (no confirmation needed / confirmed / under a grant), otherwise the
    # result to send back (202 envelope, stored result, or an error). Response headers go to ctx[:response_headers].
    def gate(mod, tool, args, raw, ctx)
      return nil unless required?(tool, args)

      name = tool[:name]
      hash = args_hash(name, args)
      resp_headers(ctx)['Cache-Control'] = 'no-store'

      if (cx = ctx[:confirmed_execution])
        if admitted?(cx) && cx.tool == name && cx.args_hash == hash
          ctx[:confirmation] = { mode: 'confirmed', id: cx.conf_id, admission: cx }
          return nil
        end

        return { error: 'confirmation_mismatch', message: 'Confirmed mode admits only the confirmed tool and arguments' }
      end

      uid = ctx[:uid].to_i
      return { error: 'confirmation_unavailable', message: 'This action needs a signed-in user to confirm it' } unless uid.positive?

      ConfirmationStore.sweep!
      ckey = client_key(ctx)
      settings = AiConnect::ConfirmPolicy.settings
      sig = sig_of(ctx)
      h = http(ctx)
      cid = raw_value(raw, 'confirmation_id').to_s

      return inline_decision(tool, hash, cid, uid, ckey, settings, sig, ctx) if h.key?(:secret) && !h[:secret].nil?
      return resubmission(cid, uid, name, hash, ctx) unless cid.empty?

      unless truthy?(raw_value(raw, 'confirmation_new')) || duplicate_window.zero?
        done = ConfirmationStore.find_recent_executed(uid, name, hash, ckey, recent: duplicate_window, uncollected: ttl)
        if done
          ConfirmationStore.mark_delivered(done['id'])
          event(ctx, done['id'], 'duplicate_blocked', uid, name)
          return stored_result(done, already_executed: true)
        end
      end

      # standing grants: a grant token is honoured only on a validly signed call
      grant_status = nil
      gtoken = h[:grant].to_s
      unless gtoken.empty?
        if !sig[:signed]
          grant_status = 'unsigned'
        else
          g = ConfirmationStore.grant_by_token_hash(AiConnect::ConfirmPolicy.hash_secret(gtoken))
          if g.nil?
            grant_status = 'invalid'
          elsif g['uid'] != uid || g['client_key'] != ckey || (g['runtime'] && g['runtime'] != sig[:runtime])
            grant_status = 'other_client'
            event(ctx, nil, 'grant_token_refused', uid, name, { grant_id: g['id'], reason: 'other_client' })
          else
            st = grant_usable(g, name, risk(tool), settings, uid)
            return under_grant(g, 'token', name, hash, uid, sig, ctx) if st.nil?

            grant_status = st
          end
        end
      end
      # token-less grants (given on the forum's pages) for this member + connection; a runtime-bound one needs that
      # runtime's signature
      ConfirmationStore.tokenless_grants(uid, ckey).each do |g|
        next if g['runtime'] && !(sig[:signed] && sig[:runtime] == g['runtime'])
        next unless grant_usable(g, name, risk(tool), settings, uid).nil?

        return under_grant(g, 'tokenless', name, hash, uid, sig, ctx)
      end

      if (pending = ConfirmationStore.find_pending(uid, name, hash, ckey))
        event(ctx, pending['id'], 'reused', uid, name)
        return envelope(pending, reused: true, sig: sig, grant_status: grant_status, settings: settings, ctx: ctx)
      end

      preview = build_preview(mod, tool, args, ctx)
      return preview if preview.is_a?(Hash) && preview[:error]
      if defined?(DiscourseApi) && DiscourseApi.upstream_failure
        return { error: 'upstream_error', message: "Discourse did not answer correctly (#{DiscourseApi.upstream_failure}); try again later" }
      end

      locale = resolve_locale(ctx)
      text = build_text(mod, tool, args, preview, locale)
      action = ConfirmationStore.create(
        uid: uid, tool: name, args: canonical(args), args_hash: hash, client_key: ckey, client_id: ctx[:client_id],
        scope: ctx[:scope].to_s, token_prefix: ctx[:token_prefix], risk: risk(tool), summary: text[:summary],
        details: text[:details], preview: preview, locale: lang(locale), ttl: ttl, runtime: sig[:signed] ? sig[:runtime] : nil
      )
      event(ctx, action['id'], 'requested', uid, name, { risk: risk(tool), signed: sig[:signed] ? true : false, runtime: sig[:runtime] }.compact)
      envelope(action, reused: false, sig: sig, grant_status: grant_status, settings: settings, ctx: ctx)
    end

    # nil = usable; otherwise the X-Servio-Grant-Status value.
    def grant_usable(g, tool_name, tool_risk, settings, uid)
      st = AiConnect::ConfirmPolicy.grant_state(g, settings)
      return st if st

      cov = AiConnect::ConfirmPolicy.covers(g, tool_name, tool_risk, settings)
      return cov unless cov == 'yes'
      # the giver must still hold the right (removed from the allowed groups → the grant stops at once)
      return 'off' unless AiConnect::ConfirmPolicy.user_may_grant?(uid)

      nil
    end

    def under_grant(g, how, name, hash, uid, sig, ctx)
      ConfirmationStore.touch_grant(g['id'])
      event(ctx, nil, 'autonomous_execute', uid, name, { grant_id: g['id'], how: how, runtime: sig[:signed] ? sig[:runtime] : nil }.compact)
      ctx[:confirmation] = { mode: 'autonomous', grant_id: g['id'], admission: admission('grant', name, hash, grant_id: g['id']) }
      nil
    end

    # ── inline decision (validly signed runtime only) ──
    def inline_decision(tool, hash, cid, uid, ckey, settings, sig, ctx)
      name = tool[:name]
      h = http(ctx)
      unless sig[:signed]
        event(ctx, cid.empty? ? nil : cid, 'secret_refused', uid, name, { reason: sig[:reason] })
        return { error: 'confirmation_secret_not_allowed', message: 'This app may not send a confirmation secret.' }
      end
      return { error: 'confirmation_id_required', message: 'Send confirmation_id with the confirmation secret.' } if cid.empty?

      row = ConfirmationStore.find(cid)
      return { error: 'confirmation_not_found', message: 'Unknown confirmation_id for this user.' } if row.nil? || row['uid'] != uid

      if row['tool'] != name || row['args_hash'] != hash || row['client_key'] != ckey
        event(ctx, cid, 'mismatch', uid, name, { inline: true })
        return { error: 'confirmation_mismatch', message: 'This confirmation belongs to another tool, other arguments or another connection.' }
      end
      if row['status'] == 'expired' || (row['status'] == 'pending' && row['expires_at'].to_i <= Time.now.to_i)
        ConfirmationStore.sweep!
        return { error: 'confirmation_expired', message: 'This confirmation request expired. Nothing was executed.', confirmation_id: cid }
      end
      unless row['status'] == 'pending'
        event(ctx, cid, 'secret_replay', uid, name)
        return { error: 'confirmation_secret_used', message: 'This request was already decided; it never runs twice. GET status_url for the result.',
                 status_url: status_url(cid) }
      end
      unless AiConnect::ConfirmPolicy.same_hash?(row['secret_hash'].to_s, AiConnect::ConfirmPolicy.hash_secret(h[:secret].to_s))
        event(ctx, cid, 'secret_mismatch', uid, name)
        return { error: 'confirmation_secret_invalid', message: 'The confirmation secret is not valid (an older one was replaced). Use the newest secret.' }
      end

      decision = (h[:decision].to_s.strip.empty? ? 'approve' : h[:decision].to_s.strip.downcase)
      return { error: 'invalid_decision', message: 'X-Servio-Confirm-Decision must be approve or reject.' } unless %w[approve reject].include?(decision)

      if decision == 'reject'
        unless ConfirmationStore.reject(cid, uid, via: 'inline')
          return { error: 'confirmation_secret_used', message: 'This request was already decided.', status_url: status_url(cid) }
        end

        event(ctx, cid, 'rejected_inline', uid, name, { runtime: sig[:runtime] }, actor: uid)
        return { error: 'confirmation_rejected', message: 'The user rejected this action. It was not executed.', confirmation_id: cid }
      end

      remember = AiConnect::ConfirmPolicy.parse_remember(h[:remember])
      claimed = ConfirmationStore.claim(cid, uid, via: 'inline')
      unless claimed
        event(ctx, cid, 'secret_replay', uid, name)
        return { error: 'confirmation_secret_used', message: 'This request was already decided; it never runs twice.', status_url: status_url(cid) }
      end
      event(ctx, cid, 'confirmed_inline', uid, name, { runtime: sig[:runtime] }, actor: uid)
      stored = execute_confirmed(ctx[:registry] || DiscourseAiConnect.settings.module_registry, claimed, ip: ctx[:ip], how: 'inline')
      info = { id: cid, confirmation_id: cid, flow: FLOW, status: stored['status'], decided: 'inline' }
      if remember && remember[:duration] != 'once'
        refusal = remember[:error] || AiConnect::ConfirmPolicy.grant_refusal(
          set: settings, may_grant: AiConnect::ConfirmPolicy.user_may_grant?(uid), scope: remember[:scope],
          duration: remember[:duration], risk: row['risk'], tool: name
        )
        if refusal
          resp_headers(ctx)['X-Servio-Grant-Status'] = "refused:#{refusal}"
          event(ctx, cid, 'grant_refused', uid, name, { reason: refusal, scope: remember[:scope], duration: remember[:duration] }.compact)
        else
          made = create_grant(uid: uid, client_key: ckey, client_id: ctx[:client_id], runtime: sig[:runtime], scope: remember[:scope],
                              tool: name, duration: remember[:duration], via: 'inline_signed', granted_by: uid, with_token: true,
                              ip: ctx[:ip], locale: row['locale'])
          resp_headers(ctx).merge!(grant_headers(made[:token], made[:grant]))
          info[:grant] = grant_info(made[:grant])
        end
      end
      ConfirmationStore.mark_delivered(cid)
      res = stored['result'].is_a?(Hash) ? stored['result'].transform_keys(&:to_sym) : { value: stored['result'] }
      res = { error: 'execution_failed', message: 'The action ran once but failed.' } if stored['status'] != 'executed' && !res[:error]
      res.merge(confirmation: info)
    end

    def resubmission(cid, uid, name, hash, ctx)
      action = ConfirmationStore.find(cid)
      return { error: 'confirmation_not_found', message: 'Unknown confirmation_id' } if action.nil? || action['uid'] != uid

      if action['tool'] != name || action['args_hash'] != hash
        event(ctx, cid, 'mismatch', uid, name)
        return { error: 'confirmation_mismatch', message: 'confirmation_id belongs to another tool or other arguments' }
      end

      case action['status']
      when 'pending'
        # a new secret only for the same connection, and only on a signed call
        sig = action['client_key'] == client_key(ctx) ? sig_of(ctx) : { signed: false }
        envelope(action, reused: true, sig: sig, ctx: ctx)
      when 'executing'
        { error: 'confirmation_in_progress', message: 'The user confirmed; the action is running. Check status_url shortly.', status_url: status_url(cid) }
      when 'executed', 'failed'
        ConfirmationStore.mark_delivered(cid)
        event(ctx, cid, 'replay_blocked', uid, name)
        stored_result(action, already_executed: false)
      when 'rejected' then { error: 'confirmation_rejected', message: 'The user rejected this action. Do not retry it.', confirmation_id: cid }
      else { error: 'confirmation_expired', message: 'The confirmation request expired. Ask the user before starting it again.', confirmation_id: cid }
      end
    end

    def build_preview(mod, tool, args, ctx)
      p = config(tool)[:preview]
      out = case p
            when Symbol, String then mod.send(p, args, ctx)
            when Proc then p.call(args, ctx)
            else args
            end
      out.is_a?(Hash) ? out : { value: out }
    rescue StandardError => e
      { error: 'preview_failed', message: "Could not prepare the preview (#{e.class})" }
    end

    def build_text(mod, tool, args, preview, locale)
      short = tool[:short_name]
      text = mod.respond_to?(:confirmation_text) ? mod.confirmation_text(short, args, preview, locale) : nil
      text = nil unless text.is_a?(Hash)
      summary = text && text[:summary]
      summary = preview[:summary] if blank?(summary) && preview.is_a?(Hash)
      summary = fill_template(config(tool)[:summary], args, preview) if blank?(summary)
      summary = preview[:what] if blank?(summary) && preview.is_a?(Hash)
      summary = t(locale, :generic, tool: tool[:name]) if blank?(summary)
      details = Array((text && text[:details]) || (preview.is_a?(Hash) && preview[:details]) || []).map { |d| clean(d) }.reject(&:empty?)
      { summary: clean(summary)[0, 255], details: details.first(10) }
    end

    def fill_template(tpl, args, preview)
      return nil if blank?(tpl)

      vals = {}
      (preview.is_a?(Hash) ? preview : {}).each { |k, v| vals[k.to_s] = v if v.is_a?(String) || v.is_a?(Numeric) }
      (args || {}).each { |k, v| vals[k.to_s] = v }
      tpl.to_s.gsub(/\{(\w+)\}/) { vals.key?(Regexp.last_match(1)) ? vals[Regexp.last_match(1)].to_s : '' }
    end

    def clean(s)
      CGI.unescapeHTML(s.to_s.gsub(/<[^>]*>/, ' ')).gsub(/\s+/, ' ').strip
    end

    def blank?(s)
      s.nil? || s.to_s.strip.empty?
    end

    # The user's Discourse locale (their own preference, else the site default). A failed lookup never fails the call.
    def resolve_locale(ctx)
      return ctx[:locale].to_s unless blank?(ctx[:locale])

      site_loc = AiConnect::SiteContext.locale(ctx[:uid]) if ctx[:uid].to_i.positive? && !(defined?(DiscourseApi) && DiscourseApi.stub_mode?)
      return site_loc unless blank?(site_loc)
      return 'en' unless defined?(DiscourseApi) && DiscourseApi.acting_username

      before = DiscourseApi.upstream_failure
      loc = nil
      begin
        u = DiscourseApi.get("/u/#{CGI.escape(DiscourseApi.acting_username.to_s)}.json")
        loc = u.dig('user', 'locale') if u.is_a?(Hash)
        if blank?(loc)
          site = DiscourseApi.get('/site/basic-info.json')
          loc = site['locale'] if site.is_a?(Hash)
        end
      rescue StandardError
        loc = nil
      ensure
        DiscourseApi.reset_upstream_failure! if before.nil? && DiscourseApi.upstream_failure
      end
      blank?(loc) ? 'en' : loc.to_s
    end

    def iso(ts)
      ts ? Time.at(ts.to_i).utc.iso8601 : nil
    end

    # The 202 answer. `summary` / `user_message` are for the user (their language); `message` is for the agent.
    # A validly signed call of a trusted runtime also gets a NEW one-time confirm secret in the response header
    # X-Servio-Confirm-Secret (only its HMAC is stored; every 202 rotates it).
    def envelope(action, reused:, sig: nil, grant_status: nil, settings: nil, ctx: nil)
      settings ||= AiConnect::ConfirmPolicy.settings
      loc = action['locale']
      inline = false
      hdrs = ctx ? resp_headers(ctx) : {}
      hdrs['Cache-Control'] = 'no-store'
      if sig && sig[:signed] && action['status'] == 'pending'
        hdrs['X-Servio-Confirm-Secret'] = ConfirmationStore.set_secret(action['id'], sig[:runtime])
        action['runtime'] ||= sig[:runtime]
        inline = true
      end
      hdrs['X-Servio-Grant-Status'] = grant_status if grant_status
      message = (reused ? t('en', :agent_reused) : '') + t('en', :agent_message) + (inline ? t('en', :agent_inline) : '') +
                ' (This "message" is an instruction for you, the agent - never show it to the user.)'
      body = {
        success: false, status: 'pending_confirmation', code: 'confirmation_required',
        message: message,
        confirmation_id: action['id'], confirm_url: confirm_url(action['id']), status_url: status_url(action['id']),
        expires_at: iso(action['expires_at']), expires_in: [action['expires_at'].to_i - Time.now.to_i, 0].max,
        tool: action['tool'], risk: action['risk'], summary: action['summary'],
        user_message: "#{action['summary'].to_s.sub(/\.\s*\z/, '')}. #{t(loc, :nothing_done)}",
        preview: (action['preview'] || {}).merge('details' => action['details']), flow: FLOW, reused: reused,
        client_label: client_label(action['client_id'], action['runtime']),
        inline_approval: inline, grants_enabled: AiConnect::ConfirmPolicy.grants_on?(settings)
      }
      { error: 'confirmation_required', confirmation_envelope: body.merge(data: body.dup) }
    end

    def stored_result(action, already_executed:)
      res = action['result'].is_a?(Hash) ? action['result'] : { 'value' => action['result'] }
      out = res.transform_keys(&:to_sym)
      out[:confirmation] = { id: action['id'], status: action['status'], executed_at: iso(action['executed_at']),
                             already_executed: already_executed, decided_via: action['decided_via'] }.compact
      out[:message] = t('en', :already) if already_executed
      out
    end

    def status_payload(action)
      out = { confirmation_id: action['id'], status: action['status'], tool: action['tool'], risk: action['risk'],
              summary: action['summary'], created_at: iso(action['created_at']), expires_at: iso(action['expires_at']),
              decided_at: iso(action['decided_at']), executed_at: iso(action['executed_at']),
              decided_via: action['decided_via'], flow: FLOW }
      out[:result] = action['result'] if %w[executed failed].include?(action['status'])
      out
    end

    # Runs a claimed action once, as its user. Blocked users, revoked tokens and lost Discourse
    # permissions are refused (the tool re-runs its own checks under the user's Guardian).
    def execute_confirmed(registry, action, ip: nil, how: 'confirmed', grant_id: nil)
      uid = action['uid']
      failure = nil
      failure = { error: 'user_blocked', message: 'User is blocked from API access' } if DB.user_blocked?(uid)
      failure ||= { error: 'token_revoked', message: 'The connection that asked for this action was revoked' } if token_revoked?(action['token_prefix'])
      owner = failure ? nil : DiscourseUsers.resolve(uid)
      failure ||= { error: 'user_not_permitted', message: 'Token owner could not be resolved to an active Discourse user' } unless owner

      result = failure || DiscourseApi.as_user(owner[:username]) do
        ctx = { uid: uid, scope: action['scope'], client_id: action['client_id'], ip: ip,
                confirmed_execution: admission(how, action['tool'], action['args_hash'], conf_id: action['id'], grant_id: grant_id) }
        registry.execute(action['tool'], action['args'], ctx)
      end
      ok = !(result.is_a?(Hash) && result[:error])
      stored = ConfirmationStore.finish(action['id'], ok, result, grant_id: grant_id)
      ConfirmationStore.add_event(action['id'], ok ? 'executed' : 'execution_failed', uid: uid, actor_uid: uid,
                                  tool: action['tool'], client_id: action['client_id'], ip: ip,
                                  detail: { how: how, grant_id: grant_id }.compact)
      stored
    end

    def token_revoked?(prefix)
      return false if blank?(prefix)

      row = DB.conn.exec_params('SELECT revoked_at FROM ai_connect_token_registry WHERE token_prefix=$1', [prefix]).first
      row && !row['revoked_at'].nil?
    rescue StandardError
      true
    end

    # ── grants (v2) ──
    def grant_info(g)
      scope = g['scope'].to_s
      {
        grant_id: g['id'], scope: scope.start_with?('tool:') ? 'tool' : 'category',
        covers: scope.start_with?('tool:') ? scope.delete_prefix('tool:') : scope,
        duration: g['duration'], expires_at: g['expires_at'] ? iso(g['expires_at']) : nil,
        runtime: g['runtime'], client_label: client_label(g['client_id'], g['runtime']), granted_via: g['granted_via'],
        created_at: iso(g['created_at']), last_used_at: g['last_used_at'] ? iso(g['last_used_at']) : nil,
        use_count: g['use_count'].to_i, held_by_app: !g['token_hash'].nil?
      }
    end

    def grant_headers(token, grant)
      { 'X-Servio-Grant' => token, 'X-Servio-Grant-Expires' => grant['expires_at'] ? iso(grant['expires_at']) : 'never',
        'Cache-Control' => 'no-store' }
    end

    def covers_text(g, locale)
      scope = g['scope'].to_s
      return t(locale, :covers_category) if scope == 'category:destructive'

      t(locale, :covers_tool, tool: scope.delete_prefix('tool:'))
    end

    def until_text(g, locale)
      key = { '1h' => :until_1h, 'today' => :until_today, 'conversation' => :until_conversation }[g['duration'].to_s] || :until_permanent
      t(locale, key)
    end

    def manage_url
      "#{base_url}/ai-connect-plugin/ai-actions/permissions"
    end

    # Create a standing grant (+ audit + Discourse notification to the member; never an e-mail).
    def create_grant(uid:, client_key:, client_id:, runtime:, scope:, tool:, duration:, via:, granted_by:, with_token:, ip:, locale: nil)
      token = with_token ? AiConnect::ConfirmPolicy.random_token('sgr_') : nil
      g = ConfirmationStore.create_grant(
        uid: uid, client_key: client_key, client_id: client_id, runtime: runtime,
        scope_key: AiConnect::ConfirmPolicy.scope_key(scope, tool), duration: duration,
        expires_at: AiConnect::ConfirmPolicy.expiry_for(duration, uid),
        token_hash: token ? AiConnect::ConfirmPolicy.hash_secret(token) : nil, token_prefix: token ? token[0, 10] : nil,
        granted_via: via, granted_by: granted_by || uid
      )
      tname = scope == 'tool' ? tool : nil
      ConfirmationStore.add_event(nil, 'autonomy_granted', uid: uid, actor_uid: granted_by || uid, tool: tname, client_id: client_id, ip: ip,
                                                             detail: { grant_id: g['id'], scope: g['scope'], duration: duration, expires_at: iso(g['expires_at']), via: via, runtime: runtime }.compact)
      if token
        ConfirmationStore.add_event(nil, 'grant_token_issued', uid: uid, tool: tname, client_id: client_id, ip: ip,
                                                                 detail: { grant_id: g['id'], prefix: g['token_prefix'], runtime: runtime }.compact)
      end
      notify_new_grant(g, locale)
      { token: token, grant: g }
    end

    def notify_new_grant(g, locale = nil)
      loc = locale || AiConnect::SiteContext.locale(g['uid']) || 'en'
      label = client_label(g['client_id'], g['runtime'])
      text = t(loc, :notify, app: label, what: covers_text(g, loc), until: until_text(g, loc))
      AiConnect::SiteContext.notify(g['uid'], label, text, '/ai-connect-plugin/ai-actions/permissions')
    rescue StandardError
      nil
    end

    # "Also approve the other waiting requests this rule covers": same member + same connection (+ runtime).
    def apply_to_waiting(g, registry, ip)
      settings = AiConnect::ConfirmPolicy.settings
      n = 0
      ConfirmationStore.pending_for_user(g['uid']).each do |a|
        next if a['expires_at'].to_i <= Time.now.to_i || a['client_key'] != g['client_key']
        next if g['runtime'] && a['runtime'] != g['runtime']
        next unless AiConnect::ConfirmPolicy.covers(g, a['tool'], a['risk'], settings) == 'yes'

        claimed = ConfirmationStore.claim(a['id'], a['uid'], via: 'apply')
        next unless claimed

        ConfirmationStore.add_event(a['id'], 'confirmed_via_grant', uid: a['uid'], actor_uid: a['uid'], tool: a['tool'],
                                                                   client_id: a['client_id'], ip: ip, detail: { grant_id: g['id'] })
        execute_confirmed(registry, claimed, ip: ip, how: 'grant', grant_id: g['id'])
        n += 1
      end
      n
    end

    # How many OTHER waiting requests of this member + connection a new grant of `scope` would cover.
    def coverable_count(action, scope)
      settings = AiConnect::ConfirmPolicy.settings
      probe = { 'scope' => AiConnect::ConfirmPolicy.scope_key(scope, action['tool']), 'runtime' => action['runtime'] }
      ConfirmationStore.pending_for_user(action['uid']).count do |x|
        x['id'] != action['id'] && x['client_key'] == action['client_key'] && (action['runtime'].nil? || x['runtime'] == action['runtime']) &&
          AiConnect::ConfirmPolicy.covers(probe, x['tool'], x['risk'], settings) == 'yes'
      end
    end

    # The confirmation declaration of a tool by full name (nil = not gated / unknown).
    def tool_declaration(registry, name)
      ns, short = name.to_s.split('.', 2)
      return nil if short.nil?

      registry.modules_for_namespace(ns).each do |m|
        tool = m.tools[short]
        next unless tool && declared?(tool) && tool[:required_scope].to_s != 'read'

        return { tool: tool, risk: risk(tool) }
      end
      nil
    end

    # Manifest: top-level block (only when at least one tool declares confirmation). Version 2.
    def manifest_block(tools)
      names = tools.select { |t| t[:confirmation] }.map { |t| t[:name] }
      return nil if names.empty?

      settings = AiConnect::ConfirmPolicy.settings
      grants_on = AiConnect::ConfirmPolicy.grants_on?(settings)
      b = base_url
      {
        version: 2, flow: FLOW, pending_status_code: 202, error_code: 'confirmation_required',
        status_url_template: "#{b}/api/ai-connect/v1/confirmations/{confirmation_id}",
        confirm_url_template: "#{b}/ai-connect-plugin/ai-actions?confirmation_id={confirmation_id}",
        confirm_page: "#{b}/ai-connect-plugin/ai-actions",
        confirmed_by: 'user', autonomy: grants_on, tools: names,
        inline: { secret_header: 'X-Servio-Confirm-Secret', decision_header: 'X-Servio-Confirm-Decision',
                  remember_header: 'X-Servio-Remember', secret_ttl_seconds: ttl, trusted_runtime: true },
        grants: {
          enabled: grants_on, header: 'X-Servio-Grant', status_header: 'X-Servio-Grant-Status',
          scopes: settings['category_enabled'] ? ['tool', 'category:destructive'] : ['tool'],
          financial_scopes: ['tool'],
          durations: AiConnect::ConfirmPolicy::DURATIONS.reject { |d| d == 'permanent' && !settings['permanent_enabled'] },
          trusted_runtime: true,
          request_url: "#{b}/ai-connect-plugin/ai-actions/grant-request",
          exchange_url: "#{b}/api/ai-connect/grants",
          revoke_url: "#{b}/api/ai-connect/grants/revoke",
          manage_url: manage_url
        },
        runtime_signature: AiConnect::RuntimeSignature.manifest_block(settings),
        client_labels: AiConnect::ConfirmPolicy::RUNTIMES.transform_values { |v| v[:label] }
      }
    end
  end
end
