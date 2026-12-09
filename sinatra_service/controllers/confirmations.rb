# frozen_string_literal: true

require 'cgi'
require 'json'
require 'uri'
require 'digest'
require 'base64'

# ConfirmationsController — the human step of the user confirmation flow (v1 1.2.7, v2 1.3.0).
#
# Pages are rendered by the bridge and shown by Discourse under /ai-connect-plugin/ai-actions (ProxyController):
#   * AI actions waiting for the member (Confirm and run / Reject, "approve and remember for …", "apply to the other
#     waiting requests"),
#   * My AI agents' permissions (standing grants: list, Remove, New rule, waiting requests, history),
#   * the grant request (the settings toggle of a trusted app: Allow / Don't allow → one-time code, PKCE S256),
#   * the administrators' page (every grant and waiting request of the site, revoke / reject, events).
# Every decision is a POST to Discourse with the session's CSRF token (SEC-23); Discourse refuses API-key /
# user-API-key / Authorization requests before proxying, so an agent holding a token can never confirm.
module ConfirmationsController
  T = {
    'en' => {
      title: 'AI actions', heading: 'AI actions waiting for your confirmation',
      intro: 'An AI assistant you connected asked to do these things in your name. Nothing happens until you confirm.',
      none: 'Nothing is waiting for your confirmation.',
      what: 'What will happen', tech: 'Technical details', client: 'Asked by', requested: 'Asked at',
      expires: 'Expires', confirm: 'Confirm and run', reject: 'Reject',
      remember: 'Approve and remember for', r_once: 'this time only', r_1h: 'one hour', r_today: 'until the end of today',
      r_permanent: 'until I remove it', r_conversation: 'this conversation',
      scope_label: 'Covers', s_tool: 'only this action', s_category: 'all hard-to-undo actions (deleting, suspending, silencing)',
      apply: 'Also approve the other waiting requests this rule covers (%<n>d)',
      grants: 'Actions you allowed without asking', remove: 'Remove', no_grants: 'None.',
      manage: 'My AI agents\' permissions', recent: 'Recent decisions', done_ok: 'Done. The action ran once, in your name.',
      done_fail: 'The action was confirmed but Discourse refused it: %<error>s',
      rejected: 'Rejected. Nothing was done.', running: 'Confirmed. The action is running now, once, in your name. Refresh this page in a moment to see the result.', gone: 'This request is no longer waiting (status: %<status>s).',
      not_found: 'This request was not found for your account.', revoked: 'Removed. The assistant will ask again next time.',
      remembered: 'Remembered: %<app>s may %<what>s without asking you, %<until>s.',
      applied: 'Also approved %<n>d other waiting request(s).',
      refused_grant: 'The action ran, but it was not remembered: %<reason>s.',
      st_pending: 'waiting', st_executed: 'done', st_failed: 'failed', st_rejected: 'rejected', st_expired: 'expired', st_executing: 'running',
      perm_title: 'My AI agents\' permissions',
      perm_intro: 'Apps you connected may run these actions in your name without asking you first. Remove a rule to be asked again.',
      col_app: 'App', col_scope: 'May run', col_until: 'Until', col_given: 'Given', col_used: 'Last used', never_used: 'not used yet',
      uses: '%<n>d time(s)', held: 'held by the app only', not_in_force: 'not in force now', until_revoked: 'until you remove it',
      new_rule: 'New rule', new_intro: 'Let an app you are connected with run one action without asking you.',
      new_app: 'App', new_tool: 'Action', new_duration: 'For', add: 'Add the rule', no_connections: 'You have no connected AI app.',
      no_tools: 'No action of this site needs your confirmation.', rule_added: 'Rule added.',
      cant_grant: 'Your group may not give standing permissions on this site (the administrator decides). You can still approve each action.',
      grants_off: 'The administrator has turned standing permissions off. You can still approve each action.',
      waiting: 'Waiting requests', open_actions: 'Open AI actions', history: 'History',
      ev_autonomy_granted: 'permission given', ev_autonomy_revoked: 'permission removed', ev_grant_revoked_runtime: 'removed by the app',
      ev_autonomous_execute: 'ran without asking', ev_grant_refused: 'permission refused', ev_grant_requested: 'permission requested',
      ev_grant_token_issued: 'app received the permission', ev_confirmed_inline: 'approved in the app', ev_rejected_inline: 'declined in the app',
      gr_title: 'Allow an app to act without asking', gr_intro: '%<app>s asks for permission to %<what>s on this site in your name, %<until>s, without asking you each time.',
      gr_conn: 'Connection: %<client>s', gr_allow: 'Allow', gr_deny: 'Don\'t allow', gr_invalid: 'This request is not valid (%<reason>s). Nothing was changed.',
      gr_code: 'Allowed. Copy this one-time code into %<app>s (valid 5 minutes):', gr_denied: 'Not allowed. Nothing was changed.',
      gr_refused: 'This permission cannot be given: %<reason>s.',
      adm_title: 'AI Connect — confirmations (administrators)', adm_settings: 'Settings (Admin › Settings › Plugins, filter "ai_connect")',
      adm_grants: 'Standing permissions on this site', adm_pending: 'Waiting requests', adm_events: 'Latest events',
      adm_reject: 'Reject', adm_done: 'Done.', adm_none: 'None.',
      adm_state: 'Settings now: permissions %<on>s, kill switch %<kill>s, "all hard-to-undo" %<cat>s, "until removed" %<perm>s, trusted apps: %<apps>s.',
      on: 'on', off: 'off', nobody: 'none',
      notice_new: 'An app received a new permission to act without asking you. Check "My AI agents\' permissions".'
    },
    'he' => {
      title: 'פעולות AI', heading: 'פעולות AI שמחכות לאישור שלך',
      intro: 'עוזר AI שחיברת ביקש לעשות את הדברים האלה בשמך. שום דבר לא קורה עד שתאשר.',
      none: 'אין כרגע פעולות שמחכות לאישור שלך.',
      what: 'מה יקרה', tech: 'פרטים טכניים', client: 'מי ביקש', requested: 'מתי ביקש',
      expires: 'בתוקף עד', confirm: 'לאשר ולבצע', reject: 'לדחות',
      remember: 'לאשר ולזכור', r_once: 'רק הפעם', r_1h: 'לשעה', r_today: 'עד סוף היום', r_permanent: 'עד שאבטל',
      r_conversation: 'לשיחה הזאת',
      scope_label: 'חל על', s_tool: 'רק הפעולה הזאת', s_category: 'כל הפעולות שקשה לבטל (מחיקה, השעיה, השתקה)',
      apply: 'לאשר גם את שאר הבקשות הממתינות שהכלל הזה חל עליהן (%<n>d)',
      grants: 'פעולות שהרשית בלי לשאול', remove: 'להסיר', no_grants: 'אין.',
      manage: 'ההרשאות של סוכני ה-AI שלי', recent: 'החלטות אחרונות', done_ok: 'בוצע. הפעולה רצה פעם אחת, בשמך.',
      done_fail: 'אישרת, אבל Discourse סירב לבצע: %<error>s',
      rejected: 'נדחה. שום דבר לא בוצע.', running: 'אושר. הפעולה רצה עכשיו, פעם אחת, בשמך. רעננו את הדף בעוד רגע כדי לראות את התוצאה.', gone: 'הבקשה הזאת כבר לא מחכה (מצב: %<status>s).',
      not_found: 'הבקשה לא נמצאה בחשבון שלך.', revoked: 'הוסר. העוזר יבקש אישור שוב בפעם הבאה.',
      remembered: 'נשמר: %<app>s יכול %<what>s בלי לשאול אותך, %<until>s.',
      applied: 'אושרו גם %<n>d בקשות ממתינות נוספות.',
      refused_grant: 'הפעולה בוצעה, אבל לא נשמרה כהרשאה: %<reason>s.',
      st_pending: 'ממתין', st_executed: 'בוצע', st_failed: 'נכשל', st_rejected: 'נדחה', st_expired: 'פג תוקף', st_executing: 'בביצוע',
      perm_title: 'ההרשאות של סוכני ה-AI שלי',
      perm_intro: 'אפליקציות שחיברת יכולות לבצע את הפעולות האלה בשמך בלי לשאול קודם. מסירים כלל כדי שישאלו שוב.',
      col_app: 'אפליקציה', col_scope: 'מותר', col_until: 'עד', col_given: 'ניתן', col_used: 'שימוש אחרון', never_used: 'עוד לא בשימוש',
      uses: '%<n>d פעמים', held: 'נמצא רק אצל האפליקציה', not_in_force: 'לא בתוקף כרגע', until_revoked: 'עד שתבטל',
      new_rule: 'כלל חדש', new_intro: 'לתת לאפליקציה שמחוברת אליך לבצע פעולה אחת בלי לשאול אותך.',
      new_app: 'אפליקציה', new_tool: 'פעולה', new_duration: 'לכמה זמן', add: 'להוסיף את הכלל', no_connections: 'אין לך אפליקציית AI מחוברת.',
      no_tools: 'אין באתר הזה פעולה שצריכה את האישור שלך.', rule_added: 'הכלל נוסף.',
      cant_grant: 'הקבוצה שלך לא יכולה לתת הרשאות קבועות באתר הזה (המנהל מחליט). עדיין אפשר לאשר כל פעולה בנפרד.',
      grants_off: 'המנהל כיבה את ההרשאות הקבועות. עדיין אפשר לאשר כל פעולה בנפרד.',
      waiting: 'בקשות ממתינות', open_actions: 'לפתוח את פעולות ה-AI', history: 'היסטוריה',
      ev_autonomy_granted: 'ניתנה הרשאה', ev_autonomy_revoked: 'הרשאה הוסרה', ev_grant_revoked_runtime: 'הוסרה על ידי האפליקציה',
      ev_autonomous_execute: 'רץ בלי לשאול', ev_grant_refused: 'הרשאה נדחתה', ev_grant_requested: 'התבקשה הרשאה',
      ev_grant_token_issued: 'האפליקציה קיבלה את ההרשאה', ev_confirmed_inline: 'אושר באפליקציה', ev_rejected_inline: 'נדחה באפליקציה',
      gr_title: 'לתת לאפליקציה לפעול בלי לשאול', gr_intro: '%<app>s מבקש רשות %<what>s באתר הזה בשמך, %<until>s, בלי לשאול אותך בכל פעם.',
      gr_conn: 'חיבור: %<client>s', gr_allow: 'לאשר', gr_deny: 'לא לאשר', gr_invalid: 'הבקשה הזאת לא תקינה (%<reason>s). שום דבר לא השתנה.',
      gr_code: 'אושר. העתיקו את הקוד החד-פעמי הזה אל %<app>s (בתוקף 5 דקות):', gr_denied: 'לא אושר. שום דבר לא השתנה.',
      gr_refused: 'אי אפשר לתת את ההרשאה הזאת: %<reason>s.',
      adm_title: 'AI Connect — אישורים (מנהלים)', adm_settings: 'הגדרות (ניהול › הגדרות › תוספים, סינון "ai_connect")',
      adm_grants: 'הרשאות קבועות באתר', adm_pending: 'בקשות ממתינות', adm_events: 'אירועים אחרונים',
      adm_reject: 'לדחות', adm_done: 'בוצע.', adm_none: 'אין.',
      adm_state: 'ההגדרות כרגע: הרשאות %<on>s, מתג חירום %<kill>s, "כל הפעולות שקשה לבטל" %<cat>s, "עד שאבטל" %<perm>s, אפליקציות מהימנות: %<apps>s.',
      on: 'פעיל', off: 'כבוי', nobody: 'אין',
      notice_new: 'אפליקציה קיבלה הרשאה חדשה לפעול בלי לשאול אותך. כדאי לבדוק ב"ההרשאות של סוכני ה-AI שלי".'
    }
  }.freeze

  REASONS = {
    'en' => { 'no_permission' => 'your group may not give standing permissions', 'grants_disabled' => 'standing permissions are off on this site',
              'killed' => 'the administrator stopped all standing permissions', 'never_list' => 'this action is never remembered on this site',
              'financial_per_tool_only' => 'a money action can be allowed only on its own', 'category_off' => '"all hard-to-undo actions" is off on this site',
              'permanent_off' => '"until I remove it" is off on this site', 'bad_remember' => 'unknown choice' },
    'he' => { 'no_permission' => 'הקבוצה שלך לא יכולה לתת הרשאות קבועות', 'grants_disabled' => 'הרשאות קבועות כבויות באתר',
              'killed' => 'המנהל עצר את כל ההרשאות הקבועות', 'never_list' => 'הפעולה הזאת אף פעם לא נשמרת באתר',
              'financial_per_tool_only' => 'פעולה כספית אפשר להרשות רק בנפרד', 'category_off' => '"כל הפעולות שקשה לבטל" כבוי באתר',
              'permanent_off' => '"עד שאבטל" כבוי באתר', 'bad_remember' => 'בחירה לא מוכרת' }
  }.freeze

  module_function

  def lang(locale)
    AiConnect::Confirmation.lang(locale)
  end

  def tr(locale, key, **vars)
    str = T[lang(locale)][key] || T['en'][key]
    vars.empty? ? str : format(str, **vars)
  end

  def reason_text(locale, reason)
    (REASONS[lang(locale)] || {})[reason.to_s] || REASONS['en'][reason.to_s] || reason.to_s
  end

  def h(s)
    CGI.escapeHTML(s.to_s)
  end

  def client_name(client_id, runtime = nil)
    AiConnect::Confirmation.client_label(client_id, runtime)
  end

  def when_s(ts)
    ts ? Time.at(ts.to_i).utc.strftime('%Y-%m-%d %H:%M UTC') : '—'
  end

  def settings
    AiConnect::ConfirmPolicy.settings
  end

  def base_of(opts)
    opts[:base_path].to_s.sub(%r{/+\z}, '')
  end

  def csrf_field(opts)
    "<input type=\"hidden\" name=\"authenticity_token\" value=\"#{h opts[:csrf]}\">"
  end

  def layout(loc, title, inner)
    rtl = lang(loc) == 'he'
    <<~HTML
      <!DOCTYPE html><html lang="#{lang(loc)}" dir="#{rtl ? 'rtl' : 'ltr'}"><head><meta charset="utf-8">
      <meta name="viewport" content="width=device-width, initial-scale=1"><meta name="referrer" content="no-referrer"><title>#{h title}</title>
      <style>
        body{font-family:system-ui,-apple-system,sans-serif;max-width:760px;margin:32px auto;padding:0 16px;color:#222;background:#fff}
        h1{font-size:1.4em} h2{font-size:1.15em;margin:18px 0 8px} .muted{color:#666}
        .card{border:1px solid #ccc;border-radius:8px;padding:16px;margin:16px 0}
        .card ul{margin:6px 0 10px} .meta{font-size:.9em;color:#555}
        .notice{padding:12px;border-radius:6px;margin:16px 0;background:#eef6ff;border:1px solid #9cc3ef}
        .notice.error{background:#fdecec;border-color:#e99} .notice.ok{background:#ecf9ee;border-color:#8c8}
        button{padding:8px 16px;border-radius:6px;border:1px solid #888;cursor:pointer;font-size:1em}
        button.confirm{background:#b3261e;color:#fff;border-color:#b3261e} button.link{border:none;background:none;color:#06c;padding:0 4px}
        form.inline{display:inline} details{margin-top:8px;font-size:.85em} pre{white-space:pre-wrap;word-break:break-word;background:#f6f6f6;padding:8px}
        table{border-collapse:collapse;width:100%;font-size:.92em} td,th{border-bottom:1px solid #ddd;padding:6px;text-align:start;vertical-align:top}
        .remember{margin:10px 0;padding:8px;background:#fafafa;border-radius:6px} code.big{font-size:1.1em;word-break:break-all}
        nav a{margin-inline-end:12px}
      </style></head><body>
      #{inner}
      </body></html>
    HTML
  end

  def nav(loc, opts)
    base = base_of(opts)
    "<nav><a href=\"#{h base}/ai-connect-plugin/ai-actions\">#{h tr(loc, :title)}</a>" \
      "<a href=\"#{h base}/ai-connect-plugin/ai-actions/permissions\">#{h tr(loc, :manage)}</a></nav>"
  end

  def notice_html(notice, kind)
    return '' if notice.nil? || notice.to_s.empty?

    Array(notice).map { |n| "<div class=\"notice #{h kind}\">#{h n}</div>" }.join
  end

  def unseen_notice(uid, loc)
    ConfirmationStore.unseen_grants(uid).positive? ? "<div class=\"notice\">#{h tr(loc, :notice_new)}</div>" : ''
  rescue StandardError
    ''
  end

  def grant_what(g, loc)
    scope = g['scope'].to_s
    scope == 'category:destructive' ? tr(loc, :s_category) : scope.delete_prefix('tool:')
  end

  # ── AI actions (waiting requests) ──
  def page(uid, opts, notice: nil, notice_kind: 'info')
    loc = opts[:locale]
    base = base_of(opts)
    pending = ConfirmationStore.pending_for_user(uid)
    focus = opts[:focus].to_s
    pending = pending.partition { |a| a['id'] == focus }.flatten unless focus.empty?
    grants = ConfirmationStore.list_grants(uid)
    recent = ConfirmationStore.recent_for_user(uid, 10)
    may_grant = AiConnect::ConfirmPolicy.user_may_grant?(uid)
    set = settings

    cards = pending.map { |a| card(a, loc, opts, may_grant, set) }.join
    cards = "<p class=\"muted\">#{h tr(loc, :none)}</p>" if cards.empty?
    grant_rows = grants.map do |g|
      <<~HTML
        <li>#{h grant_what(g, loc)} — #{h client_name(g['client_id'], g['runtime'])}
          <form method="post" action="#{h base}/ai-connect-plugin/ai-actions/autonomy/revoke" class="inline">
            #{csrf_field(opts)}<input type="hidden" name="grant_id" value="#{h g['id']}">
            <button type="submit" class="link">#{h tr(loc, :remove)}</button>
          </form></li>
      HTML
    end.join
    grant_rows = "<li class=\"muted\">#{h tr(loc, :no_grants)}</li>" if grant_rows.empty?
    recent_rows = recent.map do |a|
      "<li>#{h a['summary']} — <strong>#{h tr(loc, :"st_#{a['status']}")}</strong> <span class=\"muted\">#{h when_s(a['decided_at'] || a['created_at'])}</span></li>"
    end.join

    layout(loc, tr(loc, :title), <<~HTML)
      #{nav(loc, opts)}
      <h1>#{h tr(loc, :heading)}</h1>
      <p class="muted">#{h tr(loc, :intro)}</p>
      #{unseen_notice(uid, loc)}
      #{notice_html(notice, notice_kind)}
      #{cards}
      <h2>#{h tr(loc, :grants)}</h2><ul>#{grant_rows}</ul>
      #{recent_rows.empty? ? '' : "<h2>#{h tr(loc, :recent)}</h2><ul>#{recent_rows}</ul>"}
    HTML
  end

  def remember_controls(a, loc, may_grant, set)
    return '' unless may_grant && AiConnect::ConfirmPolicy.grants_on?(set)
    return '' if AiConnect::ConfirmPolicy.on_never_list?(a['tool'], set)

    durations = AiConnect::ConfirmPolicy::PAGE_DURATIONS.reject { |d| d == 'permanent' && !set['permanent_enabled'] }
    options = durations.map { |d| "<option value=\"#{d}\">#{h tr(loc, :"r_#{d}")}</option>" }.join
    category_ok = a['risk'] != 'financial' && set['category_enabled']
    scope_sel = if category_ok
                  "<label>#{h tr(loc, :scope_label)} <select name=\"remember_scope\"><option value=\"tool\">#{h tr(loc, :s_tool)}</option>" \
                    "<option value=\"category\">#{h tr(loc, :s_category)}</option></select></label>"
                else
                  '<input type="hidden" name="remember_scope" value="tool">'
                end
    n = AiConnect::Confirmation.coverable_count(a, 'tool')
    n = [n, AiConnect::Confirmation.coverable_count(a, 'category')].max if category_ok
    apply = n.positive? ? "<p><label><input type=\"checkbox\" name=\"apply\" value=\"1\"> #{h tr(loc, :apply, n: n)}</label></p>" : ''
    <<~HTML
      <div class="remember"><label>#{h tr(loc, :remember)} <select name="remember_duration">#{options}</select></label>
      #{scope_sel}#{apply}</div>
    HTML
  end

  def card(a, loc, opts, may_grant, set)
    base = base_of(opts)
    details = Array(a['details']).map { |d| "<li>#{h d}</li>" }.join
    preview = a['preview'] ? JSON.pretty_generate(a['preview']) : '{}'
    <<~HTML
      <div class="card" id="#{h a['id']}">
        <h2>#{h a['summary']}</h2>
        #{details.empty? ? '' : "<strong>#{h tr(loc, :what)}</strong><ul>#{details}</ul>"}
        <div class="meta">#{h tr(loc, :client)}: #{h client_name(a['client_id'], a['runtime'])} · #{h tr(loc, :requested)}: #{h when_s(a['created_at'])} · #{h tr(loc, :expires)}: #{h when_s(a['expires_at'])}</div>
        <form method="post" action="#{h base}/ai-connect-plugin/ai-actions/decide">
          #{csrf_field(opts)}
          <input type="hidden" name="confirmation_id" value="#{h a['id']}">
          #{remember_controls(a, loc, may_grant, set)}
          <button type="submit" name="decision" value="confirm" class="confirm">#{h tr(loc, :confirm)}</button>
          <button type="submit" name="decision" value="reject">#{h tr(loc, :reject)}</button>
        </form>
        <details><summary>#{h tr(loc, :tech)}</summary><p><code>#{h a['tool']}</code> · #{h a['risk']} · <code>#{h a['id']}</code></p><pre>#{h preview}</pre></details>
      </div>
    HTML
  end

  # Returns [http_status, html].
  def decide(uid, body, registry, opts)
    loc = opts[:locale]
    id = body['confirmation_id'].to_s
    decision = body['decision'].to_s
    return [400, page(uid, opts, notice: tr(loc, :not_found), notice_kind: 'error')] if id.empty? || !%w[confirm reject].include?(decision)

    ConfirmationStore.sweep!
    if decision == 'reject'
      action = ConfirmationStore.reject(id, uid, via: 'page')
      return gone(uid, id, opts) unless action

      ConfirmationStore.add_event(id, 'rejected', uid: uid, actor_uid: uid, tool: action['tool'], client_id: action['client_id'], ip: opts[:ip])
      return [200, page(uid, opts, notice: tr(loc, :rejected), notice_kind: 'info')]
    end

    action = ConfirmationStore.claim(id, uid, via: 'page')
    return gone(uid, id, opts) unless action

    ConfirmationStore.add_event(id, 'confirmed', uid: uid, actor_uid: uid, tool: action['tool'], client_id: action['client_id'], ip: opts[:ip])
    notes = []
    remember = page_remember(body)
    grant = nil
    if remember
      refusal = AiConnect::ConfirmPolicy.grant_refusal(set: settings, may_grant: AiConnect::ConfirmPolicy.user_may_grant?(uid),
                                                       scope: remember[:scope], duration: remember[:duration], risk: action['risk'], tool: action['tool'])
      if refusal
        ConfirmationStore.add_event(id, 'grant_refused', uid: uid, actor_uid: uid, tool: action['tool'], client_id: action['client_id'], ip: opts[:ip],
                                                         detail: { reason: refusal, scope: remember[:scope], duration: remember[:duration], via: 'page' })
        notes << tr(loc, :refused_grant, reason: reason_text(loc, refusal))
      else
        made = AiConnect::Confirmation.create_grant(uid: uid, client_key: action['client_key'], client_id: action['client_id'],
                                                    runtime: action['runtime'], scope: remember[:scope], tool: action['tool'],
                                                    duration: remember[:duration], via: 'confirm_page', granted_by: uid,
                                                    with_token: false, ip: opts[:ip], locale: loc)
        grant = made[:grant]
        notes << tr(loc, :remembered, app: client_name(grant['client_id'], grant['runtime']),
                                      what: AiConnect::Confirmation.covers_text(grant, loc), until: AiConnect::Confirmation.until_text(grant, loc))
      end
    end
    apply = grant && AiConnect::Confirmation.truthy?(body['apply'])
    ctx_snapshot = AiConnect::SiteContext.provided
    # The tool calls Discourse back, and this request is itself being served by Discourse. On a single-worker
    # Discourse a synchronous run would wait for the worker that waits for us (seen on DEV in 1.2.7). So the action
    # (and "apply to the other waiting requests") runs in its own thread; we wait a few seconds for it and otherwise
    # tell the user it is running (status_url / a refresh shows it).
    worker = Thread.new do
      AiConnect::SiteContext.with_provided(ctx_snapshot) do
        stored = AiConnect::Confirmation.execute_confirmed(registry, action, ip: opts[:ip])
        applied = apply ? AiConnect::Confirmation.apply_to_waiting(grant, registry, opts[:ip]) : 0
        [stored, applied]
      end
    rescue StandardError => e
      ConfirmationStore.add_event(action['id'], 'execution_failed', uid: uid, actor_uid: uid, tool: action['tool'],
                                                                    client_id: action['client_id'], ip: opts[:ip])
      [ConfirmationStore.finish(action['id'], false, { error: 'execution_error', message: e.class.name }), 0]
    end
    out = worker.join(sync_wait) ? worker.value : nil
    return [200, page(uid, opts, notice: notes + [tr(loc, :running)], notice_kind: 'info')] if out.nil?

    stored, applied = out
    notes << tr(loc, :applied, n: applied) if applied.to_i.positive?
    if stored['status'] == 'executed'
      [200, page(uid, opts, notice: [tr(loc, :done_ok)] + notes, notice_kind: 'ok')]
    else
      err = stored && stored['result'].is_a?(Hash) ? (stored['result']['message'] || stored['result']['error']) : 'error'
      [200, page(uid, opts, notice: [tr(loc, :done_fail, error: err.to_s)] + notes, notice_kind: 'error')]
    end
  end

  # remember_duration (once|1h|today|permanent) + remember_scope (tool|category); v1 checkbox autonomy=1 = tool, until removed.
  def page_remember(body)
    d = body['remember_duration'].to_s
    if d.empty? || d == 'once'
      return AiConnect::Confirmation.truthy?(body['autonomy']) ? { scope: 'tool', duration: 'permanent' } : nil
    end

    scope = %w[category group].include?(body['remember_scope'].to_s) ? 'category' : 'tool'
    { scope: scope, duration: d }
  end

  def sync_wait
    ENV['RACK_ENV'] == 'test' ? 30 : Float(ENV.fetch('AI_CONNECT_CONFIRM_WAIT', '3'))
  rescue ArgumentError
    3
  end

  def gone(uid, id, opts)
    loc = opts[:locale]
    a = ConfirmationStore.find(id)
    return [404, page(uid, opts, notice: tr(loc, :not_found), notice_kind: 'error')] if a.nil? || a['uid'] != uid

    [409, page(uid, opts, notice: tr(loc, :gone, status: tr(loc, :"st_#{a['status']}")), notice_kind: 'error')]
  end

  def revoke_grant(uid, grant_id, opts, back: :actions)
    g = ConfirmationStore.revoke_grant(grant_id, uid, by: "user:#{uid}")
    notice = nil
    if g
      ConfirmationStore.add_event(nil, 'autonomy_revoked', uid: uid, actor_uid: uid, tool: g['scope'].to_s.delete_prefix('tool:'),
                                                           client_id: g['client_id'], ip: opts[:ip], detail: { grant_id: g['id'], by: "user:#{uid}" })
      notice = tr(opts[:locale], :revoked)
    end
    back == :permissions ? permissions(uid, opts, notice: notice, notice_kind: "ok") : page(uid, opts, notice: notice, notice_kind: "ok")
  end

  # ── My AI agents' permissions ──
  def grantable_tools(registry)
    registry.all_modules.flat_map do |m|
      m.tools.values.select { |t| AiConnect::Confirmation.declared?(t) && t[:required_scope].to_s != 'read' }
       .map { |t| { name: t[:name], risk: AiConnect::Confirmation.risk(t) } }
    end
  end

  def permissions(uid, opts, notice: nil, notice_kind: 'info', registry: nil)
    loc = opts[:locale]
    base = base_of(opts)
    registry ||= DiscourseAiConnect.settings.module_registry
    set = settings
    may_grant = AiConnect::ConfirmPolicy.user_may_grant?(uid)
    unseen = unseen_notice(uid, loc)
    ConfirmationStore.mark_grants_seen(uid)
    rows = ConfirmationStore.list_grants(uid).map do |g|
      st = AiConnect::ConfirmPolicy.grant_state(g, set) || (may_grant ? nil : 'off')
      until_s = g['expires_at'] ? when_s(g['expires_at']) : tr(loc, :until_revoked)
      used = g['last_used_at'] ? "#{when_s(g['last_used_at'])} · #{tr(loc, :uses, n: g['use_count'].to_i)}" : tr(loc, :never_used)
      flags = []
      flags << tr(loc, :held) if g['token_hash']
      flags << tr(loc, :not_in_force) if st
      <<~HTML
        <tr><td>#{h client_name(g['client_id'], g['runtime'])}</td><td>#{h grant_what(g, loc)}#{flags.empty? ? '' : "<br><span class=\"muted\">#{h flags.join(' · ')}</span>"}</td>
        <td>#{h until_s}</td><td>#{h when_s(g['created_at'])}</td><td>#{h used}</td>
        <td><form method="post" action="#{h base}/ai-connect-plugin/ai-actions/permissions/revoke" class="inline">#{csrf_field(opts)}
          <input type="hidden" name="grant_id" value="#{h g['id']}"><button type="submit">#{h tr(loc, :remove)}</button></form></td></tr>
      HTML
    end.join
    table = if rows.empty?
              "<p class=\"muted\">#{h tr(loc, :no_grants)}</p>"
            else
              "<table><tr><th>#{h tr(loc, :col_app)}</th><th>#{h tr(loc, :col_scope)}</th><th>#{h tr(loc, :col_until)}</th>" \
                "<th>#{h tr(loc, :col_given)}</th><th>#{h tr(loc, :col_used)}</th><th></th></tr>#{rows}</table>"
            end
    pending = ConfirmationStore.pending_for_user(uid)
    waiting = if pending.empty?
                ''
              else
                items = pending.map do |a|
                  "<li>#{h a['summary']} — <a href=\"#{h base}/ai-connect-plugin/ai-actions?confirmation_id=#{h a['id']}\">#{h tr(loc, :open_actions)}</a></li>"
                end.join
                "<h2>#{h tr(loc, :waiting)}</h2><ul>#{items}</ul>"
              end
    hist = ConfirmationStore.events_for_user(uid, 40).select { |e| T['en'].key?(:"ev_#{e['event']}") }.first(20).map do |e|
      "<li>#{h when_s(e['created_at'])} — #{h tr(loc, :"ev_#{e['event']}")}#{e['tool'].to_s.empty? ? '' : " · <code>#{h e['tool']}</code>"}</li>"
    end.join

    layout(loc, tr(loc, :perm_title), <<~HTML)
      #{nav(loc, opts)}
      <h1>#{h tr(loc, :perm_title)}</h1>
      <p class="muted">#{h tr(loc, :perm_intro)}</p>
      #{unseen}#{notice_html(notice, notice_kind)}
      #{table}
      <h2>#{h tr(loc, :new_rule)}</h2>#{new_rule_form(uid, loc, opts, registry, set, may_grant)}
      #{waiting}
      #{hist.empty? ? '' : "<h2>#{h tr(loc, :history)}</h2><ul>#{hist}</ul>"}
    HTML
  end

  def new_rule_form(uid, loc, opts, registry, set, may_grant)
    return "<p class=\"muted\">#{h tr(loc, :grants_off)}</p>" unless AiConnect::ConfirmPolicy.grants_on?(set)
    return "<p class=\"muted\">#{h tr(loc, :cant_grant)}</p>" unless may_grant

    conns = ConfirmationStore.connections_of(uid)
    tools = grantable_tools(registry).reject { |t| AiConnect::ConfirmPolicy.on_never_list?(t[:name], set) }
    return "<p class=\"muted\">#{h tr(loc, :no_connections)}</p>" if conns.empty?
    return "<p class=\"muted\">#{h tr(loc, :no_tools)}</p>" if tools.empty?

    apps = conns.map { |c| "<option value=\"#{h c}\">#{h client_name(c)}</option>" }.join
    topts = tools.map { |t| "<option value=\"#{h t[:name]}\">#{h t[:name]}</option>" }.join
    durs = %w[1h today permanent].reject { |d| d == 'permanent' && !set['permanent_enabled'] }
                                 .map { |d| "<option value=\"#{d}\">#{h tr(loc, :"r_#{d}")}</option>" }.join
    <<~HTML
      <p class="muted">#{h tr(loc, :new_intro)}</p>
      <form method="post" action="#{h base_of(opts)}/ai-connect-plugin/ai-actions/permissions/new">#{csrf_field(opts)}
        <label>#{h tr(loc, :new_app)} <select name="client_id">#{apps}</select></label>
        <label>#{h tr(loc, :new_tool)} <select name="tool">#{topts}</select></label>
        <label>#{h tr(loc, :new_duration)} <select name="duration">#{durs}</select></label>
        <button type="submit">#{h tr(loc, :add)}</button></form>
    HTML
  end

  # POST "New rule": one grantable tool, for a connection the member holds; 1 h / today / until removed.
  def new_rule(uid, body, registry, opts)
    loc = opts[:locale]
    client_id = body['client_id'].to_s
    tool = body['tool'].to_s
    duration = body['duration'].to_s
    decl = AiConnect::Confirmation.tool_declaration(registry, tool)
    unless decl && ConfirmationStore.connections_of(uid).include?(client_id) && %w[1h today permanent].include?(duration)
      return [400, permissions(uid, opts, notice: tr(loc, :gr_invalid, reason: 'input'), notice_kind: 'error', registry: registry)]
    end

    refusal = AiConnect::ConfirmPolicy.grant_refusal(set: settings, may_grant: AiConnect::ConfirmPolicy.user_may_grant?(uid),
                                                     scope: 'tool', duration: duration, risk: decl[:risk], tool: tool)
    if refusal
      ConfirmationStore.add_event(nil, 'grant_refused', uid: uid, actor_uid: uid, tool: tool, client_id: client_id, ip: opts[:ip],
                                                        detail: { reason: refusal, via: 'permissions_page' })
      return [403, permissions(uid, opts, notice: tr(loc, :gr_refused, reason: reason_text(loc, refusal)), notice_kind: 'error', registry: registry)]
    end

    AiConnect::Confirmation.create_grant(uid: uid, client_key: AiConnect::Confirmation.client_key(client_id), client_id: client_id,
                                         runtime: nil, scope: 'tool', tool: tool, duration: duration, via: 'permissions_page',
                                         granted_by: uid, with_token: false, ip: opts[:ip], locale: loc)
    [200, permissions(uid, opts, notice: tr(loc, :rule_added), notice_kind: 'ok', registry: registry)]
  end

  # ── grant request (settings toggle of a trusted runtime) ──
  def pkce_s256(verifier)
    Base64.urlsafe_encode64(Digest::SHA256.digest(verifier.to_s), padding: false)
  end

  # The runtime whose OWN OAuth client registered this redirect URI (exact match); OOB only when the request's
  # client IS that client. nil = refused (never a redirect).
  def grant_request_runtime(uri, client)
    settings['trusted_runtimes'].each do |rt|
      (AiConnect::ConfirmPolicy::RUNTIMES.dig(rt, :clients) || []).each do |rc|
        c = DB.get_client(rc)
        next unless c && c['client_id'] == rc

        reg = RedirectUri.registered_list(c['redirect_uris'])
        return rt if !uri.empty? && uri != RedirectUri::OOB && reg.include?(uri)
        return rt if (uri.empty? || uri == RedirectUri::OOB) && client['client_id'] == rc && reg.include?(RedirectUri::OOB)
      end
    end
    nil
  end

  # → { ok: true, req: {...} } | { ok: false, reason: }
  def validate_grant_request(q, uid, registry)
    scope = q['scope'].to_s == 'group' ? 'category' : q['scope'].to_s
    duration = q['duration'].to_s
    tool = q['tool'].to_s
    return { ok: false, reason: 'state' } unless q['state'].to_s.match?(/\A[A-Za-z0-9_-]{8,128}\z/)
    unless q['code_challenge_method'].to_s == 'S256' && q['code_challenge'].to_s.match?(/\A[A-Za-z0-9_-]{43,128}\z/)
      return { ok: false, reason: 'pkce' }
    end
    unless AiConnect::ConfirmPolicy::SCOPES.include?(scope) && AiConnect::ConfirmPolicy::DURATIONS.include?(duration) && duration != 'once'
      return { ok: false, reason: 'scope_or_duration' }
    end

    risk = 'destructive'
    if scope == 'tool'
      return { ok: false, reason: 'tool' } unless tool.match?(AiConnect::ConfirmPolicy::TOOL_RE)

      decl = AiConnect::Confirmation.tool_declaration(registry, tool)
      return { ok: false, reason: 'tool' } unless decl

      risk = decl[:risk]
    end
    client = DB.get_client(q['client_id'].to_s)
    return { ok: false, reason: 'client' } unless client
    return { ok: false, reason: 'not_connected' } unless ConfirmationStore.connections_of(uid).include?(client['client_id'])

    uri = q['redirect_uri'].to_s
    runtime = grant_request_runtime(uri, client)
    return { ok: false, reason: 'redirect_uri' } unless runtime

    { ok: true, req: { scope: scope, duration: duration, tool: scope == 'tool' ? tool : nil, risk: risk, client: client,
                       runtime: runtime, redirect_uri: uri.empty? ? RedirectUri::OOB : uri, state: q['state'].to_s,
                       code_challenge: q['code_challenge'].to_s } }
  end

  def gr_fields(q)
    %w[client_id scope tool duration redirect_uri state code_challenge code_challenge_method].map do |k|
      "<input type=\"hidden\" name=\"#{k}\" value=\"#{h q[k]}\">"
    end.join
  end

  def gr_texts(req, loc)
    g = { 'scope' => AiConnect::ConfirmPolicy.scope_key(req[:scope], req[:tool]), 'duration' => req[:duration] }
    [AiConnect::Confirmation.covers_text(g, loc), AiConnect::Confirmation.until_text(g, loc)]
  end

  def gr_error(loc, reason)
    layout(loc, tr(loc, :gr_title), "<h1>#{h tr(loc, :gr_title)}</h1>#{notice_html(tr(loc, :gr_invalid, reason: reason), 'error')}")
  end

  def grant_request_page(uid, q, registry, opts)
    loc = opts[:locale]
    v = validate_grant_request(q, uid, registry)
    return [400, gr_error(loc, v[:reason])] unless v[:ok]

    req = v[:req]
    what, until_s = gr_texts(req, loc)
    app = AiConnect::ConfirmPolicy.runtime_label(req[:runtime])
    blocked = AiConnect::ConfirmPolicy.grant_refusal(set: settings, may_grant: AiConnect::ConfirmPolicy.user_may_grant?(uid),
                                                     scope: req[:scope], duration: req[:duration], risk: req[:risk], tool: req[:tool])
    warn = blocked ? notice_html(tr(loc, :gr_refused, reason: reason_text(loc, blocked)), 'error') : ''
    allow = blocked ? '' : "<button type=\"submit\" name=\"decision\" value=\"allow\" class=\"confirm\">#{h tr(loc, :gr_allow)}</button>"
    html = layout(loc, tr(loc, :gr_title), <<~HTML)
      <h1>#{h tr(loc, :gr_title)}</h1>
      <p>#{h tr(loc, :gr_intro, app: app, what: what, until: until_s)}</p>
      <p class="muted">#{h tr(loc, :gr_conn, client: client_name(req[:client]['client_id']))}</p>
      #{warn}
      <form method="post" action="#{h base_of(opts)}/ai-connect-plugin/ai-actions/grant-request">#{csrf_field(opts)}#{gr_fields(q)}
        #{allow}
        <button type="submit" name="decision" value="deny">#{h tr(loc, :gr_deny)}</button>
      </form>
    HTML
    [200, html]
  end

  def with_query(uri, params)
    sep = uri.include?('?') ? '&' : '?'
    "#{uri}#{sep}#{URI.encode_www_form(params)}"
  end

  # → { redirect: url } | { status:, html: }
  def grant_request_decide(uid, body, registry, opts)
    loc = opts[:locale]
    v = validate_grant_request(body, uid, registry)
    return { status: 400, html: gr_error(loc, v[:reason]) } unless v[:ok]

    req = v[:req]
    oob = req[:redirect_uri] == RedirectUri::OOB
    cid = req[:client]['client_id']
    if body['decision'].to_s != 'allow'
      ConfirmationStore.add_event(nil, 'grant_requested', uid: uid, actor_uid: uid, tool: req[:tool], client_id: cid, ip: opts[:ip],
                                                          detail: { scope: req[:scope], duration: req[:duration], runtime: req[:runtime], outcome: 'denied' })
      return { status: 200, html: layout(loc, tr(loc, :gr_title), notice_html(tr(loc, :gr_denied), 'info')) } if oob

      return { redirect: with_query(req[:redirect_uri], error: 'access_denied', state: req[:state]) }
    end

    refusal = AiConnect::ConfirmPolicy.grant_refusal(set: settings, may_grant: AiConnect::ConfirmPolicy.user_may_grant?(uid),
                                                     scope: req[:scope], duration: req[:duration], risk: req[:risk], tool: req[:tool])
    if refusal
      ConfirmationStore.add_event(nil, 'grant_refused', uid: uid, actor_uid: uid, tool: req[:tool], client_id: cid, ip: opts[:ip],
                                                        detail: { reason: refusal, via: 'grant_request' })
      return { status: 403, html: layout(loc, tr(loc, :gr_title), notice_html(tr(loc, :gr_refused, reason: reason_text(loc, refusal)), 'error')) }
    end

    code = AiConnect::ConfirmPolicy.random_token('sgc_')
    ConfirmationStore.save_grant_code(
      code_hash: AiConnect::ConfirmPolicy.hash_secret(code), uid: uid, client_key: AiConnect::Confirmation.client_key(cid), client_id: cid,
      runtime: req[:runtime], scope_key: AiConnect::ConfirmPolicy.scope_key(req[:scope], req[:tool]), duration: req[:duration],
      code_challenge: req[:code_challenge], redirect_uri: req[:redirect_uri], ttl: AiConnect::Confirmation::GRANT_CODE_TTL
    )
    ConfirmationStore.add_event(nil, 'grant_requested', uid: uid, actor_uid: uid, tool: req[:tool], client_id: cid, ip: opts[:ip],
                                                        detail: { scope: req[:scope], duration: req[:duration], runtime: req[:runtime], outcome: 'allowed' })
    if oob
      app = AiConnect::ConfirmPolicy.runtime_label(req[:runtime])
      return { status: 200, html: layout(loc, tr(loc, :gr_title), "<p>#{h tr(loc, :gr_code, app: app)}</p><p><code class=\"big\">#{h code}</code></p>") }
    end

    { redirect: with_query(req[:redirect_uri], grant_code: code, state: req[:state]) }
  end

  def no_store
    { 'Cache-Control' => 'no-store' }
  end

  # POST exchange_url {grant_code, code_verifier} — Bearer of the same member + client AND a valid signature.
  # → [status, headers, body]; the grant token only in X-Servio-Grant.
  def exchange_grant_code(auth, sig, body, registry, ip)
    bad = [400, no_store, { success: false, error: 'invalid_grant', code: 'invalid_grant', message: 'The grant code is not valid.' }]
    code = body['grant_code'].to_s
    verifier = body['code_verifier'].to_s
    return bad unless code.start_with?('sgc_') && verifier.match?(/\A[A-Za-z0-9._~-]{43,128}\z/)

    row = ConfirmationStore.claim_grant_code(AiConnect::ConfirmPolicy.hash_secret(code))
    return bad unless row

    uid = auth[:uid]
    if row['uid'] != uid || row['client_key'] != AiConnect::Confirmation.client_key(auth[:client_id]) || row['runtime'] != sig[:runtime] ||
       !AiConnect::ConfirmPolicy.same_hash?(pkce_s256(verifier), row['code_challenge'].to_s)
      ConfirmationStore.add_event(nil, 'grant_refused', uid: uid, client_id: auth[:client_id], ip: ip, detail: { reason: 'exchange_mismatch' })
      return bad
    end

    scope = row['scope'].start_with?('tool:') ? 'tool' : 'category'
    tool = scope == 'tool' ? row['scope'].delete_prefix('tool:') : nil
    risk = 'destructive'
    if tool
      decl = AiConnect::Confirmation.tool_declaration(registry, tool)
      return [400, no_store, { success: false, error: 'invalid_grant', code: 'invalid_grant', message: 'That tool does not need confirmation on this site.' }] unless decl

      risk = decl[:risk]
    end
    refusal = AiConnect::ConfirmPolicy.grant_refusal(set: settings, may_grant: AiConnect::ConfirmPolicy.user_may_grant?(uid),
                                                     scope: scope, duration: row['duration'], risk: risk, tool: tool)
    if refusal
      ConfirmationStore.add_event(nil, 'grant_refused', uid: uid, tool: tool, client_id: auth[:client_id], ip: ip, detail: { reason: refusal, via: 'grant_request' })
      return [403, no_store, { success: false, error: 'grant_refused', code: 'grant_refused', reason: refusal, message: 'The site refused to create this permission.' }]
    end

    made = AiConnect::Confirmation.create_grant(uid: uid, client_key: row['client_key'], client_id: row['client_id'], runtime: sig[:runtime],
                                                scope: scope, tool: tool, duration: row['duration'], via: 'grant_request',
                                                granted_by: uid, with_token: true, ip: ip)
    [200, AiConnect::Confirmation.grant_headers(made[:token], made[:grant]), { success: true, grant: AiConnect::Confirmation.grant_info(made[:grant]) }]
  end

  # GET exchange_url — this connection's grants for this member (no secrets).
  def grants_for_runtime(auth, sig)
    set = settings
    ckey = AiConnect::Confirmation.client_key(auth[:client_id])
    ConfirmationStore.list_grants(auth[:uid]).select { |g| g['client_key'] == ckey && (g['runtime'].nil? || g['runtime'] == sig[:runtime]) }
                     .map { |g| AiConnect::Confirmation.grant_info(g).merge(state: AiConnect::ConfirmPolicy.grant_state(g, set) || 'active') }
  end

  # POST revoke_url with X-Servio-Grant — revoked at once. → [status, body]
  def revoke_by_token(auth, sig, token, ip)
    g = token.empty? ? nil : ConfirmationStore.grant_by_token_hash(AiConnect::ConfirmPolicy.hash_secret(token))
    if g.nil? || g['uid'] != auth[:uid] || g['client_key'] != AiConnect::Confirmation.client_key(auth[:client_id])
      return [404, { success: false, error: 'grant_not_found', code: 'grant_not_found', message: 'No such grant for this connection.' }]
    end

    done = g['revoked_at'] ? nil : ConfirmationStore.revoke_grant(g['id'], nil, by: "runtime:#{sig[:runtime]}")
    if done
      ConfirmationStore.add_event(nil, 'grant_revoked_runtime', uid: g['uid'], tool: g['scope'].to_s.delete_prefix('tool:'), client_id: g['client_id'],
                                                                ip: ip, detail: { grant_id: g['id'], by: "runtime:#{sig[:runtime]}" })
    end
    [200, { success: true, revoked: true, grant_id: g['id'], already: done.nil? }]
  end

  # ── administrators ──
  def admin_state(loc)
    set = settings
    onoff = ->(v) { tr(loc, v ? :on : :off) }
    apps = set['trusted_runtimes'].empty? ? tr(loc, :nobody) : set['trusted_runtimes'].map { |r| AiConnect::ConfirmPolicy.runtime_label(r) }.join(', ')
    tr(loc, :adm_state, on: onoff.call(set['grants_enabled']), kill: onoff.call(set['kill_switch']), cat: onoff.call(set['category_enabled']),
                        perm: onoff.call(set['permanent_enabled']), apps: apps)
  end

  def admin_form(opts, op, field, value, label)
    "<form method=\"post\" action=\"#{h base_of(opts)}/ai-connect-plugin/ai-actions/admin\" class=\"inline\">#{csrf_field(opts)}" \
      "<input type=\"hidden\" name=\"op\" value=\"#{op}\"><input type=\"hidden\" name=\"#{field}\" value=\"#{h value}\">" \
      "<button type=\"submit\">#{h label}</button></form>"
  end

  def admin_page(uid, opts, notice: nil, notice_kind: 'info')
    loc = opts[:locale]
    base = base_of(opts)
    grants = ConfirmationStore.all_grants(200).map do |g|
      "<tr><td>#{h g['uid']}</td><td>#{h client_name(g['client_id'], g['runtime'])}</td><td>#{h grant_what(g, loc)}</td>" \
        "<td>#{h g['expires_at'] ? when_s(g['expires_at']) : tr(loc, :until_revoked)}</td><td>#{h g['use_count']}</td>" \
        "<td>#{admin_form(opts, 'revoke_grant', 'grant_id', g['id'], tr(loc, :remove))}</td></tr>"
    end.join
    pend = ConfirmationStore.pending_all(100).map do |a|
      "<tr><td>#{h a['uid']}</td><td>#{h a['summary']}</td><td><code>#{h a['tool']}</code></td><td>#{h when_s(a['expires_at'])}</td>" \
        "<td>#{admin_form(opts, 'reject', 'confirmation_id', a['id'], tr(loc, :adm_reject))}</td></tr>"
    end.join
    events = ConfirmationStore.events_all(limit: 60).map do |e|
      "<tr><td>#{h when_s(e['created_at'])}</td><td>#{h e['event']}</td><td>#{h e['uid']}</td><td><code>#{h e['tool']}</code></td>" \
        "<td>#{h e['client_id']}</td><td class=\"muted\">#{h e['detail'].to_s[0, 300]}</td></tr>"
    end.join
    none = "<p class=\"muted\">#{h tr(loc, :adm_none)}</p>"
    layout(loc, tr(loc, :adm_title), <<~HTML)
      <h1>#{h tr(loc, :adm_title)}</h1>
      <p>#{h admin_state(loc)}</p>
      <p><a href="#{h base}/admin/site_settings/category/plugins?filter=ai_connect">#{h tr(loc, :adm_settings)}</a></p>
      #{notice_html(notice, notice_kind)}
      <h2>#{h tr(loc, :adm_grants)}</h2>#{grants.empty? ? none : "<table>#{grants}</table>"}
      <h2>#{h tr(loc, :adm_pending)}</h2>#{pend.empty? ? none : "<table>#{pend}</table>"}
      <h2>#{h tr(loc, :adm_events)}</h2>#{events.empty? ? none : "<table>#{events}</table>"}
    HTML
  end

  # → [status, html]
  def admin_action(admin_uid, body, opts)
    loc = opts[:locale]
    case body['op'].to_s
    when 'revoke_grant'
      g = ConfirmationStore.revoke_grant(body['grant_id'], nil, by: "admin:#{admin_uid}")
      return [404, admin_page(admin_uid, opts, notice: tr(loc, :adm_none), notice_kind: 'error')] unless g

      ConfirmationStore.add_event(nil, 'autonomy_revoked', uid: g['uid'], actor_uid: admin_uid, tool: g['scope'].to_s.delete_prefix('tool:'),
                                                           client_id: g['client_id'], ip: opts[:ip], detail: { grant_id: g['id'], by: 'administrator' })
    when 'reject'
      a = ConfirmationStore.find(body['confirmation_id'].to_s)
      r = a ? ConfirmationStore.reject(a['id'], a['uid'], via: 'admin') : nil
      return [404, admin_page(admin_uid, opts, notice: tr(loc, :adm_none), notice_kind: 'error')] unless r

      ConfirmationStore.add_event(a['id'], 'rejected', uid: a['uid'], actor_uid: admin_uid, tool: a['tool'], client_id: a['client_id'],
                                                       ip: opts[:ip], detail: { by: 'administrator' })
    else
      return [400, admin_page(admin_uid, opts)]
    end
    [200, admin_page(admin_uid, opts, notice: tr(loc, :adm_done), notice_kind: 'ok')]
  end
end
