# frozen_string_literal: true

require 'cgi'
require 'uri'
require_relative '../lib/mcp/metadata'
require_relative '../lib/mcp/approved_apps'

# 1.4.0 — Approved apps page (administrators): OAuth clients the administrator registers by hand for automation tools
# such as n8n, and the forum's MCP address. Shown by Discourse under /ai-connect-plugin/ai-apps (ProxyController:
# session + admin + CSRF; API-key / Authorization requests refused before proxying). The client secret is shown once.
module AppsController
  T = {
    'en' => {
      title: 'AI Connect — approved apps',
      intro: 'Automation tools such as n8n sign in with OAuth but cannot introduce themselves. Register them here with their exact callback URL. ' \
             "An approved app acts only as the member who approves it, with that member's permissions; actions that need confirmation still wait for the member.",
      mcp_title: 'MCP address of this forum', mcp_intro: 'Paste this address into Claude, ChatGPT, n8n or any MCP client. The member signs in and approves the connection.',
      mcp_on: 'The MCP endpoint is on.', mcp_off: 'The MCP endpoint is switched off (AICONNECT_MCP_ENABLED).',
      created: 'The app was added. Copy its details now.', client_id: 'Client ID', client_secret: 'Client secret',
      secret_once: 'The secret is shown only this once and is stored only as a fingerprint. If it is lost, delete the app and add it again.',
      deleted: 'The app was deleted; %<n>d connection(s) were cut.', list: 'Approved apps', none: 'No approved apps yet.',
      name: 'Name', callbacks: 'Callback URLs (one per line)', callbacks_note: 'https, or http on 127.0.0.1 / localhost only. Exact match — no wildcards.',
      scopes: 'Permission levels', live: 'Active connections', confidential: 'with secret', delete: 'Delete',
      delete_q: 'Delete this app? Every connection it has will stop working at once.', add: 'Add an app',
      scope_read: 'Read', scope_write: 'Write (post, reply, edit)', scope_delete: 'Delete (administrators only)',
      confidential_label: 'Give the app a client secret (recommended for n8n and other server tools)', create: 'Add app',
      bad_uri: 'Not an acceptable callback URL: %<uri>s'
    },
    'he' => {
      title: 'AI Connect — אפליקציות מאושרות',
      intro: 'כלי אוטומציה כמו n8n מתחברים ב-OAuth אבל לא יודעים להציג את עצמם. רשמו אותם כאן עם כתובת החזרה המדויקת שלהם. ' \
             'אפליקציה מאושרת פועלת רק בשם החבר שאישר אותה ובהרשאות שלו; פעולות שדורשות אישור עדיין מחכות לחבר.',
      mcp_title: 'כתובת ה-MCP של הפורום', mcp_intro: 'מדביקים את הכתובת הזו ב-Claude, ב-ChatGPT, ב-n8n או בכל לקוח MCP. החבר מתחבר ומאשר את החיבור.',
      mcp_on: 'נקודת ה-MCP פעילה.', mcp_off: 'נקודת ה-MCP כבויה (AICONNECT_MCP_ENABLED).',
      created: 'האפליקציה נוספה. העתיקו את הפרטים עכשיו.', client_id: 'מזהה לקוח', client_secret: 'סוד לקוח',
      secret_once: 'הסוד מוצג רק הפעם ונשמר רק כטביעת אצבע. אם הוא אבד — מוחקים את האפליקציה ומוסיפים מחדש.',
      deleted: 'האפליקציה נמחקה; %<n>d חיבורים נותקו.', list: 'אפליקציות מאושרות', none: 'אין עדיין אפליקציות מאושרות.',
      name: 'שם', callbacks: 'כתובות חזרה (אחת בכל שורה)', callbacks_note: 'https, או http רק ל-127.0.0.1 / localhost. התאמה מדויקת — בלי תווים כלליים.',
      scopes: 'רמות הרשאה', live: 'חיבורים פעילים', confidential: 'עם סוד', delete: 'מחיקה',
      delete_q: 'למחוק את האפליקציה? כל החיבורים שלה יפסיקו לעבוד מיד.', add: 'הוספת אפליקציה',
      scope_read: 'קריאה', scope_write: 'כתיבה (פרסום, תגובה, עריכה)', scope_delete: 'מחיקה (מנהלים בלבד)',
      confidential_label: 'לתת לאפליקציה סוד לקוח (מומלץ ל-n8n ולכלי שרת אחרים)', create: 'הוספה',
      bad_uri: 'כתובת חזרה לא תקינה: %<uri>s'
    }
  }.freeze
  FLASH = {} # one-time secret display, per admin, 5 minutes
  FLASH_MUTEX = Mutex.new

  module_function

  def lang(locale) = ConfirmationsController.lang(locale)
  def h(s) = CGI.escapeHTML(s.to_s)

  def tr(locale, key, **vars)
    s = (T[lang(locale)] || T['en'])[key] || T['en'][key] || key.to_s
    vars.empty? ? s : format(s, **vars)
  end

  def page(uid, params, opts)
    loc = opts[:locale]
    base = ConfirmationsController.base_of(opts)
    csrf = ConfirmationsController.csrf_field(opts)
    out = ["<h1>#{h tr(loc, :title)}</h1>", "<p class=\"muted\">#{h tr(loc, :intro)}</p>",
           "<div class=\"card\"><h2>#{h tr(loc, :mcp_title)}</h2><p>#{h tr(loc, :mcp_intro)}</p><p><code class=\"big\">#{h McpMetadata.endpoint_url}</code></p>",
           "<p class=\"muted\">#{h tr(loc, McpMetadata.enabled? ? :mcp_on : :mcp_off)}</p></div>"]
    shown = FLASH_MUTEX.synchronize { FLASH.delete(uid) }
    if shown && shown[:at] > Time.now.to_i - 300 && params['created']
      out << "<div class=\"notice ok\"><p>#{h tr(loc, :created)}</p><p>#{h tr(loc, :client_id)}: <code class=\"big\">#{h shown[:client_id]}</code></p>"
      out << "<p>#{h tr(loc, :client_secret)}: <code class=\"big\">#{h shown[:client_secret]}</code></p><p class=\"muted\">#{h tr(loc, :secret_once)}</p>" unless shown[:client_secret].to_s.empty?
      out << '</div>'
    end
    out << "<div class=\"notice error\">#{h params['error'].to_s[0, 200]}</div>" unless params['error'].to_s.empty?
    out << "<div class=\"notice ok\">#{h tr(loc, :deleted, n: params['deleted'].to_i)}</div>" if params.key?('deleted')

    apps = McpApprovedApps.all
    out << "<h2>#{h tr(loc, :list)}</h2>"
    if apps.empty?
      out << "<p class=\"muted\">#{h tr(loc, :none)}</p>"
    else
      out << "<table><tr><th>#{h tr(loc, :name)}</th><th>#{h tr(loc, :client_id)}</th><th>#{h tr(loc, :callbacks)}</th><th>#{h tr(loc, :scopes)}</th><th>#{h tr(loc, :live)}</th><th></th></tr>"
      apps.each do |a|
        conf = a['client_secret_hash'].to_s.empty? ? '' : " <span class=\"muted\">(#{h tr(loc, :confidential)})</span>"
        out << "<tr><td>#{h a['client_name']}#{conf}</td><td><code>#{h a['client_id']}</code></td>" \
               "<td>#{a['redirect_uris'].map { |u| "<code>#{h u}</code>" }.join('<br>')}</td><td>#{h a['scopes']}</td><td>#{a['live'].to_i}</td>" \
               "<td><form class=\"inline\" method=\"POST\" action=\"#{h base}/ai-connect-plugin/ai-apps\" onsubmit=\"return confirm(this.dataset.q)\" data-q=\"#{h tr(loc, :delete_q)}\">" \
               "#{csrf}<input type=\"hidden\" name=\"op\" value=\"delete\"><input type=\"hidden\" name=\"client_id\" value=\"#{h a['client_id']}\">" \
               "<button class=\"confirm\" type=\"submit\">#{h tr(loc, :delete)}</button></form></td></tr>"
      end
      out << '</table>'
    end
    out << "<h2>#{h tr(loc, :add)}</h2><form class=\"card\" method=\"POST\" action=\"#{h base}/ai-connect-plugin/ai-apps\">#{csrf}" \
           '<input type="hidden" name="op" value="create">' \
           "<p><label>#{h tr(loc, :name)}<br><input type=\"text\" name=\"name\" maxlength=\"100\" required></label></p>" \
           "<p><label>#{h tr(loc, :callbacks)}<br><textarea name=\"redirect_uris\" rows=\"3\" cols=\"60\" required></textarea></label></p>" \
           "<p class=\"muted\">#{h tr(loc, :callbacks_note)}</p>" \
           "<p><label><input type=\"checkbox\" name=\"scope_read\" value=\"1\" checked> #{h tr(loc, :scope_read)}</label><br>" \
           "<label><input type=\"checkbox\" name=\"scope_write\" value=\"1\"> #{h tr(loc, :scope_write)}</label><br>" \
           "<label><input type=\"checkbox\" name=\"scope_delete\" value=\"1\"> #{h tr(loc, :scope_delete)}</label></p>" \
           "<p><label><input type=\"checkbox\" name=\"confidential\" value=\"1\" checked> #{h tr(loc, :confidential_label)}</label></p>" \
           "<p><button type=\"submit\">#{h tr(loc, :create)}</button></p></form>"
    ConfirmationsController.layout(loc, tr(loc, :title), out.join("\n"))
  end

  # POST: create / delete. Returns the page URL to redirect to (PRG).
  def action(uid, body, opts)
    loc = opts[:locale]
    page_url = "#{ConfirmationsController.base_of(opts)}/ai-connect-plugin/ai-apps"
    case body['op'].to_s
    when 'create'
      parsed = McpApprovedApps.parse_uris(body['redirect_uris'])
      return "#{page_url}?error=#{CGI.escape(tr(loc, :bad_uri, uri: parsed[:invalid].first.to_s[0, 120]))}" unless parsed[:invalid].empty?

      scopes = %w[read write delete].select { |s| %w[1 on true].include?(body["scope_#{s}"].to_s) }
      r = McpApprovedApps.create(body['name'], parsed[:uris], scopes, %w[1 on true].include?(body['confidential'].to_s), uid)
      return "#{page_url}?error=#{CGI.escape(r[:error])}" if r[:error]

      FLASH_MUTEX.synchronize { FLASH[uid] = { client_id: r[:client_id], client_secret: r[:client_secret], at: Time.now.to_i } }
      DiscourseAiConnect::LOGGER.info("approved app created #{r[:client_id]} by uid=#{uid}")
      "#{page_url}?created=1"
    when 'delete'
      n = McpApprovedApps.delete(body['client_id'].to_s, uid)
      DiscourseAiConnect::LOGGER.info("approved app deleted #{body['client_id'].to_s[0, 40]} by uid=#{uid} revoked=#{n}")
      "#{page_url}?deleted=#{[n, 0].max}"
    else
      page_url
    end
  end
end
