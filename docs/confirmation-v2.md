# User confirmation v2 + signed runtime (1.3.0)

Spec: `CONFIRMATION-FLOW-SPEC.md` §10–§18 — the same wire contract as AI Connect for XenForo 1.2.93, the WordPress
bridge 1.3.0, Drupal 1.13.0, Moodle 2.3.0, PrestaShop 1.4.0, Ghost 1.4.0 and NodeBB 1.0.30. This core has had v1 since
1.2.7 (pending action, 202 `confirmation_required`, the member's AI actions page, "do not ask again"); 1.3.0 adds v2:
inline approval, standing grants with scopes and durations, the signed runtime, "My AI agents' permissions", the grant
request, the administrators' page, Discourse notifications and the audit trail.

## Where it lives

Two parts, as before:

- **Bridge** (`sinatra_service/`, Sinatra, its own PostgreSQL database) — tool calls, tokens and the whole confirmation
  logic: `lib/confirmation.rb` (gate, pending actions, grants, manifest block), `lib/confirm/policy.rb` (settings,
  scopes, durations, who may grant), `lib/confirm/runtime_signature.rb` (servio-runtime-v1), `lib/confirm/site_context.rb`
  (site settings + the member's rights read from Discourse), `services/confirmation_store.rb` (tables),
  `controllers/confirmations.rb` (pages + grants API), `app.rb` (routes), `bin/runtime-test-key` (test keys, CLI only).
- **Discourse plugin** (`discourse_plugin/`) — the member's pages (Discourse session + Discourse CSRF), the site settings,
  the notification, and two internal endpoints for the bridge: `lib/ai_connect/proxy_controller.rb`, `plugin.rb`,
  `config/settings.yml`, `config/locales/server.{en,he}.yml`,
  `assets/javascripts/discourse/api-initializers/ai-connect-grant-notification.js`.

Tool calls go straight to the bridge (Apache: `/discourse/api/ai-connect/*` → the bridge, folder stripped). Pages go
through Discourse (`/discourse/ai-connect-plugin/ai-actions…`), which adds the member's id, the session's CSRF token and
the site context (header `X-AI-Connect-Context`, trusted only with the shared proxy secret), so the bridge never calls
back into a Discourse worker that is waiting for it.

Tests: `spec/confirmation_v2_spec.rb` (36, rspec, stub Discourse), `spec/confirmation_spec.rb` (v1, 17),
`tests/confirmation_v2_live.rb` (52, live: a real Discourse + this bridge over HTTP; run it only on a separate copy).

## Who the tools run as

A token belongs to a Discourse user. Every tool runs as that user (`Api-Username`), so Discourse's Guardian decides
(SEC-00 / SEC-25). Order of checks: Bearer token → user blocked in AI Connect → tool exists → token scope → rate limit →
runtime signature → input validation → **the confirmation gate** → the tool's own checks (as that user). A grant or an
approval only skips "ask the user"; when a stored action runs, the account (blocked / suspended / inactive), the token
(revoked), the scope, validation and Discourse's permissions are checked again. A gated tool runs only with an
admission object that the confirmation module itself creates (a `WeakMap`); a hand-made `confirmed_execution` context is
refused (`confirmation_mismatch`), and the Moderator add-on (≥ 1.1.2) verifies the admission with
`AiConnect::Confirmation.admits?(ctx, tool, args)`.

## Which tools

Every tool that declares `confirmation:` (never a read tool). Today: the risky tools of the paid add-on **Goldnat for
Discourse — Moderator** (`discourse-moderator-ai-connect` ≥ 1.1.0): `deletePost`, `deleteTopic`, `suspendUser`,
`silenceUser` and `resolveReviewItem` when the decision deletes or punishes — all `risk: destructive`. No Discourse tool is
financial; the money rules are enforced and tested with test tools. The core's own 35 tools are read-only. The Goldnat
AI Assistant add-on uses a read-only token and refuses confirmation tools, so it is not affected.

## What a signed runtime (goldnat) must sign

Headers `X-Servio-Runtime: goldnat`, `-Kid`, `-Ts`, `-Nonce`, `-Sig` = base64url(Ed25519 over)

```
servio-runtime-v1 \n METHOD \n host \n path?query \n ts \n nonce \n sha256_hex(body) \n sha256_hex(Authorization)
```

| Part | What this site compares with |
|---|---|
| METHOD | the request method, upper case |
| host | the `Host` header the bridge receives, **or** host[:port] of `DISCOURSE_AI_CONNECT_URL` (the public base), lower case. Apache in front of the bridge does not preserve Host (it sends `127.0.0.1:3086`), so the public host is the one to sign. |
| path?query | the URI as the bridge receives it, **or** the folder of `DISCOURSE_AI_CONNECT_URL` + that URI. A subfolder install (`/discourse`) is stripped by the proxy, so sign the URL you call: `https://forum.example/discourse/api/ai-connect/v1/tools/discourse.deleteTopic` → `/discourse/api/ai-connect/v1/tools/discourse.deleteTopic` (the stripped form is accepted too). A site at the domain root has no folder. `POST /api/aiconnect-tools` (`{name, arguments}`) is answered in place when signed (no 307 redirect, which would break the signature). |
| body | the raw request bytes (`""` for GET) — Sinatra reads them before parsing. |
| Authorization | the header value exactly as sent (`Bearer …`); tools accept the token only there. |

Checks: runtime on the site's *Trusted AI apps* list (`ai_connect_trusted_runtimes`) and known · kid known (pinned
`d441e5ef4fe2046d`; refreshed from the constant URL `https://goldnat.ai/api/servio/runtime-keys.json` with Net::HTTP —
https only, 10 s timeouts, no redirect (Net::HTTP never follows one), 64 KiB cap, cached 24 h in `ai_connect_meta`, an
unknown kid looks at most once per 10 min, any failure keeps the pinned key; the URL is a constant, never request data,
so SEC-16/16b stay green) · `|now − ts| ≤ 300` · nonce (`[A-Za-z0-9_-]{16,64}`) unseen for 10 min — table
`ai_connect_rt_nonce` (only a hash, primary key, `INSERT … ON CONFLICT DO NOTHING`) in the bridge's PostgreSQL database,
so the check holds across bridge processes and restarts · Ed25519 with OpenSSL 3 (`OpenSSL::PKey.read` of the SPKI
built from the raw `x`; no extra gem — the Discourse `ed25519` gem is not needed because the bridge verifies).

A missing signature = a generic call (link flow). An invalid one is handled as unsigned and writes one event
`signature_refused` (≤ 5/s) with the reason and the canonical parts the site used (hosts, paths with token-like query
values hidden, body length) — never a token, secret, signature or nonce. Shown on the administrators' page.

**Test keys** come only from `sinatra_service/data/runtime-test-keys.json` (or `$AI_CONNECT_RUNTIME_TEST_KEYS`), written
by `ruby bin/runtime-test-key --private-out=FILE` on the command line: kid `test-…`, valid ≤ 1 hour, mode 0600 (a
group/world-writable file is ignored). No setting or request can add one. `data/` is not in the package.

## Answers (same as the other cores)

- 202 `confirmation_required`: `confirmation_id`, `confirm_url` (`{base}/ai-connect-plugin/ai-actions?confirmation_id=…`),
  `status_url` (`{base}/api/ai-connect/v1/confirmations/{id}`), `summary` (the member's Discourse language: en / he),
  `user_message`, `preview.details`, `risk`, `client_label`, `inline_approval`, `reused`, `grants_enabled`;
  `Cache-Control: no-store`. Signed call → `X-Servio-Confirm-Secret` (rotates on every 202 for the same request; only
  its HMAC is stored).
- Inline decision (signed): same call + `confirmation_id` + `X-Servio-Confirm-Secret`, `X-Servio-Confirm-Decision:
  approve|reject`, optional `X-Servio-Remember: scope=tool|category; duration=1h|today|conversation|permanent` →
  200 (once) / 410 `confirmation_rejected` / 403 `confirmation_secret_invalid` / 409 `confirmation_secret_used` /
  409 `confirmation_mismatch` / 400 `invalid_decision`; unsigned + secret → 403 `confirmation_secret_not_allowed`.
  New grant token only in `X-Servio-Grant` (+ `X-Servio-Grant-Expires`, `never`); a refused remember → the action
  still runs + `X-Servio-Grant-Status: refused:<reason>`.
- `X-Servio-Grant` is honoured only on signed calls; `X-Servio-Grant-Status`: `invalid | unsigned | other_client |
  revoked | expired | not_covering | off`.
- Re-submission with `confirmation_id` never executes (v1 rules unchanged). `confirm`, `confirm_secret`, `grant_token`
  in the arguments are ignored.
- Grants API (Bearer + signature; unsigned → 403 `client_not_trusted`): `GET/POST {base}/api/ai-connect/grants`,
  `POST …/grants/revoke` with `X-Servio-Grant`.
- Manifest: `confirmation.version = 2`, `inline`, `grants` (`request_url`, `exchange_url`, `revoke_url`, `manage_url`),
  `runtime_signature` (`servio-runtime-v1`, `runtimes: ["goldnat"]`, 300 s, 600 s), `client_labels`.

## Forum side

- **Pages** (Discourse session + Discourse CSRF token on every POST — SEC-23; a request with an `Authorization` header,
  an API key or a user API key is refused with 403; GET never decides; `X-Frame-Options: DENY`, `Cache-Control:
  no-store`): `/ai-connect-plugin/ai-actions` (waiting requests: *Confirm and run* / *Reject*, "Approve and remember for:
  this time only / one hour / until the end of today / until I remove it", scope "only this action / all hard-to-undo
  actions" — hidden for a money tool — and "Also approve the other waiting requests this rule covers (N)"),
  `/ai-connect-plugin/ai-actions/permissions` (grants with Remove, New rule, waiting requests, history),
  `/ai-connect-plugin/ai-actions/grant-request` (the app's settings toggle), `/ai-connect-plugin/ai-actions/admin`
  (administrators: every grant / waiting request of the site, Remove / Reject, latest events).
- **Settings** — Discourse site settings (Admin › Settings › Plugins, filter `ai_connect`); Discourse records every change
  in its **staff action log** (`change_site_setting`): `ai_connect_grants_enabled` (on), `ai_connect_grants_kill_switch`
  (off — no grant honoured, nothing deleted), `ai_connect_grants_category` (on, never money), `ai_connect_grants_permanent`
  (on — off stops existing ones at once), `ai_connect_grants_never_tools` (list, `discourse.*` allowed),
  `ai_connect_trusted_runtimes` (`goldnat`; empty = trust no app, link flow only), `ai_connect_grant_groups` (who may give
  standing permissions; default the `admins` group). The old environment switch `AI_CONNECT_CONFIRMATION_AUTONOMY=0`
  still works and acts as the kill switch. An administrator removing a member's grant or rejecting a waiting request on
  the administrators' page is logged in the staff action log (`custom_staff`: `ai_connect_permission_revoked` /
  `ai_connect_request_rejected`).
- **Who may give standing permissions (default: administrators only):** members of the groups in
  `ai_connect_grant_groups` (an admin / moderator also counts by role when that automatic group is listed), active, not
  suspended or silenced, not blocked in AI Connect. Checked when a grant is created **and on every use** (a demoted
  member's grant stops at once: `off`). Inline / page approval of a single action stays open to every member who may
  run the tool (owner decision: inline approval for all confirmable tools).
- **Effect on existing users (upgrade from 1.2.7–1.2.12):** v1 "do not ask again" rows (`ai_connect_autonomy_grants`, any
  member could create them) are copied to v2 grants on start (tool scope, until removed, token-less, legacy id kept).
  Rows of administrators keep working. Rows of **non-administrators stop working** (shown "not in force now" on *My AI
  agents' permissions*, where the member can remove them; they work again if the admin adds the member's group to
  `ai_connect_grant_groups`). Moderators and members still confirm each delete / suspension themselves (link, or the
  app's card). Nothing changes for tools without `confirmation`.
- **Money tools only per tool.** "Today" ends at 23:59:59 in the member's Discourse time zone (user preference; UTC when
  unknown). "This conversation" = 24 h at most.
- **Notice without e-mail:** every new grant sends a Discourse notification (bell, type `custom`, `skip_send_email`) to the
  member: "{app} may now {what} without asking you, {until}. Open “My AI agents' permissions”…" The plugin's JS links it
  to the permissions page (after the next asset build; until then the text shows without a link). The AI pages also show
  a notice until the member opens *My AI agents' permissions*.
- **Audit:** `ai_connect_confirmation_events` (+ `detail`): requested, reused, confirmed, executed, execution_failed,
  rejected, expired, replay_blocked, mismatch, duplicate_blocked, confirmed_inline, rejected_inline, secret_mismatch,
  secret_replay, secret_refused, autonomy_granted, grant_token_issued, grant_requested, grant_refused,
  autonomous_execute, grant_token_refused, autonomy_revoked, grant_revoked_runtime, confirmed_via_grant,
  signature_refused. 30 days.
- **Grant request:** `client_id` = a connection the member holds (a live token of that client — normally
  `ai-agent-default` from the site's token page); the one-time code (5 min, PKCE S256) only travels to a redirect URI
  registered for the runtime's own OAuth client (`goldnat` / `webmcp-master`: `https://goldnat.ai/oauth/callback`; the
  copy-the-code address only when the request's client IS that client), exact match, never a redirect on an invalid
  request (SEC-22). The seeded client `goldnat` is now named "goldnat (goldnat.ai)".
- **Tables** (bridge database, created on start, additive): `ai_connect_grants`, `ai_connect_grant_codes`,
  `ai_connect_rt_nonce`; new columns on `ai_connect_pending_actions` (`secret_hash`, `runtime`, `decided_via`,
  `grant_id`) and `ai_connect_confirmation_events` (`detail`). The v1 table `ai_connect_autonomy_grants` is kept (a
  rollback to 1.2.12 still reads it; removing a migrated grant closes its v1 row too).

## Stale answers (write tools) — reviewed

- `deletePost` / `deleteTopic` / `recoverPost` / `recoverTopic` / `suspendUser` / `silenceUser` / lifting them /
  `lockTopic` / pin / archive / visibility / move / title / tags / `movePosts` / review decisions: Discourse does them
  synchronously inside the request (as the user); the answer is final. The confirmation flow never claims success
  early: 202 = nothing done, 200 only after the run (a run that is still going when the page returns says so).
- **Fixed (Moderator add-on 1.1.2):** `createTopic` / `replyToTopic` / `sendMessage` ignored Discourse's **review queue** —
  when a post must be approved first (category approval, new-member rules, watched words) Discourse answers HTTP 200
  `action: "enqueued"`, and the tool reported "created" with empty ids. It now answers `queued: true, status:
  "pending_review", pending_post_id` (not visible until a moderator approves it).
- **Larger, not changed (listed):** post cooking extras (oneboxes, image sizes, `Jobs::ProcessPost` rebake), the search
  index (`SearchIndexer` runs after commit and in jobs), topic / category counters and "latest" lists (Sidekiq + caches),
  notifications to watchers and e-mail digests run in Sidekiq after the request — a read right after a write may still
  show the old state for a few seconds (longer when Sidekiq is behind or stopped). Category / group permission changes
  are read live by Guardian (no stale cache in the tools).
