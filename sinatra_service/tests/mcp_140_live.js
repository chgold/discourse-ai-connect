'use strict';

/**
 * Regression of the native MCP endpoint + Approved apps (1.4.0) over real HTTP against DEV Discourse + the bridge.
 *
 *   node sinatra_service/tests/mcp_140_live.js --write-fixtures
 *
 * Transport (JSON-RPC errors, both eras, header checks, Origin, no session id), auth (401 + resource_metadata,
 * invalid_token, ?token= ignored, PRM / AS / OIDC metadata), the Discourse-side authorize (refusals are 400 before the
 * login page; a valid request of a signed-out browser goes to the login page), tools/list per token, step-up only for a
 * scope the member could hold, confirmation (own post: pending, never deleted), audit rows channel rest / mcp, OAuth
 * (resource → invalid_target, CIMD refusals, raw cimd- / fuzzy app- ids refused, invalid_scope, iss on approve + deny,
 * code bound to its client), Approved apps (confidential: no / wrong secret 401, Basic + post auth, refresh needs the
 * secret, never in the manifest, delete → MCP 401 + refresh invalid_grant), the admin page refuses a member.
 * Fixture: a fresh plain member "mcp140qa{hex}" per run, created and deleted with the bridge's admin API key (never an
 * administrator, never user 1; random password never printed). The bridge allows 10 authorize requests per IP and
 * minute (60 per hour): the script waits where needed. Exit 1 = a check failed.
 */

const { execFileSync } = require('child_process');
const crypto = require('crypto');
const fs = require('fs');
const path = require('path');

if (!process.argv.includes('--write-fixtures')) {
    process.stderr.write('usage: node sinatra_service/tests/mcp_140_live.js --write-fixtures\n');
    process.exit(2);
}
const HERE = __dirname;
const ENVF = {};
for (const l of fs.readFileSync(path.join(HERE, '..', '.env'), 'utf8').split('\n')) {
    const m = l.trim().match(/^([A-Z0-9_]+)=(.*)$/);
    if (m) ENVF[m[1]] = m[2].replace(/^"|"$/g, '');
}
const BASE = ENVF.DISCOURSE_AI_CONNECT_URL.replace(/\/+$/, '');
const ORIGIN = new URL(BASE).origin;
const DAPI = ENVF.DISCOURSE_URL.replace(/\/+$/, '');
const MCP = BASE + '/api/aiconnect-mcp';
const ISSUER = BASE + '/api/ai-connect/oauth';
const TOKEN = BASE + '/api/ai-connect/token';
const PRM = BASE + '/api/ai-connect/mcp/.well-known/oauth-protected-resource';
const APIH = { 'Api-Key': ENVF.DISCOURSE_API_KEY, 'Api-Username': ENVF.DISCOURSE_API_USER || 'system' };
const helper = args => JSON.parse(execFileSync('/usr/bin/bundle', ['exec', 'ruby', path.join(HERE, 'app_helper.rb'), ...args], {
    cwd: path.join(HERE, '..'), env: Object.assign({}, process.env, { BUNDLE_PATH: '/workspace/plugins/discourse/discourse-ai-connect/sinatra_service/vendor/bundle' }),
}).toString().trim().split('\n').pop());
const psql = q => execFileSync('psql', ['-h', ENVF.DB_HOST, '-U', ENVF.DB_USER, '-d', ENVF.DB_NAME, '-At', '-c', q], { env: Object.assign({}, process.env, { PGPASSWORD: ENVF.DB_PASSWORD }) }).toString().trim();

let pass = 0;
let fail = 0;
function check(label, ok, info) {
    if (ok) pass++; else fail++;
    process.stdout.write((ok ? '  ok   ' : '  FAIL ') + label + (ok || !info ? '' : ' — ' + String(info).slice(0, 400)) + '\n');
}
const jar = {};
async function req(method, url, { headers = {}, body, cookies = false } = {}) {
    const h = Object.assign({ 'User-Agent': 'Mozilla/5.0 (X11; Linux x86_64) mcp140-regression' }, headers);
    if (cookies && Object.keys(jar).length) h.Cookie = Object.entries(jar).map(([k, v]) => k + '=' + v).join('; ');
    const r = await fetch(url, { method, headers: h, body, redirect: 'manual' });
    if (cookies) {
        for (const c of r.headers.getSetCookie ? r.headers.getSetCookie() : []) {
            const pair = c.split(';')[0];
            const i = pair.indexOf('=');
            if (i > 0) jar[pair.slice(0, i)] = pair.slice(i + 1);
        }
    }
    const text = await r.text();
    let json = null;
    try { json = JSON.parse(text); } catch (_) { /* not JSON */ }
    return { status: r.status, headers: r.headers, text, json };
}
const form = o => new URLSearchParams(o).toString();
const FORM = { 'Content-Type': 'application/x-www-form-urlencoded' };
const JSONH = { 'Content-Type': 'application/json' };
async function rpc(token, method, params, extra = {}) {
    const body = { jsonrpc: '2.0', id: Math.floor(Math.random() * 1e6), method };
    if (params !== undefined) body.params = params;
    return req('POST', MCP, { headers: Object.assign({}, JSONH, token ? { Authorization: 'Bearer ' + token } : {}, extra), body: JSON.stringify(body) });
}
const pkce = () => {
    const verifier = crypto.randomBytes(32).toString('base64url');
    return { verifier, challenge: crypto.createHash('sha256').update(verifier).digest('base64url') };
};
const pause = ms => new Promise(r => setTimeout(r, ms));
let authorizeCalls = 0;
async function limiter(n) { // keep under 10 authorize requests per minute
    if (authorizeCalls + n > 9) { await pause(61000); authorizeCalls = 0; }
    authorizeCalls += n;
}

async function consent(clientId, redirectUri, scope, { approve = true } = {}) {
    await limiter(2);
    const { verifier, challenge } = pkce();
    const state = 'st' + crypto.randomBytes(4).toString('hex');
    const q = { response_type: 'code', client_id: clientId, redirect_uri: redirectUri, code_challenge: challenge, code_challenge_method: 'S256', scope, state };
    const page = await req('GET', BASE + '/ai-connect-plugin/authorize?' + form(q), { cookies: true });
    if (page.status !== 200) return { page };
    const field = n => ((page.text.match(new RegExp('name="' + n + '" value="([^"]*)"')) || [])[1] || '').replace(/&amp;/g, '&');
    const post = { authenticity_token: field('authenticity_token'), client_id: field('client_id'), redirect_uri: redirectUri, code_challenge: challenge,
        scope: field('scope'), state, approved: approve ? 'true' : 'false' };
    const res = await req('POST', BASE + '/ai-connect-plugin/authorize', { headers: Object.assign({ 'X-CSRF-Token': post.authenticity_token }, FORM), body: form(post), cookies: true });
    const loc = res.headers.get('location') || '';
    const u = loc ? new URL(loc) : null;
    return { page, res, loc, u, code: u ? u.searchParams.get('code') : null, state, verifier, scopeShown: field('scope') };
}

(async () => {
    // ── fixture: a fresh plain member for this run ──
    const login = 'mcp140qa' + crypto.randomBytes(3).toString('hex');
    const pw = 'Qa' + crypto.randomBytes(16).toString('hex');
    const mk = await req('POST', DAPI + '/users.json', { headers: Object.assign({}, APIH, JSONH), body: JSON.stringify({ name: 'QA ' + login, username: login, email: login + '@example.invalid', password: pw, active: true, approved: true }) });
    const who = await req('GET', DAPI + '/u/' + login + '.json', { headers: APIH });
    const uid = mk.json && mk.json.success && who.json && who.json.user ? who.json.user.id : 0;
    check('fixture: fresh plain member created (uid ' + uid + ')', uid > 1, mk.text.slice(0, 200));
    const csrf = await req('GET', BASE + '/session/csrf', { headers: { 'X-Requested-With': 'XMLHttpRequest' }, cookies: true });
    const si = await req('POST', BASE + '/session', { headers: Object.assign({ 'X-CSRF-Token': csrf.json.csrf, 'X-Requested-With': 'XMLHttpRequest' }, FORM), body: form({ login, password: pw }), cookies: true });
    check('fixture: member signed in to Discourse', si.status === 200 && si.json && si.json.user && si.json.user.id === uid && !si.json.user.admin, si.status + ' ' + si.text.slice(0, 160));

    // ── discovery ──
    const prm = await req('GET', PRM);
    check('PRM resource = MCP URL, header only', prm.json && prm.json.resource === MCP && prm.json.authorization_servers[0] === ISSUER && JSON.stringify(prm.json.bearer_methods_supported) === '["header"]', prm.text);
    for (const sfx of ['/.well-known/oauth-authorization-server', '/.well-known/openid-configuration']) {
        const j = (await req('GET', ISSUER + sfx)).json || {};
        check('AS metadata ' + sfx + ': issuer, S256 only, no DCR, iss, CIMD, jwks', j.issuer === ISSUER && JSON.stringify(j.code_challenge_methods_supported) === '["S256"]' && !('registration_endpoint' in j)
            && j.authorization_response_iss_parameter_supported === true && j.client_id_metadata_document_supported === true && j.token_endpoint === TOKEN && j.jwks_uri === ISSUER + '/jwks', JSON.stringify(j).slice(0, 300));
    }
    check('jwks = empty key set', ((await req('GET', ISSUER + '/jwks')).json || {}).keys.length === 0);

    // ── Discourse-side authorize before sign-in ──
    const { challenge: ch0 } = pkce();
    const claudeCb = 'https://claude.ai/api/mcp/auth_callback';
    const anon = async q => { await limiter(1); return req('GET', BASE + '/ai-connect-plugin/authorize?' + form(Object.assign({ response_type: 'code', code_challenge: ch0, code_challenge_method: 'S256' }, q))); };
    let r = await anon({ client_id: 'claude', redirect_uri: claudeCb });
    check('signed-out browser, valid request → login page', r.status === 302 && /\/login$/.test(r.headers.get('location') || ''), r.status + ' ' + r.headers.get('location'));
    r = await anon({ client_id: 'claude', redirect_uri: claudeCb, resource: 'https://evil.example/' });
    check('signed-out browser, foreign resource → 400 invalid_target (before login)', r.status === 400 && /invalid_target/.test(r.text), r.status);
    r = await anon({ client_id: 'https://127.0.0.1/client.json', redirect_uri: 'https://x.example/cb' });
    check('CIMD on a private address → 400', r.status === 400 && /private|reserved/.test(r.text), r.status + ' ' + r.text.slice(0, 200));
    r = await anon({ client_id: 'http://x.example/client.json', redirect_uri: 'https://x.example/cb' });
    check('CIMD over http → 400', r.status === 400, r.status);
    r = await anon({ client_id: 'cimd-' + 'a'.repeat(32), redirect_uri: 'https://x.example/cb' });
    check('raw cimd- id → 400 invalid_client', r.status === 400 && /invalid_client/.test(r.text), r.status);
    r = await anon({ client_id: 'claude', redirect_uri: claudeCb, code_challenge_method: 'plain' });
    check('PKCE plain → 400', r.status === 400, r.status);

    // ── auth ──
    r = await rpc(null, 'tools/list');
    const wa = r.headers.get('www-authenticate') || '';
    check('no token → 401 + resource_metadata', r.status === 401 && wa.includes('resource_metadata="' + PRM + '"') && !wa.includes('invalid_token'), r.status + ' ' + wa);
    r = await rpc('xfa_' + crypto.randomBytes(32).toString('hex'), 'tools/list');
    check('bad token → 401 invalid_token', r.status === 401 && /invalid_token/.test(r.headers.get('www-authenticate') || ''), r.status);

    let a = await consent('claude', claudeCb, 'read write');
    check('claude: consent (signed in) → redirect with code, state, iss', a.code && a.u.searchParams.get('state') === a.state && a.u.searchParams.get('iss') === ISSUER, (a.loc || '') + (a.page ? ' page ' + a.page.status : ''));
    r = await req('POST', TOKEN, { headers: FORM, body: form({ grant_type: 'authorization_code', code: a.code, code_verifier: a.verifier, redirect_uri: claudeCb, client_id: 'chatgpt' }) });
    check('code bound to its client (chatgpt) → invalid_grant', r.status === 400 && r.json.error === 'invalid_grant', r.text);
    a = await consent('claude', claudeCb, 'read write');
    r = await req('POST', TOKEN, { headers: FORM, body: form({ grant_type: 'authorization_code', code: a.code, code_verifier: a.verifier, redirect_uri: claudeCb, client_id: 'claude', resource: 'https://evil.example/' }) });
    check('token: foreign resource → 400 invalid_target', r.status === 400 && r.json.error === 'invalid_target', r.text);
    r = await req('POST', TOKEN, { headers: FORM, body: form({ grant_type: 'authorization_code', code: a.code, code_verifier: a.verifier, redirect_uri: claudeCb, client_id: 'claude', resource: MCP }) });
    const T = r.json && r.json.access_token;
    check('claude: token issued, no-store', r.status === 200 && T && /no-store/.test(r.headers.get('cache-control') || ''), r.text);
    r = await req('POST', MCP + '?token=' + encodeURIComponent(T), { headers: JSONH, body: '{"jsonrpc":"2.0","id":1,"method":"ping"}' });
    check('?token= is ignored → 401', r.status === 401, r.status);

    // ── transport ──
    r = await rpc(T, 'initialize', { protocolVersion: '2025-06-18' });
    check('initialize (legacy) → 2025-06-18, no Mcp-Session-Id', r.json && r.json.result.protocolVersion === '2025-06-18' && !r.headers.get('mcp-session-id'), r.text);
    const M = { 'io.modelcontextprotocol/protocolVersion': '2026-07-28' };
    r = await rpc(T, 'server/discover', { _meta: M }, { 'MCP-Protocol-Version': '2026-07-28', 'Mcp-Method': 'server/discover' });
    check('server/discover (modern) → resultType + serverInfo 1.4.0', r.json && r.json.result.resultType === 'complete' && r.json.result._meta['io.modelcontextprotocol/serverInfo'].version === '1.4.0', r.text);
    r = await rpc(T, 'ping', { _meta: M }, { 'Mcp-Method': 'ping' });
    check('modern without MCP-Protocol-Version → -32020', r.status === 400 && r.json.error.code === -32020, r.text);
    r = await rpc(T, 'ping', { _meta: { 'io.modelcontextprotocol/protocolVersion': '2030-01-01' } }, { 'MCP-Protocol-Version': '2030-01-01', 'Mcp-Method': 'ping' });
    check('unsupported modern version → -32022', r.status === 400 && r.json.error.code === -32022, r.text);
    r = await rpc(T, 'tools/call', { _meta: M, name: 'discourse.getCurrentUser', arguments: {} }, { 'MCP-Protocol-Version': '2026-07-28', 'Mcp-Method': 'tools/call', 'Mcp-Name': 'discourse.getTopic' });
    check('Mcp-Name mismatch → -32020', r.status === 400 && r.json.error.code === -32020, r.text);
    r = await rpc(T, 'tools/call', { _meta: M, name: 'discourse.getCurrentUser', arguments: {} }, { 'MCP-Protocol-Version': '2026-07-28', 'Mcp-Method': 'tools/call', 'Mcp-Name': '=?base64?' + Buffer.from('discourse.getCurrentUser').toString('base64') + '?=' });
    check('base64 Mcp-Name; modern call = the member, auditId', r.json && r.json.result && r.json.result.structuredContent.id === uid && r.json.result._meta['ai.goldnat/auditId'], r.text);
    r = await req('POST', MCP, { headers: Object.assign({ Authorization: 'Bearer ' + T }, JSONH), body: '{"jsonrpc":"2.0","method":"notifications/initialized"}' });
    check('notification → 202', r.status === 202, r.status);
    r = await req('POST', MCP, { headers: Object.assign({ Authorization: 'Bearer ' + T }, JSONH), body: '{nope' });
    check('parse error → 400 -32700', r.status === 400 && r.json.error.code === -32700, r.text);
    r = await req('POST', MCP, { headers: Object.assign({ Authorization: 'Bearer ' + T }, JSONH), body: '[]' });
    check('batch → 400 -32600', r.status === 400 && r.json.error.code === -32600, r.text);
    r = await req('GET', MCP, { headers: { Authorization: 'Bearer ' + T } });
    check('GET → 405', r.status === 405, r.status);
    r = await rpc(T, 'ping', undefined, { Origin: 'https://evil.example' });
    check('foreign Origin → 403', r.status === 403, r.status);
    r = await rpc(T, 'ping', undefined, { Origin: ORIGIN });
    check('own Origin → 200', r.status === 200, r.status);
    r = await rpc(T, 'tools/call', { name: 'discourse.noSuchTool', arguments: {} });
    check('unknown tool → -32602', r.json && r.json.error && r.json.error.code === -32602, r.text);
    r = await rpc(T, 'tools/call', { name: 'discourse.getCurrentUser', arguments: [1] });
    check('arguments array → -32602', r.json && r.json.error && r.json.error.code === -32602, r.text);

    // ── tools, scope, confirmation, audit ──
    r = await rpc(T, 'tools/list');
    const names = ((r.json && r.json.result.tools) || []).map(t => t.name);
    check('tools/list: member read + write tools incl. deletePost (confirmation)', names.includes('discourse.createTopic') && names.includes('discourse.deletePost'), names.length + ' ' + names.slice(0, 6).join(','));
    // the member's own topic, written as the member through Discourse's API (the Pro createTopic refuses a member's very
    // first post on purpose — first_post_guard)
    r = await req('POST', DAPI + '/posts.json', { headers: Object.assign({}, APIH, { 'Api-Username': login }, JSONH),
        body: JSON.stringify({ title: 'MCP 1.4.0 regression topic ' + login, raw: 'Fixture of the MCP 1.4.0 regression — it deletes nothing.', category: 5 }) });
    const topicId = r.json && r.json.topic_id;
    // a reply of his own (Discourse lets a member delete his own reply; the first post of a topic only staff)
    r = await req('POST', DAPI + '/posts.json', { headers: Object.assign({}, APIH, { 'Api-Username': login }, JSONH),
        body: JSON.stringify({ topic_id: topicId, raw: 'Own reply — the target of the deletePost confirmation case (never deleted).' }) });
    const postId = r.json && r.json.id;
    check('fixture: the member\'s own topic + reply', r.status === 200 && postId > 0, r.status + ' ' + r.text.slice(0, 200));
    r = await rpc(T, 'tools/call', { name: 'discourse.deletePost', arguments: { post_id: postId } });
    const sc = (r.json && r.json.result && r.json.result.structuredContent) || {};
    check('deletePost over MCP → NOT DONE, pending_confirmation, confirm_url on this host', sc.status === 'pending_confirmation' && String(sc.confirm_url || '').startsWith(ORIGIN) && r.json.result.isError === false, r.text.slice(0, 300));
    const pendAudit = r.headers.get('x-servio-audit-id') || '';
    r = await rpc(T, 'tools/call', { name: 'discourse.deletePost', arguments: { post_id: postId, confirm: true } });
    check('agent confirm:true → still pending', ((r.json.result || {}).structuredContent || {}).status === 'pending_confirmation', r.text.slice(0, 200));
    const M2 = { 'io.modelcontextprotocol/protocolVersion': '2026-07-28', 'io.modelcontextprotocol/clientCapabilities': { elicitation: { url: {} } } };
    r = await rpc(T, 'tools/call', { _meta: M2, name: 'discourse.deletePost', arguments: { post_id: postId } }, { 'MCP-Protocol-Version': '2026-07-28', 'Mcp-Method': 'tools/call', 'Mcp-Name': 'discourse.deletePost' });
    const ir = r.json && r.json.result;
    check('modern client with URL elicitation → input_required + requestState', ir && ir.resultType === 'input_required' && ir.requestState, r.text.slice(0, 200));
    const st = ir && ir.requestState;
    const retry = s => rpc(T, 'tools/call', { _meta: M2, name: 'discourse.deletePost', arguments: { post_id: postId }, requestState: s, inputResponses: { goldnat_confirm: { action: 'accept' } } }, { 'MCP-Protocol-Version': '2026-07-28', 'Mcp-Method': 'tools/call', 'Mcp-Name': 'discourse.deletePost' });
    r = await retry(st);
    check('accept-retry before the member confirmed → still input_required (never runs)', r.json.result && r.json.result.resultType === 'input_required', r.text.slice(0, 200));
    r = await retry(st.slice(0, -3) + 'abc');
    check('tampered requestState → -32602', r.json.error && r.json.error.code === -32602, r.text.slice(0, 200));
    const post = await req('GET', DAPI + '/posts/' + postId + '.json', { headers: APIH });
    check('the post still exists, not deleted', post.status === 200 && post.json && !post.json.deleted_at, post.status);
    check('audit row of the pending call: channel mcp, outcome pending', psql(`SELECT channel||'/'||outcome||'/'||user_id FROM ai_connect_tool_audit WHERE audit_id='${pendAudit}'`) === `mcp/pending/${uid}`, pendAudit);
    const rest = await req('POST', BASE + '/api/ai-connect/v1/tools/discourse.getCurrentUser', { headers: Object.assign({ Authorization: 'Bearer ' + T }, JSONH), body: '{}' });
    const ra = rest.headers.get('x-servio-audit-id') || '';
    check('REST call → X-Servio-Audit-Id, row channel rest', rest.status === 200 && psql(`SELECT channel||'/'||outcome FROM ai_connect_tool_audit WHERE audit_id='${ra}'`) === 'rest/allowed', ra);

    a = await consent('claude', claudeCb, 'read');
    r = await req('POST', TOKEN, { headers: FORM, body: form({ grant_type: 'authorization_code', code: a.code, code_verifier: a.verifier, redirect_uri: claudeCb }) });
    const TR = r.json && r.json.access_token;
    check('read-only token (scope read)', TR && r.json.scope === 'read', r.text);
    r = await rpc(TR, 'tools/list');
    check('read token: tools/list has no write tool', r.json && r.json.result.tools.every(t => t._meta['ai.goldnat/scope'] === 'read'), '');
    r = await rpc(TR, 'tools/call', { name: 'discourse.createTopic', arguments: { title: 'x'.repeat(20), raw: 'y'.repeat(30) } });
    check('read token → write tool: 403 step-up insufficient_scope (member could hold write)', r.status === 403 && /scope="write"/.test(r.headers.get('www-authenticate') || ''), r.status + ' ' + r.text.slice(0, 200));

    // ── Approved app ──
    const cb = 'https://n8n.example/rest/oauth2-credential/callback';
    const app = helper(['create', 'MCP140 QA n8n', cb, 'read write', 'confidential']);
    check('app created (app- id, dcs_ secret)', /^app-[a-f0-9]{24}$/.test(app.client_id || '') && /^dcs_/.test(app.client_secret || ''), app.error);
    const man = await req('GET', BASE + '/api/aiconnect-manifest');
    check('manifest: no app-/cimd- client listed; mcp block', !Object.keys(man.json.auth.registered_clients || {}).some(k => /^(app|cimd)-/.test(k)) && man.json.mcp.endpoint === MCP);
    r = await anon({ client_id: app.client_id.replace('app-', 'APP_'), redirect_uri: cb });
    check('fuzzy variant of an app id → 400', r.status === 400, r.status);
    r = await anon({ client_id: app.client_id, redirect_uri: cb, scope: 'delete' });
    check('app asking only for a level it does not have → 400 invalid_scope', r.status === 400 && /invalid_scope/.test(r.text), r.status);
    a = await consent(app.client_id, cb, 'read write delete offline_access');
    check('app consent: scope limited to the app\'s levels', a.scopeShown === 'read write' && a.code, a.scopeShown + ' ' + (a.loc || '') + (a.page ? ' ' + a.page.status : ''));
    const codeBody = { grant_type: 'authorization_code', code: a.code, code_verifier: a.verifier, redirect_uri: cb, client_id: app.client_id };
    r = await req('POST', TOKEN, { headers: FORM, body: form(codeBody) });
    check('app: no secret → 401 invalid_client', r.status === 401 && r.json.error === 'invalid_client', r.text);
    r = await req('POST', TOKEN, { headers: FORM, body: form(Object.assign({ client_secret: 'dcs_wrong' }, codeBody)) });
    check('app: wrong secret → 401', r.status === 401, r.text);
    const basic = 'Basic ' + Buffer.from(encodeURIComponent(app.client_id) + ':' + encodeURIComponent(app.client_secret)).toString('base64');
    const cb2 = Object.assign({}, codeBody);
    delete cb2.client_id;
    r = await req('POST', TOKEN, { headers: Object.assign({ Authorization: basic }, FORM), body: form(cb2) });
    const at = r.json || {};
    check('app: client_secret_basic → tokens (read write)', r.status === 200 && at.access_token && at.scope === 'read write', r.text);
    r = await rpc(at.access_token, 'tools/call', { name: 'discourse.getCurrentUser', arguments: {} });
    check('app token acts as the member', r.json.result && r.json.result.structuredContent.id === uid, r.text.slice(0, 200));
    r = await req('POST', TOKEN, { headers: FORM, body: form({ grant_type: 'refresh_token', refresh_token: at.refresh_token, client_id: app.client_id }) });
    check('app: refresh without secret → 401', r.status === 401, r.text);
    r = await req('POST', TOKEN, { headers: FORM, body: form({ grant_type: 'refresh_token', refresh_token: at.refresh_token, client_id: app.client_id, client_secret: app.client_secret }) });
    const at2 = r.json || {};
    check('app: refresh with client_secret_post → 200', r.status === 200 && at2.access_token, r.text);
    r = await req('POST', TOKEN, { headers: FORM, body: form({ grant_type: 'refresh_token', refresh_token: at2.refresh_token, client_id: 'claude' }) });
    check('app refresh token with another client → invalid_grant', r.status === 400 && r.json.error === 'invalid_grant', r.text);
    a = await consent(app.client_id, cb, 'read', { approve: false });
    check('app deny → access_denied + iss on the registered callback', a.loc.startsWith(cb + '?error=access_denied') && a.u.searchParams.get('iss') === ISSUER, a.loc);
    const pg = await req('GET', BASE + '/ai-connect-plugin/ai-apps', { cookies: true });
    check('Approved apps page: a member is refused', pg.status === 403 || pg.status === 404, pg.status);
    const del = helper(['delete', app.client_id]);
    check('app deleted, tokens revoked', del.revoked >= 1, JSON.stringify(del));
    r = await rpc(at2.access_token, 'tools/list');
    check('after delete: app token → MCP 401', r.status === 401, r.status);
    r = await req('POST', TOKEN, { headers: FORM, body: form({ grant_type: 'refresh_token', refresh_token: at2.refresh_token, client_id: app.client_id, client_secret: app.client_secret }) });
    check('after delete: refresh → invalid_grant', r.status === 400 && r.json.error === 'invalid_grant', r.text);

    // cleanup: tokens of the run, the fixture topic (as system) and the member
    for (const t of [T, TR]) await req('POST', BASE + '/api/ai-connect/revoke', { headers: FORM, body: form({ token: t }) });
    psql(`UPDATE ai_tokens SET revoked=TRUE WHERE uid=${uid}`);
    const du = await req('DELETE', DAPI + '/admin/users/' + uid + '.json', { headers: Object.assign({}, APIH, JSONH), body: JSON.stringify({ delete_posts: true }) });
    check('cleanup: fixture member and its posts deleted', du.status === 200, du.status + ' ' + du.text.slice(0, 160));
    process.stdout.write(`\n${pass} passed, ${fail} failed\n`);
    process.exit(fail ? 1 : 0);
})().catch((e) => { process.stderr.write('ERROR ' + e.stack + '\n'); process.exit(1); });
