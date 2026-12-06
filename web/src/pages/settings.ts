import { $, ago, bytes, closeModals, confirmBox, dateOnly, del, esc, fail, get, icon, openModal, post, put, refreshStatus, start, toast } from '../common';
import { bindSvc, onDnsStatus, refresh as refreshDns } from '../svc';

interface Listener { proto: string; ip: string; port: number; path?: string; enabled: boolean }
interface Settings {
  general: { listen_ip: string; port: number; path: string; domain: string; whitelist: boolean; public_limit_gb: number; public_speed_mbps: number; retention: boolean };
  ssl: { method: string; email: string; http_port: number; cf_token: string; cert_path: string; key_path: string; auto_renew: boolean };
  cert: { domain: string; issuer: string; expires: number; days: number; valid: boolean; short: boolean };
  dns: { listeners: Listener[]; upstreams: string[]; cache: boolean; ttl: number };
  geo: { interval_h: number };
  telegram: { enabled: boolean; token: string; chat_id: string; via: number; notify: { login: boolean; failed_login: boolean; node_down: boolean; cert_expiry: boolean }; backup: boolean; backup_interval_h: number; backup_password: string };
  api: { enabled: boolean };
  update: { nodes_too: boolean; check_daily: boolean; last_check: number; latest: string; latest_date: string; notes: string[] };
  account: { username: string; totp: boolean };
  base_url: string; server_ip: string; version: string; built: string;
}

const inp = (id: string) => $<HTMLInputElement>(id);
const sel = (id: string) => $<HTMLSelectElement>(id);
const NAMES: Record<string, [string, string]> = { udp: ['UDP', 'Plain DNS'], tcp: ['TCP', 'Plain DNS'], dot: ['DoT', 'DNS over TLS'], doh: ['DoH', 'DNS over HTTPS'], doq: ['DoQ', 'DNS over QUIC'] };

start(async () => {
  // tabs
  const tabs = document.querySelectorAll<HTMLElement>('.vtab'), panes = document.querySelectorAll<HTMLElement>('.spane');
  function go(t: string) {
    if (!document.querySelector('.spane[data-pane="' + t + '"]')) t = 'general';
    tabs.forEach(b => b.classList.toggle('on', b.getAttribute('data-tab') === t));
    panes.forEach(p => p.classList.toggle('on', p.getAttribute('data-pane') === t));
    if (location.hash !== '#' + t) history.replaceState(null, '', '#' + t);
  }
  tabs.forEach(b => b.addEventListener('click', () => go(b.getAttribute('data-tab')!)));
  window.addEventListener('hashchange', () => go(location.hash.slice(1)));
  go(location.hash.slice(1) || 'general');

  let S: Settings = await get<Settings>('settings');
  let logInfo: { retention: boolean; size: number; free: number; per_month: number } | null = null;

  // ---- general ----
  // the mode is switched from the top bar; here only the rows for the current one show
  function pub() {
    const wl = S.general.whitelist;
    document.querySelectorAll<HTMLElement>('[data-public]').forEach(r => { r.hidden = wl; });
    document.querySelectorAll<HTMLElement>('[data-wl]').forEach(r => { r.hidden = !wl; });
  }
  function fillGeneral() {
    const g = S.general;
    inp('g-ip').value = g.listen_ip; inp('g-port').value = String(g.port); inp('g-path').value = g.path; inp('g-domain').value = g.domain;
    inp('g-plimit').value = String(g.public_limit_gb); inp('g-pspeed').value = String(g.public_speed_mbps);
    inp('ret').checked = g.retention; retDraw(); pub();
  }
  function retDraw() {
    const on = inp('ret').checked, n = $('ret-note');
    n.textContent = on ? 'Keeps the database small. Turn off to keep every log forever.' : 'Off: every log is kept forever.' + (logInfo ? ' The database grows about ' + bytes(logInfo.per_month) + ' a month.' : '');
    n.style.color = on ? '' : 'var(--warn)';
  }
  async function saveGeneral(extra: Record<string, unknown> = {}) {
    const g = Object.assign({}, S.general, {
      listen_ip: inp('g-ip').value.trim(), port: +inp('g-port').value, path: inp('g-path').value.trim(), domain: inp('g-domain').value.trim(),
      public_limit_gb: +inp('g-plimit').value || 0, public_speed_mbps: +inp('g-pspeed').value || 0, retention: inp('ret').checked,
    }, extra);
    const r = await put<{ redirect?: string }>('settings/general', g);
    S.general = g;
    if (r.redirect) { toast('Saved. Moving to the new address…'); setTimeout(() => { location.href = r.redirect!; }, 1500); return; }
    toast('Saved');
    refreshStatus();
  }
  fillGeneral();
  get('logs/info').then(i => { logInfo = i; $('ret-size').textContent = bytes(i.size); retDraw(); }).catch(() => { /* ignore */ });
  inp('ret').addEventListener('change', () => {
    if (inp('ret').checked) { saveGeneral({ retention: true }).catch(fail); retDraw(); return; }
    inp('ret').checked = true;
    if (logInfo) {
      $('keep-grow').textContent = bytes(logInfo.per_month);
      $('keep-free').textContent = bytes(logInfo.free);
      $('keep-months').textContent = logInfo.per_month > 0 ? ', enough for about ' + Math.max(1, Math.floor(logInfo.free / logInfo.per_month)) + ' months' : '';
    }
    openModal('m-keep');
  });
  document.addEventListener('click', e => {
    if ((e.target as HTMLElement).closest('[data-keep-ok]')) { inp('ret').checked = false; retDraw(); saveGeneral({ retention: false }).catch(fail); }
  });

  // ---- SSL ----
  function sslFields() {
    const m = sel('ssl-m').value;
    document.querySelectorAll<HTMLElement>('[data-ssl]').forEach(r => { r.hidden = r.getAttribute('data-ssl')!.split(' ').indexOf(m) < 0; });
    $('ssl-go').textContent = m === 'custom' ? 'Load certificate' : 'Get certificate';
    $('ssl-go').hidden = m === 'none';
  }
  function fillSSL() {
    const s = S.ssl, c = S.cert;
    sel('ssl-m').value = s.method; inp('ssl-email').value = s.email; inp('ssl-port').value = String(s.http_port);
    inp('ssl-cf').value = s.cf_token; inp('ssl-cert').value = s.cert_path; inp('ssl-key').value = s.key_path; inp('ssl-renew').checked = s.auto_renew;
    if (c && c.domain) {
      $('cert-name').textContent = c.domain;
      $('cert-sub').textContent = c.issuer + ' · expires ' + dateOnly(c.expires) + (c.short ? ' · short-lived, renews every few days' : '');
      $('cert-pill').className = 'pill ' + (!c.valid ? 'pill--error' : c.days < (c.short ? 1 : 14) ? 'pill--warn' : 'pill--ok');
      $('cert-pill').textContent = c.valid ? 'Valid · ' + (c.days < 1 ? 'under a day' : c.days + (c.days === 1 ? ' day' : ' days')) : 'Expired';
    }
    const ip = S.server_ip;
    $('use-ip').hidden = !ip;
    $('use-ip').textContent = 'Use this server\'s IP (' + ip + ')';
    sslFields();
  }
  $('use-ip').addEventListener('click', () => { inp('g-domain').value = S.server_ip; inp('g-domain').focus(); });
  // the address lives in the general settings; it is saved with the SSL ones
  async function saveAddress() {
    const d = inp('g-domain').value.trim().toLowerCase();
    if (d === S.general.domain) return;
    await put('settings/general', { domain: d });
    S.general.domain = d;
  }
  fillSSL();
  sel('ssl-m').addEventListener('change', sslFields);
  const sslBody = () => ({ method: sel('ssl-m').value, email: inp('ssl-email').value.trim(), http_port: +inp('ssl-port').value || 80, cf_token: inp('ssl-cf').value, cert_path: inp('ssl-cert').value.trim(), key_path: inp('ssl-key').value.trim(), auto_renew: inp('ssl-renew').checked });
  $('ssl-go').addEventListener('click', async () => {
    const b = $('ssl-go'); b.classList.add('busy'); const old = b.textContent; b.textContent = sel('ssl-m').value === 'custom' ? 'Loading…' : 'Asking Let\'s Encrypt…';
    try {
      await saveAddress();
      await put('settings/ssl', sslBody());
      const r = await post<{ cert: Settings['cert']; reload: boolean }>('ssl/obtain');
      S.cert = r.cert; fillSSL();
      toast('Certificate ready for ' + r.cert.domain);
      if (r.reload) setTimeout(() => { location.href = location.href.replace(/^http:/, 'https:'); }, 1500);
    } catch (e) { fail(e); } finally { b.classList.remove('busy'); b.textContent = old; }
  });

  // ---- DNS server ----
  bindSvc();
  const count = new Intl.NumberFormat();
  const percent = new Intl.NumberFormat(undefined, { style: 'percent', maximumFractionDigits: 1 });
  onDnsStatus(status => {
    const hits = status.cache_hits ?? 0;
    const lookups = hits + (status.cache_misses ?? 0);
    $('dns-hit-rate').textContent = lookups ? percent.format(hits / lookups) : '—';
    $('dns-cache-size').textContent = status.cache === undefined ? '—' : count.format(status.cache);
    $('dns-coalesced').textContent = status.coalesced === undefined ? '—' : count.format(status.coalesced);
  });
  function fillDNS() {
    $('lsn').innerHTML = S.dns.listeners.map((l, i) => '<tr><td><b>' + NAMES[l.proto][0] + '</b><small>' + NAMES[l.proto][1] + '</small></td>'
      + '<td><input class="input mono" data-l="' + i + '" data-k="ip" value="' + esc(l.ip) + '"></td>'
      + '<td><input class="input mono" data-l="' + i + '" data-k="port" value="' + l.port + '"></td>'
      + '<td>' + (l.proto === 'doh' ? '<input class="input mono" data-l="' + i + '" data-k="path" value="' + esc(l.path || '/dns-query') + '" aria-label="DoH path">' : '') + '</td>'
      + '<td class="r"><label class="switch"><input type="checkbox" data-l="' + i + '" data-k="enabled"' + (l.enabled ? ' checked' : '') + (l.proto === 'doq' ? ' disabled title="Not available in this version"' : '') + ' aria-label="' + NAMES[l.proto][0] + '"><i></i></label></td></tr>').join('');
    $<HTMLTextAreaElement>('d-ups').value = S.dns.upstreams.join('\n');
    inp('d-cache').checked = S.dns.cache; inp('d-ttl').value = String(S.dns.ttl);
  }
  fillDNS();
  refreshDns();

  // ---- geo ----
  async function fillGeo() {
    const g = await get('geo');
    $('geo-ver').textContent = g.version || '-'; $('geo-bundled').textContent = g.bundled || 'none';
    $('geo-site').textContent = g.sites.toLocaleString('en-US') + ' categories · ' + bytes(g.site_size) + ' · used by DNS groups';
    $('geo-ip').textContent = g.ip_codes.toLocaleString('en-US') + ' codes · ' + bytes(g.ip_size) + ' · used for the client country and flag';
    sel('geo-int').value = String(g.settings.interval_h);
  }
  fillGeo().catch(fail);
  $('geo-now').addEventListener('click', async () => {
    const b = $('geo-now'); b.classList.add('spin');
    try { const r = await post<{ version: string; changed: boolean }>('geo/update'); toast(r.changed ? 'Geo files updated to ' + r.version + ', loaded live' : 'Already the newest files (' + r.version + ')'); fillGeo(); }
    catch (e) { fail(e); } finally { b.classList.remove('spin'); }
  });

  // ---- backup ----
  $('rs-pick').addEventListener('click', () => $('rs-file').click());
  $('rs-file').addEventListener('change', () => {
    const f = inp('rs-file').files; if (!f || !f.length) return;
    $('rs-names').innerHTML = Array.from(f).map(x => esc(x.name) + ' · ' + bytes(x.size)).join('<br>');
    inp('rs-pw').value = '';
    openModal('m-restore');
  });
  $('rs-go').addEventListener('click', async () => {
    const f = inp('rs-file').files; if (!f) return;
    const fd = new FormData();
    Array.from(f).forEach(x => fd.append('file', x));
    fd.append('password', inp('rs-pw').value);
    const b = $('rs-go'); b.classList.add('busy'); b.textContent = 'Restoring…';
    try {
      await post('restore', fd);
      closeModals(); toast('Restored. The panel restarts now…');
      setTimeout(() => location.reload(), 5000);
    } catch (e) { fail(e); } finally { b.classList.remove('busy'); b.textContent = 'Restore'; inp('rs-file').value = ''; }
  });

  // ---- telegram ----
  async function fillTelegram() {
    const t = S.telegram;
    inp('tg-on').checked = t.enabled; inp('tg-token').value = t.token; inp('tg-chat').value = t.chat_id;
    const nodes = await get<{ id: number; name: string; local: boolean; l7: boolean; joined: boolean }[]>('nodes');
    sel('tg-via').innerHTML = '<option value="0">Direct</option>' + nodes.filter(n => !n.local && n.l7 && n.joined).map(n => '<option value="' + n.id + '">Node ' + esc(n.name) + '</option>').join('');
    sel('tg-via').value = String(t.via || 0);
    inp('tg-n-login').checked = t.notify.login; inp('tg-n-fail').checked = t.notify.failed_login; inp('tg-n-node').checked = t.notify.node_down; inp('tg-n-cert').checked = t.notify.cert_expiry;
    inp('tg-bk').checked = t.backup; sel('tg-int').value = String(t.backup_interval_h); inp('tg-pw').value = t.backup_password;
  }
  fillTelegram().catch(fail);
  const tgBody = () => ({
    enabled: inp('tg-on').checked, token: inp('tg-token').value, chat_id: inp('tg-chat').value, via: +sel('tg-via').value,
    notify: { login: inp('tg-n-login').checked, failed_login: inp('tg-n-fail').checked, node_down: inp('tg-n-node').checked, cert_expiry: inp('tg-n-cert').checked },
    backup: inp('tg-bk').checked, backup_interval_h: +sel('tg-int').value, backup_password: inp('tg-pw').value,
  });
  $('tg-test').addEventListener('click', async () => {
    const b = $('tg-test'); b.classList.add('busy');
    try { await put('settings/telegram', tgBody()); await post('telegram/test'); toast('Sent. Check the admin chat.'); }
    catch (e) { fail(e); } finally { b.classList.remove('busy'); }
  });

  // ---- API tokens ----
  inp('api-on').checked = S.api.enabled;
  inp('api-url').value = S.base_url + 'api/v1';
  inp('api-on').addEventListener('change', () => put('settings/api', { enabled: inp('api-on').checked }).then(() => toast(inp('api-on').checked ? 'API on' : 'API off')).catch(fail));
  $('api-copy').addEventListener('click', () => navigator.clipboard.writeText(inp('api-url').value).then(() => toast('Copied')));
  async function fillTokens() {
    const ts = await get<{ id: number; name: string; last4: string; created: number; last_used: number; expires: number }[]>('tokens');
    $('toks').innerHTML = ts.length ? ts.map(t => '<tr><td>' + esc(t.name) + '</td><td class="tok">dns-ui_••••••' + esc(t.last4) + '</td><td class="mono muted">' + dateOnly(t.created) + '</td><td class="mono muted">' + ago(t.last_used) + '</td><td class="mono muted">' + (t.expires ? dateOnly(t.expires) : 'never') + '</td>'
      + '<td class="r"><button class="icon-btn danger" data-revoke="' + t.id + '" data-name="' + esc(t.name) + '" aria-label="Revoke">' + icon('i-trash', 'icon-16') + '</button></td></tr>').join('')
      : '<tr><td colspan="6" class="empty">No tokens yet</td></tr>';
  }
  fillTokens().catch(fail);
  $('tok-new').addEventListener('click', () => {
    inp('t-name').value = ''; sel('t-exp').value = '0'; $('t-out-row').hidden = true; $('t-create').hidden = false; $('t-cancel').textContent = 'Cancel';
    openModal('m-token');
  });
  $('t-create').addEventListener('click', async () => {
    try {
      const r = await post<{ secret: string }>('tokens', { name: inp('t-name').value, days: +sel('t-exp').value });
      $('t-out').textContent = r.secret; $('t-out-row').hidden = false; $('t-create').hidden = true; $('t-cancel').textContent = 'Done';
      fillTokens();
    } catch (e) { fail(e); }
  });
  $('t-copy').addEventListener('click', () => navigator.clipboard.writeText($('t-out').textContent || '').then(() => toast('Token copied')));
  document.addEventListener('click', async e => {
    const b = (e.target as HTMLElement).closest('[data-revoke]'); if (!b) return;
    if (await confirmBox('Revoke ' + b.getAttribute('data-name') + '?', 'Programs using this token lose access at once.', 'Revoke')) {
      try { await del('tokens/' + b.getAttribute('data-revoke')); toast('Token revoked'); fillTokens(); } catch (er) { fail(er); }
    }
  });

  // ---- update ----
  function fillUpdate(u: Settings['update'], available: boolean, current: string, built?: string) {
    $('up-cur').textContent = current; $('up-built').textContent = built ? 'built ' + built.slice(0, 10) : '';
    $('up-arrow').hidden = $('up-av').hidden = $('up-go').hidden = !available;
    $('up-badge').hidden = !available;
    $('up-new').textContent = u.latest; $('up-date').textContent = u.latest_date ? 'released ' + u.latest_date : '';
    $('up-notes-box').hidden = !available || !u.notes || !u.notes.length;
    $('up-notes-t').textContent = "What's new in " + u.latest;
    $('up-notes').innerHTML = (u.notes || []).map(n => '<li>' + esc(n) + '</li>').join('');
    $('upd-t').textContent = 'Update to ' + u.latest;
    $('up-last').textContent = u.last_check ? 'Last checked ' + ago(u.last_check) + '.' + (available ? '' : ' ' + current + ' is the newest.') : 'Not checked yet.';
    inp('up-nodes').checked = u.nodes_too; inp('up-daily').checked = u.check_daily;
  }
  get('update').then(r => fillUpdate(r.settings, r.available, r.current, r.built)).catch(fail);
  const saveUpd = () => put('settings/update', { nodes_too: inp('up-nodes').checked, check_daily: inp('up-daily').checked }).catch(fail);
  inp('up-nodes').addEventListener('change', saveUpd); inp('up-daily').addEventListener('change', saveUpd);
  $('upd-check').addEventListener('click', async () => {
    const b = $('upd-check'); b.classList.add('spin');
    try { const r = await post('update/check'); fillUpdate(r.settings, r.available, r.current); if (r.error) toast(r.error, 'err'); refreshStatus(); }
    catch (e) { fail(e); } finally { b.classList.remove('spin'); }
  });
  $('up-go').addEventListener('click', () => { $('upd-ask').hidden = false; $('upd-steps').hidden = true; openModal('m-update'); });
  $('upd-go').addEventListener('click', async () => {
    const b = $<HTMLButtonElement>('upd-go'), steps = document.querySelectorAll('#upd-steps li');
    $('upd-ask').hidden = true; $('upd-steps').hidden = false; b.disabled = true; b.classList.add('spin'); b.textContent = 'Updating…';
    steps.forEach((s, i) => { s.className = i === 0 ? 'now' : ''; });
    try {
      await post('update/apply');
      steps.forEach(s => { s.className = 'done'; });
      b.textContent = 'Restarting…';
      const wait = async () => { try { await get('status'); location.reload(); } catch { setTimeout(wait, 2000); } };
      setTimeout(wait, 4000);
    } catch (e) { fail(e); b.disabled = false; b.textContent = 'Update now'; steps.forEach(s => { s.className = ''; }); }
    finally { b.classList.remove('spin'); }
  });

  // ---- account ----
  let secret = '';
  inp('ac-user').value = S.account.username; inp('ac-2fa').checked = S.account.totp;
  inp('ac-2fa').addEventListener('change', async () => {
    if (inp('ac-2fa').checked && !S.account.totp) {
      try { const r = await post<{ secret: string; url: string }>('account/totp'); secret = r.secret; $('ac-secret').textContent = r.secret; $('ac-2fa-setup').hidden = false; inp('ac-code').focus(); }
      catch (e) { fail(e); inp('ac-2fa').checked = false; }
    } else $('ac-2fa-setup').hidden = true;
  });
  $('ac-save').addEventListener('click', async () => {
    const body: Record<string, unknown> = { username: inp('ac-user').value, current: inp('ac-cur').value, password: inp('ac-new').value, totp: inp('ac-2fa').checked };
    if (inp('ac-2fa').checked && !S.account.totp) { body.secret = secret; body.code = inp('ac-code').value; }
    try {
      await put('account', body);
      S.account.totp = inp('ac-2fa').checked; S.account.username = inp('ac-user').value;
      inp('ac-cur').value = ''; inp('ac-new').value = ''; $('ac-2fa-setup').hidden = true;
      toast('Account saved');
    } catch (e) { fail(e); }
  });

  // ---- save buttons ----
  document.addEventListener('click', async e => {
    const b = (e.target as HTMLElement).closest<HTMLElement>('[data-save]'); if (!b) return;
    const sec = b.getAttribute('data-save')!;
    b.classList.add('busy');
    try {
      if (sec === 'general') await saveGeneral();
      else if (sec === 'ssl') { await saveAddress(); const r = await put<{ reload?: boolean }>('settings/ssl', sslBody()); toast('Saved'); if (r.reload) setTimeout(() => location.reload(), 1500); }
      else if (sec === 'dns') {
        const ls = S.dns.listeners.map((l, i) => {
          const q = (k: string) => document.querySelector<HTMLInputElement>('[data-l="' + i + '"][data-k="' + k + '"]');
          return { proto: l.proto, ip: q('ip')!.value.trim(), port: +q('port')!.value, path: q('path') ? q('path')!.value.trim() : '', enabled: q('enabled')!.checked };
        });
        const body = { listeners: ls, upstreams: $<HTMLTextAreaElement>('d-ups').value.split('\n').map(x => x.trim()).filter(Boolean), cache: inp('d-cache').checked, ttl: +inp('d-ttl').value || 60 };
        const r = await put<{ warning?: string; listeners_restarted?: boolean }>('settings/dns', body);
        S.dns = Object.assign(S.dns, body);
        if (r.warning) toast(r.warning, 'err'); else toast(r.listeners_restarted ? 'Saved, listeners restarted' : 'DNS settings saved');
        setTimeout(refreshDns, 800);
      } else if (sec === 'geo') { await put('settings/geo', { interval_h: +sel('geo-int').value }); toast('Saved'); }
      else if (sec === 'telegram') { await put('settings/telegram', tgBody()); toast('Saved'); }
    } catch (er) { fail(er); } finally { b.classList.remove('busy'); }
  });
});
