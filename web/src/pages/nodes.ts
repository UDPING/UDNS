import { $, bytes, closeModals, confirmBox, del, duration, esc, fail, flag, get, icon, openModal, patch, post, put, spark, start, status, toast } from '../common';

interface Port { proto: string; from: number; to?: number }
interface Live { status: string; last_seen: number; latency_ms: number; error?: string; version?: string; started?: number; addrs?: string[]; open: number; l4_maps: number; spark: number[]; synced: boolean; updating?: boolean; update_error?: string }
interface Node {
  id: number; name: string; local: boolean; enabled: boolean; addr: string; addr6: string; api_port: number; l7: boolean; l4: boolean; pool: string[];
  cert_expires: number; join_expires: number; joined: boolean; cc: string; live: Live; traffic_24h: number;
  pool_use: Record<string, { group: string; ports: Port[] }[]>; detected: string[]; install?: string;
}

const PNAME: Record<string, string> = { tcp: 'TCP', udp: 'UDP', both: 'TCP+UDP' };
const portText = (p: Port) => PNAME[p.proto] + ' ' + p.from + (p.to && p.to !== p.from ? '-' + p.to : '');

start(async () => {
  let nodes: Node[] = [];

  function stateHtml(n: Node): string {
    const l = n.live;
    if (!n.enabled) return '<span class="st" style="color:var(--text-3)"><span class="dot"></span>Off</span>';
    if (!n.joined) return '<span class="st" style="color:var(--warn)"><span class="dot dot--warn dot--live"></span>Waiting to join</span>';
    if (l.status === 'ok') return '<span class="st" style="color:var(--text-2)"><span class="dot dot--ok dot--live"></span>Online</span>';
    const late = l.last_seen ? Math.round(Date.now() / 1000 - l.last_seen) : 0;
    if (l.status === 'warn') return '<span class="st" style="color:var(--warn)"><span class="dot dot--warn dot--live"></span>No contact ' + late + ' s</span>';
    return '<span class="st" style="color:var(--error)"><span class="dot dot--error dot--live"></span>' + (l.last_seen ? 'Down ' + duration(late) : 'Not reachable') + '</span>';
  }
  function card(n: Node, i: number): string {
    const l = n.live, ok = n.enabled && n.joined && l.status === 'ok';
    const ver = l.version || '-', vwarn = l.version && status && l.version !== status.version;
    const up = l.started ? duration(Date.now() / 1000 - l.started) : '-';
    const cls = !n.enabled ? '' : (!n.joined || l.status === 'warn') ? ' warn' : l.status === 'down' ? ' warn' : '';
    const certDays = n.cert_expires ? Math.floor((n.cert_expires - Date.now() / 1000) / 86400) : 0;
    let foot = n.local ? 'Runs on the panel server' : !n.joined ? 'Run the install command on the server' : 'mTLS · cert valid ' + certDays + ' d' + (l.error ? ' · ' + esc(l.error) : '');
    if (l.updating) foot = '<span style="color:var(--info)">Updating to ' + esc(status ? status.version : '') + '…</span>';
    else if (l.update_error) foot += ' · <span style="color:var(--warn)" title="' + esc(l.update_error) + '">update failed</span>';
    // another version than the panel's: it can be moved to the panel's now (it also happens on its own)
    const canUpdate = !n.local && ok && !!vwarn && !l.updating;
    return '<div class="node' + cls + '">'
      + '<div class="n-head">' + flag(n.cc) + '<b>' + esc(n.name) + '</b>' + (n.local ? '<span class="badge">panel</span>' : '') + stateHtml(n) + '</div>'
      + '<div class="n-addr">' + esc(n.addr) + (n.l7 ? '<span class="tag tag--l7">L7</span>' : '') + (n.l4 ? '<span class="tag tag--l4">L4</span>' : '') + '</div>'
      + '<div class="n-stats"><div><small>Latency</small><span>' + (n.local ? '0 ms' : ok ? l.latency_ms.toFixed(l.latency_ms < 10 ? 1 : 0) + ' ms' : 'n/a') + '</span></div>'
      + '<div><small>Traffic 24h</small><span>' + bytes(n.traffic_24h) + '</span></div>'
      + '<div><small>Uptime</small><span>' + (ok ? up : 'n/a') + '</span></div>'
      + '<div><small>Version</small><span' + (vwarn ? ' style="color:var(--warn)" title="The panel runs ' + esc(status!.version) + '"' : '') + '>' + esc(ver) + '</span></div></div>'
      + '<svg data-sp="' + i + '"></svg>'
      + '<div class="n-pool">Pool IPs: ' + (n.pool.length ? '<span>' + n.pool.map(esc).join(', ') + '</span>' : 'none') + (l.l4_maps ? ' · ' + l.l4_maps + ' client mappings' : '') + '</div>'
      + '<div class="n-foot"><span class="grow">' + foot + '</span>'
      + '<button class="icon-btn" data-edit="' + i + '" aria-label="Edit">' + icon('i-edit', 'icon-16') + '</button>'
      + (canUpdate ? '<button class="icon-btn" data-update="' + i + '" aria-label="Update" title="Update to ' + esc(status!.version) + '">' + icon('i-download', 'icon-16') + '</button>' : '')
      + (n.joined || n.local ? '<button class="icon-btn" data-restart="' + i + '" aria-label="Restart" title="Restart">' + icon('i-refresh', 'icon-16') + '</button>' : '')
      + (n.local ? '' : '<button class="icon-btn danger" data-del="' + i + '" aria-label="Delete">' + icon('i-trash', 'icon-16') + '</button>')
      + '</div></div>';
  }
  function draw() {
    const cards = $('cards');
    if (cards.childElementCount) cards.classList.add('drawn'); // the entrance plays on the first draw only
    cards.innerHTML = nodes.map(card).join('') + '<button class="add-card" data-new>' + icon('i-plus', 'icon-20') + 'Add node</button>';
    document.querySelectorAll<SVGElement>('[data-sp]').forEach(el => {
      const n = nodes[+el.getAttribute('data-sp')!];
      spark(el, n.live.spark.length ? n.live.spark : [0, 0], n.enabled && n.live.status === 'ok' ? 's1' : 'warn');
    });
  }
  async function load() { nodes = await get<Node[]>('nodes'); draw(); }
  await load();
  setInterval(() => { if (document.querySelector('.modal:not([hidden])')) return; load().catch(() => { /* retry next time */ }); }, 5000);

  // ---- editor ----
  let self: Node | null = null, pool: string[] = [];
  const inp = (id: string) => $<HTMLInputElement>(id);
  function poolVis() { $('n-pool-row').hidden = !inp('n-l4').checked; }
  function drawPool() {
    $('n-pool').innerHTML = pool.filter(p => !self || self.detected.indexOf(p) < 0).map(p => '<span class="dtag" style="background:color-mix(in srgb,var(--s3) 14%,transparent);color:var(--s3)">' + esc(p) + '<button type="button" data-rmp="' + esc(p) + '" aria-label="Remove">' + icon('i-x', 'icon-14') + '</button></span>').join('');
  }
  function drawDetected() {
    const n = self;
    if (!n || !n.detected.length) { $('n-detected').innerHTML = ''; return; }
    $('n-detected').innerHTML = '<div class="det-h">Addresses found on ' + (n.local ? 'this server' : esc(n.name)) + '. Tick the ones to use as pool IPs.</div><div class="det">'
      + n.detected.map(ip => {
        const isMain = ip === n.addr, use = n.pool_use[ip] || [], on = pool.indexOf(ip) > -1, locked = use.length > 0;
        const note = locked ? icon('i-lock', 'icon-14') + ' used by ' + use.length + ' group' + (use.length > 1 ? 's' : '') : on ? (isMain ? 'main address, pool IP' : 'pool IP, no groups yet') : (isMain ? 'main address' : 'unused');
        return '<div class="det-ip"><label' + (locked ? ' title="Move or delete the groups using it first"' : '') + '><input type="checkbox" data-pip="' + esc(ip) + '"' + (on ? ' checked' : '') + (locked ? ' disabled' : '') + '>' + esc(ip) + '<small>' + note + '</small></label>'
          + (use.length ? '<div class="det-use">' + use.map(u => '<div><b>' + esc(u.group) + '</b><span>' + u.ports.map(p => '<i>' + portText(p) + '</i>').join('') + '</span></div>').join('') + '</div>' : '')
          + '</div>';
      }).join('') + '</div>';
  }
  function commitPool(t: string) { t.split(/[\s,]+/).filter(Boolean).forEach(ip => { if (pool.indexOf(ip) < 0) pool.push(ip); }); drawPool(); }
  inp('n-pool-q').addEventListener('keydown', e => {
    const el = e.target as HTMLInputElement;
    if (e.key === ' ' || e.key === 'Enter' || e.key === ',') { e.preventDefault(); commitPool(el.value); el.value = ''; }
    else if (e.key === 'Backspace' && !el.value && pool.length) { pool.pop(); drawPool(); }
  });
  inp('n-pool-q').addEventListener('blur', e => { const el = e.target as HTMLInputElement; if (el.value.trim()) { commitPool(el.value); el.value = ''; } });
  $('poolbox').addEventListener('click', e => { if (!(e.target as HTMLElement).closest('button')) inp('n-pool-q').focus(); });
  $('n-detected').addEventListener('change', e => {
    const t = e.target as HTMLInputElement, ip = t.getAttribute('data-pip'); if (!ip) return;
    const i = pool.indexOf(ip);
    if (t.checked && i < 0) pool.push(ip);
    if (!t.checked && i > -1) pool.splice(i, 1);
    drawDetected();
  });
  function showCmd(cmd: string, hint?: string) {
    $('n-cmd-t').textContent = cmd; $('n-cmd-row').hidden = !cmd;
    $('n-cmd-h').textContent = hint || 'Run on the node as root. The token is valid for 30 minutes.';
  }
  function fill(n: Node | null) {
    self = n;
    $('n-title').textContent = n ? 'Edit ' + n.name : 'Add node';
    inp('n-on').checked = n ? n.enabled : true;
    inp('n-name').value = n ? n.name : ''; inp('n-addr').value = n ? n.addr : '';
    inp('n-port').value = String(n && n.api_port ? n.api_port : 2097);
    inp('n-l7').checked = n ? n.l7 : true; inp('n-l4').checked = n ? n.l4 : false;
    pool = n ? n.pool.slice() : [];
    inp('n-name').disabled = !!(n && n.local); inp('n-addr').disabled = !!(n && n.local);
    $('n-port-row').hidden = !!(n && (n.local || n.joined));
    inp('n-on').closest('.frow')!.toggleAttribute('hidden', !!(n && n.local));
    $('n-token').hidden = !(n && !n.local);
    $('n-save').textContent = n ? 'Save' : 'Save and show install command';
    showCmd('');
    drawPool(); drawDetected(); poolVis();
  }
  inp('n-l4').addEventListener('change', poolVis);
  $('n-copy').addEventListener('click', () => {
    navigator.clipboard.writeText($('n-cmd-t').textContent || '').then(() => toast('Install command copied'), () => toast('Select the command and copy it', 'err'));
  });
  $('n-save').addEventListener('click', async () => {
    const pending = inp('n-pool-q').value.trim(); if (pending) { commitPool(pending); inp('n-pool-q').value = ''; }
    const body = { name: inp('n-name').value, addr: inp('n-addr').value, enabled: inp('n-on').checked, l7: inp('n-l7').checked, l4: inp('n-l4').checked, pool, api_port: +inp('n-port').value || 2097 };
    try {
      if (self) {
        await put('nodes/' + self.id, body);
        closeModals(); toast(body.name || self.name + ' saved'); await load();
      } else {
        const n = await post<Node>('nodes', body);
        await load();
        self = nodes.find(x => x.id === n.id) || n;
        $('n-title').textContent = 'Install ' + n.name;
        showCmd(n.install || '');
        $('n-save').textContent = 'Done';
        $('n-token').hidden = false;
        $('n-save').onclick = () => { closeModals(); $('n-save').onclick = null; };
      }
    } catch (er) { fail(er); }
  });
  $('n-token').addEventListener('click', async () => {
    if (!self) return;
    try {
      const r = await post<{ install: string }>('nodes/' + self.id + '/token');
      showCmd(r.install, self.joined ? 'Running this on another server replaces ' + self.name + '. The token is valid for 30 minutes.' : undefined);
    } catch (er) { fail(er); }
  });
  document.addEventListener('click', async e => {
    const t = e.target as HTMLElement;
    const ed = t.closest('[data-edit]'); if (ed) { fill(nodes[+ed.getAttribute('data-edit')!]); openModal('m-node'); return; }
    if (t.closest('[data-new]')) { $('n-save').onclick = null; fill(null); openModal('m-node'); return; }
    const rp = t.closest('[data-rmp]'); if (rp) { pool.splice(pool.indexOf(rp.getAttribute('data-rmp')!), 1); drawPool(); return; }
    const up = t.closest<HTMLButtonElement>('[data-update]');
    if (up) {
      const n = nodes[+up.getAttribute('data-update')!];
      up.disabled = true;
      try { await post('nodes/' + n.id + '/update'); toast(n.name + ' is updating to ' + (status ? status.version : 'the panel\'s version')); await load(); } catch (er) { fail(er); up.disabled = false; }
      return;
    }
    const rs = t.closest<HTMLElement>('[data-restart]');
    if (rs) {
      const n = nodes[+rs.getAttribute('data-restart')!];
      rs.classList.add('spin');
      try { await post('nodes/' + n.id + '/restart'); toast(n.local ? 'Forwarding restarted on this server' : n.name + ' is restarting'); } catch (er) { fail(er); }
      setTimeout(() => { rs.classList.remove('spin'); load(); }, 2500);
      return;
    }
    const dl = t.closest('[data-del]');
    if (dl) {
      const n = nodes[+dl.getAttribute('data-del')!];
      if (await confirmBox('Delete ' + n.name + '?', 'The panel stops using it. Uninstall it on the server with <span class="kbd">udns</span>, option 9.')) {
        try { await del('nodes/' + n.id); toast(n.name + ' deleted'); await load(); } catch (er) { fail(er); }
      }
    }
  });
  document.addEventListener('change', async e => {
    const t = e.target as HTMLInputElement, id = t.getAttribute('data-ntoggle'); if (!id) return;
    try { await patch('nodes/' + id, { enabled: t.checked }); await load(); } catch (er) { fail(er); }
  });
});
