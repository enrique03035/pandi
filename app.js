'use strict';
{
const $ = s => document.querySelector(s);
const esc = s => String(s ?? '').replace(/[&<>"']/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
const COLORS = ['#e8472a', '#0f7c8c', '#7a5cc4', '#c4862a', '#2f8f5b', '#c43d78', '#3d6bc4', '#8a6a4a'];
const colorOf = id => { let h = 0; for (const c of String(id)) h = (h * 31 + c.charCodeAt(0)) | 0; return COLORS[Math.abs(h) % COLORS.length]; };
const ini = n => (String(n || '?').trim()[0] || '?').toUpperCase();
const fmt = s => { s = Math.max(0, Math.floor(s)); return Math.floor(s / 60) + ':' + String(s % 60).padStart(2, '0'); };
const ls = { get: k => { try { return localStorage.getItem(k); } catch (e) { return null; } }, set: (k, v) => { try { localStorage.setItem(k, v); } catch (e) {} } };
const NV = window.nv || {};
const wait = ms => new Promise(r => setTimeout(r, ms));

/* ================= Nostr: servidores públicos ================= */
const RELAYS = (NV.relays && NV.relays.length) ? NV.relays : ['wss://relay.damus.io', 'wss://nos.lol', 'wss://relay.primal.net', 'wss://nostr.mom'];
const K_GROUP = 4567, K_EPH = 24567, K_PROF = 30567;

const Pool = {
  socks: {}, subs: {}, seenBy: {}, outbox: [],
  start() { RELAYS.forEach(u => this.open(u, 0)); },
  connected() { return Object.values(this.socks).filter(s => s.readyState === 1).length; },
  open(url, tries) {
    let ws;
    try { ws = new WebSocket(url); } catch (e) { return; }
    this.socks[url] = ws;
    ws.onopen = () => {
      tries = 0;
      for (const [id, s] of Object.entries(this.subs)) ws.send(JSON.stringify(['REQ', id, ...s.filters]));
      for (const ev of this.outbox) ws.send(JSON.stringify(['EVENT', ev]));
      netChanged();
    };
    ws.onmessage = m => {
      let d; try { d = JSON.parse(m.data); } catch (e) { return; }
      if (d[0] === 'EVENT') {
        const s = this.subs[d[1]], ev = d[2];
        if (!s || !ev || typeof ev.id !== 'string') return;
        const seen = this.seenBy[d[1]] || (this.seenBy[d[1]] = new Set());
        if (seen.has(ev.id)) return;
        if (seen.size > 3000) seen.clear();   // evita que crezca sin límite (los avisos de presencia llegan cada pocos segundos)
        let ok = false; try { ok = NT.verifyEvent(ev); } catch (e) {}
        if (!ok) return;
        seen.add(ev.id);
        s.on(ev);
      } else if (d[0] === 'EOSE') {
        const s = this.subs[d[1]]; if (s) { s.eosed.add(url); s.eose && s.eose(s.eosed.size); }
      } else if (d[0] === 'OK') {
        const p = this.pending[d[1]]; if (p) { if (d[2]) p.ok++; else p.fail = d[3]; p.check(); }
      }
    };
    ws.onclose = () => { netChanged(); const t = Math.min(30000, 1000 * 2 ** tries); setTimeout(() => this.open(url, tries + 1), t); };
    ws.onerror = () => {};
  },
  sub(id, filters, on, eose) {
    this.unsub(id);
    this.subs[id] = { filters, on, eose, eosed: new Set() };
    this.seenBy[id] = new Set();
    for (const ws of Object.values(this.socks)) if (ws.readyState === 1) ws.send(JSON.stringify(['REQ', id, ...filters]));
  },
  unsub(id) {
    if (!this.subs[id]) return;
    delete this.subs[id]; delete this.seenBy[id];
    for (const ws of Object.values(this.socks)) if (ws.readyState === 1) ws.send(JSON.stringify(['CLOSE', id]));
  },
  pending: {},
  publish(ev) {
    const eph = ev.kind >= 20000 && ev.kind < 30000;
    if (!eph) { this.outbox.push(ev); setTimeout(() => { this.outbox = this.outbox.filter(e => e !== ev); }, 15000); }
    for (const ws of Object.values(this.socks)) if (ws.readyState === 1) ws.send(JSON.stringify(['EVENT', ev]));
    if (eph) return Promise.resolve(true);
    return new Promise(res => {
      const p = this.pending[ev.id] = { ok: 0, fail: null, check() { if (this.ok) { delete Pool.pending[ev.id]; res(true); } } };
      setTimeout(() => { if (Pool.pending[ev.id]) { delete Pool.pending[ev.id]; res(p.ok > 0); } }, 6000);
    });
  },
  // Una consulta que termina cuando la mayoría de servidores responden (o a los ms indicados)
  query(filters, ms = 5000) {
    return new Promise(res => {
      const id = 'q' + Math.random().toString(36).slice(2, 9), out = [];
      const done = () => { clearTimeout(t); this.unsub(id); res(out); };
      const t = setTimeout(done, ms);
      this.sub(id, filters, ev => out.push(ev), n => { if (n >= Math.max(1, Math.ceil(this.connected() * 0.6))) done(); });
    });
  }
};

/* ================= Cifrado ================= */
const te = new TextEncoder(), td = new TextDecoder();
const b64 = u => { let s = ''; for (let i = 0; i < u.length; i += 0x8000) s += String.fromCharCode.apply(null, u.subarray(i, i + 0x8000)); return btoa(s); };
const unb64 = s => Uint8Array.from(atob(s), c => c.charCodeAt(0));
const hex = u => NT.bytesToHex(u);
const aesKey = raw => crypto.subtle.importKey('raw', raw, 'AES-GCM', false, ['encrypt', 'decrypt']);
async function seal(key, obj) {
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const ct = new Uint8Array(await crypto.subtle.encrypt({ name: 'AES-GCM', iv }, key, te.encode(JSON.stringify(obj))));
  const all = new Uint8Array(12 + ct.length); all.set(iv); all.set(ct, 12); return b64(all);
}
async function unseal(key, s) {
  try { const b = unb64(s); const pt = await crypto.subtle.decrypt({ name: 'AES-GCM', iv: b.slice(0, 12) }, key, b.slice(12)); return JSON.parse(td.decode(pt)); } catch (e) { return null; }
}
const normCode = c => String(c || '').toUpperCase().replace(/[^A-Z0-9]/g, '');
const prettyCode = c => normCode(c).replace(/(.{4})(?=.)/g, '$1-');
const gidOf = code => hex(NT.sha256(te.encode('nido-gid:' + normCode(code)))).slice(0, 40);
const gkeyOf = code => aesKey(NT.hkdf(NT.sha256, te.encode(normCode(code)), te.encode('nido-v1'), te.encode('group-key'), 32));

/* ================= Estado ================= */
const S = {
  sk: null, pk: null, selfKey: null, user: '', profiles: {}, myServers: [], serversLoaded: false,
  G: {}, sid: null, cid: null, view: 'chat', vcid: null, inVoice: null, listening: false,
  vol: +(ls.get('nido.vol') || .7), sent: [], presence: {}, typing: false
};
const me = () => S.profiles[S.pk] || { name: S.user };
const nameOf = pk => S.profiles[pk]?.name || 'Alguien';
const G = () => S.G[S.sid];
function newGroup(code) { return { code: normCode(code), gid: gidOf(code), key: null, name: '', nameAt: 0, creator: null, created: Infinity, mem: {}, chans: {}, msgs: {}, dels: new Set(), cdel: {}, dj: null, djAt: 0, peers: {}, loaded: false }; }

function toast(t) { const e = $('#toast'); e.textContent = t; e.style.display = 'block'; clearTimeout(toast.t); toast.t = setTimeout(() => e.style.display = 'none', 3200); }
function netChanged() {
  const n = Pool.connected(), el = $('#net'), na = $('#netAuth');
  if (el) { el.textContent = n ? `${n}/${RELAYS.length} servidores` : 'Sin conexión'; el.className = 'netdot ' + (n >= 2 ? 'ok' : n ? '' : 'bad'); }
  if (na) na.textContent = n ? `Conectado a ${n} de ${RELAYS.length} servidores.` : 'Conectando con los servidores…';
}

async function sign(kind, tags, content) {
  return NT.finalizeEvent({ kind, created_at: Math.floor(Date.now() / 1000), tags, content }, S.sk);
}
async function postGroup(g, payload) {
  payload.ms = Date.now();
  const ev = await sign(K_GROUP, [['n', g.gid]], await seal(g.key, payload));
  handleGroupEvent(g, ev, payload);
  const ok = await Pool.publish(ev);
  if (!ok) toast('No se ha podido enviar. Comprueba tu conexión.');
  return ok;
}

/* ================= Cuenta ================= */
const USER_RE = /^[a-z0-9_.]{3,20}$/;
let authMode = 'login';
function setAuthMode(m) {
  authMode = m;
  $('#tabLogin').classList.toggle('on', m === 'login'); $('#tabReg').classList.toggle('on', m === 'reg');
  $('#reqs').hidden = m !== 'reg'; $('#pass2Wrap').hidden = m !== 'reg'; $('#regWarn').hidden = m !== 'reg';
  $('#aGo').textContent = m === 'reg' ? 'Crear cuenta' : 'Entrar';
  $('#aPass').autocomplete = m === 'reg' ? 'new-password' : 'current-password';
  $('#aErr').textContent = ''; checkReqs();
}
function checkReqs() {
  const p = $('#aPass').value;
  const r = [p.length >= 8, /[a-zA-ZñÑáéíóúÁÉÍÓÚ]/.test(p), /\d/.test(p)];
  r.forEach((ok, i) => $('#r' + (i + 1)).classList.toggle('ok', ok));
  return r.every(Boolean);
}
$('#tabLogin').onclick = () => setAuthMode('login');
$('#tabReg').onclick = () => setAuthMode('reg');
$('#aPass').oninput = checkReqs;
$('#aUser').oninput = e => { const v = e.target.value.toLowerCase().replace(/\s/g, ''); if (v !== e.target.value) e.target.value = v; };
$('#showPw').onclick = () => { const p = $('#aPass'), q = $('#aPass2'); const show = p.type === 'password'; p.type = q.type = show ? 'text' : 'password'; $('#showPw').textContent = show ? 'Ocultar' : 'Ver'; };

function deriveKey(user, pass) {
  return NT.scrypt(te.encode(pass), te.encode('nido-v1:' + user), { N: 2 ** 15, r: 8, p: 1, dkLen: 32 });
}
async function fetchProfiles(authors, ms) {
  const evs = await Pool.query([{ kinds: [K_PROF], authors, '#d': ['nido-profile'] }], ms);
  return evs;
}
$('#authForm').onsubmit = async e => {
  e.preventDefault();
  const err = $('#aErr'), go = $('#aGo'); err.textContent = '';
  const user = $('#aUser').value.trim().toLowerCase(), pass = $('#aPass').value;
  if (!USER_RE.test(user)) { err.textContent = 'El usuario debe tener de 3 a 20 caracteres: letras minúsculas, números, punto o guion bajo.'; return; }
  if (authMode === 'reg') {
    if (!checkReqs()) { err.textContent = 'La contraseña no cumple los requisitos de arriba.'; return; }
    if (pass !== $('#aPass2').value) { err.textContent = 'Las dos contraseñas no coinciden.'; return; }
  } else if (!pass) { err.textContent = 'Escribe tu contraseña.'; return; }
  if (!Pool.connected()) { err.textContent = 'No hay conexión con los servidores. Comprueba tu internet y vuelve a intentarlo.'; return; }
  go.disabled = true; go.textContent = authMode === 'reg' ? 'Creando tu cuenta…' : 'Entrando…';
  await wait(30);
  try {
    const sk = deriveKey(user, pass), pk = NT.getPublicKey(sk);
    const mine = await fetchProfiles([pk], 5000);
    if (authMode === 'login') {
      if (!mine.length) { err.textContent = 'Usuario o contraseña incorrectos. Si aún no tienes cuenta, pulsa «Crear cuenta».'; return; }
    } else if (!mine.length) {
      const taken = (await Pool.query([{ kinds: [K_PROF], '#u': [user] }], 4000)).filter(ev => ev.pubkey !== pk);
      if (taken.length) { err.textContent = 'Ese usuario ya existe. Elige otro o inicia sesión.'; return; }
    }
    await startSession(sk, user, $('#aRemember').checked, mine, authMode === 'reg' && !mine.length);
  } catch (ex) {
    console.error(ex); err.textContent = 'Algo ha fallado. Vuelve a intentarlo.';
  } finally { go.disabled = false; go.textContent = authMode === 'reg' ? 'Crear cuenta' : 'Entrar'; }
};

async function startSession(sk, user, remember, profEvents, isNew) {
  S.sk = sk; S.pk = NT.getPublicKey(sk); S.user = user;
  S.selfKey = await aesKey(NT.hkdf(NT.sha256, sk, te.encode('nido-v1'), te.encode('self-key'), 32));
  if (remember && NV.saveSecret) NV.saveSecret(JSON.stringify({ sk: hex(sk), user }));
  for (const ev of profEvents || []) takeProfile(ev);
  if (isNew) await saveProfile({ name: user, user });
  $('#auth').hidden = true; $('#app').hidden = false; netChanged();
  Pool.sub('me', [{ kinds: [K_PROF], authors: [S.pk], '#d': ['nido-profile', 'nido-servers'] }], async ev => {
    const d = ev.tags.find(t => t[0] === 'd')?.[1];
    if (d === 'nido-profile') { takeProfile(ev); renderAll(); }
    else if (d === 'nido-servers') {
      if (ev.created_at < (S.serversAt || 0)) return;
      const data = await unseal(S.selfKey, ev.content);
      if (!data || !Array.isArray(data.servers)) return;
      S.serversAt = ev.created_at; S.myServers = data.servers.filter(s => s && normCode(s.code).length >= 6).map(s => normCode(s.code));
      syncGroups();
    }
  }, () => { if (!S.serversLoaded) { S.serversLoaded = true; syncGroups(); } });
  setTimeout(() => { if (!S.serversLoaded) { S.serversLoaded = true; syncGroups(); } }, 6000);
  renderAll();
}
function logout() { if (S.inVoice) leaveVoice(true); NV.clearSecret && NV.clearSecret(); location.reload(); }

/* ================= Perfiles ================= */
const okImg = v => typeof v === 'string' && /^data:image\/(jpeg|png|webp);base64,[A-Za-z0-9+/=]+$/.test(v) && v.length < 200000 ? v : null;
const BANNERS = ['#0f4c5c', '#e8472a', '#c4862a', '#7a5cc4', '#2f8f5b', '#c43d78', '#3d6bc4', '#1d1b18'];
function takeProfile(ev) {
  const cur = S.profiles[ev.pubkey];
  if (cur && cur._at >= ev.created_at) return;
  let d; try { d = JSON.parse(ev.content); } catch (e) { return; }
  if (!d || typeof d !== 'object') return;
  S.profVer = (S.profVer || 0) + 1;
  S.profiles[ev.pubkey] = {
    _at: ev.created_at,
    name: String(d.name || '').slice(0, 32) || 'Alguien',
    user: String(d.user || '').slice(0, 20),
    bio: String(d.bio || '').slice(0, 120),
    avatar: okImg(d.avatar), bannerImg: okImg(d.bannerImg),
    banner: BANNERS.includes(d.banner) ? d.banner : null
  };
}
async function saveProfile(patch) {
  const p = { ...me(), ...patch }; delete p._at;
  const user = S.user;
  const ev = await sign(K_PROF, [['d', 'nido-profile'], ['u', user]], JSON.stringify({ name: p.name, user, bio: p.bio || '', avatar: p.avatar || null, bannerImg: p.bannerImg || null, banner: p.banner || null }));
  takeProfile(ev); renderAll();
  const ok = await Pool.publish(ev);
  if (!ok) throw new Error('publish');
}
async function saveServers() {
  const ev = await sign(K_PROF, [['d', 'nido-servers']], await seal(S.selfKey, { servers: S.myServers.map(code => ({ code })) }));
  S.serversAt = ev.created_at;
  return Pool.publish(ev);
}
let profSubKey = '';
function subProfiles() {
  const pks = new Set([S.pk]);
  for (const g of Object.values(S.G)) for (const pk of members(g)) pks.add(pk);
  const list = [...pks].sort(), key = list.join(',');
  if (key === profSubKey) return; profSubKey = key;
  Pool.sub('prof', [{ kinds: [K_PROF], authors: list, '#d': ['nido-profile'] }], ev => { takeProfile(ev); schedRender(); });
}
function av(pk, cls = '') {
  const p = S.profiles[pk];
  if (p?.avatar) return `<span class="av ${cls}" style="background:${colorOf(pk)}" aria-hidden="true"><img src="${esc(p.avatar)}" alt=""></span>`;
  return `<span class="av ${cls}" style="background:${colorOf(pk)}" aria-hidden="true">${esc(ini(nameOf(pk)))}</span>`;
}

/* ================= Pandillas (grupos) ================= */
async function syncGroups() {
  for (const code of S.myServers) {
    if (S.G[gidOf(code)]) continue;
    const g = newGroup(code); g.key = await gkeyOf(code); S.G[g.gid] = g;
    subGroup(g);
  }
  for (const gid of Object.keys(S.G)) if (!S.myServers.includes(S.G[gid].code)) { Pool.unsub('g' + gid.slice(0, 12)); Pool.unsub('e' + gid.slice(0, 12)); delete S.G[gid]; }
  const ids = S.myServers.map(gidOf);
  if (!S.sid || !ids.includes(S.sid)) { const last = ls.get('nido.sid'); selectServer(ids.includes(last) ? last : ids[0] || null); }
  subProfiles(); renderAll();
}
function subGroup(g) {
  firstSeen(g);
  Pool.sub('g' + g.gid.slice(0, 12), [{ kinds: [K_GROUP], '#n': [g.gid], limit: 3000 }], async ev => {
    const d = await unseal(g.key, ev.content); if (d) handleGroupEvent(g, ev, d);
  }, () => { if (!g.loaded) { g.loaded = true; afterLoad(g); } });
  setTimeout(() => { if (!g.loaded) { g.loaded = true; afterLoad(g); } }, 6000);
  Pool.sub('e' + g.gid.slice(0, 12), [{ kinds: [K_EPH], '#n': [g.gid], since: Math.floor(Date.now() / 1000) - 5 }], async ev => {
    const d = await unseal(g.key, ev.content);
    if (d && d.t === 'pres' && ev.pubkey !== S.pk) { const old = g.peers[ev.pubkey]; if (!old || Date.now() - old.at > 60000 || old.voice !== (typeof d.voice === 'string' ? d.voice : null) || old.vs !== (typeof d.vs === 'string' ? d.vs : null)) presReply(g); g.peers[ev.pubkey] = { cid: d.cid, typing: !!d.typing, voice: typeof d.voice === 'string' ? d.voice : null, vs: typeof d.vs === 'string' ? d.vs : null, mu: !!d.mu, df: !!d.df, ai: d.ai === true, at: Date.now() }; schedRender(); if (S.inVoice) vReconcile(); }
    else if (d && d.t === 'rtc' && d.to === S.pk && ev.pubkey !== S.pk) vOnSignal(g, ev.pubkey, d, ev.created_at);
  });
}
function afterLoad(g) {
  if (g.gid === S.sid) { pickChannel(); renderAll(); }
}
const txt = (v, n) => String(v ?? '').slice(0, n);
function handleGroupEvent(g, ev, d) {
  const pk = ev.pubkey, ms = Number(d.ms) || ev.created_at * 1000;
  switch (d.t) {
    case 'server':
      if (ms >= g.nameAt) { g.name = txt(d.name, 40); g.nameAt = ms; }
      if (ms < g.created) { g.created = ms; g.creator = pk; }
      break;
    case 'join': case 'leave': {
      const cur = g.mem[pk];
      if (!cur || ms >= cur.at) g.mem[pk] = { at: ms, in: d.t === 'join' };
      subProfiles();
      break;
    }
    case 'chan': {
      const id = txt(d.id, 24); if (!/^[a-z0-9]{6,24}$/.test(id)) return;
      if (!g.chans[id]) g.chans[id] = { id, by: pk, name: txt(d.name, 24), kind: d.kind === 'voice' ? 'voice' : d.kind === 'ai' ? 'ai' : 'text', created: ms, room: 'Nido' + hex(NT.sha256(te.encode(g.gid + ':' + id))).slice(0, 20) };
      break;
    }
    case 'chandel': { const id = txt(d.id, 24); (g.cdel[id] = g.cdel[id] || new Set()).add(pk); break; }
    case 'msg': {
      const cid = txt(d.cid, 24); const arr = g.msgs[cid] || (g.msgs[cid] = []);
      if (arr.some(m => m.id === ev.id)) return;
      const ask = typeof d.ask === 'string' ? txt(d.ask, 64) : '';
      arr.push({ id: ev.id, pk, text: txt(d.text, 2000), ms, ai: d.ai === true, ask });
      if (ask && ask === S.pk && pk !== S.pk) aiHelp(g, cid, ev.id, ms);
      if (d.ai === true && AI.wait && AI.wait.cid === cid && ms >= AI.wait.at - 5000) { AI.wait = null; setTimeout(renderTyping); }
      arr.sort((a, b) => a.ms - b.ms); if (arr.length > 400) arr.splice(0, arr.length - 400);
      break;
    }
    case 'del': g.dels.add(pk + ':' + txt(d.mid, 80)); break;
    case 'dj': if (ms >= g.djAt && d.state && typeof d.state === 'object') { g.dj = sanitizeDJ(d.state); g.djAt = ms; if (g.gid === S.sid) applyDJ(); } break;
  }
  if (g.gid === S.sid) schedRender();
}
function sanitizeDJ(s) {
  const tr = t => t && STATIONS[t.key] ? { uid: txt(t.uid, 12), kind: 'station', key: t.key, seed: Number(t.seed) | 0, title: txt(t.title, 80), dur: Math.min(600, Math.max(30, Number(t.dur) || 180)), by: txt(t.by, 64) } : null;
  return { cur: tr(s.cur), startedAt: Number(s.startedAt) || 0, paused: !!s.paused, pausedAt: Number(s.pausedAt) || 0, queue: (Array.isArray(s.queue) ? s.queue : []).map(tr).filter(Boolean).slice(0, 30) };
}
let rT = 0; function schedRender() { if (rT) return; rT = requestAnimationFrame(() => { rT = 0; renderAll(); }); }

const members = g => Object.keys(g?.mem || {}).filter(pk => g.mem[pk].in);
// Un canal está borrado si lo borró quien lo creó o quien creó la pandilla
const alive = (g, c) => !!c && ![...(g.cdel[c.id] || [])].some(pk => pk === c.by || pk === g.creator);
const voiceChans = g => Object.values(g?.chans || {}).filter(c => alive(g, c) && c.kind === 'voice').sort((a, b) => a.created - b.created);

function selectServer(gid) {
  S.sid = gid; S.cid = null; S.vcid = null; S.view = 'chat';
  document.body.classList.remove('menu');
  renderMsgs.done = false; msgSig = '';
  if (gid) { ls.set('nido.sid', gid); pickChannel(); }
  applyDJ(); renderAll(); pushPresence();
}
function pickChannel() {
  const g = G(); if (!g) return;
  const tc = plainChans(g);
  if (!S.cid || !tc.find(c => c.id === S.cid)) { const last = ls.get('nido.cid.' + g.gid); const c = tc.find(c => c.id === last) || tc[0]; S.cid = c ? c.id : null; }
}
function selectChannel(cid) { S.view = 'chat'; S.cid = cid; ls.set('nido.cid.' + S.sid, cid); renderMsgs.done = false; renderAll(); pushPresence(); setTimeout(() => { const c = $('#composer'); if (c && !c.closest('[hidden]')) c.focus(); }, 0); }
const seenKey = (gid, cid) => 'nido.seen.' + gid + '.' + cid;
function firstSeen(g) { let v = +ls.get('nido.first.' + g.gid); if (!v) { v = Date.now(); ls.set('nido.first.' + g.gid, String(v)); } return v; }
function chanUnread(g, c) {
  const arr = g.msgs[c.id]; if (!arr || !arr.length) return false;
  const seen = +(ls.get(seenKey(g.gid, c.id)) || firstSeen(g));
  for (let i = arr.length - 1; i >= 0; i--) { const m = arr[i]; if (m.ms <= seen) return false; if (m.pk !== S.pk && !g.dels.has(m.pk + ':' + m.id)) return true; }
  return false;
}
const nestUnread = g => [...plainChans(g), ...aiChans(g)].some(c => chanUnread(g, c));
function markSeen() {
  const g = G(); if (!g || S.view !== 'chat' || !S.cid || document.hidden) return;
  const arr = g.msgs[S.cid] || [], last = arr.length ? arr[arr.length - 1].ms : 0;
  const k = seenKey(g.gid, S.cid), v = Math.max(last, Date.now());
  if (+ls.get(k) < last || !ls.get(k)) ls.set(k, String(v));
}
document.addEventListener('visibilitychange', () => { if (!document.hidden) { markSeen(); schedRender(); } });
const rid = n => Array.from(crypto.getRandomValues(new Uint8Array(n)), b => 'abcdefghijkmnpqrstuvwxyz23456789'[b % 32]).join('');
const rcode = () => Array.from(crypto.getRandomValues(new Uint8Array(12)), b => 'ABCDEFGHJKMNPQRSTUVWXYZ23456789'[b % 31]).join('');

async function createServer(name, withAI) {
  const code = rcode(); const g = newGroup(code); g.key = await gkeyOf(code); S.G[g.gid] = g; g.loaded = true;
  await postGroup(g, { t: 'server', name });
  await postGroup(g, { t: 'join' });
  await postGroup(g, { t: 'chan', id: rid(10), name: 'general', kind: 'text' });
  if (withAI) await postGroup(g, { t: 'chan', id: rid(10), name: 'pregunta-a-la-ia', kind: 'ai' });
  S.myServers = [...S.myServers, code]; await saveServers();
  subGroup(g); selectServer(g.gid); subProfiles();
  return code;
}
async function joinServer(code) {
  code = normCode(code); const gid = gidOf(code);
  if (S.myServers.includes(code)) { selectServer(gid); return; }
  const key = await gkeyOf(code);
  const evs = await Pool.query([{ kinds: [K_GROUP], '#n': [gid], limit: 50 }], 6000);
  let real = false;
  for (const ev of evs) if (await unseal(key, ev.content)) { real = true; break; }
  if (!real) throw new Error('nf');
  const g = newGroup(code); g.key = key; S.G[gid] = g;
  subGroup(g);
  await postGroup(g, { t: 'join' });
  S.myServers = [...S.myServers, code]; await saveServers();
  selectServer(gid); subProfiles();
}
async function leaveServer() {
  const g = G(); if (!g) return;
  if (S.inVoice && S.inVoice.sid === g.gid) leaveVoice();
  await postGroup(g, { t: 'leave' });
  S.myServers = S.myServers.filter(c => c !== g.code); await saveServers();
  S.sid = null; syncGroups();
}

/* ================= Modales ================= */
function leaveAsk() {
  const g = G(); if (!g) return;
  modal(`<h2>¿Salir de «${esc(g.name || 'esta pandilla')}»?</h2><p>Dejarás de ver sus mensajes. Para volver a entrar necesitarás el código otra vez.</p>
 <div class="row"><button class="ghost" id="mNo">Cancelar</button><button class="btn" id="mOk">Salir de la pandilla</button></div>`);
  $('#mNo').onclick = closeModal; $('#mOk').onclick = async () => { $('#mOk').disabled = true; await leaveServer(); closeModal(); };
}
function chanOptions() {
  const g = G(), sec = section(), c = g?.chans[sec === 'voz' ? S.vcid : S.cid]; if (!c) return;
  const canDel = c.by === S.pk || g.creator === S.pk;
  const last = c.kind === 'text' && plainChans(g).length <= 1;
  const label = c.kind === 'voice' ? 'la sala de voz' : c.kind === 'ai' ? 'el chat con IA' : 'el canal';
  modal(`<h2>${c.kind === 'text' ? '#' : ''}${esc(c.name)}</h2><p class="note">Creado por ${esc(nameOf(c.by))}.</p>
 ${!canDel ? `<p>Solo quien creó ${label} o quien creó la pandilla puede borrarlo.</p>` : last ? '<p>Es el único canal de texto de la pandilla, así que no se puede borrar.</p>' : `<p>Si borras ${label}, desaparece para toda la pandilla.</p>`}
 <div class="row"><button class="ghost" id="mNo">Cerrar</button>${canDel && !last ? `<button class="btn" id="mDel">Borrar ${label}</button>` : ''}</div>`);
  $('#mNo').onclick = closeModal;
  const b = $('#mDel'); if (b) b.onclick = async () => { b.disabled = true; await postGroup(g, { t: 'chandel', id: c.id }); closeModal(); renderAll(); toast('Borrado'); };
}
function modal(html, closable = true) { modal.closable = closable; $('#ovCard').innerHTML = html; const o = $('#ov'); o.classList.add('show'); o.onclick = e => { if (closable && e.target === o) closeModal(); }; }
function closeModal() { $('#ov').classList.remove('show'); }
addEventListener('keydown', e => { if (e.key === 'Escape' && $('#ov').classList.contains('show') && $('#mNo')) closeModal(); });
function newServerModal(tab = 'new') {
  modal(`<div class="tabs"><button id="tNew" class="${tab === 'new' ? 'on' : ''}">Crear pandilla</button><button id="tJoin" class="${tab === 'join' ? 'on' : ''}">Unirme</button></div>
 ${tab === 'new' ? `<h2>Crea una pandilla</h2><p>Un espacio para tu grupo, con canales de texto y de voz. Con 3 miembros se activa DJ Pandi.</p><input id="srvName" maxlength="40" placeholder="Nombre de la pandilla, por ejemplo Los del insti">
 <label class="chk aiopt"><input type="checkbox" id="srvAI" checked><span><b>Añadir un chat con IA</b><br><small>Un canal donde cualquiera de la pandilla le pregunta cosas a una IA. Gratis y sin iniciar sesión en ninguna web.</small></span></label>`
    : `<h2>Únete a una pandilla</h2><p>Pide el código a alguien que ya esté dentro.</p><input id="joinCode" maxlength="16" placeholder="XXXX-XXXX-XXXX" style="text-transform:uppercase;letter-spacing:2px">`}
 <div class="err" id="mErr"></div><div class="row"><button class="ghost" id="mNo">Cancelar</button><button class="btn" id="mOk">${tab === 'new' ? 'Crear' : 'Unirme'}</button></div>`);
  $('#tNew').onclick = () => newServerModal('new'); $('#tJoin').onclick = () => newServerModal('join'); $('#mNo').onclick = closeModal;
  const inp = $('#srvName') || $('#joinCode'); inp.focus();
  const go = async () => {
    const v = inp.value.trim(); $('#mErr').textContent = '';
    if (tab === 'new' && v.length < 2) return $('#mErr').textContent = 'Ponle un nombre de al menos 2 letras.';
    if (tab === 'join' && normCode(v).length < 6) return $('#mErr').textContent = 'Ese código está incompleto.';
    $('#mOk').disabled = true; $('#mOk').textContent = tab === 'new' ? 'Creando…' : 'Buscando…';
    try {
      if (tab === 'new') { const code = await createServer(v, !!$('#srvAI')?.checked); showCode(code, true); }
      else { await joinServer(v); closeModal(); toast('Ya estás dentro'); }
    } catch (e) {
      $('#mOk').disabled = false; $('#mOk').textContent = tab === 'new' ? 'Crear' : 'Unirme';
      $('#mErr').textContent = e.message === 'nf' ? 'No hay ninguna pandilla con ese código (o los servidores no responden).' : 'No se ha podido. Comprueba tu conexión.';
    }
  };
  $('#mOk').onclick = go; inp.onkeydown = e => { if (e.key === 'Enter') go(); };
}
function showCode(code, fresh) {
  modal(`<h2>${fresh ? 'Pandilla creada' : 'Invita a tus amigos'}</h2><p>Pasa este código a tus amigos. Con él entran en la pandilla desde su app de Pandi.</p>
 <div class="codeBig">${esc(prettyCode(code))}</div><p class="note">Quien tenga el código puede entrar y leer la pandilla, así que pásalo solo a tu gente.</p>
 <div class="row"><button class="ghost" id="mNo">Cerrar</button><button class="btn" id="mCopy">Copiar código</button></div>`);
  $('#mNo').onclick = closeModal;
  $('#mCopy').onclick = async () => { try { await navigator.clipboard.writeText(prettyCode(code)); toast('Código copiado'); } catch (e) { toast(prettyCode(code)); } };
}
function newChanModal(preset = 'text') {
  let kind = 'text';
  modal(`<h2>Nuevo canal</h2><div class="tabs"><button id="kT" class="on">Texto</button><button id="kV">Voz</button><button id="kA">IA</button></div><p id="kDesc">Para escribir: memes, deberes, planes…</p><input id="chanName" maxlength="24" placeholder="nombre-del-canal">
 <div class="err" id="mErr"></div><div class="row"><button class="ghost" id="mNo">Cancelar</button><button class="btn" id="mOk">Crear canal</button></div>`);
  const inp = $('#chanName'); inp.focus(); $('#mNo').onclick = closeModal;
  const setK = k => { kind = k; $('#kT').classList.toggle('on', k === 'text'); $('#kV').classList.toggle('on', k === 'voice'); $('#kA').classList.toggle('on', k === 'ai'); $('#kDesc').textContent = k === 'voice' ? 'Para hablar mientras jugáis, dentro de Pandi.' : k === 'ai' ? 'Un chat donde le preguntáis cosas a una IA gratuita, sin iniciar sesión en ninguna web.' : 'Para escribir: memes, deberes, planes…'; if (k === 'ai' && !inp.value) inp.value = 'pregunta-a-la-ia'; inp.focus(); };
  $('#kT').onclick = () => setK('text'); $('#kV').onclick = () => setK('voice'); $('#kA').onclick = () => setK('ai'); setK(preset);
  const go = async () => {
    const v = inp.value.trim().toLowerCase().replace(/\s+/g, '-').replace(/[^a-z0-9ñáéíóúü_-]/g, ''); if (v.length < 2) return $('#mErr').textContent = 'Al menos 2 letras.';
    const id = rid(10); await postGroup(G(), { t: 'chan', id, name: v, kind }); closeModal(); kind === 'voice' ? openVoice(id) : selectChannel(id);
  };
  $('#mOk').onclick = go; inp.onkeydown = e => { if (e.key === 'Enter') go(); };
}
// Recorta y comprime la imagen hasta que quepa en el perfil (los servidores rechazan eventos grandes)
function shrink(file, w, h, maxLen) {
  return new Promise((res, rej) => {
    const img = new Image(); const url = URL.createObjectURL(file);
    img.onload = () => {
      URL.revokeObjectURL(url);
      const c = document.createElement('canvas'), x = c.getContext('2d');
      let out = '';
      for (const sc of [1, .8, .65, .5, .4]) {
        const cw = Math.round(w * sc), ch = Math.round(h * sc), r = Math.max(cw / img.width, ch / img.height);
        c.width = cw; c.height = ch; x.fillStyle = '#131722'; x.fillRect(0, 0, cw, ch);
        const sw = cw / r, sh = ch / r; x.drawImage(img, (img.width - sw) / 2, (img.height - sh) / 2, sw, sh, 0, 0, cw, ch);
        for (const q of [.82, .72, .62, .52, .42]) { out = c.toDataURL('image/jpeg', q); if (out.length <= maxLen) return res(out); }
      }
      res(out);
    };
    img.onerror = () => { URL.revokeObjectURL(url); rej(new Error('img')); }; img.src = url;
  });
}
const bannerCss = p => p?.bannerImg ? `background:${BANNERS[0]} url('${esc(p.bannerImg)}') center/cover` : `background:${BANNERS.includes(p?.banner) ? p.banner : BANNERS[0]}`;
const avBig = (pk, p) => p?.avatar ? `<img class="avb" style="background:${colorOf(pk)}" src="${esc(p.avatar)}" alt="">` : `<span class="avb" style="background:${colorOf(pk)}">${esc(ini(p?.name))}</span>`;
function profileCard(pk, p, edit) {
  return `<div class="pc"><div class="pban" style="${bannerCss(p)}">${edit ? '<button class="pedit" id="pBanBtn">📷 Cambiar banner</button>' : ''}</div>
 <div class="phead">${avBig(pk, p)}${edit ? '<button class="pedit pav" id="pAvBtn">Cambiar foto</button>' : ''}</div>
 ${edit ? '' : `<h2 style="margin-top:8px">${esc(p?.name || 'Alguien')}</h2>${p?.user ? `<p class="pbio">@${esc(p.user)}</p>` : ''}${p?.bio ? `<p class="pbio">${esc(p.bio)}</p>` : ''}`}</div>`;
}
function viewProfile(pk) { const p = S.profiles[pk]; if (!p) return; modal(profileCard(pk, p, false) + `<button class="ghost" id="mNo">Cerrar</button>`); $('#mNo').onclick = closeModal; }
function profileModal() {
  const p = { ...me() };
  const draw = () => {
    modal(profileCard(S.pk, p, true) + `
 <label class="fl">Nombre visible<input id="nameIn" maxlength="32" value="${esc(p.name)}"></label>
 <label class="fl">Sobre mí<input id="bioIn" maxlength="120" placeholder="Juego a… / Me encanta…" value="${esc(p.bio || '')}"></label>
 <div class="fl">Banner<div class="row banrow"><button class="ghost" id="pBanPick">📷 Foto del ordenador</button>${p.bannerImg ? '<button class="ghost" id="rmBan">Quitar foto</button>' : ''}</div><span class="note">O elige un color:</span><div class="sws">${BANNERS.map(c => `<button class="swb ${!p.bannerImg && p.banner === c ? 'on' : ''}" data-bc="${c}" style="background:${c}" aria-label="Color ${c}"></button>`).join('')}</div></div>
 ${p.avatar ? `<div class="row">${p.avatar ? '<button class="ghost" id="rmAv">Quitar foto</button>' : ''}</div>` : ''}
 <input type="file" id="pFile" accept="image/png,image/jpeg,image/webp,image/gif" hidden>
 <p class="note">Tu usuario: @${esc(S.user)}</p>
 <div class="err" id="mErr"></div>
 <div class="row"><button class="ghost" id="mNo">Cancelar</button><button class="btn" id="mOk">Guardar perfil</button></div>
 <div class="row"><button class="ghost" id="logout">Cerrar sesión</button></div>`);
    const keep = () => { p.name = $('#nameIn').value; p.bio = $('#bioIn').value; };
    let target = '';
    const pick = t => { target = t; $('#pFile').click(); };
    $('#pAvBtn').onclick = () => pick('avatar'); $('#pBanBtn').onclick = $('#pBanPick').onclick = () => pick('bannerImg');
    const ban = document.querySelector('.pban');
    ban.ondragover = e => { e.preventDefault(); ban.classList.add('drop'); };
    ban.ondragleave = () => ban.classList.remove('drop');
    ban.ondrop = e => { e.preventDefault(); ban.classList.remove('drop'); const f = e.dataTransfer.files[0]; if (f) { target = 'bannerImg'; $('#pFile').onchange({ target: { files: [f], value: '' } }); } };
    $('#pFile').onchange = async e => {
      const f = e.target.files[0]; e.target.value = ''; if (!f) return; keep();
      if (!/^image\//.test(f.type)) return $('#mErr').textContent = 'Ese archivo no es una imagen.';
      if (f.size > 20 * 1024 * 1024) return $('#mErr').textContent = 'La imagen pesa demasiado (máx. 20 MB).';
      try { $('#mErr').textContent = 'Preparando la imagen…'; p[target] = target === 'avatar' ? await shrink(f, 160, 160, 14000) : await shrink(f, 960, 320, 38000); if (target === 'bannerImg') p.banner = null; draw(); }
      catch (err) { $('#mErr').textContent = 'No se ha podido leer esa imagen.'; }
    };
    document.querySelectorAll('[data-bc]').forEach(b => b.onclick = () => { keep(); p.banner = b.dataset.bc; p.bannerImg = null; draw(); });
    const ra = $('#rmAv'); if (ra) ra.onclick = () => { keep(); p.avatar = null; draw(); };
    const rb = $('#rmBan'); if (rb) rb.onclick = () => { keep(); p.bannerImg = null; draw(); };
    $('#mNo').onclick = closeModal;
    $('#mOk').onclick = async () => {
      keep(); const n = p.name.trim(); if (n.length < 2) return $('#mErr').textContent = 'El nombre necesita al menos 2 letras.';
      $('#mOk').disabled = true;
      try { await saveProfile({ name: n, bio: p.bio.trim().slice(0, 120), avatar: p.avatar || null, bannerImg: p.bannerImg || null, banner: p.banner || null }); closeModal(); toast('Perfil guardado'); }
      catch (e) { $('#mOk').disabled = false; $('#mErr').textContent = 'No se ha podido guardar. Si pusiste una imagen grande, prueba con otra.'; }
    };
    $('#logout').onclick = logout;
  };
  draw();
}

/* ================= Pintar ================= */
function renderAll() {
  if ($('#app').hidden) return;
  const g = G();
  if (g) {
    if (S.view === 'chat' && S.cid && g.chans[S.cid] && !alive(g, g.chans[S.cid])) { const wasAI = g.chans[S.cid].kind === 'ai'; S.cid = null; if (wasAI) S.view = 'ia0'; else pickChannel(); }
    if (S.view === 'ia0' && aiChans(g).length) { S.view = 'chat'; S.cid = aiChans(g)[0].id; renderMsgs.done = false; }
    if (S.view === 'voice' && S.vcid && !alive(g, g.chans[S.vcid])) { S.vcid = null; vSig = ''; }
  }
  const vg = vGroup(); if (vg && S.inVoice && vg.chans[S.inVoice.cid] && !alive(vg, vg.chans[S.inVoice.cid])) { leaveVoice(true); toast('La sala de voz se ha borrado.'); }
  renderHeader(); renderNestMenu(); renderRooms(); renderVDock(); renderPeople(); renderMini();
  const chat = S.view === 'chat';
  const cc = G()?.chans[S.cid]; $('#composer').placeholder = cc?.kind === 'ai' ? 'Pregúntale algo a Pandi IA…' : cc ? `Escribe en #${cc.name}…` : 'Escribe un mensaje…';
  $('#msgs').hidden = !chat; $('#send').hidden = !chat || !S.cid; $('#typing').hidden = !chat; $('#dj').hidden = chat;
  if (chat) renderMsgs(); else if (S.view === 'voice') renderVoice(); else if (S.view === 'ia0') renderAI0(); else { renderDJ(); eqStart(); }
  renderTyping();
}
const djUnlocked = () => members(G()).length >= 3;
const SPK = '<svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round"><path d="M4 9v6h4l5 4V5L8 9z" fill="currentColor"/><path d="M16.5 8.5a5 5 0 0 1 0 7M19 6a8.5 8.5 0 0 1 0 12"/></svg>';
function livePeers(g) { const now = Date.now(); return Object.entries(g?.peers || {}).filter(([, p]) => now - p.at < 60000); }
const ICONS = {
  chat: '<svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linejoin="round"><path d="M4 5h16v11H9l-5 4z"/></svg>',
  voz: SPK.replace(/16/g, '20'),
  musica: '<svg width="20" height="20" viewBox="0 0 24 24" fill="currentColor"><path d="M9 18V5l11-2v13" stroke="currentColor" stroke-width="2" fill="none"/><circle cx="6" cy="18" r="3"/><circle cx="17" cy="16" r="3"/></svg>',
  chev: '<svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.6" stroke-linecap="round"><path d="M6 9l6 6 6-6"/></svg>'
};
const plainChans = g => Object.values(g?.chans || {}).filter(c => alive(g, c) && c.kind === 'text').sort((a, b) => a.created - b.created);
const aiChans = g => Object.values(g?.chans || {}).filter(c => alive(g, c) && c.kind === 'ai').sort((a, b) => a.created - b.created);
function section() { if (S.view === 'voice') return 'voz'; if (S.view === 'dj') return 'musica'; if (S.view === 'ia0') return 'ia'; return G()?.chans[S.cid]?.kind === 'ai' ? 'ia' : 'chat'; }
function goSection(sec) {
  const g = G(); if (!g) return;
  closeNest();
  if (sec === 'chat') { const tc = plainChans(g), last = ls.get('nido.cid.' + g.gid); const c = tc.find(c => c.id === last) || tc[0]; if (c) return selectChannel(c.id); S.view = 'chat'; S.cid = null; }
  else if (sec === 'ia') { const c = aiChans(g)[0]; if (c) { S.view = 'chat'; S.cid = c.id; renderMsgs.done = false; } else S.view = 'ia0'; }
  else if (sec === 'voz') { const vc = voiceChans(g); const cur = S.inVoice?.sid === g.gid ? S.inVoice.cid : null; S.vcid = cur || (vc.find(c => c.id === S.vcid) || vc[0])?.id || null; S.view = 'voice'; vSig = ''; }
  else S.view = 'dj';
  renderAll(); pushPresence();
}
function renderHeader() {
  const g = G(), others = S.myServers.map(gidOf).some(id => id !== S.sid && S.G[id] && nestUnread(S.G[id]));
  const n = g ? (g.name || (g.loaded ? 'Pandilla' : 'Cargando…')) : 'Elige una pandilla';
  $('#nestBtn').innerHTML = `<b style="background:${g ? colorOf(g.gid) : 'rgba(255,255,255,.2)'}">${esc(ini(n))}</b><span>${esc(n)}</span>${others ? '<em class="dot"></em>' : ''}${ICONS.chev}`;
  const sec = section(), vin = g ? voiceIn() : {}, inV = Object.values(vin).reduce((a, x) => a + x.length, 0);
  const playing = g?.dj?.cur && !g.dj.paused;
  const dot = l => l.some(c => chanUnread(g, c) && !(S.view === 'chat' && c.id === S.cid)) ? '<em class="dot"></em>' : '';
  const tabs = [['chat', 'Chat', ICONS.chat, g ? dot(plainChans(g)) : ''], ['voz', 'Voz', ICONS.voz, inV ? `<small>${inV}</small>` : ''], ['ia', 'IA', SPARK.replace(/16/g, '20'), g ? dot(aiChans(g)) : ''], ['musica', 'Música', ICONS.musica, !g ? '' : djUnlocked() ? (playing ? '<small class="live">♪</small>' : '') : `<small>${members(g).length}/3</small>`]];
  $('#secs').innerHTML = g ? tabs.map(([k, l, ic, b]) => `<button class="sec ${sec === k ? 'on' : ''}" data-sec="${k}" aria-current="${sec === k}">${ic}<span>${l}</span>${b}</button>`).join('') : '';
  const live = new Set(g ? livePeers(g).map(([pk]) => pk) : []), on = g ? members(g).filter(pk => pk === S.pk || live.has(pk)).sort((a, b) => (b === S.pk) - (a === S.pk)) : [];
  $('#peopleBtn').hidden = !g; $('#inviteBtn').hidden = !g;
  if (g) $('#peopleBtn').innerHTML = on.slice(0, 4).map(pk => av(pk, 's')).join('') + `<span>${on.length}/${members(g).length}</span>`;
  $('#editMe').innerHTML = S.pk ? av(S.pk, 's') : '';
}
function renderNestMenu() {
  const m = $('#nestMenu'); if (m.hidden) return;
  m.innerHTML = `<div class="plab">Tus pandillas</div>` + (S.myServers.map(gidOf).filter(id => S.G[id]).map(id => { const g = S.G[id], n = g.name || (g.loaded ? 'Pandilla' : 'Cargando…');
    return `<button class="pitem ${id === S.sid ? 'on' : ''}" data-s="${esc(id)}"><b style="background:${colorOf(id)}">${esc(ini(n))}</b><span>${esc(n)}</span>${id !== S.sid && nestUnread(g) ? '<em class="dot"></em>' : ''}${id === S.sid ? '<i>✓</i>' : ''}</button>`; }).join('') || '<p class="note" style="padding:4px 12px">Todavía no estás en ninguna pandilla.</p>') +
    `${G() ? `<div class="psep"></div><button class="pitem act" id="menuInvite"><b>＋</b><span>Invitar a alguien a «${esc(G().name || 'esta pandilla')}»</span></button>` : ''}<div class="psep"></div><button class="pitem act" id="hInstall"><b>↓</b><span>Instalar Pandi (Windows, iPhone, Android)</span></button><div class="psep"></div><button class="pitem act" id="hNew"><b>+</b><span>Crear una pandilla nueva</span></button><button class="pitem act" id="hJoin"><b>#</b><span>Unirme con un código</span></button>${G() ? `<div class="psep"></div><button class="pitem act danger" id="leaveAsk"><b>↩</b><span>Salir de «${esc(G().name || 'esta pandilla')}»</span></button>` : ''}`;
}
function openNest() { const m = $('#nestMenu'), r = $('#nestBtn').getBoundingClientRect(); m.style.left = Math.max(8, Math.min(r.left, innerWidth - 308)) + 'px'; m.hidden = false; $('#nestBtn').setAttribute('aria-expanded', 'true'); renderNestMenu(); }
function closeNest() { $('#nestMenu').hidden = true; $('#nestBtn').setAttribute('aria-expanded', 'false'); }
document.addEventListener('mousedown', e => { if (!$('#nestMenu').hidden && !e.target.closest('#nestMenu,#nestBtn')) closeNest(); });
document.addEventListener('keydown', e => { if (e.key === 'Escape') { closeNest(); document.body.classList.remove('people'); if ($('#ov').classList.contains('show') && modal.closable) closeModal(); } });
function renderRooms() {
  const r = $('#rooms'), g = G(), sec = section();
  if (!g || sec === 'musica') { r.hidden = true; return; }
  r.hidden = false;
  let chips = '', add = '';
  if (sec === 'chat') { chips = plainChans(g).map(c => `<button class="chip ${c.id === S.cid ? 'on' : ''}" data-c="${esc(c.id)}"><i>#</i>${esc(c.name)}${c.id !== S.cid && chanUnread(g, c) ? '<em class="dot"></em>' : ''}</button>`).join(''); add = 'Canal'; }
  else if (sec === 'ia') { chips = aiChans(g).map(c => `<button class="chip ai ${c.id === S.cid ? 'on' : ''}" data-c="${esc(c.id)}">${SPARK}${esc(c.name)}${c.id !== S.cid && chanUnread(g, c) ? '<em class="dot"></em>' : ''}</button>`).join(''); add = 'Chat con IA'; }
  else { const vin = voiceIn(); chips = voiceChans(g).map(c => { const ppl = vin[c.id] || []; return `<button class="chip ${c.id === S.vcid ? 'on' : ''}" data-v="${esc(c.id)}">${SPK}${esc(c.name)}${ppl.length ? `<span class="cav">${ppl.slice(0, 3).map(pk => av(pk, 'xs')).join('')}</span>` : ''}</button>`; }).join(''); add = 'Sala de voz'; }
  const curId = sec === 'voz' ? S.vcid : S.cid, cur = curId && g.chans[curId];
  r.innerHTML = `<div class="chips">${chips}<button class="chip add" id="addChan" data-k="${sec === 'voz' ? 'voice' : sec === 'ia' ? 'ai' : 'text'}">+ ${add}</button>${cur && alive(g, cur) ? `<button class="chip chopt" id="chanOpts" title="Opciones de este canal" aria-label="Opciones de este canal">⋯</button>` : ''}</div>`;
}
function renderPeople() {
  const g = G(); if (!g) { $('#people').innerHTML = ''; return; }
  const on = new Set(livePeers(g).map(([pk]) => pk)); on.add(S.pk);
  const list = members(g).sort((a, b) => (on.has(b) - on.has(a)) || nameOf(a).localeCompare(nameOf(b)));
  $('#people').innerHTML = list.map(pk => `<button class="mb ${on.has(pk) ? '' : 'off'}" data-p="${esc(pk)}">${av(pk, 's ' + (on.has(pk) ? 'on' : ''))}<span>${esc(nameOf(pk))}${pk === S.pk ? ' (tú)' : ''}</span>${pk === g.creator ? '<em>creador</em>' : ''}</button>`).join('') +
    (list.length < 3 ? `<p class="note" style="padding:0 8px">Faltan ${3 - list.length} para activar DJ Pandi.</p>` : '');
}
function linkify(t) {
  return esc(t).replace(/(https:\/\/[^\s<]+?)(?=[.,;:!?)\]]*(?:\s|$|<))/g, '<a href="$1" target="_blank" rel="noopener">$1</a>').replace(/(^|\s)@([\wÀ-ÿ.]+)/g, (m, s, n) => `${s}<span class="at">@${n}</span>`);
}
let msgSig = '';
function dayLabel(ms) {
  const d = new Date(ms), t = new Date(); const day = x => new Date(x.getFullYear(), x.getMonth(), x.getDate()).getTime();
  const diff = Math.round((day(t) - day(d)) / 86400000);
  if (diff === 0) return 'Hoy'; if (diff === 1) return 'Ayer';
  return d.toLocaleDateString('es', { weekday: 'long', day: 'numeric', month: 'long', ...(d.getFullYear() !== t.getFullYear() ? { year: 'numeric' } : {}) });
}
function renderMsgs() {
  const box = $('#msgs'), g = G();
  if (!g) { msgSig = ''; box.innerHTML = `<div class="hello"><h2>Tu primera pandilla te espera</h2><p>Crea una pandilla para tu grupo o entra en el de tus amigos con su código.</p><div class="row" style="display:flex;gap:8px;justify-content:center;margin-top:18px"><button class="btn" id="hNew">Crear pandilla</button><button class="ghost" id="hJoin">Tengo un código</button></div></div>`; return; }
  if (!S.cid) { msgSig = ''; box.innerHTML = `<p class="hello">${g.loaded ? 'Esta pandilla no tiene canales de texto. Crea uno con «+ Canal».' : 'Descargando la pandilla…'}</p>`; return; }
  const near = box.scrollHeight - box.scrollTop - box.clientHeight < 120;
  const all = g.msgs[S.cid] || [];
  const sig = [S.sid, S.cid, all.length, all.length && all[all.length - 1].id, g.dels.size, S.profVer, g.loaded, g.chans[S.cid]?.name].join('|');
  markSeen();
  if (sig === msgSig && renderMsgs.done) return;
  msgSig = sig;
  const myName = (me().name || '').toLowerCase(), myUser = S.user;
  const list = (g.msgs[S.cid] || []).filter(m => !g.dels.has(m.pk + ':' + m.id));
  const c = g.chans[S.cid]; let prev = null;
  box.innerHTML = (c?.kind === 'ai' ? `<div class="hello aihello"><span class="av aiav">${SPARK.replace(/16/g, '30')}</span><h2>Pregúntale a Pandi IA</h2><p>Escribe tu pregunta y la IA responde aquí, a la vista de toda la pandilla. Recuerda lo último que se ha hablado en este canal.</p><p class="note">${NV.web ? 'Desde el móvil, responde el ordenador de un amigo de la pandilla que tenga Pandi abierto en Windows con la IA activada. Es una IA pequeña, así que a veces se equivoca.' : 'Funciona dentro del ordenador de quien pregunta: gratis, sin cuentas, sin límites y sin mandar nada a otras webs. La primera vez se descarga (alrededor de 1 GB). Si un amigo pregunta desde el móvil, también le puede responder tu ordenador. Es una IA pequeña, así que a veces se equivoca.'}</p></div>`
    : list.length ? '' : `<div class="hello"><h2>Este es el principio de #${esc(c?.name || '')}</h2><p>${g.loaded ? 'Saluda, que nadie muerde.' : 'Descargando mensajes…'}</p></div>`) + list.map(m => {
    const newDay = !prev || new Date(prev.ms).toDateString() !== new Date(m.ms).toDateString();
    const before = prev; const first = newDay || prev.pk !== m.pk || prev.ai !== m.ai || m.ms - prev.ms > 300000; prev = m;
    const sep = newDay ? `<div class="day"><span>${dayLabel(m.ms)}</span></div>` : '';
    if (m.ai) { const tm = new Date(m.ms).toLocaleTimeString('es', { hour: '2-digit', minute: '2-digit' });
      return sep + `<div class="m first aim"><span class="av aiav" aria-hidden="true">${SPARK.replace(/16/g, '22')}</span><div><span class="who">Pandi IA</span><time>${tm} · ${before && !before.ai && before.ask === m.pk ? `responde a ${esc(nameOf(before.pk))} desde el ordenador de ${esc(nameOf(m.pk))}` : `le pregunta ${esc(nameOf(m.pk))}`}</time><div class="tx">${mdLite(m.text)}</div></div>${m.pk === S.pk ? `<button class="del" data-d="${esc(m.id)}">Borrar</button>` : ''}</div>`; }
    const low = m.text.toLowerCase(); const ment = (myName && low.includes('@' + myName)) || low.includes('@' + myUser);
    const yt = /https:\/\/(www\.)?(youtube\.com\/watch\?v=|youtu\.be\/)[\w-]{6,}/.test(m.text);
    const tm = new Date(m.ms).toLocaleTimeString('es', { hour: '2-digit', minute: '2-digit' });
    return sep + `<div class="m ${first ? 'first' : ''} ${ment ? 'ment' : ''}">${first ? `<button class="avbtn" data-p="${esc(m.pk)}" aria-label="Ver perfil">${av(m.pk)}</button>` : '<span></span>'}<div>${first ? `<span class="who" style="color:${colorOf(m.pk)}">${esc(nameOf(m.pk))}</span><time>${tm}</time>` : ''}<div class="tx">${linkify(m.text)}</div>${yt ? '<div class="yt"><svg width="22" height="22" viewBox="0 0 24 24" fill="var(--acc)"><path d="M8 5v14l11-7z"/></svg>Vídeo de YouTube: ábrelo con el enlace de arriba</div>' : ''}</div>${m.pk === S.pk ? `<button class="del" data-d="${esc(m.id)}">Borrar</button>` : ''}</div>`;
  }).join('');
  if (near || !renderMsgs.done) box.scrollTop = box.scrollHeight; renderMsgs.done = true;
}
function renderTyping() {
  const g = G(); if (!g) { $('#typing').textContent = ''; return; }
  const w = livePeers(g).filter(([, p]) => p.cid === S.cid && p.typing && Date.now() - p.at < 7000).map(([pk]) => nameOf(pk));
  const others = w.length ? w.join(', ') + (w.length > 1 ? ' están escribiendo…' : ' está escribiendo…') : '';
  const aiOn = (AI.busy && AI.busy === S.cid) || (AI.wait && AI.wait.cid === S.cid);
  $('#typing').textContent = aiOn ? aiStatusText() + (others ? ' · ' + others : '') : others;
}
setInterval(() => { if (!$('#app').hidden) { renderTyping(); renderPeople(); } }, 3000);
let presAt = 0;
// Cuando aparece alguien nuevo (o entra/sale de una llamada) le contestamos enseguida con nuestra presencia,
// así no tiene que esperar a la siguiente ronda (25 s) para saber quién está en la llamada
const presRT = {};
function presReply(g) {
  if (presRT[g.gid]) return;
  presRT[g.gid] = setTimeout(() => { presRT[g.gid] = 0; if (S.G[g.gid]) pushPresence(S.typing, g); }, 400 + Math.random() * 600);
}
async function pushPresence(typing = false, only) {
  if (!S.sk) return;
  presAt = Date.now();
  const list = only ? [only] : [G(), vGroup()].filter((g, i, a) => g && a.indexOf(g) === i);
  for (const g of list) {
    const here = g.gid === S.sid, inv = S.inVoice && S.inVoice.sid === g.gid;
    const ev = await sign(K_EPH, [['n', g.gid]], await seal(g.key, { t: 'pres', cid: here ? S.cid : null, typing: here && typing, voice: inv ? S.inVoice.cid : null, vs: inv ? V.vs : null, mu: inv && V.muted, df: inv && V.deaf, ai: AI.host }));
    Pool.publish(ev);
  }
}
setInterval(() => { if (Date.now() - presAt > 25000) pushPresence(S.typing); }, 5000);

/* ================= Enviar ================= */
$('#send').onsubmit = async e => {
  e.preventDefault(); const inp = $('#composer'), t = inp.value.trim(); if (!t || !S.cid) return;
  const g0 = G(), ch = g0?.chans[S.cid], isAI = ch?.kind === 'ai';
  let helper = '';
  if (isAI) {
    if (AI.busy) return toast('Espera a que Pandi IA termine de responder.');
    if (NV.askAI) { if (!(await aiReady())) return; }
    else { helper = aiHelper(g0); if (!helper) return aiNoHelper(); }
  }
  const now = Date.now(); S.sent = S.sent.filter(x => now - x < 10000); if (S.sent.length >= 6) return toast('Vas muy rápido. Espera unos segundos.'); S.sent.push(now);
  inp.value = ''; S.typing = false; pushPresence(false);
  const ok = await postGroup(g0, helper ? { t: 'msg', cid: S.cid, text: t.slice(0, 2000), ask: helper } : { t: 'msg', cid: S.cid, text: t.slice(0, 2000) });
  if (!ok && !inp.value) inp.value = t;
  if (ok && isAI && helper) { AI.wait = { cid: ch.id, who: helper, at: Date.now() }; renderTyping(); setTimeout(() => { if (AI.wait && Date.now() - AI.wait.at >= 89000) { AI.wait = null; renderTyping(); toast('Pandi IA no ha contestado. Prueba otra vez.'); } }, 90000); }
  else if (ok && isAI) askAI(g0, ch.id);
};
$('#composer').oninput = () => { if (!S.typing) { S.typing = true; pushPresence(true); } clearTimeout(S.typT); S.typT = setTimeout(() => { S.typing = false; pushPresence(false); }, 3000); };

/* ================= Clics ================= */
$('#scrim').onclick = () => document.body.classList.remove('people');
document.addEventListener('click', async e => {
  const t = e.target.closest('button'); if (!t || $('#app').hidden) return;
  if (t.dataset.s) { closeNest(); selectServer(t.dataset.s); return; }
  if (t.dataset.sec) { goSection(t.dataset.sec); return; }
  if (t.dataset.c) { selectChannel(t.dataset.c); return; }
  if (t.dataset.uv) return;
  if (t.dataset.v) { if (t.dataset.vs && t.dataset.vs !== S.sid) selectServer(t.dataset.vs); openVoice(t.dataset.v); return; }
  if (t.dataset.p) { viewProfile(t.dataset.p); return; }
  if (t.dataset.d) { await postGroup(G(), { t: 'del', mid: t.dataset.d }); return; }
  if (t.dataset.st) { djPlayStation(t.dataset.st, t.dataset.now === '1'); return; }
  if (t.dataset.rm) { djRemove(+t.dataset.rm); return; }
  switch (t.id) {
    case 'hNew': closeNest(); newServerModal('new'); break;
    case 'hJoin': closeNest(); newServerModal('join'); break;
    case 'addChan': newChanModal(t.dataset.k || 'text'); break;
    case 'aiAdd': { const id = rid(10); await postGroup(G(), { t: 'chan', id, name: 'pregunta-a-la-ia', kind: 'ai' }); selectChannel(id); break; }
    case 'nestBtn': $('#nestMenu').hidden ? openNest() : closeNest(); break;
    case 'closePeople': document.body.classList.remove('people'); break;
    case 'chanOpts': chanOptions(); break;
    case 'leaveAsk': closeNest(); leaveAsk(); break;
    case 'editMe': profileModal(); break;
    case 'inviteBtn': showCode(G().code, false); break;
    case 'hInstall': closeNest(); installModal(); break;
    case 'menuInvite': closeNest(); showCode(G().code, false); break;
    case 'openDJ': S.view = 'dj'; document.body.classList.remove('menu'); renderAll(); break;
    case 'peopleBtn': document.body.classList.toggle('people'); break;
    case 'listen': case 'miniListen': toggleListen(); break;
    case 'djPause': djPause(); break;
    case 'djSkip': djNext(true); break;
    case 'vJoin': joinVoice(); break;
    case 'vLeave': case 'vdLeave': leaveVoice(); break;
    case 'vMute': case 'vdMute': toggleMute(); break;
    case 'vDeaf': case 'vdDeaf': toggleDeaf(); break;
    case 'kMute': keyModal('mute'); break;
    case 'kDeaf': keyModal('deaf'); break;
  }
});

/* ================= Voz (directa entre amigos, sin webs externas) ================= */
const ICE = [{ urls: ['stun:stun.l.google.com:19302', 'stun:stun1.l.google.com:19302'] }, { urls: 'stun:stun.cloudflare.com:3478' }];
const MIC = '<svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round"><rect x="9" y="3" width="6" height="11" rx="3"/><path d="M5 11a7 7 0 0 0 14 0M12 18v3"/></svg>';
const MICOFF = '<svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round"><rect x="9" y="3" width="6" height="11" rx="3"/><path d="M5 11a7 7 0 0 0 14 0M12 18v3M3 3l18 18"/></svg>';
const HEAD = '<svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round"><path d="M4 15v-3a8 8 0 0 1 16 0v3"/><rect x="3" y="14" width="5" height="7" rx="2"/><rect x="16" y="14" width="5" height="7" rx="2"/></svg>';
const HEADOFF = HEAD.replace('</svg>', '<path d="M3 3l18 18"/></svg>');
const HANG = '<svg width="20" height="20" viewBox="0 0 24 24" fill="currentColor"><path d="M12 9c-3.2 0-6.2.8-8.8 2.3-.8.5-1.2 1.4-1 2.3l.4 1.7c.2.8 1 1.3 1.8 1.2l3-.5c.8-.1 1.4-.8 1.4-1.6v-1.7a12 12 0 0 1 6.4 0v1.7c0 .8.6 1.5 1.4 1.6l3 .5c.8.1 1.6-.4 1.8-1.2l.4-1.7c.2-.9-.2-1.8-1-2.3C18.2 9.8 15.2 9 12 9z"/></svg>';
const V = { stream: null, peers: {}, muted: false, deaf: false, vs: null, mic: ls.get('nido.mic') || '', out: ls.get('nido.out') || '', ac: null, an: {}, talk: {}, lvl: 0, devs: { in: [], out: [] }, bye: null, joining: false };
const uvol = pk => { const v = +ls.get('nido.uv.' + pk); return isFinite(v) && ls.get('nido.uv.' + pk) !== null ? v : 1; };

function vAC() { if (!V.ac) V.ac = new (window.AudioContext || window.webkitAudioContext)(); if (V.ac.state === 'suspended') V.ac.resume(); return V.ac; }
function vWatch(key, stream) {
  try {
    if (V.an[key]) { try { V.an[key].src.disconnect(); } catch (e) {} }
    const ac = vAC(), src = ac.createMediaStreamSource(stream), an = ac.createAnalyser(); an.fftSize = 512; src.connect(an);
    V.an[key] = { src, an, buf: new Float32Array(an.fftSize), hold: 0 };
  } catch (e) {}
}
function vUnwatch(key) { const a = V.an[key]; if (a) { try { a.src.disconnect(); } catch (e) {} delete V.an[key]; delete V.talk[key]; } }

async function vGetMic() {
  const base = { echoCancellation: true, noiseSuppression: true, autoGainControl: true };
  try { return await navigator.mediaDevices.getUserMedia({ audio: V.mic ? { ...base, deviceId: { exact: V.mic } } : base, video: false }); }
  catch (e) {
    if (V.mic && (e.name === 'OverconstrainedError' || e.name === 'NotFoundError')) { V.mic = ''; return await navigator.mediaDevices.getUserMedia({ audio: base, video: false }); }
    throw e;
  }
}
function vMicError(e) {
  if (NV.web && e && (e.name === 'NotAllowedError' || e.name === 'SecurityError')) return 'El navegador no deja usar el micrófono. En iPhone: Ajustes → Safari → Micrófono → Permitir, y vuelve a entrar en la llamada.';
  if (e && (e.name === 'NotAllowedError' || e.name === 'SecurityError')) return 'Windows no deja usar el micrófono. Ve a Configuración → Privacidad → Micrófono y activa «Permitir que las aplicaciones de escritorio accedan al micrófono».';
  if (e && e.name === 'NotFoundError') return 'No encuentro ningún micrófono. Conecta uno (o los cascos con micro) y vuelve a probar.';
  if (e && e.name === 'NotReadableError') return 'Otro programa está usando el micrófono. Ciérralo y vuelve a probar.';
  return 'No he podido abrir el micrófono.';
}
async function vDevices() {
  try {
    const d = await navigator.mediaDevices.enumerateDevices();
    V.devs.in = d.filter(x => x.kind === 'audioinput' && x.deviceId !== 'communications');
    V.devs.out = d.filter(x => x.kind === 'audiooutput' && x.deviceId !== 'communications');
  } catch (e) {}
}
if (navigator.mediaDevices) navigator.mediaDevices.ondevicechange = () => vDevices().then(() => { vSig = ''; if (S.view === 'voice') renderVoice(); });

function vGroup() { return S.inVoice ? S.G[S.inVoice.sid] : null; }
async function vSignal(g, to, obj) {
  const ev = await sign(K_EPH, [['n', g.gid]], await seal(g.key, { t: 'rtc', to, ...obj }));
  Pool.publish(ev);
}
function iceDone(pc) {
  return new Promise(res => {
    if (pc.iceGatheringState === 'complete') return res();
    const t = setTimeout(res, 2500);
    pc.addEventListener('icegatheringstatechange', () => { if (pc.iceGatheringState === 'complete') { clearTimeout(t); res(); } });
  });
}
function vNewPeer(pk, rvs) {
  vDrop(pk);
  const pc = new RTCPeerConnection({ iceServers: ICE });
  V.stream.getTracks().forEach(t => pc.addTrack(t, V.stream));
  const audio = new Audio(); audio.autoplay = true;
  const P = { pc, audio, rvs, created: Date.now(), sess: null };
  pc.ontrack = e => {
    const st = e.streams[0] || new MediaStream([e.track]);
    audio.srcObject = st; audio.muted = V.deaf; audio.volume = Math.min(1, uvol(pk));
    if (V.out && audio.setSinkId) audio.setSinkId(V.out).catch(() => {});
    audio.play().catch(() => {});
    vWatch(pk, st);
  };
  pc.onconnectionstatechange = () => {
    if (pc.connectionState === 'connected') P.ok = true;
    if (pc.connectionState === 'failed') P.failedAt = Date.now();
    vLive();
  };
  V.peers[pk] = P; return P;
}
function vDrop(pk) {
  const P = V.peers[pk]; if (!P) return;
  try { P.pc.close(); } catch (e) {}
  try { P.audio.srcObject = null; } catch (e) {}
  vUnwatch(pk); delete V.peers[pk];
}
async function vOffer(g, pk, rvs) {
  const P = vNewPeer(pk, rvs); P.sess = rid(10); P.mine = true;
  try {
    await P.pc.setLocalDescription(await P.pc.createOffer());
    await iceDone(P.pc);
    if (V.peers[pk] !== P) return;
    await vSignal(g, pk, { k: 'offer', sess: P.sess, vs: V.vs, tvs: rvs, sdp: P.pc.localDescription.sdp });
  } catch (e) { P.failedAt = Date.now(); }
}
async function vOnSignal(g, pk, d, at) {
  if (!V.stream || !S.inVoice || g.gid !== S.inVoice.sid) return;
  if (Date.now() / 1000 - at > 60 || typeof d.sdp !== 'string' || d.sdp.length > 60000) return;
  if (d.k === 'offer') {
    if (d.tvs !== V.vs || !(S.pk > pk)) return;
    g.peers[pk] = { ...(g.peers[pk] || {}), voice: S.inVoice.cid, vs: String(d.vs || ''), at: Date.now() };
    const P = vNewPeer(pk, String(d.vs || '')); P.sess = String(d.sess || '');
    try {
      await P.pc.setRemoteDescription({ type: 'offer', sdp: d.sdp });
      await P.pc.setLocalDescription(await P.pc.createAnswer());
      await iceDone(P.pc);
      if (V.peers[pk] !== P) return;
      await vSignal(g, pk, { k: 'answer', sess: P.sess, vs: V.vs, sdp: P.pc.localDescription.sdp });
    } catch (e) { P.failedAt = Date.now(); }
  } else if (d.k === 'answer') {
    const P = V.peers[pk];
    if (!P || !P.mine || P.sess !== d.sess || P.pc.signalingState !== 'have-local-offer') return;
    try { await P.pc.setRemoteDescription({ type: 'answer', sdp: d.sdp }); } catch (e) { P.failedAt = Date.now(); }
  }
}
// Mantiene una conexión con cada persona que está en el mismo canal de voz
function vReconcile() {
  const g = vGroup();
  if (!g || !V.stream) { for (const pk in V.peers) vDrop(pk); return; }
  const want = {};
  for (const [pk, p] of livePeers(g)) if (p.voice === S.inVoice.cid && p.vs) want[pk] = p.vs;
  const now = Date.now();
  for (const pk of Object.keys(V.peers)) {
    const P = V.peers[pk];
    if (want[pk] ? (P.rvs && P.rvs !== want[pk]) : now - P.created > 10000) vDrop(pk);
  }
  for (const [pk, rvs] of Object.entries(want)) {
    const P = V.peers[pk], st = P?.pc.connectionState;
    if (S.pk < pk) {
      if (!P || st === 'failed' || st === 'closed' || (!P.ok && now - P.created > 15000) || (st === 'disconnected' && now - (P.discAt || (P.discAt = now)) > 8000)) vOffer(g, pk, rvs);
      else if (st !== 'disconnected') P.discAt = 0;
    } else if (P && ((st === 'failed' || st === 'closed') || (!P.ok && now - P.created > 25000))) vDrop(pk);
  }
}
setInterval(() => { if (S.inVoice) vReconcile(); }, 3000);

async function joinVoice(cid) {
  const g = G(), c = g?.chans[cid || S.vcid]; if (!c || V.joining) return;
  if (S.inVoice) leaveVoice(true);
  if (!navigator.mediaDevices?.getUserMedia || !window.RTCPeerConnection) return toast('Este equipo no puede hacer llamadas.');
  V.joining = true; vSig = ''; renderVoice();
  try { V.stream = await vGetMic(); }
  catch (e) { V.joining = false; vSig = ''; renderAll(); modal(`<h2>No se oye tu micrófono</h2><p>${esc(vMicError(e))}</p><div class="row"><button class="btn" id="mNo">Vale</button></div>`); $('#mNo').onclick = closeModal; return; }
  V.joining = false;
  await vDevices();
  vAC(); vWatch('me', V.stream);
  V.vs = rid(10); V.muted = false; V.deaf = false; vApplyMute();
  S.inVoice = { sid: g.gid, cid: c.id };
  NV.setInCall && NV.setInCall(true);
  playSfx(true);
  await pushPresence();
  V.bye = await sign(K_EPH, [['n', g.gid]], await seal(g.key, { t: 'pres', cid: null, voice: null }));
  vReconcile(); renderAll();
}
function leaveVoice(silent) {
  for (const pk in V.peers) vDrop(pk);
  vUnwatch('me');
  if (V.stream) V.stream.getTracks().forEach(t => t.stop());
  const g = vGroup();
  V.stream = null; V.vs = null; S.inVoice = null; V.bye = null;
  NV.setInCall && NV.setInCall(false);
  if (g) pushPresence(false, g);
  if (!silent) { playSfx(false); vSig = ''; renderAll(); }
}
function vApplyMute() {
  if (V.stream) V.stream.getAudioTracks().forEach(t => { t.enabled = !V.muted && !V.deaf; });
  for (const [pk, P] of Object.entries(V.peers)) P.audio.muted = V.deaf;
}
function toggleMute() {
  if (!S.inVoice) return;
  if (V.deaf) { V.deaf = false; V.muted = false; } else V.muted = !V.muted;
  vApplyMute(); playSfx(!V.muted && !V.deaf, true); pushPresence(S.typing); vSig = ''; renderAll();
}
function toggleDeaf() {
  if (!S.inVoice) return;
  V.deaf = !V.deaf; vApplyMute(); playSfx(!V.deaf, true); pushPresence(S.typing); vSig = ''; renderAll();
}
if (NV.onToggleMute) NV.onToggleMute(toggleMute);
if (NV.onToggleDeaf) NV.onToggleDeaf(toggleDeaf);

/* ===== Atajos de teclado para silenciar y ensordecer (personalizables) ===== */
const KEYS_DEF = { mute: 'CommandOrControl+Shift+M', deaf: 'CommandOrControl+Shift+D' };
let KEYS = (() => { try { const k = JSON.parse(ls.get('nido.keys') || 'null'); if (k && typeof k === 'object') return { mute: typeof k.mute === 'string' ? k.mute : KEYS_DEF.mute, deaf: typeof k.deaf === 'string' ? k.deaf : KEYS_DEF.deaf }; } catch (e) {} return { ...KEYS_DEF }; })();
const keyText = a => a ? a.split('+').map(x => ({ CommandOrControl: 'Ctrl', Shift: 'Mayús', Alt: 'Alt', Space: 'Espacio', Up: '↑', Down: '↓', Left: '←', Right: '→' }[x] || x.replace(/^num(\d)$/, 'Num $1'))).join(' + ') : 'Sin atajo';
const FREE_KEYS = /^(F\d{1,2}|num\d|Insert|Home|End|PageUp|PageDown|Pause|Scrolllock)$/;
function accelOf(e) {
  const c = e.code || ''; let k = '';
  if (/^Key[A-Z]$/.test(c)) k = c.slice(3); else if (/^Digit\d$/.test(c)) k = c.slice(5); else if (/^F\d{1,2}$/.test(c)) k = c;
  else if (/^Numpad\d$/.test(c)) k = 'num' + c.slice(6);
  else k = { Space: 'Space', ArrowUp: 'Up', ArrowDown: 'Down', ArrowLeft: 'Left', ArrowRight: 'Right', Insert: 'Insert', Home: 'Home', End: 'End', PageUp: 'PageUp', PageDown: 'PageDown', Pause: 'Pause', ScrollLock: 'Scrolllock' }[c] || '';
  if (!k) return '';
  return [e.ctrlKey || e.metaKey ? 'CommandOrControl' : '', e.altKey ? 'Alt' : '', e.shiftKey ? 'Shift' : '', k].filter(Boolean).join('+');
}
async function applyKeys(k) {
  if (!NV.setKeys) return { mute: true, deaf: true };
  try { return await NV.setKeys(k); } catch (e) { return { mute: false, deaf: false }; }
}
if (NV.setKeys) applyKeys(KEYS);
// En la versión web los atajos funcionan con Pandi abierto delante (el navegador no deja otros)
document.addEventListener('keydown', e => {
  if (NV.setKeys || !S.inVoice || e.repeat || keyCap) return;
  if (e.target.closest && e.target.closest('input,textarea,select,[contenteditable]')) return;
  const a = accelOf(e); if (!a) return;
  if (a === KEYS.mute) { e.preventDefault(); toggleMute(); } else if (a === KEYS.deaf) { e.preventDefault(); toggleDeaf(); }
});
let keyCap = null;
function keyModal(which) {
  const name = which === 'mute' ? 'silenciar tu micro' : 'ensordecer (no oír ni hablar)';
  modal(`<h2>Atajo para ${name}</h2><p>Pulsa ahora la tecla o la combinación que quieras.</p>
 <div class="keycap" id="kcShow">${esc(keyText(KEYS[which]))}</div>
 <p class="note">Ejemplos: F8, Ctrl + Mayús + M, Alt + Num 1. ${NV.setKeys ? 'Funciona aunque estés dentro del juego.' : 'En la versión web funciona con Pandi abierto delante.'}</p>
 <div class="err" id="mErr"></div>
 <div class="row"><button class="ghost" id="kcNone">Quitar atajo</button><button class="ghost" id="kcDef">Volver al de siempre</button></div>
 <div class="row"><button class="btn" id="mNo">Listo</button></div>`);
  modal.closable = false;
  const save = async a => {
    const other = which === 'mute' ? 'deaf' : 'mute';
    if (a && a === KEYS[other]) { $('#mErr').textContent = 'Ese atajo ya lo usas para ' + (other === 'mute' ? 'silenciar.' : 'ensordecer.'); return; }
    const next = { ...KEYS, [which]: a }, r = await applyKeys(next);
    if (a && r && r[which] === false) { $('#mErr').textContent = 'Ese atajo ya lo está usando otro programa. Prueba con otro.'; await applyKeys(KEYS); return; }
    KEYS = next; ls.set('nido.keys', JSON.stringify(KEYS)); $('#mErr').textContent = ''; $('#kcShow').textContent = keyText(a); $('#kcShow').classList.add('ok'); vSig = ''; renderAll();
  };
  keyCap = e => {
    if (e.key === 'Escape') return; // Esc cierra
    if (['Control', 'Shift', 'Alt', 'Meta', 'Tab', 'Enter'].includes(e.key)) return;
    e.preventDefault(); e.stopPropagation();
    const a = accelOf(e);
    if (!a) { $('#mErr').textContent = 'Esa tecla no se puede usar. Prueba con otra.'; return; }
    const bare = a.split('+').length === 1;
    if (bare && !FREE_KEYS.test(a)) { $('#mErr').textContent = 'Para que no salte mientras escribes, usa una combinación con Ctrl, Alt o Mayús, o una tecla F (F1–F12).'; return; }
    save(a);
  };
  document.addEventListener('keydown', keyCap, true);
  const done = () => { document.removeEventListener('keydown', keyCap, true); keyCap = null; closeModal(); };
  $('#mNo').onclick = done;
  $('#kcNone').onclick = () => save('');
  $('#kcDef').onclick = () => save(KEYS_DEF[which]);
}
window.addEventListener('beforeunload', () => { if (V.bye) Pool.publish(V.bye); });
async function vSetMic(id) {
  V.mic = id; ls.set('nido.mic', id);
  if (!V.stream) return;
  try {
    const ns = await vGetMic(), nt = ns.getAudioTracks()[0];
    for (const P of Object.values(V.peers)) for (const s of P.pc.getSenders()) if (s.track && s.track.kind === 'audio') await s.replaceTrack(nt);
    V.stream.getTracks().forEach(t => t.stop()); V.stream = ns; vApplyMute(); vWatch('me', ns);
  } catch (e) { toast(vMicError(e)); }
}
function vSetOut(id) {
  V.out = id; ls.set('nido.out', id);
  for (const P of Object.values(V.peers)) if (P.audio.setSinkId) P.audio.setSinkId(id).catch(() => {});
}
// Pitidos cortos al entrar/salir/silenciar
function playSfx(up, short) {
  try {
    const ac = vAC(), o = ac.createOscillator(), gn = ac.createGain(), t = ac.currentTime;
    o.type = 'sine'; o.frequency.setValueAtTime(up ? 520 : 660, t); o.frequency.linearRampToValueAtTime(up ? 780 : 440, t + (short ? .08 : .16));
    gn.gain.setValueAtTime(.0001, t); gn.gain.exponentialRampToValueAtTime(.12, t + .02); gn.gain.exponentialRampToValueAtTime(.0001, t + (short ? .12 : .22));
    o.connect(gn); gn.connect(ac.destination); o.start(t); o.stop(t + .25);
  } catch (e) {}
}
// Quién está hablando (se actualiza 8 veces por segundo sin repintar todo)
setInterval(() => {
  if (!S.inVoice) return;
  for (const [k, a] of Object.entries(V.an)) {
    a.an.getFloatTimeDomainData(a.buf); let s = 0; for (const x of a.buf) s += x * x; const rms = Math.sqrt(s / a.buf.length);
    if (k === 'me') V.lvl = (V.muted || V.deaf) ? 0 : Math.min(1, rms * 7);
    const on = rms > 0.02 && !(k === 'me' && (V.muted || V.deaf));
    a.hold = on ? 4 : Math.max(0, a.hold - 1); V.talk[k] = a.hold > 0;
  }
  vLive();
}, 120);
function vLive() {
  document.querySelectorAll('[data-vpk]').forEach(el => {
    const pk = el.dataset.vpk, key = pk === S.pk ? 'me' : pk;
    el.classList.toggle('talk', !!V.talk[key]);
    const P = V.peers[pk], st = el.querySelector('.vst');
    if (st) st.textContent = pk === S.pk || !S.inVoice ? '' : !P ? 'esperando…' : P.pc.connectionState === 'connected' ? '' : P.pc.connectionState === 'failed' ? 'sin conexión, reintentando…' : 'conectando…';
  });
  const m = $('#vMeter'); if (m) m.style.width = Math.round(V.lvl * 100) + '%';
  const h = $('#vHear'); if (h) h.textContent = V.deaf ? 'Ensordecido: ni oyes ni te oyen' : V.muted ? 'Estás silenciado' : V.lvl > .08 ? 'Se te oye' : 'Habla para probar el micro';
}

function voiceIn() {
  const g = G(), r = {};
  for (const [pk, p] of livePeers(g)) if (p.voice) (r[p.voice] = r[p.voice] || []).push(pk);
  if (S.inVoice && S.inVoice.sid === S.sid) (r[S.inVoice.cid] = r[S.inVoice.cid] || []).push(S.pk);
  return r;
}
function openVoice(cid) { S.view = 'voice'; S.vcid = cid; document.body.classList.remove('menu'); vSig = ''; renderAll(); }
let vSig = '';
function renderVoice() {
  const box = $('#dj'), g = G(), c = g?.chans[S.vcid];
  if (!c) { vSig = ''; box.innerHTML = `<div class="hello empty"><span class="bigico">${SPK.replace(/16/g, '34')}</span><h2>${voiceChans(g).length ? 'Elige una sala de voz' : 'Aún no hay salas de voz'}</h2><p>Las salas de voz sirven para hablar mientras jugáis, sin salir de Pandi.</p>${voiceChans(g).length ? '' : '<button class="btn" id="addChan" data-k="voice">Crear la primera sala</button>'}</div>`; return; }
  const ppl = voiceIn()[c.id] || [], mine = S.inVoice?.cid === c.id && S.inVoice?.sid === S.sid;
  const peerInfo = pk => pk === S.pk ? { mu: V.muted, df: V.deaf } : (g.peers[pk] || {});
  const sig = JSON.stringify([c.id, c.name, ppl, mine, V.joining, V.muted, V.deaf, ppl.map(pk => [nameOf(pk), S.profiles[pk]?.avatar?.length, peerInfo(pk).mu, peerInfo(pk).df]), V.devs.in.length, V.devs.out.length, V.mic, V.out, KEYS]);
  if (sig === vSig && box.querySelector('.vstage')) { vLive(); return; }
  vSig = sig;
  const tile = pk => { const p = peerInfo(pk); return `<div class="vt" data-vpk="${esc(pk)}">${av(pk)}<b>${esc(nameOf(pk))}${pk === S.pk ? ' (tú)' : ''}</b>${p.df ? `<i title="Ensordecido">${HEADOFF}</i>` : p.mu ? `<i title="Silenciado">${MICOFF}</i>` : ''}<small class="vst"></small>
   ${mine && pk !== S.pk ? `<label class="vvol" title="Volumen de ${esc(nameOf(pk))}">${SPK}<input type="range" min="0" max="1" step="0.05" value="${uvol(pk)}" data-uv="${esc(pk)}" aria-label="Volumen de ${esc(nameOf(pk))}"></label>` : ''}</div>`; };
  const opt = (list, cur, def) => `<option value="">${def}</option>` + list.filter(d => d.deviceId && d.deviceId !== 'default').map(d => `<option value="${esc(d.deviceId)}" ${d.deviceId === cur ? 'selected' : ''}>${esc(d.label || 'Dispositivo')}</option>`).join('');
  box.innerHTML = `<div class="vstage">
  <div class="vcard"><div class="vhead"><span class="vico">${SPK.replace(/16/g, '34')}</span><div><h2>${esc(c.name)}</h2>
   <p>${ppl.length ? (ppl.length === 1 ? '1 persona en la llamada' : ppl.length + ' personas en la llamada') : 'Nadie en la llamada todavía'}</p></div></div>
   <div class="vgrid">${ppl.map(tile).join('') || '<p class="vempty">Entra tú primero y avisa a tus amigos.</p>'}</div>
   <div class="vbtns">${mine ? `<button class="vround ${V.muted || V.deaf ? 'off' : ''}" id="vMute" title="Silenciar (${esc(keyText(KEYS.mute))})">${V.muted || V.deaf ? MICOFF : MIC}<span>${V.muted || V.deaf ? 'Activar micro' : 'Silenciar'}</span></button>
     <button class="vround ${V.deaf ? 'off' : ''}" id="vDeaf" title="Ensordecer (${esc(keyText(KEYS.deaf))})">${V.deaf ? HEADOFF : HEAD}<span>${V.deaf ? 'Oír' : 'Ensordecer'}</span></button>
     <button class="vround hang" id="vLeave" title="Salir de la llamada">${HANG}<span>Salir</span></button>`
     : `<button class="btn vjoin" id="vJoin" ${V.joining ? 'disabled' : ''}>${V.joining ? 'Abriendo micrófono…' : 'Entrar en la llamada'}</button>`}</div>
  </div>
  <div class="box vset"><h3>Tu audio</h3>
   ${mine ? `<div class="vmeter"><i id="vMeter"></i></div><p class="vhear" id="vHear"></p>` : ''}
   <label class="fl">Micrófono<select id="vMic">${opt(V.devs.in, V.mic, NV.web ? 'El predeterminado' : 'El de Windows (predeterminado)')}</select></label>
   <label class="fl">Altavoces o cascos<select id="vOut">${opt(V.devs.out, V.out, NV.web ? 'Los predeterminados' : 'Los de Windows (predeterminado)')}</select></label>
   <div class="fl">Atajos de teclado${NV.setKeys ? ' <small class="note">(funcionan aunque estés dentro del juego)</small>' : ''}
    <div class="krow"><span>${MIC} Silenciar</span><button class="keybtn" id="kMute">${esc(keyText(KEYS.mute))}</button></div>
    <div class="krow"><span>${HEAD} Ensordecer</span><button class="keybtn" id="kDeaf">${esc(keyText(KEYS.deaf))}</button></div></div>
   <p class="note">Usa cascos para que no haya eco.</p>
   <p class="note">La voz va directa entre vosotros y cifrada; no pasa por ninguna web.</p></div>
 </div>`;
  if (!V.devs.in.length) vDevices().then(() => { if (V.devs.in.length) { vSig = ''; if (S.view === 'voice') renderVoice(); } });
  $('#vMic').onchange = e => vSetMic(e.target.value);
  $('#vOut').onchange = e => vSetOut(e.target.value);
  box.querySelectorAll('[data-uv]').forEach(r => r.oninput = () => { const pk = r.dataset.uv, v = +r.value; ls.set('nido.uv.' + pk, String(v)); const P = V.peers[pk]; if (P) P.audio.volume = v; });
  vLive();
}
// Barra pequeña en la columna izquierda mientras estás en una llamada
function renderVDock() {
  const d = $('#vdock'), g = vGroup(), c = g?.chans[S.inVoice?.cid];
  if (!c || (S.view === 'voice' && S.vcid === c.id && S.sid === g.gid)) { d.hidden = true; d.innerHTML = ''; return; }
  d.hidden = false;
  const live = Object.values(V.peers).some(P => P.pc.connectionState === 'connected');
  d.innerHTML = `<span class="vdlive"></span><button class="vdinfo" data-v="${esc(c.id)}" data-vs="${esc(g.gid)}"><b>${live || !Object.keys(V.peers).length ? 'En llamada' : 'Conectando la llamada…'}</b><span>${esc(c.name)} · ${esc(g.name || '')} · ${(voiceIn()[c.id] || []).length || 1} en la sala</span></button>
   <button class="ico ${V.muted || V.deaf ? 'off' : ''}" id="vdMute" title="Silenciar (${esc(keyText(KEYS.mute))})" aria-label="Silenciar">${V.muted || V.deaf ? MICOFF : MIC}</button>
   <button class="ico ${V.deaf ? 'off' : ''}" id="vdDeaf" title="Ensordecer (${esc(keyText(KEYS.deaf))})" aria-label="Ensordecer">${V.deaf ? HEADOFF : HEAD}</button>
   <button class="ico hang" id="vdLeave" title="Salir de la llamada" aria-label="Salir de la llamada">${HANG}</button>`;
}

/* ================= Instalar Pandi en cada dispositivo ================= */
const WEB_URL = 'https://enrique03035.github.io/pandi/#instalar';
// La app de Windows pesa más de lo que GitHub deja por archivo: está en trozos y el navegador los une al descargar
const WIN_INFO = 'descargas/windows.json';
const PLAT = (() => { const u = navigator.userAgent || '', ios = /iPhone|iPad|iPod/.test(u) || (/Macintosh/.test(u) && navigator.maxTouchPoints > 1);
  return NV.setKeys ? 'app' : ios ? 'ios' : /Android/.test(u) ? 'android' : /Windows/.test(u) ? 'windows' : 'other'; })();
const STANDALONE = (() => { try { return matchMedia('(display-mode: standalone)').matches || navigator.standalone === true; } catch (e) { return false; } })();
const IOS_SAFARI = PLAT === 'ios' && !/CriOS|FxiOS|EdgiOS|OPiOS|GSA\//.test(navigator.userAgent);
let installEv = null;
addEventListener('beforeinstallprompt', e => { e.preventDefault(); installEv = e; renderGetApp(); });
addEventListener('appinstalled', () => { installEv = null; toast('¡Pandi instalada! Ya la tienes en tu pantalla de inicio.'); });
const SHARE_ICO = '<svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round" style="vertical-align:-3px"><path d="M12 15V3M7 8l5-5 5 5"/><path d="M5 12v7a2 2 0 0 0 2 2h10a2 2 0 0 0 2-2v-7"/></svg>';
const DEV = {
  windows: { ico: '<svg width="26" height="26" viewBox="0 0 24 24" fill="currentColor"><path d="M3 5.5 10 4.5v7H3zM11 4.3 21 3v8.5H11zM3 12.5h7v7l-7-1zM11 12.5h10V21l-10-1.4z"/></svg>', name: 'Windows' },
  ios: { ico: '<svg width="26" height="26" viewBox="0 0 24 24" fill="currentColor"><path d="M16.4 12.6c0-2.6 2.1-3.8 2.2-3.9-1.2-1.8-3.1-2-3.7-2-1.6-.2-3.1.9-3.9.9-.8 0-2-.9-3.3-.9-1.7 0-3.3 1-4.2 2.5-1.8 3.1-.5 7.7 1.3 10.2.9 1.2 1.9 2.6 3.2 2.6 1.3-.1 1.8-.8 3.3-.8 1.6 0 2 .8 3.4.8 1.4 0 2.3-1.3 3.1-2.5 1-1.4 1.4-2.8 1.4-2.9 0 0-2.8-1.1-2.8-4zM13.9 5c.7-.8 1.2-2 1-3.1-1 0-2.2.7-2.9 1.5-.6.7-1.2 1.9-1 3 1.1.1 2.2-.6 2.9-1.4z"/></svg>', name: 'iPhone y iPad' },
  android: { ico: '<svg width="26" height="26" viewBox="0 0 24 24" fill="currentColor"><path d="M6 9h12v8a2 2 0 0 1-2 2h-1v3h-2v-3h-2v3H9v-3H8a2 2 0 0 1-2-2zM4 9.5a1.5 1.5 0 0 1 3 0v5a1.5 1.5 0 0 1-3 0zM17 9.5a1.5 1.5 0 0 1 3 0v5a1.5 1.5 0 0 1-3 0zM7.5 8a4.5 4.5 0 0 1 9 0zM9.6 3.2l1 1.6M14.4 3.2l-1 1.6" /><circle cx="10" cy="6" r=".8" fill="#131722"/><circle cx="14" cy="6" r=".8" fill="#131722"/></svg>', name: 'Android' }
};
// Botones en la pantalla de inicio de sesión
function renderGetApp() {
  const box = $('#getApp'); if (!box) return;
  if (PLAT === 'app') { box.innerHTML = ''; return; }
  const mine = PLAT === 'ios' || PLAT === 'android' ? PLAT : 'windows';
  const order = [mine, ...['windows', 'ios', 'android'].filter(k => k !== mine)];
  box.innerHTML = `<p class="gtitle">Instala Pandi${STANDALONE ? ' en tus otros dispositivos' : ''}</p><div class="gbtns">${order.map(k => `<button type="button" class="gbtn ${k === mine && !STANDALONE ? 'main' : ''}" data-inst="${k}">${DEV[k].ico}<span>${DEV[k].name}</span></button>`).join('')}</div>`;
  box.querySelectorAll('[data-inst]').forEach(b => b.onclick = () => installModal(b.dataset.inst));
}
function installModal(focus) {
  const mine = focus || (PLAT === 'ios' || PLAT === 'android' ? PLAT : 'windows');
  const here = k => (k === 'ios' && PLAT === 'ios') || (k === 'android' && PLAT === 'android');
  const body = {
    windows: `<p>La app completa: voz con atajos que funcionan dentro del juego y Pandi IA en tu propio ordenador.</p>
      ${PLAT === 'app' ? `<p class="ok">Ya estás usando Pandi para Windows.</p><p class="note">Para instalarla en otro ordenador, abre en él: <b>${esc(WEB_URL)}</b></p>`
        : PLAT === 'ios' || PLAT === 'android' ? `<p class="note">Ábrelo desde el ordenador: <b>${esc(WEB_URL)}</b></p>`
        : `<button class="btn ilink" id="winDl">Descargar para Windows (unos 110 MB)</button><div class="dlbar" id="dlBar" hidden><i></i></div><p class="note" id="dlTxt"></p>`}
      <ol><li>Descomprime el zip (clic derecho → <b>Extraer todo</b>).</li><li>Abre <b>Pandi.exe</b>.</li><li>Si Windows avisa, pulsa <b>Más información → Ejecutar de todas formas</b>. Sale porque Pandi es nueva y gratuita, no porque tenga nada malo.</li></ol>`,
    ios: here('ios') && STANDALONE ? `<p class="ok">Ya tienes Pandi instalada en este iPhone.</p>`
      : here('ios') && !IOS_SAFARI ? `<p>En iPhone solo se puede instalar desde <b>Safari</b>. Copia este enlace y ábrelo en Safari:</p><p class="ilinkt">${esc(WEB_URL)}</p><button class="ghost" id="cpUrl">Copiar enlace</button>`
      : `${here('ios') ? '' : `<p>Abre este enlace en <b>Safari</b> en el iPhone: <b>${esc(WEB_URL)}</b></p>`}
      <ol><li>Pulsa el botón <b>Compartir</b> ${SHARE_ICO} (abajo en el iPhone, arriba en el iPad).</li><li>Baja y pulsa <b>Añadir a pantalla de inicio</b>.</li><li>Pulsa <b>Añadir</b>. Te saldrá el panda en tu pantalla de inicio.</li></ol>`,
    android: here('android') && STANDALONE ? `<p class="ok">Ya tienes Pandi instalada en este móvil.</p>`
      : here('android') && installEv ? `<p>Se instala como una app más, sin pasar por la Play Store.</p><button class="btn" id="doInstall">Instalar Pandi</button>`
      : `${here('android') ? '' : `<p>Abre este enlace en <b>Chrome</b> en el móvil: <b>${esc(WEB_URL)}</b></p>`}
      <ol><li>Pulsa el menú <b>⋮</b> de Chrome (arriba a la derecha).</li><li>Pulsa <b>Instalar aplicación</b> o <b>Añadir a pantalla de inicio</b>.</li><li>Confirma con <b>Instalar</b>.</li></ol>`
  };
  const order = [mine, ...['windows', 'ios', 'android'].filter(k => k !== mine)];
  modal(`<h2>Instalar Pandi</h2><p class="note">Gratis en todos tus dispositivos. Con tu mismo usuario y contraseña verás las mismas pandillas.</p>
   <div class="itabs">${order.map(k => `<button class="itab ${k === mine ? 'on' : ''}" data-it="${k}">${DEV[k].ico}<span>${DEV[k].name}</span></button>`).join('')}</div>
   <div class="ibody">${body[mine]}</div>
   <div class="row"><button class="ghost" id="cpWeb">Copiar enlace para tus amigos</button><button class="btn" id="mNo">Cerrar</button></div>`);
  modal.closable = true;
  document.querySelectorAll('[data-it]').forEach(b => b.onclick = () => installModal(b.dataset.it));
  $('#mNo').onclick = closeModal;
  const copy = async () => { try { await navigator.clipboard.writeText(WEB_URL); toast('Enlace copiado'); } catch (e) { toast(WEB_URL); } };
  $('#cpWeb').onclick = copy; const cu = $('#cpUrl'); if (cu) cu.onclick = copy;
  const wd = $('#winDl'); if (wd) wd.onclick = () => winDownload(wd);
  const di = $('#doInstall'); if (di) di.onclick = async () => { const e = installEv; if (!e) return; e.prompt(); try { const r = await e.userChoice; if (r.outcome === 'accepted') { installEv = null; closeModal(); } } catch (x) {} };
}
async function winDownload(btn) {
  if (location.protocol === 'file:' || NV.setKeys) { location.href = WEB_URL; return; }
  const bar = $('#dlBar'), txt = $('#dlTxt'), set = (pct, t) => { bar.hidden = false; bar.firstElementChild.style.width = pct + '%'; txt.textContent = t; };
  btn.disabled = true;
  try {
    const info = await (await fetch(WIN_INFO, { cache: 'no-store' })).json();
    const parts = []; let got = 0;
    for (const name of info.parts) {
      const r = await fetch('descargas/' + name, { cache: 'no-store' }); if (!r.ok) throw new Error('http ' + r.status);
      const rd = r.body.getReader(), chunks = [];
      for (;;) { const { done, value } = await rd.read(); if (done) break; chunks.push(value); got += value.length; set(Math.floor(got / info.size * 100), `Descargando Pandi ${info.version}: ${Math.floor(got / 1048576)} de ${Math.round(info.size / 1048576)} MB…`); }
      parts.push(new Blob(chunks));
    }
    const zip = new Blob(parts, { type: 'application/zip' });
    if (zip.size !== info.size) throw new Error('size');
    const a = document.createElement('a'); a.href = URL.createObjectURL(zip); a.download = 'Pandi-Windows.zip'; document.body.appendChild(a); a.click(); a.remove();
    setTimeout(() => URL.revokeObjectURL(a.href), 60000);
    set(100, '¡Listo! Busca Pandi-Windows.zip en tu carpeta de Descargas y sigue los pasos de abajo.');
  } catch (e) { bar.hidden = true; txt.textContent = 'No se ha podido descargar. Comprueba tu internet y vuelve a probar.'; }
  btn.disabled = false;
}
renderGetApp();
if (location.hash === '#instalar') setTimeout(() => installModal(), 300);

/* ================= Pandi IA (en tu ordenador, sin cuentas ni límites) ================= */
const AI = { busy: null, phase: '', pct: 0, host: false, wait: null, q: Promise.resolve(), done: new Set() };
// En Windows: si la IA ya está descargada, este ordenador puede responder a quien pregunte desde el móvil
if (NV.aiStatus) NV.aiStatus().then(st => { AI.host = !!(st && st.installed); if (AI.host) setTimeout(() => pushPresence(S.typing), 3000); }).catch(() => {});
// Quién responde por los móviles: el ordenador conectado con Pandi IA de clave más baja (todos eligen el mismo)
function aiHelper(g) { return livePeers(g).filter(([, p]) => p.ai).map(([pk]) => pk).sort()[0] || ''; }
function aiNoHelper() {
  modal(`<div class="aihello" style="text-align:center"><span class="av aiav">${SPARK.replace(/16/g, '30')}</span></div><h2>Ahora no hay nadie con Pandi IA</h2>
 <p>Desde el móvil, Pandi IA responde usando <b>el ordenador de un amigo de la pandilla</b> que tenga Pandi abierto en Windows y la IA activada.</p>
 <p class="note">Cuando alguien así esté conectado, vuelve a preguntar.</p><button class="btn" id="mNo">Entendido</button>`);
  $('#mNo').onclick = closeModal;
}
// Este ordenador responde a una pregunta hecha desde un móvil
function aiHelp(g, cid, id, ms) {
  if (!AI.host || !NV.askAI || AI.done.has(id) || Date.now() - ms > 120000) return;
  AI.done.add(id);
  setTimeout(() => {
    const arr = g.msgs[cid] || [], i = arr.findIndex(m => m.id === id);
    if (i < 0 || arr.slice(i + 1).some(m => m.ai)) return; // ya respondida
    if (g.chans[cid]?.kind !== 'ai') return;
    AI.q = AI.q.then(() => askAI(g, cid, true)).catch(() => {});
  }, 1200);
}
const SPARK = '<svg width="16" height="16" viewBox="0 0 24 24" fill="currentColor"><path d="M12 2l2.2 6.3L20.5 10l-6.3 2.2L12 18.5l-2.2-6.3L3.5 10l6.3-1.7z"/><path d="M19 15l.9 2.4 2.4.9-2.4.9L19 21.6l-.9-2.4-2.4-.9 2.4-.9z"/></svg>';
if (NV.onAIProgress) NV.onAIProgress(p => { AI.phase = p.phase; if (p.phase === 'download') AI.pct = p.total ? Math.floor(p.got / p.total * 100) : 0; renderTyping(); });
function aiStatusText() {
  if (AI.phase === 'download') return `Descargando Pandi IA (solo la primera vez): ${AI.pct} %…`;
  if (AI.phase === 'check') return 'Comprobando la descarga de Pandi IA…';
  if (AI.phase === 'load') return 'Pandi IA se está preparando…';
  if (!AI.busy && AI.wait) return `Pandi IA está pensando en el ordenador de ${nameOf(AI.wait.who)}…`;
  return 'Pandi IA está pensando…';
}
// La primera vez pide permiso antes de descargar la IA
async function aiReady() {
  if (!NV.aiStatus) { toast('La IA solo funciona en la app de Pandi para Windows.'); return false; }
  let st; try { st = await NV.aiStatus(); } catch (e) { return false; }
  if (st.installed) return true;
  return new Promise(res => {
    modal(`<div class="aihello" style="text-align:center"><span class="av aiav">${SPARK.replace(/16/g, '30')}</span></div><h2>Activar Pandi IA en este ordenador</h2>
 <p>Pandi IA funciona <b>dentro de tu ordenador</b>: sin cuentas, sin límites y sin mandar tus preguntas a ninguna web.</p>
 <p>La primera vez hay que descargarla: <b>unos ${st.sizeMB} MB</b>, una sola vez. Después responde aunque no tengas internet.</p>
 <p class="note">Mientras responde usa algo más de memoria; a los 3 minutos sin usarla se libera sola.</p>
 <div class="row"><button class="ghost" id="mNo">Ahora no</button><button class="btn" id="mOk">Descargar y preguntar</button></div>`);
    $('#mNo').onclick = () => { closeModal(); res(false); };
    $('#mOk').onclick = () => { closeModal(); res(true); };
  });
}
function mdLite(t) {
  return linkify(t).replace(/\*\*([^*\n]+)\*\*/g, '<b>$1</b>').replace(/`([^`\n]+)`/g, '<code>$1</code>').replace(/^#{1,4} (.+)$/gm, '<b>$1</b>');
}
async function askAI(g, cid, forOther) {
  if (!NV.askAI) return;
  AI.busy = cid; AI.phase = 'think'; renderTyping();
  const hist = (g.msgs[cid] || []).filter(m => !g.dels.has(m.pk + ':' + m.id)).slice(-12);
  const messages = [{ role: 'system', content: `Eres Pandi IA, un asistente dentro de "${g.name || 'una pandilla'}", un chat de un grupo de amigos. Responde siempre en español de España, de forma clara, amable y breve (máximo unas 150 palabras salvo que pidan algo largo). Los mensajes de los usuarios empiezan con su nombre. Si no sabes algo, dilo. No uses tablas.` },
    ...hist.map(m => m.ai ? { role: 'assistant', content: m.text } : { role: 'user', content: `${nameOf(m.pk)}: ${m.text}` })];
  let r;
  try { r = await NV.askAI(messages); } catch (e) { r = { ok: false }; }
  AI.busy = null; AI.phase = ''; renderTyping();
  if (!r || !r.ok || !r.text) {
    const why = { download: 'No se ha podido descargar Pandi IA. Comprueba tu internet y vuelve a preguntar: seguirá por donde iba.', corrupt: 'La descarga de Pandi IA llegó dañada. Vuelve a preguntar para descargarla otra vez.', load: 'Pandi IA no ha podido arrancar en este ordenador.', busy: 'Pandi IA todavía está respondiendo otra pregunta.' };
    if (!forOther) toast(why[r && r.code] || 'Pandi IA no ha podido responder. Prueba otra vez.'); return;
  }
  let text = r.text.trim(); if (text.length > 1990) text = text.slice(0, 1985) + '…';
  AI.host = true;
  await postGroup(g, { t: 'msg', cid, text, ai: true });
}

function renderAI0() {
  $('#dj').innerHTML = `<div class="hello empty aihello"><span class="av aiav">${SPARK.replace(/16/g, '30')}</span><h2>Esta pandilla aún no tiene chat con IA</h2><p>Actívalo y cualquiera de la pandilla podrá preguntarle cosas a una IA gratis, sin iniciar sesión en ninguna web.</p><button class="btn" id="aiAdd">Activar chat con IA</button></div>`;
}
/* ================= DJ Pandi ================= */
let playingSig = '';
const elapsed = d => d?.cur ? (d.paused ? d.pausedAt || 0 : (Date.now() - d.startedAt) / 1000) : 0;
function applyDJ() {
  const d = G()?.dj;
  const sig = S.listening && d?.cur && !d.paused ? `${S.sid}|${d.cur.uid}|${d.startedAt}` : '';
  if (sig === playingSig) return; playingSig = sig;
  stationStop(); if (!sig) return;
  stationStart(d.cur.key, d.cur.seed, elapsed(d));
}
function toggleListen() { S.listening = !S.listening; if (S.listening) ctx().resume(); playingSig = '~'; applyDJ(); renderAll(); }
async function djWrite(fn) {
  if (!djUnlocked()) return toast('DJ Pandi se activa con 3 miembros.');
  const g = G(); const cur = g.dj || { queue: [] }; const next = fn({ queue: [], ...JSON.parse(JSON.stringify(cur)) });
  if (next) await postGroup(g, { t: 'dj', state: next });
}
const uidGen = () => rid(8);
function trackFromStation(key) { const st = STATIONS[key]; const seed = Math.floor(Math.random() * 1000); return { uid: uidGen(), kind: 'station', key, seed, title: `${st.name} · sesión ${seed}`, dur: 180, by: S.pk }; }
const startTrack = (d, tr) => ({ ...d, cur: tr, startedAt: Date.now(), paused: false, pausedAt: 0 });
function djPlayStation(key, now) {
  if (!S.listening) { S.listening = true; ctx().resume(); }
  const tr = trackFromStation(key), had = G()?.dj?.cur;
  djWrite(d => now || !d.cur ? startTrack(d, tr) : { ...d, queue: [...(d.queue || []), tr].slice(-30) });
  toast(now || !had ? 'Sonando: ' + STATIONS[key].name : 'Añadida a la cola');
}
function djPause() { djWrite(d => { if (!d.cur) return null; return d.paused ? { ...d, paused: false, startedAt: Date.now() - (d.pausedAt || 0) * 1000 } : { ...d, paused: true, pausedAt: elapsed(d) }; }); }
function djRemove(i) { djWrite(d => ({ ...d, queue: (d.queue || []).filter((_, j) => j !== i) })); }
async function djNext(manual) {
  const g = G(); const want = g?.dj?.startedAt;
  if (!manual) { await wait(Math.random() * 2500); if (G() !== g || g.dj?.startedAt !== want) return; }
  djWrite(d => { const q = [...(d.queue || [])]; const nx = q.shift(); return nx ? startTrack({ ...d, queue: q }, nx) : { ...d, queue: q, cur: null, paused: false }; });
}
let advancing = false;
setInterval(() => {
  const d = G()?.dj;
  if (d?.cur && !d.paused && elapsed(d) >= d.cur.dur + .5 && !advancing && djUnlocked()) { advancing = true; djNext(false).finally(() => setTimeout(() => advancing = false, 4000)); }
  const p = d?.cur ? Math.min(1, elapsed(d) / d.cur.dur) : 0; document.querySelectorAll('.pbar').forEach(b => b.style.width = (p * 100) + '%');
  const tt = $('#tNow'); if (tt && d?.cur) tt.textContent = fmt(elapsed(d));
}, 500);
let eqOn = false;
function eqStart() { if (!eqOn && S.view === 'dj') { eqOn = true; requestAnimationFrame(eq); } }
function eq() {
  const bars = document.querySelectorAll('.eq i');
  if (!bars.length || S.view !== 'dj' || document.hidden) { eqOn = false; return; }
  { let v = null; if (S.listening && E.an && E.key) { v = new Uint8Array(E.an.frequencyBinCount); E.an.getByteFrequencyData(v); }
    const d = G()?.dj, on = S.listening && d?.cur && !d.paused; bars.forEach((b, i) => { const h = v ? v[i + 1] / 255 : (on ? .25 + .5 * Math.abs(Math.sin(Date.now() / 300 + i)) : .06); b.style.height = Math.max(6, h * 100) + '%'; }); }
  requestAnimationFrame(eq);
}
document.addEventListener('visibilitychange', eqStart);
let djSig = '';
function renderDJ() {
  const box = $('#dj'), g = G(); if (S.view !== 'dj') { djSig = ''; return; }
  const sigD = JSON.stringify([S.sid, djUnlocked(), members(g).length, g?.dj, S.listening]);
  if (sigD === djSig && box.querySelector('.stage,.lock')) return; djSig = sigD;
  if (!g) { box.innerHTML = ''; return; }
  if (!djUnlocked()) { const n = members(g).length; box.innerHTML = `<div class="lock"><svg width="48" height="48" viewBox="0 0 24 24" fill="none" stroke="var(--acc)" stroke-width="2"><rect x="4" y="10" width="16" height="11" rx="3"/><path d="M8 10V7a4 4 0 0 1 8 0v3"/></svg>
  <h2>DJ Pandi se activa con 3 miembros</h2><p>Sois ${n}. Invita a ${3 - n === 1 ? 'una persona más' : (3 - n) + ' personas más'} con el código de la pandilla y la música se desbloquea sola.</p>
  <div class="dots">${[0, 1, 2].map(i => `<i class="${i < n ? 'f' : ''}"></i>`).join('')}</div><button class="btn" id="inviteBtn" style="margin-top:18px">Ver código para invitar</button></div>`; return; }
  const d = g.dj || {}, cur = d.cur, q = d.queue || [];
  box.innerHTML = `<div class="stage">
 <div class="now"><small>${cur ? (d.paused ? 'En pausa' : 'Sonando para toda la pandilla') : 'Nada sonando'}</small>
  <h2>${cur ? esc(cur.title) : 'Elige una emisora'}</h2>
  ${cur ? `<span style="opacity:.85">Puesta por ${esc(nameOf(cur.by))}</span>` : ''}
  <div class="eq">${'<i></i>'.repeat(24)}</div>
  ${cur ? `<div><div class="bar"><i class="pbar"></i></div><div class="tm"><span id="tNow">${fmt(elapsed(d))}</span><span>${fmt(cur.dur)}</span></div></div>` : ''}
  <div class="ctr"><button class="btn" id="listen">${S.listening ? 'Dejar de escuchar' : 'Escuchar'}</button>${cur ? `<button id="djPause">${d.paused ? 'Reanudar' : 'Pausar'}</button><button id="djSkip">Saltar</button>` : ''}
  <label>Volumen <input type="range" id="vol" min="0" max="1" step="0.05" value="${S.vol}"></label></div>
 </div>
 <div style="display:grid;gap:16px;align-content:start">
  <div class="box"><h3>Emisoras de DJ Pandi</h3><div class="sts">${Object.entries(STATIONS).map(([k, s]) => `<div class="st"><span class="sw" style="background:${s.color}"></span><div><b>${esc(s.name)}</b><span>${esc(s.desc)} · ${s.bpm} bpm</span></div><button data-st="${k}" data-now="1">Poner</button><button data-st="${k}">Cola</button></div>`).join('')}</div>
   <p class="note">Música creada al momento por Pandi: no hace falta YouTube ni Spotify.</p></div>
  <div class="box"><h3>Cola (${q.length})</h3>${q.length ? q.map((t, i) => `<div class="q"><em>${i + 1}</em><span>${esc(t.title)}</span><em>${fmt(t.dur)}</em><button data-rm="${i}" aria-label="Quitar">✕</button></div>`).join('') : '<p class="note">Vacía. Lo que añadas sonará después de lo actual.</p>'}</div>
 </div></div>`;
  $('#vol').oninput = e => { S.vol = +e.target.value; ls.set('nido.vol', S.vol); if (E.master) E.master.gain.value = S.vol; };
}
function renderMini() {
  const d = G()?.dj, box = $('#miniDJ');
  if (!d?.cur || !djUnlocked()) { box.innerHTML = ''; return; }
  box.innerHTML = `<div class="mini"><small>DJ PANDI</small><p>${esc(d.cur.title)}</p><div class="bar" style="margin-bottom:10px;background:rgba(255,255,255,.25)"><i class="pbar"></i></div><button id="miniListen">${S.listening ? 'Silenciar' : 'Escuchar'}</button></div>`;
}

/* ---------- DJ Nido: motor de emisoras ---------- */
const E={ctx:null,master:null,out:null,timer:null,key:null,seed:0,an:null};
function ctx(){if(!E.ctx){const C=window.AudioContext||window.webkitAudioContext;E.ctx=new C();E.master=E.ctx.createGain();E.master.gain.value=S.vol;
 E.an=E.ctx.createAnalyser();E.an.fftSize=64;const comp=E.ctx.createDynamicsCompressor();E.master.connect(comp);comp.connect(E.an);E.an.connect(E.ctx.destination);
 const b=E.ctx.createBuffer(1,E.ctx.sampleRate*2,E.ctx.sampleRate),d=b.getChannelData(0);for(let i=0;i<d.length;i++)d[i]=Math.random()*2-1;E.noise=b}
 return E.ctx}
const hz=m=>440*2**((m-69)/12);
function R(n,salt){let x=(n*374761393+salt*668265263+E.seed*2246822519)|0;x=Math.imul(x^(x>>>13),1274126177);return((x^(x>>>16))>>>0)/4294967296}
function tone(t,m,d,o={}){const{type='triangle',g=.1,a=.01,r=.3,cut=2400,det=0}=o;const c=E.ctx,os=c.createOscillator(),v=c.createGain(),f=c.createBiquadFilter();
 os.type=type;os.frequency.value=hz(m);os.detune.value=det;f.type='lowpass';f.frequency.value=cut;v.gain.setValueAtTime(0,t);v.gain.linearRampToValueAtTime(g,t+a);v.gain.setTargetAtTime(0,t+d,r/3);
 os.connect(f);f.connect(v);v.connect(E.out);os.start(t);os.stop(t+d+r*2+.1)}
function kick(t,g=.9){const c=E.ctx,o=c.createOscillator(),v=c.createGain();o.frequency.setValueAtTime(140,t);o.frequency.exponentialRampToValueAtTime(42,t+.12);v.gain.setValueAtTime(g,t);v.gain.exponentialRampToValueAtTime(.001,t+.35);o.connect(v);v.connect(E.out);o.start(t);o.stop(t+.4)}
function hiss(t,d,g,type,freq){const c=E.ctx,s=c.createBufferSource(),f=c.createBiquadFilter(),v=c.createGain();s.buffer=E.noise;f.type=type;f.frequency.value=freq;v.gain.setValueAtTime(g,t);v.gain.exponentialRampToValueAtTime(.001,t+d);s.connect(f);f.connect(v);v.connect(E.out);s.start(t,Math.random()*1.5);s.stop(t+d+.02)}
const STATIONS={
 lofi:{name:'Lo-fi de sobremesa',desc:'Beats suaves para charlar',color:'#c4862a',bpm:76,prog:[[53,57,60,64],[50,53,57,60],[55,58,62,65],[48,52,55,59]],
  play(n,t,s){const st=n%16,ch=this.prog[((n>>4)+E.seed)%4];if(st%2)t+=s*.18;
   if(st===0||st===10||(st===7&&R(n,1)<.4))kick(t,.8);if(st===4||st===12)hiss(t,.18,.3,'bandpass',1800);if(st%2===0)hiss(t,.05,st%4?.06:.1,'highpass',7000);
   if(st===0)ch.forEach((m,i)=>tone(t+i*.012,m,s*14,{g:.045,a:.04,r:1.2,cut:1400,det:R(n,i)*10-5}));
   if(st===0||st===8)tone(t,ch[0]-12,s*6,{type:'sine',g:.22,r:.2,cut:600});
   if(st%2===0&&R(n,7)<.28)tone(t,ch[Math.floor(R(n,9)*4)]+12,s*2,{type:'sine',g:.07,r:.5,cut:3000})}},
 synth:{name:'Neón nocturno',desc:'Synthwave con ritmo',color:'#c43d78',bpm:104,prog:[[57,60,64],[53,57,60],[48,52,55],[55,59,62]],
  play(n,t,s){const st=n%16,ch=this.prog[((n>>4)+E.seed)%4];
   if(st%4===0)kick(t,1);if(st===4||st===12)hiss(t,.22,.35,'bandpass',1200);if(st%2)hiss(t,.04,.06,'highpass',8000);
   tone(t,ch[st%3]+12+(st%6<3?0:12),s*.9,{type:'sawtooth',g:.03,r:.08,cut:1800+1200*Math.sin(n/24)});
   if(st%2===0)tone(t,ch[0]-24,s*1.6,{type:'square',g:.05,r:.06,cut:500});
   if(st===0)ch.forEach(m=>tone(t,m,s*15,{type:'sawtooth',g:.016,a:.3,r:.8,cut:900,det:7}))}},
 piano:{name:'Piano de lluvia',desc:'Tranquilo, para estudiar',color:'#3d6bc4',bpm:64,prog:[[48,55,60,64],[43,55,59,62],[45,52,57,60],[41,53,57,60]],
  play(n,t,s){const st=n%16,ch=this.prog[((n>>4)+E.seed)%4];
   if(st===0)tone(t,ch[0]-12,s*14,{type:'sine',g:.16,r:1.5,cut:500});
   if(st%4===0)tone(t,ch[1+((st>>2)%3)],s*4,{g:.08,a:.005,r:1.6,cut:1800});
   if(st%2===0&&R(n,5)<.35)tone(t,ch[1+Math.floor(R(n,6)*3)]+12,s*3,{g:.06,a:.005,r:1.8,cut:2600});
   if(R(n,11)<.25)hiss(t,.03,.02,'highpass',9000)}}
};
const STATION_LEN=180;
function stationStart(key,seed,offset){
 stationStop();const c=ctx();const st=STATIONS[key];if(!st)return;
 E.key=key;E.seed=seed|0;E.out=c.createGain();E.out.connect(E.master);
 const step=60/st.bpm/4,t0=c.currentTime+.08;let n=Math.max(0,Math.ceil(offset/step));
 const tick=()=>{const h=c.currentTime+.3;for(;;){const t=t0+n*step-offset;if(t>h)break;if(t>=c.currentTime-.02)try{st.play(n,t,step)}catch(e){}n++}};
 tick();E.timer=setInterval(tick,60);
}
function stationStop(){clearInterval(E.timer);E.timer=null;if(E.out){const o=E.out;try{o.gain.setTargetAtTime(0,E.ctx.currentTime,.05)}catch(e){}setTimeout(()=>o.disconnect(),500);E.out=null}E.key=null}



// Al minimizar: libera la lista interna de eventos ya vistos (no cambia nada de lo que ves)
window.__nidoTrim = () => {
  for (const set of Object.values(Pool.seenBy)) set.clear();
  msgSig = ''; djSig = '';
};
/* ================= Arranque ================= */
Pool.start(); netChanged(); setAuthMode('login');
(async () => {
  let saved = null;
  try { saved = NV.loadSecret ? JSON.parse(await NV.loadSecret() || 'null') : null; } catch (e) {}
  if (saved && /^[0-9a-f]{64}$/.test(saved.sk || '') && USER_RE.test(saved.user || '')) {
    $('#aUser').value = saved.user;
    $('#netAuth').textContent = 'Entrando con tu sesión guardada…';
    await startSession(NT.hexToBytes(saved.sk), saved.user, false, [], false);
    fetchProfiles([S.pk], 6000).then(evs => { evs.forEach(takeProfile); renderAll(); });
  } else { $('#aUser').focus(); }
})();
}
