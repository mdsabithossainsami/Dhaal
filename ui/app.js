'use strict';
const call = (cmd, args) => window.__TAURI__.core.invoke(cmd, args);
const $ = id => document.getElementById(id);
const KINDS = ['tracker', 'ad', 'annoyance', 'malware'];
const FIELD = { tracker: 'trackers', ad: 'ads', annoyance: 'annoyances', malware: 'malware' };

const calm = matchMedia('(prefers-reduced-motion: reduce)');
let S = null, page = 'home', range = 'today', table = false, query = '', lastSeq = 0, feed = [], frozen = false, lastChart = '', draft = null, theStage = null, later = false, laterCert = false, laterIn = false;

// ---- words, numbers, elements
const bn = () => !!S && S.lang === 'bn';
const loc = () => bn() ? 'bn-BD' : 'en-US';
const t = (k, ...a) => (S && S.linux && LINUX[k] || WORDS[k])[bn() ? 1 : 0].replace(/\{(\d)\}/g, (_, i) => a[i]);
const n = x => Number(x).toLocaleString(loc());
const caught = r => r.ads + r.trackers + r.malware + r.annoyances;

/// Names of apps and servers come from outside, so everything goes in as text, never as HTML.
function h(tag, props, ...kids) {
  const [name, ...cls] = tag.split('.');
  const e = document.createElement(name || 'div');
  if (cls.length) e.className = cls.join(' ');
  for (const [k, v] of Object.entries(props || {})) {
    if (v === undefined || v === null || v === false) continue;
    if (k.startsWith('on')) e.addEventListener(k.slice(2), v);
    else if (k === 'width') e.style.width = v;
    else if (k in e && typeof v !== 'string') e[k] = v;
    else e.setAttribute(k, v === true ? '' : v);
  }
  e.append(...kids.flat().filter(x => x !== null && x !== undefined && x !== false));
  return e;
}
const s = svg;

const icons = new Map();
function icon(path, name) {
  const spot = h('span.noicon', { 'aria-hidden': 'true' }, (name || '?').trim().slice(0, 1).toUpperCase());
  const put = url => { if (url) spot.replaceWith(h('img', { src: url, alt: '' })); };
  if (!path) return spot;
  const known = icons.get(path);
  if (typeof known === 'string') return h('img', { src: known, alt: '' });
  const ask = known || call('icon', { path }).then(u => { icons.set(path, u || Promise.resolve(null)); return u; }).catch(() => null);
  if (!known) icons.set(path, ask);
  ask.then(put);
  return spot;
}

/// a.b.example.com -> example.com, a.example.com.bd -> example.com.bd
function site(host) { const p = host.split('.'); return p.slice(p.length > 2 && p.at(-1).length === 2 && p.at(-2).length <= 3 ? -3 : -2).join('.'); }

let toastTimer;
function toast(text) { const e = $('toast'); e.textContent = text; e.classList.add('on'); clearTimeout(toastTimer); toastTimer = setTimeout(() => e.classList.remove('on'), 3200); }

function ago(sec) {
  if (!sec) return '';
  const d = Math.max(0, S.now - sec), f = new Intl.RelativeTimeFormat(loc(), { numeric: 'auto' });
  return d < 3600 ? f.format(-Math.floor(d / 60), 'minute') : d < 86400 ? f.format(-Math.floor(d / 3600), 'hour') : f.format(-Math.floor(d / 86400), 'day');
}
const clock = sec => new Date(sec * 1000).toLocaleTimeString(loc(), { hour: 'numeric', minute: '2-digit', second: '2-digit' });

// ---- talking to the app
async function refresh() { S = await call('state'); document.documentElement.lang = bn() ? 'bn' : 'en'; document.title = t('brand'); dress(); }

const THEMES = ['auto', 'aurora', 'frost', 'dusk', 'ember', 'midnight', 'daylight'];
const light = matchMedia('(prefers-color-scheme: light)');
const themeOf = k => k === 'auto' ? (light.matches ? 'frost' : 'aurora') : THEMES.includes(k) ? k : 'aurora';
function dress() {
  const root = document.documentElement, now = themeOf(S.theme);
  if (root.dataset.theme === now && root.dataset.ready) return;
  root.dataset.theme = now; root.dataset.ready = '1';
  const css = getComputedStyle(root), [r, g, b] = css.getPropertyValue('--caption').trim().match(/[0-9a-f]{2}/gi).map(x => parseInt(x, 16));
  call('caption', { colour: b << 16 | g << 8 | r, dark: css.colorScheme !== 'light' }).catch(() => {});
}
light.addEventListener('change', () => S && dress());

/// Keeps what is really new: two questions may be on their way at once.
function take(events) {
  const more = events.filter(e => e.seq > lastSeq);
  if (more.length) { lastSeq = more[more.length - 1].seq; feed = [...more.slice().reverse(), ...feed].slice(0, 200); }
  return more;
}
const pull = async () => take(await call('live', { after: lastSeq }));

/// Catches for the wheel. Tries that repeat without end turn it only if the user likes.
let again = 0;
function fly(events) {
  const last = events.findLast(e => e.again);
  if (last) again = last.time;
  theStage?.caught(S.wheel_repeats ? events : events.filter(e => !e.again));
}
/// The switch for that also stands beside the wheel, as long as it makes a difference.
function showAgain() {
  const box = $('again');
  if (box) keep(box, JSON.stringify([!S.wheel_repeats || S.now - again < 120, S.wheel_repeats, S.lang]), () => !S.wheel_repeats || S.now - again < 120 ? [sw(S.wheel_repeats, t('wheel_rep'), v => set('wheel_repeats', v)), h('span.small.dim', { title: t('wheel_rep_sub') }, t('wheel_rep'))] : []);
}

/// The three numbers on top. An older answer that arrives late never puts them back.
let newest = -1, newestOf = '';
function showTotal(o, of, quiet) {
  const box = $('total');
  if (!box || of !== range || newestOf === of && o.seq < newest) return;
  roll(box, o.totals.blocked, newestOf === of && !quiet);
  newest = o.seq; newestOf = of;
  const life = t('life', n(o.life.blocked), dateOf(o.life.since));
  box.parentElement.title = (o.totals.requests ? t('blocked_of', n(o.totals.requests), n(Math.round(o.totals.blocked / o.totals.requests * 100))) + ' · ' : '') + life;
  showSaved(o);
}

/// Lets a number run up to its new value instead of jumping there.
function roll(box, to, gently) {
  const from = box.shown ?? to, set = v => { box.shown = v; const s = n(v); if (box.textContent !== s) box.textContent = s; };
  cancelAnimationFrame(box.run);
  if (!gently || to <= from || document.hidden || calm.matches) return set(to);
  let start = 0;
  const step = now => {
    start ||= now;
    const f = Math.min(1, (now - start) / 420);
    set(Math.round(from + (to - from) * (1 - (1 - f) ** 3)));
    if (f < 1) box.run = requestAnimationFrame(step);
  };
  box.run = requestAnimationFrame(step);
}

/// Sizes and times are estimates, so they are given in round numbers.
const round = x => (x < 10 ? Math.round(x * 10) / 10 : Math.round(x)).toLocaleString(loc());
const size = b => b < 1e6 ? t('u_kb', round(b / 1e3)) : b < 1e9 ? t('u_mb', round(b / 1e6)) : t('u_gb', round(b / 1e9));
function lasted(ms) {
  const s = Math.round(ms / 1000), m = Math.round(s / 60);
  return s < 60 ? t('u_s', n(s)) : m < 60 ? t('u_m', n(m)) : m % 60 ? t('u_hm', n(Math.floor(m / 60)), n(m % 60)) : t('u_h', n(m / 60));
}
const dateOf = sec => new Date(sec * 1000).toLocaleDateString(loc(), { day: 'numeric', month: 'short', year: 'numeric' });
/// The same two as a number and a unit of its own, for the big ones.
const tenth = x => (x < 100 ? Math.round(x * 10) / 10 : Math.round(x));
const bigSize = b => b < 1e6 ? [tenth(b / 1e3), 'KB'] : b < 1e9 ? [tenth(b / 1e6), 'MB'] : [tenth(b / 1e9), 'GB'];
function bigTime(ms) {
  const s = Math.round(ms / 1000), m = Math.round(s / 60), [v, k] = s < 60 ? [s, 'second'] : m < 60 ? [m, 'minute'] : [tenth(m / 60), 'hour'];
  return [v, t(k + (v === 1 ? '' : 's'))];
}
let savedSince = 0;
function showSaved(o) {
  if (o.saved_since) savedSince = o.saved_since;
  const note = t('saved_life', dateOf(savedSince), size(o.saved_all.bytes), lasted(o.saved_all.ms)) + '\n' + t('saved_note');
  for (const [id, [v, unit]] of [['data', bigSize(o.saved.bytes)], ['time', bigTime(o.saved.ms)]]) {
    const box = $(id);
    if (!box) continue;
    keep(box, v + unit + S.lang, () => [n(v), h('small', {}, unit)]);
    box.parentElement.title = note;
  }
}
function statsCard() {
  const part = (id, label) => h('div', {}, h('b', { id }), h('span', {}, t(label)));
  return h('section.card.stats', { 'aria-label': t('stats') }, h('div.head', {}, h('h2', {}, t('stats')), h('span.small.dim', {}, t('stats_note'))), h('div.trio', {}, part('total', 'stats_blocked'), part('data', 'stats_data'), part('time', 'stats_time')));
}

/// A long history takes longer to add up. Then it is asked for less often, so that the window stays quick.
let cost = 0;
async function overview(of) { const t0 = performance.now(); try { return await call('overview', of); } finally { cost = Math.min(5000, performance.now() - t0); } }

/// Something was blocked this moment: the number follows at once, lists and charts within a second.
let asking = false, askAgain = false, drawSoon = 0;
async function news(e) {
  if (!S || document.hidden) return;
  // Only tries that repeat without end, and the user wants them counted and no more: the regular look at the lists will do.
  const quiet = e.detail === true;
  if (!drawSoon && !quiet) drawSoon = setTimeout(() => { drawSoon = 0; draw().catch(console.error); }, page === 'live' ? 0 : Math.max(1000, cost * 6));
  if (page !== 'home') return;
  if (asking) { askAgain = true; return; }
  asking = true;
  try {
    do {
      askAgain = false;
      const of = range, first = !lastSeq, p = await call('pulse', { since: span().since, after: lastSeq }), more = take(p.events);
      if (page !== 'home') break;
      if (!first) fly(more);
      showTotal(p, of, quiet);
    } while (askAgain);
  } catch (e) { console.error(e); } finally { asking = false; }
}
addEventListener('caught', news);
document.addEventListener('visibilitychange', news);

async function set(k, v) {
  try { await call('change', { change: { k, v } }); }
  catch (e) { toast(e === 'bad-site' ? t('bad_site') : t('failed', e)); return false; }
  finally { await refresh(); menu(); draw(); }
  return true;
}

async function addCertificate() {
  try { await call('trust'); toast(t('cert_ok')); }
  catch (e) { toast(e === 'declined' ? t('cert_no') : t('failed', e)); }
  await refresh();
  return S.https && S.trusted;
}

function span() {
  const d = new Date(); d.setHours(0, 0, 0, 0);
  const days = { today: 1, week: 7, month: 30, all: 90 }[range];
  d.setDate(d.getDate() - days + 1);
  const since = Math.floor(d / 1000);
  return { since, step: days === 1 ? 3600 : 86400, count: days === 1 ? 24 : days };
}

// ---- side menu
const GLYPH = {
  home: 'M4 11 12 4l8 7v8a1 1 0 0 1-1 1h-4v-6H9v6H5a1 1 0 0 1-1-1z', apps: 'M4 4h7v7H4zM13 4h7v7h-7zM4 13h7v7H4zM13 13h7v7h-7z', websites: 'M12 3a9 9 0 1 0 0 18 9 9 0 0 0 0-18zM3.5 12h17M12 3c-5 5.5-5 12.5 0 18M12 3c5 5.5 5 12.5 0 18',
  live: 'M3 12h4l3-8 4 16 3-8h4', history: 'M5 6h14a1 1 0 0 1 1 1v12a1 1 0 0 1-1 1H5a1 1 0 0 1-1-1V7a1 1 0 0 1 1-1zM4 10.5h16M8 3.5V7M16 3.5V7M8 14h3M8 17h6',
  filters: 'M4 5h16l-6.5 8v6l-3-1.8V13z', settings: 'M4 7h10M18 7h2M4 17h2M10 17h10M14 4.8v4.4M6.5 14.8v4.4', about: 'M12 3a9 9 0 1 0 0 18 9 9 0 0 0 0-18zM12 11v5.5M12 7.6v.1',
};
function menu() {
  const l = S.lists;
  $('nav').replaceChildren(
    h('div.brand', {}, emblem(up()), t('brand')),
    ...Object.keys(GLYPH).map(p => h('button', { 'aria-current': page === p ? 'page' : null, onclick: () => go(p) }, s('svg', { class: 'i', viewBox: '0 0 24 24', 'aria-hidden': 'true' }, s('path', { d: GLYPH[p] })), t(p))),
    h('div.foot', {}, l.updating ? t('updating') : l.ready ? h('div', {}, h('div', {}, t('rules', n(l.rules))), h('div', {}, t('updated', ago(l.updated)))) : null));
}
function go(p) { page = p; query = ''; lastChart = ''; menu(); const m = $('main'); m.classList.remove('enter'); void m.offsetWidth; m.classList.add('enter'); m.replaceChildren(); $('scroll').scrollTop = 0; draw(true); }

/// Lines on top of every page: things that wait for the user.
function alerts() {
  const power = S.onboarded && !(S.https && S.trusted) && !later, u = S.update.ready ? S.update.version : null;
  keep($('alerts'), JSON.stringify([power, u, S.renew, S.lang, S.linux && S.linux.session && !laterIn]), () => [
    power && h('section.glass.alert.power', { role: 'status' }, h('div', {}, h('h2', {}, t('power')), h('p', {}, t('power_sub'))), h('button.btn', { onclick: () => { later = true; alerts(); } }, t('later')), h('button.btn.main', { onclick: permit }, t('ok'))),
    S.linux && S.linux.session && !laterIn && h('section.glass.alert', { role: 'status' }, h('div', {}, h('h2', {}, t('lx_in')), h('p', {}, t('lx_in_sub'))), h('button.btn', { onclick: () => { laterIn = true; alerts(); } }, t('ok_seen'))),
    S.renew && !laterCert && h('section.glass.alert', { role: 'status' }, h('div', {}, h('h2', {}, t('renew')), h('p', {}, t('renew_sub'))), h('button.btn', { onclick: () => { laterCert = true; $('alerts').dataset.key = ''; alerts(); } }, t('later')), h('button.btn.main', { onclick: renew }, t('renew_go'))),
    u && h('section.glass.alert', { role: 'status' }, h('div', {}, h('h2', {}, t('up_ready', u)), h('p', {}, t('up_ready_sub'))), h('button.btn.main', { onclick: installUpdate }, t('up_install'))),
  ].filter(Boolean));
}
async function renew(e) {
  e.target.disabled = true;
  try { await call('renew'); toast(t('renewed')); } catch (x) { toast(x === 'declined' ? t('cert_no') : t('failed', x)); }
  e.target.disabled = false;
  await refresh(); alerts();
}
async function installUpdate() { try { await call('install_update'); toast(t('up_going')); } catch (e) { toast(t('failed', e)); } }

const paused = () => S.enabled && S.paused_until > S.now;
const up = () => S.enabled && S.onboarded && S.connected && !paused();

// ---- overview
/// The one thing worth saying about the shield right now, worst first.
function standing() {
  if (!S.enabled) return ['off', t('off_sub'), [['main', 'turn_on', () => set('enabled', true)]]];
  if (paused()) return ['paused', t('paused_sub', n(Math.ceil((S.paused_until - S.now) / 60))), [['main', 'resume', () => set('pause', 0)]]];
  if (!S.connected) return ['lost', t('lost_sub'), [['main', 'join', async () => { try { await call('reconnect'); } catch (e) { toast(t('failed', e)); } await refresh(); draw(); }]]];
  if (!S.lists.ready && !S.lists.updating && S.lists.error) return ['nolist', t('nolist_sub'), [['main', 'again', update]]];
  if (!S.lists.ready) return ['wait', t('wait_sub'), []];
  const more = [['', 'pause', () => set('pause', 15)], ['', 'turn_off', () => set('enabled', false)]];
  if (!S.https || !S.trusted) return ['part', t('part_sub'), [['main', 'full', permit], ...more]];
  return ['on', t('on_sub'), more];
}

function hero() {
  const [key, sub, acts] = standing();
  const on = S.enabled && !paused(), good = key === 'on';
  const box = h('button.stage', { role: 'switch', 'aria-checked': String(on), 'aria-label': t('brand'), title: t(on ? 'turn_off' : 'turn_on'), onclick: () => paused() ? set('pause', 0) : set('enabled', !S.enabled) });
  theStage = stage(box, up(), () => !S.wheel_repeats);
  return h('section.card.hero', {}, box,
    h('div', {}, h('div.state' + (good ? '.good' : '.warn'), {}, h('i'), t(good ? 's_on' : on ? 's_part' : 's_off')), h('h1', {}, t(key)), h('p', {}, sub), h('div.row', {}, acts.map(([c, k, f]) => h('button.btn' + (c && '.' + c), { onclick: f }, t(k)))), h('div.row.again', { id: 'again' })));
}

const seg = (items, now, pick) => h('div.seg', { role: 'group' }, items.map(([k, label]) => h('button', { 'aria-pressed': String(k === now), onclick: () => pick(k) }, label)));
const ranges = () => seg(['today', 'week', 'month', 'all'].map(k => [k, t(k)]), range, r => { range = r; lastChart = ''; draw(true); });

function columns(o) {
  const { since, step, count } = span(), by = new Map(o.series.map(b => [Math.round((b.at - since) / step), b]));
  const zero = { ads: 0, trackers: 0, annoyances: 0, malware: 0 };
  return Array.from({ length: count }, (_, i) => {
    const at = new Date((since + i * step) * 1000);
    const label = step === 3600 ? at.toLocaleTimeString(loc(), { hour: 'numeric' }) : at.toLocaleDateString(loc(), { day: 'numeric', month: 'short' });
    return { label, ...(by.get(i) || zero) };
  });
}

function nice(max) {
  if (max <= 4) return 4;
  const p = 10 ** Math.floor(Math.log10(max));
  return [1, 2, 4, 5, 8, 10].map(m => m * p).find(v => v >= max);
}

function chart(cols, width) {
  const H = 256, left = 44, bottom = 26, top = 8, inner = H - bottom - top, max = nice(Math.max(...cols.map(caught)));
  const w = (width - left) / cols.length, bar = Math.min(24, w * 0.62);
  const y = v => top + inner - v / max * inner;
  const grid = [0, .5, 1].map(f => [s('line', { class: 'grid', x1: left, x2: width, y1: y(max * f), y2: y(max * f) }), s('text', { x: left - 9, y: y(max * f) + 4, 'text-anchor': 'end' }, n(max * f))]).flat();
  const every = Math.ceil(cols.length / (cols.length > 24 ? 6 : 8));
  const bars = cols.map((c, i) => {
    const x = left + i * w + (w - bar) / 2, parts = [];
    let sum = 0;
    const last = [...KINDS].reverse().find(k => c[FIELD[k]]);
    for (const k of KINDS) {
      const v = c[FIELD[k]];
      if (!v) continue;
      const base = y(sum) - (sum ? 2 : 0), tip = Math.min(y(sum + v), base - 1);
      const r = k === last ? Math.min(4, base - tip, bar / 2) : 0;
      parts.push(s('path', { class: k, d: `M${x} ${base}V${tip + r}q0 ${-r} ${r} ${-r}h${bar - 2 * r}q${r} 0 ${r} ${r}V${base}Z` }));
      sum += v;
    }
    return s('g', { onpointermove: e => showTip(e, c), onpointerleave: () => { $('tip').hidden = true; } },
      s('rect', { class: 'hit', x: left + i * w, y: top, width: w, height: inner }), ...parts,
      i % every === 0 ? s('text', { x: left + i * w + w / 2, y: H - 7, 'text-anchor': 'middle' }, c.label) : null);
  });
  return s('svg', { class: 'chart', viewBox: `0 0 ${width} ${H}`, role: 'img', 'aria-label': t('over_time') }, ...grid, ...bars);
}

function showTip(e, c) {
  const tip = $('tip');
  tip.replaceChildren(h('b', {}, c.label), ...KINDS.filter(k => c[FIELD[k]]).map(k => h('div', {}, h('span.dot.' + k), h('span', {}, t(k)), h('span', {}, n(c[FIELD[k]])))), caught(c) ? '' : n(0));
  tip.hidden = false;
  const b = tip.getBoundingClientRect();
  tip.style.left = Math.min(innerWidth - b.width - 8, e.clientX + 14) + 'px';
  tip.style.top = Math.max(8, e.clientY - b.height - 12) + 'px';
}

function drawHistory(o) {
  const box = $('history');
  if (!box) return;
  const cols = columns(o), key = JSON.stringify([cols, table, box.clientWidth, S.lang]);
  if (key === lastChart) return;
  lastChart = key;
  const shown = KINDS.filter(k => k === 'tracker' || k === 'ad' || o.totals[FIELD[k]]);
  const legend = h('div.legend', {}, shown.map(k => h('div', {}, h('i.dot.' + k), h('b', {}, n(o.totals[FIELD[k]])), h('span', {}, t(k)))));
  const body = table
    ? h('table', {}, h('thead', {}, h('tr', {}, h('th', {}, t('time')), shown.map(k => h('th.num', {}, t(k))))), h('tbody', {}, cols.filter(caught).map(c => h('tr', {}, h('td', {}, c.label), shown.map(k => h('td.num', {}, n(c[FIELD[k]])))))))
    : chart(cols, box.clientWidth);
  box.replaceChildren(legend, body);
}

function appItem(a, max) {
  const c = caught(a);
  return h('button.item', { onclick: () => openApp(a) }, icon(a.path, a.name), h('span.name', {}, a.name),
    h('span.val', {}, t('n_sent', n(c)), h('b', {}, t('n_blocked', n(a.blocked)))), h('div.bar', {}, h('i', { width: c / max * 100 + '%' })));
}
const siteItem = (a, max) => h('div.item', {}, icon(null, a.site), h('span.name.pick', {}, a.site), h('span.val', {}, h('b', {}, n(a.ads)), ' ' + t('w_ads') + ' · ', h('b', {}, n(a.trackers)), ' ' + t('w_trackers')), h('div.bar', {}, h('i', { width: caught(a) / max * 100 + '%' })));

function companies(o) {
  const by = new Map();
  for (const x of o.hosts) { const who = x.company || site(x.host); by.set(who, (by.get(who) || 0) + x.seen); }
  return [...by].sort((a, b) => b[1] - a[1]);
}
const companyItem = ([name, v], max) => h('div.item.co', {}, h('span.name', { title: name }, name), h('span.val', {}, h('b', {}, n(v))), h('div.bar', {}, h('i', { width: v / max * 100 + '%' })));

/// Who sends the most ads and who tracks the most, in five small cards.
function summary(o) {
  const top = (list, f) => list.reduce((m, x) => x[f] > (m ? m[f] : 0) ? x : m, null), co = companies(o)[0];
  const card = (label, mark, name, count) => h('div', {}, h('span.dim.small', {}, t(label)), name ? h('div.who', {}, mark, h('span', { title: name }, name)) : h('div.dim', {}, t('nobody')), name ? h('span.small', {}, count) : null);
  const app = (label, f, w) => { const a = top(o.apps, f); return a ? card(label, icon(a.path, a.name), a.name, n(a[f]) + ' ' + t(w)) : card(label); };
  const web = (label, f, w) => { const a = top(o.sites, f); return a ? card(label, icon(null, a.site), a.site, n(a[f]) + ' ' + t(w)) : card(label); };
  return h('div.sum', {}, app('sum_app_ad', 'ads', 'w_ads'), app('sum_app_tr', 'trackers', 'w_trackers'), web('sum_web_ad', 'ads', 'w_ads'), web('sum_web_tr', 'trackers', 'w_trackers'),
    co ? card('sum_co', icon(null, co[0]), co[0], t('times', n(co[1]))) : card('sum_co'));
}
const summaryCard = () => h('section.card', {}, h('div.head', {}, h('div', {}, h('h2', {}, t('summary')), h('p.dim.small', {}, t('summary_sub')))), h('div', { id: 'sum' }));
const drawSummary = o => keep($('sum'), JSON.stringify([o.apps.map(a => [a.id, a.ads, a.trackers]), o.sites.slice(0, 40), companies(o)[0], S.lang]), () => [summary(o)]);

/// Without the apps that the user does not want to see here.
const shown = o => ({ ...o, apps: o.apps.filter(a => !a.quiet) });

async function home(fresh) {
  if (fresh || !$('history')) {
    // The shield itself stays, so that its flower does not start over.
    const shield = $('hero') || h('div', { id: 'hero' });
    $('main').replaceChildren(h('div.page', {},
      h('div.top', {}, h('h1', {}, t('home')), ranges()),
      h('div', { id: 'notes', hidden: true }), statsCard(), shield,
      h('div.two', {},
        h('section.card', {}, h('div.head', {}, h('h2', {}, t('over_time')), h('button.link', { onclick: () => { table = !table; lastChart = ''; draw(true); } }, t(table ? 'as_chart' : 'as_table'))), h('div', { id: 'history' })),
        h('section.card', {}, h('div.head', {}, h('h2', {}, t('companies'))), h('div.items', { id: 'companies' }))),
      h('div.two.even', {},
        h('section.card', {}, h('div.head', {}, h('h2', {}, t('top_apps')), h('button.link', { onclick: () => go('apps') }, t('all_apps'))), h('div.items', { id: 'top' })),
        h('section.card', {}, h('div.head', {}, h('h2', {}, t('top_sites')), h('button.link', { onclick: () => go('websites') }, t('all_sites'))), h('div.items', { id: 'webs' }))),
      summaryCard()));
  }
  keep($('hero'), JSON.stringify([standing().slice(0, 2), S.lang, up(), themeOf(S.theme)]), () => [hero()]);
  notes();
  const first = !lastSeq, more = await pull();
  if (!first) fly(more);
  showAgain();
  const of = range, o = shown(await overview(span()));
  if (page !== 'home' || of !== range || !$('total')) return;
  showTotal(o, of);
  drawHistory(o);
  const list = (id, items, make, size) => { const some = items.slice(0, 6); keep($(id), JSON.stringify([some, S.lang]), () => some.length ? some.map(x => make(x, size(some[0]))) : [h('p.empty', {}, t('none_yet'))]); };
  list('companies', companies(o), companyItem, c => c[1]);
  list('top', o.apps.filter(caught), appItem, caught);
  list('webs', o.sites, siteItem, caught);
  drawSummary(o);
}

/// Redraws only what changed, so buttons keep focus and hover.
function keep(box, key, make) { if (box.dataset.key === key) return; box.dataset.key = key; box.replaceChildren(...make()); }

function notes() {
  const box = $('notes'), list = S.https && S.trusted ? S.untrusting : [];
  box.hidden = !list.length;
  keep(box, JSON.stringify([list, S.lang]), () => list.map(b => h('section.card.note', {}, h('div', {}, h('h2', {}, t('ff', b.name)), h('p.host', {}, t('ff_sub'))), h('button.btn', { onclick: () => set('retry', b.id) }, t('done')))));
}

// ---- apps
async function apps(fresh) {
  if (fresh || !$('rows')) {
    const find = h('input', { type: 'search', placeholder: t('find_app'), 'aria-label': t('find_app'), oninput: e => { query = e.target.value.toLowerCase(); draw(); } });
    $('main').replaceChildren(h('div.page', {}, h('div.top', {}, h('h1', {}, t('apps')), h('div.row', {}, find, ranges())),
      h('section.card', {}, h('table', {}, h('thead', {}, h('tr', {}, h('th', {}, t('app')), ['tracker', 'ad', 'others', 'sent', 'blocked', 'requests'].map(k => h('th.num', {}, t(k))))), h('tbody', { id: 'rows' })))));
  }
  const o = await overview(span());
  if (page !== 'apps' || !$('rows')) return;
  const list = o.apps.filter(a => a.name.toLowerCase().includes(query));
  keep($('rows'), JSON.stringify([list, S.lang]), () => list.length ? list.map(a => h('tr', { tabindex: '0', onclick: () => openApp(a), onkeydown: e => { if (e.key === 'Enter') openApp(a); } },
    h('td', {}, h('div.who', {}, icon(a.path, a.name), h('span', { title: a.path }, a.name), a.quiet ? h('span.dim.small', {}, t('ct_badge')) : null)), h('td.num', {}, n(a.trackers)), h('td.num', {}, n(a.ads)), h('td.num', {}, n(a.annoyances + a.malware)), h('td.num', {}, n(caught(a))), h('td.num', {}, h('b', {}, n(a.blocked))), h('td.num.dim', {}, n(a.requests))))
    : [h('tr', {}, h('td.empty', { colSpan: 7 }, t(query ? 'no_match' : 'none_yet')))]);
}

async function websites(fresh) {
  if (fresh || !$('rows')) {
    const find = h('input', { type: 'search', placeholder: t('find_site'), 'aria-label': t('find_site'), value: query, oninput: e => { query = e.target.value.toLowerCase(); draw(); } });
    $('main').replaceChildren(h('div.page', {}, h('div.top', {}, h('div', {}, h('h1', {}, t('websites')), h('p.dim', {}, t('websites_sub'))), h('div.row', {}, find, ranges())),
      h('section.card', {}, S.sites_history ? h('table', {}, h('thead', {}, h('tr', {}, h('th', {}, t('website')), ['tracker', 'ad', 'others', 'blocked', 'shield'].map(k => h('th.num', {}, t(k))), h('th'))), h('tbody', { id: 'rows' }))
        : h('div.empty', { id: 'rows' }, h('p', {}, t('sites_hist_off')), h('br'), h('button.btn', { onclick: () => go('settings') }, t('settings'))))));
  }
  if (!S.sites_history) return;
  const o = await overview(span());
  if (page !== 'websites' || !$('rows')) return;
  const list = o.sites.filter(a => a.site.includes(query));
  keep($('rows'), JSON.stringify([list, S.sites_off, S.lang]), () => list.length ? list.map(a => h('tr', {},
    h('td', {}, h('div.who', {}, icon(null, a.site), h('span.pick', {}, a.site))), h('td.num', {}, n(a.trackers)), h('td.num', {}, n(a.ads)), h('td.num', {}, n(a.annoyances + a.malware)), h('td.num', {}, h('b', {}, n(a.blocked))),
    h('td.num', {}, sw(!S.sites_off.includes(a.site), t('shield') + ' ' + a.site, v => set('site', [a.site, !v]))),
    h('td.num.acts', {}, h('button.link', { 'aria-label': `${t('hide')} ${a.site}`, onclick: () => hideSite(a.site) }, t('hide')), h('button.link', { 'aria-label': `${t('reset')} ${a.site}`, onclick: () => resetSite(a.site) }, t('reset')))))
    : [h('tr', {}, h('td.empty', { colSpan: 7 }, t(query ? 'no_match' : 'none_yet')))]);
}

async function hideSite(s) { if (await set('hide', [s, true])) { feed = []; lastSeq = 0; toast(t('hidden_done', s)); draw(true); } }
async function resetSite(s) {
  if (!await ask(t('reset_q', s), t('reset_sub'), t('reset'))) return;
  try { await call('forget', { site: s }); toast(t('reset_done', s)); } catch (e) { toast(t('failed', e)); }
  draw(true);
}

// ---- history
let longRun = false;
async function days(fresh) {
  if (fresh || !$('rows')) {
    $('main').replaceChildren(h('div.page', {}, h('div.top', {}, h('div', {}, h('h1', {}, t('history')), h('p.dim', {}, t('history_sub'))), h('div.row', {}, h('button.btn', { id: 'whole' }, t('see_all')), seg([[false, t('month')], [true, t('all')]], longRun, v => { longRun = v; draw(true); }))),
      h('section.card', {}, h('table.days', {}, h('thead', {}, h('tr', {}, h('th', {}, t('day')), h('th'), ['tracker', 'ad', 'others', 'blocked'].map(k => h('th.num', {}, t(k))))), h('tbody', { id: 'rows' }))), summaryCard()));
  }
  const count = longRun ? 90 : 30, day = i => { const d = new Date(); d.setHours(0, 0, 0, 0); d.setDate(d.getDate() - i); return d; }, since = day(count - 1) / 1000;
  const o = shown(await overview({ since, step: 86400 }));
  if (page !== 'history' || !$('rows')) return;
  const by = new Map(o.series.map(b => [Math.round((b.at - since) / 86400), b])), list = [];
  for (let i = 0; i < count; i++) { const b = by.get(count - 1 - i); if (b && b.requests) list.push({ ...b, i }); }
  const max = Math.max(1, ...list.map(caught));
  $('whole').onclick = () => openDays(since, null, t(longRun ? 'all' : 'month'));
  keep($('rows'), JSON.stringify([list, S.lang]), () => list.length ? list.map(b => {
    const name = b.i < 2 ? t(b.i ? 'yesterday' : 'today') : day(b.i).toLocaleDateString(loc(), { weekday: 'short', day: 'numeric', month: 'short' });
    const open = () => openDays(day(b.i) / 1000, b.i ? day(b.i - 1) / 1000 : null, name);
    return h('tr', { tabindex: '0', onclick: open, onkeydown: e => { if (e.key === 'Enter') open(); } }, h('td.when', {}, name),
      h('td', {}, h('div.stack', { width: Math.max(2, caught(b) / max * 100) + '%' }, KINDS.filter(k => b[FIELD[k]]).map(k => h('i.' + k, { width: b[FIELD[k]] / caught(b) * 100 + '%' })))),
      h('td.num', {}, n(b.trackers)), h('td.num', {}, n(b.ads)), h('td.num', {}, n(b.annoyances + b.malware)), h('td.num', {}, h('b', {}, n(b.blocked))));
  }) : [h('tr', {}, h('td.empty', { colSpan: 6 }, t('none_yet')))]);
  drawSummary(o);
}

/// Everything known about one day, or about the whole time shown.
async function openDays(since, until, name) {
  const d = $('drawer'), o = shown(await call('overview', { since, until, step: 86400 })), apps = o.apps.filter(caught), co = companies(o);
  const part = (title, items) => items.length ? h('section', {}, h('h2', {}, title), h('div.items', {}, items)) : null;
  d.replaceChildren(...[
    h('div.top', {}, h('h1', {}, name), h('button.x', { 'aria-label': t('close'), onclick: () => d.close() }, '×')),
    h('div.stats3', {}, [['tracker', o.totals.trackers], ['ad', o.totals.ads], ['blocked', o.totals.blocked]].map(([k, v]) => h('div', {}, h('b', {}, n(v)), h('span.dim.small', {}, t(k))))),
    o.saved.bytes ? h('p.dim.gap', {}, t('saved_day', size(o.saved.bytes), lasted(o.saved.ms))) : null,
    part(t('apps'), apps.map(a => appItem(a, caught(apps[0])))), part(t('websites'), o.sites.slice(0, 60).map(a => siteItem(a, caught(o.sites[0])))),
    part(t('companies'), co.slice(0, 12).map(c => companyItem(c, co[0][1]))), o.hosts.length ? h('section', {}, h('h2', {}, t('servers')), servers(o.hosts)) : h('p.empty', {}, t('none_yet'))].filter(Boolean));
  if (!d.open) d.showModal();
  d.scrollTop = 0;
}
const servers = list => h('table', {}, h('tbody', {}, list.map(y => h('tr', {}, h('td', {}, h('div.host', {}, y.host), h('div.dim.small', {}, y.company || t('unknown_co'))), h('td', {}, h('span.kind.small', {}, h('i.dot.' + y.category), t(y.category))), h('td.num', {}, n(y.seen))))));

const inWords = sec => new Intl.NumberFormat(loc(), { style: 'unit', unitDisplay: 'long', ...(sec % 3600 === 0 ? { unit: 'hour' } : sec % 60 === 0 ? { unit: 'minute' } : { unit: 'second' }) }).format(sec % 3600 === 0 ? sec / 3600 : sec % 60 === 0 ? sec / 60 : sec);

/// How the tries of one app are counted when it does not stop asking. What is blocked stays the same.
function counting(a, now) {
  const how = now === 'quiet' ? 'quiet' : now ? Object.keys(now)[0] : 'every', v = now && now[how];
  const put = async c => { if (await set('count', [a.id, c]) && c === 'quiet') { feed = []; lastSeq = 0; } openApp(a); };
  const pick = k => put(k === 'every' ? null : k === 'quiet' ? 'quiet' : { [k]: k === 'once' ? 60 : 100 });
  const sizes = { once: [10, 60, 600, 3600], one_in: [10, 100, 1000] }[how];
  const own = sizes && h('input.own', { type: 'number', min: how === 'once' ? '1' : '2', max: how === 'once' ? '86400' : '1000000', value: String(v), 'aria-label': t(how === 'once' ? 'ct_own_s' : 'ct_own_n'), title: t(how === 'once' ? 'ct_own_s' : 'ct_own_n'),
    onchange: e => { const w = Math.round(+e.target.value); if (w > 0) put({ [how]: w }); else e.target.value = v; } });
  return h('section', {}, h('h2', {}, t('again_h')), seg(['every', 'once', 'one_in', 'quiet'].map(k => [k, t('ct_' + k)]), how, k => k !== how && pick(k)),
    sizes ? h('div.row', {}, seg(sizes.map(w => [w, how === 'once' ? inWords(w) : n(w)]), v, w => put({ [how]: w })), own, how === 'once' ? h('span.small.dim', {}, t('seconds')) : null) : null,
    h('p.dim.small', {}, t(`ct_${how}_sub`, how === 'once' ? inWords(v) : n(v || 0)) + (how === 'every' ? '' : ' ' + t('ct_same'))),
    caught(a) ? h('button.link', { onclick: async () => {
      if (!await ask(t('ct_zero_q', a.name), t('wipe_q_sub'), t('reset'))) return;
      try { await call('forget_app', { id: a.id }); toast(t('ct_zero_done')); } catch (e) { return toast(t('failed', e)); }
      draw(); openApp({ ...a, ads: 0, trackers: 0, malware: 0, annoyances: 0, blocked: 0 });
    } }, t('ct_zero')) : null);
}

async function openApp(a) {
  const d = $('drawer'), x = await call('app_detail', { id: a.id, since: span().since });
  if (x.row) a = x.row;
  const mode = x.mode || x.default;
  const some = (...k) => k.filter(Boolean);
  const pick = async m => { await set('app', [a.id, m === x.default ? null : m]); openApp(a); };
  d.replaceChildren(...some(
    h('div.top', {}, h('div.who', {}, icon(a.path, a.name), h('h1', {}, a.name)), h('button.x', { 'aria-label': t('close'), onclick: () => d.close() }, '×')),
    h('div.stats3', {}, [['sent', caught(a)], ['blocked', a.blocked], ['servers', new Set(x.hosts.map(y => y.host)).size]].map(([k, v]) => h('div', {}, h('b', {}, n(v)), h('span.dim.small', {}, t(k))))),
    a.id === 'unknown' ? null : h('section', {}, h('h2', {}, t('mode')), seg([['deep', t('deep')], ['light', t('light')], ['off', t('mode_off')]], mode, pick), h('p.dim.small', {}, t({ deep: 'deep_sub', light: 'light_sub', off: 'mode_off_sub' }[mode]))),
    counting(a, x.counting),
    x.refused.length ? h('section', {}, h('p.dim', {}, t('refused', n(x.refused.length))), h('button.link', { onclick: async () => { await set('retry', a.id); openApp(a); } }, t('retry'))) : null,
    h('section', {}, h('h2', {}, t('who_app')), x.hosts.length ? servers(x.hosts) : h('p.empty', {}, t('none_yet')))));
  if (!d.open) d.showModal();
}

// ---- live
function eventRow(e) {
  return h('tr', { title: e.rule ? `${e.rule}  (${e.list})` : null }, h('td.dim.when', {}, clock(e.time)), h('td', {}, h('div.who', {}, icon(e.path, e.app_name), h('span', {}, e.app_name))), e.hidden ? h('td.cut.dim', {}, t('hidden_site')) : h('td.cut.host', { title: e.host }, e.host), h('td.dim', {}, e.company || ''),
    h('td', {}, h('span.kind', {}, h('i.dot.' + e.category), t(e.category))), h('td', {}, h(e.blocked ? 'span.yes' : 'span.no', {}, e.blocked ? '✓ ' + t('stopped') : t('let_go'))));
}
async function live(fresh) {
  if (fresh || !$('feed')) {
    $('main').replaceChildren(h('div.page', {}, h('div.top', {}, h('div', {}, h('h1', {}, t('live')), h('p.dim', {}, t('live_sub'))), h('button.btn', { onclick: () => { frozen = !frozen; draw(true); } }, t(frozen ? 'unfreeze' : 'freeze'))),
      h('section.card', {}, h('table', {}, h('thead', {}, h('tr', {}, ['time', 'app', 'server', 'company', 'kind', 'result'].map(k => h('th', {}, t(k))))), h('tbody', { id: 'feed' })))));
    $('feed').replaceChildren(...feed.map(eventRow));
  }
  const more = await pull(), box = $('feed');
  if (!frozen && more.length && page === 'live' && box) { box.querySelector('.empty')?.closest('tr').remove(); box.prepend(...more.reverse().slice(0, 200).map(eventRow)); while (box.children.length > 200) box.lastChild.remove(); }
  if ($('feed') && !feed.length && !$('feed').children.length) $('feed').replaceChildren(h('tr', {}, h('td.empty', { colSpan: 6 }, t('none_yet'))));
}

// ---- filters and settings
const opt = (title, sub, ctl) => h('div.opt', {}, h('div', {}, h('div.t', {}, title), sub ? h('p', {}, sub) : null), ctl);
const sw = (on, label, f, disabled) => h('input.sw', { type: 'checkbox', role: 'switch', checked: on, disabled: !!disabled, 'aria-label': label, onchange: e => f(e.target.checked) });

function sites(title, sub, list, key, ...more) {
  const box = h('input', { type: 'text', placeholder: t('site_hint'), 'aria-label': title, spellcheck: 'false' });
  const add = async e => { e.preventDefault(); if (box.value.trim() && await set(key, [box.value, true])) draw(true); };
  return h('section.card', {}, h('h2', {}, title), h('p.dim', {}, sub), h('form.row', { onsubmit: add }, box, h('button.btn', {}, t('add'))),
    list.length ? h('div.chips', {}, list.map(x => h('span.chip', {}, x, h('button', { 'aria-label': `${t('remove')} ${x}`, onclick: () => set(key, [x, false]).then(() => draw(true)) }, '×')))) : null, ...more);
}

/// Linux: the switches that need an administrator. The system asks for the password.
let covering = false;
async function cover(what, on) {
  if (covering) return draw(true);
  covering = true;
  try { await call('cover', { what, on }); toast(t('saved')); } catch (e) { toast(t('failed', e)); } finally { covering = false; }
  await refresh(); alerts(); draw(true);
}

async function update() { S.lists.updating = true; menu(); draw(true); try { await call('update'); } catch (e) { toast(t('failed', e)); } await refresh(); menu(); draw(true); }

function filters(fresh) {
  if (!fresh && $('main').firstChild) return;
  const rules = h('textarea', { spellcheck: 'false', 'aria-label': t('custom'), placeholder: '||ads.example.com^' });
  // What has been typed and not saved yet outlives a redraw of the page.
  rules.value = draft ?? S.custom_rules;
  rules.oninput = () => { draft = rules.value; };
  $('main').replaceChildren(h('div.page', {},
    h('div.top', {}, h('h1', {}, t('filters')), h('button.btn', { disabled: S.lists.updating, onclick: update }, t(S.lists.updating ? 'updating' : 'update_now'))),
    h('section.card', {}, h('h2', {}, t('lists')), h('p.dim', {}, t('lists_sub')), S.lists.error ? h('p.small.host', {}, S.lists.error) : null,
      S.sources.map(l => opt(l.name, l.id === 'threats-full' ? t('tif_sub') : l.id === 'microsoft' ? t('ms_sub') : null, h('div.row', {}, h('span.kind.small.dim', {}, h('i.dot.' + l.category), t(l.category) + (l.core ? ' · ' + t('needed') : '')), sw(l.on, l.name, v => set('list', [l.id, v]), l.core))))),
    sites(t('sites'), t('sites_sub'), S.sites_off, 'site'),
    h('section.card', {}, h('h2', {}, t('custom')), h('p.dim', {}, t('custom_sub')), rules, h('div.row', {}, h('button.btn', { onclick: async () => { if (await set('custom', rules.value)) { draft = null; toast(t('saved')); } } }, t('save'))))));
}

function settings(fresh) {
  if (!fresh && $('main').firstChild) return;
  const full = S.https && S.trusted;
  const again = f => async v => { await f(v); draw(true); };
  $('main').replaceChildren(h('div.page', {}, h('div.top', {}, h('h1', {}, t('settings'))),
    h('section.card', {}, h('h2', {}, t('look')), h('div.themes', { role: 'group' }, THEMES.map(k => h('button', { 'aria-pressed': String(S.theme === k), onclick: () => set('theme', k).then(() => { lastChart = ''; draw(true); }) }, h('span.swatch', { 'data-theme': themeOf(k) }), t('th_' + k)))),
      h('div', {}, opt(t('lang'), null, seg([['en', 'English'], ['bn', 'বাংলা']], S.lang, again(v => set('lang', v)))))),
    h('section.card', {},
      opt(t('https'), t(full ? 'https_on' : 'https_off'), full
        ? h('button.btn.bad', { onclick: again(async () => { if (!await ask(t('cert_del_q'), t('cert_del_sub'), t('cert_del'))) return; try { await call('untrust'); toast(t('cert_gone')); } catch (e) { toast(e === 'still-there' ? t('cert_still') : t('failed', e)); } await refresh(); }) }, t('cert_del'))
        : h('button.btn.main', { onclick: permit }, t('cert_add'))),
      opt(t('deep_all'), t('deep_all_sub'), sw(S.deep_all, t('deep_all'), v => set('deep_all', v), !full)),
      opt(t('gpc'), t('gpc_sub'), sw(S.gpc, t('gpc'), v => set('gpc', v))),
      opt(t('autostart'), t('autostart_sub'), sw(S.autostart, t('autostart'), v => set('autostart', v))),
      opt(t('wheel_rep'), t('wheel_rep_sub'), sw(S.wheel_repeats, t('wheel_rep'), v => set('wheel_repeats', v))),
      opt(t('auto_up'), t(S.silent ? 'auto_up_sub' : 'auto_up_ask'), sw(S.auto_update, t('auto_up'), v => set('auto_update', v)))),
    S.linux ? h('section.card', {}, h('h2', {}, t('lx')), h('p.dim', {}, t('lx_sub')),
      opt(t('lx_dns'), t(S.linux.can ? 'lx_dns_sub' : 'lx_no'), sw(S.linux.dns, t('lx_dns'), v => cover('dns', v), !S.linux.can)),
      opt(t('lx_lan'), S.linux.lan ? t('lx_lan_on', S.linux.at || '?') : t('lx_lan_sub'), sw(S.linux.lan, t('lx_lan'), v => cover('lan', v), !S.linux.can)),
      full ? opt(t('lx_pc'), t('lx_pc_sub'), sw(S.linux.pc, t('lx_pc'), v => cover('pc', v))) : null) : null,
    sites(t('sealed'), t('sealed_sub'), S.sealed, 'seal'),
    sites(t('hidden'), t('hidden_sub'), S.hidden, 'hide', h('div.after', {},
      opt(t('hide_adult'), t('hide_adult_sub'), sw(S.hide_adult, t('hide_adult'), v => set('hide_adult', v))),
      opt(t('hidden_wipe'), t('hidden_wipe_sub'), h('button.btn.bad', { onclick: async () => { if (!await ask(t('hidden_wipe_q'), t('wipe_q_sub'), t('erase'))) return; try { await call('forget', { site: null }); toast(t('hidden_wiped')); } catch (e) { toast(t('failed', e)); } } }, t('erase'))))),
    h('section.card', {}, opt(t('sites_hist'), t('sites_hist_sub'), sw(S.sites_history, t('sites_hist'), async v => { if (!v && !await ask(t('sites_hist_q'), t('sites_hist_q_sub'), t('turn_off'))) return draw(true); await set('sites_history', v); })),
      opt(t('wipe'), t('wipe_sub'), h('button.btn.bad', { onclick: async () => { if (!await ask(t('wipe_q'), t('wipe_q_sub'), t('wipe'))) return; try { await call('clear_history'); feed = []; toast(t('wiped')); } catch (e) { toast(t('failed', e)); } } }, t('wipe'))),
      opt(t('limits'), t('limits_sub'), h('span')))));
}

// ---- about
function about(fresh) {
  const u = S.update, key = JSON.stringify([u, S.lang]);
  if (!fresh && $('main').firstChild && $('main').dataset.key === key) return;
  $('main').dataset.key = key;
  const link = (k, what) => h('button.btn', { onclick: () => call('open', { what }) }, t(k));
  const status = u.checking ? t('up_checking') : u.ready ? t('up_ready', u.version) : u.error ? t('up_error', u.error) : u.checked ? t('up_none', ago(u.checked)) : t('up_idle');
  $('main').replaceChildren(h('div.page', {}, h('div.top', {}, h('h1', {}, t('about'))),
    h('section.card.about', {}, mark(true), h('div', {}, h('h1', {}, t('brand') + ' ' + S.version), h('p', {}, t('about_sub')), h('div.row', {}, link('gh', 'page'), link('gh_new', 'releases'), link('gh_bug', 'issues')))),
    h('section.card', {}, opt(t('up'), status, u.ready ? h('button.btn.main', { onclick: installUpdate }, t('up_install')) : h('button.btn', { disabled: u.checking, onclick: async () => { S.update.checking = true; about(true); try { await call('check_update'); } catch (e) { console.warn(e); } await refresh(); if (page === 'about') about(true); alerts(); } }, t('up_check'))),
      u.version && u.notes ? h('p.notes.dim.pick', {}, u.notes) : null),
    h('section.card.prose', {}, h('h2', {}, t('story')), h('p', {}, t('story_1')), h('p', {}, t('story_2'))),
    h('section.card.prose.belief', {}, h('h2', {}, t('belief')), h('p', {}, t('belief_1')), h('p', {}, t('belief_2')), h('p.by', {}, t('belief_by'))),
    h('section.card', {}, h('h2', {}, t('safe')), h('ul.facts', {}, ['safe_a', 'safe_b', 'safe_f', 'safe_d', 'safe_e'].map(k => h('li', {}, t(k))))),
    h('section.card.prose', {}, h('h2', {}, t('made')), h('p', {}, t('made_sub')), h('p', {}, t('licence'))),
    h('section.card', {}, opt(t('contact'), t('contact_sub'), h('div.row', {}, h('span.pick', {}, 'mr.sabit.hosen.sami@proton.me'), h('button.btn.main', { onclick: () => call('open', { what: 'mail' }) }, t('mail')))))));
}

// ---- dialogs
function ask(title, body, yes) {
  return new Promise(done => {
    const d = $('ask');
    d.onclose = () => done(d.returnValue === 'yes');
    d.returnValue = '';
    d.replaceChildren(h('h2', {}, title), h('p', {}, body), h('div.row', {}, h('button.btn', { onclick: () => d.close('') }, t('cancel')), h('button.btn.bad', { onclick: () => d.close('yes') }, yes)));
    d.showModal();
  });
}

/// The one permission that needs the user: what it is for, what it means, and a clear yes or no.
function permit() {
  const d = $('permit'), yes = h('button.btn.main', { onclick: async () => { yes.disabled = true; const ok = await addCertificate(); yes.disabled = false; alerts(); draw(true); if (ok) d.close(); } }, t('allow'));
  d.replaceChildren(h('div.art', {}, mark(true)), h('h1', {}, t('pm')), h('p', {}, t('pm_sub')), h('ul.facts', {}, ['pm_a', 'pm_b', 'pm_d'].map(k => h('li', {}, t(k)))), h('div.row', {}, yes, h('button.btn', { onclick: () => d.close() }, t('later'))));
  if (!d.open) d.showModal();
  yes.focus();
}

function welcome() {
  const d = $('welcome'), auto = sw(true, t('autostart'), () => {});
  const start = h('button.btn.main', { onclick: async () => { if (auto.checked !== S.autostart) await set('autostart', auto.checked); if (await set('onboarded', true)) { d.close(); alerts(); } } }, t('start'));
  d.replaceChildren(h('div.art', {}, mark(true)), h('h1', {}, t('w1')), h('p', {}, t('w1_sub')), h('ul.facts', {}, ['w1_a', 'w1_b', 'w1_c'].map(k => h('li', {}, t(k)))), opt(t('autostart'), t('autostart_sub'), auto),
    h('div.row', {}, start, seg([['en', 'English'], ['bn', 'বাংলা']], S.lang, async v => { await set('lang', v); welcome(); })));
  if (!d.open) d.showModal();
  start.focus();
}

// ---- go
const PAGES = { home, apps, websites, live, history: days, filters, settings, about };
let drawing = false, redraw = false;
async function draw(fresh) {
  // A forced redraw always runs; the regular ones wait for each other.
  if (drawing && !fresh) { redraw = true; return; }
  drawing = true;
  alerts();
  try { await PAGES[page](fresh); } finally { drawing = false; }
  if (redraw) { redraw = false; await draw(); }
}
async function tick() {
  if (!document.hidden) try {
    const before = JSON.stringify([S.lists, up(), S.lang]);
    await refresh();
    if (JSON.stringify([S.lists, up(), S.lang]) !== before) menu();
    await draw();
  } catch (e) { console.error(e); }
  setTimeout(tick, page === 'live' ? 1000 : Math.max(2500, cost * 6));
}
$('drawer').addEventListener('click', e => { if (e.target === e.currentTarget && e.clientX < e.currentTarget.getBoundingClientRect().left) e.currentTarget.close(); });
$('welcome').addEventListener('cancel', e => e.preventDefault());
addEventListener('resize', () => { lastChart = ''; if (page === 'home') draw(); });
addEventListener('contextmenu', e => { if (!e.target.closest('input,textarea,.host')) e.preventDefault(); });
(async () => { await refresh(); menu(); await draw(true); if (!S.onboarded) welcome(); setTimeout(tick, 1500); })();
