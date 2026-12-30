/* Sentinel — browser console for the Real-Time Threat Detection Engine.
 * The generator and the two detection rules below mirror
 * producer/producer.py and spark/rules.py. All data is simulated. */
(() => {
  'use strict';

  /* ---------- Detection engine (same rules as spark/rules.py) ---------- */
  const CITIES = {
    Astana: [51.17, 71.45], Delhi: [28.61, 77.21], London: [51.51, -0.13],
    'New York': [40.71, -74.01], Tokyo: [35.68, 139.69]
  };
  const CITY_NAMES = Object.keys(CITIES);
  const MAX_KMH = 900;
  const MIN_KM = 500;
  const LARGE_BYTES = 500000000;

  // Same assignment as producer.py: list(CITIES) * 4
  const USERS = {};
  const USER_NAMES = [];
  [].concat(CITY_NAMES, CITY_NAMES, CITY_NAMES, CITY_NAMES).forEach((city, i) => {
    const name = 'user' + String(i).padStart(2, '0');
    USERS[name] = city;
    USER_NAMES.push(name);
  });

  let rand = Math.random;
  const rInt = (min, max) => Math.floor(rand() * (max - min + 1)) + min;
  const pick = (arr) => arr[Math.floor(rand() * arr.length)];

  function mulberry32(a) {
    return function () {
      a |= 0; a = (a + 0x6D2B79F5) | 0;
      let t = Math.imul(a ^ (a >>> 15), 1 | a);
      t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t;
      return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
    };
  }

  function uid() {
    if (window.crypto && typeof window.crypto.randomUUID === 'function') return window.crypto.randomUUID();
    return 'ev-' + Math.random().toString(16).slice(2) + Date.now().toString(16);
  }

  const toRad = (deg) => deg * Math.PI / 180;
  function distanceKm(a, b) {
    const lat1 = toRad(a.lat), lon1 = toRad(a.lon), lat2 = toRad(b.lat), lon2 = toRad(b.lon);
    const h = Math.sin((lat2 - lat1) / 2) ** 2 + Math.cos(lat1) * Math.cos(lat2) * Math.sin((lon2 - lon1) / 2) ** 2;
    return 12742 * Math.asin(Math.sqrt(h));
  }

  // Mirrors producer.make_event
  function makeEvent(user, kind, attack, ts) {
    user = user || pick(USER_NAMES);
    kind = kind || (rand() < 0.5 ? 'login' : 'transfer');
    const home = USERS[user];
    const ev = {
      event_id: uid(),
      type: kind,
      user,
      timestamp: new Date(ts).toISOString(),
      _t: ts,
      ip: '203.0.113.' + rInt(1, 254)
    };
    if (kind === 'login') {
      let city = home;
      if (attack) city = pick(CITY_NAMES.filter((c) => c !== home));
      const [lat, lon] = CITIES[city];
      ev.city = city;
      ev.location = { lat, lon };
    } else {
      const mb = attack ? rInt(600, 5000) : rInt(1, 50);
      ev.bytes = mb * 1000000;
      ev.dest_ip = '198.51.100.' + rInt(1, 254);
    }
    return ev;
  }

  // Mirrors rules.detect. Extra _fields are for the UI only.
  function detect(event, lastLogin) {
    if (event.type === 'transfer') {
      if (event.bytes >= LARGE_BYTES) {
        return Object.assign({}, event, {
          rule: 'large_transfer',
          severity: 'high',
          detail: Math.floor(event.bytes / 1000000) + ' MB to ' + event.dest_ip
        });
      }
      return null;
    }
    const previous = lastLogin[event.user];
    lastLogin[event.user] = event;
    if (!previous) return null;
    const km = distanceKm(previous.location, event.location);
    const seconds = (new Date(event.timestamp) - new Date(previous.timestamp)) / 1000;
    const hours = Math.max(seconds, 1) / 3600;
    if (km >= MIN_KM && km / hours > MAX_KMH) {
      return Object.assign({}, event, {
        rule: 'impossible_travel',
        severity: 'critical',
        detail: previous.city + ' to ' + event.city + ' (' + Math.floor(km) + ' km in ' + Math.floor(seconds) + ' s)',
        _from: previous.city,
        _to: event.city,
        _km: km,
        _seconds: Math.max(seconds, 0),
        _speed: km / hours
      });
    }
    return null;
  }

  const RULE_META = {
    impossible_travel: { label: 'Impossible travel' },
    large_transfer: { label: 'Large transfer' }
  };

  /* ---------- Data stores ---------- */
  const emptyStats = () => ({ alerts: 0, critical: 0, high: 0, events: 0, byRule: { impossible_travel: 0, large_transfer: 0 }, topUsers: [] });
  const state = {
    mode: 'sim', live: true, query: '', tab: 'all',
    alerts: [], events: [], totalEvents: 0, users: null, counts: null, stats: emptyStats()
  };
  let bump = false;

  // Simulation store: seeds the page at boot and is the fallback when Elasticsearch is down.
  const sim = { alerts: [], events: [], lastLogin: {}, totalEvents: 0, seeded: false };

  function ingestSim(ev) {
    sim.totalEvents += 1;
    sim.events.unshift(ev);
    if (sim.events.length > 90) sim.events.length = 90;
    const alert = detect(ev, sim.lastLogin);
    if (alert) {
      alert._new = true;
      sim.alerts.unshift(alert);
      if (sim.alerts.length > 60) sim.alerts.length = 60;
      ev._newFlag = true;
      bump = true;
    }
    return alert;
  }

  function seedSim() {
    const saved = rand;
    rand = mulberry32(20261229);
    const now = Date.now();
    let t = now - 15 * 60 * 1000;
    for (let i = 0; i < 460; i += 1) {
      t += rInt(700, 3200);
      if (t > now - 400) t = now - 400;
      ingestSim(makeEvent(null, null, rand() < 0.03, t));
    }
    rand = saved;
    sim.alerts.forEach((a) => { a._new = false; });
    sim.events.forEach((e) => { e._newFlag = false; });
    sim.seeded = true;
    bump = false;
  }

  function simStats() {
    const alerts = sim.alerts;
    const critical = alerts.filter((a) => a.severity === 'critical').length;
    const high = alerts.filter((a) => a.severity === 'high').length;
    const byUser = new Map();
    alerts.forEach((a) => byUser.set(a.user, (byUser.get(a.user) || 0) + 1));
    const topUsers = Array.from(byUser.entries())
      .sort((a, b) => b[1] - a[1])
      .slice(0, 4)
      .map(([user, count]) => ({ user, count }));
    return {
      alerts: alerts.length, critical, high, events: sim.totalEvents,
      byRule: { impossible_travel: critical, large_transfer: high }, topUsers
    };
  }

  function useSimStore() {
    state.mode = 'sim';
    state.alerts = sim.alerts;
    state.events = sim.events;
    state.totalEvents = sim.totalEvents;
    state.users = null;
    state.counts = null;
    state.stats = simStats();
  }

  /* ---------- Small helpers ---------- */
  const $ = (sel, root) => (root || document).querySelector(sel);
  const $$ = (sel, root) => Array.from((root || document).querySelectorAll(sel));
  const fmtInt = (n) => Number(n).toLocaleString('en-US');
  const esc = (s) => String(s).replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
  const plural = (n, w) => n + ' ' + w + (n === 1 ? '' : 's');

  function relTime(t, now = Date.now()) {
    const s = Math.max(0, Math.floor((now - t) / 1000));
    if (s < 5) return 'just now';
    if (s < 60) return s + 's ago';
    const m = Math.floor(s / 60);
    if (m < 60) return m + 'm ago';
    const h = Math.floor(m / 60);
    return h + 'h ago';
  }

  function tokens(q) {
    return q.toLowerCase().trim().split(/\s+/).filter(Boolean);
  }
  function hay() {
    let out = '';
    for (let i = 0; i < arguments.length; i += 1) if (arguments[i]) out += ' ' + arguments[i];
    return out.toLowerCase();
  }
  function matches(needles, text) {
    return needles.every((n) => text.indexOf(n) !== -1);
  }

  const svg = (body) => '<svg viewBox="0 0 24 24" width="20" height="20" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">' + body + '</svg>';
  const IC = {
    travel: svg('<circle cx="12" cy="12" r="9"/><path d="M3.5 12h17M12 3a14 14 0 0 1 0 18M12 3a14 14 0 0 0 0 18"/>'),
    transfer: svg('<path d="M4 8h13l-3-3M20 16H7l3 3"/>'),
    critical: svg('<path d="M12 3.5 19 6.5v5c0 4.3-2.9 7.4-7 8.8-4.1-1.4-7-4.5-7-8.8v-5l7-3Z"/><path d="M12 9v4.2"/><circle cx="12" cy="16.3" r=".9" fill="currentColor" stroke="none"/>'),
    users: svg('<circle cx="9" cy="8" r="3.2"/><path d="M3 19c.6-3.2 3-5 6-5s5.4 1.8 6 5"/><path d="M16 5.2a3.2 3.2 0 0 1 0 6.1M18 14.4c1.8.7 3 2.2 3.4 4.6"/>'),
    pulse: svg('<path d="M3 12h3.5l2.2-6 4.2 12 2.4-6H21"/>'),
    bell: svg('<path d="M18 8.5a6 6 0 0 0-12 0c0 6.5-2.6 6.5-2.6 8.5h17.2c0-2-2.6-2-2.6-8.5Z"/><path d="M10 20.5a2.1 2.1 0 0 0 4 0"/>'),
    login: svg('<path d="M14 4h4a2 2 0 0 1 2 2v12a2 2 0 0 1-2 2h-4"/><path d="M10 8l4 4-4 4M14 12H4"/>'),
    empty: svg('<circle cx="11" cy="11" r="7"/><path d="M16.5 16.5 21 21M8.5 11h5"/>')
  };

  /* ---------- Shortcuts, suggestions, static content ---------- */
  const SHORTCUTS = [
    { id: 'travel', label: 'Impossible travel', sub: 'Critical rule', query: 'impossible travel', tab: 'alerts', icon: 'travel', ico: 't-crit' },
    { id: 'transfer', label: 'Large transfer', sub: 'High rule', query: 'large transfer', tab: 'alerts', icon: 'transfer', ico: 't-high' },
    { id: 'critical', label: 'Critical alerts', sub: 'Needs review', query: 'critical', tab: 'alerts', icon: 'critical', ico: 't-crit' },
    { id: 'users', label: 'Users at risk', sub: 'By alert count', query: '', tab: 'users', icon: 'users', ico: 't-cyan' },
    { id: 'events', label: 'Live events', sub: 'Event stream', query: '', tab: 'events', icon: 'pulse', ico: 't-teal' },
    { id: 'all', label: 'All alerts', sub: 'Last 15 min', query: '', tab: 'alerts', icon: 'bell', ico: '' }
  ];
  const SUGGESTIONS = ['Tokyo', 'large transfer', 'user03', 'critical', 'London'];

  const REPO = 'https://github.com/N1tyamz/Real_time_Threat_detection';
  const MODALS = {
    about: {
      title: 'About Sentinel',
      html:
        '<p>Sentinel is a search-style front end for the <b>Real-Time Threat Detection Engine</b>. It shows alerts, users and events from a streaming pipeline in one calm workspace.</p>' +
        '<p>It reads the real <code>alerts</code> and <code>events</code> indexes from Elasticsearch through a small local Python helper (<code>web/server.py</code>). When Elasticsearch is not reachable, it falls back to running the same rules as <code>spark/rules.py</code> in your browser over simulated sample data.</p>' +
        '<ul class="pipe">' +
          '<li><span class="pipe-n">1</span><div><b>Impossible travel</b><p>One user, 500 km or more apart, faster than 900 km/h. Severity: critical.</p></div></li>' +
          '<li><span class="pipe-n">2</span><div><b>Large transfer</b><p>500 MB or more in one transfer. Severity: high.</p></div></li>' +
        '</ul>' +
        '<div class="modal-actions">' +
          '<a class="btn btn-primary btn-sm" href="' + REPO + '" target="_blank" rel="noopener">Open on GitHub</a>' +
          '<a class="btn btn-glass glass btn-sm" href="' + REPO + '#readme" target="_blank" rel="noopener">Read the docs</a>' +
        '</div>'
    },
    pipeline: {
      title: 'Pipeline & detection rules',
      html:
        '<ol class="pipe">' +
          '<li><span class="pipe-n">1</span><div><b>Generator</b><p><code>producer/producer.py</code> makes fake login and transfer events. About 3% are attacks. IPs use documentation ranges only.</p></div></li>' +
          '<li><span class="pipe-n">2</span><div><b>Kafka</b><p>The <code>events</code> topic buffers the stream, keyed by user.</p></div></li>' +
          '<li><span class="pipe-n">3</span><div><b>Spark Structured Streaming</b><p><code>spark/detector.py</code> runs the rules on each 2-second batch and keeps per-user last login state.</p></div></li>' +
          '<li><span class="pipe-n">4</span><div><b>Elasticsearch</b><p>Events and alerts go to the <code>events</code> and <code>alerts</code> indexes.</p></div></li>' +
          '<li><span class="pipe-n">5</span><div><b>Kibana</b><p>The <b>Threat Detection SOC</b> dashboard shows total alerts, alerts by rule, top users, traffic and the latest alerts.</p></div></li>' +
        '</ol>' +
        '<div class="rule-grid">' +
          '<div class="rule-box"><code class="rule-tag">impossible_travel</code><b>Critical</b><p>Same user, 500+ km apart, faster than 900 km/h.</p></div>' +
          '<div class="rule-box"><code class="rule-tag">large_transfer</code><b>High</b><p>500 MB or more in one transfer.</p></div>' +
        '</div>' +
        '<p class="modal-note">Sentinel reads the real <code>alerts</code> and <code>events</code> indexes through <code>web/server.py</code>. If Elasticsearch is not reachable, it switches to a browser simulation of the same rules and retries in the background.</p>'
    }
  };

  /* ---------- Filters ---------- */
  function alertText(a) {
    const m = RULE_META[a.rule];
    return hay(a.user, a.rule, m && m.label, a.severity, a.detail, a.city, a.ip, a.dest_ip);
  }
  function filterAlerts(list, needles) {
    return list.filter((a) => matches(needles, alertText(a)));
  }
  function filterEvents(needles, alertByEvent) {
    return state.events.filter((ev) => {
      const a = alertByEvent.get(ev.event_id);
      const mb = Math.round(ev.bytes / 1000000);
      const base = ev.type === 'login'
        ? hay(ev.user, 'login sign in', ev.city, ev.ip)
        : hay(ev.user, 'transfer transferred', ev.ip, ev.dest_ip, mb + ' mb', mb + 'mb');
      const extra = a ? hay(a.rule, RULE_META[a.rule].label, a.severity, a.detail) : '';
      return matches(needles, base + ' ' + extra);
    });
  }
  // Groups alerts per user. Works for simulated and Elasticsearch alerts.
  function summarize(alerts) {
    const map = new Map();
    alerts.forEach((a) => {
      let u = map.get(a.user);
      if (!u) {
        u = { user: a.user, home: USERS[a.user] || null, alerts: 0, critical: 0, high: 0, latestCity: null, latestAt: 0, rules: [], cities: new Map() };
        map.set(a.user, u);
      }
      u.alerts += 1;
      if (a.severity === 'critical') u.critical += 1; else if (a.severity === 'high') u.high += 1;
      if (a.rule) u.rules.push(a.rule, RULE_META[a.rule] ? RULE_META[a.rule].label : a.rule);
      if (a.severity) u.rules.push(a.severity);
      if ((a._t || 0) >= u.latestAt) {
        u.latestAt = a._t || 0;
        if (a.city) u.latestCity = a.city;
      }
      if (a.type === 'login' && a.city) u.cities.set(a.city, (u.cities.get(a.city) || 0) + 1);
    });
    map.forEach((u) => {
      if (!u.home && u.cities.size) {
        let best = null;
        let bestN = 0;
        u.cities.forEach((n, city) => { if (n > bestN) { bestN = n; best = city; } });
        u.home = best;
      }
      delete u.cities;
    });
    return Array.from(map.values());
  }

  function sortSummaries(list) {
    return list.sort((a, b) => b.alerts - a.alerts || b.latestAt - a.latestAt);
  }
  function filterUsers(needles, summaries) {
    return summaries.filter((u) => matches(needles, hay(u.user, u.home, u.latestCity, u.rules.join(' '))));
  }

  /* ---------- Cards ---------- */
  const AVATARS = [['#3f6dff', '#8b5cf6'], ['#0891b2', '#22d3ee'], ['#7c3aed', '#db2777'], ['#0ea5e9', '#6366f1'], ['#f59e0b', '#f43f5e'], ['#14b8a6', '#3b82f6']];

  function alertCard(a, now) {
    const meta = RULE_META[a.rule] || { label: a.rule };
    const sevCls = a.severity === 'critical' ? 'is-critical' : 'is-high';
    const when = new Date(a._t);
    const time = '<time class="card-time" datetime="' + esc(a.timestamp) + '" title="' + esc(when.toLocaleString()) + '">' + relTime(a._t, now) + '</time>';
    let title;
    let body;

    if (a.rule === 'impossible_travel') {
      const from = a._from || a.city;
      const to = a._to || a.city;
      title = esc(a.user) + ' · ' + esc(from) + ' → ' + esc(to);
      body =
        '<div class="route" aria-hidden="true"><span class="route-city">' + esc(from) + '</span><span class="route-line"></span><span class="route-city">' + esc(to) + '</span></div>' +
        '<p class="card-detail">' + esc(a.detail) + '</p>' +
        '<div class="metrics">' +
          '<div class="metric"><span class="metric-v">' + fmtInt(Math.floor(a._km)) + ' km</span><span class="metric-k">distance</span></div>' +
          '<div class="metric"><span class="metric-v">' + fmtInt(Math.floor(a._seconds)) + ' s</span><span class="metric-k">between logins</span></div>' +
          '<div class="metric"><span class="metric-v">' + fmtInt(Math.round(a._speed)) + ' km/h</span><span class="metric-k">implied speed</span></div>' +
          '<div class="metric"><span class="metric-v">900 km/h</span><span class="metric-k">rule limit</span></div>' +
        '</div>';
    } else {
      const mb = Math.round(a.bytes / 1000000);
      const pct = Math.min(100, Math.round((a.bytes / LARGE_BYTES) * 100));
      title = esc(a.user) + ' · ' + fmtInt(mb) + ' MB → ' + esc(a.dest_ip);
      body =
        '<p class="card-detail">' + esc(a.detail) + '</p>' +
        '<div class="meter" role="img" aria-label="' + pct + '% of the 500 MB threshold"><span class="meter-fill" style="width:' + pct + '%"></span></div>' +
        '<div class="metrics">' +
          '<div class="metric"><span class="metric-v">' + fmtInt(mb) + ' MB</span><span class="metric-k">transfer size</span></div>' +
          '<div class="metric"><span class="metric-v">500 MB</span><span class="metric-k">rule limit</span></div>' +
          '<div class="metric"><span class="metric-v">' + fmtInt(pct) + '%</span><span class="metric-k">of limit</span></div>' +
          '<div class="metric"><span class="metric-v">' + esc(a.dest_ip) + '</span><span class="metric-k">destination</span></div>' +
        '</div>';
    }

    return (
      '<article class="card glass alert-card ' + sevCls + (a._new ? ' is-new' : '') + '">' +
        '<span class="sev-rail" aria-hidden="true"></span>' +
        '<div class="card-top"><span class="sev-chip">' + meta.label + '</span><code class="rule-tag">' + a.rule + '</code>' + time + '</div>' +
        '<h3 class="card-title">' + title + '</h3>' + body +
        '<div class="card-foot"><span>source IP ' + esc(a.ip) + '</span><span>event ' + esc(a.event_id.slice(0, 8)) + '</span></div>' +
      '</article>'
    );
  }

  function eventCard(ev, rule, now) {
    const isLogin = ev.type === 'login';
    const mb = Math.round(ev.bytes / 1000000);
    const when = new Date(ev._t);
    const title = isLogin
      ? esc(ev.user) + ' signed in from ' + esc(ev.city || 'unknown city')
      : esc(ev.user) + ' transferred ' + fmtInt(mb) + ' MB to ' + esc(ev.dest_ip || 'unknown destination');
    const loc = isLogin && ev.location ? 'location ' + Number(ev.location.lat).toFixed(2) + ', ' + Number(ev.location.lon).toFixed(2) + ' · ' : '';
    const sub = isLogin
      ? loc + 'IP ' + esc(ev.ip || '—')
      : 'source IP ' + esc(ev.ip || '—') + ' · event ' + esc(String(ev.event_id || '').slice(0, 8));
    const label = rule ? ((RULE_META[rule] && RULE_META[rule].label) || rule) : '';
    const flag = rule ? '<span class="flag-chip">Flagged · ' + esc(label) + '</span>' : '';
    const time = '<time class="card-time" datetime="' + esc(ev.timestamp) + '" title="' + esc(when.toLocaleString()) + '">' + relTime(ev._t, now) + '</time>';
    return (
      '<article class="card glass event-card' + (ev._newFlag ? ' is-new' : '') + '">' +
        '<span class="event-ico ' + (isLogin ? 'is-login' : 'is-transfer') + '">' + (isLogin ? IC.login : IC.transfer) + '</span>' +
        '<div class="event-body"><div class="event-head"><h3 class="event-title">' + title + '</h3>' + flag + '</div>' +
        '<p class="event-sub">' + ev.type + ' · ' + sub + '</p></div>' + time +
      '</article>'
    );
  }

  function userCard(u, i, now) {
    const av = AVATARS[i % AVATARS.length];
    const where = u.latestCity
      ? 'Last alert location ' + esc(u.latestCity)
      : (u.home ? 'Active in ' + esc(u.home) : 'No city on record');
    const chips =
      (u.critical ? '<span class="mini-chip is-critical">' + u.critical + ' critical</span>' : '') +
      (u.high ? '<span class="mini-chip is-high">' + u.high + ' high</span>' : '') +
      (u.home ? '<span class="mini-chip">home ' + esc(u.home) + '</span>' : '');
    return (
      '<article class="card glass user-card">' +
        '<span class="user-avatar" aria-hidden="true" style="background:linear-gradient(135deg,' + av[0] + ',' + av[1] + ')">' + esc(u.user.slice(-2)) + '</span>' +
        '<div class="user-body"><h3 class="card-title">' + esc(u.user) + '</h3>' +
        '<p class="card-detail">' + where + ' · last alert ' + relTime(u.latestAt, now) + '</p>' +
        '<div class="user-chips">' + chips + '</div></div>' +
        '<div class="user-side"><span class="user-count">' + u.alerts + '</span><span class="user-count-k">alert' + (u.alerts === 1 ? '' : 's') + '</span>' +
        '<button class="link-btn" type="button" data-action="user" data-user="' + esc(u.user) + '">View alerts</button></div>' +
      '</article>'
    );
  }

  function watchCard(users) {
    const chips = users.map((u) =>
      '<button class="watch-chip" type="button" data-action="user" data-user="' + esc(u.user) + '">' + esc(u.user) + ' <small>' + plural(u.alerts, 'alert') + '</small></button>'
    ).join('');
    return (
      '<article class="card glass watch-card">' +
        '<div class="watch-head"><h3>Users to watch</h3><span class="watch-sub">Ranked by alert count</span></div>' +
        '<div class="watch-chips">' + chips + '</div>' +
      '</article>'
    );
  }

  function emptyCard(q, tab) {
    const what = tab === 'users' ? 'users' : tab === 'events' ? 'events' : 'alerts';
    const isLive = state.mode === 'live';
    let copy;
    if (q) {
      copy = '<p>No ' + what + ' match “' + esc(q) + '”. Try a user like <b>user03</b>, a city like <b>Tokyo</b>, or a rule like <b>critical</b>.</p>';
    } else if (isLive) {
      copy = '<p>No ' + what + ' in Elasticsearch yet. Check that the pipeline is running and the setup step has created the indexes.</p>';
    } else {
      copy = '<p>Nothing here yet. The simulated stream adds new events every few seconds.</p>';
    }
    const actions =
      (q ? '<button class="btn btn-glass glass btn-sm" type="button" data-action="clear">Clear search</button>' : '') +
      (q || !isLive ? '<button class="btn btn-glass glass btn-sm" type="button" data-action="tab" data-tab="alerts">View all alerts</button>' : '');
    return (
      '<article class="card glass empty-card">' +
        '<div class="empty-ico">' + IC.empty + '</div><h3>No results</h3>' + copy +
        (actions ? '<div class="empty-actions">' + actions + '</div>' : '') +
      '</article>'
    );
  }

  /* ---------- Render ---------- */
  const els = {
    home: $('#homeView'), results: $('#resultsView'), hero: $('#heroSearch'), heroInput: $('#heroInput'),
    resultForm: $('#resultSearch'), resultInput: $('#resultInput'), tiles: $('#tiles'),
    cards: $('#cards'), meta: $('#resultsMeta'), badge: $('#alertBadge'),
    tabs: $('#tabs'), ruleBars: $('#ruleBars'), topUsers: $('#topUsers'),
    statAlerts: $('#statAlerts'), statCritical: $('#statCritical'), statHigh: $('#statHigh'), statEvents: $('#statEvents'),
    liveBtn: $('#liveBtn'), liveLabel: $('#liveLabel'), themeBtn: $('#themeBtn'),
    appsBtn: $('#appsBtn'), appsMenu: $('#appsMenu'), modal: $('#modal'), modalTitle: $('#modalTitle'), modalBody: $('#modalBody'), modalClose: $('#modalClose')
  };
  const SHOW_EVENTS = 18;
  const liveStore = {
    alerts: [], events: [], users: [], counts: { alerts: 0, users: 0, events: 0 }, stats: emptyStats(),
    alerted: new Map(), loaded: false, lastQuery: null, seenAlerts: new Set()
  };

  function render() {
    const now = Date.now();
    const q = state.query.trim();
    const scope = q ? ' for “' + q + '”' : '';
    let counts;
    let meta;
    let html;

    if (state.mode === 'live') {
      const lc = state.counts || { alerts: 0, users: 0, events: 0 };
      const tick = state.live ? 'live updates on' : 'updates paused';
      const alerts = state.alerts;
      const events = state.events;
      const users = state.users || [];
      counts = lc;
      if (state.tab === 'events') {
        const shown = events.slice(0, SHOW_EVENTS);
        meta = (shown.length < lc.events ? 'Showing ' + shown.length + ' of ' + plural(lc.events, 'event') : plural(lc.events, 'event')) +
          scope + ' · ' + fmtInt(state.totalEvents) + ' events indexed · ' + tick;
        html = shown.map((ev) => eventCard(ev, liveStore.alerted.get(ev.event_id) || null, now)).join('');
      } else if (state.tab === 'users') {
        meta = plural(lc.users, 'user') + ' with alerts' + scope + ' · ' + tick;
        html = users.map((u, i) => userCard(u, i, now)).join('');
      } else {
        meta = plural(lc.alerts, 'alert') + scope + ' · ' + fmtInt(state.totalEvents) + ' events indexed · ' + tick;
        html = alerts.map((a) => alertCard(a, now)).join('');
        if (state.tab === 'all' && users.length) html += watchCard(users.slice(0, 6));
      }
    } else {
      const liveTxt = state.live ? 'stream live' : 'stream paused';
      const needles = tokens(q);
      const alertByEvent = new Map(state.alerts.map((a) => [a.event_id, a]));
      const summaries = sortSummaries(summarize(state.alerts));
      const aMatch = filterAlerts(state.alerts, needles);
      const uMatch = filterUsers(needles, summaries);
      const eMatch = filterEvents(needles, alertByEvent);
      counts = { alerts: aMatch.length, users: uMatch.length, events: eMatch.length };
      state.stats = simStats();
      state.totalEvents = sim.totalEvents;

      if (state.tab === 'events') {
        const shown = eMatch.slice(0, SHOW_EVENTS);
        meta = (shown.length < eMatch.length ? 'Showing ' + shown.length + ' of ' + plural(eMatch.length, 'event') : plural(eMatch.length, 'event')) +
          scope + ' · ' + fmtInt(state.totalEvents) + ' events processed · ' + liveTxt;
        html = shown.map((ev) => { const a = alertByEvent.get(ev.event_id); return eventCard(ev, a ? a.rule : null, now); }).join('');
      } else if (state.tab === 'users') {
        meta = plural(uMatch.length, 'user') + ' with alerts' + scope + ' · ' + liveTxt;
        html = uMatch.map((u, i) => userCard(u, i, now)).join('');
      } else {
        meta = plural(aMatch.length, 'alert') + scope + ' · ' + fmtInt(state.totalEvents) + ' events processed · ' + liveTxt;
        html = aMatch.map((a) => alertCard(a, now)).join('');
        if (state.tab === 'all' && uMatch.length) html += watchCard(uMatch.slice(0, 6));
      }
    }

    $$('[data-count]').forEach((el) => { el.textContent = counts[el.dataset.count] || 0; });
    $$('.tab').forEach((t) => {
      const on = t.dataset.tab === state.tab;
      t.classList.toggle('is-active', on);
      t.setAttribute('aria-selected', on ? 'true' : 'false');
    });

    if (!html) html = emptyCard(q, state.tab);
    els.cards.innerHTML = html;
    els.meta.textContent = meta;

    const total = state.stats.alerts || 0;
    els.badge.textContent = total > 99 ? '99+' : String(total);
    if (bump) {
      els.badge.classList.remove('bump');
      void els.badge.offsetWidth;
      els.badge.classList.add('bump');
      bump = false;
    }

    renderSide(state.stats);

    window.setTimeout(() => {
      state.alerts.forEach((a) => { a._new = false; });
      state.events.forEach((e) => { e._newFlag = false; });
    }, 800);
  }

  function renderSide(stats) {
    const s = stats || emptyStats();
    const rule = s.byRule || {};
    const travel = rule.impossible_travel || 0;
    const transfer = rule.large_transfer || 0;
    els.statAlerts.textContent = fmtInt(s.alerts || 0);
    els.statCritical.textContent = fmtInt(s.critical || 0);
    els.statHigh.textContent = fmtInt(s.high || 0);
    els.statEvents.textContent = fmtInt(s.events || 0);

    const max = Math.max(1, travel, transfer);
    els.ruleBars.innerHTML =
      '<div class="bar-row"><span>Impossible travel</span><span class="bar-val">' + travel + '</span><div class="bar-track"><span class="bar-fill is-crit" style="width:' + ((travel / max) * 100).toFixed(1) + '%"></span></div></div>' +
      '<div class="bar-row"><span>Large transfer</span><span class="bar-val">' + transfer + '</span><div class="bar-track"><span class="bar-fill is-high" style="width:' + ((transfer / max) * 100).toFixed(1) + '%"></span></div></div>';

    const top = (s.topUsers || []).slice(0, 4);
    const topMax = Math.max(1, ...top.map((u) => u.count));
    els.topUsers.innerHTML = top.map((u) =>
      '<li><button class="tu" type="button" data-action="user" data-user="' + esc(u.user) + '"><span class="tu-name">' + esc(u.user) + '</span>' +
      '<span class="tu-track"><span class="tu-fill" style="width:' + ((u.count / topMax) * 100).toFixed(1) + '%"></span></span>' +
      '<span class="tu-n">' + u.count + '</span></button></li>'
    ).join('');
  }

  /* ---------- Elasticsearch source with simulation fallback ---------- */
  // The Python server (web/server.py) serves this page and /api/live. When it is missing, or
  // Elasticsearch is down, the UI keeps the simulation store and retries every 15 seconds.
  let liveSeq = 0;
  let liveTimer = 0;
  let liveLastAt = 0;
  let reconnectTimer = 0;
  let sourceState = 'checking';

  function fetchWithTimeout(url, ms) {
    const ctrl = typeof AbortController === 'function' ? new AbortController() : null;
    const timer = ctrl ? window.setTimeout(() => ctrl.abort(), ms) : 0;
    return fetch(url, { cache: 'no-store', headers: { Accept: 'application/json' }, signal: ctrl ? ctrl.signal : undefined })
      .then((res) => { window.clearTimeout(timer); return res; }, (err) => { window.clearTimeout(timer); throw err; });
  }

  function toMillis(ts) {
    const t = Date.parse(ts);
    return Number.isNaN(t) ? Date.now() : t;
  }

  // Elasticsearch alert docs hold the event fields plus rule, severity and detail.
  // Travel metrics are parsed from the rule detail: "London to Tokyo (9564 km in 14 s)".
  function normalizeAlert(doc) {
    const a = Object.assign({}, doc);
    a._t = toMillis(a.timestamp);
    a.event_id = a.event_id || doc._id || '';
    a.ip = a.ip || '';
    if (a.rule === 'impossible_travel') {
      const m = /^(.*) to (.*) \((\d+) km in (\d+) s\)$/.exec(a.detail || '');
      if (m) {
        a._from = m[1];
        a._to = m[2];
        a._km = Number(m[3]);
        a._seconds = Number(m[4]);
      } else {
        a._from = a.city || '?';
        a._to = a.city || '?';
        a._km = typeof a._km === 'number' ? a._km : 0;
        a._seconds = typeof a._seconds === 'number' ? a._seconds : 0;
      }
      a._speed = a._km / (Math.max(a._seconds, 1) / 3600);
    }
    return a;
  }

  function normalizeEvent(doc) {
    const ev = Object.assign({}, doc);
    ev._t = toMillis(ev.timestamp);
    ev.event_id = ev.event_id || doc._id || '';
    ev.ip = ev.ip || '';
    return ev;
  }

  function updateSourceUi() {
    const line = $('#sourceLine');
    const text = $('#sourceText');
    const dock = $('#dockNote');
    const side = $('#sideNote');
    if (!line || !text || !dock || !side) return;
    if (sourceState === 'live') {
      line.className = 'source-line is-live';
      text.textContent = 'Live data · Elasticsearch connected';
      dock.textContent = 'Live data · Elasticsearch';
      side.textContent = 'Source: Elasticsearch · alerts and events indexes';
    } else if (sourceState === 'sim') {
      line.className = 'source-line is-sim';
      text.textContent = 'Simulated data · Elasticsearch not reachable';
      dock.textContent = 'Sample data · simulated stream';
      side.textContent = 'Source: in-browser simulation · rules run in your browser';
    } else {
      line.className = 'source-line';
      text.textContent = 'Checking Elasticsearch…';
    }
  }

  function activateLive(payload, requestedQuery) {
    const wasLive = state.mode === 'live';
    const pollRefresh = liveStore.loaded && liveStore.lastQuery === requestedQuery;
    const alerts = (payload.alerts || []).map(normalizeAlert);
    const events = (payload.events || []).map(normalizeEvent);
    let fresh = 0;
    alerts.forEach((a) => {
      const seen = liveStore.seenAlerts.has(a.event_id);
      a._new = pollRefresh && !seen;
      if (a._new) fresh += 1;
      liveStore.seenAlerts.add(a.event_id);
    });
    if (fresh) bump = true;

    liveStore.users = sortSummaries(summarize(alerts));
    liveStore.alerts = alerts;
    liveStore.events = events;
    liveStore.counts = payload.counts || { alerts: 0, users: 0, events: 0 };
    liveStore.stats = payload.stats || emptyStats();
    liveStore.alerted = new Map(Object.entries(payload.alerted || {}));
    liveStore.loaded = true;
    liveStore.lastQuery = requestedQuery;

    if (!wasLive) {
      state.live = true;
      els.liveBtn.setAttribute('aria-pressed', 'true');
      els.liveLabel.textContent = 'Live';
    }
    state.mode = 'live';
    state.alerts = alerts;
    state.events = events;
    state.users = liveStore.users;
    state.counts = liveStore.counts;
    state.stats = liveStore.stats;
    state.totalEvents = liveStore.stats.events || 0;
    sourceState = 'live';
    updateSourceUi();
    render();
  }

  async function requestLive(query) {
    const res = await fetchWithTimeout('/api/live?q=' + encodeURIComponent(query), 5000);
    let payload = null;
    try { payload = await res.json(); } catch (err) { payload = null; }
    if (!res.ok || !payload || !payload.ok) {
      const reason = payload && payload.error ? payload.error : 'HTTP ' + res.status;
      throw new Error(reason);
    }
    return payload;
  }

  async function fetchLive() {
    if (state.mode !== 'live') return;
    const seq = ++liveSeq;
    const query = state.query.trim();
    liveLastAt = Date.now();
    try {
      const payload = await requestLive(query);
      if (seq !== liveSeq || state.mode !== 'live') return;
      activateLive(payload, query);
    } catch (err) {
      if (seq !== liveSeq) return;
      fallbackToSim(err && err.message ? err.message : 'Elasticsearch is not reachable');
    }
  }

  function scheduleLiveFetch(delay) {
    window.clearTimeout(liveTimer);
    liveTimer = window.setTimeout(() => { fetchLive(); }, delay || 0);
  }

  // Called when the query or view changes: re-render now and refetch in live mode.
  function queryChanged() {
    if (state.mode === 'live') scheduleLiveFetch(0);
    render();
  }

  async function probeSource() {
    try {
      const res = await fetchWithTimeout('/api/status', 2500);
      const info = await res.json();
      return !!(res.ok && info && info.ok);
    } catch (err) {
      return false;
    }
  }

  // Probe Elasticsearch and, when it answers, load the first payload before switching mode.
  // When silent is true the status line is left alone (background reconnect attempt).
  async function tryEnterLive(silent) {
    if (!silent) {
      sourceState = 'checking';
      updateSourceUi();
    }
    const reachable = await probeSource();
    let payload = null;
    if (reachable) {
      try { payload = await requestLive(state.query.trim()); } catch (err) { payload = null; }
    }
    if (!payload) {
      sourceState = 'sim';
      updateSourceUi();
      return false;
    }
    window.clearTimeout(reconnectTimer);
    activateLive(payload, state.query.trim());
    return true;
  }

  // Elasticsearch went away: keep the UI working on the simulation and retry in the background.
  function fallbackToSim() {
    window.clearTimeout(liveTimer);
    liveSeq += 1;
    if (!sim.seeded) seedSim();
    liveStore.loaded = false;
    liveStore.seenAlerts.clear();
    liveStore.lastQuery = null;
    state.live = true;
    els.liveBtn.setAttribute('aria-pressed', 'true');
    els.liveLabel.textContent = 'Live';
    useSimStore();
    sourceState = 'sim';
    updateSourceUi();
    render();
    scheduleReconnect();
  }

  function scheduleReconnect() {
    window.clearTimeout(reconnectTimer);
    reconnectTimer = window.setTimeout(async () => {
      if (state.mode !== 'sim') return;
      const ok = await tryEnterLive(true);
      if (!ok) scheduleReconnect();
    }, 15000);
  }

  /* ---------- View switching ---------- */
  let leaveTimer = 0;

  function goResults(opts = {}) {
    const query = typeof opts.query === 'string' ? opts.query : state.query;
    const tab = opts.tab || 'all';
    const inResults = !els.results.hidden;
    const changed = query !== state.query || tab !== state.tab;
    state.query = query;
    state.tab = tab;
    els.resultInput.value = query;

    if (!inResults) {
      els.home.classList.add('leaving');
      els.results.hidden = false;
      els.results.classList.remove('enter');
      void els.results.offsetWidth;
      els.results.classList.add('enter');
      document.body.classList.add('results-mode');
      window.clearTimeout(leaveTimer);
      leaveTimer = window.setTimeout(() => {
        els.home.hidden = true;
        els.home.classList.remove('leaving');
      }, 170);
      window.scrollTo(0, 0);
    } else if (changed) {
      window.scrollTo({ top: 0, behavior: 'smooth' });
    }
    queryChanged();
  }

  function goHome() {
    window.clearTimeout(leaveTimer);
    els.results.hidden = true;
    els.results.classList.remove('enter');
    els.home.hidden = false;
    els.home.classList.remove('leaving', 'enter');
    void els.home.offsetWidth;
    els.home.classList.add('enter');
    document.body.classList.remove('results-mode');
    state.query = '';
    state.tab = 'all';
    els.resultInput.value = '';
    els.heroInput.value = '';
    window.scrollTo(0, 0);
    queryChanged();
  }

  /* ---------- Wiring ---------- */
  function renderTiles() {
    els.tiles.innerHTML = SHORTCUTS.map((s) =>
      '<button class="tile glass" type="button" data-tile="' + s.id + '">' +
        '<span class="tile-ico ' + s.ico + '">' + IC[s.icon] + '</span>' +
        '<span class="tile-label">' + s.label + '</span><span class="tile-sub">' + s.sub + '</span>' +
      '</button>'
    ).join('');
  }

  function wire() {
    // Brand
    $('#brandHome').addEventListener('click', (e) => {
      e.preventDefault();
      if (!els.results.hidden) goHome();
      else els.heroInput.focus();
    });

    // Hero search
    els.hero.addEventListener('submit', (e) => {
      e.preventDefault();
      goResults({ query: els.heroInput.value.trim(), tab: 'all' });
    });
    $('#searchBtn').addEventListener('click', () => {
      goResults({ query: els.heroInput.value.trim(), tab: 'all' });
    });
    $('#exploreBtn').addEventListener('click', () => {
      goResults({ query: '', tab: 'all' });
    });

    let sugIdx = 0;
    $('#micBtn').addEventListener('click', () => {
      els.heroInput.value = SUGGESTIONS[sugIdx % SUGGESTIONS.length];
      sugIdx += 1;
      els.heroInput.focus();
    });
    $('#lensBtn').addEventListener('click', () => {
      goResults({ query: SUGGESTIONS[Math.floor(Math.random() * SUGGESTIONS.length)], tab: 'all' });
    });

    // Shortcut tiles
    els.tiles.addEventListener('click', (e) => {
      const btn = e.target.closest('[data-tile]');
      if (!btn) return;
      const s = SHORTCUTS.find((x) => x.id === btn.dataset.tile);
      if (s) goResults({ query: s.query, tab: s.tab });
    });

    // Results search (live filter)
    els.resultForm.addEventListener('submit', (e) => {
      e.preventDefault();
      state.query = els.resultInput.value.trim();
      queryChanged();
    });
    let typeTimer = 0;
    els.resultInput.addEventListener('input', () => {
      window.clearTimeout(typeTimer);
      typeTimer = window.setTimeout(() => {
        state.query = els.resultInput.value.trim();
        queryChanged();
      }, 160);
    });

    // Tabs
    els.tabs.addEventListener('click', (e) => {
      const tab = e.target.closest('.tab');
      if (!tab || tab.dataset.tab === state.tab) return;
      state.tab = tab.dataset.tab;
      render();
      if (window.scrollY > 140) window.scrollTo({ top: 0, behavior: 'smooth' });
    });

    // Card actions (delegated on cards and side panel)
    const onAction = (e) => {
      const btn = e.target.closest('[data-action]');
      if (!btn) return;
      const act = btn.dataset.action;
      if (act === 'user') {
        goResults({ query: btn.dataset.user, tab: 'alerts' });
      } else if (act === 'clear') {
        state.query = '';
        els.resultInput.value = '';
        queryChanged();
        els.resultInput.focus();
      } else if (act === 'tab') {
        state.tab = btn.dataset.tab;
        render();
      }
    };
    els.cards.addEventListener('click', onAction);
    els.topUsers.addEventListener('click', onAction);

    // Header shortcuts
    $('#alertsBtn').addEventListener('click', () => goResults({ query: '', tab: 'alerts' }));
    $('#eventsBtn').addEventListener('click', () => goResults({ query: '', tab: 'events' }));

    // Live pause / resume (simulation stream or Elasticsearch polling)
    els.liveBtn.addEventListener('click', () => {
      state.live = !state.live;
      els.liveBtn.setAttribute('aria-pressed', String(state.live));
      els.liveLabel.textContent = state.live ? 'Live' : 'Paused';
      if (state.mode === 'live' && state.live) scheduleLiveFetch(0);
      render();
    });

    // Theme
    const applyTheme = (theme) => {
      document.documentElement.dataset.theme = theme;
      const dark = theme === 'dark';
      const label = dark ? 'Switch to light mode' : 'Switch to dark mode';
      els.themeBtn.setAttribute('aria-pressed', String(dark));
      els.themeBtn.setAttribute('aria-label', label);
      els.themeBtn.title = label;
      try { localStorage.setItem('sentinel-theme', theme); } catch (err) { /* storage off */ }
    };
    applyTheme(document.documentElement.dataset.theme === 'dark' ? 'dark' : 'light');
    els.themeBtn.addEventListener('click', () => {
      applyTheme(document.documentElement.dataset.theme === 'dark' ? 'light' : 'dark');
    });

    // Apps menu
    const closeMenu = () => {
      els.appsMenu.hidden = true;
      els.appsBtn.setAttribute('aria-expanded', 'false');
    };
    els.appsBtn.addEventListener('click', (e) => {
      e.stopPropagation();
      const open = els.appsMenu.hidden;
      els.appsMenu.hidden = !open;
      els.appsBtn.setAttribute('aria-expanded', String(open));
    });
    document.addEventListener('click', (e) => {
      if (!els.appsMenu.hidden && !e.target.closest('.popover-anchor')) closeMenu();
    });
    els.appsMenu.addEventListener('click', (e) => {
      if (e.target.closest('a')) closeMenu();
    });

    // Modal
    let lastFocus = null;
    const openModal = (key) => {
      const m = MODALS[key];
      if (!m) return;
      closeMenu();
      els.modalTitle.textContent = m.title;
      els.modalBody.innerHTML = m.html;
      lastFocus = document.activeElement;
      els.modal.hidden = false;
      document.documentElement.style.overflow = 'hidden';
      els.modalClose.focus();
    };
    const closeModal = () => {
      if (els.modal.hidden) return;
      els.modal.hidden = true;
      document.documentElement.style.overflow = '';
      if (lastFocus && typeof lastFocus.focus === 'function') lastFocus.focus();
    };
    document.addEventListener('click', (e) => {
      const t = e.target.closest('[data-modal]');
      if (t) openModal(t.dataset.modal);
    });
    els.modalClose.addEventListener('click', closeModal);
    els.modal.addEventListener('click', (e) => { if (e.target === els.modal) closeModal(); });
    document.addEventListener('keydown', (e) => {
      if (e.key === 'Escape') { closeModal(); closeMenu(); }
    });
  }

  /* ---------- Timers ---------- */
  function startTimers() {
    // Elasticsearch polling (only when live and not paused).
    window.setInterval(() => {
      if (!state.live || state.mode !== 'live') return;
      if (Date.now() - liveLastAt >= 2000) fetchLive();
    }, 2500);
    // Simulated stream (boot preview and fallback mode).
    window.setInterval(() => {
      if (!state.live || state.mode !== 'sim') return;
      const ev = makeEvent(null, null, Math.random() < 0.03, Date.now());
      ingestSim(ev);
      render();
    }, 2300);
  }

  /* ---------- Init ---------- */
  renderTiles();
  seedSim();
  useSimStore();
  wire();
  updateSourceUi();
  render();
  startTimers();
  // Prefer live Elasticsearch data; stay on the simulation and retry when it is not reachable.
  tryEnterLive(false).then((ok) => { if (!ok) scheduleReconnect(); });
})();
