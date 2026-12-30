'use strict';
/// The mark of Dhaal: a round shield with a flower in it, green leaves around a red heart.
function svg(tag, props, ...kids) {
  const e = document.createElementNS('http://www.w3.org/2000/svg', tag);
  for (const [k, v] of Object.entries(props || {})) k.startsWith('on') ? e.addEventListener(k.slice(2), v) : e.setAttribute(k, v);
  e.append(...kids.filter(x => x !== null && x !== undefined && x !== false));
  return e;
}

let emblems = 0;
/// `part`: 'body' or 'flower' for one of the two alone, so that the flower can turn as a picture of its own.
function emblem(on, part) {
  const id = 'e' + (++emblems), url = n => `url(#${id}${n})`;
  const c = on
    ? { rim: ['#7ff0bd', '#0c7a50', '#054a31'], face: ['#0f4a36', '#04160f'], back: ['#0a6b45', '#04402a'], leaf: ['#5fe3a1', '#0b7d4f'], vein: '#c9ffe4', heart: ['#ff8f85', '#e5243b', '#97102a'], seed: '#ffd2cc' }
    : { rim: ['#b9c1bd', '#6d7571', '#4a514e'], face: ['#343b38', '#171b19'], back: ['#59615d', '#3b423f'], leaf: ['#98a19d', '#5b6460'], vein: '#cdd4d0', heart: ['#b4bab7', '#868e8a', '#5a625e'], seed: '#dfe4e1' };
  const stops = list => list.map((k, i) => svg('stop', { offset: i / (list.length - 1), 'stop-color': k }));
  const petal = (a, d, fill) => svg('path', { d, transform: `rotate(${a} 60 60)`, fill });
  const turn = i => i * 45;
  const body = part !== 'flower', flower = part !== 'body';
  return svg('svg', { viewBox: '0 0 120 120', 'aria-hidden': 'true' },
    svg('defs', {},
      svg('linearGradient', { id: id + 'r', x1: 0, y1: 0, x2: .7, y2: 1 }, ...stops(c.rim)),
      svg('radialGradient', { id: id + 'f', cx: .5, cy: .38, r: .68 }, ...stops(c.face)),
      svg('linearGradient', { id: id + 'b', x1: 0, y1: 0, x2: 0, y2: 1 }, ...stops(c.back)),
      svg('linearGradient', { id: id + 'l', x1: .1, y1: 0, x2: .6, y2: 1 }, ...stops(c.leaf)),
      svg('radialGradient', { id: id + 'h', cx: .38, cy: .32, r: .75 }, ...stops(c.heart))),
    body && svg('circle', { cx: 60, cy: 60, r: 58, fill: url('r') }),
    body && svg('circle', { cx: 60, cy: 60, r: 53, fill: url('f') }),
    body && svg('circle', { cx: 60, cy: 60, r: 49.5, fill: 'none', stroke: c.leaf[0], 'stroke-opacity': .28, 'stroke-width': .8 }),
    flower && svg('g', {},
      ...Array.from({ length: 8 }, (_, i) => petal(turn(i) + 22.5, 'M60 60C47 45 49 27 60 15.5C71 27 73 45 60 60Z', url('b'))),
      ...Array.from({ length: 8 }, (_, i) => petal(turn(i), 'M60 60C50.5 46 52 30 60 20C68 30 69.5 46 60 60Z', url('l'))),
      ...Array.from({ length: 8 }, (_, i) => svg('path', { d: 'M60 40V26', transform: `rotate(${turn(i)} 60 60)`, stroke: c.vein, 'stroke-opacity': .5, 'stroke-width': 1, 'stroke-linecap': 'round' })),
      svg('circle', { cx: 60, cy: 60, r: 16.5, fill: '#04160f', 'fill-opacity': .35 }),
      svg('circle', { cx: 60, cy: 60, r: 15, fill: url('h') }),
      ...Array.from({ length: 10 }, (_, i) => svg('circle', { cx: 60 + 10.6 * Math.cos(i * Math.PI / 5), cy: 60 + 10.6 * Math.sin(i * Math.PI / 5), r: 1, fill: c.seed, 'fill-opacity': .8 }))),
    body && svg('path', { d: 'M22 37A46 46 0 0 1 60 12', fill: 'none', stroke: '#fff', 'stroke-opacity': on ? .3 : .14, 'stroke-width': 2.4, 'stroke-linecap': 'round' }));
}

/// The mark with its flower free to turn. Only a finished picture is rotated, which costs the PC next to nothing.
function mark(on) {
  const m = document.createElement('div');
  m.className = 'mark' + (on ? ' up' : '');
  m.append(emblem(on, 'body'), emblem(on, 'flower'));
  return m;
}

/// The wheel and what flies around it, kept here so that a new picture of the shield goes on where the last one was.
/// Angles in radians, lengths in pixels from the middle of the shield, times in seconds.
const wheel = { turned: 0, speed: 0, balls: [], rings: [], waiting: [], due: 0, rate: 0, last: 0, x: 0, y: 0, vx: 0, vy: 0 };

/// A small ball of one colour, lit from the upper left, and the streak it draws behind itself. Painted once and then only
/// copied, which looks better than flat dots and costs less.
function ballOf(colour) {
  const paint = (w, h, f) => { const c = document.createElement('canvas'); c.width = w; c.height = h; f(c.getContext('2d')); return c; };
  const fade = (g, x0, y0, r0, x1, y1, r1, ...stops) => { const f = g.createRadialGradient(x0, y0, r0, x1, y1, r1); stops.forEach(([at, k]) => f.addColorStop(at, k)); return f; };
  return {
    ball: paint(64, 64, g => {
      g.beginPath(); g.arc(32, 32, 30, 0, Math.PI * 2); g.clip();
      g.fillStyle = colour; g.fillRect(0, 0, 64, 64);
      // The side away from the light, with a little light thrown back at its very edge.
      g.fillStyle = fade(g, 23, 21, 4, 30, 30, 34, [0, '#0000'], [.45, '#0001'], [.86, '#0009'], [1, '#0005']); g.fillRect(0, 0, 64, 64);
      g.fillStyle = fade(g, 22, 20, 0, 22, 20, 24, [0, '#ffffffb0'], [.4, '#ffffff40'], [1, '#fff0']); g.fillRect(0, 0, 64, 64);
      g.fillStyle = fade(g, 21, 18, 0, 21, 18, 7, [0, '#fff'], [.5, '#fffc'], [1, '#fff0']); g.fillRect(0, 0, 64, 64);
    }),
    tail: paint(96, 24, g => {
      const f = g.createLinearGradient(0, 0, 96, 0); f.addColorStop(0, colour); f.addColorStop(1, 'transparent');
      g.fillStyle = f; g.beginPath(); g.moveTo(0, 1); g.quadraticCurveTo(50, 6, 96, 12); g.quadraticCurveTo(50, 18, 0, 23); g.fill();
    }),
  };
}

/// The big shield on the overview. Every catch is one small ball, and there are no others: many catches, many balls. Each one
/// strikes the rim, gives the flower a push by its own speed and weight, and falls away. Left in peace, the flower turns slowly.
/// Everything moves by the time that has passed, never by the number of pictures drawn, so it runs at the same speed on every screen.
/// With `rest` saying yes it does not even do that: it stands still until something strikes it, and nothing is drawn meanwhile.
function stage(box, on, rest) {
  const canvas = document.createElement('canvas'), g = canvas.getContext('2d'), shield = mark(on), flower = shield.lastChild;
  box.replaceChildren(canvas, shield);
  const still = matchMedia('(prefers-reduced-motion: reduce)').matches, TURN = Math.PI * 2, me = wheel;
  let w = 0, h = 0, R = 0, dpr = 0, clean = false, asleep = false;
  const css = getComputedStyle(document.documentElement), known = {}, colour = k => known[k] ||= css.getPropertyValue('--' + k).trim() || '#fff', painted = {}, look = c => painted[c] ||= ballOf(c);
  const soft = x => { x = Math.max(0, Math.min(1, x)); return x * x * (3 - 2 * x); };
  function size() {
    dpr = devicePixelRatio || 1; w = box.clientWidth; h = box.clientHeight;
    canvas.width = Math.round(w * dpr); canvas.height = Math.round(h * dpr); g.setTransform(dpr, 0, 0, dpr, w / 2 * dpr, h / 2 * dpr); g.lineCap = 'round';
    R = shield.offsetWidth / 2 * .97;
  }
  /// One catch comes flying. It hits off the middle, always on the side that drives the flower on, and harder in a storm.
  function add(kind) {
    const a = Math.random() * TURN, nx = Math.cos(a), ny = Math.sin(a), slant = .45 + Math.random() * .6, r = 2.7 + Math.random() * 1.9;
    const v = (270 + 620 * (1 - Math.exp(-me.rate / 14))) * (.85 + Math.random() * .3), into = -Math.cos(slant) * v, along = Math.sin(slant) * v;
    const vx = nx * into - ny * along, vy = ny * into + nx * along, way = (Math.min(w, h) * .62 - R) / Math.cos(slant) / v;
    me.balls.push({ x: nx * (R + r) - vx * way, y: ny * (R + r) - vy * way, vx, vy, r, c: colour(kind), life: 1, hit: false, age: 0 });
  }
  function strike(b, d) {
    const nx = b.x / d, ny = b.y / d, into = b.vx * nx + b.vy * ny, along = b.vy * nx - b.vx * ny, rim = me.speed * R, slip = along - rim, weight = (b.r / 3.6) ** 2;
    // The faster the rim already runs, the less a ball can add, just as with a real wheel.
    me.speed += .16 * weight * slip / R;
    me.vx += nx * into * .06 * weight; me.vy += ny * into * .06 * weight;
    const back = -into * (.4 + Math.random() * .25), side = rim + slip * .55;
    b.x = nx * (R + b.r); b.y = ny * (R + b.r); b.vx = nx * back - ny * side; b.vy = ny * back + nx * side; b.hit = true; b.flat = Math.min(.42, into / -1500); b.lean = Math.atan2(ny, nx);
    if (me.rings.length < 40) me.rings.push({ a: Math.atan2(ny, nx), c: b.c, age: 0 });
  }
  function frame(t) {
    if (!canvas.isConnected) return;
    // Nobody looked for a while: what waited since then is history too.
    if (t - me.last > 1000) me.waiting.length = 0;
    const dt = me.last ? Math.min(.05, Math.max(0, t - me.last) / 1000) : 0;
    me.last = t;
    if (box.clientWidth !== w || box.clientHeight !== h || devicePixelRatio !== dpr) size();
    // A burst arrives in one piece and is let go within about half a second, so none is left out and none is late.
    me.due = me.waiting.length ? me.due + dt * Math.max(9, me.waiting.length / .45) : 0;
    let sent = 0;
    while (me.due >= 1 && me.waiting.length) { add(me.waiting.shift()); me.due--; sent++; }
    me.rate = me.rate * Math.exp(-dt / .9) + sent / .9;
    // Friction in the hub: it runs down over some seconds, to its calm pace or, switched off, to a stop.
    const pace = on && !rest() ? .3 : 0;
    me.speed += (pace - me.speed) * (1 - Math.exp(-.42 * dt));
    if (!pace && Math.abs(me.speed) < .01) me.speed = 0;
    me.turned = (me.turned + me.speed * dt) % TURN;
    flower.style.transform = `rotate(${me.turned.toFixed(5)}rad)`;
    // The shield gives way a little under the blows and springs back.
    me.vx += (-420 * me.x - 17 * me.vx) * dt; me.vy += (-420 * me.y - 17 * me.vy) * dt;
    me.x = Math.max(-5, Math.min(5, me.x + me.vx * dt)); me.y = Math.max(-5, Math.min(5, me.y + me.vy * dt));
    shield.style.translate = `${me.x.toFixed(2)}px ${me.y.toFixed(2)}px`;
    const busy = me.balls.length || me.rings.length;
    if (busy || !clean) g.clearRect(-w / 2, -h / 2, w, h);
    clean = !busy;
    for (const b of me.balls) {
      b.age += dt;
      if (b.hit) { b.vy += 520 * dt; const slow = Math.exp(-.9 * dt); b.vx *= slow; b.vy *= slow; b.life -= dt * 1.25; }
      b.x += b.vx * dt; b.y += b.vy * dt;
      const d = Math.hypot(b.x, b.y) || 1;
      if (!b.hit && d < R + b.r) strike(b, d); else if (b.age > 3) b.life = 0;
      const alpha = soft(b.age * 9) * soft(b.life * 1.6) * soft(Math.min(w / 2 - Math.abs(b.x), h / 2 - Math.abs(b.y)) / 30);
      if (alpha <= .01) continue;
      const pic = look(b.c), far = Math.hypot(b.vx, b.vy) * .034;
      if (far > b.r) { g.save(); g.translate(b.x, b.y); g.rotate(Math.atan2(-b.vy, -b.vx)); g.globalAlpha = alpha * .42; g.drawImage(pic.tail, 0, -b.r * .85, far, b.r * 1.7); g.restore(); }
      g.globalAlpha = alpha;
      // Pressed flat by the blow for a moment. The light stays where it is, so the picture itself is never turned otherwise.
      if (b.flat > .02) {
        b.flat *= Math.exp(-16 * dt);
        g.save(); g.translate(b.x, b.y); g.rotate(b.lean); g.scale(1 - b.flat, 1 + b.flat * .6); g.rotate(-b.lean); g.drawImage(pic.ball, -b.r, -b.r, b.r * 2, b.r * 2); g.restore();
      } else g.drawImage(pic.ball, b.x - b.r, b.y - b.r, b.r * 2, b.r * 2);
    }
    for (const r of me.rings) {
      r.age += dt * 2.6;
      const out = 1 - (1 - Math.min(1, r.age)) ** 3, left = 1 - soft(r.age);
      if (left <= 0) continue;
      g.globalAlpha = left * .75; g.strokeStyle = r.c; g.lineWidth = .5 + 2 * left; g.beginPath(); g.arc(0, 0, R + 1 + out * 9, r.a - .1 - out * .16, r.a + .1 + out * .16); g.stroke();
    }
    g.globalAlpha = 1;
    me.balls = me.balls.filter(b => b.life > 0); me.rings = me.rings.filter(r => r.age < 1);
    // Left in peace the flower creeps, less than a pixel in a twentieth of a second. More pictures than that would show nothing new.
    if (busy || me.waiting.length || Math.abs(me.speed) > .5 || !clean) requestAnimationFrame(frame);
    else if (me.speed) setTimeout(requestAnimationFrame, 42, frame);
    else asleep = true;
  }
  if (!still) requestAnimationFrame(frame);
  // What was caught while nobody looked is history; it does not come flying afterwards.
  return {
    caught(events) {
      if (still) return;
      if (on) me.waiting.push(...events.filter(e => e.blocked && Date.now() / 1000 - e.time < 6).map(e => e.category));
      if (asleep && (me.waiting.length || on && !rest())) { asleep = false; me.last = performance.now(); requestAnimationFrame(frame); }
    },
  };
}
