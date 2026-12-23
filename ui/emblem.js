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

/// How far the flower has turned, so that a new picture of the shield goes on where the last one was.
let turned = 0;

/// The big shield on the overview. Trackers fly in; while the shield is up they bounce off the turning
/// flower, and while it is down they drift straight past. Every request really blocked sends one more.
/// Everything moves by the time that has passed, never by the number of pictures drawn, so it runs at the
/// same speed and as smoothly as the screen can show it.
function stage(box, on) {
  const canvas = document.createElement('canvas'), g = canvas.getContext('2d'), shield = mark(on), flower = shield.lastChild;
  box.replaceChildren(canvas, shield);
  const still = matchMedia('(prefers-reduced-motion: reduce)').matches, TURN = Math.PI * 2;
  let w = 0, h = 0, R = 0, dpr = 0, balls = [], rings = [], waiting = [], push = 0, speed = on ? 26 : 0, last = 0, next = 0;
  const kinds = ['tracker', 'tracker', 'ad'], css = getComputedStyle(document.documentElement), known = {}, colour = k => known[k] ||= css.getPropertyValue('--' + k).trim() || '#fff';
  const soft = x => { x = Math.max(0, Math.min(1, x)); return x * x * (3 - 2 * x); };
  function size() {
    dpr = devicePixelRatio || 1; w = box.clientWidth; h = box.clientHeight;
    canvas.width = Math.round(w * dpr); canvas.height = Math.round(h * dpr); g.setTransform(dpr, 0, 0, dpr, 0, 0); g.lineCap = 'round';
    R = shield.offsetWidth / 2 * .97;
  }
  function add(kind) {
    const a = Math.random() * TURN, far = Math.min(w, h) * .5, aim = on ? .35 : 1.1, v = 70 + Math.random() * 50;
    const x = w / 2 + Math.cos(a) * far, y = h / 2 + Math.sin(a) * far, b = Math.atan2(h / 2 + (Math.random() - .5) * R * 2 * aim - y, w / 2 + (Math.random() - .5) * R * 2 * aim - x);
    balls.push({ x, y, vx: Math.cos(b) * v, vy: Math.sin(b) * v, r: 3 + Math.random() * 3, c: colour(kind), life: 1, hit: 0, age: 0 });
  }
  function bounce(b, d) {
    // Put back on the rim, then thrown along its normal with some of the flower's spin.
    const nx = (b.x - w / 2) / d, ny = (b.y - h / 2) / d, v = 170 + Math.random() * 90;
    b.x = w / 2 + nx * (R + b.r); b.y = h / 2 + ny * (R + b.r);
    b.vx = nx * v - ny * 80; b.vy = ny * v + nx * 80; b.hit = 1; push = Math.min(push + 55, 190);
    rings.push({ a: Math.atan2(ny, nx), c: b.c, age: 0 });
  }
  function frame(t) {
    if (!canvas.isConnected) return;
    const dt = last ? Math.min(.05, (t - last) / 1000) : 0;
    last = t;
    if (box.clientWidth !== w || box.clientHeight !== h || devicePixelRatio !== dpr) size();
    if (t > next) { next = t + (waiting.length ? 110 : on ? 560 + Math.random() * 160 : 900); add(waiting.shift() || kinds[Math.floor(Math.random() * kinds.length)]); }
    // A hit gives the flower a push. Its speed swells and dies away instead of jumping.
    if (on) {
      push *= Math.exp(-1.1 * dt);
      speed += (26 + push - speed) * (1 - Math.exp(-7 * dt));
      turned = (turned + speed * dt) % 360;
      flower.style.transform = `rotate(${turned.toFixed(3)}deg)`;
    }
    g.clearRect(0, 0, w, h);
    const edge = Math.min(w, h) * .5;
    for (const b of balls) {
      b.age += dt;
      if (b.hit) { const slow = Math.exp(-1.5 * dt); b.vx *= slow; b.vy *= slow; b.life -= dt * 1.15; }
      b.x += b.vx * dt; b.y += b.vy * dt;
      const d = Math.hypot(b.x - w / 2, b.y - h / 2) || 1;
      if (on && !b.hit && d < R + b.r) bounce(b, d); else if (!b.hit && d > edge * 1.12) b.life = 0;
      if (b.life <= 0) continue;
      const alpha = soft(b.age * 2.2) * soft(b.life * 1.3) * (on ? 1 : .55) * soft((edge - d) / 26), r = b.r * (b.hit ? .55 + .45 * b.life : 1);
      if (alpha <= .01) continue;
      const tx = b.x - b.vx * .17, ty = b.y - b.vy * .17, tail = g.createLinearGradient(b.x, b.y, tx, ty);
      tail.addColorStop(0, b.c); tail.addColorStop(1, 'transparent');
      g.globalAlpha = alpha * .45; g.strokeStyle = tail; g.lineWidth = r * 1.4; g.beginPath(); g.moveTo(b.x, b.y); g.lineTo(tx, ty); g.stroke();
      g.globalAlpha = alpha; g.fillStyle = b.c; g.beginPath(); g.arc(b.x, b.y, r, 0, TURN); g.fill();
    }
    for (const r of rings) {
      r.age += dt * 1.7;
      const out = 1 - (1 - Math.min(1, r.age)) ** 3, left = 1 - soft(r.age);
      if (left <= 0) continue;
      g.globalAlpha = left * .8; g.strokeStyle = r.c; g.lineWidth = .6 + 2.6 * left; g.beginPath(); g.arc(w / 2, h / 2, R + 2 + out * 15, r.a - .3 - out * .16, r.a + .3 + out * .16); g.stroke();
    }
    g.globalAlpha = 1;
    balls = balls.filter(b => b.life > 0); rings = rings.filter(r => r.age < 1);
    requestAnimationFrame(frame);
  }
  if (!still) requestAnimationFrame(frame);
  return { caught(list) { waiting = waiting.concat(list).slice(0, 18); } };
}
