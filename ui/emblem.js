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

/// The big shield on the overview. Trackers fly in; while the shield is up they bounce off the turning
/// flower, and while it is down they drift straight past. Every request really blocked sends one more.
function stage(box, on) {
  const canvas = document.createElement('canvas'), g = canvas.getContext('2d'), shield = mark(on), flower = shield.lastChild;
  box.replaceChildren(canvas, shield);
  const still = matchMedia('(prefers-reduced-motion: reduce)').matches;
  let w = 0, h = 0, R = 0, balls = [], rings = [], waiting = [], push = 0, spin = null, last = 0, next = 0;
  const kinds = ['tracker', 'tracker', 'ad'], css = getComputedStyle(document.documentElement), colour = k => css.getPropertyValue('--' + k).trim() || '#fff';
  const size = () => { const d = devicePixelRatio || 1; w = box.clientWidth; h = box.clientHeight; canvas.width = w * d; canvas.height = h * d; g.setTransform(d, 0, 0, d, 0, 0); R = shield.offsetWidth / 2 * .97; };
  function add(kind) {
    const a = Math.random() * Math.PI * 2, far = Math.min(w, h) * .5, aim = on ? .35 : 1.1, v = 70 + Math.random() * 60;
    const x = w / 2 + Math.cos(a) * far, y = h / 2 + Math.sin(a) * far, b = Math.atan2(h / 2 + (Math.random() - .5) * R * 2 * aim - y, w / 2 + (Math.random() - .5) * R * 2 * aim - x);
    balls.push({ x, y, vx: Math.cos(b) * v, vy: Math.sin(b) * v, r: 3 + Math.random() * 3.2, c: colour(kind), life: 1, hit: false, age: 0 });
  }
  function hit(b, nx, ny) {
    // Thrown back along the rim's normal, with some of the flower's spin.
    const v = 190 + Math.random() * 110;
    b.vx = nx * v - ny * 90; b.vy = ny * v + nx * 90; b.hit = true; push = Math.min(push + 60, 220);
    rings.push({ a: Math.atan2(ny, nx), c: b.c, life: 1 });
  }
  function frame(t) {
    if (!canvas.isConnected) return;
    if (t - last < 20) return void requestAnimationFrame(frame);
    const dt = Math.min(.05, (t - last) / 1000 || 0); last = t;
    if (canvas.clientWidth !== w || !R) size();
    if (t > next) { next = t + (waiting.length ? 110 : on ? 620 : 900); add(waiting.shift() || kinds[Math.floor(Math.random() * kinds.length)]); }
    // A hit gives the flower a push.
    if (on && push) { spin = spin || flower.getAnimations()[0]; push = push < 2 ? 0 : push * .97; if (spin) spin.playbackRate = 1 + push / 24; }
    g.clearRect(0, 0, w, h);
    for (const b of balls) {
      b.age += dt; b.x += b.vx * dt; b.y += b.vy * dt;
      const dx = b.x - w / 2, dy = b.y - h / 2, d = Math.hypot(dx, dy);
      if (on && !b.hit && d < R + b.r) hit(b, dx / d, dy / d);
      if (b.hit) { b.life -= dt * 1.25; b.vx *= .985; b.vy *= .985; } else if (d > Math.min(w, h) * .56) b.life = 0;
      if (b.life <= 0) continue;
      const alpha = Math.min(1, b.age * 2) * b.life * (on ? 1 : .55) * Math.max(0, Math.min(1, (Math.min(w, h) * .5 - d) / 22)), tail = g.createLinearGradient(b.x, b.y, b.x - b.vx * .16, b.y - b.vy * .16);
      tail.addColorStop(0, b.c); tail.addColorStop(1, 'transparent');
      g.globalAlpha = alpha * .5; g.strokeStyle = tail; g.lineWidth = b.r * 1.3; g.lineCap = 'round'; g.beginPath(); g.moveTo(b.x, b.y); g.lineTo(b.x - b.vx * .16, b.y - b.vy * .16); g.stroke();
      g.globalAlpha = alpha; g.fillStyle = b.c; g.beginPath(); g.arc(b.x, b.y, b.r * (b.hit ? .5 + b.life / 2 : 1), 0, 7); g.fill();
    }
    for (const r of rings) {
      r.life -= dt * 2.4; if (r.life <= 0) continue;
      g.globalAlpha = r.life * .9; g.strokeStyle = r.c; g.lineWidth = 3 * r.life; g.beginPath(); g.arc(w / 2, h / 2, R + 3 + (1 - r.life) * 14, r.a - .42, r.a + .42); g.stroke();
    }
    g.globalAlpha = 1;
    balls = balls.filter(b => b.life > 0); rings = rings.filter(r => r.life > 0);
    requestAnimationFrame(frame);
  }
  if (!still) requestAnimationFrame(frame);
  return { caught(list) { waiting = waiting.concat(list).slice(0, 18); } };
}
