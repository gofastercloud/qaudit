/* Animated obsidian post-quantum lattice + luminous particle canvas for qaudit demo scenes */
(function () {
  const canvas = document.getElementById('bg-canvas');
  if (!canvas) return;
  const ctx = canvas.getContext('2d');
  const W = 1280;
  const H = 720;
  canvas.width = W;
  canvas.height = H;

  const theme = document.body.dataset.theme || 'scanner';
  const palettes = {
    scanner: { primary: [56, 189, 248], secondary: [16, 185, 129] },
    ai: { primary: [167, 139, 250], secondary: [56, 189, 248] },
    integrations: { primary: [251, 191, 36], secondary: [56, 189, 248] }
  };
  const pal = palettes[theme] || palettes.scanner;
  const rgba = (rgb, a) => `rgba(${rgb[0]}, ${rgb[1]}, ${rgb[2]}, ${a})`;

  // Deterministic PRNG for repeatable recordings
  let seed = 133742;
  const rand = () => {
    seed = (seed * 1664525 + 1013904223) >>> 0;
    return seed / 4294967296;
  };

  const nodes = Array.from({ length: 42 }, (_, i) => ({
    x: rand() * W,
    y: rand() * H,
    vx: (rand() - 0.5) * 0.55,
    vy: (rand() - 0.5) * 0.45,
    r: 1.5 + rand() * 2.4,
    phase: rand() * Math.PI * 2,
    alt: i % 3 === 0
  }));

  let t = 0;
  function draw() {
    t += 0.016;
    ctx.clearRect(0, 0, W, H);

    // Subtle perspective hex/grid horizon lines
    ctx.save();
    ctx.strokeStyle = rgba(pal.primary, 0.055);
    ctx.lineWidth = 1;
    const step = 64;
    const offset = (t * 18) % step;
    for (let x = -step; x <= W + step; x += step) {
      ctx.beginPath();
      ctx.moveTo(x + offset * 0.35, 0);
      ctx.lineTo(x + offset * 0.35, H);
      ctx.stroke();
    }
    for (let y = -step; y <= H + step; y += step) {
      ctx.beginPath();
      ctx.moveTo(0, y + offset * 0.25);
      ctx.lineTo(W, y + offset * 0.25);
      ctx.stroke();
    }
    ctx.restore();

    // Sweeping photonic wave ribbon
    ctx.save();
    ctx.beginPath();
    for (let x = 0; x <= W; x += 12) {
      const y = H * 0.52 + Math.sin(x * 0.0055 + t * 2.1) * 58 + Math.cos(x * 0.011 - t * 1.4) * 24;
      if (x === 0) ctx.moveTo(x, y);
      else ctx.lineTo(x, y);
    }
    const grad = ctx.createLinearGradient(0, 0, W, 0);
    grad.addColorStop(0, rgba(pal.primary, 0));
    grad.addColorStop(0.3, rgba(pal.primary, 0.22));
    grad.addColorStop(0.7, rgba(pal.secondary, 0.24));
    grad.addColorStop(1, rgba(pal.secondary, 0));
    ctx.strokeStyle = grad;
    ctx.lineWidth = 2.2;
    ctx.stroke();
    ctx.restore();

    // Update & connect lattice nodes
    for (let i = 0; i < nodes.length; i++) {
      const n = nodes[i];
      n.x += n.vx;
      n.y += n.vy;
      if (n.x < -20) n.x = W + 20;
      if (n.x > W + 20) n.x = -20;
      if (n.y < -20) n.y = H + 20;
      if (n.y > H + 20) n.y = -20;
    }

    for (let i = 0; i < nodes.length; i++) {
      const a = nodes[i];
      for (let j = i + 1; j < nodes.length; j++) {
        const b = nodes[j];
        const dx = a.x - b.x;
        const dy = a.y - b.y;
        const dist = Math.hypot(dx, dy);
        if (dist < 175) {
          const alpha = (1 - dist / 175) * 0.22;
          ctx.strokeStyle = rgba(a.alt ? pal.secondary : pal.primary, alpha);
          ctx.lineWidth = 1;
          ctx.beginPath();
          ctx.moveTo(a.x, a.y);
          ctx.lineTo(b.x, b.y);
          ctx.stroke();
        }
      }
    }

    for (const n of nodes) {
      const glow = 0.55 + 0.45 * Math.sin(t * 2.6 + n.phase);
      const col = n.alt ? pal.secondary : pal.primary;
      ctx.fillStyle = rgba(col, 0.45 + glow * 0.45);
      ctx.beginPath();
      ctx.arc(n.x, n.y, n.r, 0, Math.PI * 2);
      ctx.fill();
    }

    requestAnimationFrame(draw);
  }
  draw();

  // Animated tabular counters
  window.animateCounters = function () {
    document.querySelectorAll('[data-count-to]').forEach((el) => {
      const target = parseFloat(el.dataset.countTo);
      const decimals = parseInt(el.dataset.decimals || '0', 10);
      const prefix = el.dataset.prefix || '';
      const suffix = el.dataset.suffix || '';
      const delay = parseInt(el.dataset.delay || '500', 10);
      const duration = parseInt(el.dataset.duration || '1100', 10);
      setTimeout(() => {
        const start = performance.now();
        function step(now) {
          const p = Math.min(1, (now - start) / duration);
          const eased = 1 - Math.pow(1 - p, 3);
          const val = (target * eased).toFixed(decimals);
          el.textContent = `${prefix}${val}${suffix}`;
          if (p < 1) requestAnimationFrame(step);
        }
        requestAnimationFrame(step);
      }, delay);
    });
  };
  if (document.readyState === 'loading') {
    document.addEventListener('DOMContentLoaded', window.animateCounters);
  } else {
    window.animateCounters();
  }
})();
