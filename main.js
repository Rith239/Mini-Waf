// MiniWAF — main.js

// ── Sidebar toggle ──────────────────────────────────────
function toggleSidebar() {
  const sidebar = document.getElementById('sidebar');
  const wrapper = document.getElementById('mainWrapper');
  if (!sidebar) return;

  if (window.innerWidth <= 768) {
    sidebar.classList.toggle('open');
  } else {
    const collapsed = sidebar.classList.toggle('collapsed');
    if (wrapper) {
      wrapper.style.marginLeft = collapsed ? '0' : 'var(--sidebar-width)';
    }
  }
}

// Close sidebar on outside click (mobile)
document.addEventListener('click', function(e) {
  const sidebar = document.getElementById('sidebar');
  const btn = e.target.closest('[onclick="toggleSidebar()"]');
  if (!btn && sidebar && sidebar.classList.contains('open') && !sidebar.contains(e.target)) {
    sidebar.classList.remove('open');
  }
});

// ── Live stats refresh (dashboard page) ────────────────
function startLiveRefresh(intervalMs = 30000) {
  if (!document.querySelector('.stat-grid')) return;

  setInterval(async () => {
    try {
      const res  = await fetch('/api/stats');
      if (!res.ok) return;
      const data = await res.json();

      const totalEl   = document.querySelector('.stat-icon--total   + .stat-info .stat-value');
      const blockedEl = document.querySelector('.stat-icon--blocked + .stat-info .stat-value');
      const allowedEl = document.querySelector('.stat-icon--allowed + .stat-info .stat-value');

      if (totalEl)   totalEl.textContent   = data.total_requests;
      if (blockedEl) blockedEl.textContent = data.total_blocked;
      if (allowedEl) allowedEl.textContent = data.total_allowed;
    } catch { /* swallow */ }
  }, intervalMs);
}

// ── Animate stat numbers on load ─────────────────────────
function animateCounters() {
  document.querySelectorAll('.stat-value').forEach(el => {
    const target = parseInt(el.textContent, 10);
    if (isNaN(target) || target === 0) return;
    let current = 0;
    const step  = Math.ceil(target / 30);
    const timer = setInterval(() => {
      current = Math.min(current + step, target);
      el.textContent = current;
      if (current >= target) clearInterval(timer);
    }, 30);
  });
}

// ── Init ─────────────────────────────────────────────────
document.addEventListener('DOMContentLoaded', () => {
  animateCounters();
  startLiveRefresh(30000);
});
