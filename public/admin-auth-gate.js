(function () {
  'use strict';

  const AUTH_ENDPOINTS = {
    status: '/api/admin/auth/status',
    setup: '/api/admin/auth/setup',
    login: '/api/admin/auth/login',
    reset: '/api/admin/auth/reset-password',
  };
  const ADMIN_BEARER_KEY = 'nc_admin_bearer_v1';

  function getAdminBearer() {
    try {
      return sessionStorage.getItem(ADMIN_BEARER_KEY) || '';
    } catch (_) {
      return '';
    }
  }

  function saveAdminBearer(token) {
    try {
      if (typeof token === 'string' && token) {
        sessionStorage.setItem(ADMIN_BEARER_KEY, token);
      }
    } catch (_) {}
  }

  let modalRoot = null;
  let activeMode = 'login'; // 'setup' | 'login' | 'reset'

  function ensureModalDom() {
    if (modalRoot) return modalRoot;
    const wrapper = document.createElement('div');
    wrapper.id = 'storefront-admin-auth-modal';
    wrapper.className = 'hidden fixed inset-0 z-50 flex items-center justify-center p-4';
    wrapper.setAttribute('role', 'dialog');
    wrapper.setAttribute('aria-modal', 'true');
    wrapper.setAttribute('aria-labelledby', 'sf-admin-auth-title');

    wrapper.innerHTML = `
      <div id="sf-admin-auth-backdrop" class="fixed inset-0 bg-stone-950/65 backdrop-blur-[2px]"></div>
      <div class="relative z-10 w-full max-w-md bg-white border border-stonewarm rounded-2xl shadow-2xl overflow-hidden">
        <div class="px-5 py-4 bg-[#431067] text-white flex items-center justify-between gap-3">
          <div>
            <p class="text-[11px] uppercase tracking-[0.16em] text-gold-soft font-semibold">Neydhal Clothing · Console</p>
            <h2 id="sf-admin-auth-title" class="font-display text-xl font-semibold">Admin Inventory Sign In</h2>
          </div>
          <button
            id="sf-admin-auth-close"
            type="button"
            aria-label="Close admin login dialog"
            class="w-8 h-8 rounded-full bg-white/15 hover:bg-white/25 text-white flex items-center justify-center transition-colors"
          >
            <i class="fa-solid fa-xmark text-sm" aria-hidden="true"></i>
          </button>
        </div>

        <div class="p-5 space-y-4">
          <p id="sf-admin-auth-error" class="hidden text-xs font-medium text-rose-700 bg-rose-50 border border-rose-200 rounded-lg px-3 py-2"></p>
          <p id="sf-admin-auth-success" class="hidden text-xs font-medium text-emerald-800 bg-emerald-50 border border-emerald-200 rounded-lg px-3 py-2"></p>

          <!-- Setup Form (First Run) -->
          <form id="sf-admin-setup-form" class="hidden space-y-3.5">
            <div class="bg-sand/70 border border-stonewarm rounded-lg px-3 py-2.5 text-xs text-stone-700">
              No admin account has been configured yet. Create your primary admin username, password, and password reset passcode to protect Admin Inventory.
            </div>
            <div>
              <label for="sf-setup-username" class="block text-xs font-semibold text-stone-800 mb-1">Admin Username *</label>
              <input id="sf-setup-username" type="text" required autocomplete="username" placeholder="e.g. admin" class="w-full px-3.5 py-2 text-sm bg-ivory border border-stonewarm rounded-lg focus:outline-none focus:ring-2 focus:ring-[#431067]/30 focus:border-[#431067]" />
            </div>
            <div>
              <label for="sf-setup-password" class="block text-xs font-semibold text-stone-800 mb-1">Password (min 6 chars) *</label>
              <input id="sf-setup-password" type="password" required autocomplete="new-password" placeholder="Create admin password" class="w-full px-3.5 py-2 text-sm bg-ivory border border-stonewarm rounded-lg focus:outline-none focus:ring-2 focus:ring-[#431067]/30 focus:border-[#431067]" />
            </div>
            <div>
              <label for="sf-setup-passcode" class="block text-xs font-semibold text-stone-800 mb-1">Password Reset Passcode (min 4 chars) *</label>
              <input id="sf-setup-passcode" type="password" required autocomplete="off" placeholder="Secret passcode for password recovery" class="w-full px-3.5 py-2 text-sm font-mono bg-ivory border border-stonewarm rounded-lg focus:outline-none focus:ring-2 focus:ring-[#431067]/30 focus:border-[#431067]" />
            </div>
            <button type="submit" class="w-full py-2.5 text-sm font-semibold text-white bg-[#431067] hover:bg-[#2F094B] rounded-lg shadow-sm transition-colors">
              Create Admin &amp; Open Inventory
            </button>
          </form>

          <!-- Login Form -->
          <form id="sf-admin-login-form" class="hidden space-y-3.5">
            <div>
              <label for="sf-login-username" class="block text-xs font-semibold text-stone-800 mb-1">Admin Username *</label>
              <input id="sf-login-username" type="text" required autocomplete="username" placeholder="Enter admin username" class="w-full px-3.5 py-2 text-sm bg-ivory border border-stonewarm rounded-lg focus:outline-none focus:ring-2 focus:ring-[#431067]/30 focus:border-[#431067]" />
            </div>
            <div>
              <label for="sf-login-password" class="block text-xs font-semibold text-stone-800 mb-1">Password *</label>
              <input id="sf-login-password" type="password" required autocomplete="current-password" placeholder="Enter password" class="w-full px-3.5 py-2 text-sm bg-ivory border border-stonewarm rounded-lg focus:outline-none focus:ring-2 focus:ring-[#431067]/30 focus:border-[#431067]" />
            </div>
            <button type="submit" class="w-full py-2.5 text-sm font-semibold text-white bg-[#431067] hover:bg-[#2F094B] rounded-lg shadow-sm transition-colors">
              Sign In to Admin Inventory
            </button>
            <div class="pt-1 text-center">
              <button id="sf-goto-reset-btn" type="button" class="text-xs font-medium text-[#431067] hover:underline underline-offset-2">
                Forgot password? Reset with Passcode
              </button>
            </div>
          </form>

          <!-- Reset Password Form -->
          <form id="sf-admin-reset-form" class="hidden space-y-3.5">
            <div>
              <label for="sf-reset-username" class="block text-xs font-semibold text-stone-800 mb-1">Admin Username *</label>
              <input id="sf-reset-username" type="text" required autocomplete="username" placeholder="Enter admin username" class="w-full px-3.5 py-2 text-sm bg-ivory border border-stonewarm rounded-lg focus:outline-none focus:ring-2 focus:ring-[#431067]/30 focus:border-[#431067]" />
            </div>
            <div>
              <label for="sf-reset-passcode" class="block text-xs font-semibold text-stone-800 mb-1">Password Reset Passcode *</label>
              <input id="sf-reset-passcode" type="password" required autocomplete="off" placeholder="Enter defined reset passcode" class="w-full px-3.5 py-2 text-sm font-mono bg-ivory border border-stonewarm rounded-lg focus:outline-none focus:ring-2 focus:ring-[#431067]/30 focus:border-[#431067]" />
            </div>
            <div>
              <label for="sf-reset-new-password" class="block text-xs font-semibold text-stone-800 mb-1">New Password (min 6 chars) *</label>
              <input id="sf-reset-new-password" type="password" required autocomplete="new-password" placeholder="Enter new password" class="w-full px-3.5 py-2 text-sm bg-ivory border border-stonewarm rounded-lg focus:outline-none focus:ring-2 focus:ring-[#431067]/30 focus:border-[#431067]" />
            </div>
            <button type="submit" class="w-full py-2.5 text-sm font-semibold text-white bg-[#431067] hover:bg-[#2F094B] rounded-lg shadow-sm transition-colors">
              Reset Admin Password
            </button>
            <div class="pt-1 text-center">
              <button id="sf-back-to-login-btn" type="button" class="text-xs font-medium text-stone-600 hover:text-[#431067] hover:underline underline-offset-2">
                Back to Sign In
              </button>
            </div>
          </form>
        </div>
      </div>
    `;

    document.body.appendChild(wrapper);
    modalRoot = wrapper;

    const closeBtn = wrapper.querySelector('#sf-admin-auth-close');
    const backdrop = wrapper.querySelector('#sf-admin-auth-backdrop');
    const gotoResetBtn = wrapper.querySelector('#sf-goto-reset-btn');
    const backLoginBtn = wrapper.querySelector('#sf-back-to-login-btn');
    const setupForm = wrapper.querySelector('#sf-admin-setup-form');
    const loginForm = wrapper.querySelector('#sf-admin-login-form');
    const resetForm = wrapper.querySelector('#sf-admin-reset-form');

    if (closeBtn) closeBtn.addEventListener('click', closeModal);
    if (backdrop) backdrop.addEventListener('click', closeModal);
    if (gotoResetBtn) gotoResetBtn.addEventListener('click', () => setMode('reset'));
    if (backLoginBtn) backLoginBtn.addEventListener('click', () => setMode('login'));

    document.addEventListener('keydown', (e) => {
      if (e.key === 'Escape' && modalRoot && !modalRoot.classList.contains('hidden')) {
        closeModal();
      }
    });

    if (setupForm) {
      setupForm.addEventListener('submit', async (e) => {
        e.preventDefault();
        clearMessages();
        const username = (wrapper.querySelector('#sf-setup-username')?.value || '').trim();
        const password = wrapper.querySelector('#sf-setup-password')?.value || '';
        const resetPasscode = (wrapper.querySelector('#sf-setup-passcode')?.value || '').trim();
        try {
          const data = await apiPost(AUTH_ENDPOINTS.setup, { username, password, resetPasscode });
          if (data && data.token) saveAdminBearer(data.token);
          window.location.href = 'admin.html';
        } catch (err) {
          showError(err.message || 'Could not complete setup.');
        }
      });
    }

    if (loginForm) {
      loginForm.addEventListener('submit', async (e) => {
        e.preventDefault();
        clearMessages();
        const username = (wrapper.querySelector('#sf-login-username')?.value || '').trim();
        const password = wrapper.querySelector('#sf-login-password')?.value || '';
        try {
          const data = await apiPost(AUTH_ENDPOINTS.login, { username, password });
          if (data && data.token) saveAdminBearer(data.token);
          window.location.href = 'admin.html';
        } catch (err) {
          showError(err.message || 'Invalid credentials.');
        }
      });
    }

    if (resetForm) {
      resetForm.addEventListener('submit', async (e) => {
        e.preventDefault();
        clearMessages();
        const username = (wrapper.querySelector('#sf-reset-username')?.value || '').trim();
        const resetPasscode = (wrapper.querySelector('#sf-reset-passcode')?.value || '').trim();
        const newPassword = wrapper.querySelector('#sf-reset-new-password')?.value || '';
        try {
          await apiPost(AUTH_ENDPOINTS.reset, { username, resetPasscode, newPassword });
          const loginUser = wrapper.querySelector('#sf-login-username');
          const loginPass = wrapper.querySelector('#sf-login-password');
          if (loginUser) loginUser.value = username;
          if (loginPass) loginPass.value = '';
          resetForm.reset();
          setMode('login');
          showSuccess('Password reset successfully. Please sign in with your new password.');
        } catch (err) {
          showError(err.message || 'Could not reset password.');
        }
      });
    }

    return modalRoot;
  }

  function clearMessages() {
    if (!modalRoot) return;
    const errEl = modalRoot.querySelector('#sf-admin-auth-error');
    const okEl = modalRoot.querySelector('#sf-admin-auth-success');
    if (errEl) {
      errEl.textContent = '';
      errEl.classList.add('hidden');
    }
    if (okEl) {
      okEl.textContent = '';
      okEl.classList.add('hidden');
    }
  }

  function showError(msg) {
    if (!modalRoot) return;
    const errEl = modalRoot.querySelector('#sf-admin-auth-error');
    if (errEl) {
      errEl.textContent = msg;
      errEl.classList.remove('hidden');
    }
  }

  function showSuccess(msg) {
    if (!modalRoot) return;
    const okEl = modalRoot.querySelector('#sf-admin-auth-success');
    if (okEl) {
      okEl.textContent = msg;
      okEl.classList.remove('hidden');
    }
  }

  function setMode(mode) {
    activeMode = mode;
    const root = ensureModalDom();
    clearMessages();
    const titleEl = root.querySelector('#sf-admin-auth-title');
    const setupForm = root.querySelector('#sf-admin-setup-form');
    const loginForm = root.querySelector('#sf-admin-login-form');
    const resetForm = root.querySelector('#sf-admin-reset-form');

    setupForm?.classList.toggle('hidden', mode !== 'setup');
    loginForm?.classList.toggle('hidden', mode !== 'login');
    resetForm?.classList.toggle('hidden', mode !== 'reset');

    if (titleEl) {
      titleEl.textContent =
        mode === 'setup'
          ? 'First-Time Admin Setup'
          : mode === 'reset'
            ? 'Reset Admin Password'
            : 'Admin Inventory Sign In';
    }

    setTimeout(() => {
      if (mode === 'setup') root.querySelector('#sf-setup-username')?.focus();
      else if (mode === 'reset') root.querySelector('#sf-reset-username')?.focus();
      else root.querySelector('#sf-login-username')?.focus();
    }, 40);
  }

  function closeModal() {
    if (modalRoot) modalRoot.classList.add('hidden');
  }

  async function apiPost(url, body) {
    const bearer = getAdminBearer();
    const res = await fetch(url, {
      method: 'POST',
      credentials: 'include',
      headers: {
        'Content-Type': 'application/json',
        'X-Requested-With': 'XMLHttpRequest',
        ...(bearer ? { Authorization: `Bearer ${bearer}` } : {}),
      },
      body: JSON.stringify(body),
    });
    const data = await res.json().catch(() => ({}));
    if (!res.ok) {
      throw new Error(data.error || 'Request failed');
    }
    return data;
  }

  let gateOpening = false;

  async function openAdminAuthGate() {
    if (gateOpening) return;
    gateOpening = true;
    try {
      const bearer = getAdminBearer();
      const res = await fetch(AUTH_ENDPOINTS.status, {
        credentials: 'include',
        cache: 'no-store',
        headers: bearer ? { Authorization: `Bearer ${bearer}` } : undefined,
      });
      const status = await res.json();
      if (status.authenticated) {
        window.location.href = 'admin.html';
        return;
      }
      window.location.href = 'admin-login.html';
    } catch (_) {
      window.location.href = 'admin-login.html';
    } finally {
      gateOpening = false;
    }
  }

  function handleAdminNavClick(e) {
    e.preventDefault();
    openAdminAuthGate();
  }

  function initAdminShortcuts() {
    // 1. Keyboard shortcuts: Alt+Shift+A, Ctrl+Alt+A, or Ctrl/Cmd+Shift+A
    document.addEventListener('keydown', (e) => {
      if (e.repeat) return;
      const key = (e.key || '').toLowerCase();
      if (key !== 'a') return;
      const isAltShift = e.altKey && e.shiftKey && !e.ctrlKey && !e.metaKey;
      const isCtrlAlt = e.ctrlKey && e.altKey && !e.shiftKey && !e.metaKey;
      const isModShift = (e.ctrlKey || e.metaKey) && e.shiftKey && !e.altKey;
      if (isAltShift || isCtrlAlt || isModShift) {
        e.preventDefault();
        openAdminAuthGate();
      }
    });

    // 2. Discreet footer brand tap (3 quick clicks/taps) & long-press (1.5s) shortcut for desktop & mobile
    const footerBrand = document.querySelector('footer > div > div:first-child');
    if (footerBrand) {
      let tapCount = 0;
      let tapResetTimer = null;
      let holdTimer = null;
      let startX = 0;
      let startY = 0;
      let triggeredByHold = false;

      footerBrand.addEventListener('click', () => {
        if (triggeredByHold) {
          triggeredByHold = false;
          return;
        }
        tapCount += 1;
        clearTimeout(tapResetTimer);
        if (tapCount >= 3) {
          tapCount = 0;
          openAdminAuthGate();
          return;
        }
        tapResetTimer = setTimeout(() => {
          tapCount = 0;
        }, 2500);
      });

      footerBrand.addEventListener('pointerdown', (e) => {
        if (e.button && e.button !== 0) return;
        triggeredByHold = false;
        startX = e.clientX;
        startY = e.clientY;
        clearTimeout(holdTimer);
        holdTimer = setTimeout(() => {
          triggeredByHold = true;
          tapCount = 0;
          openAdminAuthGate();
        }, 1500);
      });

      const cancelHold = () => {
        clearTimeout(holdTimer);
      };

      footerBrand.addEventListener('pointermove', (e) => {
        if (!holdTimer) return;
        if (Math.abs(e.clientX - startX) > 10 || Math.abs(e.clientY - startY) > 10) {
          cancelHold();
        }
      });
      footerBrand.addEventListener('pointerup', cancelHold);
      footerBrand.addEventListener('pointerleave', cancelHold);
      footerBrand.addEventListener('pointercancel', cancelHold);
    }

    // 3. URL shortcut: ?admin=1 / ?admin=login or #admin-login / #admin
    try {
      const params = new URLSearchParams(window.location.search);
      const adminParam = (params.get('admin') || '').toLowerCase();
      const hash = (window.location.hash || '').toLowerCase();
      if (adminParam === '1' || adminParam === 'true' || adminParam === 'login' || hash === '#admin-login' || hash === '#admin') {
        openAdminAuthGate();
      }
    } catch (_) {
      // Ignore malformed URLs
    }
  }

  function initGateLinks() {
    document.querySelectorAll('a[href="admin.html"]').forEach((link) => {
      link.addEventListener('click', handleAdminNavClick);
    });
    initAdminShortcuts();
  }

  if (document.readyState === 'loading') {
    document.addEventListener('DOMContentLoaded', initGateLinks);
  } else {
    initGateLinks();
  }
})();
