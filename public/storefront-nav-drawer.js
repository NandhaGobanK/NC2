/* Neydhal Clothing Global Storefront Left Navigation Drawer */
(function () {
  'use strict';
  if (typeof window === 'undefined' || typeof document === 'undefined') return;
  if (window.location.pathname.startsWith('/admin') || window.location.pathname.startsWith('/staff')) return;

  var NAV_SECTIONS = [
    {
      heading: 'Explore Storefront',
      items: [
        { label: 'Home', href: 'index.html', icon: 'fa-solid fa-house' },
        { label: 'Categories', href: 'category.html', icon: 'fa-solid fa-layer-group' },
        { label: 'New Arrivals', href: 'new-arrivals.html', icon: 'fa-solid fa-wand-magic-sparkles' },
        { label: 'Best Sellers', href: 'best-sellers.html', icon: 'fa-solid fa-fire' },
        { label: 'Offer Zone', href: 'offer-zone.html', icon: 'fa-solid fa-tags' },
        { label: 'Neydhal Shorts', href: 'short.html', icon: 'fa-solid fa-clapperboard' },
        { label: 'Search', href: 'search.html', icon: 'fa-solid fa-magnifying-glass' },
      ],
    },
    {
      heading: 'Bag & Account',
      items: [
        { label: 'My Bag', href: 'search.html?openBag=1', icon: 'fa-solid fa-bag-shopping', action: 'bag' },
        { label: 'Wishlist', href: 'wishlist.html', icon: 'fa-solid fa-heart', badgeType: 'wishlist' },
        { label: 'My Orders', href: 'my-orders.html', icon: 'fa-solid fa-box' },
        { label: 'Place Order', href: 'place-order.html', icon: 'fa-solid fa-receipt' },
        { label: 'My Account', href: 'customer-login.html', icon: 'fa-solid fa-user', dynamicAccount: true },
        { label: 'Store Policies', href: 'policies.html', icon: 'fa-solid fa-file-contract' },
      ],
    },
  ];

  function getCurrentPageFile() {
    var path = (window.location.pathname || '/').split('/').pop() || 'index.html';
    if (!path || path === '/') return 'index.html';
    return path.toLowerCase();
  }

  function readLiveBagCount() {
    var headerBadge = document.getElementById('header-bag-count');
    if (headerBadge && headerBadge.textContent) {
      var parsedBadge = parseInt(headerBadge.textContent.trim(), 10);
      if (Number.isFinite(parsedBadge) && parsedBadge >= 0) return parsedBadge;
    }
    try {
      var raw = window.localStorage.getItem('ananta_couture_bag_v1');
      var parsed = raw ? JSON.parse(raw) : [];
      if (Array.isArray(parsed)) {
        return parsed.reduce(function (sum, item) {
          return sum + (Math.max(0, parseInt(item && item.quantity, 10) || 0));
        }, 0);
      }
    } catch (_) {}
    return 0;
  }

  function readLiveWishlistCount() {
    if (window.NeydhalWishlist && typeof window.NeydhalWishlist.getCount === 'function') {
      return Math.max(0, Number(window.NeydhalWishlist.getCount()) || 0);
    }
    var headerBadge = document.getElementById('header-wishlist-count');
    if (headerBadge && headerBadge.textContent) {
      var parsedBadge = parseInt(headerBadge.textContent.trim(), 10);
      if (Number.isFinite(parsedBadge) && parsedBadge >= 0) return parsedBadge;
    }
    return 0;
  }

  function resolveAccountLink() {
    var headerAccountBtn = document.getElementById('header-account-btn');
    if (headerAccountBtn) {
      var href = headerAccountBtn.getAttribute('href') || 'customer-login.html';
      var labelEl = headerAccountBtn.querySelector('[data-nc-header-account-label]');
      var text = labelEl && labelEl.textContent ? labelEl.textContent.trim() : '';
      return {
        href: href,
        label: text && text.toLowerCase() !== 'login' ? text : 'Sign In / My Account',
      };
    }
    if (window.NeydhalAccountBag && typeof window.NeydhalAccountBag.isAuthenticated === 'function' && window.NeydhalAccountBag.isAuthenticated()) {
      return { href: 'my-account.html', label: 'My Account' };
    }
    return { href: 'customer-login.html', label: 'Sign In / My Account' };
  }

  function createDrawerDom() {
    var existing = document.getElementById('nc-nav-drawer');
    if (existing) return existing;

    var overlay = document.createElement('div');
    overlay.id = 'nc-nav-drawer';
    overlay.setAttribute('role', 'dialog');
    overlay.setAttribute('aria-modal', 'true');
    overlay.setAttribute('aria-labelledby', 'nc-nav-drawer-title');
    overlay.className = 'hidden fixed inset-0 z-50 justify-start bg-stone-950/55 backdrop-blur-xs';

    var panel = document.createElement('div');
    panel.id = 'nc-nav-drawer-panel';
    panel.className =
      'w-[292px] sm:w-[320px] max-w-[85vw] h-full bg-[#FAF7FC] border-r border-stonewarm shadow-2xl flex flex-col transform -translate-x-full transition-transform duration-200 ease-out';

    var topBar = document.createElement('div');
    topBar.className = 'px-4 py-3.5 bg-[#431067] text-white flex items-center justify-between gap-3 border-b border-[#5D1B8C] shrink-0';
    topBar.innerHTML =
      '<a href="index.html" class="inline-flex items-center gap-2.5 min-w-0 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-gold-soft rounded">' +
      '<img src="/assets/aistudio/Polished_Gold_Celtic_Knot_Emblem__1__f63ff82e.png" alt="Neydhal Clothing" class="w-12 h-12 rounded-full bg-white p-1 object-contain shrink-0 ring-2 ring-gold-soft/85 shadow-sm" />' +
      '<div class="min-w-0">' +
      '<h2 id="nc-nav-drawer-title" class="font-display text-xl font-semibold leading-tight truncate">Neydhal Clothing</h2>' +
      '<p class="text-[11px] text-gold-soft/95 truncate">Store Navigation</p>' +
      '</div>' +
      '</a>' +
      '<button id="nc-nav-close-btn" type="button" aria-label="Close navigation menu" class="w-8 h-8 rounded-lg inline-flex items-center justify-center text-white/85 hover:text-white hover:bg-white/15 transition-colors shrink-0 cursor-pointer focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-gold-soft">' +
      '<i class="fa-solid fa-xmark text-base" aria-hidden="true"></i>' +
      '</button>';

    var body = document.createElement('nav');
    body.id = 'nc-nav-drawer-body';
    body.setAttribute('aria-label', 'All Storefront Pages');
    body.className = 'flex-1 overflow-y-auto px-3.5 py-4 space-y-5';

    panel.appendChild(topBar);
    panel.appendChild(body);
    overlay.appendChild(panel);
    document.body.appendChild(overlay);
    return overlay;
  }

  function renderDrawerLinks(overlay, closeFn) {
    var body = overlay.querySelector('#nc-nav-drawer-body');
    if (!body) return;

    var currentPage = getCurrentPageFile();
    var bagCount = readLiveBagCount();
    var wishlistCount = readLiveWishlistCount();
    var accountInfo = resolveAccountLink();

    body.innerHTML = '';

    NAV_SECTIONS.forEach(function (sec) {
      var group = document.createElement('div');
      group.className = 'space-y-1.5';

      var title = document.createElement('p');
      title.className = 'px-2.5 text-[10px] font-bold uppercase tracking-[0.16em] text-stone-500';
      title.textContent = sec.heading;
      group.appendChild(title);

      var list = document.createElement('div');
      list.className = 'space-y-1';

      sec.items.forEach(function (item) {
        var resolvedHref = item.dynamicAccount ? accountInfo.href : item.href;
        var resolvedLabel = item.dynamicAccount ? accountInfo.label : item.label;
        var targetFile = resolvedHref.split('?')[0].toLowerCase();
        var isActive = !item.action && targetFile === currentPage;

        var rowEl;
        if (item.action === 'bag') {
          var pageBagBtn = document.getElementById('open-bag-btn');
          var hasInlineBagDrawer = pageBagBtn && pageBagBtn.tagName === 'BUTTON' && document.getElementById('bag-drawer');
          if (hasInlineBagDrawer) {
            rowEl = document.createElement('button');
            rowEl.type = 'button';
            rowEl.addEventListener('click', function () {
              closeFn();
              setTimeout(function () {
                pageBagBtn.click();
              }, 80);
            });
          } else {
            rowEl = document.createElement('a');
            rowEl.href = resolvedHref;
          }
        } else {
          rowEl = document.createElement('a');
          rowEl.href = resolvedHref;
        }

        rowEl.className = isActive
          ? 'w-full flex items-center justify-between gap-2.5 px-3 py-2.5 rounded-xl bg-[#F3ECF8] text-[#431067] border border-[#431067]/25 font-semibold text-sm shadow-2xs transition-colors'
          : 'w-full flex items-center justify-between gap-2.5 px-3 py-2.5 rounded-xl bg-white/80 hover:bg-white text-stone-800 hover:text-[#431067] border border-stonewarm/70 hover:border-[#431067]/25 font-medium text-sm transition-colors';

        if (isActive) {
          rowEl.setAttribute('aria-current', 'page');
        }

        var left = document.createElement('span');
        left.className = 'inline-flex items-center gap-3 min-w-0';
        left.innerHTML =
          '<span class="w-7 h-7 rounded-lg ' +
          (isActive ? 'bg-[#431067] text-gold-soft' : 'bg-[#F3ECF8] text-[#431067]') +
          ' inline-flex items-center justify-center shrink-0 text-xs">' +
          '<i class="' + item.icon + '" aria-hidden="true"></i>' +
          '</span>' +
          '<span class="truncate">' + resolvedLabel + '</span>';

        rowEl.appendChild(left);

        if (item.action === 'bag') {
          var bagPill = document.createElement('span');
          bagPill.className =
            bagCount > 0
              ? 'min-w-[22px] h-[22px] px-1.5 rounded-full bg-[#431067] text-white text-[11px] font-bold inline-flex items-center justify-center tabular-nums'
              : 'min-w-[22px] h-[22px] px-1.5 rounded-full bg-stone-200 text-stone-600 text-[11px] font-semibold inline-flex items-center justify-center tabular-nums';
          bagPill.textContent = String(bagCount);
          rowEl.appendChild(bagPill);
        } else if (item.badgeType === 'wishlist' && wishlistCount > 0) {
          var wishPill = document.createElement('span');
          wishPill.className =
            'min-w-[22px] h-[22px] px-1.5 rounded-full bg-[#431067] text-white text-[11px] font-bold inline-flex items-center justify-center tabular-nums';
          wishPill.textContent = String(wishlistCount);
          rowEl.appendChild(wishPill);
        } else {
          var chev = document.createElement('i');
          chev.className =
            'fa-solid fa-chevron-right text-[10px] ' + (isActive ? 'text-[#431067]' : 'text-stone-400');
          chev.setAttribute('aria-hidden', 'true');
          rowEl.appendChild(chev);
        }

        list.appendChild(rowEl);
      });

      group.appendChild(list);
      body.appendChild(group);
    });
  }

  function initStorefrontNavDrawer() {
    var menuBtn = document.getElementById('nc-header-menu-btn');
    if (!menuBtn || menuBtn.getAttribute('data-nc-nav-bound') === '1') return;
    menuBtn.setAttribute('data-nc-nav-bound', '1');

    var overlay = createDrawerDom();
    var panel = overlay.querySelector('#nc-nav-drawer-panel');
    var closeBtn = overlay.querySelector('#nc-nav-close-btn');
    var previousOverflow = '';

    function closeDrawer() {
      if (overlay.classList.contains('hidden')) return;
      if (panel) panel.classList.add('-translate-x-full');
      menuBtn.setAttribute('aria-expanded', 'false');
      setTimeout(function () {
        overlay.classList.add('hidden');
        overlay.classList.remove('flex');
        document.body.style.overflow = previousOverflow;
      }, 180);
    }

    function openDrawer() {
      renderDrawerLinks(overlay, closeDrawer);
      previousOverflow = document.body.style.overflow || '';
      overlay.classList.remove('hidden');
      overlay.classList.add('flex');
      document.body.style.overflow = 'hidden';
      menuBtn.setAttribute('aria-expanded', 'true');
      requestAnimationFrame(function () {
        if (panel) panel.classList.remove('-translate-x-full');
      });
      if (closeBtn) closeBtn.focus();
    }

    menuBtn.addEventListener('click', function () {
      if (overlay.classList.contains('hidden')) openDrawer();
      else closeDrawer();
    });

    if (closeBtn) {
      closeBtn.addEventListener('click', closeDrawer);
    }

    overlay.addEventListener('click', function (e) {
      if (e.target === overlay) closeDrawer();
    });

    document.addEventListener('keydown', function (e) {
      if (e.key === 'Escape' && !overlay.classList.contains('hidden')) {
        closeDrawer();
        menuBtn.focus();
      }
    });
  }

  if (document.readyState === 'loading') {
    document.addEventListener('DOMContentLoaded', initStorefrontNavDrawer);
  } else {
    initStorefrontNavDrawer();
  }
})();
