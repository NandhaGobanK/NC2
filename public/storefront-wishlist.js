/* Neydhal Clothing Customer Wishlist Store & Card Sync */
(function () {
  'use strict';
  if (typeof window === 'undefined' || window.location.pathname.startsWith('/admin')) {
    return;
  }

  var WISHLIST_KEY = 'ananta_couture_wishlist_v1';
  var WISHLIST_SYNCED_CUSTOMER_KEY = 'nc_wishlist_synced_customer_v1';
  var GUEST_WISHLIST_DIRTY_KEY = 'nc_guest_wishlist_dirty_v1';
  var PRODUCTS_KEY = 'ananta_couture_products_v3';
  var SYNC_CHANNEL_NAME = 'ananta_couture_sync';
  var syncBc = null;
  try {
    if ('BroadcastChannel' in window) {
      syncBc = new BroadcastChannel(SYNC_CHANNEL_NAME);
    }
  } catch {
    syncBc = null;
  }

  var productRegistry = Object.create(null);

  function safeReadStorage(key) {
    try {
      return window.localStorage.getItem(key);
    } catch {
      return null;
    }
  }

  function safeWriteStorage(key, value) {
    try {
      window.localStorage.setItem(key, value);
    } catch {
      // ignore quota errors
    }
  }

  function safeRemoveStorage(key) {
    try {
      window.localStorage.removeItem(key);
    } catch {
      // ignore storage errors
    }
  }

  function sanitizeSnapshot(raw, preferredSize) {
    if (!raw || typeof raw !== 'object') return null;
    var id = String(raw.id || '').trim();
    if (!id) return null;
    var imageUrl = String(raw.image_url || '').trim();
    if (imageUrl.indexOf('data:image/') === 0 && imageUrl.length > 6000) {
      imageUrl = '';
    }
    return {
      id: id,
      sku: String(raw.sku || '').trim().toUpperCase(),
      category: String(raw.category || 'blouse').trim().toLowerCase(),
      subcategory: String(raw.subcategory || '').trim(),
      title: String(raw.title || 'Neydhal Piece').trim(),
      fabric: String(raw.fabric || 'Pure Handloom Silk').trim(),
      price: Math.max(0, Number(raw.price) || 0),
      discount_price:
        raw.discount_price !== undefined && raw.discount_price !== null && raw.discount_price !== ''
          ? Number(raw.discount_price)
          : null,
      discount_percent: Math.max(0, Number(raw.discount_percent) || 0),
      sizes: Array.isArray(raw.sizes) ? raw.sizes.slice(0, 8) : ['Standard'],
      size_stock: raw.size_stock && typeof raw.size_stock === 'object' ? raw.size_stock : { Standard: 0 },
      size_prices: raw.size_prices && typeof raw.size_prices === 'object' ? raw.size_prices : {},
      stock_quantity: Math.max(0, Number(raw.stock_quantity) || 0),
      out_of_stock: Boolean(raw.out_of_stock),
      restocked_at: raw.restocked_at || raw.restockedAt || null,
      image_url: imageUrl,
      preferredSize: preferredSize ? String(preferredSize).trim() : String(raw.preferredSize || '').trim(),
      addedAt: String(raw.addedAt || new Date().toISOString()),
    };
  }

  function loadEntries() {
    var raw = safeReadStorage(WISHLIST_KEY);
    if (!raw) return [];
    try {
      var parsed = JSON.parse(raw);
      if (!Array.isArray(parsed)) return [];
      var seen = Object.create(null);
      var out = [];
      for (var i = 0; i < parsed.length; i += 1) {
        var entry = parsed[i];
        if (typeof entry === 'string') {
          var cleanId = entry.trim();
          if (cleanId && !seen[cleanId]) {
            seen[cleanId] = true;
            out.push({ id: cleanId, preferredSize: '', addedAt: new Date().toISOString() });
          }
          continue;
        }
        if (entry && typeof entry === 'object') {
          var id = String(entry.id || '').trim();
          if (!id || seen[id]) continue;
          seen[id] = true;
          out.push(sanitizeSnapshot(entry, entry.preferredSize) || { id: id, preferredSize: '', addedAt: new Date().toISOString() });
        }
      }
      return out;
    } catch {
      return [];
    }
  }

  function saveEntries(entries, emitBroadcast) {
    if (!entries || entries.length === 0) {
      safeRemoveStorage(WISHLIST_KEY);
      safeRemoveStorage(GUEST_WISHLIST_DIRTY_KEY);
      if (typeof bagAuthState === 'undefined' || !bagAuthState || !bagAuthState.authenticated) {
        safeRemoveStorage(WISHLIST_SYNCED_CUSTOMER_KEY);
      }
    } else {
      safeWriteStorage(WISHLIST_KEY, JSON.stringify(entries));
      if (typeof bagAuthState !== 'undefined' && bagAuthState && bagAuthState.authenticated && bagAuthState.customer && bagAuthState.customer.id) {
        safeWriteStorage(WISHLIST_SYNCED_CUSTOMER_KEY, String(bagAuthState.customer.id));
        safeRemoveStorage(GUEST_WISHLIST_DIRTY_KEY);
      } else {
        safeWriteStorage(GUEST_WISHLIST_DIRTY_KEY, '1');
        safeRemoveStorage(WISHLIST_SYNCED_CUSTOMER_KEY);
      }
    }
    if (emitBroadcast && syncBc) {
      try {
        syncBc.postMessage({ type: 'WISHLIST_UPDATED', timestamp: Date.now() });
      } catch {
        // ignore broadcast errors
      }
    }
    try {
      window.dispatchEvent(new CustomEvent('nc:wishlist-updated', { detail: { count: entries.length, items: entries } }));
    } catch {
      // ignore event errors
    }
    syncAllDomStates();
  }

  function clearWishlistState(emitBroadcast) {
    safeRemoveStorage(WISHLIST_KEY);
    safeRemoveStorage(WISHLIST_SYNCED_CUSTOMER_KEY);
    safeRemoveStorage(GUEST_WISHLIST_DIRTY_KEY);
    if (emitBroadcast && syncBc) {
      try {
        syncBc.postMessage({ type: 'WISHLIST_UPDATED', timestamp: Date.now() });
      } catch {
        // ignore broadcast errors
      }
    }
    try {
      window.dispatchEvent(new CustomEvent('nc:wishlist-updated', { detail: { count: 0, items: [] } }));
    } catch {
      // ignore event errors
    }
    syncAllDomStates();
  }

  function registerProduct(product) {
    if (!product || !product.id) return;
    productRegistry[String(product.id)] = product;
  }

  function registerProducts(list) {
    if (!Array.isArray(list)) return;
    for (var i = 0; i < list.length; i += 1) {
      registerProduct(list[i]);
    }
  }

  function findProductById(productId) {
    var id = String(productId || '').trim();
    if (!id) return null;
    if (productRegistry[id]) return productRegistry[id];
    try {
      var raw = safeReadStorage(PRODUCTS_KEY);
      if (raw) {
        var list = JSON.parse(raw);
        if (Array.isArray(list)) {
          for (var i = 0; i < list.length; i += 1) {
            if (list[i] && String(list[i].id) === id) {
              productRegistry[id] = list[i];
              return list[i];
            }
          }
        }
      }
    } catch {
      // ignore storage parse error
    }
    return null;
  }

  function has(productId) {
    var id = String(productId || '').trim();
    if (!id) return false;
    var entries = loadEntries();
    for (var i = 0; i < entries.length; i += 1) {
      if (entries[i].id === id) return true;
    }
    return false;
  }

  function ensureWishlistPopStyles() {
    if (document.getElementById('nc-wishlist-pop-style')) return;
    var style = document.createElement('style');
    style.id = 'nc-wishlist-pop-style';
    style.textContent =
      '@keyframes nc-wl-heart-rise{' +
      '0%{opacity:0;transform:translate(-50%,6px) scale(0.35) rotate(-10deg);}' +
      '22%{opacity:1;transform:translate(-50%,var(--nc-wl-y,-36px)) scale(1.32) rotate(8deg);}' +
      '42%{opacity:1;transform:translate(-50%,calc(var(--nc-wl-y,-36px) * 0.92)) scale(0.96) rotate(-4deg);}' +
      '64%{opacity:1;transform:translate(-50%,calc(var(--nc-wl-y,-36px) * 1.1)) scale(1.18) rotate(2deg);}' +
      '100%{opacity:0;transform:translate(-50%,calc(var(--nc-wl-y,-36px) * 1.38)) scale(0.55) rotate(0deg);}' +
      '}' +
      '@keyframes nc-wl-icon-bounce{' +
      '0%{transform:scale(1);}' +
      '28%{transform:scale(1.36);}' +
      '52%{transform:scale(0.92);}' +
      '75%{transform:scale(1.14);}' +
      '100%{transform:scale(1);}' +
      '}' +
      '@keyframes nc-wl-sparkle{' +
      '0%{opacity:0;transform:translate(-50%,-50%) scale(0.3);}' +
      '30%{opacity:1;transform:translate(calc(-50% + var(--nc-wx,0px)),calc(-50% + var(--nc-wy,-12px))) scale(1.15);}' +
      '100%{opacity:0;transform:translate(calc(-50% + var(--nc-wx,0px) * 1.65),calc(-50% + var(--nc-wy,-20px) * 1.5)) scale(0.2);}' +
      '}' +
      '.nc-wl-icon-pop{animation:nc-wl-icon-bounce 440ms cubic-bezier(0.22,1,0.36,1);}';
    (document.head || document.documentElement).appendChild(style);
  }

  function findVisibleWishlistTarget() {
    var badgeIds = ['bottom-wishlist-count', 'header-wishlist-count'];
    for (var i = 0; i < badgeIds.length; i += 1) {
      var badge = document.getElementById(badgeIds[i]);
      if (!badge) continue;
      var anchor = badge.closest('a, button') || badge.parentElement;
      if (!anchor) continue;
      var rect = anchor.getBoundingClientRect();
      if (rect.width > 0 && rect.height > 0) {
        var icon = anchor.querySelector('.fa-heart') || anchor.querySelector('i') || anchor;
        return { anchor: anchor, icon: icon, rect: icon.getBoundingClientRect() };
      }
    }
    return null;
  }

  function playWishlistHeartAnimation() {
    if (typeof window === 'undefined' || !document.body) return;
    try {
      if (window.matchMedia && window.matchMedia('(prefers-reduced-motion: reduce)').matches) {
        return;
      }
    } catch {
      // ignore matchMedia errors
    }
    var target = findVisibleWishlistTarget();
    if (!target || !target.rect || (target.rect.width === 0 && target.rect.height === 0)) return;

    ensureWishlistPopStyles();

    var cx = target.rect.left + target.rect.width / 2;
    var cy = target.rect.top + target.rect.height / 2;
    var riseHeight = cy < 64 ? Math.max(18, Math.round(cy - 12)) : 38;

    var iconEl = target.icon;
    if (iconEl && iconEl.classList) {
      iconEl.classList.remove('nc-wl-icon-pop');
      void iconEl.offsetWidth;
      iconEl.classList.add('nc-wl-icon-pop');
      clearTimeout(iconEl._ncWlPopTimer);
      iconEl._ncWlPopTimer = setTimeout(function () {
        iconEl.classList.remove('nc-wl-icon-pop');
      }, 480);
    }

    var layer = document.createElement('div');
    layer.setAttribute('aria-hidden', 'true');
    layer.style.position = 'fixed';
    layer.style.left = Math.round(cx) + 'px';
    layer.style.top = Math.round(cy) + 'px';
    layer.style.width = '0';
    layer.style.height = '0';
    layer.style.pointerEvents = 'none';
    layer.style.zIndex = '9999';

    var heart = document.createElement('div');
    heart.style.position = 'absolute';
    heart.style.left = '0';
    heart.style.top = '0';
    heart.style.width = '22px';
    heart.style.height = '22px';
    heart.style.setProperty('--nc-wl-y', '-' + riseHeight + 'px');
    heart.style.animation = 'nc-wl-heart-rise 780ms cubic-bezier(0.22,1,0.36,1) forwards';
    heart.style.filter = 'drop-shadow(0 2px 6px rgba(225,29,72,0.45))';
    heart.innerHTML =
      '<svg width="22" height="22" viewBox="0 0 24 24" fill="none" xmlns="http://www.w3.org/2000/svg">' +
      '<path d="M12 20.6C11.6 20.6 11.2 20.4 10.9 20.2C5.2 15.6 2 12.6 2 8.7C2 5.7 4.3 3.4 7.3 3.4C9.1 3.4 10.8 4.3 12 5.7C13.2 4.3 14.9 3.4 16.7 3.4C19.7 3.4 22 5.7 22 8.7C22 12.6 18.8 15.6 13.1 20.2C12.8 20.4 12.4 20.6 12 20.6Z" fill="#E11D48" stroke="#F5D78E" stroke-width="1.6" stroke-linejoin="round"/>' +
      '</svg>';
    layer.appendChild(heart);

    var sparkles = [
      { x: -13, y: -11, color: '#FB7185' },
      { x: 13, y: -11, color: '#FB7185' },
      { x: -8, y: -18, color: '#F5D78E' },
      { x: 9, y: -18, color: '#F5D78E' },
    ];
    for (var s = 0; s < sparkles.length; s += 1) {
      var dot = document.createElement('span');
      dot.style.position = 'absolute';
      dot.style.left = '0';
      dot.style.top = '-4px';
      dot.style.width = '5px';
      dot.style.height = '5px';
      dot.style.borderRadius = '9999px';
      dot.style.backgroundColor = sparkles[s].color;
      dot.style.setProperty('--nc-wx', sparkles[s].x + 'px');
      dot.style.setProperty('--nc-wy', sparkles[s].y + 'px');
      dot.style.animation = 'nc-wl-sparkle 520ms ease-out forwards';
      layer.appendChild(dot);
    }

    document.body.appendChild(layer);
    setTimeout(function () {
      if (layer && layer.parentNode) layer.parentNode.removeChild(layer);
    }, 900);
  }

  function add(productOrId, preferredSize) {
    var prodObj = typeof productOrId === 'object' && productOrId ? productOrId : null;
    var id = prodObj ? String(prodObj.id || '').trim() : String(productOrId || '').trim();
    if (!id) return false;
    if (prodObj) registerProduct(prodObj);
    var existingEntries = loadEntries();
    var alreadyHad = existingEntries.some(function (it) {
      return it.id === id;
    });
    var resolved = prodObj || findProductById(id) || { id: id };
    var entries = existingEntries.filter(function (it) {
      return it.id !== id;
    });
    var snap = sanitizeSnapshot(resolved, preferredSize) || { id: id, preferredSize: preferredSize || '', addedAt: new Date().toISOString() };
    snap.addedAt = new Date().toISOString();
    entries.unshift(snap);
    saveEntries(entries.slice(0, 120), true);
    if (!alreadyHad) {
      playWishlistHeartAnimation();
    }
    return true;
  }

  function remove(productId) {
    var id = String(productId || '').trim();
    if (!id) return false;
    var prev = loadEntries();
    var next = prev.filter(function (it) {
      return it.id !== id;
    });
    if (next.length !== prev.length) {
      saveEntries(next, true);
      return true;
    }
    return false;
  }

  function toggle(productOrId, preferredSize) {
    var prodObj = typeof productOrId === 'object' && productOrId ? productOrId : null;
    var id = prodObj ? String(prodObj.id || '').trim() : String(productOrId || '').trim();
    if (!id) return false;
    if (prodObj) registerProduct(prodObj);
    if (has(id)) {
      remove(id);
      return false;
    }
    add(prodObj || id, preferredSize);
    return true;
  }

  function clear() {
    saveEntries([], true);
  }

  function showWishlistFeedback(saved, title) {
    var banner = document.getElementById('toast-banner');
    var msgEl = document.getElementById('toast-message');
    var shortTitle = title ? String(title).slice(0, 34) : 'Item';
    var message = saved ? 'Added to Wishlist · ' + shortTitle : 'Removed from Wishlist';
    if (banner && msgEl) {
      msgEl.textContent = message;
      banner.classList.remove('translate-y-4', 'opacity-0');
      banner.classList.add('translate-y-0', 'opacity-100');
      clearTimeout(banner._wlTimer);
      banner._wlTimer = setTimeout(function () {
        banner.classList.add('translate-y-4', 'opacity-0');
        banner.classList.remove('translate-y-0', 'opacity-100');
      }, 2400);
      return;
    }

    var fallback = document.getElementById('nc-wishlist-toast');
    if (!fallback) {
      fallback = document.createElement('div');
      fallback.id = 'nc-wishlist-toast';
      fallback.className =
        'fixed bottom-24 lg:bottom-6 left-4 z-50 max-w-[calc(100vw-2rem)] bg-[#2F094B] text-white text-xs sm:text-sm font-medium px-4 py-2.5 rounded-lg shadow-lg border border-[#E3C17D]/50 transition-all duration-200 pointer-events-none opacity-0 translate-y-4';
      document.body.appendChild(fallback);
    }
    fallback.textContent = message;
    fallback.classList.remove('opacity-0', 'translate-y-4');
    fallback.classList.add('opacity-100', 'translate-y-0');
    clearTimeout(fallback._wlTimer);
    fallback._wlTimer = setTimeout(function () {
      fallback.classList.add('opacity-0', 'translate-y-4');
      fallback.classList.remove('opacity-100', 'translate-y-0');
    }, 2400);
  }

  function applyButtonVisualState(btn, saved) {
    var icon = btn.querySelector('i');
    var labelEl = btn.querySelector('[data-wishlist-label]');
    var variant = btn.getAttribute('data-wishlist-variant') || 'card';
    var title = btn.getAttribute('data-product-title') || 'product';
    btn.setAttribute('aria-pressed', saved ? 'true' : 'false');
    btn.setAttribute('aria-label', saved ? 'Remove ' + title + ' from Wishlist' : 'Save ' + title + ' to Wishlist');
    btn.title = saved ? 'Saved in Wishlist' : 'Save to Wishlist';

    if (variant === 'pdp-pill') {
      if (saved) {
        btn.classList.remove('bg-white', 'text-[#431067]', 'border-stonewarm', 'hover:bg-sand');
        btn.classList.add('bg-rose-50', 'text-rose-700', 'border-rose-200', 'hover:bg-rose-100');
      } else {
        btn.classList.remove('bg-rose-50', 'text-rose-700', 'border-rose-200', 'hover:bg-rose-100');
        btn.classList.add('bg-white', 'text-[#431067]', 'border-stonewarm', 'hover:bg-sand');
      }
      if (icon) {
        icon.className = saved ? 'fa-solid fa-heart text-rose-600 text-xs' : 'fa-regular fa-heart text-[#431067] text-xs';
      }
      if (labelEl) {
        labelEl.textContent = saved ? 'Wishlisted' : 'Save to Wishlist';
      }
      return;
    }

    if (icon) {
      icon.className = saved
        ? 'fa-solid fa-heart text-rose-600 text-xs sm:text-sm'
        : 'fa-regular fa-heart text-[#431067] text-xs sm:text-sm';
    }
    if (saved) {
      btn.classList.add('border-rose-200', 'bg-rose-50/95');
      btn.classList.remove('border-stonewarm/90', 'bg-white/95');
    } else {
      btn.classList.remove('border-rose-200', 'bg-rose-50/95');
      btn.classList.add('border-stonewarm/90', 'bg-white/95');
    }
  }

  function syncAllDomStates() {
    var entries = loadEntries();
    var idSet = Object.create(null);
    for (var i = 0; i < entries.length; i += 1) {
      idSet[entries[i].id] = true;
    }
    var count = entries.length;
    var badgeText = count > 99 ? '99+' : String(count);

    var bottomBadge = document.getElementById('bottom-wishlist-count');
    if (bottomBadge) {
      bottomBadge.textContent = badgeText;
      bottomBadge.classList.toggle('hidden', count === 0);
    }

    var headerBadge = document.getElementById('header-wishlist-count');
    if (headerBadge) {
      headerBadge.textContent = badgeText;
      headerBadge.classList.toggle('hidden', count === 0);
    }

    var buttons = document.querySelectorAll('[data-wishlist-btn="1"]');
    for (var j = 0; j < buttons.length; j += 1) {
      var btn = buttons[j];
      var pid = btn.getAttribute('data-product-id') || '';
      applyButtonVisualState(btn, Boolean(pid && idSet[pid]));
    }
  }

  var RESTOCK_WINDOW_MS = 2 * 24 * 60 * 60 * 1000;
  var NOTIFS_CACHE_KEY = 'neydhal_customer_notifs_cache_v1';
  var restockState = {
    byId: Object.create(null),
    bySku: Object.create(null),
    productRestockAtById: Object.create(null),
    hasLoadedNotifs: false,
  };

  function parseRestockTsMs(raw) {
    if (typeof raw === 'number' && Number.isFinite(raw)) return raw;
    if (!raw) return 0;
    var ms = Date.parse(String(raw));
    return Number.isFinite(ms) ? ms : 0;
  }

  function isWithinRestockWindow(rawTs) {
    var ts = parseRestockTsMs(rawTs);
    if (!ts || ts <= 0) return false;
    var age = Date.now() - ts;
    return age >= -60000 && age <= RESTOCK_WINDOW_MS;
  }

  function syncProductRestockTimestampsFromStorage() {
    var raw = safeReadStorage(PRODUCTS_KEY);
    var map = Object.create(null);
    if (raw) {
      try {
        var list = JSON.parse(raw);
        if (Array.isArray(list)) {
          for (var i = 0; i < list.length; i += 1) {
            var p = list[i];
            if (!p || !p.id) continue;
            var pid = String(p.id).trim();
            if (productRegistry[pid]) {
              productRegistry[pid] = p;
            }
            var isOut = Boolean(p.out_of_stock) || Number(p.stock_quantity || 0) <= 0;
            if (isOut) continue;
            var ts = parseRestockTsMs(p.restocked_at || p.restockedAt);
            if (ts > 0 && isWithinRestockWindow(ts)) {
              map[pid] = ts;
            }
          }
        }
      } catch {
        // ignore parse errors
      }
    }
    restockState.productRestockAtById = map;
  }

  function syncRestockFromNotifications(notifsList) {
    if (!Array.isArray(notifsList)) return;
    var sorted = notifsList
      .filter(function (rec) {
        return rec && typeof rec === 'object';
      })
      .slice()
      .sort(function (a, b) {
        return parseRestockTsMs(b.createdAt) - parseRestockTsMs(a.createdAt);
      });
    var seenProd = Object.create(null);
    var nextById = Object.create(null);
    var nextBySku = Object.create(null);
    for (var i = 0; i < sorted.length; i += 1) {
      var rec = sorted[i];
      var cat = String(rec.category || '').toLowerCase();
      var titleLower = String(rec.title || '').trim().toLowerCase();
      if (cat === 'restock' && (titleLower.indexOf('out of stock') === 0 || titleLower.indexOf('size out of stock') === 0)) {
        cat = 'out_of_stock';
      }
      if (cat === 'notice') continue;
      var pid = rec.productId ? String(rec.productId).trim() : '';
      var psku = rec.productSku ? String(rec.productSku).trim().toUpperCase() : '';
      var prodKey = pid ? 'id:' + pid : psku ? 'sku:' + psku : '';
      if (prodKey) {
        if (seenProd[prodKey]) continue;
        seenProd[prodKey] = true;
      }
      if (cat === 'restock' && isWithinRestockWindow(rec.createdAt)) {
        var ts = parseRestockTsMs(rec.createdAt);
        if (pid) nextById[pid] = ts;
        if (psku) nextBySku[psku] = ts;
      }
    }
    restockState.byId = nextById;
    restockState.bySku = nextBySku;
    restockState.hasLoadedNotifs = true;
    refreshDomRestockTags();
  }

  function hydrateRestockFromLocal() {
    syncProductRestockTimestampsFromStorage();
    if (window.__ncStoreBootstrap && Array.isArray(window.__ncStoreBootstrap.customerNotifications)) {
      syncRestockFromNotifications(window.__ncStoreBootstrap.customerNotifications);
      return true;
    }
    var raw = safeReadStorage(NOTIFS_CACHE_KEY);
    if (raw) {
      try {
        var parsed = JSON.parse(raw);
        if (Array.isArray(parsed)) {
          syncRestockFromNotifications(parsed);
          return true;
        }
      } catch {
        // ignore parse errors
      }
    }
    return false;
  }

  function isProductRestocked(product) {
    if (!product || typeof product !== 'object') return false;
    var isOut = Boolean(product.out_of_stock) || Number(product.stock_quantity || 0) <= 0;
    if (isOut) return false;
    var explicitTs = product.restocked_at || product.restockedAt;
    if (explicitTs && isWithinRestockWindow(explicitTs)) return true;
    var pid = product.id ? String(product.id).trim() : '';
    var psku = product.sku ? String(product.sku).trim().toUpperCase() : '';
    if (pid && restockState.productRestockAtById[pid] && isWithinRestockWindow(restockState.productRestockAtById[pid])) {
      return true;
    }
    if (pid && restockState.byId[pid] && isWithinRestockWindow(restockState.byId[pid])) return true;
    if (psku && restockState.bySku[psku] && isWithinRestockWindow(restockState.bySku[psku])) return true;
    return false;
  }

  function createRestockedTagElement() {
    var tag = document.createElement('span');
    tag.setAttribute('data-nc-restocked-tag', '1');
    tag.className =
      'absolute bottom-2 right-2 sm:bottom-2.5 sm:right-2.5 z-10 inline-flex items-center gap-1 px-1.5 sm:px-2 py-0.5 bg-[#F3ECF8]/95 text-[#431067] text-[9px] sm:text-[10px] font-bold uppercase tracking-wider rounded shadow-sm border border-[#431067]/30 pointer-events-none';
    tag.innerHTML = '<i class="fa-solid fa-arrows-rotate text-[8px] sm:text-[9px]" aria-hidden="true"></i><span>Restocked</span>';
    return tag;
  }

  function attachCardRestockTag(mediaEl, product) {
    if (!mediaEl || !product) return;
    var existing = mediaEl.querySelector('[data-nc-restocked-tag="1"]');
    if (existing) existing.remove();
    var pid = product.id ? String(product.id).trim() : '';
    var psku = product.sku ? String(product.sku).trim().toUpperCase() : '';
    var isOut = Boolean(product.out_of_stock) || Number(product.stock_quantity || 0) <= 0;
    mediaEl.setAttribute('data-nc-restock-host', '1');
    mediaEl.setAttribute('data-restock-pid', pid);
    mediaEl.setAttribute('data-restock-psku', psku);
    mediaEl.setAttribute('data-restock-oos', isOut ? '1' : '0');
    var explicitTs = parseRestockTsMs(product.restocked_at || product.restockedAt);
    if (explicitTs > 0) {
      mediaEl.setAttribute('data-restock-at', String(explicitTs));
    } else {
      mediaEl.removeAttribute('data-restock-at');
    }
    if (isProductRestocked(product)) {
      mediaEl.appendChild(createRestockedTagElement());
    }
  }

  function refreshDomRestockTags() {
    if (typeof document === 'undefined') return;
    var hosts = document.querySelectorAll('[data-nc-restock-host="1"]');
    for (var i = 0; i < hosts.length; i += 1) {
      var host = hosts[i];
      var pid = host.getAttribute('data-restock-pid') || '';
      var psku = host.getAttribute('data-restock-psku') || '';
      var isOut = host.getAttribute('data-restock-oos') === '1';
      var explicitAt = host.getAttribute('data-restock-at') || '';
      var prodSnapshot =
        findProductById(pid) || {
          id: pid,
          sku: psku,
          out_of_stock: isOut,
          stock_quantity: isOut ? 0 : 1,
          restocked_at: explicitAt ? Number(explicitAt) : null,
        };
      if (isOut) {
        prodSnapshot = {
          id: pid,
          sku: psku,
          out_of_stock: true,
          stock_quantity: 0,
        };
      } else if (explicitAt && !prodSnapshot.restocked_at) {
        prodSnapshot = Object.assign({}, prodSnapshot, { restocked_at: Number(explicitAt) });
      }
      var existing = host.querySelector('[data-nc-restocked-tag="1"]');
      if (isProductRestocked(prodSnapshot)) {
        if (!existing) {
          host.appendChild(createRestockedTagElement());
        }
      } else if (existing) {
        existing.remove();
      }
    }
  }

  hydrateRestockFromLocal();
  window.addEventListener('nc:store-bootstrap', function (ev) {
    syncProductRestockTimestampsFromStorage();
    if (ev && ev.detail && Array.isArray(ev.detail.customerNotifications)) {
      syncRestockFromNotifications(ev.detail.customerNotifications);
    } else {
      refreshDomRestockTags();
    }
  });
  window.addEventListener('nc:notifications-updated', function (ev) {
    syncProductRestockTimestampsFromStorage();
    if (ev && ev.detail && Array.isArray(ev.detail.notifications)) {
      syncRestockFromNotifications(ev.detail.notifications);
    } else {
      hydrateRestockFromLocal();
      refreshDomRestockTags();
    }
  });
  window.addEventListener('storage', function (ev) {
    if (!ev) return;
    if (ev.key === NOTIFS_CACHE_KEY || ev.key === PRODUCTS_KEY) {
      syncProductRestockTimestampsFromStorage();
      hydrateRestockFromLocal();
      refreshDomRestockTags();
    }
  });

  function showShareFeedback(message) {
    var banner = document.getElementById('toast-banner');
    var msgEl = document.getElementById('toast-message');
    if (banner && msgEl) {
      msgEl.textContent = message;
      banner.classList.remove('translate-y-4', 'opacity-0');
      banner.classList.add('translate-y-0', 'opacity-100');
      clearTimeout(banner._wlTimer);
      banner._wlTimer = setTimeout(function () {
        banner.classList.add('translate-y-4', 'opacity-0');
        banner.classList.remove('translate-y-0', 'opacity-100');
      }, 2400);
      return;
    }

    var fallback = document.getElementById('nc-wishlist-toast');
    if (!fallback) {
      fallback = document.createElement('div');
      fallback.id = 'nc-wishlist-toast';
      fallback.className =
        'fixed bottom-24 lg:bottom-6 left-4 z-50 max-w-[calc(100vw-2rem)] bg-[#2F094B] text-white text-xs sm:text-sm font-medium px-4 py-2.5 rounded-lg shadow-lg border border-[#E3C17D]/50 transition-all duration-200 pointer-events-none opacity-0 translate-y-4';
      document.body.appendChild(fallback);
    }
    fallback.textContent = message;
    fallback.classList.remove('opacity-0', 'translate-y-4');
    fallback.classList.add('opacity-100', 'translate-y-0');
    clearTimeout(fallback._wlTimer);
    fallback._wlTimer = setTimeout(function () {
      fallback.classList.add('opacity-0', 'translate-y-4');
      fallback.classList.remove('opacity-100', 'translate-y-0');
    }, 2400);
  }

  function buildProductShareUrl(productOrId, preferredSize) {
    var id =
      productOrId && typeof productOrId === 'object'
        ? String(productOrId.id || '').trim()
        : String(productOrId || '').trim();
    if (!id) return window.location.href;
    var url = window.location.origin + '/product.html?id=' + encodeURIComponent(id);
    var size = preferredSize ? String(preferredSize).trim() : '';
    if (size && size.toLowerCase() !== 'standard') {
      url += '&size=' + encodeURIComponent(size);
    }
    return url;
  }

  function copyTextToClipboard(text) {
    if (navigator.clipboard && typeof navigator.clipboard.writeText === 'function') {
      return navigator.clipboard.writeText(text).then(
        function () {
          return true;
        },
        function () {
          return legacyCopyText(text);
        }
      );
    }
    return Promise.resolve(legacyCopyText(text));
  }

  function legacyCopyText(text) {
    try {
      var ta = document.createElement('textarea');
      ta.value = text;
      ta.setAttribute('readonly', '');
      ta.style.position = 'fixed';
      ta.style.top = '-9999px';
      ta.style.left = '-9999px';
      ta.style.opacity = '0';
      document.body.appendChild(ta);
      ta.focus();
      ta.select();
      var ok = document.execCommand('copy');
      document.body.removeChild(ta);
      return Boolean(ok);
    } catch {
      return false;
    }
  }

  function flashShareButtonCheck(btn) {
    if (!btn) return;
    var icon = btn.querySelector('i');
    if (!icon) return;
    var origClass = btn.getAttribute('data-share-orig-icon') || icon.className;
    btn.setAttribute('data-share-orig-icon', origClass);
    icon.className = 'fa-solid fa-check text-emerald-600 text-xs sm:text-sm';
    clearTimeout(btn._shareIconTimer);
    btn._shareIconTimer = setTimeout(function () {
      icon.className = origClass;
    }, 1600);
  }

  function shareProduct(productOrId, preferredSize, triggerBtn) {
    var prod =
      productOrId && typeof productOrId === 'object'
        ? productOrId
        : findProductById(productOrId) || { id: String(productOrId || '').trim() };
    var title = prod && prod.title ? String(prod.title).trim() : 'Neydhal Clothing';
    var shortTitle = title.slice(0, 34);
    var url = buildProductShareUrl(prod, preferredSize);
    var shareData = {
      title: title,
      text: 'Check out ' + title + ' on Neydhal Clothing',
      url: url,
    };

    var fallbackCopy = function () {
      return copyTextToClipboard(url).then(function (ok) {
        if (ok) {
          flashShareButtonCheck(triggerBtn);
          showShareFeedback('Link copied · ' + shortTitle);
        } else {
          showShareFeedback('Unable to copy product link');
        }
        return ok;
      });
    };

    if (navigator.share && typeof navigator.share === 'function') {
      try {
        return navigator.share(shareData).then(
          function () {
            return true;
          },
          function (err) {
            if (err && err.name === 'AbortError') return false;
            return fallbackCopy();
          }
        );
      } catch {
        return fallbackCopy();
      }
    }
    return fallbackCopy();
  }

  function createShareButton(product, opts) {
    if (product && product.id) registerProduct(product);
    var options = opts || {};
    var id = product && product.id ? String(product.id) : '';
    var title = product && product.title ? String(product.title) : 'product';
    var btn = document.createElement('button');
    btn.type = 'button';
    btn.setAttribute('data-share-btn', '1');
    btn.setAttribute('data-product-id', id);
    btn.setAttribute('data-product-title', title);
    if (options.preferredSize) {
      btn.setAttribute('data-preferred-size', String(options.preferredSize));
    }
    btn.setAttribute('aria-label', 'Share ' + title);
    btn.title = 'Share product';
    btn.className =
      options.className ||
      'absolute top-12 right-2 sm:top-[3.375rem] sm:right-2.5 z-20 w-8 h-8 sm:w-9 sm:h-9 rounded-full bg-white/95 hover:bg-white border border-stonewarm/90 shadow-sm flex items-center justify-center transition-all duration-150 active:scale-90 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-[#431067] cursor-pointer';
    btn.innerHTML =
      '<i class="' +
      (options.iconClassName || 'fa-solid fa-share-nodes text-[#431067] text-xs sm:text-sm') +
      '" aria-hidden="true"></i>';
    return btn;
  }

  function createHeartButton(product, opts) {
    if (product && product.id) registerProduct(product);
    var options = opts || {};
    var id = product && product.id ? String(product.id) : '';
    var saved = has(id);
    var btn = document.createElement('button');
    btn.type = 'button';
    btn.setAttribute('data-wishlist-btn', '1');
    btn.setAttribute('data-product-id', id);
    btn.setAttribute('data-product-title', product && product.title ? String(product.title) : 'piece');
    if (options.preferredSize) {
      btn.setAttribute('data-preferred-size', String(options.preferredSize));
    }
    if (options.variant) {
      btn.setAttribute('data-wishlist-variant', String(options.variant));
    }
    btn.className =
      options.className ||
      'absolute top-2 right-2 sm:top-2.5 sm:right-2.5 z-20 w-8 h-8 sm:w-9 sm:h-9 rounded-full bg-white/95 hover:bg-white border border-stonewarm/90 shadow-sm flex items-center justify-center transition-all duration-150 active:scale-90 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-[#431067] cursor-pointer';
    btn.innerHTML = '<i class="' + (saved ? 'fa-solid fa-heart text-rose-600' : 'fa-regular fa-heart text-[#431067]') + ' text-xs sm:text-sm" aria-hidden="true"></i>';
    applyButtonVisualState(btn, saved);
    if (!options.className && options.variant !== 'pdp-pill' && product) {
      Promise.resolve().then(function () {
        if (btn.parentElement) {
          attachCardRestockTag(btn.parentElement, product);
          if (!btn.parentElement.querySelector('[data-share-btn="1"]')) {
            btn.parentElement.appendChild(
              createShareButton(product, { preferredSize: options.preferredSize })
            );
          }
        }
      });
    }
    return btn;
  }

  document.addEventListener(
    'click',
    function (e) {
      var shareBtn = e.target && e.target.closest ? e.target.closest('[data-share-btn="1"]') : null;
      if (shareBtn) {
        e.preventDefault();
        e.stopPropagation();
        var spid = shareBtn.getAttribute('data-product-id') || '';
        if (!spid) return;
        var spref = shareBtn.getAttribute('data-preferred-size') || '';
        var stitle = shareBtn.getAttribute('data-product-title') || '';
        var sprod = findProductById(spid) || { id: spid, title: stitle };
        shareProduct(sprod, spref, shareBtn);
        return;
      }

      var btn = e.target && e.target.closest ? e.target.closest('[data-wishlist-btn="1"]') : null;
      if (!btn) return;
      e.preventDefault();
      e.stopPropagation();
      var pid = btn.getAttribute('data-product-id') || '';
      if (!pid) return;
      var preferredSize = btn.getAttribute('data-preferred-size') || '';
      var productTitle = btn.getAttribute('data-product-title') || '';
      var prod = findProductById(pid) || { id: pid, title: productTitle };
      var nowSaved = toggle(prod, preferredSize);
      showWishlistFeedback(nowSaved, prod.title || productTitle);
    },
    true
  );

  function emitWishlistDomSync() {
    var entries = loadEntries();
    try {
      window.dispatchEvent(new CustomEvent('nc:wishlist-updated', { detail: { count: entries.length, items: entries } }));
    } catch {
      // ignore event errors
    }
    syncAllDomStates();
  }

  if (syncBc) {
    syncBc.addEventListener('message', function (ev) {
      if (ev && ev.data && ev.data.type === 'WISHLIST_UPDATED') {
        emitWishlistDomSync();
      }
    });
  }

  window.addEventListener('storage', function (e) {
    if (e && e.key === WISHLIST_KEY) {
      emitWishlistDomSync();
    }
  });

  if (document.readyState === 'loading') {
    document.addEventListener('DOMContentLoaded', syncAllDomStates);
  } else {
    syncAllDomStates();
  }

  window.NeydhalRestock = {
    RESTOCK_WINDOW_MS: RESTOCK_WINDOW_MS,
    isWithinRestockWindow: isWithinRestockWindow,
    syncFromNotifications: syncRestockFromNotifications,
    hydrateFromLocal: hydrateRestockFromLocal,
    isRestocked: isProductRestocked,
    attachCardTag: attachCardRestockTag,
    refreshDomTags: refreshDomRestockTags,
  };

  window.NeydhalShare = {
    buildUrl: buildProductShareUrl,
    share: shareProduct,
    createShareButton: createShareButton,
  };

  window.NeydhalWishlist = {
    STORAGE_KEY: WISHLIST_KEY,
    getItems: loadEntries,
    getIds: function () {
      return loadEntries().map(function (it) {
        return it.id;
      });
    },
    getCount: function () {
      return loadEntries().length;
    },
    has: has,
    add: add,
    remove: remove,
    toggle: toggle,
    clear: clear,
    registerProduct: registerProduct,
    registerProducts: registerProducts,
    createHeartButton: createHeartButton,
    updateBadges: syncAllDomStates,
  };

  /* -------------------------------------------------------------------------
   * Customer Account Shopping Bag Sync & Pre-Checkout Sign-In Guard
   * ------------------------------------------------------------------------- */
  var pathname = String(window.location.pathname || '');
  if (
    pathname.indexOf('/admin') === 0 ||
    pathname.indexOf('/staff') === 0 ||
    pathname.indexOf('/customer-login') === 0
  ) {
    return;
  }

  var BAG_KEY = 'ananta_couture_bag_v1';
  var PENDING_CHECKOUT_KEY = 'ananta_couture_pending_checkout_v1';
  var BAG_SYNCED_CUSTOMER_KEY = 'nc_bag_synced_customer_v1';
  var GUEST_BAG_DIRTY_KEY = 'nc_guest_bag_dirty_v1';
  var CUST_BEARER_KEY = 'nc_cust_bearer_v1';

  var bagAuthState = {
    checked: false,
    authenticated: false,
    customer: null,
    syncPromise: null,
    isInternalWrite: false,
    lastSyncedBagJson: null,
    pushTimer: null,
    pendingColdDomBagEvent: false,
  };

  function getCustomerBearerToken() {
    try {
      return String(window.sessionStorage.getItem(CUST_BEARER_KEY) || '').trim();
    } catch {
      return '';
    }
  }

  function buildCustomerHeaders(extra) {
    var headers = {};
    if (extra && typeof extra === 'object') {
      var keys = Object.keys(extra);
      for (var i = 0; i < keys.length; i += 1) {
        headers[keys[i]] = extra[keys[i]];
      }
    }
    var tok = getCustomerBearerToken();
    if (tok) {
      headers.Authorization = 'Bearer ' + tok;
    }
    return headers;
  }

  function sanitizeBagArray(raw) {
    if (!Array.isArray(raw)) return [];
    var seen = Object.create(null);
    var out = [];
    for (var i = 0; i < raw.length && out.length < 100; i += 1) {
      var entry = raw[i];
      if (!entry || typeof entry !== 'object') continue;
      var pid = String(entry.productId || entry.id || '').trim().slice(0, 100);
      if (!pid) continue;
      var size = String(entry.size || 'Standard').trim().slice(0, 32) || 'Standard';
      var qty = Math.floor(Number(entry.quantity) || 0);
      if (!Number.isFinite(qty) || qty < 1) continue;
      qty = Math.min(50, qty);
      var key = pid + '::' + size;
      if (seen[key]) {
        seen[key].quantity = Math.min(50, Math.max(seen[key].quantity, qty));
      } else {
        var norm = { productId: pid, size: size, quantity: qty };
        seen[key] = norm;
        out.push(norm);
      }
    }
    return out;
  }

  function readLocalBag() {
    var raw = safeReadStorage(BAG_KEY);
    if (!raw) return [];
    try {
      return sanitizeBagArray(JSON.parse(raw));
    } catch {
      return [];
    }
  }

  function bagSerialized(items) {
    return JSON.stringify(sanitizeBagArray(items));
  }

  function dispatchBagStorageEvent(newVal, oldVal) {
    try {
      window.dispatchEvent(
        new StorageEvent('storage', {
          key: BAG_KEY,
          newValue: newVal,
          oldValue: oldVal || null,
        })
      );
    } catch {
      try {
        var ev = document.createEvent('Event');
        ev.initEvent('storage', false, false);
        ev.key = BAG_KEY;
        ev.newValue = newVal;
        window.dispatchEvent(ev);
      } catch {
        // ignore unsupported synthetic storage event
      }
    }
  }

  function isColdCatalogPageWaitingForProducts() {
    if (
      pathname.indexOf('/my-account') === 0 ||
      pathname.indexOf('/my-orders') === 0 ||
      pathname.indexOf('/place-order') === 0 ||
      pathname.indexOf('/short') === 0
    ) {
      return false;
    }
    return !safeReadStorage(PRODUCTS_KEY);
  }

  function writeLocalBagSilently(items, emitDomEvent) {
    var normalized = sanitizeBagArray(items);
    var nextSerialized = JSON.stringify(normalized);
    var prevRaw = safeReadStorage(BAG_KEY);
    bagAuthState.isInternalWrite = true;
    try {
      window.localStorage.setItem(BAG_KEY, nextSerialized);
    } catch {
      // ignore storage errors
    } finally {
      bagAuthState.isInternalWrite = false;
    }
    if (emitDomEvent && prevRaw !== nextSerialized) {
      if (isColdCatalogPageWaitingForProducts()) {
        bagAuthState.pendingColdDomBagEvent = true;
      } else {
        dispatchBagStorageEvent(nextSerialized, prevRaw);
      }
    }
    return normalized;
  }

  function updatePendingBagCheckoutSnapshot(items) {
    try {
      var raw = safeReadStorage(PENDING_CHECKOUT_KEY);
      if (!raw) return;
      var parsed = JSON.parse(raw);
      if (parsed && parsed.source === 'bag') {
        parsed.items = sanitizeBagArray(items);
        safeWriteStorage(PENDING_CHECKOUT_KEY, JSON.stringify(parsed));
      }
    } catch {
      // ignore snapshot parse errors
    }
  }

  function pushServerBag(items, useKeepalive) {
    if (!bagAuthState.authenticated || !bagAuthState.customer) return Promise.resolve(null);
    var normalized = sanitizeBagArray(items);
    var jsonStr = JSON.stringify(normalized);
    bagAuthState.lastSyncedBagJson = jsonStr;
    return fetch('/api/customer/bag', {
      method: 'PUT',
      credentials: 'include',
      keepalive: Boolean(useKeepalive),
      headers: buildCustomerHeaders({
        'Content-Type': 'application/json',
        'X-Requested-With': 'XMLHttpRequest',
      }),
      body: JSON.stringify({ items: normalized }),
    })
      .then(function (res) {
        if (!res.ok) return null;
        return res.json().catch(function () {
          return null;
        });
      })
      .catch(function () {
        return null;
      });
  }

  function flushPendingBagSync(useKeepalive) {
    if (bagAuthState.pushTimer) {
      clearTimeout(bagAuthState.pushTimer);
      bagAuthState.pushTimer = null;
    }
    if (!bagAuthState.authenticated || !bagAuthState.customer) return Promise.resolve(null);
    var currentItems = readLocalBag();
    var jsonStr = JSON.stringify(currentItems);
    if (bagAuthState.lastSyncedBagJson === jsonStr) return Promise.resolve(null);
    return pushServerBag(currentItems, useKeepalive);
  }

  function sumBagQuantities(items) {
    var total = 0;
    if (!Array.isArray(items)) return 0;
    for (var i = 0; i < items.length; i += 1) {
      total += Math.max(0, Number(items[i] && items[i].quantity) || 0);
    }
    return total;
  }

  function ensureBagDropStyles() {
    if (document.getElementById('nc-bag-drop-style')) return;
    var style = document.createElement('style');
    style.id = 'nc-bag-drop-style';
    style.textContent =
      '@keyframes nc-dress-drop-in{' +
      '0%{opacity:0;transform:translate(-50%,calc(var(--nc-drop-y,-46px) * 0.65)) rotate(-16deg) scale(0.75);}' +
      '18%{opacity:1;transform:translate(-50%,var(--nc-drop-y,-46px)) rotate(-8deg) scale(1.18);}' +
      '38%{opacity:1;transform:translate(-50%,calc(var(--nc-drop-y,-46px) * 0.88)) rotate(10deg) scale(1.12);}' +
      '78%{opacity:1;transform:translate(-50%,-4px) rotate(0deg) scale(0.55);}' +
      '100%{opacity:0;transform:translate(-50%,6px) rotate(0deg) scale(0.18);}' +
      '}' +
      '@keyframes nc-bag-catch-bounce{' +
      '0%{transform:scale(1,1) translateY(0);}' +
      '30%{transform:scale(1.22,0.84) translateY(3px);}' +
      '55%{transform:scale(0.92,1.12) translateY(-2px);}' +
      '78%{transform:scale(1.06,0.96) translateY(1px);}' +
      '100%{transform:scale(1,1) translateY(0);}' +
      '}' +
      '@keyframes nc-bag-sparkle-pop{' +
      '0%{opacity:0;transform:translate(-50%,-50%) scale(0.3);}' +
      '25%{opacity:1;transform:translate(calc(-50% + var(--nc-sx,0px)),calc(-50% + var(--nc-sy,-14px))) scale(1.15);}' +
      '100%{opacity:0;transform:translate(calc(-50% + var(--nc-sx,0px) * 1.6),calc(-50% + var(--nc-sy,-22px) * 1.5)) scale(0.2);}' +
      '}' +
      '@keyframes nc-bag-delta-float{' +
      '0%{opacity:0;transform:translate(-50%,0) scale(0.7);}' +
      '25%{opacity:1;transform:translate(-50%,-10px) scale(1.05);}' +
      '100%{opacity:0;transform:translate(-50%,-28px) scale(0.9);}' +
      '}' +
      '.nc-bag-catch-anim{animation:nc-bag-catch-bounce 420ms cubic-bezier(0.22,1,0.36,1);}';
    (document.head || document.documentElement).appendChild(style);
  }

  function findVisibleBagTarget() {
    var candidates = [
      document.getElementById('bottom-nav-bag-btn'),
      document.getElementById('open-bag-btn'),
    ];
    for (var i = 0; i < candidates.length; i += 1) {
      var el = candidates[i];
      if (!el) continue;
      var rect = el.getBoundingClientRect();
      if (rect.width > 0 && rect.height > 0) {
        var icon = el.querySelector('.fa-bag-shopping') || el.querySelector('i') || el;
        return { btn: el, icon: icon, rect: icon.getBoundingClientRect() };
      }
    }
    return null;
  }

  function playBagDropAnimation(addedQty) {
    if (typeof window === 'undefined' || !document.body) return;
    try {
      if (window.matchMedia && window.matchMedia('(prefers-reduced-motion: reduce)').matches) {
        return;
      }
    } catch {
      // ignore matchMedia errors
    }
    var target = findVisibleBagTarget();
    if (!target || !target.rect || (target.rect.width === 0 && target.rect.height === 0)) return;

    ensureBagDropStyles();

    var cx = target.rect.left + target.rect.width / 2;
    var cy = target.rect.top + target.rect.height / 2;
    var dropHeight = cy < 68 ? Math.max(20, Math.round(cy - 14)) : 52;
    var dropLayer = document.createElement('div');
    dropLayer.setAttribute('aria-hidden', 'true');
    dropLayer.style.position = 'fixed';
    dropLayer.style.left = Math.round(cx) + 'px';
    dropLayer.style.top = Math.round(cy) + 'px';
    dropLayer.style.width = '0';
    dropLayer.style.height = '0';
    dropLayer.style.pointerEvents = 'none';
    dropLayer.style.zIndex = '9999';

    // Mini dress / blouse silhouette dropping into the bag (gold fill with royal purple outline)
    var dress = document.createElement('div');
    dress.style.position = 'absolute';
    dress.style.left = '0';
    dress.style.top = '0';
    dress.style.width = '24px';
    dress.style.height = '24px';
    dress.style.setProperty('--nc-drop-y', '-' + dropHeight + 'px');
    dress.style.animation = 'nc-dress-drop-in 620ms cubic-bezier(0.32,0,0.67,0) forwards';
    dress.style.filter = 'drop-shadow(0 2px 5px rgba(47,9,75,0.45))';
    dress.innerHTML =
      '<svg width="24" height="24" viewBox="0 0 24 24" fill="none" xmlns="http://www.w3.org/2000/svg">' +
      '<path d="M9.5 3.5C9.5 2.4 10.6 1.5 12 1.5C13.4 1.5 14.5 2.4 14.5 3.5" stroke="#431067" stroke-width="1.5" stroke-linecap="round"/>' +
      '<path d="M7.5 4.5L9.5 4.5L12 7.5L14.5 4.5L16.5 4.5L19.5 8.5L17 10.5L15.2 9.2L17.8 20.5C17.9 21 17.5 21.5 17 21.5H7C6.5 21.5 6.1 21 6.2 20.5L8.8 9.2L7 10.5L4.5 8.5L7.5 4.5Z" fill="#F2D082" stroke="#431067" stroke-width="1.6" stroke-linejoin="round"/>' +
      '<path d="M8.6 11.2H15.4" stroke="#431067" stroke-width="1.2" stroke-linecap="round"/>' +
      '</svg>';
    dropLayer.appendChild(dress);
    document.body.appendChild(dropLayer);

    // Bounce + sparkle burst right when the dress lands inside the bag (~480ms)
    var landTimer = setTimeout(function () {
      var iconEl = target.icon;
      if (iconEl && iconEl.classList) {
        iconEl.classList.remove('nc-bag-catch-anim');
        void iconEl.offsetWidth;
        iconEl.classList.add('nc-bag-catch-anim');
        clearTimeout(iconEl._ncBounceTimer);
        iconEl._ncBounceTimer = setTimeout(function () {
          iconEl.classList.remove('nc-bag-catch-anim');
        }, 460);
      }

      var burstCoords = [
        { x: -13, y: -12, color: '#F2D082' },
        { x: 13, y: -12, color: '#F2D082' },
        { x: -7, y: -19, color: '#9D4EDD' },
        { x: 8, y: -19, color: '#E3C17D' },
      ];
      for (var s = 0; s < burstCoords.length; s += 1) {
        var dot = document.createElement('span');
        dot.style.position = 'absolute';
        dot.style.left = '0';
        dot.style.top = '-6px';
        dot.style.width = '5px';
        dot.style.height = '5px';
        dot.style.borderRadius = '9999px';
        dot.style.backgroundColor = burstCoords[s].color;
        dot.style.setProperty('--nc-sx', burstCoords[s].x + 'px');
        dot.style.setProperty('--nc-sy', burstCoords[s].y + 'px');
        dot.style.animation = 'nc-bag-sparkle-pop 440ms ease-out forwards';
        dropLayer.appendChild(dot);
      }

      if (addedQty > 0) {
        var delta = document.createElement('span');
        delta.textContent = '+' + String(addedQty);
        delta.style.position = 'absolute';
        delta.style.left = '0';
        delta.style.top = '-14px';
        delta.style.fontSize = '11px';
        delta.style.fontWeight = '800';
        delta.style.lineHeight = '1';
        delta.style.padding = '2px 5px';
        delta.style.borderRadius = '9999px';
        delta.style.backgroundColor = '#431067';
        delta.style.color = '#F5D78E';
        delta.style.border = '1px solid rgba(245,215,142,0.85)';
        delta.style.boxShadow = '0 2px 6px rgba(0,0,0,0.28)';
        delta.style.animation = 'nc-bag-delta-float 580ms ease-out forwards';
        dropLayer.appendChild(delta);
      }
    }, 460);

    setTimeout(function () {
      clearTimeout(landTimer);
      if (dropLayer && dropLayer.parentNode) {
        dropLayer.parentNode.removeChild(dropLayer);
      }
    }, 1150);
  }

  function onLocalBagModified(rawValue, prevTotalQty) {
    var parsedItems = [];
    try {
      parsedItems = rawValue ? sanitizeBagArray(JSON.parse(rawValue)) : [];
    } catch {
      parsedItems = [];
    }
    var nextTotalQty = sumBagQuantities(parsedItems);
    if (typeof prevTotalQty === 'number' && nextTotalQty > prevTotalQty) {
      playBagDropAnimation(nextTotalQty - prevTotalQty);
    }
    if (bagAuthState.authenticated && bagAuthState.customer) {
      try {
        window.localStorage.removeItem(GUEST_BAG_DIRTY_KEY);
        window.localStorage.setItem(BAG_SYNCED_CUSTOMER_KEY, String(bagAuthState.customer.id));
      } catch {
        // ignore storage errors
      }
      var nextJson = JSON.stringify(parsedItems);
      if (bagAuthState.lastSyncedBagJson !== nextJson) {
        if (bagAuthState.pushTimer) clearTimeout(bagAuthState.pushTimer);
        bagAuthState.pushTimer = setTimeout(function () {
          bagAuthState.pushTimer = null;
          pushServerBag(readLocalBag(), false);
        }, 200);
      }
    } else {
      try {
        if (parsedItems.length > 0) {
          window.localStorage.setItem(GUEST_BAG_DIRTY_KEY, '1');
        } else {
          window.localStorage.removeItem(GUEST_BAG_DIRTY_KEY);
        }
      } catch {
        // ignore storage errors
      }
    }
  }

  try {
    if (typeof window.Storage === 'function' && window.Storage.prototype && typeof window.Storage.prototype.setItem === 'function') {
      var origStorageSetItem = window.Storage.prototype.setItem;
      window.Storage.prototype.setItem = function (key, value) {
        var prevBagTotal = null;
        if (this === window.localStorage && key === BAG_KEY && !bagAuthState.isInternalWrite) {
          try {
            var prevRaw = window.localStorage.getItem(BAG_KEY);
            prevBagTotal = sumBagQuantities(prevRaw ? sanitizeBagArray(JSON.parse(prevRaw)) : []);
          } catch {
            prevBagTotal = 0;
          }
        }
        origStorageSetItem.apply(this, arguments);
        if (this !== window.localStorage) return;
        if (key === BAG_KEY && !bagAuthState.isInternalWrite) {
          onLocalBagModified(value, prevBagTotal);
        } else if (key === PRODUCTS_KEY && bagAuthState.pendingColdDomBagEvent) {
          bagAuthState.pendingColdDomBagEvent = false;
          setTimeout(function () {
            var cur = safeReadStorage(BAG_KEY) || '[]';
            dispatchBagStorageEvent(cur, null);
          }, 25);
        }
      };
    }
  } catch {
    // ignore storage prototype guard failure
  }

  window.addEventListener('pagehide', function () {
    flushPendingBagSync(true);
  });

  function formatCustomerDisplayCode(whatsappNumber, explicitCode) {
    var explicit = String(explicitCode || '').trim().toUpperCase();
    if (/^NC\d{3}$/.test(explicit)) return explicit;
    var digits = String(whatsappNumber || '').replace(/\D+/g, '');
    if (digits.length === 12 && digits.indexOf('91') === 0) {
      digits = digits.slice(2);
    } else if (digits.length === 11 && digits.indexOf('0') === 0) {
      digits = digits.slice(1);
    }
    var firstThree = digits.slice(0, 3);
    return firstThree ? 'NC' + firstThree : '';
  }

  function syncStorefrontCustomerChrome(isAuthed, customer) {
    var custCode = isAuthed && customer ? formatCustomerDisplayCode(customer.whatsappNumber, customer.customerCode) : '';

    var headerLogoImgs = document.querySelectorAll(
      'header a[href="index.html"] img[alt*="Neydhal"], header a img[src*="Polished_Gold_Celtic_Knot_Emblem"]'
    );
    for (var i = 0; i < headerLogoImgs.length; i++) {
      var img = headerLogoImgs[i];
      if (!img || !img.parentElement) continue;
      var wrap = img.parentElement;
      if (!wrap.hasAttribute('data-nc-logo-wrap')) {
        var newWrap = document.createElement('span');
        newWrap.setAttribute('data-nc-logo-wrap', '1');
        newWrap.style.position = 'relative';
        newWrap.style.display = 'inline-flex';
        newWrap.style.flexShrink = '0';
        wrap.insertBefore(newWrap, img);
        newWrap.appendChild(img);
        wrap = newWrap;
      }

      var tick = wrap.querySelector('[data-nc-logo-tick]');
      if (isAuthed && customer) {
        if (!tick) {
          tick = document.createElement('span');
          tick.setAttribute('data-nc-logo-tick', '1');
          tick.setAttribute('role', 'img');
          tick.style.position = 'absolute';
          tick.style.right = '-2px';
          tick.style.bottom = '-2px';
          tick.style.width = '16px';
          tick.style.height = '16px';
          tick.style.borderRadius = '9999px';
          tick.style.backgroundColor = '#16a34a';
          tick.style.border = '2px solid #431067';
          tick.style.display = 'inline-flex';
          tick.style.alignItems = 'center';
          tick.style.justifyContent = 'center';
          tick.style.boxShadow = '0 1px 3px rgba(0, 0, 0, 0.35)';
          tick.style.pointerEvents = 'none';
          tick.style.zIndex = '10';
          tick.innerHTML =
            '<svg width="9" height="9" viewBox="0 0 12 12" fill="none" aria-hidden="true">' +
            '<path d="M2.25 6.25L4.75 8.75L9.75 3.5" stroke="#ffffff" stroke-width="2.1" stroke-linecap="round" stroke-linejoin="round"/>' +
            '</svg>';
          wrap.appendChild(tick);
        }
        var label = custCode ? 'Signed in · Customer ID: ' + custCode : 'Signed in';
        tick.setAttribute('aria-label', label);
        tick.setAttribute('title', label);
        tick.style.display = 'inline-flex';
        var parentLink = wrap.closest('a');
        if (parentLink) {
          parentLink.setAttribute('title', custCode ? 'Neydhal Clothing · Signed in (' + custCode + ')' : 'Neydhal Clothing · Signed in');
        }
      } else {
        if (tick) {
          tick.style.display = 'none';
        }
        var parentLinkOff = wrap.closest('a');
        if (parentLinkOff && parentLinkOff.getAttribute('title') && parentLinkOff.getAttribute('title').indexOf('Signed in') !== -1) {
          parentLinkOff.removeAttribute('title');
        }
      }
    }

    var accountBtn = document.getElementById('header-account-btn');
    if (accountBtn) {
      var legacyCodeBadge = accountBtn.querySelector('[data-nc-header-customer-id]');
      if (legacyCodeBadge) {
        legacyCodeBadge.remove();
      }
      var labelEl = accountBtn.querySelector('[data-nc-header-account-label]');
      if (!labelEl) {
        labelEl = document.createElement('span');
        labelEl.setAttribute('data-nc-header-account-label', '1');
        accountBtn.appendChild(labelEl);
      }

      if (isAuthed && custCode) {
        accountBtn.setAttribute('href', 'my-account.html');
        accountBtn.setAttribute('title', 'My Account · Customer ID: ' + custCode);
        accountBtn.setAttribute('aria-label', 'My Account (' + custCode + ')');
        var isOnAccountPage = pathname.indexOf('/my-account') === 0;
        labelEl.textContent = custCode;
        labelEl.style.fontFamily = 'ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace';
        labelEl.style.fontSize = '11px';
        labelEl.style.fontWeight = '700';
        labelEl.style.letterSpacing = '0.04em';
        labelEl.style.padding = '1px 6px';
        labelEl.style.borderRadius = '4px';
        labelEl.style.backgroundColor = isOnAccountPage ? '#F3ECF8' : 'rgba(230, 199, 122, 0.2)';
        labelEl.style.color = isOnAccountPage ? '#431067' : '#E6C77A';
        labelEl.style.border = isOnAccountPage
          ? '1px solid rgba(67, 16, 103, 0.25)'
          : '1px solid rgba(230, 199, 122, 0.45)';
      } else if (isAuthed) {
        accountBtn.setAttribute('href', 'my-account.html');
        accountBtn.setAttribute('title', 'My Account');
        accountBtn.setAttribute('aria-label', 'My Account');
        labelEl.textContent = 'Account';
        labelEl.style.fontFamily = '';
        labelEl.style.fontSize = '';
        labelEl.style.fontWeight = '';
        labelEl.style.letterSpacing = '';
        labelEl.style.padding = '';
        labelEl.style.borderRadius = '';
        labelEl.style.backgroundColor = '';
        labelEl.style.color = '';
        labelEl.style.border = '';
      } else {
        accountBtn.setAttribute('href', 'customer-login.html');
        accountBtn.setAttribute('title', 'Login');
        accountBtn.setAttribute('aria-label', 'Login');
        labelEl.textContent = 'Login';
        labelEl.style.fontFamily = '';
        labelEl.style.fontSize = '';
        labelEl.style.fontWeight = '';
        labelEl.style.letterSpacing = '';
        labelEl.style.padding = '';
        labelEl.style.borderRadius = '';
        labelEl.style.backgroundColor = '';
        labelEl.style.color = '';
        labelEl.style.border = '';
      }
    }
  }

  function applyAuthenticatedStatusAndSyncBag(statusData) {
    var isAuthed = Boolean(statusData && statusData.authenticated && statusData.customer && statusData.customer.id);
    bagAuthState.checked = true;

    if (!isAuthed) {
      bagAuthState.authenticated = false;
      bagAuthState.customer = null;
      bagAuthState.lastSyncedBagJson = null;
      syncStorefrontCustomerChrome(false, null);
      var wishlistSyncedCustomer = safeReadStorage(WISHLIST_SYNCED_CUSTOMER_KEY);
      var guestWishlistDirty = safeReadStorage(GUEST_WISHLIST_DIRTY_KEY) === '1';
      if (wishlistSyncedCustomer || !guestWishlistDirty) {
        if (safeReadStorage(WISHLIST_KEY) !== null || wishlistSyncedCustomer) {
          clearWishlistState(false);
        } else {
          safeRemoveStorage(WISHLIST_SYNCED_CUSTOMER_KEY);
        }
      }
      var guestItems = readLocalBag();
      try {
        window.localStorage.removeItem(BAG_SYNCED_CUSTOMER_KEY);
        if (guestItems.length > 0) {
          window.localStorage.setItem(GUEST_BAG_DIRTY_KEY, '1');
        }
      } catch {
        // ignore storage errors
      }
      try {
        window.dispatchEvent(
          new CustomEvent('nc:customer-auth-updated', {
            detail: { authenticated: false, customer: null, bag: guestItems },
          })
        );
      } catch {
        // ignore
      }
      return Promise.resolve({ authenticated: false, customer: null, bag: guestItems });
    }

    var customer = statusData.customer;
    bagAuthState.authenticated = true;
    bagAuthState.customer = customer;
    syncStorefrontCustomerChrome(true, customer);

    var prevWishlistCustomer = String(safeReadStorage(WISHLIST_SYNCED_CUSTOMER_KEY) || '');
    if (prevWishlistCustomer && prevWishlistCustomer !== String(customer.id)) {
      clearWishlistState(false);
    }
    safeWriteStorage(WISHLIST_SYNCED_CUSTOMER_KEY, String(customer.id));
    safeRemoveStorage(GUEST_WISHLIST_DIRTY_KEY);

    var prevCustomerId = String(safeReadStorage(BAG_SYNCED_CUSTOMER_KEY) || '');
    var guestDirty = safeReadStorage(GUEST_BAG_DIRTY_KEY) === '1';
    var localBag = readLocalBag();
    var serverBag = sanitizeBagArray(customer.bagItems);

    var finalize = function (canonicalBag) {
      var cleanBag = sanitizeBagArray(canonicalBag);
      var changed = bagSerialized(localBag) !== bagSerialized(cleanBag);
      writeLocalBagSilently(cleanBag, changed);
      updatePendingBagCheckoutSnapshot(cleanBag);
      bagAuthState.lastSyncedBagJson = JSON.stringify(cleanBag);
      try {
        window.localStorage.setItem(BAG_SYNCED_CUSTOMER_KEY, String(customer.id));
        window.localStorage.removeItem(GUEST_BAG_DIRTY_KEY);
      } catch {
        // ignore
      }
      try {
        window.dispatchEvent(
          new CustomEvent('nc:customer-auth-updated', {
            detail: { authenticated: true, customer: customer, bag: cleanBag },
          })
        );
      } catch {
        // ignore
      }
      return { authenticated: true, customer: customer, bag: cleanBag };
    };

    if ((guestDirty || prevCustomerId !== String(customer.id)) && localBag.length > 0) {
      return fetch('/api/customer/bag/merge', {
        method: 'POST',
        credentials: 'include',
        headers: buildCustomerHeaders({
          'Content-Type': 'application/json',
          'X-Requested-With': 'XMLHttpRequest',
        }),
        body: JSON.stringify({ items: localBag }),
      })
        .then(function (res) {
          if (!res.ok) return null;
          return res.json().catch(function () {
            return null;
          });
        })
        .then(function (mergedPayload) {
          if (mergedPayload && Array.isArray(mergedPayload.bag)) {
            return finalize(mergedPayload.bag);
          }
          return finalize(serverBag.length > 0 ? serverBag : localBag);
        })
        .catch(function () {
          return finalize(serverBag.length > 0 ? serverBag : localBag);
        });
    }

    return Promise.resolve(finalize(serverBag));
  }

  function syncAccountBag(forceRefresh) {
    if (bagAuthState.syncPromise && !forceRefresh) {
      return bagAuthState.syncPromise;
    }
    var run = fetch('/api/customer/auth/status', {
      credentials: 'include',
      cache: 'no-store',
      headers: buildCustomerHeaders(),
    })
      .then(function (res) {
        if (!res.ok) return null;
        return res.json().catch(function () {
          return null;
        });
      })
      .then(function (data) {
        return applyAuthenticatedStatusAndSyncBag(data);
      })
      .catch(function () {
        bagAuthState.checked = true;
        return { authenticated: bagAuthState.authenticated, customer: bagAuthState.customer, bag: readLocalBag() };
      })
      .finally(function () {
        if (bagAuthState.syncPromise === run) {
          bagAuthState.syncPromise = null;
        }
      });
    bagAuthState.syncPromise = run;
    return run;
  }

  function clearLocalOnLogout() {
    if (bagAuthState.pushTimer) {
      clearTimeout(bagAuthState.pushTimer);
      bagAuthState.pushTimer = null;
    }
    bagAuthState.authenticated = false;
    bagAuthState.customer = null;
    bagAuthState.lastSyncedBagJson = null;
    syncStorefrontCustomerChrome(false, null);
    try {
      window.localStorage.removeItem(BAG_SYNCED_CUSTOMER_KEY);
      window.localStorage.removeItem(GUEST_BAG_DIRTY_KEY);
      window.localStorage.removeItem('neydhal_customer_orders_v1');
    } catch {
      // ignore
    }
    clearWishlistState(true);
    writeLocalBagSilently([], true);
  }

  function sanitizeSameOriginCheckoutTarget(rawTarget) {
    var fallback = '/place-order.html?source=bag&return=' + encodeURIComponent(window.location.href);
    if (typeof rawTarget !== 'string' || !rawTarget.trim()) return fallback;
    try {
      var parsed = new URL(rawTarget.trim(), window.location.origin);
      if (parsed.origin !== window.location.origin) return fallback;
      if (parsed.pathname !== '/place-order.html') return fallback;
      return parsed.pathname + parsed.search + (parsed.hash || '');
    } catch {
      return fallback;
    }
  }

  function closeCheckoutSignInModal() {
    var modal = document.getElementById('nc-checkout-signin-modal');
    if (modal) {
      modal.classList.add('hidden');
      modal.classList.remove('flex');
    }
  }

  function openCheckoutSignInModal(options) {
    var opts = options || {};
    var checkoutTarget = sanitizeSameOriginCheckoutTarget(opts.nextUrl || '');
    var itemCount = Math.max(0, Number(opts.itemCount) || 0);
    var isSingleBuy = opts.source === 'product';

    var modal = document.getElementById('nc-checkout-signin-modal');
    if (!modal) {
      modal = document.createElement('div');
      modal.id = 'nc-checkout-signin-modal';
      modal.className = 'hidden fixed inset-0 z-50 items-center justify-center p-4';
      modal.setAttribute('role', 'dialog');
      modal.setAttribute('aria-modal', 'true');
      modal.setAttribute('aria-labelledby', 'nc-checkout-signin-title');

      var backdrop = document.createElement('div');
      backdrop.className = 'fixed inset-0 bg-stone-950/60 backdrop-blur-[2px]';
      backdrop.addEventListener('click', closeCheckoutSignInModal);

      var card = document.createElement('div');
      card.className = 'relative z-10 w-full max-w-md bg-white border border-stonewarm rounded-2xl shadow-2xl overflow-hidden';

      var header = document.createElement('div');
      header.className = 'px-5 py-4 bg-[#431067] text-white flex items-center justify-between gap-3';
      var headerTextWrap = document.createElement('div');
      var eyebrow = document.createElement('p');
      eyebrow.className = 'text-[10px] font-bold uppercase tracking-[0.16em] text-[#E3C17D]';
      eyebrow.textContent = 'Neydhal Clothing · Checkout';
      var title = document.createElement('h2');
      title.id = 'nc-checkout-signin-title';
      title.className = 'font-display text-lg sm:text-xl font-semibold mt-0.5';
      title.textContent = 'Sign In to Place Order';
      headerTextWrap.appendChild(eyebrow);
      headerTextWrap.appendChild(title);

      var closeBtn = document.createElement('button');
      closeBtn.type = 'button';
      closeBtn.setAttribute('aria-label', 'Close sign in prompt');
      closeBtn.className = 'w-8 h-8 rounded-full bg-white/15 hover:bg-white/25 text-white flex items-center justify-center transition-colors cursor-pointer';
      closeBtn.innerHTML = '<i class="fa-solid fa-xmark text-sm" aria-hidden="true"></i>';
      closeBtn.addEventListener('click', closeCheckoutSignInModal);

      header.appendChild(headerTextWrap);
      header.appendChild(closeBtn);

      var body = document.createElement('div');
      body.className = 'p-5 space-y-4';

      var desc = document.createElement('p');
      desc.id = 'nc-checkout-signin-desc';
      desc.className = 'text-xs sm:text-sm text-stone-700 leading-relaxed';

      var bagNote = document.createElement('div');
      bagNote.id = 'nc-checkout-signin-bag-note';
      bagNote.className = 'rounded-xl border border-[#E2D6EC] bg-[#FAF7FC] px-3.5 py-2.5 text-xs text-[#431067] flex items-start gap-2.5';
      bagNote.innerHTML = '<i class="fa-solid fa-bag-shopping mt-0.5 text-[#431067] shrink-0" aria-hidden="true"></i><span id="nc-checkout-signin-bag-text"></span>';

      var actions = document.createElement('div');
      actions.className = 'flex flex-col gap-2.5 pt-1';

      var signInLink = document.createElement('a');
      signInLink.id = 'nc-checkout-signin-go-btn';
      signInLink.className = 'w-full py-2.5 px-4 text-sm font-semibold text-white bg-[#431067] hover:bg-[#2F094B] rounded-lg shadow-sm flex items-center justify-center gap-2 transition-colors';
      signInLink.innerHTML = '<i class="fa-solid fa-right-to-bracket text-xs text-[#E3C17D]" aria-hidden="true"></i><span>Sign In &amp; Continue to Order</span>';

      var registerLink = document.createElement('a');
      registerLink.id = 'nc-checkout-register-go-btn';
      registerLink.className = 'w-full py-2.5 px-4 text-xs sm:text-sm font-semibold text-[#431067] bg-[#F3ECF8] hover:bg-[#E2D6EC]/70 border border-[#431067]/25 rounded-lg flex items-center justify-center gap-2 transition-colors';
      registerLink.textContent = 'New Customer? Create Account';

      var cancelBtn = document.createElement('button');
      cancelBtn.type = 'button';
      cancelBtn.className = 'w-full py-2 px-4 text-xs font-semibold text-stone-600 hover:text-stone-900 rounded-lg transition-colors cursor-pointer';
      cancelBtn.textContent = 'Continue Browsing';
      cancelBtn.addEventListener('click', closeCheckoutSignInModal);

      actions.appendChild(signInLink);
      actions.appendChild(registerLink);
      actions.appendChild(cancelBtn);

      body.appendChild(desc);
      body.appendChild(bagNote);
      body.appendChild(actions);

      card.appendChild(header);
      card.appendChild(body);
      modal.appendChild(backdrop);
      modal.appendChild(card);
      document.body.appendChild(modal);

      document.addEventListener('keydown', function (ev) {
        if (ev.key === 'Escape' && !modal.classList.contains('hidden')) {
          closeCheckoutSignInModal();
        }
      });
    }

    var descEl = document.getElementById('nc-checkout-signin-desc');
    var bagNoteEl = document.getElementById('nc-checkout-signin-bag-text');
    var goSignInEl = document.getElementById('nc-checkout-signin-go-btn');
    var goRegisterEl = document.getElementById('nc-checkout-register-go-btn');

    if (descEl) {
      descEl.textContent = isSingleBuy
        ? 'Please sign in to your customer account before placing your order. Once signed in, you will be taken straight to the checkout page.'
        : 'Please sign in to your customer account before placing your order. Once signed in, you will be taken straight to the checkout page.';
    }
    if (bagNoteEl) {
      var localCount = readLocalBag().reduce(function (sum, it) {
        return sum + (Number(it.quantity) || 1);
      }, 0);
      var shownCount = itemCount || localCount;
      if (localCount > 0) {
        bagNoteEl.textContent =
          'Your shopping bag (' +
          localCount +
          (localCount === 1 ? ' item' : ' items') +
          ') is saved and will reflect in your account bag automatically once you sign in.';
      } else if (shownCount > 0) {
        bagNoteEl.textContent = 'Your selected product is saved and ready as soon as you sign in.';
      } else {
        bagNoteEl.textContent = 'Any items in your bag are saved automatically when you sign in.';
      }
    }

    var signInHref = '/customer-login.html?reason=checkout&next=' + encodeURIComponent(checkoutTarget);
    var registerHref = '/customer-login.html?tab=register&reason=checkout&next=' + encodeURIComponent(checkoutTarget);
    if (goSignInEl) goSignInEl.href = signInHref;
    if (goRegisterEl) goRegisterEl.href = registerHref;

    modal.classList.remove('hidden');
    modal.classList.add('flex');
    if (goSignInEl) {
      setTimeout(function () {
        goSignInEl.focus();
      }, 20);
    }
  }

  // Guard "Place Order" / "Buy Now" actions across storefront pages when unauthenticated
  if (pathname.indexOf('/place-order') !== 0 && pathname.indexOf('/my-account') !== 0) {
    document.addEventListener(
      'click',
      function (e) {
        if (!e.target || !e.target.closest) return;
        var bagOrderBtn = e.target.closest('#place-bag-order-btn');
        var directBuyBtn = !bagOrderBtn ? e.target.closest('[data-checkout-buy-btn="1"]') : null;
        if (!bagOrderBtn && !directBuyBtn) return;

        var triggerEl = bagOrderBtn || directBuyBtn;
        var buildTargetAndPayload = function () {
          if (bagOrderBtn) {
            var bag = readLocalBag();
            if (bag.length === 0) return null;
            return {
              source: 'bag',
              items: bag,
              itemCount: bag.reduce(function (s, it) {
                return s + (Number(it.quantity) || 1);
              }, 0),
              nextUrl: '/place-order.html?source=bag&return=' + encodeURIComponent(window.location.href),
            };
          }
          var pid = String(triggerEl.getAttribute('data-product-id') || '').trim();
          var size = String(triggerEl.getAttribute('data-selected-size') || 'Standard').trim() || 'Standard';
          var qty = Math.max(1, parseInt(triggerEl.getAttribute('data-qty') || '1', 10) || 1);
          if (!pid) return null;
          var p = new URLSearchParams({
            source: 'product',
            productId: pid,
            size: size,
            qty: String(qty),
            return: window.location.href,
          });
          return {
            source: 'product',
            items: [{ productId: pid, size: size, quantity: qty }],
            itemCount: qty,
            nextUrl: '/place-order.html?' + p.toString(),
          };
        };

        var payload = buildTargetAndPayload();
        if (!payload) return;

        if (bagAuthState.checked && bagAuthState.authenticated) {
          flushPendingBagSync(true);
          return;
        }

        e.preventDefault();
        e.stopImmediatePropagation();

        try {
          safeWriteStorage(
            PENDING_CHECKOUT_KEY,
            JSON.stringify({
              source: payload.source,
              items: payload.items,
              returnUrl: window.location.href,
            })
          );
          if (readLocalBag().length > 0) {
            window.localStorage.setItem(GUEST_BAG_DIRTY_KEY, '1');
          }
        } catch {
          // ignore
        }

        if (!bagAuthState.checked) {
          syncAccountBag().then(function (res) {
            if (res && res.authenticated) {
              window.location.href = payload.nextUrl;
            } else {
              openCheckoutSignInModal(payload);
            }
          });
          return;
        }

        openCheckoutSignInModal(payload);
      },
      true
    );
  }

  /* -------------------------------------------------------------------------
   * Bag Open Party-Burster Confetti Celebration (when bag already has items)
   * ------------------------------------------------------------------------- */
  var confettiState = {
    rafId: 0,
    canvas: null,
    lastBurstAt: 0,
  };

  function cleanupConfettiCanvas() {
    if (confettiState.rafId) {
      cancelAnimationFrame(confettiState.rafId);
      confettiState.rafId = 0;
    }
    if (confettiState.canvas && confettiState.canvas.parentNode) {
      confettiState.canvas.parentNode.removeChild(confettiState.canvas);
    }
    confettiState.canvas = null;
  }

  function hasProductsInBagForCelebration() {
    if (readLocalBag().length > 0) return true;
    var listEl = document.getElementById('bag-items-list');
    if (listEl && listEl.children && listEl.children.length > 0) return true;
    return false;
  }

  function launchBagCelebrationConfetti(bagDrawer) {
    if (typeof window === 'undefined' || typeof document === 'undefined') return;
    try {
      if (window.matchMedia && window.matchMedia('(prefers-reduced-motion: reduce)').matches) {
        return;
      }
    } catch {
      // ignore matchMedia error
    }
    var now = Date.now();
    if (now - confettiState.lastBurstAt < 450) return;
    confettiState.lastBurstAt = now;

    cleanupConfettiCanvas();

    var vw = Math.max(window.innerWidth || 0, document.documentElement.clientWidth || 0);
    var vh = Math.max(window.innerHeight || 0, document.documentElement.clientHeight || 0);
    if (!vw || !vh) return;

    var canvas = document.createElement('canvas');
    canvas.id = 'nc-bag-celebration-canvas';
    canvas.setAttribute('aria-hidden', 'true');
    canvas.style.position = 'fixed';
    canvas.style.inset = '0';
    canvas.style.width = '100vw';
    canvas.style.height = '100vh';
    canvas.style.pointerEvents = 'none';
    canvas.style.zIndex = '9999';

    var dpr = Math.min(window.devicePixelRatio || 1, 2);
    canvas.width = Math.round(vw * dpr);
    canvas.height = Math.round(vh * dpr);
    document.body.appendChild(canvas);
    confettiState.canvas = canvas;

    var ctx = canvas.getContext('2d');
    if (!ctx) {
      cleanupConfettiCanvas();
      return;
    }
    ctx.setTransform(dpr, 0, 0, dpr, 0, 0);

    var drawerPanel = bagDrawer ? bagDrawer.firstElementChild : null;
    var rect = drawerPanel ? drawerPanel.getBoundingClientRect() : null;
    var panelLeft = rect && rect.width > 0 ? rect.left : Math.max(0, vw - Math.min(448, vw));
    var panelWidth = rect && rect.width > 0 ? rect.width : Math.min(448, vw);

    // Two celebratory party-burster origins around the open bag drawer
    var origins = [
      {
        x: Math.min(vw - 24, panelLeft + panelWidth * 0.14),
        y: Math.min(vh - 20, vh * 0.72),
        angleMin: -1.32,
        angleMax: -0.45,
      },
      {
        x: Math.min(vw - 16, panelLeft + panelWidth * 0.88),
        y: Math.min(vh - 20, vh * 0.72),
        angleMin: -2.68,
        angleMax: -1.78,
      },
    ];

    var colors = [
      '#E3C17D',
      '#F3D8A4',
      '#5D1B8C',
      '#F43F5E',
      '#10B981',
      '#F59E0B',
      '#38BDF8',
      '#EC4899',
      '#FFFFFF',
    ];
    var shapes = ['rect', 'ribbon', 'triangle', 'circle'];
    var particles = [];
    var totalCount = vw < 640 ? 75 : 110;

    for (var i = 0; i < totalCount; i += 1) {
      var origin = origins[i % origins.length];
      var angle = origin.angleMin + Math.random() * (origin.angleMax - origin.angleMin);
      var speed = (vh < 700 ? 11 : 14) + Math.random() * 14;
      var shape = shapes[i % shapes.length];
      particles.push({
        x: origin.x + (Math.random() - 0.5) * 16,
        y: origin.y + (Math.random() - 0.5) * 16,
        vx: Math.cos(angle) * speed * (0.85 + Math.random() * 0.45),
        vy: Math.sin(angle) * speed * (0.9 + Math.random() * 0.38),
        w: shape === 'ribbon' ? 4 + Math.random() * 3 : 6 + Math.random() * 6,
        h: shape === 'ribbon' ? 12 + Math.random() * 9 : 4 + Math.random() * 5,
        color: colors[Math.floor(Math.random() * colors.length)],
        shape: shape,
        rotation: Math.random() * Math.PI * 2,
        vr: (Math.random() - 0.5) * 0.24,
        tilt: Math.random() * Math.PI * 2,
        vtilt: 0.12 + Math.random() * 0.16,
        gravity: 0.38 + Math.random() * 0.16,
        drag: 0.972 + Math.random() * 0.012,
        wobblePhase: Math.random() * Math.PI * 2,
        alpha: 1,
      });
    }

    var startTs = performance.now();
    var durationMs = 2100;

    function tick(frameTs) {
      var elapsed = frameTs - startTs;
      ctx.clearRect(0, 0, vw, vh);

      var alive = false;
      var fadeFactor = elapsed > 1350 ? Math.max(0, 1 - (elapsed - 1350) / (durationMs - 1350)) : 1;

      for (var pIdx = 0; pIdx < particles.length; pIdx += 1) {
        var p = particles[pIdx];
        p.vx *= p.drag;
        p.vy = p.vy * p.drag + p.gravity;
        p.wobblePhase += 0.14;
        p.x += p.vx + Math.sin(p.wobblePhase) * 0.65;
        p.y += p.vy;
        p.rotation += p.vr;
        p.tilt += p.vtilt;
        p.alpha = fadeFactor;

        if (p.alpha <= 0.01 || p.y > vh + 40) continue;
        alive = true;

        ctx.save();
        ctx.globalAlpha = p.alpha;
        ctx.translate(p.x, p.y);
        ctx.rotate(p.rotation);
        ctx.scale(1, Math.cos(p.tilt));
        ctx.fillStyle = p.color;

        if (p.shape === 'circle') {
          ctx.beginPath();
          ctx.arc(0, 0, p.w * 0.42, 0, Math.PI * 2);
          ctx.fill();
        } else if (p.shape === 'triangle') {
          ctx.beginPath();
          ctx.moveTo(0, -p.h * 0.65);
          ctx.lineTo(p.w * 0.55, p.h * 0.55);
          ctx.lineTo(-p.w * 0.55, p.h * 0.55);
          ctx.closePath();
          ctx.fill();
        } else {
          ctx.fillRect(-p.w * 0.5, -p.h * 0.5, p.w, p.h);
        }
        ctx.restore();
      }

      if (alive && elapsed < durationMs) {
        confettiState.rafId = requestAnimationFrame(tick);
      } else {
        cleanupConfettiCanvas();
      }
    }

    confettiState.rafId = requestAnimationFrame(tick);
  }

  function initBagOpenCelebrationObserver() {
    var bagDrawer = document.getElementById('bag-drawer');
    if (!bagDrawer || bagDrawer.getAttribute('data-nc-confetti-bound') === '1') return;
    bagDrawer.setAttribute('data-nc-confetti-bound', '1');

    var wasOpen = !bagDrawer.classList.contains('hidden');
    if (typeof MutationObserver === 'function') {
      var observer = new MutationObserver(function () {
        var isOpen = !bagDrawer.classList.contains('hidden');
        if (isOpen && !wasOpen) {
          wasOpen = true;
          if (hasProductsInBagForCelebration()) {
            launchBagCelebrationConfetti(bagDrawer);
          }
        } else if (!isOpen && wasOpen) {
          wasOpen = false;
        }
      });
      observer.observe(bagDrawer, { attributes: true, attributeFilter: ['class'] });
    }
  }

  var STORE_FOOTER_INFO_KEY = 'neydhal_store_footer_info_v1';

  function escapeFooterHtml(str) {
    return String(str || '')
      .replace(/&/g, '&amp;')
      .replace(/</g, '&lt;')
      .replace(/>/g, '&gt;')
      .replace(/"/g, '&quot;')
      .replace(/'/g, '&#39;');
  }

  function sanitizeFooterUrl(raw) {
    var trimmed = String(raw || '').trim();
    if (!trimmed) return '';
    var candidate = /^[a-zA-Z][a-zA-Z\d+\-.]*:/.test(trimmed) ? trimmed : 'https://' + trimmed;
    try {
      var parsed = new URL(candidate);
      if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') return '';
      return parsed.toString();
    } catch {
      return '';
    }
  }

  function sanitizeFooterEmail(raw) {
    var cleaned = String(raw || '').trim().replace(/^mailto:/i, '').replace(/[\s<>'"]/g, '');
    return /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(cleaned) ? cleaned.slice(0, 160) : '';
  }

  function sanitizeFooterPhone(raw) {
    return String(raw || '')
      .replace(/[\r\n]+/g, ' ')
      .replace(/[^\d+\-()\s]/g, '')
      .trim()
      .slice(0, 40);
  }

  function normalizeFooterInfo(raw) {
    var obj = raw && typeof raw === 'object' ? raw : {};
    var gstRaw = String(obj.gstNumber || obj.gstin || '').trim().toUpperCase().replace(/\s+/g, '').slice(0, 15);
    return {
      address: String(obj.address || '').replace(/\r\n/g, '\n').trim().slice(0, 320),
      phone: sanitizeFooterPhone(obj.phone),
      supportEmail: sanitizeFooterEmail(obj.supportEmail || obj.email),
      gstNumber: /^[0-9]{2}[A-Z]{5}[0-9]{4}[A-Z]{1}[1-9A-Z]{1}Z[0-9A-Z]{1}$/.test(gstRaw) ? gstRaw : '',
      googleMapsUrl: sanitizeFooterUrl(obj.googleMapsUrl || obj.mapsUrl),
    };
  }

  function readLocalFooterInfo() {
    var raw = safeReadStorage(STORE_FOOTER_INFO_KEY);
    if (!raw) return normalizeFooterInfo({});
    try {
      return normalizeFooterInfo(JSON.parse(raw));
    } catch {
      return normalizeFooterInfo({});
    }
  }

  function ensureFooterStoreInfoElement() {
    var existing = document.getElementById('footer-store-info');
    if (existing) return existing;
    var socialLinks = document.getElementById('footer-social-links');
    var anchorCol = socialLinks && socialLinks.parentElement;
    if (!anchorCol) {
      var footer = document.querySelector('footer');
      if (!footer) return null;
      anchorCol = footer.querySelector('div > div:first-child') || footer;
    }
    var box = document.createElement('div');
    box.id = 'footer-store-info';
    box.setAttribute('aria-label', 'Store Address & Contact Information');
    anchorCol.appendChild(box);
    return box;
  }

  function renderStoreFooterInfo(overrideInfo) {
    var container = ensureFooterStoreInfoElement();
    if (!container) return;
    var info = overrideInfo ? normalizeFooterInfo(overrideInfo) : readLocalFooterInfo();
    var hasAny = Boolean(info.address || info.phone || info.supportEmail || info.gstNumber || info.googleMapsUrl);
    if (!hasAny) {
      container.className = 'hidden';
      container.innerHTML = '';
      return;
    }

    var isInlineSlot = container.getAttribute('data-footer-slot') === 'inline';
    container.className = isInlineSlot
      ? 'w-full min-w-0 max-w-sm md:max-w-md pt-5 md:pt-0 border-t border-white/20 md:border-t-0 md:border-l md:border-white/20 md:pl-8 xl:pl-12 flex flex-col items-center md:items-start gap-2 text-xs text-ivory/90 text-center md:text-left break-words'
      : 'order-3 md:order-none mt-2 pt-3 border-t border-white/20 sm:ml-[68px] md:ml-0 md:mt-0 md:pt-0.5 md:pb-0.5 md:border-t-0 md:border-l md:border-white/25 md:pl-6 lg:pl-8 md:col-start-2 md:row-start-1 md:row-span-2 md:self-stretch flex flex-col items-center sm:items-start gap-2 text-xs text-ivory/90 max-w-sm';

    var htmlParts = [
      '<h3 class="text-[11px] font-semibold uppercase tracking-[0.14em] text-gold-soft mb-0.5">Address Info</h3>',
    ];
    if (info.address) {
      htmlParts.push(
        '<p class="inline-flex items-start justify-center ' +
          (isInlineSlot ? 'md:justify-start' : 'sm:justify-start') +
          ' gap-2 leading-relaxed text-ivory/95">' +
          '<i class="fa-solid fa-location-dot text-gold-soft mt-0.5 shrink-0" aria-hidden="true"></i>' +
          '<span>' + escapeFooterHtml(info.address).replace(/\n/g, '<br />') + '</span>' +
          '</p>'
      );
    }

    if (info.phone) {
      var telHref = info.phone.replace(/[^\d+]/g, '');
      htmlParts.push(
        '<a href="tel:' +
          escapeFooterHtml(telHref || info.phone) +
          '" class="inline-flex items-center gap-2 text-ivory/95 hover:text-gold-soft transition-colors">' +
          '<i class="fa-solid fa-phone text-gold-soft text-[11px] shrink-0" aria-hidden="true"></i>' +
          '<span>' + escapeFooterHtml(info.phone) + '</span>' +
          '</a>'
      );
    }
    if (info.supportEmail) {
      htmlParts.push(
        '<a href="mailto:' +
          escapeFooterHtml(info.supportEmail) +
          '" class="inline-flex items-center gap-2 text-ivory/95 hover:text-gold-soft transition-colors break-all">' +
          '<i class="fa-solid fa-envelope text-gold-soft text-[11px] shrink-0" aria-hidden="true"></i>' +
          '<span>' + escapeFooterHtml(info.supportEmail) + '</span>' +
          '</a>'
      );
    }
    if (info.gstNumber) {
      htmlParts.push(
        '<span class="inline-flex items-center gap-1.5 font-mono text-[11px] text-ivory/95 bg-white/10 border border-white/20 px-2 py-0.5 rounded w-fit">' +
          '<i class="fa-solid fa-file-invoice text-gold-soft text-[10px] shrink-0" aria-hidden="true"></i>' +
          '<span>GSTIN: ' + escapeFooterHtml(info.gstNumber) + '</span>' +
          '</span>'
      );
    }

    if (info.googleMapsUrl) {
      htmlParts.push(
        '<div class="pt-0.5">' +
          '<a href="' +
          escapeFooterHtml(info.googleMapsUrl) +
          '" target="_blank" rel="noopener noreferrer" class="group inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-white/10 hover:bg-gold-soft text-white hover:text-[#2F094B] border border-gold-soft/45 font-semibold text-[11px] transition-colors shadow-sm focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-gold-soft">' +
          '<i class="fa-solid fa-map-location-dot text-gold-soft group-hover:text-[#2F094B] transition-colors" aria-hidden="true"></i>' +
          '<span>View Store on Google Maps</span>' +
          '<i class="fa-solid fa-arrow-up-right-from-square text-[9px] opacity-80" aria-hidden="true"></i>' +
          '</a>' +
          '</div>'
      );
    }

    container.innerHTML = htmlParts.join('');
  }

  function setAndRenderFooterInfo(rawInfo) {
    var normalized = normalizeFooterInfo(rawInfo);
    safeWriteStorage(STORE_FOOTER_INFO_KEY, JSON.stringify(normalized));
    renderStoreFooterInfo(normalized);
    return normalized;
  }

  var footerInfoFetchInFlight = null;
  function refreshFooterInfoFromServer() {
    if (!document.querySelector('footer')) return Promise.resolve();
    if (footerInfoFetchInFlight) return footerInfoFetchInFlight;
    footerInfoFetchInFlight = fetch('/api/store/footer-info', { cache: 'no-cache' })
      .then(function (resp) {
        if (!resp || !resp.ok) return null;
        return resp.json();
      })
      .then(function (data) {
        if (data && data.storeFooterInfo) {
          setAndRenderFooterInfo(data.storeFooterInfo);
        }
      })
      .catch(function () {})
      .finally(function () {
        footerInfoFetchInFlight = null;
      });
    return footerInfoFetchInFlight;
  }

  if (syncBc) {
    syncBc.addEventListener('message', function (ev) {
      if (ev && ev.data && ev.data.type === 'CATALOG_UPDATED') {
        refreshFooterInfoFromServer();
      }
    });
  }
  window.addEventListener('storage', function (ev) {
    if (ev && ev.key === STORE_FOOTER_INFO_KEY) {
      renderStoreFooterInfo();
    }
  });

  window.NeydhalFooterInfo = {
    getInfo: readLocalFooterInfo,
    setInfo: setAndRenderFooterInfo,
    render: renderStoreFooterInfo,
    refresh: refreshFooterInfoFromServer,
  };

  window.NeydhalAccountBag = {
    syncAccountBag: syncAccountBag,
    syncFromStatus: applyAuthenticatedStatusAndSyncBag,
    flushPendingBagSync: flushPendingBagSync,
    clearLocalOnLogout: clearLocalOnLogout,
    openCheckoutSignInModal: openCheckoutSignInModal,
    closeCheckoutSignInModal: closeCheckoutSignInModal,
    launchBagCelebrationConfetti: launchBagCelebrationConfetti,
    isAuthenticated: function () {
      return Boolean(bagAuthState.authenticated);
    },
    isChecked: function () {
      return Boolean(bagAuthState.checked);
    },
    getCustomer: function () {
      return bagAuthState.customer;
    },
    getCustomerCode: function () {
      return bagAuthState.customer
        ? formatCustomerDisplayCode(bagAuthState.customer.whatsappNumber, bagAuthState.customer.customerCode)
        : '';
    },
    getBag: readLocalBag,
  };

  function initFloatingScrollButtons() {
    if (!document.body || document.getElementById('floating-scroll-controls')) return;

    var btnBaseClass =
      'w-9 h-9 rounded-full bg-[#431067]/95 hover:bg-[#2F094B] text-white border border-gold-soft/70 shadow-md flex items-center justify-center transition-all duration-200 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-gold-soft cursor-pointer pointer-events-auto';

    var wrap = document.createElement('div');
    wrap.id = 'floating-scroll-controls';
    wrap.className = 'hidden lg:flex fixed bottom-16 right-3 z-40 flex-col items-center gap-2 pointer-events-none';

    var topBtn = document.getElementById('floating-back-to-top-btn');
    var createdTop = false;
    if (!topBtn) {
      createdTop = true;
      topBtn = document.createElement('button');
      topBtn.id = 'floating-back-to-top-btn';
      topBtn.type = 'button';
      topBtn.setAttribute('aria-label', 'Scroll back to top');
      topBtn.setAttribute('title', 'Back to Top');
      topBtn.innerHTML = '<i class="fa-solid fa-arrow-up text-xs" aria-hidden="true"></i>';
    } else {
      var topIcon = topBtn.querySelector('i');
      if (topIcon) topIcon.className = 'fa-solid fa-arrow-up text-xs';
    }
    topBtn.className = 'back-to-top-btn ' + btnBaseClass + ' hidden opacity-0 translate-y-2';

    if (createdTop) {
      topBtn.addEventListener('click', function () {
        window.scrollTo({ top: 0, behavior: 'smooth' });
      });
    }

    var bottomBtn = document.getElementById('floating-scroll-to-bottom-btn');
    if (!bottomBtn) {
      bottomBtn = document.createElement('button');
      bottomBtn.id = 'floating-scroll-to-bottom-btn';
      bottomBtn.type = 'button';
      bottomBtn.setAttribute('aria-label', 'Scroll to bottom of page');
      bottomBtn.setAttribute('title', 'Scroll to Bottom');
      bottomBtn.innerHTML = '<i class="fa-solid fa-arrow-down text-xs" aria-hidden="true"></i>';
      bottomBtn.addEventListener('click', function () {
        var maxH = Math.max(
          document.documentElement ? document.documentElement.scrollHeight : 0,
          document.body ? document.body.scrollHeight : 0
        );
        window.scrollTo({ top: maxH, behavior: 'smooth' });
      });
    }
    bottomBtn.className = btnBaseClass + ' hidden opacity-0 translate-y-2';

    wrap.appendChild(topBtn);
    wrap.appendChild(bottomBtn);
    document.body.appendChild(wrap);

    var setBtnState = function (btn, visible) {
      if (!btn) return;
      if (visible) {
        btn.classList.remove('hidden', 'opacity-0', 'pointer-events-none', 'translate-y-2');
        btn.classList.add('opacity-100', 'pointer-events-auto', 'translate-y-0');
      } else {
        btn.classList.add('hidden', 'opacity-0', 'pointer-events-none', 'translate-y-2');
        btn.classList.remove('opacity-100', 'pointer-events-auto', 'translate-y-0');
      }
    };

    var updateScrollControls = function () {
      var docHeight = Math.max(
        document.documentElement ? document.documentElement.scrollHeight : 0,
        document.body ? document.body.scrollHeight : 0
      );
      var maxScroll = Math.max(0, docHeight - window.innerHeight);
      var y = window.scrollY || window.pageYOffset || 0;
      var showTop = y > 220;
      var showBottom = maxScroll > 220 && y < maxScroll - 80;
      setBtnState(topBtn, showTop);
      setBtnState(bottomBtn, showBottom);
    };

    window.addEventListener('scroll', updateScrollControls, { passive: true });
    window.addEventListener('resize', updateScrollControls, { passive: true });
    if (typeof ResizeObserver === 'function' && document.body) {
      try {
        var ro = new ResizeObserver(updateScrollControls);
        ro.observe(document.body);
      } catch (_) {}
    }
    updateScrollControls();
    setTimeout(updateScrollControls, 400);
    setTimeout(updateScrollControls, 1200);
  }

  function sanitizeFloatingSocialUrl(raw) {
    var val = String(raw || '').trim();
    if (!val) return '';
    if (/^https?:\/\//i.test(val)) return val;
    if (/^[a-z0-9.-]+\.[a-z]{2,}(\/|$)/i.test(val)) return 'https://' + val;
    return '';
  }

  function readFloatingSocialItems() {
    var social = {};
    var wa = '';
    try {
      var rawSocial = localStorage.getItem('ananta_couture_social_links_v1');
      if (rawSocial) social = JSON.parse(rawSocial) || {};
    } catch (_) {}
    try {
      var rawWa = String(localStorage.getItem('ananta_couture_whatsapp_v1') || social.whatsapp || '').trim();
      if (rawWa) {
        var waCandidate = rawWa;
        var urlPhoneMatch = rawWa.match(/(?:[?&]phone=|wa\.me\/)([\d+\-\s]+)/i);
        if (urlPhoneMatch && urlPhoneMatch[1]) waCandidate = urlPhoneMatch[1];
        wa = waCandidate.replace(/[^\d]/g, '');
        if (wa.indexOf('00') === 0) wa = wa.slice(2);
        if (wa.length === 11 && wa.charAt(0) === '0') wa = wa.slice(1);
        if (wa.length === 10) wa = '91' + wa;
      }
    } catch (_) {}

    var gmail = String(social.gmail || '').trim();
    var hasValidGmail = /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(gmail);

    var items = [
      { label: 'YouTube', icon: 'fa-brands fa-youtube', href: sanitizeFloatingSocialUrl(social.youtube), external: true },
      { label: 'Instagram', icon: 'fa-brands fa-instagram', href: sanitizeFloatingSocialUrl(social.instagram), external: true },
      { label: 'Facebook', icon: 'fa-brands fa-facebook-f', href: sanitizeFloatingSocialUrl(social.facebook), external: true },
      { label: 'Gmail', icon: 'fa-solid fa-envelope', href: hasValidGmail ? 'mailto:' + gmail : '', external: false },
      { label: 'WhatsApp', icon: 'fa-brands fa-whatsapp', href: wa ? 'https://wa.me/' + wa : '', external: true },
    ];

    // Fallback to any live links already rendered inside #footer-social-links
    var footerSocial = document.getElementById('footer-social-links');
    if (footerSocial) {
      items.forEach(function (item) {
        if (!item.href) {
          var anchor = footerSocial.querySelector('a[aria-label="' + item.label + '"]');
          if (anchor && anchor.getAttribute('href')) {
            item.href = anchor.getAttribute('href');
          }
        }
      });
    }
    return items.filter(function (item) {
      return Boolean(item.href);
    });
  }

  function initFloatingSocialButton() {
    if (!document.body || document.getElementById('floating-social-controls')) return;

    var wrap = document.createElement('div');
    wrap.id = 'floating-social-controls';
    wrap.className = 'hidden lg:flex fixed bottom-16 left-3 z-40 flex-col-reverse items-center gap-2 pointer-events-none';

    var toggleBtn = document.createElement('button');
    toggleBtn.id = 'floating-social-toggle-btn';
    toggleBtn.type = 'button';
    toggleBtn.setAttribute('aria-label', 'Open social media handles');
    toggleBtn.setAttribute('aria-expanded', 'false');
    toggleBtn.setAttribute('aria-controls', 'floating-social-menu');
    toggleBtn.setAttribute('title', 'Social Media & Contact');
    toggleBtn.className =
      'w-9 h-9 rounded-full bg-[#431067]/95 hover:bg-[#2F094B] text-white border border-gold-soft/70 shadow-md flex items-center justify-center transition-all duration-200 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-gold-soft cursor-pointer pointer-events-auto';
    toggleBtn.innerHTML = '<i class="fa-solid fa-share-nodes text-xs" aria-hidden="true"></i>';

    var menu = document.createElement('div');
    menu.id = 'floating-social-menu';
    menu.setAttribute('role', 'menu');
    menu.setAttribute('aria-label', 'Social Media Handles');
    menu.className = 'hidden flex flex-col items-center gap-2 pointer-events-auto';

    var populateMenu = function () {
      var items = readFloatingSocialItems();
      menu.innerHTML = '';
      if (items.length === 0) {
        wrap.classList.remove('lg:flex');
        wrap.classList.add('lg:hidden');
        return;
      }
      wrap.classList.remove('lg:hidden');
      wrap.classList.add('lg:flex');
      items.forEach(function (item) {
        var a = document.createElement('a');
        a.href = item.href;
        a.setAttribute('role', 'menuitem');
        a.setAttribute('aria-label', item.label);
        a.setAttribute('title', item.label);
        if (item.external) {
          a.target = '_blank';
          a.rel = 'noopener noreferrer';
        }
        a.className =
          'w-9 h-9 rounded-full bg-white hover:bg-gold-soft text-[#431067] hover:text-[#2F094B] border border-[#431067]/30 shadow-md flex items-center justify-center transition-all duration-150 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-gold-soft';
        var ic = document.createElement('i');
        ic.className = item.icon + ' text-xs';
        ic.setAttribute('aria-hidden', 'true');
        a.appendChild(ic);
        menu.appendChild(a);
      });
    };

    var isOpen = false;
    var setOpen = function (next) {
      isOpen = Boolean(next);
      toggleBtn.setAttribute('aria-expanded', isOpen ? 'true' : 'false');
      toggleBtn.setAttribute('aria-label', isOpen ? 'Close social media handles' : 'Open social media handles');
      toggleBtn.innerHTML = isOpen
        ? '<i class="fa-solid fa-xmark text-xs" aria-hidden="true"></i>'
        : '<i class="fa-solid fa-share-nodes text-xs" aria-hidden="true"></i>';
      if (isOpen) {
        populateMenu();
        menu.classList.remove('hidden');
      } else {
        menu.classList.add('hidden');
      }
    };

    toggleBtn.addEventListener('click', function (e) {
      e.stopPropagation();
      setOpen(!isOpen);
    });

    document.addEventListener('click', function (e) {
      if (isOpen && !wrap.contains(e.target)) {
        setOpen(false);
      }
    });

    document.addEventListener('keydown', function (e) {
      if (isOpen && e.key === 'Escape') {
        setOpen(false);
        toggleBtn.focus();
      }
    });

    window.addEventListener('storage', function (e) {
      if (e.key === 'ananta_couture_social_links_v1' || e.key === 'ananta_couture_whatsapp_v1') {
        populateMenu();
      }
    });
    window.addEventListener('nc:store-event', populateMenu);

    wrap.appendChild(toggleBtn);
    wrap.appendChild(menu);
    document.body.appendChild(wrap);

    populateMenu();
    setTimeout(populateMenu, 600);
    setTimeout(populateMenu, 1800);
  }

  window.ncCardImageUrl = function (rawUrl) {
    var s = String(rawUrl || '').trim();
    if (!s || s.indexOf('--full.') === -1) return s;
    return s.replace(/--full\.[a-z0-9]+(?=$|[?#])/i, '--card.webp');
  };
  window.ncOriginalImageUrl = function (rawUrl) {
    return String(rawUrl || '').trim();
  };

  if (document.readyState === 'loading') {
    document.addEventListener('DOMContentLoaded', function () {
      syncAccountBag();
      initBagOpenCelebrationObserver();
      renderStoreFooterInfo();
      refreshFooterInfoFromServer();
      initFloatingScrollButtons();
      initFloatingSocialButton();
    });
  } else {
    syncAccountBag();
    initBagOpenCelebrationObserver();
    renderStoreFooterInfo();
    refreshFooterInfoFromServer();
    initFloatingScrollButtons();
    initFloatingSocialButton();
  }
})();
