/* Neydhal Clothing Customer Wishlist Store & Card Sync */
(function () {
  'use strict';
  if (typeof window === 'undefined' || window.location.pathname.startsWith('/admin')) {
    return;
  }

  var WISHLIST_KEY = 'ananta_couture_wishlist_v1';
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
    safeWriteStorage(WISHLIST_KEY, JSON.stringify(entries));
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

  function add(productOrId, preferredSize) {
    var prodObj = typeof productOrId === 'object' && productOrId ? productOrId : null;
    var id = prodObj ? String(prodObj.id || '').trim() : String(productOrId || '').trim();
    if (!id) return false;
    if (prodObj) registerProduct(prodObj);
    var resolved = prodObj || findProductById(id) || { id: id };
    var entries = loadEntries().filter(function (it) {
      return it.id !== id;
    });
    var snap = sanitizeSnapshot(resolved, preferredSize) || { id: id, preferredSize: preferredSize || '', addedAt: new Date().toISOString() };
    snap.addedAt = new Date().toISOString();
    entries.unshift(snap);
    saveEntries(entries.slice(0, 120), true);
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
        'fixed bottom-24 lg:bottom-6 right-4 z-50 bg-[#2F094B] text-white text-xs sm:text-sm font-medium px-4 py-2.5 rounded-lg shadow-lg border border-[#E3C17D]/50 transition-all duration-200 pointer-events-none opacity-0 translate-y-4';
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
    return btn;
  }

  document.addEventListener(
    'click',
    function (e) {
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

  if (syncBc) {
    syncBc.addEventListener('message', function (ev) {
      if (ev && ev.data && ev.data.type === 'WISHLIST_UPDATED') {
        syncAllDomStates();
      }
    });
  }

  window.addEventListener('storage', function (e) {
    if (e && e.key === WISHLIST_KEY) {
      syncAllDomStates();
    }
  });

  if (document.readyState === 'loading') {
    document.addEventListener('DOMContentLoaded', syncAllDomStates);
  } else {
    syncAllDomStates();
  }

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
})();
