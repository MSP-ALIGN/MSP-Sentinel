/*
 * MSP Sentinel front-end helpers. Loaded as a file (no inline scripts, strict CSP).
 *
 * - Renders the TOTP enrolment QR code locally from a data attribute, so the
 *   secret never leaves the browser for a third-party QR service.
 * - Asks for confirmation before submitting forms marked with data-confirm (an in-page dialog, see askConfirm).
 * - Copy buttons (data-copy="element id"): copy that element's text (install commands, enrolment codes).
 * - Refreshes dashboard panels (elements with data-refresh-url) every 60 seconds
 *   while the tab is visible. Only same-origin fragments marked with the
 *   X-Sentinel-Fragment header are used (server-rendered, already escaped);
 *   anything else (an expired session's sign-in page, an error) stops the refresh.
 * - Opens findings in a side panel (links with data-peek="ID", 1.86), with Previous/Next; see "Finding side panel".
 */
(function () {
    'use strict';
    document.documentElement.classList.add('js');

    var qr = document.getElementById('totp-qr');
    if (qr && typeof window.qrcode === 'function') {
        var code = window.qrcode(0, 'M');
        code.addData(qr.getAttribute('data-otpauth') || '');
        code.make();
        var img = document.createElement('img');
        img.src = code.createDataURL(5, 2);
        img.alt = '';
        qr.appendChild(img);
    }

    // Auto-refresh. Skips while the user is working inside a panel (focus or text selection),
    // can be paused with the "Pause live refresh" button, never overlaps requests, retries on network
    // or server errors with a growing gap, and stops after 30 minutes without input (so an
    // unattended screen is not kept looking alive; the server also ignores these requests
    // for the idle sign-out).
    var boxes = Array.prototype.slice.call(document.querySelectorAll('[data-refresh-url]'));
    var paused = false;
    var lastInput = Date.now();
    ['keydown', 'pointerdown', 'wheel', 'touchstart'].forEach(function (type) {
        document.addEventListener(type, function () { lastInput = Date.now(); }, { passive: true, capture: true });
    });
    document.querySelectorAll('[data-refresh-toggle]').forEach(function (btn) {
        btn.addEventListener('click', function () {
            paused = !paused;
            document.querySelectorAll('[data-refresh-toggle]').forEach(function (b) {
                b.setAttribute('aria-pressed', paused ? 'true' : 'false');
                b.textContent = paused ? (b.getAttribute('data-label-resume') || 'Resume live refresh') : (b.getAttribute('data-label-pause') || 'Pause live refresh');
            });
        });
    });
    boxes.forEach(function (box) {
        var url = box.getAttribute('data-refresh-url') || '';
        var target;
        try { target = new URL(url, window.location.href); } catch (e) { return; }
        if (target.origin !== window.location.origin) {
            return; // same-origin only
        }
        var inFlight = false;
        var stopped = false;
        var failures = 0;
        var nextAt = 0;
        var busy = function () {
            var active = document.activeElement;
            var sel = window.getSelection ? window.getSelection() : null;
            // A finding's link has the focus after its panel closes: that isn't work in progress (it is focused again below).
            return (active && active !== document.body && box.contains(active) && !active.hasAttribute('data-peek')) || (sel && !sel.isCollapsed && box.contains(sel.anchorNode));
        };
        var refresh = function (force) {
            if (stopped || inFlight || paused || document.visibilityState !== 'visible' || busy()) {
                return;
            }
            if (Date.now() - lastInput > 30 * 60 * 1000) {
                stopped = true; // idle: stop until the page is used and reloaded
                return;
            }
            if (!force && Date.now() < nextAt) {
                return;
            }
            inFlight = true;
            window.fetch(target.href, { credentials: 'same-origin', redirect: 'error', headers: { 'Accept': 'text/html' } })
                .then(function (res) {
                    if (res.status >= 500) {
                        throw new Error('retry');
                    }
                    if (!res.ok || res.headers.get('X-Sentinel-Fragment') !== '1') {
                        stopped = true; // signed out or not allowed: never insert anything else
                        throw new Error('stop');
                    }
                    return res.text();
                })
                .then(function (html) {
                    if (!busy() && !paused) {
                        var held = document.activeElement && box.contains(document.activeElement) ? document.activeElement.getAttribute('data-peek') : null;
                        box.innerHTML = html;
                        var again = held && /^[0-9]+$/.test(held) ? box.querySelector('a[data-peek="' + held + '"]') : null;
                        if (again) { again.focus({ preventScroll: true }); }
                        box.setAttribute('data-refreshed', '1');
                        document.dispatchEvent(new CustomEvent('sn:refreshed'));
                        // 1.57.1: new panels restart their CSS animations (the dashboard sonar's sweep would jump back
                        // to the top every minute): put them back in step with the page's own clock.
                        if (typeof box.getAnimations === 'function') {
                            box.getAnimations({ subtree: true }).forEach(function (a) { a.startTime = 0; });
                        }
                    }
                    failures = 0;
                    nextAt = Date.now() + 55000;
                })
                .catch(function (err) {
                    if (stopped || err.message === 'stop') {
                        stopped = true;
                        return;
                    }
                    failures++;
                    nextAt = Date.now() + Math.min(15 * 60 * 1000, 60000 * Math.pow(2, failures)); // network or server trouble: back off
                })
                .then(function () { inFlight = false; });
        };
        window.setInterval(function () { refresh(false); }, 60000);
        document.addEventListener('visibilitychange', function () {
            if (document.visibilityState === 'visible') { refresh(false); }
        });
    });

    // Connect to Microsoft 365 (1.63): while the admin signs in at Microsoft, ask Sentinel every 5 seconds whether it is
    // done. Uses the "Check now" form (same origin, its CSRF field); the answer is JSON {status, message} and only its
    // text is shown (textContent, never HTML). Done or failed: reload, so the page shows the saved state.
    document.querySelectorAll('form[data-sso-poll]').forEach(function (form) {
        var status = document.getElementById(form.getAttribute('data-status') || '');
        var target;
        try { target = new URL(form.getAttribute('action') || '', window.location.href); } catch (e) { return; }
        if (target.origin !== window.location.origin) {
            return;
        }
        var busy = false;
        var tries = 0;
        var timer = window.setInterval(function () {
            if (busy || document.visibilityState !== 'visible') {
                return;
            }
            if (++tries > 200) { // about 17 minutes: the code has expired by then
                window.clearInterval(timer);
                return;
            }
            busy = true;
            window.fetch(target.href, { method: 'POST', body: new FormData(form), credentials: 'same-origin', redirect: 'error', headers: { 'Accept': 'application/json' } })
                .then(function (res) { return res.ok ? res.json() : Promise.reject(new Error('http')); })
                .then(function (r) {
                    if (r && typeof r.message === 'string' && status) {
                        status.textContent = r.message;
                    }
                    if (r && (r.status === 'done' || r.status === 'failed')) {
                        window.clearInterval(timer);
                        window.setTimeout(function () { window.location.reload(); }, r.status === 'done' ? 600 : 2500);
                    }
                })
                .catch(function () { /* network trouble or signed out: the next tick tries again; "Check now" still works */ })
                .then(function () { busy = false; });
        }, 5000);
    });

    // Tabs whose panes are addressed by the page's #hash (Settings): open the tab named in the address, and keep the
    // address in step when another tab is chosen, so a redirect after saving ("#alerts") lands on the right tab.
    document.querySelectorAll('[data-hash-tabs]').forEach(function (list) {
        var show = function (hash) {
            var button = hash && /^#[a-z0-9-]+$/.test(hash) ? list.querySelector('[data-bs-target="' + hash + '"]') : null;
            // 1.86: the address may also name something inside a pane (System's #demo).
            var inside = !button && hash && /^#[a-z0-9-]+$/.test(hash) ? document.querySelector('.tab-pane ' + hash) : null;
            if (inside) { button = list.querySelector('[data-bs-target="#' + inside.closest('.tab-pane').id + '"]'); }
            if (button && window.bootstrap) {
                window.bootstrap.Tab.getOrCreateInstance(button).show();
                // The browser jumps to the element named in the address; keep the tabs and the title in view instead.
                window.requestAnimationFrame(function () { window.scrollTo(0, 0); });
            }
        };
        show(window.location.hash);
        list.addEventListener('shown.bs.tab', function (event) {
            var target = event.target.getAttribute('data-bs-target');
            if (target && window.history && window.history.replaceState) {
                window.history.replaceState(null, '', target);
            }
        });
        window.addEventListener('hashchange', function () { show(window.location.hash); });
    });

    document.addEventListener('click', function (event) {
        var button = event.target && event.target.closest ? event.target.closest('[data-copy]') : null;
        var source = button ? document.getElementById(button.getAttribute('data-copy')) : null;
        if (!source || !navigator.clipboard) {
            return; // no clipboard (plain HTTP): the text can still be selected by hand
        }
        navigator.clipboard.writeText(source.textContent.trim()).then(function () {
            var label = button.getAttribute('data-copied');
            if (label) {
                button.setAttribute('title', label);
                button.classList.add('btn-success');
                setTimeout(function () { button.classList.remove('btn-success'); }, 1500);
            }
        });
    });

    // Select all (1.37): <input type="checkbox" data-select-all="FORMID"> ticks every checkbox that belongs to that form
    // (form="FORMID"); <span data-select-count="FORMID"> shows how many are ticked.
    document.querySelectorAll('input[data-select-all]').forEach(function (all) {
        var formId = all.getAttribute('data-select-all');
        var boxes = function () { return document.querySelectorAll('input[type=checkbox][form="' + formId + '"]'); };
        var count = document.querySelector('[data-select-count="' + formId + '"]');
        var update = function () {
            var list = boxes();
            var n = Array.prototype.filter.call(list, function (b) { return b.checked; }).length;
            if (count) { count.textContent = n > 0 ? '(' + (count.getAttribute('data-select-count-label') || '{n} selected').replace('{n}', String(n)) + ')' : ''; }
            all.checked = n > 0 && n === list.length;
            all.indeterminate = n > 0 && n < list.length;
        };
        all.addEventListener('change', function () {
            boxes().forEach(function (b) { b.checked = all.checked; });
            update();
        });
        boxes().forEach(function (b) { b.addEventListener('change', update); });
        update(); // boxes the browser kept ticked after going back
    });

    // 1.86: folded parts (<details>) named in the address, or holding what it names, open when the page is opened there.
    var unfold = function () {
        var el = /^#[a-z0-9-]+$/.test(window.location.hash) ? document.getElementById(window.location.hash.slice(1)) : null;
        if (!el) { return; }
        for (var d = el.closest('details'); d; d = d.parentElement ? d.parentElement.closest('details') : null) { d.open = true; }
        if (el.closest('details')) { el.scrollIntoView(); }
    };
    unfold();
    window.addEventListener('hashchange', unfold);

    // Instant list filters (1.34): <input data-filter-list="#container" [data-filter-count="#el"]> hides the
    // container's items (elements with data-filter-item, else its table body rows) whose text doesn't contain what was
    // typed. Text comparison only; nothing is sent anywhere. A ?q= in the address pre-fills it (search results link here).
    // Optional: elements inside the container marked data-filter-group (e.g. a section with its heading) are hidden
    // while filtering when none of their own data-filter-item elements match (the help page's sections).
    document.querySelectorAll('input[data-filter-list]').forEach(function (input) {
        var container = document.querySelector(input.getAttribute('data-filter-list'));
        if (!container) { return; }
        var countEl = input.getAttribute('data-filter-count') ? document.querySelector(input.getAttribute('data-filter-count')) : null;
        var items = container.querySelectorAll('[data-filter-item]');
        if (items.length === 0) { items = container.querySelectorAll('tbody > tr'); }
        var fromUrl = new URLSearchParams(window.location.search).get('q');
        if (fromUrl && input.value === '' && input.hasAttribute('data-filter-from-url')) { input.value = fromUrl.slice(0, 100); }
        function apply() {
            var q = input.value.trim().toLowerCase();
            var shown = 0;
            items.forEach(function (it) {
                var match = q === '' || it.textContent.toLowerCase().indexOf(q) !== -1;
                it.hidden = !match;
                // Folded topics (help, 1.86) open while few enough match to read, and fold again when the search is cleared.
                if (it.tagName === 'DETAILS') { it.classList.toggle('is-match', q !== '' && match); }
                if (match) { shown++; }
            });
            container.querySelectorAll('[data-filter-group]').forEach(function (group) {
                group.hidden = q !== '' && group.querySelector('[data-filter-item]:not([hidden])') === null;
            });
            items.forEach(function (it) {
                if (it.tagName === 'DETAILS') { it.open = it.classList.contains('is-match') && shown <= 5; }
            });
            if (countEl) { countEl.textContent = q === '' ? '' : shown + ' / ' + items.length; }
        }
        input.addEventListener('input', apply);
        if (input.value !== '') { apply(); }
    });

    // "Are you sure?" for forms marked data-confirm: an in-page dialog (Bootstrap modal) saying exactly what will
    // happen, with Cancel focused first; the browser's own confirm() where Bootstrap isn't loaded. The message is
    // set as text (never HTML). Runs in the capture phase and stops the event until confirmed, so a form's own submit
    // handler (release key, sealed passwords) only runs after "Yes".
    // 1.80: the "Yes" button takes the color and wording of the button that was pressed: a red "Revoke" asks with a
    // red "Revoke", not a neutral "Yes, continue". The label is read as text (textContent) and set as text, never HTML;
    // long or empty labels fall back to the page's "Yes, continue".
    var confirmModal = null;
    function askConfirm(message, onYes, opts) {
        opts = opts || {};
        if (!window.bootstrap || !window.bootstrap.Modal) {
            if (window.confirm(message)) { onYes(); }
            return;
        }
        if (confirmModal === null) {
            var el = document.createElement('div');
            el.className = 'modal fade';
            el.id = 'sn-confirm';
            el.tabIndex = -1;
            el.setAttribute('aria-labelledby', 'sn-confirm-title');
            el.setAttribute('aria-hidden', 'true');
            el.innerHTML = '<div class="modal-dialog modal-dialog-centered"><div class="modal-content">'
                + '<div class="modal-header"><h2 class="modal-title h5" id="sn-confirm-title"></h2>'
                + '<button type="button" class="btn-close" data-bs-dismiss="modal"></button></div>'
                + '<div class="modal-body"><p class="mb-0 sn-confirm-message" id="sn-confirm-text"></p></div>'
                + '<div class="modal-footer"><button type="button" class="btn btn-outline-secondary" data-bs-dismiss="modal" id="sn-confirm-no"></button>'
                + '<button type="button" class="btn btn-primary" id="sn-confirm-yes"></button></div></div></div>';
            document.body.appendChild(el);
            var lang = document.documentElement;
            el.querySelector('#sn-confirm-title').textContent = lang.getAttribute('data-confirm-title') || 'Are you sure?';
            el.querySelector('#sn-confirm-no').textContent = lang.getAttribute('data-confirm-no') || 'Cancel';
            el.querySelector('#sn-confirm-yes').textContent = lang.getAttribute('data-confirm-yes') || 'Yes, continue';
            el.querySelector('.btn-close').setAttribute('aria-label', lang.getAttribute('data-confirm-no') || 'Cancel');
            el.addEventListener('shown.bs.modal', function () { el.querySelector('#sn-confirm-no').focus(); });
            confirmModal = { el: el, modal: new window.bootstrap.Modal(el), onYes: null };
            el.querySelector('#sn-confirm-yes').addEventListener('click', function () {
                var go = confirmModal.onYes;
                confirmModal.onYes = null;
                confirmModal.modal.hide();
                if (go) { go(); }
            });
        }
        confirmModal.el.querySelector('#sn-confirm-text').textContent = message;
        var yes = confirmModal.el.querySelector('#sn-confirm-yes');
        yes.className = 'btn ' + (opts.danger ? 'btn-danger' : 'btn-primary');
        yes.textContent = opts.label || document.documentElement.getAttribute('data-confirm-yes') || 'Yes, continue';
        confirmModal.onYes = onYes;
        confirmModal.modal.show();
    }

    document.addEventListener('submit', function (event) {
        var form = event.target;
        var message = form && form.getAttribute ? form.getAttribute('data-confirm') : null;
        if (!message) {
            return;
        }
        if (form.getAttribute('data-confirmed') === '1') {
            form.removeAttribute('data-confirmed'); // asked once per submit
            return;
        }
        event.preventDefault();
        event.stopImmediatePropagation();
        var submitter = event.submitter || null;
        // Which button the wording comes from: the one pressed, else (Enter in a field) the form's first submit button.
        var shown = submitter && submitter.form === form ? submitter : form.querySelector('button[type=submit], button:not([type]), input[type=submit]');
        var label = shown ? (shown.textContent || shown.value || '').replace(/\s+/g, ' ').trim() : '';
        var danger = !!(shown && /(^|\s)btn-(outline-)?danger(\s|$)/.test(shown.className));
        askConfirm(message, function () {
            form.setAttribute('data-confirmed', '1');
            if (typeof form.requestSubmit === 'function') {
                form.requestSubmit(submitter && submitter.form === form ? submitter : undefined);
            } else {
                form.submit();
            }
        }, { danger: danger, label: label !== '' && label.length <= 40 ? label : '' });
    }, true);

    // 1.80: [data-show-when="<checkbox id>"] is shown only while that checkbox is ticked, so options that only matter
    // when a feature is on stay out of the way. Hidden fields are still submitted (the server keeps their values),
    // and without JavaScript everything is simply shown.
    document.querySelectorAll('[data-show-when]').forEach(function (el) {
        var box = document.getElementById(el.getAttribute('data-show-when'));
        if (!box || box.type !== 'checkbox') { return; }
        var sync = function () { el.classList.toggle('d-none', !box.checked); };
        box.addEventListener('change', sync);
        sync();
    });

    // 1.86: on a phone, tab rows scroll sideways: start with the current tab in view.
    document.querySelectorAll('.client-tabs, .client-subtabs, .view-tabs').forEach(function (row) {
        var here = row.querySelector('.active');
        if (here && row.scrollWidth > row.clientWidth) { row.scrollLeft = here.offsetLeft - row.offsetLeft - (row.clientWidth - here.offsetWidth) / 2; }
    });

    // 1.86: filter forms marked data-autosubmit apply as soon as a choice is made (text on Enter, as always).
    document.querySelectorAll('form[data-autosubmit]').forEach(function (form) {
        // By keyboard each arrow key is a change: wait for Enter or the Filter button, so every choice can be reached.
        var keys = false;
        var waiting = false;
        var send = function () { form.requestSubmit ? form.requestSubmit() : form.submit(); };
        form.addEventListener('pointerdown', function () { keys = false; });
        form.addEventListener('keydown', function (event) {
            keys = true;
            if (event.key === 'Enter' && waiting && event.target.tagName === 'SELECT') { event.preventDefault(); send(); }
        });
        form.addEventListener('change', function (event) {
            if (event.target.tagName !== 'SELECT') { return; }
            if (!keys) { send(); return; }
            waiting = true;
            form.querySelectorAll('.js-hide').forEach(function (b) { b.classList.remove('js-hide'); });
        });
        // Empty fields stay out of the address, so it is short enough to share.
        form.addEventListener('submit', function () {
            form.querySelectorAll('input[name], select[name]').forEach(function (el) { if (el.value === '') { el.disabled = true; } });
        });
    });
    window.addEventListener('pageshow', function (event) {
        if (event.persisted) { document.querySelectorAll('form[data-autosubmit] :disabled').forEach(function (el) { el.disabled = false; }); }
    });

    // 1.86: "/" goes to the search box, unless something is being typed.
    var typing = function (el) { return !!(el && (/^(INPUT|TEXTAREA|SELECT)$/.test(el.tagName) || el.isContentEditable)); };
    document.addEventListener('keydown', function (event) {
        var box = document.querySelector('[data-search-key]');
        if (event.key === '/' && !event.ctrlKey && !event.metaKey && !event.altKey && box && box.offsetParent !== null && !typing(event.target)) {
            event.preventDefault();
            box.focus();
        }
    });

    // Finding side panel (1.86). A plain click on a link marked data-peek="ID" opens that finding beside the list instead of
    // leaving the page; a click with Ctrl/Cmd/Shift or the middle button, or no Bootstrap, opens its full page as before.
    // The content is a same-origin fragment (X-Sentinel-Fragment, server-rendered and escaped), like the live panels.
    // Its forms post normally and come back to this address with "#finding-ID", which opens the panel again, so the next
    // finding is one click away: the row's place in the list is remembered in case the decision took it off the list.
    (function () {
        var root = document.documentElement;
        var links = function () { return Array.prototype.slice.call(document.querySelectorAll('a[data-peek]')).filter(function (a) { return /^[0-9]+$/.test(a.getAttribute('data-peek')); }); };
        if (!window.bootstrap || !window.bootstrap.Offcanvas || !window.fetch) { return; }
        var label = function (name, fallback) { return root.getAttribute('data-panel-' + name) || fallback; };
        var ui = null;
        var current = null; // the open finding's ID
        var place = 0;      // its place in the list
        var ticket = 0;     // the newest request, so a slow earlier answer never replaces it
        var store = function (key, value) { try { value === null ? sessionStorage.removeItem(key) : sessionStorage.setItem(key, value); } catch (e) { /* private window */ } };
        var recall = function (key) { try { return sessionStorage.getItem(key); } catch (e) { return null; } };

        function build() {
            var modal = window.innerWidth < 1200; // no room beside the list: cover it
            var el = document.createElement('div');
            el.className = 'offcanvas offcanvas-end sn-panel';
            el.tabIndex = -1;
            el.id = 'sn-panel';
            el.setAttribute('aria-label', label('title', 'Finding'));
            el.innerHTML = '<div class="offcanvas-header"><button type="button" class="btn btn-sm btn-outline-secondary" data-go="-1"><i class="bi bi-chevron-up" aria-hidden="true"></i></button>'
                + '<button type="button" class="btn btn-sm btn-outline-secondary" data-go="1"><i class="bi bi-chevron-down" aria-hidden="true"></i></button>'
                + '<span class="small text-body-secondary" data-pos></span><a class="small ms-auto me-2" data-full></a><button type="button" class="btn-close m-0" data-bs-dismiss="offcanvas"></button></div>'
                + '<div class="offcanvas-body" aria-live="polite"></div>';
            document.body.appendChild(el);
            el.querySelector('[data-full]').textContent = label('full', 'Open full page');
            el.querySelector('.btn-close').setAttribute('aria-label', label('close', 'Close'));
            el.querySelector('[data-full]').addEventListener('click', function (event) {
                if (!dirty() || event.ctrlKey || event.metaKey || event.shiftKey) { return; } // a new tab leaves the panel as it is
                event.preventDefault();
                var to = event.currentTarget.href;
                discard(function () { window.location.href = to; });
            });
            [['-1', 'prev', 'K'], ['1', 'next', 'J']].forEach(function (b) {
                var button = el.querySelector('[data-go="' + b[0] + '"]');
                button.setAttribute('aria-label', label(b[1], b[1]));
                button.title = label(b[1], b[1]) + ' (' + b[2] + ')';
                button.addEventListener('click', function () { go(Number(b[0])); });
            });
            el.addEventListener('shown.bs.offcanvas', function () {
                if (!modal) { el.removeAttribute('aria-modal'); } // the list beside it stays usable
                el.focus(); // Bootstrap only does this with a backdrop; keyboard users continue in the panel
            });
            // Something typed and not saved: ask before it is thrown away.
            el.addEventListener('hide.bs.offcanvas', function (event) {
                if (!dirty()) { return; }
                event.preventDefault();
                discard(function () { ui.canvas.hide(); });
            });
            el.addEventListener('hidden.bs.offcanvas', function () {
                var link = links().find(function (a) { return a.getAttribute('data-peek') === current; });
                if (link) { link.focus({ preventScroll: true }); }
                mark(null);
                current = null;
                if (/^#finding-/.test(window.location.hash)) { window.history.replaceState(null, '', window.location.pathname + window.location.search); }
            });
            ui = { el: el, body: el.querySelector('.offcanvas-body'), canvas: new window.bootstrap.Offcanvas(el, { backdrop: modal, scroll: true }) };
        }
        /** Whether a field in the panel was changed and not saved; fields of the form `except` (being sent) don't count. */
        function dirty(except) {
            return ui !== null && Array.prototype.some.call(ui.body.querySelectorAll('textarea, select, input:not([type=hidden])'), function (f) {
                if (except && f.form === except) { return false; }
                if (f.tagName === 'SELECT') {
                    // Changed when the choice isn't the one the page came with (the first option when none was marked).
                    var from = Array.prototype.findIndex.call(f.options, function (o) { return o.defaultSelected; });
                    return f.selectedIndex !== Math.max(0, from);
                }
                return f.type === 'checkbox' || f.type === 'radio' ? f.checked !== f.defaultChecked : f.value !== f.defaultValue;
            });
        }
        function discard(then) {
            askConfirm(label('discard', 'Discard what you entered for this finding?'), function () { ui.body.textContent = ''; then(); }, { danger: true, label: label('discard-yes', 'Discard') });
        }
        function mark(link, quiet) {
            document.querySelectorAll('.is-peek').forEach(function (r) { r.classList.remove('is-peek'); });
            var row = link ? link.closest('tr, li') : null;
            // A target of a grouped row sits in a folded part: unfold it, so the highlighted row can be seen.
            if (link && link.closest('details')) { link.closest('details').open = true; }
            if (row) { row.classList.add('is-peek'); if (!quiet) { row.scrollIntoView({ block: 'nearest' }); } }
        }
        function open(id) {
            if (!ui) { build(); }
            if (dirty()) { discard(function () { open(id); }); return; }
            var list = links();
            var at = list.findIndex(function (a) { return a.getAttribute('data-peek') === id; });
            current = id;
            if (at >= 0) { place = at; }
            mark(at >= 0 ? list[at] : null);
            ui.el.querySelector('[data-pos]').textContent = at >= 0 ? (at + 1) + ' / ' + list.length : '';
            ui.el.querySelector('[data-go="-1"]').disabled = place <= 0;
            // Off the list (just decided): "next" is whatever took its place.
            ui.el.querySelector('[data-go="1"]').disabled = at >= 0 ? at >= list.length - 1 : place >= list.length;
            var base = root.getAttribute('data-base') || '';
            ui.el.querySelector('[data-full]').href = base + '/findings/' + id;
            ui.body.textContent = label('loading', 'Loading…');
            if (document.activeElement === document.body) { ui.el.focus(); } // what had the focus was just replaced
            ui.body.scrollTop = 0;
            ui.canvas.show();
            window.history.replaceState(null, '', window.location.pathname + window.location.search + '#finding-' + id);
            var mine = ++ticket;
            window.fetch(base + '/findings/' + id + '/panel', { credentials: 'same-origin', redirect: 'error', headers: { 'Accept': 'text/html' } })
                .then(function (res) {
                    if (!res.ok || res.headers.get('X-Sentinel-Fragment') !== '1') { throw new Error('page'); }
                    return res.text();
                })
                .then(function (html) {
                    if (mine !== ticket) { return; }
                    ui.body.innerHTML = html;
                    var here = window.location.pathname;
                    if (base !== '' && here.indexOf(base) === 0) { here = here.slice(base.length) || '/'; }
                    ui.body.querySelectorAll('[data-panel-return]').forEach(function (f) { f.value = here + window.location.search; });
                })
                .catch(function () {
                    if (mine === ticket) { window.location.href = base + '/findings/' + id; } // signed out or an error: the page says so
                });
        }
        function go(step) {
            var list = links();
            var at = list.findIndex(function (a) { return a.getAttribute('data-peek') === current; });
            var to = at >= 0 ? at + step : (step > 0 ? place : place - 1);
            if (to >= 0 && to < list.length) { open(list[to].getAttribute('data-peek')); }
        }
        document.addEventListener('click', function (event) {
            if (event.defaultPrevented || event.button !== 0 || event.ctrlKey || event.metaKey || event.shiftKey || event.altKey || !event.target.closest) { return; }
            var link = event.target.closest('a[data-peek]');
            if (!link) {
                // Anywhere else on a finding's row, except on something that does its own thing.
                var row = event.target.closest('.findings-table > tbody > tr');
                if (!row || event.target.closest('a, button, input, select, textarea, label, summary, details') || String(window.getSelection())) { return; }
                link = row.querySelector(':scope > td > a[data-peek]');
            }
            if (!link || !/^[0-9]+$/.test(link.getAttribute('data-peek'))) { return; }
            event.preventDefault();
            open(link.getAttribute('data-peek'));
        });
        document.addEventListener('keydown', function (event) {
            // Escape closes it from the list too (inside the panel Bootstrap does), unless a dialog or a field has it.
            if (event.key === 'Escape' && current !== null && !ui.el.contains(event.target) && !typing(event.target) && !event.target.closest('.modal, .dropdown')) { ui.canvas.hide(); return; }
            if (current === null || typing(event.target) || event.ctrlKey || event.metaKey || event.altKey || document.querySelector('.modal.show')) { return; }
            if (event.key === 'j' || event.key === 'J') { go(1); } else if (event.key === 'k' || event.key === 'K') { go(-1); }
        });
        document.addEventListener('submit', function (event) {
            if (ui && ui.el.contains(event.target)) {
                var form = event.target;
                var button = event.submitter || undefined;
                if (dirty(form)) { // sending one form would lose what was typed in another
                    event.preventDefault();
                    askConfirm(label('discard', 'Discard what you entered for this finding?'), function () {
                        ui.body.querySelectorAll('form').forEach(function (f) { if (f !== form) { f.reset(); } });
                        if (form.hasAttribute('data-confirm')) { form.setAttribute('data-confirmed', '1'); } // already answered
                        form.requestSubmit(button);
                    }, { danger: true, label: label('discard-yes', 'Discard') });
                    return;
                }
                store('sn-panel-place', String(place));
                store('sn-panel-scroll', String(window.scrollY));
            }
        });
        // The live panels were replaced (every minute): highlight the open finding's row again.
        document.addEventListener('sn:refreshed', function () {
            if (current !== null) { mark(links().find(function (a) { return a.getAttribute('data-peek') === current; }) || null, true); }
        });
        var wanted = /^#finding-([0-9]{1,18})$/.exec(window.location.hash);
        if (wanted) {
            place = Number(recall('sn-panel-place') || 0);
            if (recall('sn-panel-scroll') !== null) { window.scrollTo(0, Number(recall('sn-panel-scroll')) || 0); }
            store('sn-panel-place', null);
            store('sn-panel-scroll', null);
            open(wanted[1]);
        }
    })();

    // 1.86: the bar for picked rows ([data-show-selected="FORMID"]) shows only while something is ticked.
    document.querySelectorAll('[data-show-selected]').forEach(function (bar) {
        var form = bar.getAttribute('data-show-selected');
        var sync = function () { bar.hidden = document.querySelector('input[type=checkbox][form="' + form + '"]:checked') === null; };
        document.addEventListener('change', function (event) { if (event.target.type === 'checkbox') { sync(); } });
        sync();
    });
})();
