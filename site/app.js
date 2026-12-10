(() => {
  'use strict';

  // Responsive navigation bar
  const header = document.querySelector('.site-header');
  const inner = header?.querySelector('.header-inner');
  const menu = document.getElementById('site-menu');
  const menuButton = header?.querySelector('.menu-button');

  if (header && inner && menu && menuButton) {
    let lastWidth = 0;

    const syncMenuLayout = () => {
      const wasOpen = menu.matches(':popover-open');
      header.classList.add('is-measuring');
      header.classList.add('is-wide');
      const fits = inner.scrollWidth <= inner.clientWidth;
      header.classList.toggle('is-wide', fits);

      if (fits) {
        menu.removeAttribute('popover');
        menuButton.setAttribute('aria-expanded', 'false');
      } else {
        menu.setAttribute('popover', 'auto');
        if (wasOpen && typeof menu.showPopover === 'function') {
          try {
            menu.showPopover();
          } catch {
            // Ignore if popover cannot be reopened during layout change.
          }
        }
      }

      requestAnimationFrame(() => {
        header.classList.remove('is-measuring');
      });
    };

    syncMenuLayout();

    if ('ResizeObserver' in window) {
      const observer = new ResizeObserver((entries) => {
        const currentWidth = entries[0]?.contentRect.width ?? inner.clientWidth;
        if (header.classList.contains('is-wide') || currentWidth > lastWidth) {
          syncMenuLayout();
        }
        lastWidth = currentWidth;
      });
      observer.observe(header);
      observer.observe(menu);
    } else {
      window.addEventListener('resize', syncMenuLayout, { passive: true });
    }

    menu.addEventListener('toggle', (event) => {
      menuButton.setAttribute('aria-expanded', String(event.newState === 'open'));
    });

    menu.addEventListener('click', (event) => {
      if (event.target.closest('a') && !header.classList.contains('is-wide')) {
        if (typeof menu.hidePopover === 'function') {
          try {
            menu.hidePopover();
          } catch {
            // Ignore if already closed.
          }
        }
      }
    });
  }

  // Accessible tabs
  const tablist = document.querySelector('[role="tablist"]');
  if (tablist) {
    const tabs = Array.from(tablist.querySelectorAll('[role="tab"]'));
    const panels = tabs.map((tab) =>
      document.querySelector(`[role="tabpanel"][aria-labelledby="${tab.id}"]`)
    );

    const selectTab = (nextTab, moveFocus = false) => {
      const nextIndex = tabs.indexOf(nextTab);
      if (nextIndex === -1) return;

      tabs.forEach((tab, index) => {
        const selected = index === nextIndex;
        tab.setAttribute('aria-selected', String(selected));
        tab.toggleAttribute('focusgroupstart', selected);
        tab.setAttribute('tabindex', selected ? '0' : '-1');

        const panel = panels[index];
        if (!panel) return;
        if (selected) {
          panel.removeAttribute('hidden');
          panel.setAttribute('tabindex', '0');
        } else {
          panel.setAttribute('hidden', 'until-found');
          panel.removeAttribute('tabindex');
        }
      });

      nextTab.scrollIntoView({ block: 'nearest', inline: 'nearest' });
      if (moveFocus) {
        nextTab.focus();
      }
    };

    tabs.forEach((tab, index) => {
      const isSelected = tab.getAttribute('aria-selected') === 'true';
      tab.setAttribute('tabindex', isSelected ? '0' : '-1');

      tab.addEventListener('click', () => selectTab(tab, false));

      tab.addEventListener('keydown', (event) => {
        let targetIndex = -1;
        if (event.key === 'ArrowRight') {
          targetIndex = (index + 1) % tabs.length;
        } else if (event.key === 'ArrowLeft') {
          targetIndex = (index - 1 + tabs.length) % tabs.length;
        } else if (event.key === 'Home') {
          targetIndex = 0;
        } else if (event.key === 'End') {
          targetIndex = tabs.length - 1;
        }

        if (targetIndex !== -1) {
          event.preventDefault();
          selectTab(tabs[targetIndex], true);
        }
      });

      const panel = panels[index];
      if (panel) {
        panel.addEventListener('beforematch', () => selectTab(tab, false));
      }
    });
  }

  // Copy buttons
  const timers = new WeakMap();
  let lastMessage = '';

  const reportCopy = (button, ok) => {
    const tip = button.nextElementSibling;
    if (!tip) return;

    clearTimeout(timers.get(button));
    button.removeAttribute('data-copied');
    button.removeAttribute('data-failed');

    let message = ok ? 'Copied' : 'Copy failed';
    if (message === lastMessage) {
      message += '\u00A0';
    }
    lastMessage = message;

    tip.textContent = '';
    void button.offsetWidth;
    button.setAttribute(ok ? 'data-copied' : 'data-failed', '');
    requestAnimationFrame(() => {
      tip.textContent = message;
    });

    timers.set(
      button,
      setTimeout(() => {
        button.removeAttribute('data-copied');
        button.removeAttribute('data-failed');
        tip.textContent = '';
      }, 2000)
    );
  };

  const legacyCopy = (text) => {
    const previousFocus = document.activeElement;
    const field = Object.assign(document.createElement('textarea'), { value: text });
    field.setAttribute('readonly', '');
    field.style.cssText = 'position:fixed;inset-block-start:0;opacity:0';
    document.body.append(field);
    field.select();
    try {
      return document.execCommand('copy');
    } finally {
      field.remove();
      previousFocus?.focus({ preventScroll: true });
    }
  };

  const copyFromTarget = async (button, target) => {
    const text = target.matches('input, textarea')
      ? target.value
      : target.innerText.trim();
    if (!text) return;

    try {
      await navigator.clipboard.writeText(text);
      reportCopy(button, true);
    } catch {
      if (legacyCopy(text)) {
        reportCopy(button, true);
      } else {
        reportCopy(button, false);
      }
    }
  };

  document.addEventListener(
    'command',
    (event) => {
      if (event.command === '--copy' && event.source && event.target) {
        copyFromTarget(event.source, event.target);
      }
    },
    true
  );

  if (!('CommandEvent' in window)) {
    document.addEventListener('click', (event) => {
      if (event.defaultPrevented) return;
      const button = event.target.closest('button[command="--copy"]');
      if (!button) return;
      const targetId = button.getAttribute('commandfor');
      const target = targetId ? document.getElementById(targetId) : null;
      if (target) {
        copyFromTarget(button, target);
      }
    });
  }
})();
