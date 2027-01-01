/**
 * VigilSite Shared Mobile Navigation Drawer Controller.
 *
 * Security invariants:
 * - Zero unsafe DOM sinks (attribute and hidden-property mutations only).
 * - Zero inline CSS mutations (uses semantic CSS classes and hidden attribute).
 * - Zero persistent browser storage or cookies.
 */
(function () {
  "use strict";

  function initMobileDrawer() {
    var openBtn = document.getElementById("mobile-menu-open");
    var closeBtn = document.getElementById("mobile-menu-close");
    var drawer = document.getElementById("mobile-nav-drawer");
    var backdrop = document.getElementById("mobile-drawer-backdrop");
    if (!openBtn || !drawer || !backdrop) {
      return;
    }
    if (drawer.getAttribute("data-vs-nav-bound") === "1") {
      return;
    }
    drawer.setAttribute("data-vs-nav-bound", "1");

    var isOpen = false;
    var opener = null;

    function closeDrawer(restoreFocus) {
      if (!isOpen) {
        return;
      }
      isOpen = false;
      drawer.hidden = true;
      backdrop.hidden = true;
      openBtn.setAttribute("aria-expanded", "false");
      if (restoreFocus && opener && opener.isConnected) {
        opener.focus();
      }
      opener = null;
    }

    function openDrawer() {
      isOpen = true;
      opener = openBtn;
      drawer.hidden = false;
      backdrop.hidden = false;
      openBtn.setAttribute("aria-expanded", "true");
      if (closeBtn) {
        closeBtn.focus();
      }
    }

    openBtn.addEventListener("click", openDrawer);
    if (closeBtn) {
      closeBtn.addEventListener("click", function () {
        closeDrawer(true);
      });
    }
    backdrop.addEventListener("click", function () {
      closeDrawer(true);
    });
    var links = drawer.querySelectorAll("a");
    for (var i = 0; i < links.length; i += 1) {
      links[i].addEventListener("click", function () {
        closeDrawer(false);
      });
    }
    document.addEventListener("keydown", function (event) {
      if (event.key === "Escape" && isOpen) {
        event.preventDefault();
        closeDrawer(true);
      }
    });
  }

  if (document.readyState === "loading") {
    document.addEventListener("DOMContentLoaded", initMobileDrawer);
  } else {
    initMobileDrawer();
  }
})();
