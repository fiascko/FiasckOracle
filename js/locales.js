/* Copyright (c) Fiascko. All rights reserved. | Project: FiasckOracle | File: locales.js */

document.addEventListener("DOMContentLoaded", () => {
  const DEFAULT_LOCALE = "en";
  const LOCALE_STORAGE_KEY = "fiasckoracle-locale";
  const COMPACT_WIDTH_TOLERANCE = 1;

  const localeSelect = document.getElementById("locale-select");
  const localeSelectWrapper = localeSelect?.closest(".locale-select-wrapper");
  const navLinks = localeSelect?.closest(".nav-links");

  if (!localeSelect || !localeSelectWrapper || !navLinks) {
    console.error("Locale selector or navigation not found.");
    return;
  }

  let currentLocale = DEFAULT_LOCALE;

  function isSupportedLocale(locale) {
    return Object.prototype.hasOwnProperty.call(window.siteLocales, locale);
  }

  function getBrowserLocale() {
    const browserLocale = navigator.language.toLowerCase().split("-")[0];

    return isSupportedLocale(browserLocale)
      ? browserLocale
      : DEFAULT_LOCALE;
  }

  function getSavedLocale() {
    try {
      const savedLocale = localStorage.getItem(LOCALE_STORAGE_KEY);

      if (savedLocale && isSupportedLocale(savedLocale)) {
        return savedLocale;
      }
    } catch {
      return getBrowserLocale();
    }

    return getBrowserLocale();
  }

  function saveLocale(locale) {
    try {
      localStorage.setItem(LOCALE_STORAGE_KEY, locale);
    } catch {
      console.warn("Locale preference could not be saved.");
    }
  }

  function translate(key) {
    return window.siteLocales[currentLocale]?.[key]
      ?? window.siteLocales[DEFAULT_LOCALE]?.[key]
      ?? key;
  }

  function updateLocaleSelectLabels(locale) {
    localeSelect.querySelectorAll("option").forEach((option) => {
      const label = option.getAttribute(`data-label-${locale}`);

      if (label) {
        option.textContent = label;
      }
    });

    localeSelect.setAttribute("aria-label", translate("nav_language"));
  }

  function updateLocaleSelectDisplay() {
    localeSelectWrapper.classList.remove("is-compact");

    const items = Array.from(navLinks.children);
    const gap = parseFloat(getComputedStyle(navLinks).columnGap) || 0;

    const requiredWidth = items.reduce((width, item) => {
      return width + Math.max(
        item.scrollWidth,
        item.getBoundingClientRect().width
      );
    }, gap * Math.max(0, items.length - 1));

    localeSelectWrapper.classList.toggle(
      "is-compact",
      requiredWidth > navLinks.clientWidth + COMPACT_WIDTH_TOLERANCE
    );
  }

  function updatePageText(locale) {
    document.documentElement.lang = locale;

    document.querySelectorAll("[data-locale]").forEach((element) => {
      element.textContent = translate(element.dataset.locale);
    });
  }

  function setLocale(locale) {
    if (!isSupportedLocale(locale)) {
      console.error(`Locale "${locale}" not found.`);
      return;
    }

    currentLocale = locale;
    localeSelect.value = locale;
    localeSelectWrapper.dataset.shortLabel = locale.toUpperCase();
    document.documentElement.dataset.currentLocale = locale;

    updateLocaleSelectLabels(locale);
    updatePageText(locale);
    updateLocaleSelectDisplay();
    saveLocale(locale);

    document.dispatchEvent(new CustomEvent("localechange", {
      detail: { locale }
    }));
  }

  window.translate = translate;

  localeSelect.addEventListener("change", (event) => {
    setLocale(event.target.value);
  });

  window.addEventListener("resize", updateLocaleSelectDisplay);

  setLocale(getSavedLocale());
});
