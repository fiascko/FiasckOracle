/* Copyright (c) Fiascko. All rights reserved. | Project: FiasckOracle | File: main.js */

document.addEventListener("DOMContentLoaded", () => {
  const analyzerForm = document.getElementById("analyzer-form");
  const urlInput = document.getElementById("url-input");
  const analyzeButton = document.getElementById("analyze-button");
  const analyzerError = document.getElementById("analyzer-error");

  const resultsSection = document.getElementById("results");
  const resultUrl = document.getElementById("result-url");
  const resultSummary = document.getElementById("result-summary");
  const resultIcon = document.getElementById("result-icon");
  const resultTitle = document.getElementById("result-title");
  const resultDescription = document.getElementById("result-description");
  const resultFindings = document.getElementById("result-findings");
  const resultRecommendations = document.getElementById("result-recommendations");
  const resultTechnical = document.getElementById("result-technical");

  const currentYear = document.getElementById("current-year");
  const backToTopButton = document.getElementById("back-to-top");
  const navLinks = document.querySelectorAll('.nav-link[href^="#"]');
  const aboutSection = document.getElementById("about");

  const translate = window.translate;

  const riskIcons = {
    low: "assets/icons/shield-check.svg",
    medium: "assets/icons/exclamation-triangle.svg",
    high: "assets/icons/shield-exclamation.svg"
  };

  let currentResult = null;
  let currentErrorKey = null;

  function updateBackToTopButton() {
    const scrollableHeight = document.documentElement.scrollHeight - window.innerHeight;
    const shouldShow = window.scrollY > 250 || window.scrollY > scrollableHeight * 0.4;
    backToTopButton.classList.toggle("visible", shouldShow);
  }

  function updateBackToTopLabel() {
    backToTopButton.setAttribute("aria-label", translate("back_to_top"));
  }

  function scrollToTop() {
    const prefersReducedMotion = window.matchMedia("(prefers-reduced-motion: reduce)").matches;

    window.scrollTo({
      top: 0,
      behavior: prefersReducedMotion ? "instant" : "smooth"
    });
  }

  function updateActiveNavLink() {
    if (!navLinks.length || !aboutSection) {
      return;
    }

    const activationPoint = window.innerHeight * 0.4;
    const activeTarget =
      aboutSection.getBoundingClientRect().top <= activationPoint
        ? "#about"
        : "#analyze";

    navLinks.forEach((link) => {
      const isActive = link.getAttribute("href") === activeTarget;

      link.classList.toggle("active", isActive);

      if (isActive) {
        link.setAttribute("aria-current", "location");
      } else {
        link.removeAttribute("aria-current");
      }
    });
  }

  function updateAnalyzeButton() {
    analyzeButton.disabled = !urlInput.value.trim();
  }

  function showError(errorKey) {
    currentErrorKey = errorKey;
    analyzerError.textContent = translate(errorKey);
    analyzerError.hidden = false;
    urlInput.setAttribute("aria-invalid", "true");
  }

  function clearError() {
    currentErrorKey = null;
    analyzerError.textContent = "";
    analyzerError.hidden = true;
    urlInput.removeAttribute("aria-invalid");
  }

  function clearResults() {
    currentResult = null;
    resultsSection.hidden = true;
    resultUrl.textContent = "";

    resultUrl.removeAttribute("data-level");
    resultSummary.removeAttribute("data-level");
    resultIcon.hidden = true;
    resultTitle.textContent = "";
    resultDescription.textContent = "";
    resultFindings.replaceChildren();
    resultRecommendations.replaceChildren();
    resultTechnical.replaceChildren();
    updateActiveNavLink();
  }

  function renderSummary(result) {
    resultUrl.dataset.level = result.riskLevel;
    resultSummary.dataset.level = result.riskLevel;

    const iconPath = riskIcons[result.riskLevel];

    if (iconPath) {
      resultIcon.src = iconPath;
      resultIcon.hidden = false;
    } else {
      resultIcon.hidden = true;
    }

    resultTitle.textContent = translate(result.titleKey);
    resultDescription.textContent = translate(result.descriptionKey);
  }

  function renderFindings(findings) {
    const fragment = document.createDocumentFragment();

    if (!findings.length) {
      const item = document.createElement("li");

      item.textContent = translate("findings_empty");
      fragment.append(item);
    }

    findings.forEach((finding) => {
      const item = document.createElement("li");
      const title = document.createElement("strong");
      const description = document.createElement("p");

      item.dataset.level = finding.level;
      title.textContent = translate(finding.titleKey);
      description.textContent = translate(finding.descriptionKey);

      item.append(title, description);
      fragment.append(item);
    });

    resultFindings.replaceChildren(fragment);
  }

  function renderRecommendations(recommendations) {
    const fragment = document.createDocumentFragment();

    recommendations.forEach((recommendationKey) => {
      const item = document.createElement("li");

      item.textContent = translate(recommendationKey);
      fragment.append(item);
    });

    resultRecommendations.replaceChildren(fragment);
  }

  function formatTechnicalValue(value) {
    if (typeof value === "boolean") {
      return translate(value ? "technical_yes" : "technical_no");
    }

    if (Array.isArray(value)) {
      return value.length
        ? value.join(", ")
        : translate("technical_none");
    }

    if (value === null || value === undefined) {
      return translate("technical_not_applicable");
    }

    return String(value);
  }

  function renderTechnicalDetails(details) {
    const fragment = document.createDocumentFragment();

    Object.entries(details).forEach(([key, value]) => {
      const translationKey = `technical_${key.replace(
        /[A-Z]/g,
        (character) => `_${character.toLowerCase()}`
      )}`;

      const term = document.createElement("dt");
      const description = document.createElement("dd");

      term.textContent = translate(translationKey);

      if (value === null && (key === "protocol" || key === "port")) {
        description.textContent = translate("technical_not_specified");
      } else if (key === "urlLength") {
        description.textContent = `${value} ${translate("technical_characters")}`;
      } else {
        description.textContent = formatTechnicalValue(value);
      }

      fragment.append(term, description);
    });

    resultTechnical.replaceChildren(fragment);
  }

  function renderResults(result) {
    renderSummary(result);
    renderFindings(result.findings);
    renderRecommendations(result.recommendations);
    renderTechnicalDetails(result.technicalDetails);

    resultsSection.hidden = false;
    updateActiveNavLink();
  }

  function handleInput() {
    clearError();
    clearResults();
    updateAnalyzeButton();
  }

  function handleSubmit(event) {
    event.preventDefault();

    clearError();
    clearResults();

    try {
      urlInput.value = urlInput.value.trim();
      const result = OracleAnalyzer.analyzeUrl(urlInput.value);

      if (!result.success) {
        showError(result.errorKey);
        urlInput.focus();
        return;
      }

      currentResult = result;
      resultUrl.textContent = urlInput.value;

      renderResults(currentResult);
      resultsSection.scrollIntoView({ block: "start" });
    } catch {
      clearResults();
      showError("error_analysis_failed");
      urlInput.focus();
    }
  }

  function handleLocaleChange() {
    if (currentErrorKey) {
      showError(currentErrorKey);
    }

    if (currentResult) {
      renderResults(currentResult);
    }

    updateActiveNavLink();
  }

  if (currentYear) {
    currentYear.textContent = new Date().getFullYear();
  }

  const projectVersion = document.getElementById("project-version");

  if (projectVersion) {
    projectVersion.textContent = `FiasckOracle v${OracleConstants.VERSION}`;
  }

  if (backToTopButton) {
    backToTopButton.hidden = false;
    window.addEventListener("scroll", updateBackToTopButton, { passive: true });
    window.addEventListener("resize", updateBackToTopButton);
    backToTopButton.addEventListener("click", scrollToTop);
    document.addEventListener("localechange", updateBackToTopLabel);
    updateBackToTopButton();
    updateBackToTopLabel();
  }

  if (!analyzerForm) {
    return;
  }

  urlInput.addEventListener("input", handleInput);
  analyzerForm.addEventListener("submit", handleSubmit);
  document.addEventListener("localechange", handleLocaleChange);

  window.addEventListener("scroll", updateActiveNavLink);
  window.addEventListener("resize", updateActiveNavLink);

  updateActiveNavLink();

  updateAnalyzeButton();
});
