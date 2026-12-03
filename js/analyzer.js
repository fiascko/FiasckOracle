/* Copyright (c) Fiascko. All rights reserved. | Project: FiasckOracle | File: analyzer.js */

const OracleAnalyzer = (() => {
  const {
    RISK_LEVELS,
    SUPPORTED_PROTOCOLS,
    DEFAULT_PORTS,
    DNS_LIMITS,
    LOCAL_HOSTNAME_SUFFIXES,
    ANALYSIS_THRESHOLDS,
    EXECUTABLE_EXTENSIONS,
    SENSITIVE_FILE_EXTENSIONS,
    DECOY_FILE_EXTENSIONS,
    DOWNLOAD_PARAMETERS,
    SHORTENER_DOMAINS,
    REDIRECT_PARAMETERS,
    SENSITIVE_PARAMETERS,
    SUSPICIOUS_KEYWORDS,
    ASCII_CONFUSABLES,
  } = OracleConstants;

  const { LOW, MEDIUM, HIGH } = RISK_LEVELS;
  const NORMALIZED_PUBLIC_SUFFIXES = normalizePublicSuffixes();

  const PATTERNS = Object.freeze({
    HOST_WITHOUT_PROTOCOL: /^(?:[^/\\?#:\s]+\.[^/\\?#:\s]+|\[[a-f\d:.]+\])(?::\d+)?(?:[/\\?#]|$)/iu,
    EMAIL_ADDRESS: /^[^\s@:/\\?#]+@[^\s@:/\\?#]+$/u,
    PROTOCOL: /^[a-z][a-z\d+.-]*:/i,
    PROTOCOL_FORMAT: /^https?:\/\/[^/\\?#\s]/i,
    AUTHORITY: /^[a-z][a-z\d+.-]*:[/\\]{2}([^/\\?#]*)/i,
    PORT: /:(\d+)$/,
    IPV4: /^(?:\d{1,3}\.){3}\d{1,3}$/,
    IPV6: /^\[[a-f\d:.]+\]$/i,
    DNS_LABEL: /^[a-z\d](?:[a-z\d-]*[a-z\d])?$/i,
    PUNYCODE: /(?:^|\.)xn--/i,
    UNICODE: /[^\x00-\x7F]/u,
    INVISIBLE: /[\p{Cc}\p{Cf}\u034F\uFE00-\uFE0F]/u,
    ENCODED_CHARACTER: /%[a-f\d]{2}/gi,
    ENCODED_HOSTNAME: /%[a-f\d]{2}/i,
    MULTIPLE_ENCODING: /%25[a-f\d]{2}/i,
    BASE64: /^[a-z\d+/_-]+={0,2}$/i,
    LATIN: /\p{Script=Latin}/u,
    CYRILLIC: /\p{Script=Cyrillic}/u,
    GREEK: /\p{Script=Greek}/u,
    EXECUTABLE_HTML: /<\s*\/?\s*(?:script|iframe|svg|object|embed)\b/i,
    EVENT_HANDLER: /\bon(?:error|load|click|mouseover|focus|submit|animationstart)\s*=/i,
    JAVASCRIPT_SCHEME: /\bjavascript\s*:/i,
    ANGLE_BRACKETS: /[<>]|%(?:25)*(?:3c|3e)|&(?:lt|gt|#0*(?:60|62)|#x0*3[ce]);?|\\(?:u003[ce]|x3[ce])/i,
    SQL_INJECTION: /\b(?:union\s+(?:all\s+)?select|select\s+[\w*]+\s+from|drop\s+table|insert\s+into|delete\s+from)\b|['"]\s*(?:or|and)\s+['"\d]+\s*=\s*['"\d]+/i,
    PATH_TRAVERSAL: /(?:^|[/\\=])\.\.[/\\]/,
    ASCII_CONFUSABLE: /rn|vv|cl|[01i5692]/g,
  });

  function normalizePublicSuffixes() {
    const suffixes = new Set();

    for (const rule of OraclePublicSuffixes) {
      if (/^[\x00-\x7F]+$/.test(rule)) {
        suffixes.add(rule);
        continue;
      }

      const prefix = rule.startsWith("*.")
        ? "*."
        : rule.startsWith("!")
          ? "!"
          : "";

      const domain = rule.slice(prefix.length);
      const hostname = new URL(`https://${domain}`).hostname;

      suffixes.add(`${prefix}${hostname}`);
    }

    return suffixes;
  }

  function getPublicSuffix(hostnameLabels) {
    if (!hostnameLabels.length) {
      return null;
    }

    let publicSuffix = hostnameLabels[hostnameLabels.length - 1];

    for (let i = 0; i < hostnameLabels.length; i++) {
      const candidate = hostnameLabels.slice(i).join(".");

      if (NORMALIZED_PUBLIC_SUFFIXES.has(`!${candidate}`)) {
        return hostnameLabels.slice(i + 1).join(".");
      }

      if (
        NORMALIZED_PUBLIC_SUFFIXES.has(candidate) ||
        (
          i < hostnameLabels.length - 1 &&
          NORMALIZED_PUBLIC_SUFFIXES.has(
            `*.${hostnameLabels.slice(i + 1).join(".")}`
          )
        )
      ) {
        if (candidate.length > publicSuffix.length) {
          publicSuffix = candidate;
        }
      }
    }

    return publicSuffix;
  }

  function getDomainDetails(hostname, hostnameLabels) {
    if (!hostnameLabels.length || isLocalHostname(hostname)) {
      return {
        publicSuffix: null,
        registrableDomain: null,
        subdomains: [],
      };
    }

    const publicSuffix = getPublicSuffix(hostnameLabels);
    const suffixLabelCount = publicSuffix.split(".").length;
    const domainLabelCount = suffixLabelCount + 1;

    return {
      publicSuffix,
      registrableDomain: hostnameLabels.length >= domainLabelCount
        ? hostnameLabels.slice(-domainLabelCount).join(".")
        : null,
      subdomains: hostnameLabels.slice(0, -domainLabelCount),
    };
  }

  function hasMisleadingSubdomain(hostname, domainDetails) {
    if (!domainDetails.subdomains.length) {
      return false;
    }

    const subdomain = `.${domainDetails.subdomains.join(".")}.`;

    for (const domains of Object.values(OracleBrands)) {
      if (
        domains.some((domain) =>
          hostname === domain || hostname.endsWith(`.${domain}`)
        )
      ) {
        continue;
      }

      if (
        domains.some((domain) =>
          subdomain.includes(`.${domain}.`)
        )
      ) {
        return true;
      }
    }

    return false;
  }

  function hasBrandImpersonation(hostname, domainDetails) {
    if (!domainDetails.registrableDomain) {
      return false;
    }

    const domainName = domainDetails.registrableDomain.split(".")[0];
    const words = domainName.split("-");
    const normalizedName = words.join("");

    const hasSuspiciousKeyword = SUSPICIOUS_KEYWORDS.some(
      (keyword) => words.includes(keyword)
    );

    for (const [brand, domains] of Object.entries(OracleBrands)) {
      if (
        domains.some((domain) =>
          hostname === domain || hostname.endsWith(`.${domain}`)
        )
      ) {
        continue;
      }

      if (normalizedName === brand) {
        return true;
      }

      if (
        brand.length >= 5 &&
        SUSPICIOUS_KEYWORDS.some((keyword) => {
          const normalizedKeyword = keyword.replace(/-/g, "");

          return (
            normalizedName === `${brand}${normalizedKeyword}` ||
            normalizedName === `${normalizedKeyword}${brand}`
          );
        })
      ) {
        return true;
      }

      if (
        hasSuspiciousKeyword &&
        (
          words.includes(brand) ||
          (
            brand.length >= 5 &&
            normalizedName.includes(brand)
          )
        )
      ) {
        return true;
      }
    }

    return false;
  }

  function isSingleEditAway(first, second) {
    const lengthDifference = first.length - second.length;

    if (Math.abs(lengthDifference) > 1 || first === second) {
      return false;
    }

    let index = 0;

    while (
      index < first.length &&
      index < second.length &&
      first[index] === second[index]
    ) {
      index++;
    }

    if (lengthDifference === 1) {
      return first.slice(index + 1) === second.slice(index);
    }

    if (lengthDifference === -1) {
      return first.slice(index) === second.slice(index + 1);
    }

    if (first.slice(index + 1) === second.slice(index + 1)) {
      return true;
    }

    return (
      index + 1 < first.length &&
      first[index] === second[index + 1] &&
      first[index + 1] === second[index] &&
      first.slice(index + 2) === second.slice(index + 2)
    );
  }

  function hasTyposquatting(hostname, domainDetails) {
    if (!domainDetails.registrableDomain) {
      return false;
    }

    const domainName = domainDetails.registrableDomain
      .split(".")[0]
      .replace(/-/g, "");

    const brands = Object.entries(OracleBrands);

    if (
      brands.some(([brand, domains]) =>
        domainName === brand ||
        domains.some((domain) =>
          hostname === domain || hostname.endsWith(`.${domain}`)
        )
      )
    ) {
      return false;
    }

    return brands.some(([brand]) =>
      brand.length >=
        ANALYSIS_THRESHOLDS.TYPOSQUATTING_MIN_BRAND_LENGTH &&
      isSingleEditAway(domainName, brand)
    );
  }

  function normalizeAsciiHomograph(value) {
    return value.replace(
      PATTERNS.ASCII_CONFUSABLE,
      (character) => ASCII_CONFUSABLES[character]
    );
  }

  function hasAsciiHomograph(hostname, domainDetails) {
    if (!domainDetails.registrableDomain) {
      return false;
    }

    const domainName = domainDetails.registrableDomain
      .split(".")[0]
      .replace(/-/g, "");

    const brands = Object.entries(OracleBrands);

    if (
      brands.some(([brand, domains]) =>
        domainName === brand ||
        domains.some((domain) =>
          hostname === domain || hostname.endsWith(`.${domain}`)
        )
      )
    ) {
      return false;
    }

    const normalizedName = normalizeAsciiHomograph(domainName);

    return brands.some(([brand]) =>
      brand.length >=
        ANALYSIS_THRESHOLDS.ASCII_HOMOGRAPH_MIN_BRAND_LENGTH &&
      normalizedName === normalizeAsciiHomograph(brand)
    );
  }

  function analyzeUrl(input) {
    if (typeof input !== "string" || !input.trim()) {
      return createError("error_empty_url");
    }

    const rawUrl = input.trim();

    if (PATTERNS.EMAIL_ADDRESS.test(rawUrl)) {
      return createError("error_invalid_url");
    }

    const hasMissingProtocol =
      PATTERNS.HOST_WITHOUT_PROTOCOL.test(rawUrl) ||
      rawUrl.startsWith("//");

    const protocol = hasMissingProtocol
      ? null
      : rawUrl.match(PATTERNS.PROTOCOL)?.[0].toLowerCase();

    if (!protocol && !hasMissingProtocol) {
      return createError("error_invalid_url");
    }

    if (protocol && !SUPPORTED_PROTOCOLS.includes(protocol)) {
      return createError("error_unsupported_protocol");
    }

    const parsingUrl = hasMissingProtocol
      ? `https://${rawUrl.replace(/^\/\//, "")}`
      : rawUrl;

    if (!PATTERNS.PROTOCOL_FORMAT.test(parsingUrl)) {
      return createError("error_invalid_url");
    }

    let url;

    try {
      url = new URL(parsingUrl);
    } catch {
      return createError("error_invalid_url");
    }

    const hostname = url.hostname.toLowerCase().replace(/\.$/, "");
    const ipType = getIpType(hostname);
    const hostnameLabels = ipType ? [] : hostname.split(".");

    if (
      !ipType &&
      (
        hostname.length > DNS_LIMITS.HOSTNAME_LENGTH ||
        hostnameLabels.some(
          (label) =>
            label.length > DNS_LIMITS.LABEL_LENGTH ||
            !PATTERNS.DNS_LABEL.test(label)
        )
      )
    ) {
      return createError("error_invalid_url");
    }

    const context = createContext(
      input,
      rawUrl,
      url,
      parsingUrl,
      hasMissingProtocol,
      hostname,
      ipType,
      hostnameLabels
    );

    const findings = collectFindings(context);
    const riskLevel = getRiskLevel(findings);

    return {
      success: true,
      riskLevel,
      titleKey: `result_${riskLevel}_title`,
      descriptionKey: `result_${riskLevel}_description`,
      findings,
      recommendations: getRecommendations(riskLevel, findings),
      technicalDetails: getTechnicalDetails(context),
    };
  }

  function createError(errorKey) {
    return {
      success: false,
      errorKey,
    };
  }

  function createContext(input, rawUrl, url, parsingUrl, hasMissingProtocol, hostname, ipType, hostnameLabels) {
    const unicodeHostname = decodePunycodeHostname(hostname);
    const rawAuthority = parsingUrl.match(PATTERNS.AUTHORITY)?.[1] ?? "";
    const rawHostname = getRawHostname(rawAuthority);
    const explicitPort = getExplicitPort(rawAuthority);
    const domainDetails = getDomainDetails(hostname, hostnameLabels);

    return {
      input,
      rawUrl,
      url,
      hostname,
      unicodeHostname,
      rawAuthority,
      rawHostname,
      explicitPort,
      hostnameLabels,
      domainDetails,
      ipType,
      hasMissingProtocol,
      parameterNames: [...new Set(
        Array.from(url.searchParams.keys(), (name) => name.toLowerCase())
      )],
      encodedCharacterCount:
        rawUrl.match(PATTERNS.ENCODED_CHARACTER)?.length ?? 0,
      hasCredentials:
        rawAuthority.includes("@") || Boolean(url.username || url.password),
      hasUnicode: PATTERNS.UNICODE.test(rawUrl),
    };
  }

  function getRawHostname(authority) {
    const host = authority.slice(authority.lastIndexOf("@") + 1);

    if (host.startsWith("[")) {
      const closingBracket = host.indexOf("]");

      return closingBracket === -1
        ? host
        : host.slice(0, closingBracket + 1);
    }

    return host.replace(/:\d*$/, "");
  }

  function getExplicitPort(authority) {
    const host = authority.slice(authority.lastIndexOf("@") + 1);
    const port = host.match(PATTERNS.PORT)?.[1];

    return port === undefined ? null : Number(port);
  }

  function getIpType(hostname) {
    if (PATTERNS.IPV4.test(hostname)) {
      return "IPv4";
    }

    if (PATTERNS.IPV6.test(hostname)) {
      return "IPv6";
    }

    return null;
  }

  function isLocalIpAddress(hostname, ipType) {
    if (ipType === "IPv4") {
      const [first, second] = hostname.split(".").map(Number);

      return (
        first === 0 ||
        first === 10 ||
        first === 127 ||
        (first === 169 && second === 254) ||
        (first === 172 && second >= 16 && second <= 31) ||
        (first === 192 && second === 168) ||
        (first === 100 && second >= 64 && second <= 127)
      );
    }

    if (ipType === "IPv6") {
      const address = hostname.slice(1, -1);
      const mappedAddress = address.match(/^::ffff:([a-f\d]{1,4}):([a-f\d]{1,4})$/i);

      if (mappedAddress) {
        const high = parseInt(mappedAddress[1], 16);
        const low = parseInt(mappedAddress[2], 16);

        const ipv4 = [
          high >> 8,
          high & 255,
          low >> 8,
          low & 255,
        ].join(".");

        return isLocalIpAddress(ipv4, "IPv4");
      }

      return (
        address === "::" ||
        address === "::1" ||
        /^(?:f[cd][a-f\d]{2}|fe[89ab][a-f\d]):/i.test(address)
      );
    }

    return false;
  }

  function isLocalHostname(hostname) {
    return (
      LOCAL_HOSTNAME_SUFFIXES.some((suffix) =>
        hostname === suffix || hostname.endsWith(`.${suffix}`)
      ) ||
      (!hostname.includes(".") && !OracleTlds.has(hostname))
    );
  }

  function decodeSafely(value) {
    let decodedValue = value;

    for (let i = 0; i < 3; i++) {
      try {
        const nextValue = decodeURIComponent(decodedValue);

        if (nextValue === decodedValue) {
          break;
        }

        decodedValue = nextValue;
      } catch {
        break;
      }
    }

    return decodedValue;
  }

  function adaptPunycodeBias(delta, pointCount, isFirst) {
    delta = Math.floor(delta / (isFirst ? 700 : 2));
    delta += Math.floor(delta / pointCount);

    let offset = 0;

    while (delta > 455) {
      delta = Math.floor(delta / 35);
      offset += 36;
    }

    return offset + Math.floor((36 * delta) / (delta + 38));
  }

  function decodePunycodeLabel(label) {
    if (!label.startsWith("xn--")) {
      return label;
    }

    const encoded = label.slice(4);

    if (!encoded || !/^[a-z0-9-]+$/i.test(encoded)) {
      return label;
    }

    const base = 36;
    const minThreshold = 1;
    const maxThreshold = 26;
    const delimiterIndex = encoded.lastIndexOf("-");

    const output = delimiterIndex >= 0
      ? Array.from(
          encoded.slice(0, delimiterIndex),
          (character) => character.codePointAt(0)
        )
      : [];

    let position = delimiterIndex + 1;
    let codePoint = 128;
    let index = 0;
    let bias = 72;

    if (position >= encoded.length) {
      return label;
    }

    while (position < encoded.length) {
      const previousIndex = index;
      let weight = 1;

      for (let offset = base; ; offset += base) {
        if (position >= encoded.length) {
          return label;
        }

        const character = encoded[position++].toLowerCase();
        const digit = character >= "a" && character <= "z"
          ? character.charCodeAt(0) - 97
          : character.charCodeAt(0) - 22;

        if (digit < 0 || digit >= base) {
          return label;
        }

        if (
          digit >
          Math.floor((Number.MAX_SAFE_INTEGER - index) / weight)
        ) {
          return label;
        }

        index += digit * weight;

        const threshold = Math.max(
          minThreshold,
          Math.min(maxThreshold, offset - bias)
        );

        if (digit < threshold) {
          break;
        }

        const multiplier = base - threshold;

        if (weight > Math.floor(Number.MAX_SAFE_INTEGER / multiplier)) {
          return label;
        }

        weight *= multiplier;
      }

      const pointCount = output.length + 1;

      bias = adaptPunycodeBias(
        index - previousIndex,
        pointCount,
        previousIndex === 0
      );

      codePoint += Math.floor(index / pointCount);
      index %= pointCount;

      if (
        codePoint > 0x10FFFF ||
        (codePoint >= 0xD800 && codePoint <= 0xDFFF)
      ) {
        return label;
      }

      output.splice(index, 0, codePoint);
      index++;
    }

    return String.fromCodePoint(...output);
  }

  function decodePunycodeHostname(hostname) {
    if (!PATTERNS.PUNYCODE.test(hostname)) {
      return hostname;
    }

    return hostname
      .split(".")
      .map(decodePunycodeLabel)
      .join(".");
  }

  function normalizeUnicodeHomograph(value) {
    let skeleton = "";

    for (const character of value.normalize("NFD")) {
      skeleton += OracleConfusables.get(character.codePointAt(0))
        ?? character;
    }

    return skeleton.normalize("NFD");
  }

  function hasUnicodeHomograph(hostname, domainDetails) {
    if (!domainDetails.registrableDomain) {
      return false;
    }

    const domainName = decodePunycodeLabel(
      domainDetails.registrableDomain.split(".")[0]
    );

    if (!PATTERNS.UNICODE.test(domainName)) {
      return false;
    }

    const normalizedName = normalizeUnicodeHomograph(domainName);
    const brands = Object.entries(OracleBrands);

    if (
      brands.some(([brand, domains]) =>
        domainName === brand ||
        domains.some((domain) =>
          hostname === domain || hostname.endsWith(`.${domain}`)
        )
      )
    ) {
      return false;
    }

    return brands.some(([brand]) =>
      brand.length >=
        ANALYSIS_THRESHOLDS.UNICODE_HOMOGRAPH_MIN_BRAND_LENGTH &&
      normalizedName === normalizeUnicodeHomograph(brand)
    );
  }

  function createFinding(id, level) {
    return {
      id,
      level,
      titleKey: `finding_${id}_title`,
      descriptionKey: `finding_${id}_description`,
    };
  }

  function collectFindings(context) {
    const {
      input,
      rawUrl,
      url,
      hostname,
      unicodeHostname,
      rawHostname,
      hostnameLabels,
      domainDetails,
      ipType,
      parameterNames,
      encodedCharacterCount,
      hasCredentials,
      hasMissingProtocol,
    } = context;

    const findings = [];
    const decodedUrl = decodeSafely(rawUrl);
    const decodedHostname = decodeSafely(rawHostname);

    const decodedContents = [
      rawUrl,
      decodedUrl,
      ...Array.from(url.searchParams.keys(), decodeSafely),
      ...Array.from(url.searchParams.values(), decodeSafely),
    ];

    function addFinding(id, level) {
      findings.push(createFinding(id, level));
    }

    if (hasCredentials) {
      addFinding("credentials", HIGH);
    }

    if (
      hasMixedScripts(decodedHostname) ||
      hasMixedScripts(unicodeHostname)
    ) {
      addFinding("mixed_scripts", HIGH);
    }

    if (
      PATTERNS.INVISIBLE.test(input) ||
      PATTERNS.INVISIBLE.test(decodedUrl) ||
      PATTERNS.INVISIBLE.test(unicodeHostname)
    ) {
      addFinding("invisible_characters", HIGH);
    }

    if (
      decodedContents.some((value) =>
        PATTERNS.EXECUTABLE_HTML.test(value) ||
        PATTERNS.EVENT_HANDLER.test(value) ||
        PATTERNS.JAVASCRIPT_SCHEME.test(value)
      )
    ) {
      addFinding("potential_code_injection", HIGH);
    } else if (
      decodedContents.some((value) =>
        PATTERNS.ANGLE_BRACKETS.test(value)
      )
    ) {
      addFinding("angle_brackets", MEDIUM);
    }

    if (
      decodedContents.some((value) =>
        PATTERNS.SQL_INJECTION.test(value)
      )
    ) {
      addFinding("potential_sql_injection", HIGH);
    }

    if (
      decodedContents.some((value) =>
        PATTERNS.PATH_TRAVERSAL.test(value)
      )
    ) {
      addFinding("potential_path_traversal", HIGH);
    }

    const fileRisk = getFileRisk(url);

    if (fileRisk) {
      addFinding(
        fileRisk,
        fileRisk === "sensitive_file" ? MEDIUM : HIGH
      );
    } else if (hasDownloadParameter(url)) {
      addFinding("potential_download", MEDIUM);
    }

    if (
      ipType === "IPv4" &&
      rawHostname &&
      rawHostname.replace(/\.$/, "") !== hostname
    ) {
      addFinding("obfuscated_ip", HIGH);
    }

    if (hasMissingProtocol) {
      addFinding("missing_protocol", MEDIUM);
    } else if (url.protocol === "http:") {
      addFinding("insecure_protocol", MEDIUM);
    }

    if (PATTERNS.ENCODED_HOSTNAME.test(rawHostname)) {
      addFinding("encoded_hostname", MEDIUM);
    }

    if (ipType) {
      addFinding(
        isLocalIpAddress(hostname, ipType)
          ? "local_ip_address"
          : "ip_address",
        MEDIUM
      );
    } else if (isLocalHostname(hostname)) {
      addFinding("local_hostname", MEDIUM);
    } else if (
      hostnameLabels.length > 1 &&
      !OracleTlds.has(hostnameLabels[hostnameLabels.length - 1])
    ) {
      addFinding("unknown_tld", MEDIUM);
    }

    if (PATTERNS.PUNYCODE.test(hostname)) {
      addFinding("punycode", MEDIUM);
    }

    if (
      !hasMissingProtocol &&
      url.port &&
      Number(url.port) !== DEFAULT_PORTS[url.protocol]
    ) {
      addFinding("unusual_port", MEDIUM);
    }

    if (isShortenerDomain(hostname)) {
      addFinding("shortened_url", MEDIUM);
    }

    const redirectRisk = getRedirectRisk(url, hostname, domainDetails);

    if (redirectRisk) {
      addFinding(
        redirectRisk,
        redirectRisk === "external_redirect" ? MEDIUM : LOW
      );
    }

    if (hasNestedRedirect(url)) {
      addFinding("nested_redirect", MEDIUM);
    }

    if (parameterNames.some((name) => SENSITIVE_PARAMETERS.includes(name))) {
      addFinding("sensitive_parameters", MEDIUM);
    }

    if (PATTERNS.MULTIPLE_ENCODING.test(rawUrl)) {
      addFinding("multiple_encoding", MEDIUM);
    }

    if (rawUrl.includes("\\")) {
      addFinding("backslashes", MEDIUM);
    }

    if (rawUrl.length > ANALYSIS_THRESHOLDS.URL_LENGTH) {
      addFinding("long_url", LOW);
    }

    if (hostname.length > ANALYSIS_THRESHOLDS.HOSTNAME_LENGTH) {
      addFinding("long_hostname", LOW);
    }

    if (hasMisleadingSubdomain(hostname, domainDetails)) {
      addFinding("misleading_subdomain", HIGH);
    }

    if (hasBrandImpersonation(hostname, domainDetails)) {
      addFinding("brand_impersonation", MEDIUM);
    }

    if (hasUnicodeHomograph(hostname, domainDetails)) {
      addFinding("potential_unicode_homograph", MEDIUM);
    } else if (hasAsciiHomograph(hostname, domainDetails)) {
      addFinding("potential_ascii_homograph", MEDIUM);
    } else if (hasTyposquatting(hostname, domainDetails)) {
      addFinding("potential_typosquatting", MEDIUM);
    }

    if (
      domainDetails.subdomains.length >
      ANALYSIS_THRESHOLDS.SUBDOMAIN_COUNT
    ) {
      addFinding("many_subdomains", LOW);
    }

    const hyphenCount = hostname.match(/-/g)?.length ?? 0;

    if (hyphenCount > ANALYSIS_THRESHOLDS.HYPHEN_COUNT) {
      addFinding("many_hyphens", LOW);
    }

    if (
      encodedCharacterCount >
      ANALYSIS_THRESHOLDS.ENCODED_CHARACTER_COUNT
    ) {
      addFinding("many_encoded_characters", LOW);
    }

    if (hasDuplicateParameters(url)) {
      addFinding("duplicate_parameters", LOW);
    }

    if (
      Array.from(url.searchParams.keys()).length >
      ANALYSIS_THRESHOLDS.PARAMETER_COUNT
    ) {
      addFinding("many_parameters", LOW);
    }

    if (hasBase64Content(url)) {
      addFinding("base64_content", LOW);
    }

    if (hasSuspiciousKeywords(url, hostname)) {
      addFinding("suspicious_keywords", LOW);
    }

    const riskOrder = {
      [HIGH]: 0,
      [MEDIUM]: 1,
      [LOW]: 2,
    };

    return findings.sort(
      (a, b) => riskOrder[a.level] - riskOrder[b.level]
    );
  }

  function getFileRisk(url) {
    const candidates = [
      url.pathname,
      ...url.searchParams.values(),
    ];

    let fileRisk = null;

    for (const candidate of candidates) {
      let normalizedCandidate = decodeSafely(candidate)
        .trim()
        .toLowerCase();

      if (PATTERNS.PROTOCOL_FORMAT.test(normalizedCandidate)) {
        try {
          normalizedCandidate = decodeSafely(
            new URL(normalizedCandidate).pathname
          ).toLowerCase();
        } catch {
          continue;
        }
      }

      const fileName = normalizedCandidate
        .split(/[?#]/)[0]
        .split(/[/\\]/)
        .pop()
        .replace(/[.\s]+$/, "");

      const extensions = fileName.split(".");

      if (extensions.length < 2) {
        continue;
      }

      const extension = extensions[extensions.length - 1];

      if (EXECUTABLE_EXTENSIONS.includes(extension)) {
        if (
          extensions.slice(1, -1).some((part) =>
            DECOY_FILE_EXTENSIONS.includes(part)
          )
        ) {
          return "deceptive_file_extension";
        }

        fileRisk = "executable_file";
      } else if (
        !fileRisk &&
        SENSITIVE_FILE_EXTENSIONS.includes(extension)
      ) {
        fileRisk = "sensitive_file";
      }
    }

    return fileRisk;
  }

  function hasDownloadParameter(url) {
    for (const [name, value] of url.searchParams) {
      if (!DOWNLOAD_PARAMETERS.includes(name.toLowerCase())) {
        continue;
      }

      const normalizedValue = value.trim().toLowerCase();

      if (!["false", "0", "no", "off"].includes(normalizedValue)) {
        return true;
      }
    }

    return false;
  }

  function hasMixedScripts(hostname) {
    return hostname.split(".").some((label) => {
      const scriptCount = [
        PATTERNS.LATIN,
        PATTERNS.CYRILLIC,
        PATTERNS.GREEK,
      ].filter((pattern) => pattern.test(label)).length;

      return scriptCount > 1;
    });
  }

  function isShortenerDomain(hostname) {
    return SHORTENER_DOMAINS.some((domain) => {
      return hostname === domain || hostname.endsWith(`.${domain}`);
    });
  }

  function getRedirectRisk(url, hostname, domainDetails) {
    let redirectRisk = null;

    for (const [name, value] of url.searchParams) {
      if (!REDIRECT_PARAMETERS.includes(name.toLowerCase())) {
        continue;
      }

      const candidates = [value, decodeSafely(value)];

      for (const candidate of candidates) {
        try {
          const destination = new URL(candidate, url);
          const destinationHostname = destination.hostname
            .toLowerCase()
            .replace(/\.$/, "");

          if (
            !SUPPORTED_PROTOCOLS.includes(destination.protocol) ||
            destinationHostname === hostname
          ) {
            continue;
          }

          const destinationLabels = getIpType(destinationHostname)
            ? []
            : destinationHostname.split(".");

          const destinationDetails = getDomainDetails(
            destinationHostname,
            destinationLabels
          );

          if (
            domainDetails.registrableDomain &&
            domainDetails.registrableDomain ===
              destinationDetails.registrableDomain
          ) {
            redirectRisk = "cross_subdomain_redirect";
          } else {
            return "external_redirect";
          }
        } catch {
          continue;
        }
      }
    }

    return redirectRisk;
  }

  function hasNestedRedirect(url) {
    for (const [name, value] of url.searchParams) {
      if (
        !REDIRECT_PARAMETERS.includes(name.toLowerCase()) ||
        !value.trim()
      ) {
        continue;
      }

      try {
        const destination = new URL(decodeSafely(value), url);

        if (
          !SUPPORTED_PROTOCOLS.includes(destination.protocol) ||
          destination.href === url.href
        ) {
          continue;
        }

        for (const [nestedName, nestedValue] of destination.searchParams) {
          if (
            !REDIRECT_PARAMETERS.includes(nestedName.toLowerCase()) ||
            !nestedValue.trim()
          ) {
            continue;
          }

          try {
            const nestedDestination = new URL(
              decodeSafely(nestedValue),
              destination
            );

            if (
              SUPPORTED_PROTOCOLS.includes(nestedDestination.protocol) &&
              nestedDestination.href !== destination.href
            ) {
              return true;
            }
          } catch {
            continue;
          }
        }
      } catch {
        continue;
      }
    }

    return false;
  }

  function hasDuplicateParameters(url) {
    const names = new Set();

    for (const name of url.searchParams.keys()) {
      if (names.has(name)) {
        return true;
      }

      names.add(name);
    }

    return false;
  }

  function hasBase64Content(url) {
    const candidates = [
      ...url.pathname.split("/"),
      ...url.searchParams.values(),
    ];

    return candidates.some((candidate) => {
      const value = decodeSafely(candidate).trim();

      if (
        value.length < ANALYSIS_THRESHOLDS.BASE64_MIN_LENGTH ||
        !PATTERNS.BASE64.test(value)
      ) {
        return false;
      }

      try {
        const normalizedValue = value
          .replace(/-/g, "+")
          .replace(/_/g, "/");

        const bytes = Uint8Array.from(
          atob(normalizedValue),
          (character) => character.charCodeAt(0)
        );

        const decodedValue = new TextDecoder("utf-8", {
          fatal: true,
        }).decode(bytes);

        return (
          decodedValue.trim().length > 0 &&
          !PATTERNS.INVISIBLE.test(decodedValue)
        );
      } catch {
        return false;
      }
    });
  }

  function hasSuspiciousKeywords(url, hostname) {
    const content = [
      hostname,
      decodeSafely(url.pathname),
      ...url.searchParams.keys(),
    ].join(" ");

    const normalizedContent = content
      .normalize("NFD")
      .replace(/\p{M}/gu, "")
      .toLowerCase();

    const words = normalizedContent
      .split(/[^a-z\d]+/)
      .filter(Boolean);

    const normalizedWords = ` ${words.join(" ")} `;

    return SUSPICIOUS_KEYWORDS.some((keyword) =>
      normalizedWords.includes(
        ` ${keyword.replace(/-/g, " ")} `
      )
    );
  }

  function getRiskLevel(findings) {
    if (findings.some((finding) => finding.level === HIGH)) {
      return HIGH;
    }

    return findings.length ? MEDIUM : LOW;
  }

  function getRecommendations(riskLevel, findings) {
    const recommendations = new Set();
    const findingIds = new Set(findings.map((finding) => finding.id));

    if (riskLevel === HIGH) {
      recommendations.add("recommendation_avoid_link");
    }

    if (findingIds.has("credentials")) {
      recommendations.add("recommendation_avoid_embedded_credentials");
    }

    if (
      findingIds.has("executable_file") ||
      findingIds.has("deceptive_file_extension")
    ) {
      recommendations.add("recommendation_avoid_executable_file");
    }

    if (
      findingIds.has("sensitive_file") ||
      findingIds.has("potential_download")
    ) {
      recommendations.add("recommendation_verify_download");
    }

    if (
      findingIds.has("sensitive_parameters") ||
      findingIds.has("credentials")
    ) {
      recommendations.add("recommendation_avoid_sharing_link");
    }

    if (riskLevel !== LOW) {
      recommendations.add("recommendation_avoid_personal_information");
      recommendations.add("recommendation_visit_official_website");
      recommendations.add("recommendation_contact_sender");
    }

    if (findingIds.has("shortened_url")) {
      recommendations.add("recommendation_request_original_link");
    }

    if (
      findingIds.has("external_redirect") ||
      findingIds.has("cross_subdomain_redirect") ||
      findingIds.has("nested_redirect")
    ) {
      recommendations.add("recommendation_verify_destination");
    }

    if (findingIds.has("insecure_protocol")) {
      recommendations.add("recommendation_use_secure_connection");
    }

    if (
      findingIds.has("local_ip_address") ||
      findingIds.has("local_hostname")
    ) {
      recommendations.add("recommendation_verify_local_service");
    }

    recommendations.add("recommendation_verify_source");
    recommendations.add("recommendation_when_in_doubt");

    return [...recommendations];
  }

  function getTechnicalDetails(context) {
    const {
      rawUrl,
      url,
      hostname,
      unicodeHostname,
      hostnameLabels,
      domainDetails,
      ipType,
      explicitPort,
      parameterNames,
      encodedCharacterCount,
      hasCredentials,
      hasUnicode,
      hasMissingProtocol,
    } = context;

    return {
      protocol: hasMissingProtocol
        ? null
        : url.protocol.replace(/:$/, "").toUpperCase(),
      hostname,
      unicodeHostname: PATTERNS.PUNYCODE.test(hostname)
        ? unicodeHostname
        : null,
      registrableDomain: domainDetails.registrableDomain,
      publicSuffix: domainDetails.publicSuffix,
      subdomains: domainDetails.subdomains,
      subdomainCount: domainDetails.subdomains.length,
      port: hasMissingProtocol
        ? explicitPort
        : explicitPort ?? DEFAULT_PORTS[url.protocol],
      hostnameLabelCount: hostnameLabels.length,
      pathSegmentCount: url.pathname.split("/").filter(Boolean).length,
      parameterNames,
      parameterCount: Array.from(url.searchParams.keys()).length,
      hasFragment: url.href.includes("#"),
      urlLength: rawUrl.length,
      ipType,
      hasCredentials,
      encodedCharacterCount,
      hasUnicode,
      hasPunycode: PATTERNS.PUNYCODE.test(hostname),
    };
  }

  return Object.freeze({
    analyzeUrl,
  });
})();
