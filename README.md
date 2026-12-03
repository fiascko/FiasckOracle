# FiasckOracle

**Know before you click.**

FiasckOracle is a lightweight, privacy-first URL analysis tool built with vanilla HTML, CSS and JavaScript.

Enter a link and identify potential security risks, suspicious patterns and unusual characteristics before visiting its destination.

No account. No tracking. No external API. No connection to the analyzed website.

**When in doubt, consult the Oracle.**

## The Oracle Philosophy

FiasckOracle is built around two ideas: **make link analysis accessible and keep your data in your hands.**

- No accounts
- No databases
- No cloud storage
- No backend servers
- No frameworks
- No external dependencies
- No external APIs
- No installation
- No tracking
- No advertising
- No usage limits

Every analysis is performed directly in your browser using predefined detection rules and local reference data.

FiasckOracle does not need to visit a website to analyze its URL.

**Your links. Your privacy. Your decision.**

## Features

### General Analysis

- Local URL analysis
- Low, Medium and High risk levels
- Color-coded risk indicators
- Detailed findings with individual severity levels
- Findings sorted by severity
- Security recommendations based on detected risks
- Expandable technical analysis

### URL Structure and Validation

- URL structure and syntax validation
- HTTP and HTTPS protocol validation
- Missing protocol detection
- Insecure HTTP protocol detection
- Hostname and DNS label validation
- Unusual port detection
- Excessive URL length detection
- Excessive hostname length detection
- Excessive subdomain count detection
- Excessive hostname hyphen detection
- Excessive URL parameter count detection
- Duplicate URL parameter detection
- Embedded credential detection
- Sensitive URL parameter detection
- Backslash detection

### Domain and Network Analysis

- Domain and subdomain analysis
- Top-level domain recognition
- Unknown top-level domain detection
- Public suffix identification
- Registrable domain identification
- IPv4 and IPv6 address detection
- Local network address detection
- Local hostname detection
- Obfuscated IPv4 address detection

### Phishing and Impersonation Detection

- Brand impersonation detection
- Misleading subdomain detection
- Potential typosquatting detection
- Potential ASCII homograph detection
- Potential Unicode homograph detection
- Suspicious keyword detection

### Redirect and Download Detection

- Shortened URL detection
- Potential external redirect detection
- Potential cross-subdomain redirect detection
- Potential nested redirect detection
- Executable file extension detection
- Potentially sensitive file extension detection
- Deceptive file extension detection
- Potential download detection

### Encoding and Injection Detection

- Punycode and internationalized domain analysis
- Mixed Latin, Cyrillic and Greek script detection
- Invisible and control character detection
- Percent-encoded hostname detection
- Excessive percent-encoded character detection
- Multiple encoding detection
- Potential Base64 content detection
- Angle bracket detection
- Potential code injection detection
- Potential SQL injection detection
- Potential path traversal detection

### User Experience

- Responsive interface
- English and French language support
- Locally stored language preference
- Offline analysis

## Analysis Limitations

FiasckOracle analyzes the structure and content of a URL without visiting its destination.

Results are based on predefined detection rules and local reference data that may become outdated.

FiasckOracle does not:

- Visit or inspect the destination website
- Perform DNS or WHOIS lookups
- Verify domain ownership or registration dates
- Validate SSL/TLS certificates
- Follow live redirects
- Download or scan files
- Inspect website content
- Consult live reputation databases
- Confirm whether a website is legitimate or malicious

A suspicious pattern does not necessarily indicate malicious activity.

False positives and false negatives are possible.

**A low risk level does not guarantee that a website is safe.**

FiasckOracle is a preventive analysis tool, not a replacement for professional cybersecurity advice, antivirus software or safe browsing practices.

## Privacy by Design

FiasckOracle is designed to perform every analysis directly in your browser.

There is no account to create, no remote database to connect to and no external service required to analyze your links.

FiasckOracle does not transmit your links, contact their destinations or store your analysis history.

Your language preference may be stored locally in your browser to improve your experience.

The online version is hosted on GitHub Pages and uses Cloudflare for network and security services. These providers may collect technical information in accordance with their respective privacy policies.

For more information, see the [Privacy Policy](https://www.fiascko.com/FiasckOracle/privacy.html).

## Technologies

FiasckOracle intentionally keeps its technology stack small:

- HTML
- CSS
- JavaScript

That's it.

No frameworks.  
No packages.  
No build tools.  
No external dependencies.

## Usage

You can try FiasckOracle directly in your browser:

https://www.fiascko.com/FiasckOracle/

Or run it locally:

1. Download or clone the repository.
2. Open `index.html` in your browser.
3. Enter the URL you want to analyze.
4. Select Analyze.
5. Review the risk level, findings and security recommendations.

Expand the technical details for additional information about the analyzed URL.

No setup required.

The local version does not require an internet connection to perform analyses.

## Project Structure

```text
FiasckOracle/
├── assets/
│   ├── icons/
│   │   └── LICENSE.txt
│   └── favicon.png
│
├── css/
│   └── style.css
│
├── js/
│   ├── data/
│   │   ├── brands.js
│   │   ├── confusables.js
│   │   ├── public-suffixes.js
│   │   ├── tlds.js
│   │   ├── LICENSE-MPL-2.0.txt
│   │   └── LICENSE-UNICODE.txt
│   │
│   ├── locales/
│   │   ├── en.js
│   │   └── fr.js
│   │
│   ├── analyzer.js
│   ├── constants.js
│   ├── locales.js
│   └── main.js
│
├── .gitignore
├── index.html
├── legal.html
├── privacy.html
├── LICENSE
└── README.md
```

The `assets/icons/` directory contains the locally stored SVG icons used by FiasckOracle.

## Reference Data

FiasckOracle uses local reference data to improve its analysis capabilities.

- `tlds.js` : Top-level domain reference data provided by IANA and converted to JavaScript.
- `public-suffixes.js` : Public suffix rules based on the Public Suffix List.
- `brands.js` : A curated collection of recognized brands and associated domains.
- `confusables.js` : Unicode character mappings based on the Unicode Security Mechanisms specification (UTS #39).

Each dataset is stored locally and includes a version identifier.

Reference data is included directly in the project and does not require external requests during analysis.

These datasets are not live databases and must be updated manually to remain current.

The brand dataset is not an exhaustive list of legitimate websites, and the presence of a recognized domain does not guarantee its safety.

## Third-Party Resources

FiasckOracle includes the following third-party resources:

### IANA

Top-level domain reference data provided by the Internet Assigned Numbers Authority (IANA) and converted to JavaScript by Fiascko.

Website: https://www.iana.org/domains/root/db

Source data: https://data.iana.org/TLD/tlds-alpha-by-domain.txt

### Public Suffix List

Public suffix rules used to identify domain boundaries.

https://publicsuffix.org/

Licensed under the Mozilla Public License 2.0 (MPL-2.0).

See [LICENSE-MPL-2.0.txt](js/data/LICENSE-MPL-2.0.txt).

### Unicode

Unicode confusable character mappings used to identify potential homograph attacks.

https://www.unicode.org/reports/tr39/

Licensed under the Unicode License V3 (Unicode-3.0).

See [LICENSE-UNICODE.txt](js/data/LICENSE-UNICODE.txt).

### Bootstrap Icons

Locally stored SVG icons used throughout the interface.

https://icons.getbootstrap.com/

Licensed under the MIT License.

See [LICENSE.txt](assets/icons/LICENSE.txt).

All third-party resources are included locally. No external scripts, stylesheets or CDN connections are required for these resources.

## License

FiasckOracle is source-available under the MIT License with the Commons Clause.

You are free to use FiasckOracle for personal or professional purposes, modify it, and redistribute it under the terms of the license.

You may not sell FiasckOracle itself, or offer a product or service whose value derives substantially from FiasckOracle.

Third-party resources remain subject to their respective licenses. The Commons Clause does not restrict the rights granted under those licenses.

See the [LICENSE](LICENSE) file for the complete license terms and the [Legal Notice](https://www.fiascko.com/FiasckOracle/legal.html) for additional information.
