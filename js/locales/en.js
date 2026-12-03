/* Copyright (c) Fiascko. All rights reserved. | Project: FiasckOracle | File: en.js */

window.siteLocales = window.siteLocales || {};

window.siteLocales.en = {
  nav_analyze: "Analyze",
  nav_about: "About",
  nav_language: "Language",

  hero_tagline: "Know before you click.",
  hero_description: "Received a suspicious link? Consult the Oracle before opening it. Identify potential risks and protect yourself from online scams.",
  hero_signature: "When in doubt, consult the Oracle.",

  analyzer_label: "Paste the link you want to check",
  analyzer_help: "Copy the suspicious link without opening it.",
  analyzer_submit: "Consult the Oracle",
  analyzer_privacy: "Your link stays on your device. Its destination is never contacted.",

  error_empty_url: "Please paste a link before consulting the Oracle.",
  error_invalid_url: "This link could not be recognized. Make sure you copied the entire link and try again. Exercise caution, as the link format appears unusual.",
  error_unsupported_protocol: "This type of link cannot be analyzed. Avoid opening it if you are unsure where it comes from.",
  error_analysis_failed: "The Oracle could not analyze this link. Please try again.",

  results_title: "The Oracle's findings",
  results_description: "Understand the potential risks before deciding what to do.",
  results_disclaimer: "This analysis identifies potential risks based on the link itself. It cannot guarantee that a website is safe.",
  result_low_title: "No suspicious patterns detected",
  result_low_description: "The Oracle found no known warning signs in this link. However, this does not guarantee that the website is safe.",
  result_medium_title: "Caution recommended",
  result_medium_description: "The Oracle found elements that require additional verification. Make sure you trust the source before opening this link.",
  result_high_title: "Suspicious link detected",
  result_high_description: "The Oracle found warning signs that may indicate a fraudulent or dangerous link. We recommend that you do not open it.",

  findings_title: "What the Oracle found",
  findings_empty: "No known suspicious patterns were detected in this link.",

  finding_credentials_title: "Potentially misleading address",
  finding_credentials_description: "This link contains login information before the actual website address. Although this can be legitimate, it may expose confidential information or be used to disguise the actual destination.",

  finding_mixed_scripts_title: "Mixed alphabets in the website address",
  finding_mixed_scripts_description: "Part of the website address combines characters from different alphabets. Some of these characters may look alike and can be used to imitate a legitimate website.",

  finding_invisible_characters_title: "Hidden or control characters",
  finding_invisible_characters_description: "This link contains invisible or control characters that may alter how the address is displayed or interpreted.",

  finding_potential_code_injection_title: "Potential code injection",
  finding_potential_code_injection_description: "This link contains patterns associated with potentially executable HTML or JavaScript code. These patterns may indicate an attempt to inject malicious code into a website.",

  finding_angle_brackets_title: "Unusual angle brackets",
  finding_angle_brackets_description: "This link contains raw or encoded angle brackets. These characters are unusual in web addresses and may be associated with code injection attempts.",

  finding_potential_sql_injection_title: "Potential SQL injection",
  finding_potential_sql_injection_description: "This link contains patterns associated with SQL database commands. These patterns may indicate an attempt to manipulate a website's database.",

  finding_potential_path_traversal_title: "Potential directory traversal",
  finding_potential_path_traversal_description: "This link contains directory navigation patterns that may be associated with attempts to access files outside their intended location.",

  finding_deceptive_file_extension_title: "Potentially misleading file extension",
  finding_deceptive_file_extension_description: "This link appears to reference a file with multiple extensions that may disguise an executable file as an ordinary document or media file.",

  finding_executable_file_title: "Potentially executable file",
  finding_executable_file_description: "This link appears to reference a file that may execute code on a device. Do not download or open it unless you trust its source.",

  finding_sensitive_file_title: "Potentially sensitive file type",
  finding_sensitive_file_description: "This link appears to reference an archive, application installer, disk image or document that may contain executable or potentially harmful content.",

  finding_potential_download_title: "Potential file download",
  finding_potential_download_description: "This link contains a parameter commonly associated with file downloads. Opening it may initiate a download without displaying a regular web page.",

  finding_obfuscated_ip_title: "Disguised IP address",
  finding_obfuscated_ip_description: "This link uses an unusual representation of an IP address. This can make its actual destination more difficult to recognize.",

  finding_missing_protocol_title: "Protocol not specified",
  finding_missing_protocol_description: "This link does not specify whether it uses HTTP or HTTPS. The Oracle cannot determine whether the connection would be encrypted. Include the original protocol for a more complete analysis.",

  finding_insecure_protocol_title: "Unencrypted connection",
  finding_insecure_protocol_description: "This link uses HTTP instead of HTTPS. A connection made using HTTP does not encrypt the information exchanged with the website.",

  finding_encoded_hostname_title: "Encoded website address",
  finding_encoded_hostname_description: "The website address contains percent-encoded characters. This can make its actual destination more difficult to recognize.",

  finding_ip_address_title: "Direct IP address",
  finding_ip_address_description: "This link uses a numerical IP address instead of a recognizable domain name. This makes it more difficult to identify the organization behind the website.",

  finding_local_ip_address_title: "Private or local IP address",
  finding_local_ip_address_description: "This link uses an IP address associated with private networks, local devices or other non-public network environments. Make sure you recognize the intended destination before opening it.",

  finding_local_hostname_title: "Potentially local hostname",
  finding_local_hostname_description: "This link uses a hostname commonly associated with local or private networks rather than ordinary public websites. Make sure you recognize the intended destination before opening it.",

  finding_unknown_tld_title: "Unrecognized domain extension",
  finding_unknown_tld_description: "The domain extension is not recognized in the local IANA reference list. This may indicate a typo, a private domain, or an unusual address.",

  finding_punycode_title: "Internationalized domain name",
  finding_punycode_description: "The website address uses Punycode, a standard format for representing internationalized domain names. This is legitimate but can also be used to create misleading addresses.",

  finding_unusual_port_title: "Unusual connection port",
  finding_unusual_port_description: "This link uses a port that is not standard for its protocol. This may be legitimate, but it is less common for ordinary public websites.",

  finding_shortened_url_title: "Shortened link",
  finding_shortened_url_description: "This link uses a known link-shortening service. Its final destination cannot be determined from the address alone.",

  finding_external_redirect_title: "Potential external redirection",
  finding_external_redirect_description: "This link contains a parameter pointing to a different domain. It may redirect you to another website, but the actual behavior cannot be verified without contacting the website.",

  finding_cross_subdomain_redirect_title: "Potential redirection between subdomains",
  finding_cross_subdomain_redirect_description: "This link contains a parameter pointing to a different hostname within the same registrable domain. This may be legitimate, but the destination is not necessarily controlled by the same organization.",

  finding_nested_redirect_title: "Potential nested redirection",
  finding_nested_redirect_description: "This link contains a potential redirection within another redirection. This can make its final destination more difficult to identify.",

  finding_sensitive_parameters_title: "Potentially sensitive information",
  finding_sensitive_parameters_description: "This link contains parameter names commonly associated with confidential information, such as passwords, access tokens or session identifiers. Avoid sharing it.",

  finding_multiple_encoding_title: "Multiple layers of encoding",
  finding_multiple_encoding_description: "This link contains patterns consistent with multiple layers of encoding. This can make parts of the address more difficult to read and understand.",

  finding_backslashes_title: "Unusual slash characters",
  finding_backslashes_description: "This link contains backslashes. Browsers may interpret these characters differently from how they appear in the original address.",

  finding_long_url_title: "Unusually long link",
  finding_long_url_description: "This link is particularly long, making it more difficult to inspect manually. Important information may be overlooked within the address.",

  finding_long_hostname_title: "Unusually long website address",
  finding_long_hostname_description: "The website address is particularly long. Long addresses can make it more difficult to recognize the actual website.",

  finding_misleading_subdomain_title: "Potentially misleading subdomain",
  finding_misleading_subdomain_description: "This website address contains a known domain name within its subdomains. This technique may be used to make an unrelated website appear legitimate.",

  finding_brand_impersonation_title: "Potential brand impersonation",
  finding_brand_impersonation_description: "This domain name contains the name of a known brand but does not match its associated domains in the local reference list. It may be attempting to imitate a legitimate organization.",

  finding_potential_ascii_homograph_title: "Potential visual domain imitation",
  finding_potential_ascii_homograph_description: "This domain name uses characters or combinations of characters that visually resemble the name of a known brand. This technique may be used to create misleading website addresses.",

  finding_potential_unicode_homograph_title: "Potential Unicode domain imitation",
  finding_potential_unicode_homograph_description: "The domain contains Unicode characters that visually resemble a known brand. This may be an attempt to impersonate a legitimate website.",

  finding_potential_typosquatting_title: "Potential typosquatting",
  finding_potential_typosquatting_description: "This domain name closely resembles the name of a known brand with a minor spelling difference. This technique may be used to deceive users who do not notice the difference.",

  finding_many_subdomains_title: "Numerous subdomains",
  finding_many_subdomains_description: "The website address contains several subdomains. This can make it more difficult to identify the actual domain and may be used to create misleading addresses.",

  finding_many_hyphens_title: "Numerous hyphens in the website address",
  finding_many_hyphens_description: "The website address contains several hyphens. Although legitimate websites can use them, they may also be used to imitate familiar domain names.",

  finding_many_encoded_characters_title: "Numerous encoded characters",
  finding_many_encoded_characters_description: "This link contains several encoded characters. Encoding is a normal part of web addresses, but it can make their contents more difficult to inspect.",

  finding_duplicate_parameters_title: "Duplicate query parameters",
  finding_duplicate_parameters_description: "This link contains repeated query parameter names. Different websites may interpret these parameters differently, making the link's behavior more difficult to predict.",

  finding_many_parameters_title: "Numerous query parameters",
  finding_many_parameters_description: "This link contains a large number of query parameters. This can make its contents and intended behavior more difficult to understand.",

  finding_base64_content_title: "Potential Base64-encoded content",
  finding_base64_content_description: "This link contains content that appears to be encoded in Base64. This encoding is legitimate but can also be used to conceal information within a link.",

  finding_suspicious_keywords_title: "Potential phishing-related keywords",
  finding_suspicious_keywords_description: "This link contains words commonly associated with phishing attempts, such as account verification, payments or rewards. These words alone do not indicate fraud.",

  recommendations_title: "What should you do?",
  recommendation_verify_source: "Make sure you trust the person or organization that sent you this link.",
  recommendation_avoid_link: "Do not open this link.",
  recommendation_avoid_personal_information: "Do not enter passwords, banking details or other personal information.",
  recommendation_visit_official_website: "Access the organization's official website or app directly instead of using this link.",
  recommendation_contact_sender: "Contact the sender through a trusted communication channel to confirm that the link is legitimate.",
  recommendation_when_in_doubt: "If you are still unsure about this link, do not open it.",
  recommendation_avoid_sharing_link: "Avoid sharing this link because it may contain confidential information.",
  recommendation_avoid_embedded_credentials: "Do not use credentials embedded in the link.",
  recommendation_avoid_executable_file: "Do not download or execute the referenced file.",
  recommendation_verify_download: "Verify the source and legitimacy of the file before downloading it.",
  recommendation_request_original_link: "Ask the sender for the original, unshortened link.",
  recommendation_verify_destination: "Verify the intended destination through a trusted source without following the link.",
  recommendation_use_secure_connection: "Use a trusted HTTPS connection before transmitting confidential information.",
  recommendation_verify_local_service: "Make sure the address belongs to a local service you recognize and expect to access.",

  technical_title: "Technical details",
  technical_protocol: "Protocol",
  technical_hostname: "Hostname",
  technical_port: "Connection port",
  technical_hostname_label_count: "Hostname components",
  technical_path_segment_count: "Path segments",
  technical_parameter_names: "Query parameter names",
  technical_parameter_count: "Query parameter count",
  technical_has_fragment: "Fragment present",
  technical_url_length: "URL length",
  technical_ip_type: "IP address type",
  technical_has_credentials: "Login information present",
  technical_encoded_character_count: "Encoded characters",
  technical_has_unicode: "Unicode characters present",
  technical_yes: "Yes",
  technical_no: "No",
  technical_none: "None",
  technical_not_applicable: "Not applicable",
  technical_not_specified: "Not specified",
  technical_characters: "characters",
  technical_unicode_hostname: "Unicode hostname",
  technical_registrable_domain: "Registrable domain",
  technical_public_suffix: "Public suffix",
  technical_subdomains: "Subdomains",
  technical_subdomain_count: "Subdomain count",
  technical_has_punycode: "Contains Punycode",

  about_title: "About FiasckOracle",
  about_description: "FiasckOracle is a free tool designed to help everyone recognize suspicious links and potential online scams, regardless of their technical knowledge.",

  feature_simple_title: "Simple to use",
  feature_simple_description: "Paste a link and receive clear explanations and practical advice. No technical knowledge required.",
  feature_analysis_title: "Detailed analysis",
  feature_analysis_description: "Identify suspicious patterns, misleading addresses and other potential warning signs.",
  feature_privacy_title: "Privacy first",
  feature_privacy_description: "Everything is analyzed directly on your device without contacting the website or sending your link to an external service.",
  feature_free_title: "Free for everyone",
  feature_free_description: "No account, no subscription, no advertising and no usage limits.",

  limitations_title: "Understanding the limitations",
  limitations_description: "FiasckOracle analyzes the link itself, not the website behind it. A link without suspicious patterns may still lead to a fraudulent or dangerous website. When in doubt, avoid opening it.",

  privacy_title: "Privacy Policy",
  privacy_description: "Your privacy is a core principle of FiasckOracle.",
  privacy_analysis_title: "Local analysis",
  privacy_analysis_description: "All links are analyzed directly in your browser. FiasckOracle does not transmit your links or contact their destinations.",
  privacy_data_title: "Data collection",
  privacy_data_description: "FiasckOracle does not collect personal information, store analysis history, or use advertising and tracking technologies. No account is required.",
  privacy_storage_title: "Local preferences",
  privacy_storage_description: "Your language preference may be stored locally in your browser to improve your experience.",
  privacy_hosting_title: "Hosting",
  privacy_hosting_description: "FiasckOracle is hosted on GitHub Pages and uses Cloudflare for network and security services. These providers may collect technical information in accordance with their respective privacy policies.",

  legal_title: "Legal Notice",
  legal_description: "Understand the terms of use and limitations of FiasckOracle.",
  legal_usage_title: "Terms of use",
  legal_usage_description: "FiasckOracle is a free tool provided for informational and preventive purposes. It does not replace professional cybersecurity advice.",
  legal_limitations_title: "Analysis limitations",
  legal_limitations_description: "Results are based on predefined detection rules and local reference data that may become outdated. False positives and false negatives are possible. A low risk level does not guarantee that a website is safe.",
  legal_liability_title: "Limitation of liability",
  legal_liability_description: "FiasckOracle is provided as is, without guarantees of accuracy or reliability. Users remain responsible for their decisions. To the extent permitted by applicable law, Fiascko is not liable for damages resulting from the use of this tool.",
  legal_ownership_title: "Intellectual property",
  legal_ownership_description: "FiasckOracle is developed by Fiascko. Use, modification and distribution of its source code are subject to the terms of the project's license.",

  footer_rights: "All rights reserved.",
  footer_privacy: "Privacy Policy",
  footer_legal: "Legal Notice",
  back_to_home: "Back to home",
  back_to_top: "Back to top",
};
