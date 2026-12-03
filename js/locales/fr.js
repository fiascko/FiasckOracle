/* Copyright (c) Fiascko. All rights reserved. | Project: FiasckOracle | File: fr.js */

window.siteLocales = window.siteLocales || {};

window.siteLocales.fr = {
  nav_analyze: "Analyser",
  nav_about: "À propos",
  nav_language: "Langue",

  hero_tagline: "Savoir avant de cliquer.",
  hero_description: "Vous avez reçu un lien suspect? Consultez l'Oracle avant de l'ouvrir. Identifiez les risques potentiels et protégez-vous contre les fraudes en ligne.",
  hero_signature: "En cas de doute, consultez l'Oracle.",

  analyzer_label: "Collez le lien que vous souhaitez vérifier",
  analyzer_help: "Copiez le lien suspect sans l'ouvrir.",
  analyzer_submit: "Consulter l'Oracle",
  analyzer_privacy: "Votre lien reste sur votre appareil. Sa destination n'est jamais contactée.",

  error_empty_url: "Veuillez coller un lien avant de consulter l'Oracle.",
  error_invalid_url: "Ce lien n'a pas pu être reconnu. Assurez-vous d'avoir copié le lien en entier et réessayez. Faites preuve de prudence, car le format du lien semble inhabituel.",
  error_unsupported_protocol: "Ce type de lien ne peut pas être analysé. Évitez de l'ouvrir si vous n'êtes pas certain de sa provenance.",
  error_analysis_failed: "L'Oracle n'a pas pu analyser ce lien. Veuillez réessayer.",

  results_title: "Les conclusions de l'Oracle",
  results_description: "Comprenez les risques potentiels avant de décider quoi faire.",
  results_disclaimer: "Cette analyse identifie les risques potentiels à partir du lien lui-même. Elle ne peut pas garantir qu'un site web est sécuritaire.",
  result_low_title: "Aucun signe suspect détecté",
  result_low_description: "L'Oracle n'a détecté aucun signe suspect connu dans ce lien. Cela ne garantit toutefois pas que le site web est sécuritaire.",
  result_medium_title: "Prudence recommandée",
  result_medium_description: "L'Oracle a détecté des éléments qui nécessitent une vérification supplémentaire. Assurez-vous de faire confiance à la source avant d'ouvrir ce lien.",
  result_high_title: "Lien suspect détecté",
  result_high_description: "L'Oracle a détecté des signes pouvant indiquer un lien frauduleux ou dangereux. Nous vous recommandons de ne pas l'ouvrir.",

  findings_title: "Ce que l'Oracle a détecté",
  findings_empty: "Aucun signe suspect connu n'a été détecté dans ce lien.",

  finding_credentials_title: "Adresse potentiellement trompeuse",
  finding_credentials_description: "Ce lien contient des renseignements de connexion avant la véritable adresse du site web. Bien que cela puisse être légitime, cette pratique peut exposer des renseignements confidentiels ou servir à dissimuler la véritable destination.",

  finding_mixed_scripts_title: "Mélange d'alphabets dans l'adresse du site",
  finding_mixed_scripts_description: "Une partie de l'adresse du site combine des caractères provenant de différents alphabets. Certains de ces caractères peuvent se ressembler et être utilisés pour imiter un site légitime.",

  finding_invisible_characters_title: "Caractères invisibles ou de contrôle",
  finding_invisible_characters_description: "Ce lien contient des caractères invisibles ou de contrôle pouvant modifier la façon dont l'adresse est affichée ou interprétée.",

  finding_potential_code_injection_title: "Injection de code potentielle",
  finding_potential_code_injection_description: "Ce lien contient des éléments associés à du code HTML ou JavaScript potentiellement exécutable. Ces éléments peuvent indiquer une tentative d'injection de code malveillant dans un site web.",

  finding_angle_brackets_title: "Chevrons inhabituels",
  finding_angle_brackets_description: "Ce lien contient des chevrons bruts ou encodés. Ces caractères sont inhabituels dans les adresses web et peuvent être associés à des tentatives d'injection de code.",

  finding_potential_sql_injection_title: "Injection SQL potentielle",
  finding_potential_sql_injection_description: "Ce lien contient des éléments associés à des commandes de base de données SQL. Ces éléments peuvent indiquer une tentative de manipulation de la base de données d'un site web.",

  finding_potential_path_traversal_title: "Traversée de répertoires potentielle",
  finding_potential_path_traversal_description: "Ce lien contient des éléments de navigation entre répertoires pouvant être associés à des tentatives d'accès à des fichiers en dehors de leur emplacement prévu.",

  finding_deceptive_file_extension_title: "Extension de fichier potentiellement trompeuse",
  finding_deceptive_file_extension_description: "Ce lien semble pointer vers un fichier dont les multiples extensions peuvent dissimuler un fichier exécutable sous l'apparence d'un document ou d'un fichier multimédia ordinaire.",

  finding_executable_file_title: "Fichier potentiellement exécutable",
  finding_executable_file_description: "Ce lien semble pointer vers un fichier pouvant exécuter du code sur un appareil. Ne le téléchargez pas et ne l'ouvrez pas à moins de faire confiance à sa source.",

  finding_sensitive_file_title: "Type de fichier potentiellement sensible",
  finding_sensitive_file_description: "Ce lien semble pointer vers une archive, un programme d'installation, une image disque ou un document pouvant contenir du code exécutable ou du contenu potentiellement dangereux.",

  finding_potential_download_title: "Téléchargement de fichier potentiel",
  finding_potential_download_description: "Ce lien contient un paramètre couramment associé aux téléchargements de fichiers. Son ouverture pourrait déclencher un téléchargement sans afficher une page web habituelle.",

  finding_obfuscated_ip_title: "Adresse IP déguisée",
  finding_obfuscated_ip_description: "Ce lien utilise une représentation inhabituelle d'une adresse IP. Cela peut rendre sa véritable destination plus difficile à reconnaître.",

  finding_missing_protocol_title: "Protocole non spécifié",
  finding_missing_protocol_description: "Ce lien ne précise pas s'il utilise HTTP ou HTTPS. L'Oracle ne peut donc pas déterminer si la connexion serait chiffrée. Ajoutez le protocole original pour obtenir une analyse plus complète.",

  finding_insecure_protocol_title: "Connexion non chiffrée",
  finding_insecure_protocol_description: "Ce lien utilise HTTP plutôt que HTTPS. Une connexion effectuée avec HTTP ne chiffre pas les renseignements échangés avec le site web.",

  finding_encoded_hostname_title: "Adresse de site encodée",
  finding_encoded_hostname_description: "L'adresse du site contient des caractères encodés à l'aide de signes de pourcentage. Cela peut rendre sa véritable destination plus difficile à reconnaître.",

  finding_ip_address_title: "Adresse IP directe",
  finding_ip_address_description: "Ce lien utilise une adresse IP numérique plutôt qu'un nom de domaine reconnaissable. Cela rend plus difficile l'identification de l'organisation derrière le site web.",

  finding_local_ip_address_title: "Adresse IP privée ou locale",
  finding_local_ip_address_description: "Ce lien utilise une adresse IP associée aux réseaux privés, aux appareils locaux ou à d'autres environnements réseau non publics. Assurez-vous de reconnaître la destination prévue avant de l'ouvrir.",

  finding_local_hostname_title: "Nom d'hôte potentiellement local",
  finding_local_hostname_description: "Ce lien utilise un nom d'hôte couramment associé aux réseaux locaux ou privés plutôt qu'aux sites web publics ordinaires. Assurez-vous de reconnaître la destination prévue avant de l'ouvrir.",

  finding_unknown_tld_title: "Extension de domaine non reconnue",
  finding_unknown_tld_description: "L'extension de domaine ne figure pas dans la liste de référence locale de l'IANA. Cela peut indiquer une erreur de saisie, un domaine privé ou une adresse inhabituelle.",

  finding_punycode_title: "Nom de domaine internationalisé",
  finding_punycode_description: "L'adresse du site utilise le Punycode, un format standard permettant de représenter les noms de domaine internationalisés. Son utilisation est légitime, mais elle peut également servir à créer des adresses trompeuses.",

  finding_unusual_port_title: "Port de connexion inhabituel",
  finding_unusual_port_description: "Ce lien utilise un port qui n'est pas standard pour son protocole. Cela peut être légitime, mais cette pratique est moins courante pour les sites web publics ordinaires.",

  finding_shortened_url_title: "Lien raccourci",
  finding_shortened_url_description: "Ce lien utilise un service de raccourcissement de liens connu. Sa destination finale ne peut pas être déterminée à partir de l'adresse seule.",

  finding_external_redirect_title: "Redirection externe potentielle",
  finding_external_redirect_description: "Ce lien contient un paramètre pointant vers un autre domaine. Il pourrait vous rediriger vers un autre site web, mais son comportement réel ne peut pas être vérifié sans contacter le site web.",

  finding_cross_subdomain_redirect_title: "Redirection potentielle entre sous-domaines",
  finding_cross_subdomain_redirect_description: "Ce lien contient un paramètre pointant vers un autre nom d'hôte au sein du même domaine enregistrable. Cela peut être légitime, mais la destination n'est pas nécessairement contrôlée par la même organisation.",

  finding_nested_redirect_title: "Redirection imbriquée potentielle",
  finding_nested_redirect_description: "Ce lien contient une redirection potentielle à l'intérieur d'une autre redirection. Cela peut rendre sa destination finale plus difficile à identifier.",

  finding_sensitive_parameters_title: "Renseignements potentiellement confidentiels",
  finding_sensitive_parameters_description: "Ce lien contient des noms de paramètres couramment associés à des renseignements confidentiels, comme des mots de passe, des jetons d'accès ou des identifiants de session. Évitez de le partager.",

  finding_multiple_encoding_title: "Plusieurs couches d'encodage",
  finding_multiple_encoding_description: "Ce lien contient des éléments caractéristiques de plusieurs couches d'encodage. Cela peut rendre certaines parties de l'adresse plus difficiles à lire et à comprendre.",

  finding_backslashes_title: "Barres obliques inhabituelles",
  finding_backslashes_description: "Ce lien contient des barres obliques inversées. Les navigateurs peuvent interpréter ces caractères différemment de ce que laisse croire l'adresse originale.",

  finding_long_url_title: "Lien particulièrement long",
  finding_long_url_description: "Ce lien est particulièrement long, ce qui le rend plus difficile à examiner manuellement. Des renseignements importants pourraient passer inaperçus dans l'adresse.",

  finding_long_hostname_title: "Adresse de site particulièrement longue",
  finding_long_hostname_description: "L'adresse du site web est particulièrement longue. Les longues adresses peuvent rendre le véritable site plus difficile à reconnaître.",

  finding_misleading_subdomain_title: "Sous-domaine potentiellement trompeur",
  finding_misleading_subdomain_description: "L'adresse du site contient un nom de domaine connu dans ses sous-domaines. Cette technique peut être utilisée pour faire passer un site web sans lien avec ce domaine pour un site légitime.",

  finding_brand_impersonation_title: "Usurpation de marque potentielle",
  finding_brand_impersonation_description: "Ce nom de domaine contient le nom d'une marque connue, mais ne correspond pas aux domaines qui lui sont associés dans la liste de référence locale. Il pourrait s'agir d'une tentative d'imitation d'une organisation légitime.",

  finding_potential_ascii_homograph_title: "Imitation visuelle potentielle du domaine",
  finding_potential_ascii_homograph_description: "Ce nom de domaine utilise des caractères ou des combinaisons de caractères qui ressemblent visuellement au nom d'une marque connue. Cette technique peut être utilisée pour créer des adresses de sites web trompeuses.",

  finding_potential_unicode_homograph_title: "Imitation visuelle Unicode potentielle",
  finding_potential_unicode_homograph_description: "Le domaine contient des caractères Unicode qui ressemblent visuellement à une marque connue. Il pourrait s'agir d'une tentative d'usurpation d'un site web légitime.",

  finding_potential_typosquatting_title: "Imitation orthographique potentielle",
  finding_potential_typosquatting_description: "Ce nom de domaine ressemble fortement au nom d'une marque connue, avec une légère différence orthographique. Cette technique peut être utilisée pour tromper les utilisateurs qui ne remarquent pas cette différence.",

  finding_many_subdomains_title: "Nombreux sous-domaines",
  finding_many_subdomains_description: "L'adresse du site contient plusieurs sous-domaines. Cela peut rendre le véritable domaine plus difficile à identifier et servir à créer des adresses trompeuses.",

  finding_many_hyphens_title: "Nombreux tirets dans l'adresse du site",
  finding_many_hyphens_description: "L'adresse du site contient plusieurs tirets. Bien que les sites légitimes puissent en utiliser, ils peuvent également servir à imiter des noms de domaine familiers.",

  finding_many_encoded_characters_title: "Nombreux caractères encodés",
  finding_many_encoded_characters_description: "Ce lien contient plusieurs caractères encodés. L'encodage est normal dans les adresses web, mais il peut rendre leur contenu plus difficile à examiner.",

  finding_duplicate_parameters_title: "Paramètres de requête dupliqués",
  finding_duplicate_parameters_description: "Ce lien contient des noms de paramètres de requête répétés. Les sites web peuvent interpréter ces paramètres différemment, ce qui rend le comportement du lien plus difficile à prévoir.",

  finding_many_parameters_title: "Nombreux paramètres de requête",
  finding_many_parameters_description: "Ce lien contient un grand nombre de paramètres de requête. Cela peut rendre son contenu et son comportement prévu plus difficiles à comprendre.",

  finding_base64_content_title: "Contenu potentiellement encodé en Base64",
  finding_base64_content_description: "Ce lien contient du contenu qui semble être encodé en Base64. Cet encodage est légitime, mais peut également servir à dissimuler des renseignements dans un lien.",

  finding_suspicious_keywords_title: "Mots-clés potentiellement associés à l'hameçonnage",
  finding_suspicious_keywords_description: "Ce lien contient des mots couramment associés aux tentatives d'hameçonnage, comme la vérification de compte, les paiements ou les récompenses. Ces mots ne suffisent pas à eux seuls pour indiquer une fraude.",

  recommendations_title: "Que devriez-vous faire?",
  recommendation_verify_source: "Assurez-vous de faire confiance à la personne ou à l'organisation qui vous a envoyé ce lien.",
  recommendation_avoid_link: "N'ouvrez pas ce lien.",
  recommendation_avoid_personal_information: "Ne saisissez aucun mot de passe, renseignement bancaire ou autre renseignement personnel.",
  recommendation_visit_official_website: "Accédez directement au site web ou à l'application officielle de l'organisation plutôt que d'utiliser ce lien.",
  recommendation_contact_sender: "Contactez l'expéditeur par un moyen de communication fiable pour confirmer que le lien est légitime.",
  recommendation_when_in_doubt: "Si vous avez encore des doutes concernant ce lien, ne l'ouvrez pas.",
  recommendation_avoid_sharing_link: "Évitez de partager ce lien, car il pourrait contenir des renseignements confidentiels.",
  recommendation_avoid_embedded_credentials: "N'utilisez pas les identifiants intégrés au lien.",
  recommendation_avoid_executable_file: "Ne téléchargez ni n'exécutez le fichier référencé.",
  recommendation_verify_download: "Vérifiez la provenance et la légitimité du fichier avant de le télécharger.",
  recommendation_request_original_link: "Demandez à l'expéditeur le lien original, sans raccourcissement.",
  recommendation_verify_destination: "Vérifiez la destination prévue auprès d'une source fiable sans suivre le lien.",
  recommendation_use_secure_connection: "Utilisez une connexion HTTPS fiable avant de transmettre des renseignements confidentiels.",
  recommendation_verify_local_service: "Assurez-vous que l'adresse appartient à un service local que vous reconnaissez et auquel vous prévoyez d'accéder.",

  technical_title: "Détails techniques",
  technical_protocol: "Protocole",
  technical_hostname: "Nom d'hôte",
  technical_port: "Port de connexion",
  technical_hostname_label_count: "Composants du nom d'hôte",
  technical_path_segment_count: "Segments du chemin",
  technical_parameter_names: "Noms des paramètres de requête",
  technical_parameter_count: "Nombre de paramètres de requête",
  technical_has_fragment: "Présence d'un fragment",
  technical_url_length: "Longueur de l'URL",
  technical_ip_type: "Type d'adresse IP",
  technical_has_credentials: "Présence de renseignements de connexion",
  technical_encoded_character_count: "Caractères encodés",
  technical_has_unicode: "Présence de caractères Unicode",
  technical_yes: "Oui",
  technical_no: "Non",
  technical_none: "Aucun",
  technical_not_applicable: "Non applicable",
  technical_not_specified: "Non spécifié",
  technical_characters: "caractères",
  technical_unicode_hostname: "Nom d'hôte Unicode",
  technical_registrable_domain: "Domaine enregistrable",
  technical_public_suffix: "Suffixe public",
  technical_subdomains: "Sous-domaines",
  technical_subdomain_count: "Nombre de sous-domaines",
  technical_has_punycode: "Présence de Punycode",

  about_title: "À propos de FiasckOracle",
  about_description: "FiasckOracle est un outil gratuit conçu pour aider tout le monde à reconnaître les liens suspects et les fraudes potentielles en ligne, peu importe son niveau de connaissances techniques.",

  feature_simple_title: "Simple à utiliser",
  feature_simple_description: "Collez un lien et obtenez des explications claires ainsi que des conseils pratiques. Aucune connaissance technique requise.",
  feature_analysis_title: "Analyse détaillée",
  feature_analysis_description: "Identifiez les éléments suspects, les adresses trompeuses et les autres signes de danger potentiel.",
  feature_privacy_title: "Confidentialité avant tout",
  feature_privacy_description: "Tout est analysé directement sur votre appareil, sans contacter le site web ni transmettre votre lien à un service externe.",
  feature_free_title: "Gratuit pour tous",
  feature_free_description: "Aucun compte, aucun abonnement, aucune publicité et aucune limite d'utilisation.",

  limitations_title: "Comprendre les limites",
  limitations_description: "FiasckOracle analyse le lien lui-même, et non le site web vers lequel il mène. Un lien sans signe suspect peut tout de même mener à un site frauduleux ou dangereux. En cas de doute, évitez de l'ouvrir.",

  privacy_title: "Politique de confidentialité",
  privacy_description: "Le respect de votre vie privée est un principe fondamental de FiasckOracle.",
  privacy_analysis_title: "Analyse locale",
  privacy_analysis_description: "Tous les liens sont analysés directement dans votre navigateur. FiasckOracle ne transmet pas vos liens et ne contacte pas leurs destinations.",
  privacy_data_title: "Collecte de données",
  privacy_data_description: "FiasckOracle ne collecte aucun renseignement personnel, ne conserve aucun historique des analyses et n'utilise aucune technologie publicitaire ou de suivi. Aucun compte n'est requis.",
  privacy_storage_title: "Préférences locales",
  privacy_storage_description: "Votre préférence linguistique peut être enregistrée localement dans votre navigateur afin d'améliorer votre expérience.",
  privacy_hosting_title: "Hébergement",
  privacy_hosting_description: "FiasckOracle est hébergé sur GitHub Pages et utilise Cloudflare pour ses services réseau et de sécurité. Ces fournisseurs peuvent recueillir des renseignements techniques conformément à leurs politiques de confidentialité respectives.",

  legal_title: "Mentions légales",
  legal_description: "Prenez connaissance des conditions d'utilisation et des limites de FiasckOracle.",
  legal_usage_title: "Conditions d'utilisation",
  legal_usage_description: "FiasckOracle est un outil gratuit fourni à des fins informatives et préventives. Il ne remplace pas les conseils d'un professionnel en cybersécurité.",
  legal_limitations_title: "Limites de l'analyse",
  legal_limitations_description: "Les résultats reposent sur des règles de détection prédéfinies et des données de référence locales qui peuvent devenir désuètes. Des faux positifs et des faux négatifs sont possibles. Un faible niveau de risque ne garantit pas qu'un site web est sécuritaire.",
  legal_liability_title: "Limitation de responsabilité",
  legal_liability_description: "FiasckOracle est fourni tel quel, sans garantie d'exactitude ou de fiabilité. Les utilisateurs demeurent responsables de leurs décisions. Dans les limites permises par la législation applicable, Fiascko ne peut être tenu responsable des dommages résultant de l'utilisation de cet outil.",
  legal_ownership_title: "Propriété intellectuelle",
  legal_ownership_description: "FiasckOracle est développé par Fiascko. L'utilisation, la modification et la distribution de son code source sont soumises aux conditions de la licence du projet.",

  footer_rights: "Tous droits réservés.",
  footer_privacy: "Politique de confidentialité",
  footer_legal: "Mentions légales",
  back_to_home: "Retour à l'accueil",
  back_to_top: "Retour en haut de page",
};
