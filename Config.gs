/**
 * Config.gs - Centralized configuration management for the Phishing Detector Add-on.
 * Uses PropertiesService to store and retrieve settings, allowing for dynamic updates
 * without code changes.
 */
var Config = Config || {};

/**
 * Default configuration values.
 */
Config.DEFAULTS = {
  // ML Model API Endpoint
  API_ENDPOINT: "https://phishing-detector-26526445448.australia-southeast2.run.app",
  
  // Feature Toggles
  ENABLE_ML: true,
  ENABLE_CACHE: true,
  DEBUG_MODE: false,
  
  // Thresholds
  CONFIDENCE_THRESHOLD_HIGH: 0.85,
  CONFIDENCE_THRESHOLD_MEDIUM: 0.65,
  
  // Timeouts & Limits
  API_TIMEOUT_MS: 10000,
  API_RETRIES: 2,
  CACHE_DURATION_MS: 600000, // 10 minutes
  MAX_EMAIL_SIZE_BYTES: 100000
};

/**
 * Detection rules configuration.
 * Centralized lists of keywords, domains, and extensions for phishing analysis.
 */
Config.RULES = {
  // Urgent language keywords
  URGENCY_PHRASES: [
    "urgent", "immediate", "action required", "act now", "immediately",
    "deadline", "expire", "validate", "verify", "authorize", "right now",
    "alert", "attention", "important", "suspended", "disabled", "locked"
  ],
  
  // Sensitive info request keywords
  SENSITIVE_INFO_PHRASES: [
    "password", "credit card", "update your account", "verify your account",
    "bank account", "ssn", "social security", "credentials", "login", 
    "username", "personal details", "payment information", "update payment",
    "confirm your identity", "verify your identity", "your account has been"
  ],
  
  // Fear or threat language keywords
  FEAR_PHRASES: [
    "unauthorized", "suspicious", "unusual activity", "security alert",
    "breach", "hacked", "compromised", "fraud", "illegal", "criminal",
    "terminate", "close your account", "cancel your account", "suspended"
  ],
  
  // Commonly spoofed or trusted domains
  GOOD_DOMAINS: [
    'gmail.com', 'yahoo.com', 'outlook.com', 'hotmail.com', 'aol.com', 'icloud.com', 'google.com'
  ],
  
  // Suspicious Top-Level Domains (TLDs)
  SUSPICIOUS_TLDS: [
    'xyz', 'top', 'club', 'pw', 'tk', 'ml', 'ga', 'cf', 'gq', 'zip', 'mov'
  ],
  
  // Suspicious file extensions for attachments
  SUSPICIOUS_EXTENSIONS: [
    'exe', 'bat', 'cmd', 'msi', 'vbs', 'js', 'jar', 'jse', 'ps1', 'scr', 
    'hta', 'com', 'pif', 'wsf', 'lnk', 'iso', 'img'
  ],
  
  // Common misspellings for typo-squatting detection
  COMMON_MISSPELLINGS: [
    { real: "paypal", fake: /paypa[l1]/ },
    { real: "google", fake: /go+gle/ },
    { real: "microsoft", fake: /micro[s5][o0]ft/ },
    { real: "apple", fake: /ap+[l1]e/ },
    { real: "amazon", fake: /am[a@]z[o0]n/ },
    { real: "netflix", fake: /net[f]?[l1]ix/ }
  ]
};

/**
 * Keys used for PropertiesService.
 */
Config.KEYS = {
  API_ENDPOINT: "PD_API_ENDPOINT",
  ENABLE_ML: "PD_ENABLE_ML",
  DEBUG_MODE: "PD_DEBUG_MODE"
};

/**
 * Gets the configured API endpoint.
 * @return {string} The API endpoint URL.
 */
Config.getApiEndpoint = function() {
  var userProperties = PropertiesService.getUserProperties();
  var savedEndpoint = userProperties.getProperty(Config.KEYS.API_ENDPOINT);
  return savedEndpoint || Config.DEFAULTS.API_ENDPOINT;
};

/**
 * Sets the API endpoint.
 * @param {string} url - The new API endpoint URL.
 */
Config.setApiEndpoint = function(url) {
  var userProperties = PropertiesService.getUserProperties();
  userProperties.setProperty(Config.KEYS.API_ENDPOINT, url);
};

/**
 * Checks if ML features are enabled.
 * @return {boolean} True if enabled, false otherwise.
 */
Config.isMlEnabled = function() {
  var userProperties = PropertiesService.getUserProperties();
  var saved = userProperties.getProperty(Config.KEYS.ENABLE_ML);
  if (saved === null) return Config.DEFAULTS.ENABLE_ML;
  return saved === 'true';
};

/**
 * Toggles ML features.
 * @param {boolean} enabled - True to enable, false to disable.
 */
Config.setMlEnabled = function(enabled) {
  var userProperties = PropertiesService.getUserProperties();
  userProperties.setProperty(Config.KEYS.ENABLE_ML, String(enabled));
};

/**
 * Checks if debug mode is enabled.
 * @return {boolean} True if enabled.
 */
Config.isDebugMode = function() {
  var userProperties = PropertiesService.getUserProperties();
  var saved = userProperties.getProperty(Config.KEYS.DEBUG_MODE);
  if (saved === null) return Config.DEFAULTS.DEBUG_MODE;
  return saved === 'true';
};

/**
 * Resets all configuration to defaults.
 */
Config.resetToDefaults = function() {
  var userProperties = PropertiesService.getUserProperties();
  userProperties.deleteProperty(Config.KEYS.API_ENDPOINT);
  userProperties.deleteProperty(Config.KEYS.ENABLE_ML);
  userProperties.deleteProperty(Config.KEYS.DEBUG_MODE);
};
