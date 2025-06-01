/**
 * PhishingAnalyzer.gs - Core business logic for analyzing emails for phishing indicators.
 * Focuses specifically on phishing detection logic (extraction has been moved to EmailExtractor.gs).
 * Enhanced with AI model integration while maintaining compatibility with rule-based approach.
 */
var PhishingAnalyzer = PhishingAnalyzer || {};

/**
 * Analyzes an email for phishing indicators using the extracted email data.
 * @param {Object} message - The Gmail message object to analyze.
 * @return {Object} Phishing scan result data.
 */
PhishingAnalyzer.analyzeEmail = function(message) {
  try {
    // Extract data from the email message
    var emailData = EmailExtractor.extractEmailData(message);
    var result = null;
    var detectionMethod = 'unknown';
    
    // First try to use ML-based analysis if available
    if (typeof MLIntegration !== 'undefined' && MLIntegration.config && MLIntegration.config.enabled) {
      try {
        // Attempt primary ML analysis
        result = MLIntegration.analyzePrimaryWithML(emailData);
        if (result) {
          detectionMethod = 'ml';
          if (MLIntegration.config.debug) {
            console.log("Used ML as primary detection method for message: " + emailData.messageId);
          }
        }
      } catch (mlError) {
        console.error("Error in ML analysis: " + mlError + ". Falling back to rule-based analysis.");
        // ML failed, will fall back to rule-based
      }
    }
    
    // If ML analysis wasn't available or failed, use rule-based as fallback
    if (!result) {
      result = PhishingAnalyzer.analyzeEmailData(emailData);
      detectionMethod = 'rule';
      if (typeof MLIntegration !== 'undefined' && MLIntegration.config && MLIntegration.config.debug) {
        console.log("Used rule-based as primary detection method for message: " + emailData.messageId);
      }
      
      // If ML is available but wasn't used as primary, still try to enhance rule-based result
      if (typeof MLIntegration !== 'undefined' && MLIntegration.config && MLIntegration.config.enabled) {
        try {
          result = MLIntegration.enhanceWithMlAnalysis(emailData, result);
          detectionMethod = 'rule+ml';
        } catch (enhanceError) {
          console.error("Error enhancing rule-based result with ML: " + enhanceError);
          // Keep the rule-based result unchanged
        }
      }
    }
    
    // Add detection method information to the result
    result.detectionMethod = detectionMethod;
    
    return result;
  } catch (error) {
    console.error("Error in PhishingAnalyzer.analyzeEmail: " + error);
    return PhishingAnalyzer.generateErrorResult(message.getId(), error);
  }
};

/**
 * Analyzes the extracted email data for phishing indicators.
 * @param {Object} emailData - The extracted email data from EmailExtractor.
 * @return {Object} Phishing scan result data.
 */
PhishingAnalyzer.analyzeEmailData = function(emailData) {
  // Identify suspicious links
  var suspiciousLinks = PhishingAnalyzer.identifySuspiciousLinks(emailData.links);
  
  // Analyze email content
  var contentAnalysis = PhishingAnalyzer.analyzeContent(emailData.subject, emailData.body);
  
  // Check for suspicious attachments
  var attachmentAnalysis = PhishingAnalyzer.analyzeAttachments(emailData.attachments || []);
  
  // Calculate risk score and level
  var riskAssessment = PhishingAnalyzer.calculateRisk(
    suspiciousLinks, 
    emailData.authentication, 
    contentAnalysis,
    attachmentAnalysis
  );
  
  // Determine sender reputation
  var senderReputation = PhishingAnalyzer.evaluateSenderReputation(
    emailData.senderDomain, 
    emailData.authentication, 
    suspiciousLinks, 
    contentAnalysis
  );
  
  // Build and return result
  return {
    messageId: emailData.messageId,
    riskLevel: riskAssessment.riskLevel,
    score: riskAssessment.score,
    senderReputation: senderReputation,
    linkAnalysis: {
      count: emailData.links.length,
      suspiciousCount: suspiciousLinks.length,
      suspiciousLinks: suspiciousLinks
    },
    contentAnalysis: contentAnalysis,
    attachmentAnalysis: attachmentAnalysis,
    authentication: emailData.authentication,
    summary: riskAssessment.summary,
    riskFactors: riskAssessment.riskFactors
  };
};

/**
 * Identifies suspicious links from a list of URLs.
 * @param {Array} links - Array of URLs to check.
 * @return {Array} Array of suspicious links.
 */
PhishingAnalyzer.identifySuspiciousLinks = function(links) {
  var suspiciousLinks = [];
  for (var i = 0; i < links.length; i++) {
    var link = links[i];
    // Check for IP address URLs (often suspicious)
    if (link.match(/https?:\/\/\d+\.\d+\.\d+\.\d+/)) {
      suspiciousLinks.push(link);
      continue;
    }
    
    // Check for misleading URLs (text says one domain but links to another)
    if (link.includes("url=") || link.includes("redirect=")) {
      suspiciousLinks.push(link);
      continue;
    }
    
    // Check for short URLs (potentially hiding real destination)
    if (link.match(/https?:\/\/(?:bit\.ly|goo\.gl|tinyurl\.com|t\.co)/i)) {
      suspiciousLinks.push(link);
      continue;
    }
    
    // Check for suspicious TLDs often used in phishing
    if (link.match(/\.(xyz|top|club|pw|tk|ml|ga|cf|gq)(\?|\/|$)/i)) {
      suspiciousLinks.push(link);
      continue;
    }
    
    // Check for lookalike domains (e.g., paypa1.com instead of paypal.com)
    // This is a basic implementation - would need improvement for real-world use
    var commonMisspellings = [
      { real: "paypal", fake: /paypa[l1]/ },
      { real: "google", fake: /go+gle/ },
      { real: "microsoft", fake: /micro[s5][o0]ft/ },
      { real: "apple", fake: /ap+[l1]e/ },
      { real: "amazon", fake: /am[a@]z[o0]n/ },
      { real: "netflix", fake: /net[f]?[l1]ix/ }
    ];
    
    for (var j = 0; j < commonMisspellings.length; j++) {
      if (link.match(commonMisspellings[j].fake) && 
          !link.includes(commonMisspellings[j].real)) {
        suspiciousLinks.push(link);
        break;
      }
    }
  }
  return suspiciousLinks;
};

/**
 * Analyzes email content for phishing indicators.
 * @param {string} subject - The email subject.
 * @param {string} body - The email body text.
 * @return {Object} Content analysis results.
 */
PhishingAnalyzer.analyzeContent = function(subject, body) {
  // Check content for urgent language
  var urgencyPhrases = [
    "urgent", "immediate", "action required", "act now", "immediately",
    "deadline", "expire", "validate", "verify", "authorize", "right now",
    "alert", "attention", "important", "suspended", "disabled", "locked"
  ];
  
  var urgencyDetected = false;
  for (var i = 0; i < urgencyPhrases.length; i++) {
    if (body.toLowerCase().includes(urgencyPhrases[i]) || 
        subject.toLowerCase().includes(urgencyPhrases[i])) {
      urgencyDetected = true;
      break;
    }
  }
  
  // Check for sensitive information requests
  var sensitiveInfoPhrases = [
    "password", "credit card", "update your account", "verify your account",
    "bank account", "ssn", "social security", "credentials", "login", 
    "username", "personal details", "payment information", "update payment",
    "confirm your identity", "verify your identity", "your account has been"
  ];
  
  var sensitiveInfoRequest = false;
  for (var i = 0; i < sensitiveInfoPhrases.length; i++) {
    if (body.toLowerCase().includes(sensitiveInfoPhrases[i])) {
      sensitiveInfoRequest = true;
      break;
    }
  }
  
  // Check for fear or threat language
  var fearPhrases = [
    "unauthorized", "suspicious", "unusual activity", "security alert",
    "breach", "hacked", "compromised", "fraud", "illegal", "criminal",
    "terminate", "close your account", "cancel your account", "suspended"
  ];
  
  var fearLanguageDetected = false;
  for (var i = 0; i < fearPhrases.length; i++) {
    if (body.toLowerCase().includes(fearPhrases[i]) || 
        subject.toLowerCase().includes(fearPhrases[i])) {
      fearLanguageDetected = true;
      break;
    }
  }
  
  // Check for grammar issues (very basic check)
  var grammarIssues = 0;
  var grammarChecks = [
    { pattern: /\s{2,}/, issue: "multiple spaces" },
    { pattern: /[A-Z]{5,}/, issue: "excessive caps" },
    { pattern: /!{2,}/, issue: "multiple exclamation marks" },
    { pattern: /\b[tT]he\s+[tT]he\b/, issue: "repeated words" },
    { pattern: /\bto\s+to\b/, issue: "repeated words" },
    { pattern: /\ba\s+a\b/, issue: "repeated words" }
  ];
  
  for (var i = 0; i < grammarChecks.length; i++) {
    if (body.match(grammarChecks[i].pattern)) {
      grammarIssues++;
    }
  }
  
  // Check for mismatched sender name and email domain
  // This is a placeholder - real implementation would need to check display name against domain
  var mismatchedSender = false;
  
  return {
    urgencyDetected: urgencyDetected,
    fearLanguageDetected: fearLanguageDetected,
    grammarIssues: grammarIssues,
    sensitiveInfoRequest: sensitiveInfoRequest,
    mismatchedSender: mismatchedSender
  };
};

/**
 * Analyzes attachments for potential security risks.
 * @param {Array} attachments - List of attachment objects from EmailExtractor.
 * @return {Object} Attachment analysis results.
 */
PhishingAnalyzer.analyzeAttachments = function(attachments) {
  var suspiciousExtensions = [
    'exe', 'bat', 'cmd', 'msi', 'vbs', 'js', 'jar', 'jse', 'ps1', 'scr', 
    'hta', 'com', 'pif', 'wsf', 'lnk'
  ];
  
  var dangerousAttachments = [];
  
  for (var i = 0; i < attachments.length; i++) {
    var attachment = attachments[i];
    var extension = attachment.extension;
    
    if (suspiciousExtensions.indexOf(extension) !== -1) {
      dangerousAttachments.push(attachment.name);
    }
  }
  
  return {
    count: attachments.length,
    suspiciousCount: dangerousAttachments.length,
    suspiciousAttachments: dangerousAttachments
  };
};

/**
 * Calculates risk score and risk level based on analysis results.
 * @param {Array} suspiciousLinks - Array of suspicious links found.
 * @param {Object} authentication - Authentication check results.
 * @param {Object} contentAnalysis - Content analysis results.
 * @param {Object} attachmentAnalysis - Attachment analysis results.
 * @return {Object} Risk assessment with score, level, and summary.
 */
PhishingAnalyzer.calculateRisk = function(suspiciousLinks, authentication, contentAnalysis, attachmentAnalysis) {
  var score = 100; // Start at 100, deduct for issues
  var riskFactors = [];
  
  // Deduct for suspicious links
  if (suspiciousLinks.length > 0) {
    score -= (suspiciousLinks.length * 15);
    riskFactors.push("Suspicious links detected");
  }
  
  // Deduct for authentication failures
  if (!authentication.dkim) {
    score -= 10;
    riskFactors.push("DKIM authentication failed");
  }
  if (!authentication.spf) {
    score -= 10;
    riskFactors.push("SPF authentication failed");
  }
  if (!authentication.dmarc) {
    score -= 10;
    riskFactors.push("DMARC authentication failed");
  }
  
  // Deduct for urgent language
  if (contentAnalysis.urgencyDetected) {
    score -= 10;
    riskFactors.push("Urgent language detected");
  }
  
  // Deduct for fear language
  if (contentAnalysis.fearLanguageDetected) {
    score -= 10;
    riskFactors.push("Fear or threat language detected");
  }
  
  // Deduct for sensitive info requests
  if (contentAnalysis.sensitiveInfoRequest) {
    score -= 25;
    riskFactors.push("Requesting sensitive information");
  }
  
  // Deduct for grammar issues
  if (contentAnalysis.grammarIssues > 0) {
    score -= (contentAnalysis.grammarIssues * 5);
    riskFactors.push("Grammar/formatting issues");
  }
  
  // Deduct for mismatched sender
  if (contentAnalysis.mismatchedSender) {
    score -= 15;
    riskFactors.push("Mismatched sender name and domain");
  }
  
  // Deduct for suspicious attachments
  if (attachmentAnalysis && attachmentAnalysis.suspiciousCount > 0) {
    score -= (attachmentAnalysis.suspiciousCount * 20);
    riskFactors.push("Suspicious attachment types");
  }
  
  // Ensure score is between 0-100
  score = Math.max(0, Math.min(100, Math.round(score)));
  
  // Determine risk level based on score
  var riskLevel;
  if (score >= 90) {
    riskLevel = 'safe';
  } else if (score >= 70) {
    riskLevel = 'low';
  } else if (score >= 40) {
    riskLevel = 'medium';
  } else {
    riskLevel = 'high';
  }
  
  // Generate summary
  var summary;
  if (riskLevel === 'safe') {
    summary = 'Looks like a legitimate email from a trusted source.';
  } else if (riskLevel === 'low') {
    summary = 'Generally seems safe, but has minor concerns: ' + riskFactors.join(", ") + '.';
  } else if (riskLevel === 'medium') {
    summary = 'Has concerning elements that could indicate phishing: ' + riskFactors.join(", ") + '.';
  } else {
    summary = 'High probability of being a phishing attempt. Major red flags: ' + riskFactors.join(", ") + '.';
  }
  
  return {
    score: score,
    riskLevel: riskLevel,
    summary: summary,
    riskFactors: riskFactors
  };
};

/**
 * Evaluates sender reputation based on domain and other factors.
 * @param {string} senderDomain - The sender's email domain.
 * @param {Object} authentication - Authentication check results.
 * @param {Array} suspiciousLinks - Array of suspicious links found.
 * @param {Object} contentAnalysis - Content analysis results.
 * @return {string} Reputation level (good, neutral, poor, unknown).
 */
PhishingAnalyzer.evaluateSenderReputation = function(senderDomain, authentication, suspiciousLinks, contentAnalysis) {
  var senderReputation = 'unknown';
  // Some basic domain reputation checking (could be expanded with actual reputation database)
  var goodDomains = ['gmail.com', 'yahoo.com', 'outlook.com', 'hotmail.com', 'aol.com', 'icloud.com'];
  if (goodDomains.some(function(domain) { return senderDomain.endsWith(domain); })) {
    senderReputation = 'neutral'; // Common domains start as neutral
    
    // If authentication passes, upgrade to good
    if (authentication.dkim && authentication.spf && authentication.dmarc) {
      senderReputation = 'good';
    }
  } else if (suspiciousLinks.length > 1 || contentAnalysis.sensitiveInfoRequest) {
    senderReputation = 'poor';
  } else if (authentication.dkim && authentication.spf && authentication.dmarc) {
    senderReputation = 'neutral';
  }
  
  return senderReputation;
};

/**
 * Generates an error result when analysis fails.
 * @param {string} messageId - The message ID that failed analysis.
 * @param {Error} error - The error that occurred.
 * @return {Object} A default "unknown" risk result.
 */
PhishingAnalyzer.generateErrorResult = function(messageId, error) {
  return {
    messageId: messageId,
    riskLevel: 'unknown',
    score: null,
    summary: "Unable to analyze this email: " + error,
    senderReputation: 'unknown',
    linkAnalysis: { count: 0, suspiciousCount: 0, suspiciousLinks: [] },
    contentAnalysis: { urgencyDetected: false, grammarIssues: 0, sensitiveInfoRequest: false },
    authentication: { dkim: false, spf: false, dmarc: false }
  };
};