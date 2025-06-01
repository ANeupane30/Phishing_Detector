/**
 * MLIntegration.gs - Enhanced ML model integration for primary phishing detection.
 * Optimized to use ML as the first line of defense, with improved text processing.
 */
var MLIntegration = MLIntegration || {};

/**
 * Configuration for the ML model API
 */
MLIntegration.config = {
  // API endpoint for the model deployed on Google Cloud Run
  apiEndpoint: "https://phishing-detector-26526445448.australia-southeast2.run.app",
  // Whether to enable ML-based analysis (can be toggled for testing)
  enabled: true,
  // Minimum confidence threshold to consider ML prediction reliable as primary detector
  confidenceThreshold: {
    "legitimate_email": 0.65,  // Higher confidence needed to declare safe
    "legitimate_url": 0.65,    // Higher confidence for URLs marked safe
    "phishing_url": 0.80,      // Lower threshold to flag potential phishing
    "phishing_url_alt": 0.80,  // Same lower threshold for alt phishing category
    "default": 0.70            // Default threshold
  },
  // Maximum email size to send to ML model (to avoid large payloads)
  maxEmailSizeBytes: 100000,
  // How much to weigh ML predictions vs rule-based analysis (1.0 = equal weight)
  mlWeight: 1.5,  // Increased to give ML more weight
  // Whether to include URLs in the ML model input
  includeUrls: true,
  // Whether to log detailed debug information
  debug: false,
  // Timeout for API calls in milliseconds
  apiTimeoutMs: 10000,
  // Number of retries for failed API calls
  apiRetries: 2,  // Increased retries
  // Categories mapped from ML model predictions to risk levels
  categoryMapping: {
    "legitimate_email": "safe",
    "legitimate_url": "low",
    "phishing_url": "high",
    "phishing_url_alt": "high"
  },
  // In-memory cache for ML results
  cacheEnabled: true,
  // Cache duration in milliseconds (10 minutes)
  cacheDuration: 10 * 60 * 1000,
  // Maximum entries in the cache
  cacheMaxEntries: 100
};

// Simple in-memory cache for ML prediction results
MLIntegration.cache = {
  entries: {},
  timestamps: {},
  keys: []
};

/**
 * Performs primary analysis using the ML model and generates a complete result.
 * @param {Object} emailData - The extracted email data.
 * @return {Object} Complete phishing scan result or null if ML analysis cannot be used.
 */
MLIntegration.analyzePrimaryWithML = function(emailData) {
  try {
    // Check if ML integration is enabled
    if (!MLIntegration.config.enabled) {
      if (MLIntegration.config.debug) {
        console.log("ML integration disabled, skipping primary ML analysis");
      }
      return null;
    }
    
    // Check for cached result first
    var cachedResult = MLIntegration.getCachedResult(emailData.messageId);
    if (cachedResult) {
      return cachedResult;
    }
    
    // Get prediction from ML model
    var mlPrediction = MLIntegration.getMlPrediction(emailData);
    
    // If ML prediction failed, return null to trigger rule-based fallback
    if (!mlPrediction) {
      return null;
    }
    
    // Check if prediction meets confidence threshold for its category
    var category = mlPrediction.prediction;
    var threshold = MLIntegration.config.confidenceThreshold[category] || 
                   MLIntegration.config.confidenceThreshold.default;
    
    if (mlPrediction.confidence < threshold) {
      if (MLIntegration.config.debug) {
        console.log("ML prediction confidence " + mlPrediction.confidence + 
                   " below threshold " + threshold + " for category " + category + 
                   ". Falling back to rule-based.");
      }
      return null;
    }
    
    // Generate a complete analysis result based on ML prediction
    var result = MLIntegration.generateResultFromML(emailData, mlPrediction);
    
    // Cache the result
    if (MLIntegration.config.cacheEnabled) {
      MLIntegration.cacheResult(emailData.messageId, result);
    }
    
    return result;
  } catch (error) {
    console.error("Error in analyzePrimaryWithML: " + error);
    return null;
  }
};

/**
 * Generates a complete phishing analysis result based on ML prediction.
 * @param {Object} emailData - The extracted email data.
 * @param {Object} mlPrediction - The ML model prediction.
 * @return {Object} Complete phishing scan result.
 */
MLIntegration.generateResultFromML = function(emailData, mlPrediction) {
  // Map ML category to risk level
  var riskLevel = MLIntegration.config.categoryMapping[mlPrediction.prediction] || "medium";
  
  // Calculate a score from 0-100 based on the ML prediction
  var score = 100;
  
  if (mlPrediction.prediction.includes("phishing")) {
    // For phishing predictions, lower score based on confidence
    score = Math.max(0, Math.round(100 - (mlPrediction.confidence * 100)));
  } else {
    // For legitimate predictions, keep score high
    var pConfidence = mlPrediction.allProbabilities ? 
                     (mlPrediction.allProbabilities["phishing_url"] || 0) + 
                     (mlPrediction.allProbabilities["phishing_url_alt"] || 0) : 0;
    
    // Small deduction for any phishing probability
    score = Math.max(70, Math.round(100 - (pConfidence * 100)));
  }
  
  // Generate risk factors based on prediction
  var riskFactors = [];
  
  // Check for suspicious links (from rule-based system)
  var suspiciousLinks = PhishingAnalyzer.identifySuspiciousLinks(emailData.links);
  
  // Analyze content using rule-based system to extract additional risk factors
  var contentAnalysis = PhishingAnalyzer.analyzeContent(emailData.subject, emailData.body);
  
  // Check for suspicious attachments
  var attachmentAnalysis = PhishingAnalyzer.analyzeAttachments(emailData.attachments || []);
  
  if (mlPrediction.prediction.includes("phishing")) {
    riskFactors.push("AI model detected phishing indicators");
    
    if (suspiciousLinks.length > 0) {
      riskFactors.push("Suspicious links detected");
    }
    
    if (contentAnalysis.urgencyDetected) {
      riskFactors.push("Urgent language detected");
    }
    if (contentAnalysis.sensitiveInfoRequest) {
      riskFactors.push("Requesting sensitive information");
    }
    if (contentAnalysis.fearLanguageDetected) {
      riskFactors.push("Fear or threat language detected");
    }
    
    if (attachmentAnalysis && attachmentAnalysis.suspiciousCount > 0) {
      riskFactors.push("Suspicious attachment types");
    }
  }
  
  // Generate summary based on risk level
  var summary;
  if (riskLevel === "safe") {
    summary = "AI analysis indicates this is a legitimate email with high confidence.";
  } else if (riskLevel === "low") {
    summary = "AI analysis suggests this is mostly safe, but exercise caution with any links or attachments.";
  } else if (riskLevel === "medium") {
    summary = "AI model detected some concerning patterns that could indicate phishing: " + 
              riskFactors.join(", ") + ".";
  } else {
    summary = "AI analysis indicates high probability of phishing. Major red flags: " + 
              riskFactors.join(", ") + ".";
  }
  
  // Build the result object to match the expected format
  var result = {
    messageId: emailData.messageId,
    riskLevel: riskLevel,
    score: score,
    senderReputation: MLIntegration.deriveSenderReputation(emailData, mlPrediction),
    linkAnalysis: {
      count: emailData.links.length,
      suspiciousCount: suspiciousLinks ? suspiciousLinks.length : 0,
      suspiciousLinks: suspiciousLinks || []
    },
    contentAnalysis: contentAnalysis || {
      urgencyDetected: false,
      fearLanguageDetected: false,
      grammarIssues: 0,
      sensitiveInfoRequest: false,
      mismatchedSender: false
    },
    attachmentAnalysis: attachmentAnalysis || {
      count: emailData.attachments ? emailData.attachments.length : 0,
      suspiciousCount: 0,
      suspiciousAttachments: []
    },
    authentication: emailData.authentication,
    summary: summary,
    riskFactors: riskFactors,
    mlAnalysis: {
      prediction: mlPrediction.prediction,
      confidence: mlPrediction.confidence,
      influenced: true,
      primary: true
    }
  };
  
  return result;
};

/**
 * Derives sender reputation based on ML prediction and email data.
 * @param {Object} emailData - The extracted email data.
 * @param {Object} mlPrediction - The ML model prediction.
 * @return {string} Reputation level (good, neutral, poor, unknown).
 */
MLIntegration.deriveSenderReputation = function(emailData, mlPrediction) {
  // Check authentication first
  var allAuthPass = emailData.authentication && 
                   emailData.authentication.dkim && 
                   emailData.authentication.spf && 
                   emailData.authentication.dmarc;
  
  // If prediction is phishing with high confidence, reputation is poor
  if (mlPrediction.prediction.includes("phishing") && mlPrediction.confidence > 0.85) {
    return "poor";
  }
  
  // If prediction is legitimate with high confidence and auth passes, reputation is good
  if (mlPrediction.prediction.includes("legitimate") && mlPrediction.confidence > 0.9 && allAuthPass) {
    return "good";
  }
  
  // If prediction is legitimate with high confidence but auth fails, reputation is neutral
  if (mlPrediction.prediction.includes("legitimate") && mlPrediction.confidence > 0.9) {
    return "neutral";
  }
  
  // Default to using the rule-based reputation evaluation
  return PhishingAnalyzer.evaluateSenderReputation(
    emailData.senderDomain,
    emailData.authentication,
    PhishingAnalyzer.identifySuspiciousLinks(emailData.links),
    PhishingAnalyzer.analyzeContent(emailData.subject, emailData.body)
  );
};

/**
 * Optimized email text preparation for ML analysis.
 * @param {Object} emailData - The extracted email data.
 * @return {string} Formatted email text for ML prediction.
 */
MLIntegration.prepareEmailText = function(emailData) {
  // Start with the most important content first to ensure it fits within token limits
  var emailText = "";
  
  // Add subject as highest priority since it often contains key phishing indicators
  if (emailData.subject) {
    emailText += "Subject: " + emailData.subject.trim() + "\n\n";
  }
  
  // Extract sender information
  if (emailData.sender) {
    var senderMatch = emailData.sender.match(/([^<]+)?<?([^>]*)>?/);
    var senderName = senderMatch && senderMatch[1] ? senderMatch[1].trim() : "";
    var senderEmail = senderMatch && senderMatch[2] ? senderMatch[2].trim() : emailData.sender;
    
    emailText += "From: " + (senderName ? senderName + " <" + senderEmail + ">" : senderEmail) + "\n";
  }
  
  // Add recipient info
  if (emailData.to) {
    emailText += "To: " + emailData.to + "\n";
  }
  
  // Add email body, but ensure we don't exceed DistilBERT's token limit
  // DistilBERT has ~512 token limit, roughly 350-400 words
  if (emailData.body) {
    // Focus on the first part of the email body where phishing content is most likely
    var bodyText = emailData.body;
    
    // Clean up the body text
    bodyText = bodyText
      .replace(/\n{3,}/g, "\n\n")  // Replace excessive newlines
      .replace(/\s{3,}/g, " ")     // Replace excessive spaces
      .trim();
    
    // Extract roughly the first 1500 characters (approx 300 words) of the body
    // This ensures we're within DistilBERT's token limit while focusing on most relevant content
    var maxLength = 1500;
    if (bodyText.length > maxLength) {
      bodyText = bodyText.substring(0, maxLength) + "...";
    }
    
    emailText += "\n" + bodyText;
  }
  
  // Include the most suspicious links (up to 3) if there are any
  if (MLIntegration.config.includeUrls && emailData.links && emailData.links.length > 0) {
    var suspiciousLinks = PhishingAnalyzer.identifySuspiciousLinks(emailData.links);
    
    if (suspiciousLinks.length > 0) {
      emailText += "\n\nSuspicious Links:\n";
      // Only include up to 3 suspicious links to save tokens
      for (var i = 0; i < Math.min(suspiciousLinks.length, 3); i++) {
        emailText += suspiciousLinks[i] + "\n";
      }
    } else if (emailData.links.length > 0) {
      // Include a few regular links if no suspicious ones found
      emailText += "\n\nLinks:\n";
      for (var i = 0; i < Math.min(emailData.links.length, 2); i++) {
        emailText += emailData.links[i] + "\n";
      }
    }
  }
  
  return emailText;
};

/**
 * Gets prediction from the ML model with caching and exponential backoff.
 * @param {Object} emailData - The extracted email data.
 * @return {Object} ML prediction result or null if prediction failed.
 */
MLIntegration.getMlPrediction = function(emailData) {
  try {
    if (MLIntegration.config.debug) {
      console.log("Starting ML prediction for message ID: " + emailData.messageId);
    }
    
    // Check cache first
    var cachedPrediction = MLIntegration.getCachedPrediction(emailData.messageId);
    if (cachedPrediction) {
      return cachedPrediction;
    }
    
    // Prepare email text optimized for ML analysis
    var emailText = MLIntegration.prepareEmailText(emailData);
    
    // Ensure we don't exceed max size
    if (emailText.length > MLIntegration.config.maxEmailSizeBytes) {
      emailText = emailText.substring(0, MLIntegration.config.maxEmailSizeBytes);
    }
    
    // Prepare payload for API call
    var payload = JSON.stringify({
      "instances": [emailText]
    });
    
    // Make the API call to the ML service with exponential backoff retry
    var response = null;
    var apiError = null;
    var maxRetryTime = 2000; // 2 seconds max wait
    
    if (!MLIntegration.config.apiEndpoint || 
        MLIntegration.config.apiEndpoint === "YOUR_CLOUD_RUN_ENDPOINT_URL") {
      if (MLIntegration.config.debug) {
        console.log("No API endpoint configured, using mock prediction");
      }
      return MLIntegration.getMockPrediction(emailData);
    }
    
    for (var attempt = 0; attempt <= MLIntegration.config.apiRetries; attempt++) {
      try {
        if (attempt > 0) {
          // Calculate exponential backoff time with jitter
          var waitTime = Math.min(maxRetryTime, Math.pow(2, attempt - 1) * 500 + Math.random() * 200);
          if (MLIntegration.config.debug) {
            console.log("Retry attempt " + attempt + " after " + waitTime + "ms");
          }
          Utilities.sleep(waitTime);
        }
        
        var options = {
          'method': 'post',
          'contentType': 'application/json',
          'payload': payload,
          'muteHttpExceptions': true,
          'timeoutMs': MLIntegration.config.apiTimeoutMs
        };
        
        response = UrlFetchApp.fetch(MLIntegration.config.apiEndpoint + "/predict", options);
        
        if (MLIntegration.config.debug) {
          console.log("API response status code: " + response.getResponseCode());
        }
        
        // If successful, exit retry loop
        if (response.getResponseCode() >= 200 && response.getResponseCode() < 300) {
          break;
        } else {
          apiError = new Error("API returned error status: " + response.getResponseCode());
        }
      } catch (error) {
        apiError = error;
        console.error("API call attempt " + (attempt + 1) + " failed: " + error);
      }
    }
    
    // If all retries failed, return null
    if (!response || response.getResponseCode() < 200 || response.getResponseCode() >= 300) {
      console.error("ML API calls failed after " + MLIntegration.config.apiRetries + " retries: " + 
                  (apiError ? apiError.toString() : "Unknown error"));
      return null;
    }
    
    // Parse and return the prediction result
    var responseText = response.getContentText();
    var responseData = JSON.parse(responseText);
    
    if (responseData && responseData.predictions && responseData.predictions.length > 0) {
      var prediction = responseData.predictions[0];
      
      if (MLIntegration.config.debug) {
        console.log("ML prediction: " + prediction.prediction + 
                   " (confidence: " + prediction.confidence + ")");
      }
      
      var result = {
        prediction: prediction.prediction,
        confidence: prediction.confidence,
        allProbabilities: prediction.all_probabilities
      };
      
      // Cache raw prediction
      MLIntegration.cachePrediction(emailData.messageId, result);
      
      return result;
    } else {
      console.error("Invalid prediction response format: " + JSON.stringify(responseData));
      return null;
    }
  } catch (error) {
    console.error("Error getting ML prediction: " + error);
    return null;
  }
};

/**
 * Enhanced version that combines rule-based and ML model results.
 * @param {Object} emailData - The email data for analysis.
 * @param {Object} ruleBasedResult - Result from rule-based analysis.
 * @return {Object} Combined result object.
 */
MLIntegration.enhanceWithMlAnalysis = function(emailData, ruleBasedResult) {
  if (!MLIntegration.config.enabled) {
    if (MLIntegration.config.debug) {
      console.log("ML integration disabled, using rule-based results only");
    }
    return ruleBasedResult;
  }
  
  try {
    // Try to get ML prediction
    var mlPrediction = MLIntegration.getMlPrediction(emailData);
    
    // If we didn't get a valid prediction, return rule-based result
    if (!mlPrediction) {
      return ruleBasedResult;
    }
    
    // Use enhanced combination logic with greater ML influence
    return MLIntegration.combineResults(ruleBasedResult, mlPrediction);
  } catch (error) {
    console.error("Error in enhanceWithMlAnalysis: " + error);
    return ruleBasedResult;
  }
};

/**
 * Enhanced version that combines rule-based and ML model results with greater ML influence.
 * @param {Object} ruleBasedResult - Result from rule-based analysis.
 * @param {Object} mlPrediction - Prediction from ML model.
 * @return {Object} Combined result object.
 */
MLIntegration.combineResults = function(ruleBasedResult, mlPrediction) {
  // Create a copy of the rule-based result
  var combinedResult = JSON.parse(JSON.stringify(ruleBasedResult));
  
  // Determine if ML model detected phishing
  var mlDetectedPhishing = mlPrediction.prediction.includes("phishing");
  
  // Map the ML model prediction to risk levels
  var mlRiskLevel = MLIntegration.config.categoryMapping[mlPrediction.prediction] || 
                   (mlDetectedPhishing ? "high" : "low");
  
  // Track whether we should adjust the risk level
  var adjustRisk = false;
  
  // More aggressively adjust risk level based on ML prediction
  if (mlDetectedPhishing) {
    // ML detects phishing
    if (mlPrediction.confidence > 0.9) {
      // High confidence phishing detection should overrule rule-based
      combinedResult.riskLevel = "high";
      combinedResult.riskFactors.push("AI model detected high confidence phishing indicators");
      adjustRisk = true;
    } else if (mlPrediction.confidence > 0.75) {
      // Medium-high confidence
      if (ruleBasedResult.riskLevel === "safe" || ruleBasedResult.riskLevel === "low") {
        combinedResult.riskLevel = "medium";
        combinedResult.riskFactors.push("AI model detected potential phishing indicators");
        adjustRisk = true;
      }
    } else if (mlPrediction.confidence > 0.65) {
      // Lower confidence but still concerning
      if (ruleBasedResult.riskLevel === "safe") {
        combinedResult.riskLevel = "low";
        combinedResult.riskFactors.push("AI model detected possible phishing indicators");
        adjustRisk = true;
      }
    }
  } else {
    // ML detects legitimate email
    if (mlPrediction.confidence > 0.95) {
      // Very high confidence that email is legitimate
      if (ruleBasedResult.riskLevel === "high") {
        combinedResult.riskLevel = "medium";
        combinedResult.riskFactors.push("AI model suggests this may be legitimate despite rule-based concerns");
        adjustRisk = true;
      } else if (ruleBasedResult.riskLevel === "medium") {
        combinedResult.riskLevel = "low";
        combinedResult.riskFactors.push("AI model strongly suggests this is a legitimate email");
        adjustRisk = true;
      }
    } else if (mlPrediction.confidence > 0.85) {
      // High confidence that email is legitimate
      if (ruleBasedResult.riskLevel === "medium") {
        combinedResult.riskLevel = "low";
        combinedResult.riskFactors.push("AI model suggests this may be legitimate");
        adjustRisk = true;
      }
    }
  }
  
  // Add ML information to the result
  if (adjustRisk) {
    // Include ML-specific information
    combinedResult.mlAnalysis = {
      prediction: mlPrediction.prediction,
      confidence: mlPrediction.confidence,
      influenced: true,
      primary: false
    };
    
    // Update summary to reflect the combined analysis
    if (combinedResult.summary.indexOf("AI model") === -1) {
      combinedResult.summary += " (AI model analysis included)";
    }
  } else {
    // Record that ML was used but didn't change the result
    combinedResult.mlAnalysis = {
      prediction: mlPrediction.prediction,
      confidence: mlPrediction.confidence,
      influenced: false,
      primary: false
    };
  }
  
  return combinedResult;
};

/**
 * Caches an ML prediction for a specific message ID.
 * @param {string} messageId - The message ID.
 * @param {Object} prediction - The ML prediction to cache.
 */
MLIntegration.cachePrediction = function(messageId, prediction) {
  if (!MLIntegration.config.cacheEnabled) return;
  
  try {
    // Generate cache key
    var cacheKey = "ml_pred_" + messageId;
    
    // If at max capacity, remove oldest entry
    if (MLIntegration.cache.keys.length >= MLIntegration.config.cacheMaxEntries) {
      var oldestKey = MLIntegration.cache.keys.shift(); // Remove oldest key
      delete MLIntegration.cache.entries[oldestKey];
      delete MLIntegration.cache.timestamps[oldestKey];
    }
    
    // Store the prediction
    MLIntegration.cache.entries[cacheKey] = prediction;
    MLIntegration.cache.timestamps[cacheKey] = new Date().getTime();
    MLIntegration.cache.keys.push(cacheKey);
    
    if (MLIntegration.config.debug) {
      console.log("Cached ML prediction for message: " + messageId);
    }
  } catch (error) {
    console.error("Error caching ML prediction: " + error);
  }
};

/**
 * Caches a complete ML result for a specific message ID.
 * @param {string} messageId - The message ID.
 * @param {Object} result - The complete result to cache.
 */
MLIntegration.cacheResult = function(messageId, result) {
  if (!MLIntegration.config.cacheEnabled) return;
  
  try {
    // Generate cache key
    var cacheKey = "ml_result_" + messageId;
    
    // If at max capacity, remove oldest entry
    if (MLIntegration.cache.keys.length >= MLIntegration.config.cacheMaxEntries) {
      var oldestKey = MLIntegration.cache.keys.shift(); // Remove oldest key
      delete MLIntegration.cache.entries[oldestKey];
      delete MLIntegration.cache.timestamps[oldestKey];
    }
    
    // Store the result
    MLIntegration.cache.entries[cacheKey] = result;
    MLIntegration.cache.timestamps[cacheKey] = new Date().getTime();
    MLIntegration.cache.keys.push(cacheKey);
    
    if (MLIntegration.config.debug) {
      console.log("Cached ML result for message: " + messageId);
    }
  } catch (error) {
    console.error("Error caching ML result: " + error);
  }
};

/**
 * Retrieves a cached ML prediction if available and not expired.
 * @param {string} messageId - The message ID.
 * @return {Object|null} The cached prediction or null if not found or expired.
 */
MLIntegration.getCachedPrediction = function(messageId) {
  if (!MLIntegration.config.cacheEnabled) return null;
  
  try {
    var cacheKey = "ml_pred_" + messageId;
    var prediction = MLIntegration.cache.entries[cacheKey];
    var timestamp = MLIntegration.cache.timestamps[cacheKey];
    
    if (!prediction || !timestamp) {
      return null;
    }
    
    // Check if expired
    var now = new Date().getTime();
    if (now - timestamp > MLIntegration.config.cacheDuration) {
      // Remove expired entry
      delete MLIntegration.cache.entries[cacheKey];
      delete MLIntegration.cache.timestamps[cacheKey];
      MLIntegration.cache.keys = MLIntegration.cache.keys.filter(function(key) {
        return key !== cacheKey;
      });
      return null;
    }
    
    if (MLIntegration.config.debug) {
      console.log("Using cached ML prediction for message: " + messageId);
    }
    
    return prediction;
  } catch (error) {
    console.error("Error retrieving cached ML prediction: " + error);
    return null;
  }
};

/**
 * Retrieves a cached complete ML result if available and not expired.
 * @param {string} messageId - The message ID.
 * @return {Object|null} The cached result or null if not found or expired.
 */
MLIntegration.getCachedResult = function(messageId) {
  if (!MLIntegration.config.cacheEnabled) return null;
  
  try {
    var cacheKey = "ml_result_" + messageId;
    var result = MLIntegration.cache.entries[cacheKey];
    var timestamp = MLIntegration.cache.timestamps[cacheKey];
    
    if (!result || !timestamp) {
      return null;
    }
    
    // Check if expired
    var now = new Date().getTime();
    if (now - timestamp > MLIntegration.config.cacheDuration) {
      // Remove expired entry
      delete MLIntegration.cache.entries[cacheKey];
      delete MLIntegration.cache.timestamps[cacheKey];
      MLIntegration.cache.keys = MLIntegration.cache.keys.filter(function(key) {
        return key !== cacheKey;
      });
      return null;
    }
    
    if (MLIntegration.config.debug) {
      console.log("Using cached ML result for message: " + messageId);
    }
    
    return result;
  } catch (error) {
    console.error("Error retrieving cached ML result: " + error);
    return null;
  }
};

/**
 * Provides mock prediction data for testing without an active ML endpoint.
 * Enhanced to be more aggressive with phishing detection and more granular.
 * @param {Object} emailData - The extracted email data.
 * @return {Object} Mock ML prediction.
 */
MLIntegration.getMockPrediction = function(emailData) {
  // This is a better approach for mock testing
  var lowerBody = emailData.body ? emailData.body.toLowerCase() : "";
  var lowerSubject = emailData.subject ? emailData.subject.toLowerCase() : "";
  
  // Strong phishing indicators
  var strongPhishingTerms = [
    "password reset", "account suspended", "verify your account", 
    "unusual activity", "security alert", "update your information",
    "click here to validate", "bitcoin", "cryptocurrency investment",
    "urgent action required", "payment update needed", "verify identity",
    "account access", "limited time offer", "exclusive deal", 
    "bank account", "credit card", "verify details", "lottery winner"
  ];
  
  // Medium phishing indicators
  var mediumPhishingTerms = [
    "urgent", "immediate action", "limited time", "act now", "your account",
    "verify", "authorize", "validate", "confirm identity", "security",
    "update account", "click link", "claim your", "congratulations", 
    "prize", "won", "payment", "invoice", "tax refund", "inheritance"
  ];
  
  // Legitimate email indicators
  var legitimateTerms = [
    "meeting", "agenda", "minutes", "report", "update", 
    "newsletter", "hi team", "hello team", "reminder", "schedule",
    "project status", "weekly update", "monthly report", "invitation",
    "conference", "webinar", "training", "discussion", "feedback",
    "collaboration", "document", "presentation", "attendance", "announcement"
  ];
  
  // Count matches for each category with weighting
  var strongMatches = 0;
  var mediumMatches = 0;
  var legitimateMatches = 0;
  
  // Check strong phishing terms - these have higher weight
  for (var i = 0; i < strongPhishingTerms.length; i++) {
    if (lowerBody.indexOf(strongPhishingTerms[i]) !== -1) {
      strongMatches += 1.5;  // Higher weight for body matches
    }
    if (lowerSubject.indexOf(strongPhishingTerms[i]) !== -1) {
      strongMatches += 2;    // Even higher weight for subject matches
    }
  }
  
  // Check medium phishing terms
  for (var i = 0; i < mediumPhishingTerms.length; i++) {
    if (lowerBody.indexOf(mediumPhishingTerms[i]) !== -1) {
      mediumMatches += 1;
    }
    if (lowerSubject.indexOf(mediumPhishingTerms[i]) !== -1) {
      mediumMatches += 1.5;  // Higher weight for subject matches
    }
  }
  
  // Check legitimate terms
  for (var i = 0; i < legitimateTerms.length; i++) {
    if (lowerBody.indexOf(legitimateTerms[i]) !== -1) {
      legitimateMatches += 1;
    }
    if (lowerSubject.indexOf(legitimateTerms[i]) !== -1) {
      legitimateMatches += 1.5;  // Higher weight for subject matches
    }
  }
  
  // Check for suspicious links
  var suspiciousLinkCount = 0;
  if (emailData.links) {
    for (var i = 0; i < emailData.links.length; i++) {
      var link = emailData.links[i].toLowerCase();
      if (link.match(/https?:\/\/\d+\.\d+\.\d+\.\d+/) || 
          link.includes("url=") || 
          link.includes("redirect=") ||
          link.match(/https?:\/\/(?:bit\.ly|goo\.gl|tinyurl\.com|t\.co)/i) ||
          link.match(/\.(xyz|top|club|pw|tk|ml|ga|cf|gq)(\?|\/|$)/i)) {
        suspiciousLinkCount++;
      }
    }
  }
  
  // Check for sensitive information requests (common in phishing)
  var sensitiveInfoRequest = lowerBody.indexOf("password") !== -1 || 
                          lowerBody.indexOf("credit card") !== -1 ||
                          lowerBody.indexOf("account") !== -1 && 
                          (lowerBody.indexOf("update") !== -1 || 
                           lowerBody.indexOf("verify") !== -1 || 
                           lowerBody.indexOf("confirm") !== -1);
  
  // Determine prediction based on weighted indicators
  if ((strongMatches >= 2) || 
      (suspiciousLinkCount >= 1 && strongMatches >= 1) || 
      (suspiciousLinkCount >= 1 && mediumMatches >= 2) ||
      (sensitiveInfoRequest && suspiciousLinkCount >= 1)) {
    // High confidence phishing
    return {
      prediction: "phishing_url",
      confidence: Math.min(0.99, 0.75 + (strongMatches * 0.05) + (suspiciousLinkCount * 0.05)),
      allProbabilities: {
        legitimate_email: Math.max(0.01, 0.25 - (strongMatches * 0.05)),
        phishing_url: Math.min(0.99, 0.75 + (strongMatches * 0.05) + (suspiciousLinkCount * 0.05)),
        legitimate_url: 0.0,
        phishing_url_alt: 0.0
      }
    };
  } else if ((mediumMatches >= 3) || 
            (suspiciousLinkCount >= 1 && mediumMatches >= 1) ||
            (sensitiveInfoRequest && strongMatches === 0)) {
    // Medium confidence phishing
    return {
      prediction: "phishing_url",
      confidence: 0.75,
      allProbabilities: {
        legitimate_email: 0.25,
        phishing_url: 0.75,
        legitimate_url: 0.0,
        phishing_url_alt: 0.0
      }
    };
  } else if (strongMatches > 0 || (mediumMatches >= 2 && legitimateMatches <= 1)) {
    // Lower confidence phishing
    return {
      prediction: "phishing_url",
      confidence: 0.65,
      allProbabilities: {
        legitimate_email: 0.35,
        phishing_url: 0.65,
        legitimate_url: 0.0,
        phishing_url_alt: 0.0
      }
    };
  } else if (legitimateMatches >= 3 && strongMatches === 0 && mediumMatches <= 1) {
    // Likely legitimate with high confidence
    return {
      prediction: "legitimate_email",
      confidence: Math.min(0.98, 0.80 + (legitimateMatches * 0.02)),
      allProbabilities: {
        legitimate_email: Math.min(0.98, 0.80 + (legitimateMatches * 0.02)),
        phishing_url: 0.01,
        legitimate_url: 0.01,
        phishing_url_alt: 0.0
      }
    };
  } else if (legitimateMatches >= 1 && strongMatches === 0) {
    // Somewhat legitimate
    return {
      prediction: "legitimate_email",
      confidence: 0.80,
      allProbabilities: {
        legitimate_email: 0.80,
        phishing_url: 0.15,
        legitimate_url: 0.05,
        phishing_url_alt: 0.0
      }
    };
  } else {
    // Default case - neutral with slight legitimate lean
    return {
      prediction: "legitimate_email",
      confidence: 0.70,
      allProbabilities: {
        legitimate_email: 0.70,
        phishing_url: 0.20,
        legitimate_url: 0.10,
        phishing_url_alt: 0.0
      }
    };
  }
};

/**
 * Tests the ML model connection by sending a simple test request.
 * Enhanced with more detailed error reporting.
 * @return {Object} Test results including details about the connection.
 */
MLIntegration.testConnection = function() {
  try {
    if (!MLIntegration.config.apiEndpoint || MLIntegration.config.apiEndpoint === "YOUR_CLOUD_RUN_ENDPOINT_URL") {
      return {
        success: false,
        message: "API endpoint not configured",
        details: "Set a valid endpoint URL using MLIntegration.setApiEndpoint()"
      };
    }
    
    // First check the health endpoint
    try {
      var healthResponse = UrlFetchApp.fetch(MLIntegration.config.apiEndpoint + "/health", {
        'method': 'get',
        'muteHttpExceptions': true,
        'timeoutMs': MLIntegration.config.apiTimeoutMs
      });
      
      if (healthResponse.getResponseCode() >= 200 && healthResponse.getResponseCode() < 300) {
        var healthData = JSON.parse(healthResponse.getContentText());
        console.log("Health endpoint response: " + JSON.stringify(healthData));
      } else {
        console.log("Health endpoint returned status " + healthResponse.getResponseCode());
      }
    } catch (healthError) {
      console.log("Health endpoint check failed: " + healthError);
      // Continue to prediction test even if health check fails
    }
    
    // Simple test message for prediction
    var testPayload = JSON.stringify({
      "instances": ["This is a test message to verify API connectivity."]
    });
    
    var options = {
      'method': 'post',
      'contentType': 'application/json',
      'payload': testPayload,
      'muteHttpExceptions': true,
      'timeoutMs': MLIntegration.config.apiTimeoutMs
    };
    
    var startTime = new Date().getTime();
    var response = UrlFetchApp.fetch(MLIntegration.config.apiEndpoint + "/predict", options);
    var endTime = new Date().getTime();
    var responseTime = endTime - startTime;
    
    var responseCode = response.getResponseCode();
    
    if (responseCode >= 200 && responseCode < 300) {
      try {
        // Try to parse the response to verify it's valid
        var responseData = JSON.parse(response.getContentText());
        
        if (responseData && responseData.predictions && responseData.predictions.length > 0) {
          return {
            success: true,
            message: "ML API connection test successful",
            responseTime: responseTime + "ms",
            prediction: responseData.predictions[0],
            apiEndpoint: MLIntegration.config.apiEndpoint
          };
        } else {
          return {
            success: false,
            message: "ML API returned invalid response format",
            responseCode: responseCode,
            responseTime: responseTime + "ms",
            responseData: JSON.stringify(responseData)
          };
        }
      } catch (parseError) {
        return {
          success: false,
          message: "ML API returned invalid JSON response",
          responseCode: responseCode,
          responseTime: responseTime + "ms",
          error: parseError.toString()
        };
      }
    } else {
      return {
        success: false,
        message: "ML API connection test failed with status code " + responseCode,
        responseCode: responseCode,
        responseTime: responseTime + "ms",
        responseText: response.getContentText().substring(0, 200)
      };
    }
  } catch (error) {
    return {
      success: false,
      message: "ML API connection test failed with error",
      error: error.toString()
    };
  }
};

/**
 * Gets information about the ML model API service with enhanced error handling.
 * @return {Object} Model information or error details.
 */
MLIntegration.getModelInfo = function() {
  try {
    if (!MLIntegration.config.apiEndpoint || MLIntegration.config.apiEndpoint === "YOUR_CLOUD_RUN_ENDPOINT_URL") {
      return {
        success: false,
        message: "API endpoint not configured",
        details: "Set a valid endpoint URL using MLIntegration.setApiEndpoint()"
      };
    }
    
    var startTime = new Date().getTime();
    var response = UrlFetchApp.fetch(MLIntegration.config.apiEndpoint + "/health", {
      'method': 'get',
      'muteHttpExceptions': true,
      'timeoutMs': MLIntegration.config.apiTimeoutMs
    });
    var endTime = new Date().getTime();
    var responseTime = endTime - startTime;
    
    var responseCode = response.getResponseCode();
    
    if (responseCode >= 200 && responseCode < 300) {
      try {
        var modelInfo = JSON.parse(response.getContentText());
        return {
          success: true,
          message: "Model information retrieved successfully",
          responseTime: responseTime + "ms",
          info: modelInfo
        };
      } catch (parseError) {
        return {
          success: false,
          message: "Failed to parse model information",
          responseCode: responseCode,
          responseTime: responseTime + "ms",
          error: parseError.toString()
        };
      }
    } else {
      return {
        success: false,
        message: "Failed to get model information",
        responseCode: responseCode,
        responseTime: responseTime + "ms",
        responseText: response.getContentText().substring(0, 200)
      };
    }
  } catch (error) {
    return {
      success: false,
      message: "Error getting model information",
      error: error.toString()
    };
  }
};

/**
 * Sets the enabled state of the ML integration.
 * @param {boolean} enabled - Whether to enable ML integration.
 * @return {Object} Status of the configuration change.
 */
MLIntegration.setEnabled = function(enabled) {
  try {
    var previousState = MLIntegration.config.enabled;
    MLIntegration.config.enabled = !!enabled;
    
    if (MLIntegration.config.debug) {
      console.log("ML integration " + (enabled ? "enabled" : "disabled"));
    }
    
    return {
      success: true,
      message: "ML integration " + (enabled ? "enabled" : "disabled"),
      previousState: previousState,
      currentState: MLIntegration.config.enabled
    };
  } catch (error) {
    console.error("Error setting ML enabled state: " + error);
    return {
      success: false,
      message: "Error setting ML enabled state",
      error: error.toString()
    };
  }
};

/**
 * Sets the API endpoint URL for the ML model with enhanced functionality.
 * @param {string} url - The API endpoint URL.
 * @param {boolean} testConnection - Whether to test the connection after setting.
 * @return {Object} Status and test results if requested.
 */
MLIntegration.setApiEndpoint = function(url, testConnection) {
  try {
    var previousUrl = MLIntegration.config.apiEndpoint;
    MLIntegration.config.apiEndpoint = url;
    
    if (MLIntegration.config.debug) {
      console.log("ML API endpoint set to: " + url);
    }
    
    if (testConnection) {
      var testResult = MLIntegration.testConnection();
      return {
        success: testResult.success,
        message: "ML API endpoint updated" + (testResult.success ? " and connection tested successfully" : " but connection test failed"),
        previousUrl: previousUrl,
        currentUrl: url,
        testResult: testResult
      };
    } else {
      return {
        success: true,
        message: "ML API endpoint updated",
        previousUrl: previousUrl,
        currentUrl: url
      };
    }
  } catch (error) {
    console.error("Error setting ML API endpoint: " + error);
    return {
      success: false,
      message: "Error setting ML API endpoint",
      error: error.toString()
    };
  }
};

/**
 * Clears the ML cache to force fresh predictions.
 * @return {Object} Status of the cache clearing operation.
 */
MLIntegration.clearCache = function() {
  try {
    var entriesCount = Object.keys(MLIntegration.cache.entries).length;
    
    // Reset cache
    MLIntegration.cache = {
      entries: {},
      timestamps: {},
      keys: []
    };
    
    if (MLIntegration.config.debug) {
      console.log("ML cache cleared, removed " + entriesCount + " entries");
    }
    
    return {
      success: true,
      message: "ML cache cleared",
      entriesRemoved: entriesCount
    };
  } catch (error) {
    console.error("Error clearing ML cache: " + error);
    return {
      success: false,
      message: "Error clearing ML cache",
      error: error.toString()
    };
  }
};

/**
 * Gets detailed statistics about the ML integration.
 * @return {Object} Statistics about the ML integration.
 */
MLIntegration.getStats = function() {
  try {
    return {
      success: true,
      enabled: MLIntegration.config.enabled,
      apiEndpoint: MLIntegration.config.apiEndpoint,
      cache: {
        enabled: MLIntegration.config.cacheEnabled,
        entriesCount: Object.keys(MLIntegration.cache.entries).length,
        maxEntries: MLIntegration.config.cacheMaxEntries,
        durationMs: MLIntegration.config.cacheDuration
      },
      thresholds: MLIntegration.config.confidenceThreshold,
      apiSettings: {
        timeoutMs: MLIntegration.config.apiTimeoutMs,
        retries: MLIntegration.config.apiRetries
      },
      debug: MLIntegration.config.debug
    };
  } catch (error) {
    console.error("Error getting ML stats: " + error);
    return {
      success: false,
      message: "Error getting ML stats",
      error: error.toString()
    };
  }
};