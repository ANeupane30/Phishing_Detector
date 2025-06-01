/**
 * API.gs - Core API interface functions for the phishing detection add-on.
 * Acts as the entry point for all external calls and services integration.
 * Updated to include AI model feedback handling.
 */
var API = API || {};

/**
 * Retrieves phishing scan results for a given Gmail message.
 * @param {string} messageId - The Gmail message ID to analyze.
 * @return {Object} Phishing scan result data.
 */
API.getScanResults = function(messageId) {
  try {
    // Get the message from Gmail
    var message = GmailApp.getMessageById(messageId);
    if (!message) {
      throw new Error("Message not found");
    }
    
    // Delegate to the PhishingAnalyzer for analysis
    // PhishingAnalyzer now coordinates with EmailExtractor internally
    // and will also use MLIntegration if available
    return PhishingAnalyzer.analyzeEmail(message);
    
  } catch (error) {
    console.error("Error analyzing email: " + error);
    return PhishingAnalyzer.generateErrorResult(messageId, error);
  }
};

/**
 * Handles the "Report Phishing" action.
 * @param {Object} e - Action event object
 * @return {CardService.ActionResponse} A response with a user notification.
 */
API.reportPhishing = function(e) {
  var messageId = e.parameters.messageId;
  
  try {
    // First, get the message and the original scan result
    var message = GmailApp.getMessageById(messageId);
    var originalScanResult = PhishingAnalyzer.analyzeEmail(message);
    
    // For phishing reports, we don't store overrides since user agrees with the assessment
    // But we can log this as positive feedback for the ML model
    
    // Log feedback for ML model improvement
    if (typeof MLIntegration !== 'undefined' && MLIntegration.config && MLIntegration.config.enabled) {
      API.logFeedback(messageId, "phishing", originalScanResult);
    }
    
    // Then do the original handler functionality
    return ActionHandler.handleReportPhishing(e);
    
  } catch (error) {
    console.error("Error in reportPhishing: " + error);
    return CardService.newActionResponseBuilder()
      .setNotification(CardService.newNotification()
        .setText('❌ Error reporting phishing: ' + error))
      .build();
  }
};

/**
 * Handles the "Looks Safe" action.
 * @param {Object} e - Action event object
 * @return {CardService.ActionResponse} A response with a user notification.
 */
API.markAsSafe = function(e) {
  var messageId = e.parameters.messageId;
  
  try {
    // First, get the message and the original scan result
    var message = GmailApp.getMessageById(messageId);
    var originalScanResult = PhishingAnalyzer.analyzeEmail(message);
    
    // Store feedback override if this was an ML false positive
    var overrideStored = false;
    if (typeof FeedbackOverride !== 'undefined') {
      overrideStored = FeedbackOverride.storeOverride(messageId, "safe", originalScanResult);
    }
    
    // Log feedback for ML model improvement
    if (typeof MLIntegration !== 'undefined' && MLIntegration.config && MLIntegration.config.enabled) {
      API.logFeedback(messageId, "safe", originalScanResult);
    }
    
    // Then do the original handler functionality
    var response = ActionHandler.handleMarkAsSafe(e);
    
    // Modify the notification message if override was stored
    if (overrideStored) {
      return CardService.newActionResponseBuilder()
        .setNotification(CardService.newNotification()
          .setText('✓ Marked as safe. Future scans of this email will use rule-based analysis only.'))
        .build();
    } else {
      return response;
    }
    
  } catch (error) {
    console.error("Error in markAsSafe: " + error);
    return CardService.newActionResponseBuilder()
      .setNotification(CardService.newNotification()
        .setText('❌ Error marking as safe: ' + error))
      .build();
  }
};

/**
 * New function to manually clear all feedback overrides (for testing/maintenance)
 * @return {CardService.ActionResponse} Response with status
 */
API.clearFeedbackOverrides = function() {
  try {
    var result = { success: false, message: "FeedbackOverride not available" };
    
    if (typeof FeedbackOverride !== 'undefined') {
      result = FeedbackOverride.clearOverrides();
    }
    
    return CardService.newActionResponseBuilder()
      .setNotification(CardService.newNotification()
        .setText(result.success ? '✓ ' + result.message : '❌ ' + result.message))
      .build();
  } catch (error) {
    console.error("Error clearing feedback overrides: " + error);
    return CardService.newActionResponseBuilder()
      .setNotification(CardService.newNotification()
        .setText('❌ Error clearing overrides: ' + error))
      .build();
  }
};
/**
 * Helper function to refresh the card after user actions.
 * @param {Object} e - Action event object.
 * @return {CardService.ActionResponse} A response with an updated card.
 */
API.refreshCard = function(e) {
  var messageId = e.parameters.messageId;
  var scanResult = API.getScanResults(messageId);
  
  // Create a navigation action to update the card
  var navigation = CardService.newNavigation()
    .updateCard(UI.buildResultCard(scanResult));
  
  // Create and return an action response with the navigation
  return CardService.newActionResponseBuilder()
    .setNavigation(navigation)
    .build();
};

/**
 * Enhanced version of ML model feedback logging that supports the AI integration.
 * @param {string} messageId - The Gmail message ID.
 * @param {string} userVerdict - User's verdict ("phishing" or "safe").
 * @param {Object} scanResult - The original scan result.
 */
API.logFeedback = function(messageId, userVerdict, scanResult) {
  try {
    console.log("Feedback received for message: " + messageId);
    console.log("User verdict: " + userVerdict);
    console.log("System verdict: " + scanResult.riskLevel);
    
    // Don't proceed if ML integration not available
    if (typeof MLIntegration === 'undefined' || !MLIntegration.config || !MLIntegration.config.enabled) {
      return;
    }
    
    // Get the email data to send for feedback
    var message = GmailApp.getMessageById(messageId);
    if (!message) {
      throw new Error("Message not found for feedback");
    }
    
    var emailData = EmailExtractor.extractEmailData(message);
    var emailText = MLIntegration.prepareEmailText(emailData);
    
    // Only proceed if API endpoint is configured
    if (!MLIntegration.config.apiEndpoint || MLIntegration.config.apiEndpoint === "YOUR_CLOUD_RUN_ENDPOINT_URL") {
      console.log("Skipping ML feedback - no endpoint configured");
      return;
    }
    
    // Prepare the feedback payload
    var payload = JSON.stringify({
      "feedback": {
        "messageId": messageId,
        "emailText": emailText.substring(0, 10000),  // Limit size
        "userVerdict": userVerdict,
        "systemVerdict": scanResult.riskLevel,
        "mlPrediction": scanResult.mlAnalysis ? scanResult.mlAnalysis.prediction : null,
        "mlConfidence": scanResult.mlAnalysis ? scanResult.mlAnalysis.confidence : null,
        "timestamp": new Date().toISOString()
      }
    });
    
    // Send the feedback to the ML model API
    var options = {
      'method': 'post',
      'contentType': 'application/json',
      'payload': payload,
      'muteHttpExceptions': true
    };
    
    // Make the API call asynchronously (doesn't wait for response)
    UrlFetchApp.fetch(MLIntegration.config.apiEndpoint + "/feedback", options);
    
    console.log("ML model feedback sent for " + messageId);
    
  } catch (error) {
    console.error("Error sending feedback to ML model: " + error);
    // Don't throw - this is optional functionality
  }
};


API.getFeedbackStats = function() {
  try {
    if (typeof FeedbackOverride !== 'undefined') {
      return FeedbackOverride.getStats();
    } else {
      return {
        success: false,
        message: "FeedbackOverride module not available"
      };
    }
  } catch (error) {
    console.error("Error getting feedback stats: " + error);
    return {
      success: false,
      message: "Error getting stats: " + error.toString()
    };
  }
};

API.removeOverride = function(e) {
  var messageId = e.parameters.messageId;
  
  try {
    // Remove the override
    if (typeof FeedbackOverride !== 'undefined' && FeedbackOverride.storage.overrides[messageId]) {
      delete FeedbackOverride.storage.overrides[messageId];
      delete FeedbackOverride.storage.timestamps[messageId];
      FeedbackOverride.storage.keys = FeedbackOverride.storage.keys.filter(function(key) {
        return key !== messageId;
      });
    }
    
    // Get fresh scan results (will now include ML analysis)
    var scanResult = API.getScanResults(messageId);
    
    // Create a navigation action to update the card
    var navigation = CardService.newNavigation()
      .updateCard(UI.buildResultCard(scanResult));
    
    return CardService.newActionResponseBuilder()
      .setNotification(CardService.newNotification()
        .setText('✓ AI analysis re-enabled for this email'))
      .setNavigation(navigation)
      .build();
      
  } catch (error) {
    console.error("Error removing override: " + error);
    return CardService.newActionResponseBuilder()
      .setNotification(CardService.newNotification()
        .setText('❌ Error removing override: ' + error))
      .build();
  }
};

/**
 * Placeholder for future ML model API integration.
 * This will be expanded when you implement the Google Cloud ML model.
 * @param {Object} emailFeatures - Extracted email features for ML prediction.
 * @return {Object} ML prediction results.
 */
API.getMlPrediction = function(emailFeatures) {
  // This is a placeholder for future ML model integration
  // In the future, this will make an HTTP request to your Google Cloud-hosted model
  
  console.log("ML prediction placeholder called with features:", emailFeatures);
  
  // Return dummy prediction for now
  return {
    isPishing: emailFeatures.suspiciousLinks > 0 || emailFeatures.sensitiveInfoRequest,
    confidence: 0.85,
    predictionId: "dummy-prediction-" + new Date().getTime()
  };
};