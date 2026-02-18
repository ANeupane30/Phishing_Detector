/**
 * FeedbackOverride.gs - Manages user overrides for phishing detection results.
 * Allows users to mark "High Risk" emails as "Safe" and persists this decision.
 */
var FeedbackOverride = FeedbackOverride || {};

/**
 * In-memory cache for overrides to reduce PropertyService calls during a single execution.
 */
FeedbackOverride.cache = {};

/**
 * Stores a user override for a specific message.
 * @param {string} messageId - The ID of the message to override.
 * @param {string} verdict - The user's verdict ('safe' or 'phishing').
 * @param {Object} originalResult - The original scan result (for logging).
 * @return {boolean} True if stored successfully.
 */
FeedbackOverride.storeOverride = function(messageId, verdict, originalResult) {
  try {
    var userProperties = PropertiesService.getUserProperties();
    var key = "OVERRIDE_" + messageId;
    
    var overrideData = {
      verdict: verdict,
      timestamp: new Date().toISOString(),
      originalRisk: originalResult ? originalResult.riskLevel : 'unknown',
      originalPrediction: originalResult && originalResult.mlAnalysis ? 
                         originalResult.mlAnalysis.prediction : 'none'
    };
    
    userProperties.setProperty(key, JSON.stringify(overrideData));
    FeedbackOverride.cache[messageId] = overrideData;
    
    console.log("Stored override for " + messageId + ": " + verdict);
    return true;
  } catch (e) {
    console.error("Failed to store override: " + e);
    return false;
  }
};

/**
 * Checks if a message has a user override.
 * @param {string} messageId - The message ID to check.
 * @return {Object|null} The override data if exists, null otherwise.
 */
FeedbackOverride.getOverride = function(messageId) {
  if (FeedbackOverride.cache[messageId]) {
    return FeedbackOverride.cache[messageId];
  }
  
  try {
    var userProperties = PropertiesService.getUserProperties();
    var key = "OVERRIDE_" + messageId;
    var data = userProperties.getProperty(key);
    
    if (data) {
      var parsed = JSON.parse(data);
      FeedbackOverride.cache[messageId] = parsed;
      return parsed;
    }
  } catch (e) {
    console.error("Error retrieving override: " + e);
  }
  
  return null;
};

/**
 * Removes an override for a message.
 * @param {string} messageId - The message ID to remove.
 */
FeedbackOverride.removeOverride = function(messageId) {
  try {
    var userProperties = PropertiesService.getUserProperties();
    var key = "OVERRIDE_" + messageId;
    userProperties.deleteProperty(key);
    delete FeedbackOverride.cache[messageId];
  } catch (e) {
    console.error("Error removing override: " + e);
  }
};

/**
 * Clears all overrides.
 * @return {Object} Status result.
 */
FeedbackOverride.clearOverrides = function() {
  try {
    var userProperties = PropertiesService.getUserProperties();
    var props = userProperties.getProperties();
    var count = 0;
    
    for (var key in props) {
      if (key.indexOf("OVERRIDE_") === 0) {
        userProperties.deleteProperty(key);
        count++;
      }
    }
    
    FeedbackOverride.cache = {};
    return { success: true, message: "Cleared " + count + " overrides." };
  } catch (e) {
    return { success: false, message: "Error clearing overrides: " + e };
  }
};

/**
 * Gets statistics about stored overrides.
 * @return {Object} Stats object.
 */
FeedbackOverride.getStats = function() {
  try {
    var userProperties = PropertiesService.getUserProperties();
    var props = userProperties.getProperties();
    var count = 0;
    var safeCount = 0;
    var phishingCount = 0;
    
    for (var key in props) {
      if (key.indexOf("OVERRIDE_") === 0) {
        count++;
        var data = JSON.parse(props[key]);
        if (data.verdict === 'safe') safeCount++;
        if (data.verdict === 'phishing') phishingCount++;
      }
    }
    
    return {
      total: count,
      safe: safeCount,
      phishing: phishingCount
    };
  } catch (e) {
    return { error: e.toString() };
  }
};
