/**
 * UI.gs - Constructs CardService UI components for the phishing detector add-on.
 * Contains functions to build the phishing scan result card, loading state card, and home page card.
 * Updated to display ML integration information when available.
 * Modified to reduce false positive display from ML analysis.
 */
var UI = UI || {};

// Configuration for risk level display (icons, labels, and colors)
var RISK_CONFIG = {
  safe:    { label: 'Safe',        color: '#388E3C' },
  low:     { label: 'Low Risk',    color: '#FBC02D' },
  medium:  { label: 'Medium Risk', color: '#FB8C00' },
  high:    { label: 'High Risk',   color: '#D32F2F' },
  unknown: { label: 'Scanning...', color: '#757575' }
};

/**
 * Builds the card UI showing phishing scan results for an email.
 * @param {Object} scanResult - The phishing scan results (dummy or real).
 * @return {CardService.Card} The constructed Card.
 */
UI.buildResultCard = function(scanResult) {
  var builder = CardService.newCardBuilder()
    .setHeader(CardService.newCardHeader()
      .setTitle('Phishing Detector'));
  
  // Determine if we should override the risk level based on conflicting signals
  var originalRiskLevel = scanResult.riskLevel || 'unknown';
  var displayRiskLevel = UI.determineDisplayRiskLevel(scanResult);
  
  // === Risk Indicator Section ===
  var cfg = RISK_CONFIG[displayRiskLevel];
  
  // Create risk status section
  var riskSection = CardService.newCardSection();
  
  // Use Material Icon for status
  var riskIcon;
  if (displayRiskLevel === 'safe') {
    riskIcon = CardService.newIconImage().setIconUrl(
      "https://www.gstatic.com/images/icons/material/system/1x/check_circle_green_24dp.png");
  } else if (displayRiskLevel === 'low') {
    riskIcon = CardService.newIconImage().setIconUrl(
      "https://www.gstatic.com/images/icons/material/system/1x/check_circle_yellow_24dp.png");
  } else if (displayRiskLevel === 'medium') {
    riskIcon = CardService.newIconImage().setIconUrl(
      "https://www.gstatic.com/images/icons/material/system/1x/warning_orange_24dp.png");
  } else if (displayRiskLevel === 'high') {
    riskIcon = CardService.newIconImage().setIconUrl(
      "https://www.gstatic.com/images/icons/material/system/1x/error_red_24dp.png");
  } else {
    riskIcon = CardService.newIconImage().setIconUrl(
      "https://www.gstatic.com/images/icons/material/system/1x/search_grey_24dp.png");
  }
  
  // Center align the risk status with HTML
  riskSection.addWidget(
    CardService.newTextParagraph()
      .setText('<div style="text-align: center;"><font color="' + cfg.color + '" size="4"><b>' + cfg.label + '</b></font>' + 
              (displayRiskLevel !== 'unknown' && scanResult.score != null ? 
               '<br><font color="#666666">Score: ' + scanResult.score + '/100</font>' : '') + 
              '</div>')
  );
  
  builder.addSection(riskSection);
  
  // === Summary ===
  var summarySection = CardService.newCardSection()
    .setHeader("Scan Summary");
  
  if (displayRiskLevel !== 'unknown') {
    // Adjust summary text if we're overriding the AI-influenced result
    var summaryText = scanResult.summary;
    if (originalRiskLevel !== displayRiskLevel) {
      summaryText = UI.getAdjustedSummary(scanResult, displayRiskLevel);
    }
    
    summarySection.addWidget(
      CardService.newTextParagraph()
        .setText(summaryText)
    );
  } else {
    summarySection.addWidget(
      CardService.newTextParagraph()
        .setText('Analyzing the email... please wait.')
    );
  }
  
  builder.addSection(summarySection);
  
  // === Details (only when scan done) ===
  if (displayRiskLevel !== 'unknown') {
    var details = CardService.newCardSection().setHeader('Details');
    
    // 1. Sender Reputation
    var rep = scanResult.senderReputation || 'unknown';
    var repColor = (rep === 'good' ? '#388E3C' :
                   rep === 'neutral' ? '#F9A825' :
                   rep === 'poor' ? '#D32F2F' :
                   '#757575');
    
    details.addWidget(
      CardService.newDecoratedText()
        .setTopLabel('SENDER REPUTATION')
        .setText('<font color="' + repColor + '"><b>' + rep.charAt(0).toUpperCase() + rep.slice(1) + '</b></font>')
    );
    
    // 2. Link Analysis
    var links = scanResult.linkAnalysis || {};
    var total = links.count || 0;
    var bad   = links.suspiciousCount || 0;
    var linkColor = (bad === 0 ? '#388E3C' : bad > 1 ? '#D32F2F' : '#FB8C00');
    
    details.addWidget(
      CardService.newDecoratedText()
        .setTopLabel('LINK ANALYSIS')
        .setText('<font color="' + linkColor + '">' + total + ' links found. ' + bad + ' suspicious.</font>')
    );
    
    // 3. Content Flags
    var c = scanResult.contentAnalysis || {};
    var flags = [];
    if (c.urgencyDetected)       flags.push('Urgent tone');
    if (c.sensitiveInfoRequest)  flags.push('Requests sensitive info');
    if (c.grammarIssues > 0)     flags.push(c.grammarIssues + (c.grammarIssues === 1 ? ' grammar issue' : ' grammar issues'));
    var flagsText = flags.length ? flags.join('; ') + '.' : 'No major flags.';
    var severe = c.sensitiveInfoRequest || c.grammarIssues >= 3;
    var flagsColor = flags.length === 0 ? '#388E3C' : severe ? '#D32F2F' : '#FB8C00';
    
    details.addWidget(
      CardService.newDecoratedText()
        .setTopLabel('CONTENT FLAGS')
        .setText('<font color="' + flagsColor + '">' + flagsText + '</font>')
    );
    
    // 4. Authentication
    var a = scanResult.authentication || {};
    function authStr(val) {
      return val === true ? 'Pass' : val === false ? 'Fail' : 'N/A';
    }
    var authText = 'DKIM: ' + authStr(a.dkim) + '   SPF: ' + authStr(a.spf) + '   DMARC: ' + authStr(a.dmarc);
    var authChecks = [a.dkim, a.spf, a.dmarc];
    var fails = 0;
    for (var i = 0; i < authChecks.length; i++) {
      if (authChecks[i] === false) fails++;
    }
    var authColor = fails === 0 ? '#388E3C' : (fails === 1 ? '#FB8C00' : '#D32F2F');
    
    details.addWidget(
      CardService.newDecoratedText()
        .setTopLabel('AUTHENTICATION')
        .setText('<font color="' + authColor + '">' + authText + '</font>')
    );
    
    // 5. AI Analysis (only if ML analysis data is available)
    // Only show AI Analysis if it's consistent with other indicators or if explicitly enabled
    var shouldShowAIAnalysis = UI.shouldShowAIAnalysis(scanResult);
    
    if (scanResult.mlAnalysis && shouldShowAIAnalysis) {
      var ml = scanResult.mlAnalysis;
      var mlText = '';
      var mlColor = '';
      
      // Format the display based on prediction
      if (ml.prediction.includes('phishing')) {
        mlText = '<b>Phishing detected</b> (' + Math.round(ml.confidence * 100) + '% confidence)';
        mlColor = '#D32F2F'; // Red for phishing
      } else {
        mlText = '<b>Legitimate email</b> (' + Math.round(ml.confidence * 100) + '% confidence)';
        mlColor = '#388E3C'; // Green for legitimate
      }
      
      details.addWidget(
        CardService.newDecoratedText()
          .setTopLabel('AI ANALYSIS')
          .setText('<font color="' + mlColor + '">' + mlText + '</font>')
      );
    }
    
    builder.addSection(details);

     // === User Override Information (if applicable) ===
    if (scanResult.userOverride && scanResult.userOverride.applied) {
      var overrideSection = CardService.newCardSection().setHeader('User Feedback Override');
      
      overrideSection.addWidget(
        CardService.newTextParagraph()
          .setText('<font color="#1976D2"><b>ℹ️ Override Applied</b></font><br>' +
                  'This analysis uses rule-based detection only because you previously marked ' +
                  'a similar AI prediction as safe.<br><br>' +
                  '<font color="#666666">Original AI prediction: ' + scanResult.userOverride.originalMLPrediction + 
                  ' (Risk: ' + scanResult.userOverride.originalRiskLevel + ')</font>')
      );
      
      // Add a button to remove the override if user wants to re-enable ML for this message
      var removeOverrideAction = CardService.newAction()
        .setFunctionName('API.removeOverride')
        .setParameters({ messageId: scanResult.messageId || '' });
      
      var removeOverrideButton = CardService.newTextButton()
        .setText('Re-enable AI Analysis')
        .setTextButtonStyle(CardService.TextButtonStyle.TEXT)
        .setOnClickAction(removeOverrideAction);
      
      overrideSection.addWidget(removeOverrideButton);
      
      builder.addSection(overrideSection);
    }
    
    // === Feedback Buttons ===
    var feedback = CardService.newCardSection();
    feedback.addWidget(
      CardService.newTextParagraph().setText('Is this analysis correct?')
    );
    
    var reportAction = CardService.newAction()
      .setFunctionName('API.reportPhishing')
      .setParameters({ messageId: scanResult.messageId || '' });
    var reportButton = CardService.newTextButton()
      .setText('Report Phishing')
      .setTextButtonStyle(CardService.TextButtonStyle.FILLED)
      .setBackgroundColor('#FFCDD2')
      .setOnClickAction(reportAction);
    
    var safeAction = CardService.newAction()
      .setFunctionName('API.markAsSafe')
      .setParameters({ messageId: scanResult.messageId || '' });
    var safeButton = CardService.newTextButton()
      .setText('Looks Safe')
      .setTextButtonStyle(CardService.TextButtonStyle.FILLED)
      .setBackgroundColor('#C8E6C9')
      .setOnClickAction(safeAction);
    
    feedback.addWidget(
      CardService.newButtonSet()
        .addButton(reportButton)
        .addButton(safeButton)
    );
    
    builder.addSection(feedback);
  }
  
  return builder.build();
};

/**
 * Determines if AI Analysis section should be displayed based on reliability
 * @param {Object} scanResult - The phishing scan results
 * @return {boolean} Whether AI Analysis should be shown 
 */
UI.shouldShowAIAnalysis = function(scanResult) {
  // If no ML analysis, no need to show it
  if (!scanResult.mlAnalysis) {
    return false;
  }
  
  var ml = scanResult.mlAnalysis;
  var c = scanResult.contentAnalysis || {};
  var links = scanResult.linkAnalysis || {};
  var auth = scanResult.authentication || {};
  
  // Calculate a reliability score for the ML prediction
  var mlReliable = true;
  
  // Case 1: ML says phishing, but all other indicators say safe
  if (ml.prediction.includes('phishing') && 
      links.suspiciousCount === 0 && 
      !c.sensitiveInfoRequest &&
      !c.urgencyDetected &&
      c.grammarIssues <= 1 &&
      auth.dkim === true &&
      auth.spf === true) {
    
    // If confidence is very high, we might still show it
    if (ml.confidence < 0.95) {
      mlReliable = false;
    }
  }
  
  // Case 2: ML says legitimate with very high confidence, but clear phishing indicators exist
  if (!ml.prediction.includes('phishing') &&
      ml.confidence > 0.9 &&
      (links.suspiciousCount > 1 || 
       c.sensitiveInfoRequest || 
       (c.urgencyDetected && c.grammarIssues > 2))) {
    mlReliable = false;
  }
  
  // Always show ML result in debug mode (can be set in user properties or code)
  var userProperties = PropertiesService.getUserProperties();
  var debugModeEnabled = userProperties.getProperty('DEBUG_ML_DISPLAY') === 'false';
  if (debugModeEnabled) {
    return true;
  }
  
  return mlReliable;
};

/**
 * Determines if the rule-based risk level should override the AI-influenced risk level
 * @param {Object} scanResult - The phishing scan results
 * @return {string} The risk level to display
 */
UI.determineDisplayRiskLevel = function(scanResult) {
  // If no ML analysis, just use the original risk level
  if (!scanResult.mlAnalysis || scanResult.riskLevel === 'unknown') {
    return scanResult.riskLevel;
  }
  
  var ml = scanResult.mlAnalysis;
  var c = scanResult.contentAnalysis || {};
  var links = scanResult.linkAnalysis || {};
  var auth = scanResult.authentication || {};
  
  // Check if this is a case where ML might have caused a false positive
  if (scanResult.riskLevel === 'medium' || scanResult.riskLevel === 'high') {
    // If ML influenced the result (confirmed in the result object)
    if (ml.influenced === true && ml.prediction.includes('phishing')) {
      // Check if the rule-based indicators suggest this is actually safe
      if (links.suspiciousCount === 0 && 
          !c.sensitiveInfoRequest &&
          !c.urgencyDetected &&
          c.grammarIssues <= 1 &&
          auth.dkim === true &&
          auth.spf === true) {
        
        // Override with 'low' instead of safe to still encourage caution
        return 'low';
      }
    }
  }
  
  // Default to the original risk level
  return scanResult.riskLevel;
};

/**
 * Creates an adjusted summary text when overriding the AI-influenced result
 * @param {Object} scanResult - The phishing scan results
 * @param {string} displayRiskLevel - The adjusted risk level to display
 * @return {string} Adjusted summary text
 */
UI.getAdjustedSummary = function(scanResult, displayRiskLevel) {
  if (displayRiskLevel === 'low' && 
      (scanResult.riskLevel === 'medium' || scanResult.riskLevel === 'high')) {
    return 'Email appears legitimate based on standard security checks, but our AI model detected some unusual patterns. Use caution.';
  }
  
  // Default: just return the original summary
  return scanResult.summary;
};

/**
 * Builds a loading card while scan is in progress.
 */
UI.buildLoadingCard = function() {
  var builder = CardService.newCardBuilder()
    .setHeader(CardService.newCardHeader()
      .setTitle('Phishing Detector'));
  
  var loadingSection = CardService.newCardSection();
  
  // Center align with HTML
  loadingSection.addWidget(
    CardService.newTextParagraph()
      .setText('<div style="text-align: center;"><b>Scanning email...</b><br>Please wait while we analyze this message.</div>')
  );
  
  builder.addSection(loadingSection);
  return builder.build();
};

/**
 * Builds the home page card, shown when no email is open.
 */
UI.buildHomePageCard = function() {
  var builder = CardService.newCardBuilder()
    .setHeader(CardService.newCardHeader()
      .setTitle('Phishing Detector'));
  
  builder.addSection(
    CardService.newCardSection()
      .addWidget(
        CardService.newTextParagraph()
          .setText('<div style="text-align: center;"><b>Welcome to Phishing Detector</b><br><br>' +
                  'Open an email to see a phishing risk analysis.</div>')
      )
  );
  return builder.build();
};