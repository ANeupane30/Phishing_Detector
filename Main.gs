/**
 * Main.gs - Initializes the Gmail add-on and handles contextual triggers.
 * UPDATED to include automated email processing
 */

/**
 * Triggered when a Gmail message is opened (contextual trigger).
 * Builds and returns the phishing scan results card for the opened email.
 */
function onGmailMessageOpen(e) {
  // Get the Gmail message ID from the event object (for context, if needed)
  var messageId = e.gmail.messageId;
  
  // Use the API module to get phishing scan results
  var scanResult = API.getScanResults(messageId);
  
  // If the scan is still in progress (riskLevel 'unknown'), show a loading card
  if (scanResult.riskLevel === 'unknown') {
    return UI.buildLoadingCard();
  }
  
  // Otherwise, build and return the scan results card UI
  return UI.buildResultCard(scanResult);
}

/**
 * Triggered when the add-on is opened from the Gmail add-ons menu (no specific email).
 * Shows the home/welcome card with options including automation management.
 */
function buildHomePage(e) {
  return UI.buildHomePageCard();
}

/**
 * Triggered on add-on install to show the home page.
 */
function onInstall(e) {
  return buildHomePage(e);
}




    
 