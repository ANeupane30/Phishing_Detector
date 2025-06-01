/**
 * ActionHandler.gs - Handles user actions and interactions with the UI.
 * Contains functions to process user decisions and update UI accordingly.
 */
var ActionHandler = ActionHandler || {};

/**
 * Handles the "Report Phishing" action.
 * @param {Object} e - Action event object.
 * @return {CardService.ActionResponse} A response with a user notification.
 */
ActionHandler.handleReportPhishing = function(e) {
  var messageId = e.parameters.messageId;
  
  try {
    // Get the message
    var message = GmailApp.getMessageById(messageId);
    if (message) {
      // Move to spam (this is one simple action we can take)
      message.moveToTrash();
      
      // In a real-world scenario, you might:
      // 1. Send details to your security team
      // 2. Log the incident in a spreadsheet or database
      // 3. Add sender to a blocklist
      // 4. Create a security incident ticket
      
      // For demonstration, log to console
      console.log("Phishing reported for message: " + messageId);
    }
    
    return CardService.newActionResponseBuilder()
      .setNotification(CardService.newNotification().setText('✓ Phishing reported and moved to trash. Thank you!'))
      .build();
  } catch (error) {
    console.error("Error reporting phishing: " + error);
    return CardService.newActionResponseBuilder()
      .setNotification(CardService.newNotification()
        .setText('❌ Error reporting phishing: ' + error))
      .build();
  }
};

/**
 * Handles the "Looks Safe" action.
 * @param {Object} e - Action event object.
 * @return {CardService.ActionResponse} A response with a user notification.
 */
ActionHandler.handleMarkAsSafe = function(e) {
  var messageId = e.parameters.messageId;
  
  try {
    // Get the message
    var message = GmailApp.getMessageById(messageId);
    
    if (message) {
      var sender = message.getFrom();
      
      // In a real-world scenario, you might:
      // 1. Add sender to a trusted senders list
      // 2. Use this feedback to improve your ML model
      // 3. Log the feedback for analysis
      
      // For demonstration, log to console
      console.log("Marked as safe - Message: " + messageId + ", Sender: " + sender);
    }
    
    return CardService.newActionResponseBuilder()
      .setNotification(CardService.newNotification().setText('✓ Marked as safe. This helps improve our detection.'))
      .build();
  } catch (error) {
    console.error("Error marking as safe: " + error);
    return CardService.newActionResponseBuilder()
      .setNotification(CardService.newNotification()
        .setText('❌ Error marking as safe: ' + error))
      .build();
  }
};