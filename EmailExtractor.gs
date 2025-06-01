/**
 * EmailExtractor.gs - Handles email data extraction for phishing analysis.
 * Separates extraction logic from analysis to improve modularity.
 */
var EmailExtractor = EmailExtractor || {};

/**
 * Extracts all relevant data from a Gmail message for phishing analysis.
 * @param {GmailMessage} message - The Gmail message object to extract data from.
 * @return {Object} Extracted email data.
 */
EmailExtractor.extractEmailData = function(message) {
  if (!message) {
    throw new Error("Message not found");
  }
  
  var messageId = message.getId();
  
  // Extract basic email details
  var emailData = {
    messageId: messageId,
    sender: message.getFrom(),
    subject: message.getSubject(),
    body: message.getPlainBody(),
    htmlBody: message.getBody(),
    date: message.getDate(),
    to: message.getTo(),
    cc: message.getCc(),
    bcc: message.getBcc()
  };
  
  // Add sender domain
  emailData.senderDomain = EmailExtractor.extractSenderDomain(emailData.sender);
  
  // Extract links from HTML body
  emailData.links = EmailExtractor.extractLinks(emailData.htmlBody);
  
  // Check email authentication headers
  emailData.authentication = EmailExtractor.checkAuthentication(message);
  
  // Extract attachments info (if any)
  emailData.attachments = EmailExtractor.extractAttachmentInfo(message);
  
  return emailData;
};

/**
 * Extracts the domain from a sender email address.
 * @param {string} sender - The sender's email address.
 * @return {string} The domain portion of the email.
 */
EmailExtractor.extractSenderDomain = function(sender) {
  var senderDomain = "";
  var emailMatch = sender.match(/(?:@)([^>\s]+)/);
  if (emailMatch && emailMatch.length > 1) {
    senderDomain = emailMatch[1].toLowerCase();
  }
  return senderDomain;
};

/**
 * Extracts all links from an HTML email body.
 * @param {string} htmlBody - The HTML content of the email.
 * @return {Array} Array of extracted links.
 */
EmailExtractor.extractLinks = function(htmlBody) {
  var links = [];
  var linkMatches = htmlBody.match(/href=['"]([^'"]+)['"]/g) || [];
  for (var i = 0; i < linkMatches.length; i++) {
    var linkMatch = linkMatches[i].match(/href=['"]([^'"]+)['"]/);
    if (linkMatch && linkMatch.length > 1) {
      links.push(linkMatch[1]);
    }
  }
  return links;
};

/**
 * Checks email authentication headers.
 * @param {GmailMessage} message - The Gmail message to check.
 * @return {Object} Authentication results.
 */
EmailExtractor.checkAuthentication = function(message) {
  var headers = message.getHeader("Authentication-Results") || "";
  return {
    dkim: headers.includes("dkim=pass"),
    spf: headers.includes("spf=pass"),
    dmarc: headers.includes("dmarc=pass")
  };
};

/**
 * Extracts information about email attachments.
 * @param {GmailMessage} message - The Gmail message to check.
 * @return {Array} Array of attachment information objects.
 */
EmailExtractor.extractAttachmentInfo = function(message) {
  var attachments = [];
  var attachmentBlobs = message.getAttachments();
  
  for (var i = 0; i < attachmentBlobs.length; i++) {
    var attachment = attachmentBlobs[i];
    attachments.push({
      name: attachment.getName(),
      contentType: attachment.getContentType(),
      size: attachment.getBytes().length,
      // Additional data could be added here for further analysis
      extension: attachment.getName().split('.').pop().toLowerCase()
    });
  }
  
  return attachments;
};

/**
 * Extracts header information that might be relevant for phishing detection.
 * @param {GmailMessage} message - The Gmail message to check.
 * @return {Object} Relevant headers as a key-value object.
 */
EmailExtractor.extractRelevantHeaders = function(message) {
  var relevantHeaders = {};
  var headerNames = [
    'Authentication-Results',
    'Received-SPF',
    'DKIM-Signature',
    'Return-Path',
    'X-Mailer',
    'User-Agent',
    'X-Originating-IP',
    'X-Spam-Status'
  ];
  
  for (var i = 0; i < headerNames.length; i++) {
    var headerValue = message.getHeader(headerNames[i]);
    if (headerValue) {
      relevantHeaders[headerNames[i]] = headerValue;
    }
  }
  
  return relevantHeaders;
};