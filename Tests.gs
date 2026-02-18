/**
 * Tests.gs - Unit and integration tests for Phishing Detector.
 * Run these functions in the Apps Script editor to verify logic.
 */

function runAllTests() {
  console.log("=== STARTING TESTS ===");
  var passed = 0;
  var failed = 0;
  
  try {
    if (testConfig()) passed++; else failed++;
    if (testEmailExtractor()) passed++; else failed++;
    if (testPhishingAnalyzer()) passed++; else failed++;
  } catch (e) {
    console.error("CRITICAL TEST FAILURE: " + e);
    failed++;
  }
  
  console.log("=== TESTS COMPLETE ===");
  console.log("PASSED: " + passed);
  console.log("FAILED: " + failed);
}

function testConfig() {
  console.log("Testing Config...");
  try {
    // Verify rules exist
    if (!Config.RULES.URGENCY_PHRASES || Config.RULES.URGENCY_PHRASES.length === 0) {
      console.error("FAIL: Config.RULES.URGENCY_PHRASES missing or empty");
      return false;
    }
    
    // Test helper methods
    var originalEndpoint = Config.getApiEndpoint();
    var testUrl = "https://test-endpoint.com";
    
    Config.setApiEndpoint(testUrl);
    if (Config.getApiEndpoint() !== testUrl) {
      console.error("FAIL: Config.setApiEndpoint() didn't persist");
      Config.setApiEndpoint(originalEndpoint); // Cleanup
      return false;
    }
    Config.setApiEndpoint(originalEndpoint); // Cleanup
    
    console.log("PASS: Config");
    return true;
  } catch (e) {
    console.error("FAIL: Config exception: " + e);
    return false;
  }
}

function testEmailExtractor() {
  console.log("Testing EmailExtractor...");
  try {
    // Mock HTML body
    var html = '<div>Check this <a href="http://phishing-site.xyz">link</a> immediately!</div>';
    html += '<a href="https://google.com">Safe Link</a>';
    
    var links = EmailExtractor.extractLinks(html);
    
    if (links.length !== 2) {
      console.error("FAIL: Expected 2 links, got " + links.length);
      return false;
    }
    
    if (links[0] !== "http://phishing-site.xyz" && links[1] !== "http://phishing-site.xyz") {
      console.error("FAIL: Phishing link not extracted correctly");
      return false;
    }
    
    // Test sender domain extraction
    var domain = EmailExtractor.extractSenderDomain("Support Team <support@example.com>");
    if (domain !== "example.com") {
      console.error("FAIL: Sender domain extraction failed. Got: " + domain);
      return false;
    }
    
    console.log("PASS: EmailExtractor");
    return true;
  } catch (e) {
    console.error("FAIL: EmailExtractor exception: " + e);
    return false;
  }
}

function testPhishingAnalyzer() {
  console.log("Testing PhishingAnalyzer...");
  try {
    // 1. Logic Test: Safe Email
    var analysisSafe = PhishingAnalyzer.analyzeContent("Meeting Update", "Hi team, let's meet at 2pm.");
    if (analysisSafe.urgencyDetected || analysisSafe.sensitiveInfoRequest) {
      console.error("FAIL: False positive on safe content");
      return false;
    }
    
    // 2. Logic Test: Phishing Content
    var analysisPhish = PhishingAnalyzer.analyzeContent("URGENT: Verify Account", "Please verify your password immediately to avoid suspension.");
    if (!analysisPhish.urgencyDetected) {
      console.error("FAIL: Urgency not detected");
      return false;
    }
    if (!analysisPhish.sensitiveInfoRequest) {
      console.error("FAIL: Sensitive info request not detected: (password)");
      return false;
    }
    
    // 3. Logic Test: Suspicious Link
    var badLinks = ["http://paypal-verify.xyz/login"];
    var flagged = PhishingAnalyzer.identifySuspiciousLinks(badLinks);
    if (flagged.length !== 1) {
      console.error("FAIL: Suspicious link not flagged");
      return false;
    }
    
    console.log("PASS: PhishingAnalyzer");
    return true;
  } catch (e) {
    console.error("FAIL: PhishingAnalyzer exception: " + e);
    return false;
  }
}
