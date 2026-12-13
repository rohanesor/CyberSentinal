"use strict";

// Production test configuration for the verified CyberSentinel API. Keep this
// as the sole extension API URL; never place credentials in extension code.
self.CYBERSENTINEL_CONFIG = Object.freeze({
  apiBaseUrl: "https://kldiu1rxb5.execute-api.us-east-1.amazonaws.com",
  requestTimeoutMs: 30_000,
  pageTextMaxChars: 50_000,
});
