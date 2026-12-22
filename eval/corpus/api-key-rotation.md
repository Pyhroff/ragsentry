# API key expiry and rotation

Customer-facing API keys expire after 90 days. Customers get reminder emails 14 days and 3 days before expiry.

Internal service-account keys are rotated automatically every 30 days by the platform pipeline.

When a request uses an expired key, the API returns error code LS-4012 with the message "API key expired". The fix is to create a new key in the dashboard; old keys cannot be extended.
