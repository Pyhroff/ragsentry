# Encryption standards

Use TLS 1.2 at minimum for all network traffic; TLS 1.3 is preferred. Data at rest is encrypted with AES-256-GCM.

MD5 and SHA-1 must not be used for any security purpose. Use SHA-256 or stronger.

Encryption keys are managed in the cloud KMS. Applications never store raw keys on disk.
