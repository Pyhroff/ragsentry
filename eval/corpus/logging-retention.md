# Logging and retention

Application logs are retained for 90 days. Audit logs, which record who accessed or changed what, are retained for 1 year.

Logs must never contain passwords, session tokens, API keys or full card numbers. Mask such values before they are written.

Logs are shipped to the central logging platform; local log files on servers are rotated daily.
