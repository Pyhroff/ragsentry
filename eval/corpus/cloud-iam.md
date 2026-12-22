# Cloud identity and access

Long-lived IAM user access keys are not allowed. Engineers sign in through single sign-on and assume short-lived roles.

The cloud root account is locked with a hardware key held by the security team and is used only for break-glass emergencies.

Grant roles on the principle of least privilege: start with read-only access and add permissions when a task needs them.
