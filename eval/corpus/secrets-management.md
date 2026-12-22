# Secrets management

Application secrets such as database passwords and API tokens live in Vault. Services read them at start-up; they are never written into configuration files.

Never commit a secret to a repository. Every repository runs gitleaks as a pre-commit hook and again in CI to catch mistakes.

If a secret is leaked, rotate it first and clean up the git history second. Removing the commit does not help if someone already copied the value.
