# Open-source dependency policy

Before adding a new open-source dependency, check its licence and its maintenance. AGPL-licensed code is not allowed in software we ship. The project should have had a release or commit in the last 12 months.

Dependabot opens update pull requests weekly. Pin versions with lockfiles so builds are reproducible.

Prefer the standard library or an existing dependency over adding a new one for a small helper.
