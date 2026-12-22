# Backups

Production databases are snapshotted every 6 hours. Snapshots are retained for 35 days.

Backups are stored in a separate cloud account with object lock enabled, so even an administrator of the production account cannot delete or alter them.

The platform team performs a restore test every month and records how long the restore took. A restore test that fails is treated as a SEV-2 incident.
