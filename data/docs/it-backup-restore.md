---
id: it-backup-restore
title: "Backup and Restore Runbook"
classification: internal
department: it
owner: it-ops@acme.test
---

# Backup and Restore Runbook

File shares and the ticketing database are backed up nightly at 01:00 and kept for 35 days.

## Restoring a file

1. Raise a ticket naming the share, folder and approximate deletion time.
2. IT restores the file to a "Restored" folder next to the original.
3. Restores are normally completed the same working day.

## Restoring a database

Database restores need approval from the system owner and are tested in the staging
environment first. Laptops are not backed up; keep work on the file shares.
