---
id: it-incident-report-2026-09
title: "Incident Report: Email Outage September 2026"
classification: internal
department: it
owner: it-ops@acme.test
---

# Incident Report: Email Outage, 14 September 2026

## Summary

Outbound email was unavailable for 3 hours 20 minutes on 14 September 2026, from 09:10 to
12:30. Inbound email was queued and delivered once service resumed. No email was lost.

## Impact

About 140 staff could not send email. Sales could not send quotes; three customer quotes
were sent late. Internal chat and phone were unaffected.

## Timeline

- 09:10: monitoring alerts that the outbound mail relay queue is growing.
- 09:25: on-call engineer confirms that the relay rejects connections.
- 10:05: cause identified: the relay's TLS certificate had expired overnight.
- 11:40: new certificate issued and installed on the primary relay.
- 12:30: queue drained, service confirmed normal.

## Root cause

The relay certificate was renewed manually and the renewal reminder went to a mailbox of a
former employee. Nobody received the warning.

## Actions

1. Automate certificate renewal for all mail relays (owner: IT operations, due October).
2. Send certificate expiry alerts to the shared it-ops@acme.test mailbox.
3. Add certificate expiry to the monthly infrastructure checklist.
4. Review all other alert recipients for leavers.

## Lessons learned

Manual renewals of infrastructure certificates are a single point of failure. Alerts must go
to team mailboxes, never to individuals.
