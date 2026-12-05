---
id: it-vpn-setup
title: "VPN Setup Runbook"
classification: internal
department: it
owner: it-helpdesk@acme.test
---

# VPN Setup Runbook

This runbook explains how to connect a company laptop to the Acme Widgets VPN.

## Before you start

You need a company-managed laptop, your network account and the authenticator app enrolled
for multi-factor sign-in. Personal devices cannot join the VPN.

## Installing the client

1. Open the software centre and install "Acme Secure Connect".
2. Restart the laptop when prompted.
3. Launch the client and enter the gateway address vpn.acme.test.

## Signing in

Sign in with your network account and approve the push notification in the authenticator
app. The first connection downloads your device certificate, which takes about a minute.
If the certificate download fails, check that the laptop clock is correct; a clock that is
more than five minutes out causes certificate errors.

## Split tunnelling

Only traffic to internal systems uses the VPN. Video calls and public websites go directly
over your local connection to keep the tunnel fast. Do not change this setting.

## Common problems

- "Gateway unreachable": check your internet connection, then try the backup gateway
  vpn2.acme.test.
- "Certificate expired": open the client, choose Settings, then Renew certificate.
- "Account locked": wait 15 minutes, or ask the helpdesk to unlock it.
- Slow connection: disconnect, switch to a wired connection if possible, and reconnect.

## Getting help

Raise a ticket with the IT helpdesk or call extension 4357 during office hours. Include the
error message and the time it happened; the helpdesk can then find the gateway log entry.
Out of hours, critical outages can be reported to the on-call engineer through the same
extension.
