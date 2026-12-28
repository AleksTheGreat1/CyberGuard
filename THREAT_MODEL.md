# CyberGuard Threat Model

## Detects
- SSH failed-login bursts
- Scopr agent denial bursts, scope probing, revoked-credential reuse,
  token-minting velocity
- With auto-revoke enabled: automatically revokes rogue agents via Scopr

## Does not protect against
- Tampered logs before ingestion (ship logs from a trusted source)
- Attacks that stay under thresholds (tune thresholds per environment)
- Compromise of the CyberGuard host or Scopr admin key it holds

## Assumptions
Logs are authentic, clocks are roughly synchronised, and auto-revoke is
enabled only where CyberGuard is trusted with the Scopr admin key.
