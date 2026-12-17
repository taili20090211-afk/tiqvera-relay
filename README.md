# tiqvera-relay

Relay runner for TIQVERA. Some official data sites refuse Cloudflare's network, so these GitHub Actions jobs fetch
them and send the result, HMAC-signed, to TIQVERA.

This repository holds only a loader (`loader.mjs`) and two workflows. The relay code is fetched from TIQVERA at run
time with a signed request and runs only if its signature checks. Keys are repository secrets. Logs show labels and
HTTP status codes only.
