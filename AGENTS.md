# Nagi

Nagi is a lightweight OpenWrt control plane. Preserve the native data path, use existing platform facilities, and keep the scope limited to the documented product requirements.

## Engineering

- Prefer the simplest complete implementation using UCI, procd, ucode, ash, firewall4/nftables and LuCI JS. Reuse SmartDNS and the selected outbound executable; avoid additional packet-processing layers and unnecessary daemons.
- Preserve normal direct networking, existing configuration, firewall isolation, IPv6 semantics and recoverability. Changes that affect networking must have failure-path tests.
- Never log credentials or query/visit histories. Generated secret files must be access restricted. Do not publish third-party rules before checking their redistribution terms.
- Keep proposed performance budgets separate from measured results. Record actual test commands, environment and evidence; do not claim device validation without a device run.
