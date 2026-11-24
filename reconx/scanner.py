"""Safe scanner adapter placeholder.

Do not add arbitrary target execution here. Before integrating Nmap, ZAP or Nuclei:
1. Re-check the asset against the authorization scope registry.
2. Require explicit operator approval for active checks.
3. Apply conservative rate limits and timeouts.
4. Record exact tool version, command profile and evidence.
5. Never accept raw shell commands from API clients.
"""

def run_assessment(asset: str, profile: str) -> list[dict]:
    # No network activity is performed by this starter.
    return []
