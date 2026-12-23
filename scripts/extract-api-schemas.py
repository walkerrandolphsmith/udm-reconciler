#!/usr/bin/env python3
"""Extract the request-body schemas this program sends from a UniFi Network
integration OpenAPI document into a small fixture used by the conformance test.

usage: extract-api-schemas.py VERSION OUT.json
fetches https://apidoc-cdn.ui.com/network/vVERSION/integration.json
"""
import json, sys, urllib.request

version, out = sys.argv[1], sys.argv[2]
url = f"https://apidoc-cdn.ui.com/network/v{version}/integration.json"
spec = json.load(urllib.request.urlopen(url))
schemas = spec["components"]["schemas"]

BODIES = {
    "network": ("/v1/sites/{siteId}/networks", "post"),
    "wifi": ("/v1/sites/{siteId}/wifi/broadcasts", "post"),
    "zone": ("/v1/sites/{siteId}/firewall/zones", "post"),
    "policy": ("/v1/sites/{siteId}/firewall/policies", "post"),
    "ordering": ("/v1/sites/{siteId}/firewall/policies/ordering", "put"),
}

keep = {}

def walk(node):
    if isinstance(node, dict):
        ref = node.get("$ref")
        if ref:
            name = ref.split("/")[-1]
            if name not in keep:
                keep[name] = None
                keep[name] = strip(schemas[name])
                walk(keep[name])
        # Discriminator mappings name their subschemas as plain strings, not $ref objects.
        for target in (node.get("mapping") or {}).values():
            if isinstance(target, str) and target.startswith("#/components/schemas/"):
                walk({"$ref": target})
        for v in node.values():
            walk(v)
    elif isinstance(node, list):
        for v in node:
            walk(v)

def strip(node):
    if isinstance(node, dict):
        return {k: strip(v) for k, v in node.items()
                if k not in ("description", "title", "example", "examples")}
    if isinstance(node, list):
        return [strip(v) for v in node]
    return node

bodies = {}
for key, (path, method) in BODIES.items():
    ref = spec["paths"][path][method]["requestBody"]["content"]["application/json"]["schema"]
    bodies[key] = ref
    walk(ref)

json.dump({"version": version, "bodies": bodies, "schemas": dict(sorted(keep.items()))},
          open(out, "w"), indent=1, sort_keys=True)
