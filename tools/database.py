"""
API-based database lookup tools for AIMAL.
Shodan, VirusTotal, NVD/CVE, Have I Been Pwned, Censys.
These make async HTTP calls — no subprocess.
"""

import json
import logging
from typing import Any

import aiohttp

logger = logging.getLogger(__name__)

# Tool schemas exposed to the AI
DATABASE_TOOL_SCHEMAS: list[dict] = [
    {
        "name": "shodan_lookup",
        "description": (
            "Look up an IP address in Shodan to get open ports, running services, "
            "banners, CVEs, and other internet-facing information."
        ),
        "input_schema": {
            "type": "object",
            "properties": {
                "ip": {"type": "string", "description": "IP address to look up"},
            },
            "required": ["ip"],
        },
    },
    {
        "name": "shodan_search",
        "description": "Search Shodan using a query string. Find exposed services, devices, and vulnerabilities.",
        "input_schema": {
            "type": "object",
            "properties": {
                "query": {"type": "string", "description": "Shodan search query, e.g. 'apache port:80 country:US'"},
                "limit": {"type": "integer", "description": "Max results (default 10)", "default": 10},
            },
            "required": ["query"],
        },
    },
    {
        "name": "virustotal_lookup",
        "description": "Check an IP, domain, URL, or file hash against VirusTotal for malware and reputation data.",
        "input_schema": {
            "type": "object",
            "properties": {
                "indicator": {"type": "string", "description": "IP, domain, URL, or MD5/SHA1/SHA256 hash"},
                "indicator_type": {
                    "type": "string",
                    "enum": ["ip", "domain", "url", "hash"],
                    "description": "Type of indicator",
                },
            },
            "required": ["indicator", "indicator_type"],
        },
    },
    {
        "name": "cve_lookup",
        "description": "Look up a specific CVE ID in the NVD database to get CVSS score, description, and affected products.",
        "input_schema": {
            "type": "object",
            "properties": {
                "cve_id": {"type": "string", "description": "CVE ID, e.g. 'CVE-2021-44228'"},
            },
            "required": ["cve_id"],
        },
    },
    {
        "name": "cve_search",
        "description": "Search NVD for CVEs affecting a specific product and version. Useful after identifying service versions.",
        "input_schema": {
            "type": "object",
            "properties": {
                "product": {"type": "string", "description": "Product name, e.g. 'apache', 'openssh', 'log4j'"},
                "version": {"type": "string", "description": "Version string, e.g. '2.2.14'"},
                "limit": {"type": "integer", "description": "Max results", "default": 10},
            },
            "required": ["product"],
        },
    },
    {
        "name": "hibp_check",
        "description": "Check if an email address has appeared in known data breaches (Have I Been Pwned).",
        "input_schema": {
            "type": "object",
            "properties": {
                "email": {"type": "string", "description": "Email address to check"},
            },
            "required": ["email"],
        },
    },
    {
        "name": "censys_lookup",
        "description": "Look up a host in Censys for certificate, banner, and service information.",
        "input_schema": {
            "type": "object",
            "properties": {
                "ip": {"type": "string", "description": "IP address to look up"},
            },
            "required": ["ip"],
        },
    },
]


class DatabaseLookup:
    def __init__(self, config: dict):
        apis = config.get("apis", {})
        self.shodan_key = apis.get("shodan_key", "")
        self.vt_key = apis.get("virustotal_key", "")
        self.censys_id = apis.get("censys_id", "")
        self.censys_secret = apis.get("censys_secret", "")
        self.hibp_key = apis.get("hibp_key", "")

    async def run(self, tool_name: str, params: dict) -> str:
        """Route tool call to the appropriate lookup method. Returns JSON string."""
        dispatch = {
            "shodan_lookup": self.shodan_lookup,
            "shodan_search": self.shodan_search,
            "virustotal_lookup": self.virustotal_lookup,
            "cve_lookup": self.cve_lookup,
            "cve_search": self.cve_search,
            "hibp_check": self.hibp_check,
            "censys_lookup": self.censys_lookup,
        }
        handler = dispatch.get(tool_name)
        if not handler:
            return json.dumps({"error": f"Unknown database tool: {tool_name}"})
        try:
            result = await handler(**params)
            return json.dumps(result, indent=2, default=str)
        except Exception as e:
            logger.error(f"Database lookup error ({tool_name}): {e}")
            return json.dumps({"error": str(e)})

    async def shodan_lookup(self, ip: str) -> dict:
        if not self.shodan_key:
            return {"error": "Shodan API key not configured (config.yaml → apis.shodan_key)"}
        url = f"https://api.shodan.io/shodan/host/{ip}?key={self.shodan_key}"
        return await self._get(url)

    async def shodan_search(self, query: str, limit: int = 10) -> dict:
        if not self.shodan_key:
            return {"error": "Shodan API key not configured"}
        url = f"https://api.shodan.io/shodan/host/search?key={self.shodan_key}&query={query}&limit={limit}"
        return await self._get(url)

    async def virustotal_lookup(self, indicator: str, indicator_type: str) -> dict:
        if not self.vt_key:
            return {"error": "VirusTotal API key not configured (config.yaml → apis.virustotal_key)"}
        endpoints = {
            "ip": f"https://www.virustotal.com/api/v3/ip_addresses/{indicator}",
            "domain": f"https://www.virustotal.com/api/v3/domains/{indicator}",
            "url": f"https://www.virustotal.com/api/v3/urls/{indicator}",
            "hash": f"https://www.virustotal.com/api/v3/files/{indicator}",
        }
        url = endpoints.get(indicator_type)
        if not url:
            return {"error": f"Unknown indicator type: {indicator_type}"}
        headers = {"x-apikey": self.vt_key}
        return await self._get(url, headers=headers)

    async def cve_lookup(self, cve_id: str) -> dict:
        # NVD API v2 — no auth required
        url = f"https://services.nvd.nist.gov/rest/json/cves/2.0?cveId={cve_id}"
        data = await self._get(url)
        if "vulnerabilities" in data and data["vulnerabilities"]:
            vuln = data["vulnerabilities"][0]["cve"]
            return {
                "id": vuln.get("id"),
                "description": vuln.get("descriptions", [{}])[0].get("value", ""),
                "cvss_v3": vuln.get("metrics", {}).get("cvssMetricV31", [{}])[0].get("cvssData", {}).get("baseScore"),
                "severity": vuln.get("metrics", {}).get("cvssMetricV31", [{}])[0].get("cvssData", {}).get("baseSeverity"),
                "published": vuln.get("published"),
                "references": [r["url"] for r in vuln.get("references", [])[:5]],
            }
        return data

    async def cve_search(self, product: str, version: str = "", limit: int = 10) -> dict:
        params = f"keywordSearch={product}"
        if version:
            params += f" {version}"
        url = f"https://services.nvd.nist.gov/rest/json/cves/2.0?{params}&resultsPerPage={limit}"
        data = await self._get(url)
        if "vulnerabilities" in data:
            results = []
            for item in data["vulnerabilities"]:
                cve = item["cve"]
                results.append({
                    "id": cve.get("id"),
                    "description": cve.get("descriptions", [{}])[0].get("value", "")[:200],
                    "cvss_score": cve.get("metrics", {}).get("cvssMetricV31", [{}])[0].get("cvssData", {}).get("baseScore"),
                    "severity": cve.get("metrics", {}).get("cvssMetricV31", [{}])[0].get("cvssData", {}).get("baseSeverity"),
                })
            return {"product": product, "version": version, "cves": results, "total": data.get("totalResults", 0)}
        return data

    async def hibp_check(self, email: str) -> dict:
        url = f"https://haveibeenpwned.com/api/v3/breachedaccount/{email}?truncateResponse=false"
        headers = {
            "hibp-api-key": self.hibp_key,
            "user-agent": "AIMAL-PenTest-Tool",
        }
        if not self.hibp_key:
            return {"error": "HIBP API key not configured (config.yaml → apis.hibp_key)"}
        async with aiohttp.ClientSession() as session:
            async with session.get(url, headers=headers) as resp:
                if resp.status == 404:
                    return {"email": email, "breached": False, "breaches": []}
                if resp.status == 200:
                    data = await resp.json()
                    return {
                        "email": email,
                        "breached": True,
                        "breach_count": len(data),
                        "breaches": [{"name": b["Name"], "date": b.get("BreachDate"), "data_classes": b.get("DataClasses", [])} for b in data[:10]],
                    }
                return {"error": f"HIBP API returned {resp.status}"}

    async def censys_lookup(self, ip: str) -> dict:
        if not self.censys_id or not self.censys_secret:
            return {"error": "Censys credentials not configured (config.yaml → apis.censys_id / censys_secret)"}
        url = f"https://search.censys.io/api/v2/hosts/{ip}"
        auth = aiohttp.BasicAuth(self.censys_id, self.censys_secret)
        return await self._get(url, auth=auth)

    async def _get(self, url: str, headers: dict | None = None, auth=None) -> dict | list:
        try:
            async with aiohttp.ClientSession() as session:
                async with session.get(url, headers=headers, auth=auth, timeout=aiohttp.ClientTimeout(total=30)) as resp:
                    if resp.content_type == "application/json":
                        return await resp.json()
                    text = await resp.text()
                    return {"status": resp.status, "body": text[:2000]}
        except aiohttp.ClientError as e:
            return {"error": f"HTTP error: {e}"}
        except Exception as e:
            return {"error": str(e)}
