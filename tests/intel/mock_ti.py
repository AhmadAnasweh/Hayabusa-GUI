"""A local stand-in for VirusTotal (API v3, /api/v3/ip_addresses/<ip>) and AbuseIPDB (API v2, /api/v2/check),
answering in the services' documented JSON shapes, for the GUI test and the manual's screenshots. The app
is pointed at it with SOC_TI_VT_URL / SOC_TI_ABUSE_URL (test only). Answers are invented for documentation
addresses (RFC 5737) of the ACME demo; any other address is "not found".

Keys: "demo-vt-key" and "demo-abuse-key" are accepted, anything else gets 401 like the real services.
Every request is logged to <log> so the test can check exactly which addresses were sent.

usage: python -I mock_ti.py <port> <log.jsonl>
"""
import json
import sys
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse

# ip: (country, vt malicious, vt suspicious, vt harmless, owner, abuse score, reports, usage)
DATA = {
    "192.0.2.1": ("US", 0, 0, 62, "ACME Corp VPN (demo)", 0, 0, "Data Center/Web Hosting/Transit"),
    "192.0.2.2": ("DE", 0, 0, 60, "Partner GmbH (demo)", 0, 0, "Commercial"),
    "192.0.2.3": ("RU", 7, 2, 50, "Example Hosting RU (demo)", 100, 412, "Data Center/Web Hosting/Transit"),
    "192.0.2.4": ("NL", 0, 0, 61, "Example VPS NL (demo)", 12, 3, "Data Center/Web Hosting/Transit"),
    "192.0.2.5": ("CN", 1, 1, 58, "Example Cloud CN (demo)", 40, 27, "Data Center/Web Hosting/Transit"),
    "192.0.2.6": ("US", 0, 0, 63, "Example ISP US (demo)", 0, 0, "Fixed Line ISP"),
    "192.0.2.7": ("IR", 3, 0, 55, "Example Telecom IR (demo)", 85, 96, "Fixed Line ISP"),
}


class H(BaseHTTPRequestHandler):
    log_path = ""

    def log_message(self, *a):
        pass

    def send(self, code, obj):
        b = json.dumps(obj).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(b)))
        self.end_headers()
        self.wfile.write(b)

    def do_GET(self):
        u = urlparse(self.path)
        if u.path.startswith("/api/v3/ip_addresses/"):
            ip = u.path.rsplit("/", 1)[-1]
            self.record("virustotal", ip, self.headers.get("x-apikey"))
            if self.headers.get("x-apikey") != "demo-vt-key":
                return self.send(401, {"error": {"code": "WrongCredentialsError", "message": "Wrong API key"}})
            d = DATA.get(ip)
            if not d:
                return self.send(404, {"error": {"code": "NotFoundError", "message": f'IP address "{ip}" not found'}})
            cc, mal, sus, harm, owner, *_ = d
            return self.send(200, {"data": {"id": ip, "type": "ip_address", "attributes": {
                "country": cc, "as_owner": owner, "asn": 64500 + int(ip.split(".")[-1]), "network": "192.0.2.0/24", "reputation": -mal * 5,
                "last_analysis_stats": {"malicious": mal, "suspicious": sus, "harmless": harm, "undetected": 30, "timeout": 0}}}})
        if u.path == "/api/v2/check":
            ip = parse_qs(u.query).get("ipAddress", [""])[0]
            self.record("abuseipdb", ip, self.headers.get("Key"))
            if self.headers.get("Key") != "demo-abuse-key":
                return self.send(401, {"errors": [{"detail": "Authentication failed. Your API key is either missing, incorrect, or revoked.", "status": 401}]})
            d = DATA.get(ip)
            cc, _, _, _, owner, score, reports, usage = d if d else ("", 0, 0, 0, None, 0, 0, None)
            return self.send(200, {"data": {"ipAddress": ip, "isPublic": ip not in ("127.0.0.1",), "ipVersion": 4, "isWhitelisted": False,
                "abuseConfidenceScore": score, "countryCode": cc or None, "usageType": usage, "isp": owner, "domain": "example.net" if d else None,
                "hostnames": [], "isTor": False, "totalReports": reports, "numDistinctUsers": min(reports, 50), "lastReportedAt": "2026-11-07T10:00:00+00:00" if reports else None}})
        self.send(404, {"error": "unknown path"})

    def record(self, svc, ip, key):
        with open(self.log_path, "a", encoding="utf-8") as f:
            f.write(json.dumps({"service": svc, "ip": ip, "key_ok": key in ("demo-vt-key", "demo-abuse-key")}) + "\n")


def main():
    port = int(sys.argv[1])
    H.log_path = sys.argv[2]
    open(H.log_path, "w").close()
    print(f"mock threat-intel on 127.0.0.1:{port}", flush=True)
    ThreadingHTTPServer(("127.0.0.1", port), H).serve_forever()


if __name__ == "__main__":
    main()
