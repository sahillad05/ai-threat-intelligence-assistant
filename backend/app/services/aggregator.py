"""
Threat Aggregator - Combines intelligence from all sources

Calls VirusTotal and AbuseIPDB concurrently, merges their
results into a single normalized dict that the Gemini
analysis layer can consume.

Logic:
    - IP addresses  → VirusTotal + AbuseIPDB (both)
    - Domains       → VirusTotal only (AbuseIPDB is IP-only)
    - URLs          → VirusTotal only (AbuseIPDB is IP-only)

Usage:
    from app.services.aggregator import ThreatAggregator

    aggregator = ThreatAggregator()
    report = await aggregator.gather_intelligence("8.8.8.8", "ip")
"""

import asyncio
import logging
from datetime import datetime, timezone

from app.services.virustotal_service import VirusTotalService
from app.services.abuseipdb_service import AbuseIPDBService

logger = logging.getLogger("app.services.aggregator")

# ============================================================
# Service Instances (shared across requests)
# ============================================================
vt_service = VirusTotalService()
abuse_service = AbuseIPDBService()


class ThreatAggregator:
    """
    Orchestrates threat data collection and normalization.

    The output dict is designed so Gemini receives everything
    it needs in a single, clean structure — no further lookups.
    """

    SUPPORTED_TYPES = {"ip", "domain", "url"}

    async def gather_intelligence(self, indicator: str, indicator_type: str) -> dict:
        """
        Collect and merge threat intelligence for a given indicator.

        Args:
            indicator:      The value to analyze (e.g., "8.8.8.8", "evil.com")
            indicator_type: One of "ip", "domain", "url"

        Returns:
            A normalized dict with keys:
                indicator, type, timestamp,
                virustotal, abuseipdb,
                combined_verdict
        """
        if indicator_type not in self.SUPPORTED_TYPES:
            return {
                "indicator": indicator,
                "type": indicator_type,
                "error": f"Unsupported indicator type: '{indicator_type}'. "
                         f"Use one of: {', '.join(self.SUPPORTED_TYPES)}",
            }

        logger.info(
            "Aggregator: Gathering intelligence for %s (%s)",
            indicator, indicator_type,
        )

        # ---- Dispatch to the right collector ----
        if indicator_type == "ip":
            vt_data, abuse_data = await self._collect_ip(indicator)
        elif indicator_type == "domain":
            vt_data, abuse_data = await self._collect_domain(indicator)
        else:  # url
            vt_data, abuse_data = await self._collect_url(indicator)

        # ---- Build normalized report ----
        report = self._build_report(indicator, indicator_type, vt_data, abuse_data)

        logger.info(
            "Aggregator: Completed — verdict=%s, vt_malicious=%s, abuse_score=%s",
            report["combined_verdict"]["risk_level"],
            report["virustotal"].get("malicious", "N/A"),
            report["abuseipdb"].get("abuse_confidence_score", "N/A"),
        )

        return report

    # ============================================================
    # Collectors — run API calls concurrently where possible
    # ============================================================

    async def _collect_ip(self, ip: str):
        """IP → call both VT and AbuseIPDB in parallel."""
        vt_data, abuse_data = await asyncio.gather(
            vt_service.analyze_ip(ip),
            abuse_service.check_ip(ip),
        )
        return vt_data, abuse_data

    async def _collect_domain(self, domain: str):
        """Domain → VT only (AbuseIPDB doesn't support domains)."""
        vt_data = await vt_service.analyze_domain(domain)
        abuse_data = {"indicator": domain, "type": "domain", "note": "AbuseIPDB supports IP addresses only."}
        return vt_data, abuse_data

    async def _collect_url(self, url: str):
        """URL → VT only (AbuseIPDB doesn't support URLs)."""
        vt_data = await vt_service.analyze_url(url)
        abuse_data = {"indicator": url, "type": "url", "note": "AbuseIPDB supports IP addresses only."}
        return vt_data, abuse_data

    # ============================================================
    # Report Builder
    # ============================================================

    def _build_report(
        self,
        indicator: str,
        indicator_type: str,
        vt_data: dict,
        abuse_data: dict,
    ) -> dict:
        """
        Merge VT + AbuseIPDB data into a single normalized report.

        Strips raw_response from both to keep the payload lean
        (Gemini doesn't need the full raw dump — just the parsed fields).
        """
        # Remove bulky raw data before sending to Gemini
        vt_clean = {k: v for k, v in vt_data.items() if k != "raw_response"}
        abuse_clean = {k: v for k, v in abuse_data.items() if k != "raw_response"}
        verdict = self._compute_verdict(vt_data, abuse_data)

        # Build the compact summary for Gemini (token-efficient)
        compact = self._build_compact_summary(
            indicator, indicator_type, vt_clean, abuse_clean, verdict
        )

        return {
            "indicator": indicator,
            "type": indicator_type,
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "virustotal": vt_clean,
            "abuseipdb": abuse_clean,
            "combined_verdict": verdict,
            "compact_summary": compact,
        }

    # ============================================================
    # Compact Summary for Gemini
    # ============================================================

    def _build_compact_summary(
        self,
        indicator: str,
        indicator_type: str,
        vt: dict,
        abuse: dict,
        verdict: dict,
    ) -> dict:
        """
        Build a minimal, token-efficient dict that contains only
        the metrics Gemini needs for analysis. This is what gets
        sent in the prompt — NOT the full API responses.

        Distinguishes between historical reports (abuse reports
        accumulated over time) and current detection status
        (live engine scans from VirusTotal).
        """
        summary = {
            "indicator": indicator,
            "type": indicator_type,
            "risk_score": verdict.get("risk_score", 0),
            "risk_level": verdict.get("risk_level", "UNKNOWN"),
            "risk_factors": verdict.get("factors", []),
        }

        # ---- VirusTotal: current detection status ----
        if "error" not in vt:
            total_engines = (
                vt.get("malicious", 0) + vt.get("suspicious", 0)
                + vt.get("harmless", 0) + vt.get("undetected", 0)
            )
            summary["virustotal_current"] = {
                "malicious_detections": vt.get("malicious", 0),
                "suspicious_detections": vt.get("suspicious", 0),
                "clean_detections": vt.get("harmless", 0),
                "total_engines": total_engines,
                "reputation_score": vt.get("reputation", 0),
                "country": vt.get("country", "Unknown"),
                "as_owner": vt.get("as_owner", "Unknown"),
            }
        else:
            summary["virustotal_current"] = {"error": vt["error"]}

        # ---- AbuseIPDB: historical abuse reports ----
        if "error" not in abuse and "note" not in abuse:
            summary["abuseipdb_historical"] = {
                "abuse_confidence_percent": abuse.get("abuse_confidence_score", 0),
                "total_reports": abuse.get("total_reports", 0),
                "distinct_reporters": abuse.get("num_distinct_users", 0),
                "last_reported_at": abuse.get("last_reported_at", None),
                "isp": abuse.get("isp", "Unknown"),
                "usage_type": abuse.get("usage_type", "Unknown"),
                "note": "These are historical abuse reports — not current real-time detections.",
            }
        else:
            reason = abuse.get("note") or abuse.get("error", "Unavailable")
            summary["abuseipdb_historical"] = {"unavailable": reason}

        return summary

    # ============================================================
    # Risk Verdict Calculator
    # ============================================================

    def _compute_verdict(self, vt_data: dict, abuse_data: dict) -> dict:
        """
        Compute a combined risk level from both data sources.

        Scoring logic:
            - VT malicious detections  → weighted heavily
            - VT suspicious detections → moderate weight
            - AbuseIPDB confidence     → weighted heavily
            - VT reputation (negative) → minor weight

        Risk levels:
            CRITICAL  → score >= 80
            HIGH      → score >= 50
            MEDIUM    → score >= 25
            LOW       → score >= 10
            CLEAN     → score < 10
        """
        score = 0
        factors = []

        # ---- VirusTotal signals ----
        vt_malicious = vt_data.get("malicious", 0)
        vt_suspicious = vt_data.get("suspicious", 0)
        vt_reputation = vt_data.get("reputation", 0)

        if "error" not in vt_data:
            if vt_malicious > 0:
                score += min(vt_malicious * 5, 50)   # cap at 50
                factors.append(f"VT: {vt_malicious} malicious detections")
            if vt_suspicious > 0:
                score += min(vt_suspicious * 3, 20)  # cap at 20
                factors.append(f"VT: {vt_suspicious} suspicious detections")
            if vt_reputation < 0:
                score += min(abs(vt_reputation), 15) # cap at 15
                factors.append(f"VT: negative reputation ({vt_reputation})")
        else:
            factors.append(f"VT: unavailable — {vt_data['error']}")

        # ---- AbuseIPDB signals ----
        abuse_score = abuse_data.get("abuse_confidence_score", 0)
        total_reports = abuse_data.get("total_reports", 0)

        if "error" not in abuse_data and "note" not in abuse_data:
            if abuse_score > 0:
                score += min(abuse_score, 50)  # 0-100 scale, cap at 50
                factors.append(f"AbuseIPDB: confidence {abuse_score}%")
            if total_reports > 0:
                factors.append(f"AbuseIPDB: {total_reports} reports")
        elif "note" in abuse_data:
            factors.append(abuse_data["note"])

        # ---- Determine risk level ----
        if score >= 80:
            risk_level = "CRITICAL"
        elif score >= 50:
            risk_level = "HIGH"
        elif score >= 25:
            risk_level = "MEDIUM"
        elif score >= 10:
            risk_level = "LOW"
        else:
            risk_level = "CLEAN"

        return {
            "risk_level": risk_level,
            "risk_score": min(score, 100),
            "factors": factors,
        }
