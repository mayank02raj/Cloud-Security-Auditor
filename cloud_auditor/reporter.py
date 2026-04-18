# cloud_auditor/reporter.py

"""Report generation in HTML and JSON formats."""

from __future__ import annotations

import json
import logging
import os
from datetime import datetime
from typing import Any

from cloud_auditor.exceptions import ReportError
from cloud_auditor.models import AuditReport, Severity

logger = logging.getLogger(__name__)

_SEV_COLORS = {
    "CRITICAL": "#dc3545", "HIGH": "#fd7e14",
    "MEDIUM": "#ffc107", "LOW": "#17a2b8", "INFO": "#6c757d",
}


class ReportGenerator:
    def __init__(self, output_dir: str = "output") -> None:
        self._output_dir = output_dir
        os.makedirs(output_dir, exist_ok=True)

    def generate_json(self, report: AuditReport, filename: str | None = None) -> str:
        if not filename:
            filename = f"audit_{datetime.now().strftime('%Y%m%d_%H%M%S')}.json"
        path = os.path.join(self._output_dir, filename)

        data = {
            "summary": report.summary(),
            "findings": [f.to_dict() for f in report.findings],
            "errors": report.errors,
        }
        with open(path, "w") as f:
            json.dump(data, f, indent=2, default=str)

        logger.info(f"JSON report: {path}")
        return path

    def generate_html(self, report: AuditReport, filename: str | None = None) -> str:
        if not filename:
            filename = f"audit_{datetime.now().strftime('%Y%m%d_%H%M%S')}.html"
        path = os.path.join(self._output_dir, filename)

        try:
            html = self._build_html(report)
            with open(path, "w") as f:
                f.write(html)
            logger.info(f"HTML report: {path}")
            return path
        except Exception as e:
            raise ReportError(f"HTML generation failed: {e}") from e

    def _build_html(self, report: AuditReport) -> str:
        summary = report.summary()
        by_sev = report.by_severity()
        by_svc = report.by_service()

        cards = ""
        for sev_name, count in summary.get("by_severity", {}).items():
            color = _SEV_COLORS.get(sev_name, "#888")
            cards += f'<div class="card" style="border-left:4px solid {color}"><div class="label">{sev_name}</div><div class="val" style="color:{color}">{count}</div></div>'

        findings_html = ""
        for sev in ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"):
            findings = by_sev.get(sev, [])
            if not findings:
                continue
            color = _SEV_COLORS[sev]
            rows = ""
            for f in findings:
                res = f.resource.replace("<", "&lt;")
                desc = f.description.replace("<", "&lt;")
                rem = f.remediation.replace("<", "&lt;")
                cis = f"<p><b>CIS:</b> {f.cis_benchmark}</p>" if f.cis_benchmark else ""
                rows += f"""<tr><td><code>{f.check_id}</code></td><td>{f.title}</td>
                    <td>{f.service}</td><td class="res">{res}</td><td>{f.region}</td>
                    <td><details><summary>View</summary><p>{desc}</p><p><b>Fix:</b> {rem}</p>{cis}</details></td></tr>"""

            findings_html += f"""<div class="sec"><h2 style="color:{color}">{sev} ({len(findings)})</h2>
                <table><thead><tr><th>ID</th><th>Title</th><th>Service</th><th>Resource</th><th>Region</th><th>Details</th></tr></thead>
                <tbody>{rows}</tbody></table></div>"""

        svc_items = ""
        for svc, findings in by_svc.items():
            sev_counts = {}
            for f in findings:
                sev_counts[f.severity.value] = sev_counts.get(f.severity.value, 0) + 1
            counts_str = ", ".join(f"{k}: {v}" for k, v in sorted(sev_counts.items()))
            svc_items += f"<li><b>{svc}</b>: {len(findings)} ({counts_str})</li>"

        regions = ", ".join(summary.get("regions_scanned", [])) or "N/A"

        return f"""<!DOCTYPE html><html><head><title>Security Audit Report</title>
<style>
*{{margin:0;padding:0;box-sizing:border-box}}
body{{background:#f5f6fa;color:#2c3e50;font-family:-apple-system,sans-serif;padding:30px;max-width:1300px;margin:0 auto}}
h1{{margin-bottom:5px;font-size:1.7em}}
.meta{{color:#7f8c8d;margin-bottom:20px;font-size:.85em}}
.cards{{display:grid;grid-template-columns:repeat(auto-fit,minmax(140px,1fr));gap:12px;margin-bottom:25px}}
.card{{background:#fff;border-radius:8px;padding:18px;box-shadow:0 2px 4px rgba(0,0,0,.08)}}
.label{{color:#7f8c8d;font-size:.75em;text-transform:uppercase;margin-bottom:5px}}
.val{{font-size:1.8em;font-weight:bold}}
.sec{{margin-bottom:25px}}
.sec h2{{margin-bottom:8px;font-size:1.1em}}
table{{width:100%;border-collapse:collapse;background:#fff;border-radius:8px;overflow:hidden;box-shadow:0 2px 4px rgba(0,0,0,.08)}}
th{{background:#34495e;color:#fff;padding:10px 12px;text-align:left;font-size:.8em;text-transform:uppercase}}
td{{padding:9px 12px;border-bottom:1px solid #ecf0f1;font-size:.85em;vertical-align:top}}
tr:hover{{background:#f8f9fa}}
.res{{max-width:180px;word-break:break-all;font-family:monospace;font-size:.8em;color:#555}}
details summary{{color:#3498db;cursor:pointer;font-weight:500}}
details p{{margin-top:6px;line-height:1.4;color:#555}}
code{{background:#ecf0f1;padding:2px 5px;border-radius:3px;font-size:.8em}}
.svc{{background:#fff;border-radius:8px;padding:18px;margin-bottom:25px;box-shadow:0 2px 4px rgba(0,0,0,.08)}}
.svc ul{{list-style:none;padding:0}} .svc li{{padding:6px 0;border-bottom:1px solid #ecf0f1}}
</style></head><body>
<h1>Cloud Security Audit Report</h1>
<div class="meta">Account: {summary['account_id']} | Regions: {regions} | {summary['timestamp'][:19]} | Checks: {', '.join(summary['checks_run'])}</div>
<div class="cards"><div class="card" style="border-left:4px solid #2ecc71"><div class="label">Total</div><div class="val">{summary['total_findings']}</div></div>{cards}</div>
{"<div style='background:#fff3cd;border-radius:8px;padding:12px;margin-bottom:20px;border:1px solid #ffc107'><b>Errors:</b> " + str(summary['errors']) + " checks had errors.</div>" if summary['errors'] else ""}
<div class="svc"><h2>By Service</h2><ul>{svc_items}</ul></div>
{findings_html}
<footer style="text-align:center;color:#95a5a6;padding:20px;font-size:.8em">Cloud Security Auditor v1.0</footer>
</body></html>"""
