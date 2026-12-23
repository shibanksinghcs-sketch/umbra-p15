"""Printable HTML session report renderer (escaped, zero external assets)."""

from __future__ import annotations

import html
from datetime import datetime, timezone

from app.schemas.alert import Alert
from app.schemas.api import SessionJsonReport

_SEVERITY_STYLES: dict[str, str] = {
    "critical": "background:#7f1d1d;color:#fecaca;border-color:#991b1b;",
    "high": "background:#7c2d12;color:#fed7aa;border-color:#9a3412;",
    "medium": "background:#78350f;color:#fde68a;border-color:#92400e;",
    "low": "background:#1e293b;color:#cbd5e1;border-color:#334155;",
}

_ORIGIN_STYLES: dict[str, str] = {
    "SYNTHETIC": "background:#451a03;color:#fde68a;border-color:#92400e;",
    "REAL_CAPTURE": "background:#064e3b;color:#a7f3d0;border-color:#065f46;",
    "LIVE": "background:#1e3a5f;color:#bae6fd;border-color:#0369a1;",
}

_REPORT_CSS = """
    * { box-sizing: border-box; }
    body {
      margin: 0;
      padding: 28px;
      font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto,
        "Helvetica Neue", Arial, sans-serif;
      font-size: 13px;
      line-height: 1.5;
      color: #0f172a;
      background: #f8fafc;
    }
    .container {
      max-width: 1080px;
      margin: 0 auto;
      background: #ffffff;
      border: 1px solid #cbd5e1;
      border-radius: 6px;
      padding: 28px 32px;
    }
    h1 { margin: 0 0 4px 0; font-size: 22px; letter-spacing: -0.02em; }
    h2 {
      margin: 26px 0 10px 0;
      padding-bottom: 6px;
      border-bottom: 1px solid #cbd5e1;
      font-size: 15px;
      text-transform: uppercase;
      letter-spacing: 0.04em;
      color: #1e293b;
    }
    h3 { margin: 0; font-size: 14px; color: #0f172a; }
    h4 {
      margin: 0 0 6px 0;
      font-size: 12px;
      text-transform: uppercase;
      letter-spacing: 0.03em;
      color: #334155;
    }
    p { margin: 6px 0; }
    .mono {
      font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
      font-variant-numeric: tabular-nums;
    }
    .num { text-align: right; }
    .muted-text { color: #64748b; }
    .report-header {
      display: flex;
      flex-wrap: wrap;
      justify-content: space-between;
      align-items: flex-start;
      gap: 12px;
      border-bottom: 2px solid #0f172a;
      padding-bottom: 14px;
    }
    .badge-group { display: flex; flex-wrap: wrap; gap: 6px; align-items: center; }
    .badge {
      display: inline-block;
      padding: 3px 8px;
      border-radius: 4px;
      border: 1px solid #cbd5e1;
      font-size: 11px;
      font-weight: 600;
      font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
      letter-spacing: 0.02em;
    }
    .conf-badge { background: #f1f5f9; color: #0f172a; border-color: #94a3b8; }
    .passive-badge { background: #ecfdf5; color: #065f46; border-color: #6ee7b7; }
    .banner-synthetic {
      margin-top: 14px;
      padding: 10px 14px;
      border: 1px solid #d97706;
      background: #fffbeb;
      color: #78350f;
      border-radius: 4px;
      font-size: 12px;
    }
    .kpi-grid {
      display: grid;
      grid-template-columns: repeat(auto-fit, minmax(145px, 1fr));
      gap: 10px;
      margin-top: 12px;
    }
    .kpi {
      border: 1px solid #cbd5e1;
      border-radius: 4px;
      padding: 10px 12px;
      background: #f8fafc;
    }
    .kpi-label {
      font-size: 11px;
      color: #475569;
      text-transform: uppercase;
      letter-spacing: 0.03em;
    }
    .kpi-value { margin-top: 4px; font-size: 17px; font-weight: 700; color: #0f172a; }
    .two-col { display: grid; grid-template-columns: 1fr 1fr; gap: 16px; margin-top: 10px; }
    .table-wrap { overflow-x: auto; margin-top: 8px; }
    table { width: 100%; border-collapse: collapse; font-size: 12px; }
    th, td { border: 1px solid #cbd5e1; padding: 6px 8px; text-align: left; vertical-align: top; }
    th { background: #f1f5f9; font-weight: 600; color: #334155; }
    .alert-card {
      border: 1px solid #94a3b8;
      border-left: 4px solid #334155;
      border-radius: 4px;
      padding: 14px 16px;
      margin-top: 14px;
      background: #ffffff;
      page-break-inside: avoid;
    }
    .alert-header {
      display: flex;
      flex-wrap: wrap;
      justify-content: space-between;
      gap: 10px;
      align-items: flex-start;
    }
    .meta-line { font-size: 11px; color: #475569; margin: 4px 0; }
    .explanation { margin: 8px 0; color: #1e293b; }
    .timeline-row {
      display: flex;
      flex-wrap: wrap;
      gap: 14px;
      padding: 8px 10px;
      margin: 8px 0;
      background: #f1f5f9;
      border: 1px solid #cbd5e1;
      border-radius: 4px;
      font-size: 11px;
    }
    .pill {
      display: inline-block;
      padding: 1px 6px;
      border-radius: 3px;
      font-size: 10px;
      font-weight: 600;
      text-transform: uppercase;
      font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
    }
    .level-observed { background: #e0f2fe; color: #075985; border: 1px solid #7dd3fc; }
    .level-indicator { background: #fef3c7; color: #92400e; border: 1px solid #fcd34d; }
    .level-inferred { background: #f3e8ff; color: #6b21a8; border: 1px solid #d8b4fe; }
    .visibility-box {
      margin-top: 10px;
      padding: 10px 12px;
      border: 1px solid #d97706;
      background: #fffbeb;
      border-radius: 4px;
      font-size: 12px;
    }
    .visibility-box.muted { border-color: #cbd5e1; background: #f8fafc; color: #475569; }
    .visibility-box ul, .steps-box ol, .kv-list { margin: 4px 0 0 18px; padding: 0; }
    .steps-box { margin-top: 10px; font-size: 12px; }
    .sub-block { margin-top: 10px; font-size: 12px; }
    .kv-list { display: flex; flex-wrap: wrap; gap: 6px 18px; list-style: disc; }
    .empty-box {
      padding: 14px;
      border: 1px dashed #94a3b8;
      border-radius: 4px;
      color: #475569;
      background: #f8fafc;
    }
    .disclaimer {
      margin-top: 20px;
      padding: 10px 14px;
      border: 1px solid #94a3b8;
      background: #f1f5f9;
      font-size: 11px;
      color: #334155;
      border-radius: 4px;
    }
    .print-actions { margin-top: 12px; }
    .btn-print {
      padding: 6px 12px;
      border: 1px solid #0f172a;
      background: #0f172a;
      color: #ffffff;
      border-radius: 4px;
      font-size: 12px;
      cursor: pointer;
    }
    @media (max-width: 760px) {
      .two-col { grid-template-columns: 1fr; }
    }
    @media print {
      body { background: #ffffff; padding: 0; }
      .container { border: none; padding: 0; max-width: none; }
      .print-actions { display: none; }
      .alert-card { break-inside: avoid; }
    }
"""


def _esc(value: object) -> str:
    return html.escape(str(value), quote=True)


def _fmt_bytes(num_bytes: int) -> str:
    size = float(max(0, num_bytes))
    for unit in ("B", "KB", "MB", "GB"):
        if size < 1024.0 or unit == "GB":
            return f"{int(size)} {unit}" if unit == "B" else f"{size:.2f} {unit}"
        size /= 1024.0
    return f"{num_bytes} B"


def _fmt_epoch(ts: float | None) -> str:
    if ts is None:
        return "N/A"
    try:
        dt = datetime.fromtimestamp(ts, tz=timezone.utc)
        return dt.strftime("%Y-%m-%d %H:%M:%S.%f")[:-3] + " UTC"
    except (OSError, OverflowError, ValueError):
        return f"{ts:.3f}"


def _fmt_iso(dt: datetime | None) -> str:
    if dt is None:
        return "N/A"
    return dt.astimezone(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")


def _kpi_card(label: str, value: str) -> str:
    return (
        '<div class="kpi">'
        f'<div class="kpi-label">{label}</div>'
        f'<div class="kpi-value mono">{value}</div>'
        "</div>"
    )


def _render_alert_section(alert: Alert, idx: int) -> str:
    sev_style = _SEVERITY_STYLES.get(alert.severity, _SEVERITY_STYLES["low"])
    origin_style = _ORIGIN_STYLES.get(alert.data_origin, _ORIGIN_STYLES["SYNTHETIC"])

    src = _esc(alert.src_ip or "*")
    if alert.src_port is not None:
        src += f":{_esc(alert.src_port)}"
    dst = _esc(alert.dst_ip or "*")
    if alert.dst_port is not None:
        dst += f":{_esc(alert.dst_port)}"

    evidence_rows = []
    for ev in alert.evidence:
        evidence_rows.append(
            "<tr>"
            f'<td class="mono">{_esc(ev.feature)}</td>'
            f'<td class="mono num">{_esc(ev.value)}</td>'
            f'<td class="mono num">{_esc(ev.threshold)}</td>'
            f'<td><span class="pill level-{_esc(ev.evidence_level)}">'
            f"{_esc(ev.evidence_level)}</span></td>"
            f"<td>{_esc(ev.description)}</td>"
            "</tr>"
        )

    breakdown_items = [
        f'<li><span class="mono">{_esc(k)}</span>: <strong class="mono">{v:.4f}</strong></li>'
        for k, v in sorted(alert.confidence_breakdown.items())
    ]

    first_ev = _esc(_fmt_epoch(alert.first_evidence_ts))
    last_ev = _esc(_fmt_epoch(alert.last_evidence_ts))
    emitted = _esc(_fmt_iso(alert.timestamp))
    timeline_html = (
        '<div class="timeline-row">'
        f'<span><strong>First evidence:</strong> <span class="mono">{first_ev}</span></span>'
        f'<span><strong>Last evidence:</strong> <span class="mono">{last_ev}</span></span>'
        f'<span><strong>Emitted:</strong> <span class="mono">{emitted}</span></span>'
        f'<span><strong>Latency:</strong> '
        f'<span class="mono">{alert.detection_latency_ms:.2f} ms</span></span>'
        "</div>"
    )

    if alert.visibility_notes:
        notes_li = "".join(f"<li>{_esc(note)}</li>" for note in alert.visibility_notes)
        visibility_html = (
            '<div class="visibility-box">'
            "<h4>What could not be observed (Visibility Notes)</h4>"
            f"<ul>{notes_li}</ul>"
            "</div>"
        )
    else:
        visibility_html = (
            '<div class="visibility-box muted">'
            "<h4>What could not be observed (Visibility Notes)</h4>"
            "<p>No missing return-path visibility notes were recorded for this alert.</p>"
            "</div>"
        )

    steps_html = ""
    if alert.recommended_steps:
        steps_li = "".join(f"<li>{_esc(step)}</li>" for step in alert.recommended_steps)
        steps_html = (
            '<div class="steps-box">'
            "<h4>Recommended Investigation Steps</h4>"
            f"<ol>{steps_li}</ol>"
            "</div>"
        )

    raw_flows = alert.flow_ids or ([alert.flow_id] if alert.flow_id else [])
    flows_text = ", ".join(_esc(fid) for fid in raw_flows) or "None recorded"

    breakdown_block = (
        '<div class="sub-block"><h4>Confidence Breakdown</h4>'
        f'<ul class="kv-list">{"".join(breakdown_items)}</ul></div>'
        if breakdown_items
        else ""
    )

    return f"""
<article class="alert-card">
  <header class="alert-header">
    <div>
      <span class="mono muted-text">#{idx}</span>
      <h3>
        {_esc(alert.threat_class)} &mdash;
        <span class="mono">{src}</span> &rarr; <span class="mono">{dst}</span>
      </h3>
      <p class="meta-line">
        Protocol: <strong class="mono">{_esc(alert.protocol)}</strong> &bull;
        Detector: <strong class="mono">{_esc(alert.detector)}</strong> &bull;
        Model: <strong class="mono">{_esc(alert.model_version)}</strong> &bull;
        Alert ID: <span class="mono">{_esc(alert.alert_id)}</span>
      </p>
    </div>
    <div class="badge-group">
      <span class="badge" style="{sev_style}">{_esc(alert.severity.upper())}</span>
      <span class="badge" style="{origin_style}">{_esc(alert.data_origin)}</span>
      <span class="badge conf-badge">Confidence: {alert.confidence:.2f}</span>
    </div>
  </header>

  <p class="explanation">{_esc(alert.explanation)}</p>
  {timeline_html}

  <div class="table-wrap">
    <table>
      <thead>
        <tr>
          <th>Feature</th>
          <th class="num">Value</th>
          <th class="num">Threshold</th>
          <th>Level</th>
          <th>Description</th>
        </tr>
      </thead>
      <tbody>
        {"".join(evidence_rows)}
      </tbody>
    </table>
  </div>

  <p class="meta-line"><strong>Related flow IDs:</strong> <span class="mono">{flows_text}</span></p>
  {breakdown_block}
  {visibility_html}
  {steps_html}
</article>
"""


def render_html_report(report: SessionJsonReport) -> str:
    """Render a self-contained printable HTML threat report from SessionJsonReport."""
    session = report.session
    stats = report.stats
    metrics = report.metrics
    origin_style = _ORIGIN_STYLES.get(session.data_origin, _ORIGIN_STYLES["SYNTHETIC"])

    synthetic_banner = ""
    if session.data_origin == "SYNTHETIC":
        synthetic_banner = (
            '<div class="banner-synthetic">'
            "<strong>SYNTHETIC DATA NOTICE:</strong> All metrics and alerts in this report "
            "originate from a labelled synthetic capture processed through the real streaming "
            "pipeline. Synthetic results do not imply real-world accuracy."
            "</div>"
        )

    sev_rows = "".join(
        f'<tr><td class="mono">{_esc(k)}</td><td class="mono num">{_esc(v)}</td></tr>'
        for k, v in sorted(stats.severity_distribution.items())
    ) or '<tr><td colspan="2" class="muted-text">No alerts recorded.</td></tr>'

    cls_rows = "".join(
        f'<tr><td class="mono">{_esc(k)}</td><td class="mono num">{_esc(v)}</td></tr>'
        for k, v in sorted(stats.threat_class_distribution.items())
    ) or '<tr><td colspan="2" class="muted-text">No threat classes triggered.</td></tr>'

    proto_rows = "".join(
        f'<tr><td class="mono">{_esc(k)}</td><td class="mono num">{_esc(v)}</td></tr>'
        for k, v in sorted(stats.protocol_mix.items(), key=lambda kv: kv[1], reverse=True)
    ) or '<tr><td colspan="2" class="muted-text">No protocol traffic recorded.</td></tr>'

    talker_rows = "".join(
        f'<tr><td class="mono">{_esc(t.ip)}</td>'
        f'<td class="mono num">{t.packets:,}</td>'
        f'<td class="mono num">{_esc(_fmt_bytes(t.bytes))}</td></tr>'
        for t in stats.top_talkers[:10]
    ) or '<tr><td colspan="3" class="muted-text">No talkers recorded.</td></tr>'

    summary_notes_li = "".join(f"<li>{_esc(n)}</li>" for n in report.summary_notes)

    if report.alerts:
        alerts_html = "\n".join(
            _render_alert_section(alert, idx)
            for idx, alert in enumerate(report.alerts, start=1)
        )
    else:
        alerts_html = (
            '<div class="empty-box">'
            "No alerts were triggered for this session. This means no processed window crossed "
            "the configured detector thresholds."
            "</div>"
        )

    detectors_enabled = report.config_snapshot.get("detectors_enabled", [])
    detectors_str = (
        ", ".join(_esc(d) for d in detectors_enabled)
        if isinstance(detectors_enabled, list) and detectors_enabled
        else "default"
    )

    session_kpis = "".join(
        [
            _kpi_card("Packets Processed", f"{session.packets_processed:,}"),
            _kpi_card(
                "Skipped / Malformed",
                f"{session.packets_skipped:,} / {session.packets_malformed:,}",
            ),
            _kpi_card("Total Bytes", _esc(_fmt_bytes(session.bytes_total))),
            _kpi_card("Flows Created", f"{session.flows_count:,}"),
            _kpi_card("Alerts Emitted", f"{len(report.alerts):,}"),
            _kpi_card("Avg Rate (pps)", f"{stats.pps:,.2f}"),
        ]
    )

    latency_str = (
        f"{metrics.latency_p50_ms:.1f} / {metrics.latency_p95_ms:.1f} / "
        f"{metrics.latency_p99_ms:.1f} ms"
    )
    pipeline_kpis = "".join(
        [
            _kpi_card("Queue Depth / Max", f"{metrics.queue_depth} / {metrics.queue_maxsize}"),
            _kpi_card("Dropped Packets", f"{metrics.dropped_packets:,}"),
            _kpi_card("Backpressure Events", f"{metrics.backpressure_events:,}"),
            _kpi_card("Packets / sec", f"{metrics.packets_per_sec:,.2f}"),
            _kpi_card("Flows / sec", f"{metrics.flows_per_sec:,.2f}"),
            _kpi_card("Latency p50/p95/p99", latency_str),
            _kpi_card("Memory RSS", f"{metrics.memory_rss_mb:.2f} MB"),
            _kpi_card(
                "Flows Active / Evicted",
                f"{metrics.flows_active:,} / {metrics.flows_evicted:,}",
            ),
        ]
    )

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
  <title>UMBRA Session Report &mdash; {_esc(session.session_id)}</title>
  <style>{_REPORT_CSS}</style>
</head>
<body>
  <main class="container">
    <header class="report-header">
      <div>
        <h1>UMBRA Passive Threat Analysis Report</h1>
        <p class="meta-line">
          Session: <strong class="mono">{_esc(session.session_id)}</strong> &bull;
          File: <strong class="mono">{_esc(session.filename)}</strong> &bull;
          Status: <strong class="mono">{_esc(session.status)}</strong> &bull;
          Speed: <strong class="mono">{_esc(session.speed)}</strong>
        </p>
        <p class="meta-line">
          Generated: <span class="mono">{_esc(_fmt_iso(report.generated_at))}</span> &bull;
          Started: <span class="mono">{_esc(_fmt_iso(session.started_at))}</span> &bull;
          Completed: <span class="mono">{_esc(_fmt_iso(session.completed_at))}</span>
        </p>
      </div>
      <div class="badge-group">
        <span class="badge" style="{origin_style}">{_esc(session.data_origin)}</span>
        <span class="badge passive-badge">PASSIVE_ONLY</span>
        <div class="print-actions">
          <button type="button" class="btn-print" onclick="window.print()">
            Print / Save PDF
          </button>
        </div>
      </div>
    </header>

    {synthetic_banner}

    <h2>Session Summary</h2>
    <div class="kpi-grid">{session_kpis}</div>

    <div class="two-col">
      <div>
        <h4>Alerts by Severity</h4>
        <table>
          <thead><tr><th>Severity</th><th class="num">Count</th></tr></thead>
          <tbody>{sev_rows}</tbody>
        </table>
      </div>
      <div>
        <h4>Alerts by Threat Class</h4>
        <table>
          <thead><tr><th>Threat Class</th><th class="num">Count</th></tr></thead>
          <tbody>{cls_rows}</tbody>
        </table>
      </div>
    </div>

    <div class="two-col">
      <div>
        <h4>Protocol Mix</h4>
        <table>
          <thead><tr><th>Protocol</th><th class="num">Packets</th></tr></thead>
          <tbody>{proto_rows}</tbody>
        </table>
      </div>
      <div>
        <h4>Top Talkers (by Source Bytes)</h4>
        <table>
          <thead>
            <tr><th>Source IP</th><th class="num">Packets</th><th class="num">Bytes</th></tr>
          </thead>
          <tbody>{talker_rows}</tbody>
        </table>
      </div>
    </div>

    <h2>Pipeline Health &amp; Bounded Latency Metrics</h2>
    <div class="kpi-grid">{pipeline_kpis}</div>
    <p class="meta-line" style="margin-top:8px;">
      Enabled detectors: <span class="mono">{detectors_str}</span> &bull;
      Report schema version: <span class="mono">{_esc(report.report_version)}</span>
    </p>

    <h2>Alerts &amp; Evidence Timelines ({len(report.alerts)})</h2>
    {alerts_html}

    <h2>Summary Notes &amp; Limitations</h2>
    <ul>
      {summary_notes_li}
      <li>
        Unidirectional monitoring: return-path traffic (TCP SYN-ACK/ACK, DNS responses, reverse
        byte counts) may be absent on a data diode or one-way mirror; missing evidence lowers
        confidence and is recorded under Visibility Notes.
      </li>
      <li>
        No payload decryption: TLS and QUIC sessions are analysed exclusively from unencrypted
        handshake headers, JA3/JA3S/JA4 fingerprints, packet sizes, and inter-arrival timing.
      </li>
      <li>
        Passive-only operation: no outbound packets, active DNS lookups, reverse lookups, or
        handshake completions are performed.
      </li>
      <li>
        Heuristic calibration: detector thresholds are tuned for laptop-scale streaming windows
        and should be recalibrated against site baselines before operational use.
      </li>
      <li>
        IP fragments are counted and skipped rather than reassembled to keep memory bounded.
      </li>
    </ul>

    <div class="disclaimer">
      <strong>Analytical Disclaimer:</strong> All confidence scores and alerts in this report
      reflect <em>suspicious indicators</em> consistent with specific threat patterns &mdash;
      they do <strong>not</strong> prove or confirm an attack. Manual analyst verification is
      required.
    </div>
  </main>
</body>
</html>
"""
