"""HTML report renderer backed by a Jinja2 template.

Autoescaping is enabled so finding evidence (which may contain
attacker-controlled markup) cannot break out into the report DOM.
"""

from __future__ import annotations

from jinja2 import Environment, select_autoescape

from ..models import ScanResult

_TEMPLATE = """<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>WebSecScanner Report</title>
<style>
  :root { color-scheme: light dark; }
  body { font-family: -apple-system, Segoe UI, Roboto, sans-serif; margin: 0;
         background: #0f1419; color: #e6e6e6; }
  header { padding: 24px 32px; background: #161b22; border-bottom: 1px solid #30363d; }
  h1 { margin: 0; font-size: 22px; }
  .meta { color: #8b949e; font-size: 14px; margin-top: 6px; }
  .score { display: inline-block; padding: 4px 12px; border-radius: 6px;
           font-weight: 700; }
  .verdict-CRITICAL, .sev-Critical { background: #b91c1c; color: #fff; }
  .verdict-HIGH_RISK, .sev-High { background: #dc2626; color: #fff; }
  .verdict-MODERATE, .sev-Medium { background: #d97706; color: #fff; }
  .verdict-LOW_RISK, .sev-Low { background: #0891b2; color: #fff; }
  .verdict-CLEAN, .sev-Info { background: #4b5563; color: #fff; }
  main { padding: 24px 32px; }
  table { width: 100%; border-collapse: collapse; margin-top: 12px; }
  th, td { text-align: left; padding: 10px 12px; border-bottom: 1px solid #30363d;
           vertical-align: top; font-size: 14px; }
  th { color: #8b949e; text-transform: uppercase; font-size: 12px; }
  .pill { padding: 2px 8px; border-radius: 10px; font-size: 12px; font-weight: 700; }
  code { background: #161b22; padding: 1px 5px; border-radius: 4px; }
  .remediation { color: #8b949e; }
</style>
</head>
<body>
<header>
  <h1>WebSecScanner Report</h1>
  <div class="meta">
    Source: <code>{{ result.source or "capture" }}</code> &middot;
    Responses analysed: {{ result.responses_analyzed }} &middot;
    Findings: {{ result.findings | length }} &middot;
    Risk score:
    <span class="score verdict-{{ result.verdict.value }}">
      {{ result.risk_score }}/100 &mdash; {{ result.verdict.value }}
    </span>
  </div>
</header>
<main>
  {% if not result.findings %}
    <p>No findings &mdash; response posture looks clean.</p>
  {% else %}
  <table>
    <thead>
      <tr>
        <th>Severity</th><th>Rule</th><th>Title</th>
        <th>Location</th><th>Details</th>
      </tr>
    </thead>
    <tbody>
    {% for f in result.findings %}
      <tr>
        <td><span class="pill sev-{{ f.severity.label }}">{{ f.severity.label }}</span></td>
        <td><code>{{ f.rule_id }}</code></td>
        <td>{{ f.title }}</td>
        <td><code>{{ f.location }}</code></td>
        <td>
          {{ f.description }}
          {% if f.evidence %}<br><strong>Evidence:</strong> <code>{{ f.evidence }}</code>{% endif %}
          <br><span class="remediation"><strong>Fix:</strong> {{ f.remediation }}</span>
          {% if f.cwe %}<br><span class="remediation">{{ f.cwe | join(", ") }}</span>{% endif %}
        </td>
      </tr>
    {% endfor %}
    </tbody>
  </table>
  {% endif %}
</main>
</body>
</html>
"""


def render_html(result: ScanResult) -> str:
    """Render the scan result to a standalone HTML document."""
    env = Environment(autoescape=select_autoescape(["html", "xml"]))
    template = env.from_string(_TEMPLATE)
    return template.render(result=result)
