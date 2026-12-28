import { siem } from "../api/siem";
import { useApi } from "../lib/useApi";
import { PageHeader } from "../components/PageHeader";
import { Card } from "../components/Card";
import { StatTile } from "../components/StatTile";
import { Spinner } from "../components/Spinner";
import { ErrorState } from "../components/ErrorState";

export function SecurityPosture() {
  const posture = useApi(() => siem.posture(), []);

  return (
    <div>
      <PageHeader
        title="Security Posture"
        subtitle="ATT&CK detection coverage and a transparent posture score, computed from real data."
      />
      {posture.loading && !posture.data && <Spinner />}
      {posture.error && <ErrorState message={posture.error} onRetry={posture.reload} />}
      {posture.data && (
        <>
          <Card title="Posture score">
            <div className="tile-grid">
              <StatTile
                label="Score"
                value={`${posture.data.score} (${posture.data.grade})`}
                tone={posture.data.score >= 70 ? "good" : posture.data.score >= 55 ? "warn" : "bad"}
              />
              <StatTile label="Tactic coverage" value={`${posture.data.coverage.tactic_coverage_pct}%`} />
              <StatTile label="Enabled rules" value={posture.data.coverage.enabled_rule_count} />
              <StatTile label="Open incidents" value={posture.data.open_incidents} tone={posture.data.open_incidents ? "bad" : "good"} />
              <StatTile label="New alerts" value={posture.data.open_alerts} />
            </div>
            <p className="muted small">Method: {posture.data.method}</p>
          </Card>

          <Card title="MITRE ATT&CK tactic coverage">
            <div className="tactic-grid">
              {posture.data.coverage.tactics_target.map((t) => {
                const covered = posture.data!.coverage.tactics_covered.includes(t);
                return (
                  <div key={t} className={`tactic ${covered ? "covered" : "uncovered"}`}>
                    <span className="tactic-dot" aria-hidden="true" />
                    {t.replace(/_/g, " ")}
                  </div>
                );
              })}
            </div>
            <p className="muted small">
              {posture.data.coverage.tactics_covered.length} of {posture.data.coverage.tactics_target.length} tactics covered by at least one enabled rule.
            </p>
          </Card>

          <Card title="Technique coverage">
            <div className="table-scroll">
              <table className="data-table">
                <thead><tr><th>Technique</th><th>Tactic</th><th>Rules</th><th>Alerts</th></tr></thead>
                <tbody>
                  {posture.data.coverage.techniques.map((t) => (
                    <tr key={t.technique}>
                      <td data-label="Technique"><code>{t.technique}</code></td>
                      <td data-label="Tactic">{t.tactic ?? "—"}</td>
                      <td data-label="Rules">{t.rule_count}</td>
                      <td data-label="Alerts">{t.alert_count}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </Card>
        </>
      )}
    </div>
  );
}
