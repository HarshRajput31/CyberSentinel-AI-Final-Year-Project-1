import { PlannedPage } from "./PlannedPage";

export function Reports() {
  return (
    <PlannedPage
      title="Reports"
      subtitle="Exportable incident and findings reports."
      summary="Reporting and export (PDF/CSV) depends on incidents and agent findings that do not exist yet."
      phase="Phase 10 (post-MVP export is P2)"
      willDo={[
        "Incident and findings summaries",
        "PDF / CSV export of SOC activity",
        "Scheduled report generation",
      ]}
    />
  );
}
