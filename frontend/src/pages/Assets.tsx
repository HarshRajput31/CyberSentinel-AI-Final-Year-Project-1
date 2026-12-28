import { PlannedPage } from "./PlannedPage";

export function Assets() {
  return (
    <PlannedPage
      title="Asset Inventory"
      subtitle="Users, hosts, services and network segments."
      summary="The asset inventory is sourced from the enterprise digital twin (SVC-TWIN, FR-045), which has not been built yet."
      phase="Phase 08 (digital twin)"
      willDo={[
        "Inventory of simulated users, hosts, services and segments",
        "Per-asset telemetry and related alerts",
        "Search and filtering across the synthetic enterprise",
      ]}
    />
  );
}
