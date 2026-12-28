import { useParams } from "react-router-dom";
import { LABS } from "./labConfig";
import { PlannedPage } from "../PlannedPage";
import { PageHeader } from "../../components/PageHeader";
import { EmptyState } from "../../components/EmptyState";
import { Card } from "../../components/Card";

export function LabModule() {
  const { labId } = useParams<{ labId: string }>();
  const lab = labId ? LABS[labId.toLowerCase()] : undefined;

  if (!lab) {
    return (
      <div>
        <PageHeader title="Laboratory" />
        <Card>
          <EmptyState
            title="Unknown laboratory"
            variant="unavailable"
            message="This laboratory module does not exist. Use the sidebar to pick a valid lab (L1–L5)."
          />
        </Card>
      </div>
    );
  }

  return (
    <PlannedPage
      title={`${lab.id} · ${lab.title}`}
      subtitle={lab.agent}
      summary={lab.summary}
      phase={lab.phase}
      willDo={lab.willDo}
    />
  );
}
