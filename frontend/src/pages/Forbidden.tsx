import { Link } from "react-router-dom";
import { PageHeader } from "../components/PageHeader";
import { Card } from "../components/Card";
import { EmptyState } from "../components/EmptyState";

export function Forbidden() {
  return (
    <div>
      <PageHeader title="Access denied" />
      <Card>
        <EmptyState
          title="You don't have access to this page"
          variant="unavailable"
          message="Your role does not permit this area. Contact an administrator if you believe this is a mistake."
          action={<Link to="/">Back to overview</Link>}
        />
      </Card>
    </div>
  );
}
