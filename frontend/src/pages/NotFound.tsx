import { Link } from "react-router-dom";
import { PageHeader } from "../components/PageHeader";
import { Card } from "../components/Card";
import { EmptyState } from "../components/EmptyState";

export function NotFound() {
  return (
    <div>
      <PageHeader title="Page not found" />
      <Card>
        <EmptyState
          title="404 — nothing here"
          message="The page you requested does not exist."
          action={<Link to="/">Back to overview</Link>}
        />
      </Card>
    </div>
  );
}
