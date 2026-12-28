import { describe, expect, it } from "vitest";
import { render, screen } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { DataTable, type Column } from "./DataTable";

interface Row {
  id: string;
  name: string;
}

const columns: Column<Row>[] = [
  {
    key: "name",
    header: "Name",
    render: (r) => r.name,
    searchText: (r) => r.name,
    sortValue: (r) => r.name,
    sortable: true,
  },
];

const rows: Row[] = [
  { id: "1", name: "alice" },
  { id: "2", name: "bob" },
  { id: "3", name: "carol" },
];

describe("DataTable", () => {
  it("renders all rows initially", () => {
    render(<DataTable columns={columns} rows={rows} rowKey={(r) => r.id} />);
    expect(screen.getByText("alice")).toBeInTheDocument();
    expect(screen.getByText("bob")).toBeInTheDocument();
    expect(screen.getByText("carol")).toBeInTheDocument();
  });

  it("filters rows by the search box", async () => {
    render(<DataTable columns={columns} rows={rows} rowKey={(r) => r.id} />);
    await userEvent.type(screen.getByRole("searchbox"), "car");
    expect(screen.getByText("carol")).toBeInTheDocument();
    expect(screen.queryByText("alice")).not.toBeInTheDocument();
    expect(screen.queryByText("bob")).not.toBeInTheDocument();
  });

  it("shows an empty state when nothing matches", async () => {
    render(<DataTable columns={columns} rows={rows} rowKey={(r) => r.id} emptyTitle="No results" />);
    await userEvent.type(screen.getByRole("searchbox"), "zzz");
    expect(screen.getByText("No results")).toBeInTheDocument();
  });
});
