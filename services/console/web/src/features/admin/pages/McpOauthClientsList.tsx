import { Link } from "react-router";

import { ErrorAlert } from "@/components/alerts";
import { StatusBadge } from "@/components/badges";
import { ControlTabs } from "@/components/control-tabs";
import { DataTable, type Column } from "@/components/data-table";
import { LocalTime } from "@/components/local-time";
import { PageHeader } from "@/components/page-header";
import { RequireAccess } from "@/components/require-access";
import { Button } from "@/components/ui/button";
import { errorMessage } from "@/lib/api";

import { useMcpOauthClients, type McpOauthClient } from "../api";
import { mcpOauthClientPath } from "../secret-handoff";
import { ScopeChips } from "../sections/ScopeChips";

const columns: Column<McpOauthClient>[] = [
  {
    id: "name",
    header: "Name",
    cell: (client) => (
      <>
        <Link to={mcpOauthClientPath(client.id)} className="text-primary hover:underline">
          {client.name}
        </Link>
        <div className="font-mono text-xs text-muted-foreground">{client.id}</div>
      </>
    ),
  },
  {
    id: "source",
    header: "Registration",
    className: "whitespace-nowrap text-muted-foreground",
    cell: (client) => (client.registration_source === "admin" ? "admin" : "dynamic"),
  },
  { id: "scopes", header: "Scopes", cell: (client) => <ScopeChips scopes={client.scopes} /> },
  {
    id: "grants",
    header: "Live grants",
    className: "text-muted-foreground tabular-nums",
    cell: (client) => client.live_grants_count,
  },
  {
    id: "last_used",
    header: "Last used",
    className: "whitespace-nowrap text-muted-foreground",
    cell: (client) => <LocalTime value={client.last_used_at} format="relative" />,
  },
  {
    id: "status",
    header: "Status",
    className: "whitespace-nowrap",
    cell: (client) =>
      client.disabled ? <StatusBadge tone="danger">disabled</StatusBadge> : <StatusBadge tone="success">active</StatusBadge>,
  },
];

export default function McpOauthClientsListPage() {
  return (
    <RequireAccess allowed={(me) => me.acting_admin}>
      <McpOauthClientsList />
    </RequireAccess>
  );
}

function McpOauthClientsList() {
  const clients = useMcpOauthClients();
  return (
    <>
      <ControlTabs />
      <PageHeader
        title="OAuth Clients"
        subtitle="Apps users can authorize to act for them. Admin-registered clients are confidential and can run sessions; dynamically registered clients are MCP installs."
        actions={
          <Button asChild>
            <Link to="/console/mcp_oauth_clients/new">Add OAuth Client</Link>
          </Button>
        }
      />
      {clients.isError ? (
        <ErrorAlert>{errorMessage(clients.error)}</ErrorAlert>
      ) : (
        <DataTable
          caption="OAuth clients"
          columns={columns}
          rows={clients.data}
          loading={clients.isLoading}
          rowKey={(client) => client.id}
          empty="No OAuth clients yet."
        />
      )}
    </>
  );
}
