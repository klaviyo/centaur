import { useQueryClient } from "@tanstack/react-query";
import { useId, useState, type ReactNode } from "react";
import { Link } from "react-router";
import { toast } from "sonner";

import { ErrorAlert } from "@/components/alerts";
import { StatusBadge } from "@/components/badges";
import { ConfirmDialog } from "@/components/confirm-dialog";
import { DataTable, type Column } from "@/components/data-table";
import { LocalTime } from "@/components/local-time";
import { Button } from "@/components/ui/button";
import { Checkbox } from "@/components/ui/checkbox";
import { errorMessage } from "@/lib/api";
import { grantStatus, scopeLabel, type OauthGrant } from "@/lib/oauth-grants";

import { revokeAdminOauthGrant, useAdminOauthGrants, type OauthGrantFilters } from "../api";
import { mcpOauthClientPath } from "../secret-handoff";
import { Chip } from "./ScopeChips";

export function HighPrivilegeBadge() {
  return (
    <StatusBadge tone="warning" title="Includes sessions:write: can start and run sessions as the user.">
      High privilege
    </StatusBadge>
  );
}

function GrantStatus({ grant }: { grant: OauthGrant }) {
  const status = grantStatus(grant);
  if (status === "live") return <StatusBadge tone="success">live</StatusBadge>;
  return (
    <div>
      <StatusBadge tone={status === "revoked" ? "danger" : "neutral"}>{status}</StatusBadge>
      {grant.revoked_reason && <div className="mt-1 text-xs text-muted-foreground">{grant.revoked_reason}</div>}
    </div>
  );
}

interface OauthGrantsSectionProps {
  filters?: Omit<OauthGrantFilters, "include_inactive">;
  /** Hide the user column (e.g. a single user's grants). */
  showUser?: boolean;
  /** Hide the client column (e.g. on a client's detail page). */
  showClient?: boolean;
  /** Offer a toggle that also lists revoked and expired grants. */
  inactiveToggle?: boolean;
  empty: ReactNode;
}

/** Admin list of session OAuth grants with revoke. */
export function OauthGrantsSection({
  filters = {},
  showUser = true,
  showClient = true,
  inactiveToggle = false,
  empty,
}: OauthGrantsSectionProps) {
  const [includeInactive, setIncludeInactive] = useState(false);
  const grants = useAdminOauthGrants({ ...filters, include_inactive: includeInactive });
  const queryClient = useQueryClient();
  const toggleId = useId();

  const revoke = async (grant: OauthGrant) => {
    try {
      await revokeAdminOauthGrant(queryClient, grant);
      toast.success(`Revoked ${grant.client.name} for ${grant.user.email}.`);
    } catch (error) {
      toast.error(errorMessage(error));
    }
  };

  const columns: Column<OauthGrant>[] = [
    ...(showUser
      ? [{ id: "user", header: "User", className: "whitespace-nowrap", cell: (grant: OauthGrant) => grant.user.email }]
      : []),
    ...(showClient
      ? [
          {
            id: "client",
            header: "Client",
            cell: (grant: OauthGrant) => (
              <>
                {grant.client.registration_source === "admin" ? (
                  <Link to={mcpOauthClientPath(grant.client.id)} className="text-primary hover:underline">
                    {grant.client.name}
                  </Link>
                ) : (
                  <span>{grant.client.name}</span>
                )}
                <div className="text-xs text-muted-foreground">
                  {grant.client.registration_source === "admin" ? "admin registered" : "dynamic"}
                  {grant.client.disabled && " · disabled"}
                </div>
              </>
            ),
          },
        ]
      : []),
    {
      id: "scopes",
      header: "Scopes",
      cell: (grant) => (
        <div className="flex flex-wrap items-center gap-1">
          {grant.scopes.map((scope) => (
            <span key={scope} title={scopeLabel(scope)}>
              <Chip>{scope}</Chip>
            </span>
          ))}
          {grant.high_privilege && <HighPrivilegeBadge />}
        </div>
      ),
    },
    { id: "status", header: "Status", cell: (grant) => <GrantStatus grant={grant} /> },
    {
      id: "created",
      header: "Created",
      className: "whitespace-nowrap text-muted-foreground",
      cell: (grant) => <LocalTime value={grant.created_at} format="relative" />,
    },
    {
      id: "last_used",
      header: "Last used",
      className: "whitespace-nowrap text-muted-foreground",
      cell: (grant) => <LocalTime value={grant.last_used_at} format="relative" />,
    },
    {
      id: "actions",
      header: <span className="sr-only">Actions</span>,
      className: "whitespace-nowrap text-right",
      cell: (grant) =>
        grant.live && (
          <ConfirmDialog
            title={`Revoke ${grant.client.name} for ${grant.user.email}?`}
            description="The app loses access to this user's sessions immediately. The user must authorize it again."
            confirmLabel="Revoke"
            onConfirm={() => revoke(grant)}
            trigger={
              <Button variant="secondary" size="sm" className="hover:border-destructive/40 hover:text-destructive">
                Revoke
              </Button>
            }
          />
        ),
    },
  ];

  return (
    <>
      {inactiveToggle && (
        <div className="mb-3 flex items-center gap-2">
          <Checkbox
            id={toggleId}
            checked={includeInactive}
            onCheckedChange={(checked) => setIncludeInactive(checked === true)}
          />
          <label htmlFor={toggleId} className="cursor-pointer text-sm">
            Include revoked and expired grants
          </label>
        </div>
      )}
      {grants.isError ? (
        <ErrorAlert>{errorMessage(grants.error)}</ErrorAlert>
      ) : (
        <DataTable
          caption="OAuth grants"
          columns={columns}
          rows={grants.data}
          loading={grants.isLoading}
          rowKey={(grant) => grant.id}
          empty={empty}
        />
      )}
    </>
  );
}
