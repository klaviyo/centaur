import { useQueryClient } from "@tanstack/react-query";
import { toast } from "sonner";

import { ErrorAlert } from "@/components/alerts";
import { StatusBadge } from "@/components/badges";
import { ConfirmDialog } from "@/components/confirm-dialog";
import { EmptyState } from "@/components/empty-state";
import { LocalTime } from "@/components/local-time";
import { PageHeader } from "@/components/page-header";
import { RequireAccess } from "@/components/require-access";
import { Button } from "@/components/ui/button";
import { errorMessage } from "@/lib/api";
import { scopeLabel, type OauthGrant } from "@/lib/oauth-grants";

import { revokeMyOauthGrant, useMyOauthGrants } from "../api";

export default function ConnectedAppsPage() {
  return (
    <RequireAccess allowed={(me) => me.user.status === "active"}>
      <ConnectedApps />
    </RequireAccess>
  );
}

function ConnectedApps() {
  const grants = useMyOauthGrants();

  return (
    <>
      <PageHeader
        title="Connected Apps"
        subtitle="Apps you have authorized to act for you in Centaur. Revoke an app to stop it immediately."
      />
      {grants.isError && <ErrorAlert>{errorMessage(grants.error)}</ErrorAlert>}
      {grants.isLoading && <p className="text-sm text-muted-foreground">Loading…</p>}
      {grants.data &&
        (grants.data.length === 0 ? (
          // After a failed refetch the cached empty list is stale: the error
          // alert stands alone instead of claiming nothing is connected.
          !grants.isError && (
            <EmptyState>
              No connected apps. When you authorize an app to use your Centaur account, it appears here.
            </EmptyState>
          )
        ) : (
          <ul className="grid gap-4" aria-label="Connected apps">
            {grants.data.map((grant) => (
              <GrantCard key={grant.id} grant={grant} />
            ))}
          </ul>
        ))}
    </>
  );
}

function GrantCard({ grant }: { grant: OauthGrant }) {
  const queryClient = useQueryClient();

  const revoke = async () => {
    try {
      await revokeMyOauthGrant(queryClient, grant.id);
      toast.success(`Revoked access for ${grant.client.name}.`);
    } catch (error) {
      toast.error(errorMessage(error));
    }
  };

  return (
    <li aria-label={grant.client.name} className="rounded-xl border bg-card p-5 shadow-xs">
      <div className="flex flex-wrap items-start gap-3">
        <div className="min-w-0">
          <div className="flex flex-wrap items-center gap-2">
            <h2 className="text-base font-semibold tracking-tight break-words">{grant.client.name}</h2>
            {grant.high_privilege && (
              <StatusBadge tone="warning" title="This app can start and run sessions as you.">
                High privilege
              </StatusBadge>
            )}
          </div>
          <p className="mt-0.5 font-mono text-xs text-muted-foreground">{grant.client.id}</p>
        </div>
        <div className="ml-auto">
          <ConfirmDialog
            title={`Revoke access for ${grant.client.name}?`}
            description="The app loses access immediately and must be authorized again to act for you."
            confirmLabel="Revoke"
            onConfirm={revoke}
            trigger={
              <Button variant="secondary" size="sm" className="hover:border-destructive/40 hover:text-destructive">
                Revoke
              </Button>
            }
          />
        </div>
      </div>

      <div className="mt-4">
        <h3 className="mb-1.5 text-sm font-medium">This app can</h3>
        <ul className="list-disc space-y-1 pl-5 text-sm text-muted-foreground">
          {grant.scopes.map((scope) => (
            <li key={scope}>{scopeLabel(scope)}</li>
          ))}
        </ul>
      </div>

      <dl className="mt-4 grid gap-x-6 gap-y-1 text-sm sm:grid-cols-3">
        <div>
          <dt className="text-xs text-muted-foreground">Authorized</dt>
          <dd>
            <LocalTime value={grant.created_at} format="relative" />
          </dd>
        </div>
        <div>
          <dt className="text-xs text-muted-foreground">Last used</dt>
          <dd>{grant.last_used_at ? <LocalTime value={grant.last_used_at} format="relative" /> : "Never"}</dd>
        </div>
        <div>
          <dt className="text-xs text-muted-foreground">Expires</dt>
          <dd>{grant.expires_at ? <LocalTime value={grant.expires_at} /> : "Never"}</dd>
        </div>
      </dl>
    </li>
  );
}
