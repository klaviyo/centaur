import { useQueryClient } from "@tanstack/react-query";
import { useState } from "react";
import { useNavigate, useParams } from "react-router";
import { toast } from "sonner";

import { StatusBadge } from "@/components/badges";
import { BackLink } from "@/components/back-link";
import { ConfirmDialog } from "@/components/confirm-dialog";
import { CopyButton } from "@/components/copy-button";
import { LocalTime } from "@/components/local-time";
import { SectionHeading, useDocumentTitle } from "@/components/page-header";
import { RequireAccess } from "@/components/require-access";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { errorMessage } from "@/lib/api";
import { pluralize } from "@/lib/format";
import { scopeLabel } from "@/lib/oauth-grants";
import { useSubmit } from "@/lib/use-submit";

import {
  deleteMcpOauthClient,
  rotateMcpOauthClientSecret,
  setMcpOauthClientEnabled,
  updateMcpOauthClient,
  useMcpOauthClient,
  type McpOauthClient,
} from "../api";
import { useIssuedSecret } from "../secret-handoff";
import { McpOauthClientForm } from "../sections/McpOauthClientForm";
import { OauthGrantsSection } from "../sections/OauthGrantsSection";
import { Chip } from "../sections/ScopeChips";

const dangerButton = "hover:border-destructive/40 hover:text-destructive";

export default function McpOauthClientDetailPage() {
  const { id = "" } = useParams();
  return (
    <RequireAccess allowed={(me) => me.acting_admin}>
      {/* Keyed so an issued secret never carries over to another client. */}
      <McpOauthClientDetail key={id} id={id} />
    </RequireAccess>
  );
}

function McpOauthClientDetail({ id }: { id: string }) {
  // Before the suspending query, so the handoff is consumed even if it fails.
  const [secret, setSecret] = useIssuedSecret(id);
  return <McpOauthClientDetailBody id={id} secret={secret} setSecret={setSecret} />;
}

function McpOauthClientDetailBody({
  id,
  secret,
  setSecret,
}: {
  id: string;
  secret: string | null;
  setSecret: (secret: string | null) => void;
}) {
  const { data: client } = useMcpOauthClient(id);
  const queryClient = useQueryClient();
  const navigate = useNavigate();
  const enable = useSubmit(() => setMcpOauthClientEnabled(queryClient, id, true));
  const [editing, setEditing] = useState(false);
  useDocumentTitle(client.name);

  const isAdminClient = client.registration_source === "admin";
  const confidential = client.token_endpoint_auth_method === "client_secret_basic";
  const grantsText = pluralize(client.live_grants_count, "live grant");

  const run = async (action: () => Promise<unknown>, success: string) => {
    try {
      await action();
      toast.success(success);
      return true;
    } catch (error) {
      toast.error(errorMessage(error));
      return false;
    }
  };

  const rotate = async () => {
    try {
      const body = await rotateMcpOauthClientSecret(queryClient, id);
      // The plaintext lives only in the parent's state.
      setSecret(body.data.client_secret);
      toast.success("Secret rotated. The previous secret no longer works.");
    } catch (error) {
      toast.error(errorMessage(error));
    }
  };

  const destroy = async () => {
    if (await run(() => deleteMcpOauthClient(queryClient, id), `Deleted OAuth client ${client.name}.`)) {
      navigate("/console/mcp_oauth_clients");
    }
  };

  return (
    <>
      <div className="mb-8">
        <BackLink to="/console/mcp_oauth_clients">back to OAuth clients</BackLink>
        <div className="mt-2 flex flex-wrap items-center gap-3">
          <h1 className="text-2xl font-semibold tracking-tight">{client.name}</h1>
          {client.disabled ? (
            <StatusBadge tone="danger">disabled</StatusBadge>
          ) : (
            <StatusBadge tone="success">active</StatusBadge>
          )}
          <div className="ml-auto flex flex-wrap items-center gap-2">
            {isAdminClient && !editing && (
              <Button variant="secondary" size="sm" onClick={() => setEditing(true)}>
                Edit
              </Button>
            )}
            {confidential && (
              <ConfirmDialog
                title="Rotate the secret?"
                description="The current client secret stops working immediately. Existing grants are kept."
                confirmLabel="Rotate secret"
                onConfirm={rotate}
                trigger={
                  <Button variant="secondary" size="sm">
                    Rotate secret
                  </Button>
                }
              />
            )}
            {client.disabled ? (
              <Button
                variant="secondary"
                size="sm"
                disabled={enable.pending}
                onClick={() => void run(() => enable.run(), "OAuth client enabled.")}
              >
                Enable
              </Button>
            ) : (
              <ConfirmDialog
                title="Disable this client?"
                description={`Disabling revokes all of its grants (${grantsText}) and its tokens stop working immediately. Users must authorize it again after it is enabled.`}
                confirmLabel="Disable"
                onConfirm={() => run(() => setMcpOauthClientEnabled(queryClient, id, false), "OAuth client disabled.")}
                trigger={
                  <Button variant="secondary" size="sm">
                    Disable
                  </Button>
                }
              />
            )}
            <ConfirmDialog
              title={`Delete ${client.name}?`}
              description={`This revokes all of its grants (${grantsText}) and cannot be undone.`}
              confirmLabel="Delete"
              onConfirm={destroy}
              trigger={
                <Button variant="secondary" size="sm" className={dangerButton}>
                  Delete
                </Button>
              }
            />
          </div>
        </div>
        <div className="mt-2 flex flex-wrap items-center gap-2 text-sm">
          <span className="text-muted-foreground">client_id:</span>
          <span className="rounded-md border bg-muted/50 px-1.5 py-0.5 font-mono text-xs text-foreground">{client.id}</span>
          <span className="text-muted-foreground">·</span>
          <span className="text-muted-foreground">
            {isAdminClient ? "admin registered" : "dynamically registered"}
          </span>
        </div>
      </div>

      {secret && <IssuedSecret clientId={client.id} secret={secret} />}

      {editing ? (
        <section aria-labelledby="mcp-oauth-client-edit-heading" className="mb-10">
          <SectionHeading className="mb-4">
            <span id="mcp-oauth-client-edit-heading">Edit client</span>
          </SectionHeading>
          <McpOauthClientForm
            mode="edit"
            defaults={{ name: client.name, redirect_uris: client.redirect_uris, scopes: client.scopes }}
            liveGrantsCount={client.live_grants_count}
            onCancel={() => setEditing(false)}
            onSubmit={async (input) => {
              if (Object.keys(input).length > 0) {
                await updateMcpOauthClient(queryClient, id, input);
                toast.success(
                  input.redirect_uris || input.scopes
                    ? "OAuth client updated. Its grants were revoked."
                    : "OAuth client updated.",
                );
              }
              setEditing(false);
            }}
          />
        </section>
      ) : (
        <ClientSummary client={client} />
      )}

      <section aria-labelledby="mcp-oauth-client-grants-heading">
        <div className="mb-4">
          <SectionHeading>
            <span id="mcp-oauth-client-grants-heading">Grants</span>
          </SectionHeading>
          <p className="text-sm text-muted-foreground">Users who authorized this client.</p>
        </div>
        <OauthGrantsSection
          filters={{ client: client.id }}
          showClient={false}
          inactiveToggle
          empty="No users have authorized this client."
        />
      </section>
    </>
  );
}

/** The one-time client credentials after create or rotate. */
function IssuedSecret({ clientId, secret }: { clientId: string; secret: string }) {
  return (
    <section
      className="mb-8 rounded-xl border border-warning/30 bg-warning/10 p-5"
      aria-labelledby="mcp-oauth-client-secret-heading"
    >
      <h2 id="mcp-oauth-client-secret-heading" className="mb-2 text-sm font-semibold text-warning">
        Client credentials
      </h2>
      <p className="mb-3 text-sm text-muted-foreground">
        Copy the client secret now. You won&apos;t see it again; rotate the secret if it is lost.
      </p>
      <div className="grid gap-3">
        <div className="flex items-center gap-2">
          <label className="w-28 shrink-0 text-sm text-muted-foreground" htmlFor="mcp_oauth_client_id">
            Client ID
          </label>
          <Input id="mcp_oauth_client_id" readOnly value={clientId} className="font-mono" />
          <CopyButton value={clientId} label="Copy client ID" />
        </div>
        <div className="flex items-center gap-2">
          <label className="w-28 shrink-0 text-sm text-muted-foreground" htmlFor="mcp_oauth_client_secret">
            Client secret
          </label>
          <Input
            id="mcp_oauth_client_secret"
            readOnly
            value={secret}
            autoComplete="off"
            spellCheck={false}
            className="font-mono"
            onFocus={(event) => event.currentTarget.select()}
          />
          <CopyButton value={secret} label="Copy secret" />
        </div>
      </div>
    </section>
  );
}

function ClientSummary({ client }: { client: McpOauthClient }) {
  return (
    <section aria-label="Client settings" className="mb-10 grid gap-6 lg:grid-cols-2">
      <div>
        <SectionHeading>Redirect URIs</SectionHeading>
        {client.redirect_uris.length === 0 ? (
          <p className="text-sm text-muted-foreground">None.</p>
        ) : (
          <ul className="mt-2 space-y-1">
            {client.redirect_uris.map((uri) => (
              <li key={uri} className="font-mono text-xs break-all">
                {uri}
              </li>
            ))}
          </ul>
        )}
      </div>
      <div>
        <SectionHeading>Scopes</SectionHeading>
        <ul className="mt-2 space-y-2">
          {client.scopes.map((scope) => (
            <li key={scope} className="flex flex-wrap items-center gap-2 text-sm">
              <Chip>{scope}</Chip>
              <span className="text-muted-foreground">{scopeLabel(scope)}</span>
            </li>
          ))}
        </ul>
      </div>
      <dl className="grid gap-x-6 gap-y-3 text-sm sm:grid-cols-2 lg:col-span-2 lg:grid-cols-4">
        <div>
          <dt className="text-xs text-muted-foreground">Live grants</dt>
          <dd className="tabular-nums">{client.live_grants_count}</dd>
        </div>
        <div>
          <dt className="text-xs text-muted-foreground">Token auth</dt>
          <dd className="font-mono text-xs">{client.token_endpoint_auth_method}</dd>
        </div>
        <div>
          <dt className="text-xs text-muted-foreground">Grant types</dt>
          <dd className="font-mono text-xs">{client.grant_types.join(", ") || "—"}</dd>
        </div>
        <div>
          <dt className="text-xs text-muted-foreground">Created by</dt>
          <dd>{client.created_by?.email ?? "—"}</dd>
        </div>
        <div>
          <dt className="text-xs text-muted-foreground">Created</dt>
          <dd>
            <LocalTime value={client.created_at} />
          </dd>
        </div>
        <div>
          <dt className="text-xs text-muted-foreground">Last used</dt>
          <dd>
            <LocalTime value={client.last_used_at} format="relative" />
          </dd>
        </div>
        <div>
          <dt className="text-xs text-muted-foreground">Secret rotated</dt>
          <dd>
            <LocalTime value={client.secret_rotated_at} format="relative" />
          </dd>
        </div>
        <div>
          <dt className="text-xs text-muted-foreground">Disabled</dt>
          <dd>
            <LocalTime value={client.disabled_at} />
          </dd>
        </div>
      </dl>
    </section>
  );
}
