import { useQueryClient } from "@tanstack/react-query";
import { useNavigate } from "react-router";
import { toast } from "sonner";

import { BackLink } from "@/components/back-link";
import { PageHeader } from "@/components/page-header";
import { RequireAccess } from "@/components/require-access";

import { createMcpOauthClient, type McpOauthClientInput } from "../api";
import { mcpOauthClientPath, useStashIssuedSecret } from "../secret-handoff";
import { McpOauthClientForm } from "../sections/McpOauthClientForm";

export default function McpOauthClientNewPage() {
  return (
    <RequireAccess allowed={(me) => me.acting_admin}>
      <McpOauthClientNew />
    </RequireAccess>
  );
}

function McpOauthClientNew() {
  const navigate = useNavigate();
  const queryClient = useQueryClient();
  const stashIssuedSecret = useStashIssuedSecret();

  return (
    <>
      <div className="mb-2">
        <BackLink to="/console/mcp_oauth_clients">back to OAuth clients</BackLink>
      </div>
      <PageHeader
        title="New OAuth Client"
        subtitle="A confidential client that users can authorize to run their Centaur sessions."
      />
      <McpOauthClientForm
        mode="new"
        defaults={{ name: "", redirect_uris: [], scopes: ["sessions:read"] }}
        cancelTo="/console/mcp_oauth_clients"
        onSubmit={async (input) => {
          // The response carries the plaintext secret: hand it straight to the
          // detail page (route-scoped state), never to a query cache.
          const body = await createMcpOauthClient(queryClient, input as McpOauthClientInput);
          const id = body.data.id;
          stashIssuedSecret(id, body.data.client_secret, mcpOauthClientPath(id));
          toast.success("OAuth client created.");
          navigate(mcpOauthClientPath(id));
        }}
      />
    </>
  );
}
