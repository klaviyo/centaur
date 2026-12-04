import type { QueryClient } from "@tanstack/react-query";
import { screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { act } from "react";
import { Route, Routes } from "react-router";
import { afterEach, describe, expect, it, vi } from "vitest";

import { oauthGrant } from "@/test/oauth-fixtures";
import { adminMe, apiResponse, mockApi, renderRoute } from "@/test/utils";

import type { McpOauthClient } from "../api";
import { IssuedSecretScope } from "../secret-handoff";
import { redirectUriError } from "../sections/McpOauthClientForm";
import McpOauthClientDetailPage from "./McpOauthClientDetail";
import McpOauthClientNewPage from "./McpOauthClientNew";
import McpOauthClientsListPage from "./McpOauthClientsList";

vi.mock("sonner", () => ({ toast: { success: vi.fn(), error: vi.fn() } }));

afterEach(() => {
  vi.unstubAllGlobals();
  vi.clearAllMocks();
});

const client: McpOauthClient = {
  id: "moc_runner",
  name: "Session Runner",
  redirect_uris: ["https://runner.example.test/oauth/callback"],
  scopes: ["sessions:read"],
  grant_types: ["authorization_code", "refresh_token"],
  token_endpoint_auth_method: "client_secret_basic",
  registration_source: "admin",
  disabled: false,
  disabled_at: null,
  secret_rotated_at: null,
  created_by: { id: "usr_admin", email: "admin@example.test" },
  last_used_at: null,
  created_at: "2026-11-01T10:00:00Z",
  updated_at: "2026-11-01T10:00:00Z",
  live_grants_count: 2,
};

const grant = oauthGrant({ client: { id: client.id, name: client.name, registration_source: "admin", disabled: false } });

function cachedText(queryClient: QueryClient) {
  return JSON.stringify(queryClient.getQueryCache().getAll().map((query) => [query.queryKey, query.state]));
}

function renderClients(url: string, extra: Record<string, unknown> = {}) {
  const api = mockApi({
    "GET /api/v1/console/mcp_oauth_clients": { data: [client], meta: { total: 1 } },
    "GET /api/v1/console/mcp_oauth_clients/moc_runner": { data: client },
    "GET /api/v1/console/admin/oauth_grants": { data: [grant], meta: { total: 1 } },
    "POST /api/v1/console/mcp_oauth_clients": { data: { ...client, client_secret: "issued-on-create" } },
    "POST /api/v1/console/mcp_oauth_clients/moc_runner/rotate_secret": { data: { ...client, client_secret: "issued-on-rotate" } },
    "PATCH /api/v1/console/mcp_oauth_clients/moc_runner": { data: client },
    ...extra,
  });
  const rendered = renderRoute(
    <IssuedSecretScope>
      <Routes>
        <Route index element={<McpOauthClientsListPage />} />
        <Route path="new" element={<McpOauthClientNewPage />} />
        <Route path=":id" element={<McpOauthClientDetailPage />} />
      </Routes>
    </IssuedSecretScope>,
    { path: "/console/mcp_oauth_clients/*", url, me: adminMe() },
  );
  return { ...rendered, api };
}

describe("redirectUriError", () => {
  it.each([
    ["https://app.example.test/oauth/callback", null],
    ["https://app.example.test:8443/cb?x=1", null],
    ["http://app.example.test/cb", "must be an absolute https:// URL"],
    ["app.example.test/cb", "must be an absolute https:// URL"],
    ["https://app.example.test/cb#", "must not contain a fragment (#)"],
    ["https://app.example.test/cb#done", "must not contain a fragment (#)"],
    ["https://user:pass@app.example.test/cb", "must not contain a username or password"],
    ["https://user@app.example.test/cb", "must not contain a username or password"],
    ["https://*.example.test/cb", "must not contain a wildcard (*)"],
    [" https://app.example.test/cb", "must not have leading or trailing whitespace"],
    ["https://app.example.test/cb ", "must not have leading or trailing whitespace"],
    ["https:///cb", "must include a host"],
    ["https://", "must include a host"],
    ["", "can't be blank"],
  ])("%j -> %j", (uri, expected) => {
    expect(redirectUriError(uri)).toBe(expected);
  });
});

describe("new OAuth client", () => {
  async function fillUri(value: string) {
    const input = screen.getByLabelText("Redirect URI 1");
    await userEvent.clear(input);
    await userEvent.type(input, value);
    await userEvent.click(screen.getByRole("button", { name: "Create OAuth client" }));
  }

  it("rejects non-https, fragment, and userinfo redirect URIs without calling the API", async () => {
    const { api } = renderClients("/console/mcp_oauth_clients/new");
    await userEvent.type(await screen.findByLabelText("Name *"), "Session Runner");

    await fillUri("http://runner.example.test/cb");
    expect(await screen.findByText("must be an absolute https:// URL")).toBeInTheDocument();

    await fillUri("https://runner.example.test/cb#");
    expect(await screen.findByText("must not contain a fragment (#)")).toBeInTheDocument();

    await fillUri("https://user:pass@runner.example.test/cb");
    expect(await screen.findByText("must not contain a username or password")).toBeInTheDocument();

    expect(api.calls("POST /api/v1/console/mcp_oauth_clients")).toHaveLength(0);
  });

  it("shows server validation errors", async () => {
    renderClients("/console/mcp_oauth_clients/new", {
      "POST /api/v1/console/mcp_oauth_clients": apiResponse(422, {
        error: { message: "validation failed", details: { redirect_uris: ["must be unique"] } },
      }),
    });
    await userEvent.type(await screen.findByLabelText("Name *"), "Session Runner");
    await fillUri("https://runner.example.test/cb");

    expect(await screen.findByText("OAuth client could not be saved.")).toBeInTheDocument();
    expect(screen.getAllByText(/must be unique/).length).toBeGreaterThan(0);
  });

  it("creates the client, then shows the client ID and secret once", async () => {
    const { api, router, queryClient } = renderClients("/console/mcp_oauth_clients/new");
    await userEvent.type(await screen.findByLabelText("Name *"), "Session Runner");
    await userEvent.click(screen.getByLabelText("sessions:write"));
    await fillUri("https://runner.example.test/oauth/callback");

    expect(await screen.findByRole("textbox", { name: "Client secret" })).toHaveValue("issued-on-create");
    expect(screen.getByRole("textbox", { name: "Client ID" })).toHaveValue("moc_runner");
    expect(screen.getByRole("button", { name: "Copy secret" })).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Copy client ID" })).toBeInTheDocument();
    expect(screen.getByText(/You won't see it again/)).toBeInTheDocument();
    expect(api.calls("POST /api/v1/console/mcp_oauth_clients")[0]?.body).toEqual({
      data: {
        name: "Session Runner",
        redirect_uris: ["https://runner.example.test/oauth/callback"],
        scopes: ["sessions:read", "sessions:write"],
      },
    });
    expect(cachedText(queryClient)).not.toContain("issued-on-create");

    await act(() => router.navigate("/console/mcp_oauth_clients"));
    expect(await screen.findByRole("link", { name: "Session Runner" })).toBeInTheDocument();
    await act(() => router.navigate("/console/mcp_oauth_clients/moc_runner"));
    expect(await screen.findByRole("heading", { name: "Session Runner" })).toBeInTheDocument();
    expect(screen.queryByRole("textbox", { name: "Client secret" })).not.toBeInTheDocument();
    expect(document.body.innerHTML).not.toContain("issued-on-create");
  });
});

describe("OAuth client detail", () => {
  it("rotates the secret and shows the new one once", async () => {
    const { api, queryClient } = renderClients("/console/mcp_oauth_clients/moc_runner");
    await userEvent.click(await screen.findByRole("button", { name: "Rotate secret" }));
    const dialog = await screen.findByRole("alertdialog", { name: "Rotate the secret?" });
    expect(api.calls("POST /api/v1/console/mcp_oauth_clients/moc_runner/rotate_secret")).toHaveLength(0);
    await userEvent.click(within(dialog).getByRole("button", { name: "Rotate secret" }));

    expect(await screen.findByRole("textbox", { name: "Client secret" })).toHaveValue("issued-on-rotate");
    expect(screen.getByRole("textbox", { name: "Client ID" })).toHaveValue("moc_runner");
    expect(cachedText(queryClient)).not.toContain("issued-on-rotate");
  });

  it("warns that changing scopes revokes every grant before saving", async () => {
    const { api } = renderClients("/console/mcp_oauth_clients/moc_runner");
    await userEvent.click(await screen.findByRole("button", { name: "Edit" }));
    expect(screen.getByText(/Changing redirect URIs or scopes revokes all of this client's grants \(2 live grants\)/)).toBeInTheDocument();

    await userEvent.click(screen.getByLabelText("sessions:write"));
    await userEvent.click(screen.getByRole("button", { name: "Save OAuth client" }));
    const dialog = await screen.findByRole("alertdialog", { name: "Revoke all grants for this client?" });
    expect(within(dialog).getByText(/revokes all of this client's grants/)).toBeInTheDocument();
    expect(api.calls("PATCH /api/v1/console/mcp_oauth_clients/moc_runner")).toHaveLength(0);

    await userEvent.click(within(dialog).getByRole("button", { name: "Save and revoke grants" }));
    await waitFor(() => expect(api.calls("PATCH /api/v1/console/mcp_oauth_clients/moc_runner")).toHaveLength(1));
    expect(api.calls("PATCH /api/v1/console/mcp_oauth_clients/moc_runner")[0]?.body).toEqual({
      data: { scopes: ["sessions:read", "sessions:write"] },
    });
  });

  it("saves a rename without the revocation prompt", async () => {
    const { api } = renderClients("/console/mcp_oauth_clients/moc_runner");
    await userEvent.click(await screen.findByRole("button", { name: "Edit" }));
    const name = screen.getByLabelText("Name *");
    await userEvent.clear(name);
    await userEvent.type(name, "Renamed Runner");
    await userEvent.click(screen.getByRole("button", { name: "Save OAuth client" }));

    await waitFor(() => expect(api.calls("PATCH /api/v1/console/mcp_oauth_clients/moc_runner")).toHaveLength(1));
    expect(screen.queryByRole("alertdialog")).not.toBeInTheDocument();
    expect(api.calls("PATCH /api/v1/console/mcp_oauth_clients/moc_runner")[0]?.body).toEqual({ data: { name: "Renamed Runner" } });
  });

  it("does not offer editing a dynamically registered client", async () => {
    const dynamic = { ...client, registration_source: "dynamic", token_endpoint_auth_method: "none" };
    renderClients("/console/mcp_oauth_clients/moc_runner", {
      "GET /api/v1/console/mcp_oauth_clients/moc_runner": { data: dynamic },
    });
    expect(await screen.findByRole("heading", { name: "Session Runner" })).toBeInTheDocument();
    expect(screen.queryByRole("button", { name: "Edit" })).not.toBeInTheDocument();
    expect(screen.queryByRole("button", { name: "Rotate secret" })).not.toBeInTheDocument();
  });

  it("lists the client's grants from the admin grants endpoint", async () => {
    const { api } = renderClients("/console/mcp_oauth_clients/moc_runner");
    expect(await screen.findByText("operator@example.test")).toBeInTheDocument();
    expect(api.calls("GET /api/v1/console/admin/oauth_grants")[0]?.url.searchParams.get("client")).toBe("moc_runner");
  });
});
