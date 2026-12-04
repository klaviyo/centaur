import { screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, describe, expect, it, vi } from "vitest";
import { toast } from "sonner";

import { oauthGrant } from "@/test/oauth-fixtures";
import { adminMe, mockApi, renderRoute } from "@/test/utils";

import UsersPage from "./UsersPage";

vi.mock("sonner", () => ({ toast: { success: vi.fn(), error: vi.fn() } }));

afterEach(() => {
  vi.unstubAllGlobals();
  vi.clearAllMocks();
});

const readGrant = oauthGrant();
const writeGrant = oauthGrant({
  id: "mog_write",
  client: { id: "moc_runner", name: "Session Runner", registration_source: "admin", disabled: false },
  user: { id: "usr_other", email: "other@example.test" },
  scopes: ["sessions:read", "sessions:write"],
  high_privilege: true,
});
const revokedGrant = oauthGrant({
  id: "mog_old",
  client: { id: "moc_mcp", name: "Editor MCP", registration_source: "dynamic", disabled: false },
  scopes: ["mcp:tools"],
  live: false,
  revoked_at: "2026-11-02T10:00:00Z",
  revoked_reason: "client_disabled",
});

describe("users page OAuth grants tab", () => {
  it("lists grants and revokes one after confirming", async () => {
    let live = [readGrant, writeGrant];
    const api = mockApi({
      "GET /api/v1/console/users": { data: [], meta: { total: 0 } },
      "GET /api/v1/console/admin/oauth_grants": ({ url }: { url: URL }) => {
        const rows = url.searchParams.get("include_inactive") === "true" ? [...live, revokedGrant] : live;
        return { data: rows, meta: { total: rows.length } };
      },
      "DELETE /api/v1/console/admin/oauth_grants/mog_write": () => {
        live = [readGrant];
        return undefined;
      },
    });
    renderRoute(<UsersPage />, { path: "/console/users", me: adminMe() });

    await userEvent.click(await screen.findByRole("link", { name: "OAuth grants" }));
    const table = await screen.findByRole("table", { name: "OAuth grants" });
    const writeRow = (await within(table).findByText("other@example.test")).closest("tr") as HTMLElement;
    const readRow = within(table).getByText("operator@example.test").closest("tr") as HTMLElement;
    expect(within(writeRow).getByText("High privilege")).toBeInTheDocument();
    expect(within(writeRow).getByText("Session Runner")).toBeInTheDocument();
    expect(within(writeRow).getByText("live")).toBeInTheDocument();
    expect(within(readRow).queryByText("High privilege")).not.toBeInTheDocument();

    await userEvent.click(within(writeRow).getByRole("button", { name: "Revoke" }));
    const dialog = await screen.findByRole("alertdialog", { name: "Revoke Session Runner for other@example.test?" });
    expect(api.calls("DELETE /api/v1/console/admin/oauth_grants/mog_write")).toHaveLength(0);
    await userEvent.click(within(dialog).getByRole("button", { name: "Revoke" }));

    await waitFor(() => expect(screen.queryByText("other@example.test")).not.toBeInTheDocument());
    expect(api.calls("DELETE /api/v1/console/admin/oauth_grants/mog_write")).toHaveLength(1);
    expect(toast.success).toHaveBeenCalledWith("Revoked Session Runner for other@example.test.");
  });

  it("shows revoked grants with their reason when inactive grants are included", async () => {
    mockApi({
      "GET /api/v1/console/admin/oauth_grants": ({ url }: { url: URL }) => {
        const rows = url.searchParams.get("include_inactive") === "true" ? [readGrant, revokedGrant] : [readGrant];
        return { data: rows, meta: { total: rows.length } };
      },
    });
    renderRoute(<UsersPage />, { path: "/console/users", url: "/console/users?tab=oauth_grants", me: adminMe() });

    expect(await screen.findByText("operator@example.test")).toBeInTheDocument();
    expect(screen.queryByText("Editor MCP")).not.toBeInTheDocument();
    await userEvent.click(screen.getByLabelText("Include revoked and expired grants"));

    const row = (await screen.findByText("Editor MCP")).closest("tr") as HTMLElement;
    expect(within(row).getByText("revoked")).toBeInTheDocument();
    expect(within(row).getByText("client_disabled")).toBeInTheDocument();
    expect(within(row).queryByRole("button", { name: "Revoke" })).not.toBeInTheDocument();
  });
});
