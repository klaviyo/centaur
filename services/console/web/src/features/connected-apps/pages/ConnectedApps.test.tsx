import { screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, describe, expect, it, vi } from "vitest";
import { toast } from "sonner";

import { oauthGrant } from "@/test/oauth-fixtures";
import { apiResponse, mockApi, operatorMe, renderRoute } from "@/test/utils";

import { connectedAppsKeys } from "../api";
import ConnectedAppsPage from "./ConnectedApps";

vi.mock("sonner", () => ({ toast: { success: vi.fn(), error: vi.fn() } }));

afterEach(() => {
  vi.unstubAllGlobals();
  vi.clearAllMocks();
});

const readGrant = oauthGrant();
const writeGrant = oauthGrant({
  id: "mog_write",
  client: { id: "moc_runner", name: "Session Runner", registration_source: "admin", disabled: false },
  scopes: ["sessions:read", "sessions:write"],
  high_privilege: true,
});

function renderPage() {
  return renderRoute(<ConnectedAppsPage />, { path: "/console/connected_apps", me: operatorMe() });
}

describe("connected apps", () => {
  it("lists grants in plain language and marks only high-privilege grants", async () => {
    mockApi({ "GET /api/v1/console/oauth_grants": { data: [readGrant, writeGrant], meta: { total: 2 } } });
    renderPage();

    const runner = await screen.findByRole("listitem", { name: "Session Runner" });
    const reader = screen.getByRole("listitem", { name: "Session Reader" });
    expect(within(runner).getByText("High privilege")).toBeInTheDocument();
    expect(within(reader).queryByText("High privilege")).not.toBeInTheDocument();
    expect(
      within(runner).getByText("Start and run your sessions, send messages, interrupt turns, and release sandboxes"),
    ).toBeInTheDocument();
    expect(within(reader).getByText("Read your sessions and their live events")).toBeInTheDocument();
  });

  it("revokes a grant only after confirming", async () => {
    let grants = [readGrant, writeGrant];
    const api = mockApi({
      "GET /api/v1/console/oauth_grants": () => ({ data: grants, meta: { total: grants.length } }),
      "DELETE /api/v1/console/oauth_grants/mog_write": () => {
        grants = [readGrant];
        return undefined;
      },
    });
    renderPage();

    const runner = await screen.findByRole("listitem", { name: "Session Runner" });
    await userEvent.click(within(runner).getByRole("button", { name: "Revoke" }));
    const dialog = await screen.findByRole("alertdialog", { name: "Revoke access for Session Runner?" });
    expect(api.calls("DELETE /api/v1/console/oauth_grants/mog_write")).toHaveLength(0);

    await userEvent.click(within(dialog).getByRole("button", { name: "Cancel" }));
    expect(api.calls("DELETE /api/v1/console/oauth_grants/mog_write")).toHaveLength(0);

    await userEvent.click(within(runner).getByRole("button", { name: "Revoke" }));
    const again = await screen.findByRole("alertdialog", { name: "Revoke access for Session Runner?" });
    await userEvent.click(within(again).getByRole("button", { name: "Revoke" }));

    await waitFor(() => expect(screen.queryByRole("listitem", { name: "Session Runner" })).not.toBeInTheDocument());
    expect(api.calls("DELETE /api/v1/console/oauth_grants/mog_write")).toHaveLength(1);
    expect(api.calls("GET /api/v1/console/oauth_grants")).toHaveLength(2);
    expect(toast.success).toHaveBeenCalledWith("Revoked access for Session Runner.");
  });

  it("shows an empty state when nothing is connected", async () => {
    mockApi({ "GET /api/v1/console/oauth_grants": { data: [], meta: { total: 0 } } });
    renderPage();
    expect(await screen.findByText(/No connected apps/)).toBeInTheDocument();
  });

  it("shows the error, not a stale empty state, when a refetch fails", async () => {
    let fail = false;
    mockApi({
      "GET /api/v1/console/oauth_grants": () =>
        fail
          ? apiResponse(500, { error: { message: "grants are unavailable" } })
          : { data: [], meta: { total: 0 } },
    });
    const { queryClient } = renderPage();
    expect(await screen.findByText(/No connected apps/)).toBeInTheDocument();

    fail = true;
    await queryClient.refetchQueries({ queryKey: connectedAppsKeys.all });

    expect(await screen.findByText("grants are unavailable")).toBeInTheDocument();
    expect(screen.queryByText(/No connected apps/)).not.toBeInTheDocument();
  });

  it("shows an error, not the empty state, when the list fails", async () => {
    mockApi({});
    renderPage();
    expect(await screen.findByText("unmocked GET /api/v1/console/oauth_grants")).toBeInTheDocument();
    expect(screen.queryByText(/No connected apps/)).not.toBeInTheDocument();
  });
});
