import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import { beforeEach, describe, expect, it, vi } from "vitest";

import type { Principal } from "../api";
import { SandboxAccessSection } from "./SandboxAccessSection";

const updateSandboxAccess = vi.fn();
vi.mock("../api", async (importOriginal) => ({
  ...(await importOriginal<typeof import("../api")>()),
  updateSandboxAccess: (...args: unknown[]) => updateSandboxAccess(...args),
}));

function principalWith(overrides: Partial<Principal> = {}): Principal {
  return {
    id: "prn_test",
    foreign_id: null,
    name: "Test principal",
    kind: "slack_dm",
    slack_user_id: null,
    labels: {},
    roles: [],
    slack_channel_permissions: [],
    inherited_slack_channel_permissions: [],
    effective_slack_channel_permissions: [],
    sandbox_repo_cache: "all",
    sandbox_observability_enabled: true,
    sandbox_sessions_read_enabled: false,
    sandbox_workflows_read_enabled: false,
    sandbox_workflows_write_enabled: false,
    sandbox_peer_spawns_enabled: false,
    sandbox_peer_spawns_max_active: 4,
    sandbox_peer_spawns_max_per_parent: 10,
    created_at: "2026-12-02T00:00:00Z",
    updated_at: "2026-12-02T00:00:00Z",
    ...overrides,
  } as Principal;
}

function renderSection(principal: Principal) {
  const queryClient = new QueryClient();
  render(
    <QueryClientProvider client={queryClient}>
      <SandboxAccessSection principal={principal} />
    </QueryClientProvider>,
  );
}

function submitted() {
  return updateSandboxAccess.mock.calls.at(-1)?.[2];
}

describe("peer spawn controls", () => {
  beforeEach(() => {
    updateSandboxAccess.mockReset();
    updateSandboxAccess.mockResolvedValue(undefined);
  });

  it("is off by default and hides the limits", () => {
    renderSection(principalWith());
    expect(screen.getByLabelText("Allow peer spawns")).not.toBeChecked();
    expect(screen.queryByLabelText("Max active peers per principal")).not.toBeInTheDocument();
    expect(screen.queryByLabelText("Max peers per parent session")).not.toBeInTheDocument();
  });

  it("pre-fills 4 and 10 when enabled and saves them", async () => {
    renderSection(
      principalWith({ sandbox_peer_spawns_max_active: Number.NaN, sandbox_peer_spawns_max_per_parent: Number.NaN }),
    );
    fireEvent.click(screen.getByLabelText("Allow peer spawns"));
    await waitFor(() => expect(screen.getByLabelText("Max active peers per principal")).toHaveValue(4));
    expect(screen.getByLabelText("Max peers per parent session")).toHaveValue(10);
    fireEvent.click(screen.getByRole("button", { name: "Save sandbox access" }));
    await waitFor(() => expect(updateSandboxAccess).toHaveBeenCalled());
    expect(submitted()).toMatchObject({
      sandbox_peer_spawns_enabled: true,
      sandbox_peer_spawns_max_active: 4,
      sandbox_peer_spawns_max_per_parent: 10,
    });
  });

  it("shows the stored limits and sends edited ones", async () => {
    renderSection(principalWith({ sandbox_peer_spawns_enabled: true, sandbox_peer_spawns_max_active: 7 }));
    expect(screen.getByLabelText("Max active peers per principal")).toHaveValue(7);
    fireEvent.change(screen.getByLabelText("Max peers per parent session"), { target: { value: "25" } });
    fireEvent.click(screen.getByRole("button", { name: "Save sandbox access" }));
    await waitFor(() => expect(updateSandboxAccess).toHaveBeenCalled());
    expect(submitted()).toMatchObject({
      sandbox_peer_spawns_enabled: true,
      sandbox_peer_spawns_max_active: 7,
      sandbox_peer_spawns_max_per_parent: 25,
    });
  });

  it("saves a disable even when a hidden limit is invalid, leaving the limits out", async () => {
    renderSection(principalWith({ sandbox_peer_spawns_enabled: true, sandbox_peer_spawns_max_active: 6 }));
    fireEvent.change(screen.getByLabelText("Max active peers per principal"), { target: { value: "" } });
    fireEvent.click(screen.getByLabelText("Allow peer spawns"));
    expect(screen.queryByLabelText("Max active peers per principal")).not.toBeInTheDocument();
    fireEvent.click(screen.getByRole("button", { name: "Save sandbox access" }));
    await waitFor(() => expect(updateSandboxAccess).toHaveBeenCalled());
    expect(submitted()).toMatchObject({ sandbox_peer_spawns_enabled: false });
    // Omitted limits keep whatever is stored when the save lands.
    expect(submitted()).not.toHaveProperty("sandbox_peer_spawns_max_active");
    expect(submitted()).not.toHaveProperty("sandbox_peer_spawns_max_per_parent");
  });

  it("refuses an out-of-range limit before saving", async () => {
    renderSection(principalWith({ sandbox_peer_spawns_enabled: true }));
    fireEvent.change(screen.getByLabelText("Max active peers per principal"), { target: { value: "0" } });
    fireEvent.click(screen.getByRole("button", { name: "Save sandbox access" }));
    expect(await screen.findByText("Enter a whole number from 1 to 100.")).toBeInTheDocument();
    expect(updateSandboxAccess).not.toHaveBeenCalled();
  });
});
