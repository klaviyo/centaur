import { Link2 } from "lucide-react";
import { describe, expect, it } from "vitest";

import { features as registeredFeatures } from "@/app/registry";
import { isActivePath, visibleControlTabs, visibleNav } from "@/app/shell/nav";
import { isSpaPath } from "@/app/spa-paths";
import type { FeatureModule } from "@/app/types";
import botsFeature from "@/features/bots";
import rolesFeature from "@/features/roles";
import teamsFeature from "@/features/teams";
import { adminMe, operatorMe } from "@/test/utils";

const features: FeatureModule[] = [
  {
    id: "a",
    controlTabs: [
      { id: "roles", label: "Roles", to: "/console/roles", order: 20, visible: (me) => me.nav.roles },
      { id: "principals", label: "Principals", to: "/console/principals", order: 10, visible: (me) => me.nav.principals },
    ],
    nav: [
      {
        id: "integrations",
        label: "Integrations",
        to: "/console/integrations",
        icon: Link2,
        placement: "primary",
        order: 10,
        visible: (me) => me.nav.integrations,
      },
    ],
  },
];

describe("shell navigation", () => {
  it("adds a Control entry for admins pointing at the first tab", () => {
    const nav = visibleNav(features, adminMe());
    expect(nav.map((entry) => entry.label)).toEqual(["Control", "Integrations"]);
    expect(nav[0]?.to).toBe("/console/principals");
    expect(nav[0]?.match).toEqual(["/console/principals", "/console/roles"]);
  });

  it("hides Control and admin tabs from operators", () => {
    const me = operatorMe({ nav: { ...operatorMe().nav, integrations: true } });
    expect(visibleNav(features, me).map((entry) => entry.label)).toEqual(["Integrations"]);
    expect(visibleControlTabs(features, me)).toEqual([]);
  });

  it("matches nested paths but not sibling prefixes", () => {
    expect(isActivePath("/console/roles/role_1", ["/console/roles"])).toBe(true);
    expect(isActivePath("/console/rolesx", ["/console/roles"])).toBe(false);
  });

  it("shows Connected Apps to every active user and OAuth Clients only to admins", () => {
    const operatorLabels = visibleNav(registeredFeatures, operatorMe()).map((entry) => entry.label);
    expect(operatorLabels).toContain("Connected Apps");
    expect(visibleControlTabs(registeredFeatures, operatorMe()).map((tab) => tab.id)).not.toContain("mcp_oauth_clients");

    expect(visibleNav(registeredFeatures, adminMe()).map((entry) => entry.label)).toContain("Connected Apps");
    expect(visibleControlTabs(registeredFeatures, adminMe()).map((tab) => tab.id)).toContain("mcp_oauth_clients");
  });

  it("routes the session OAuth pages in the SPA", () => {
    expect(isSpaPath("/console/connected_apps")).toBe(true);
    expect(isSpaPath("/console/mcp_oauth_clients")).toBe(true);
    expect(isSpaPath("/console/mcp_oauth_clients/new")).toBe(true);
    expect(isSpaPath("/console/mcp_oauth_clients/moc_runner")).toBe(true);
  });

  it("shows Teams in sidebar and Roles in Control tabs for admins, and both in sidebar for non-admin team members", () => {
    const withTeams = [...features, botsFeature, teamsFeature, rolesFeature];

    const admin = adminMe();
    expect(visibleControlTabs(withTeams, admin).map((tab) => tab.id)).toContain("roles");
    expect(visibleNav(withTeams, admin).map((entry) => entry.id)).toEqual([
      "control",
      "integrations",
      "teams",
    ]);

    const teamMember = operatorMe({
      nav: { ...operatorMe().nav, integrations: true, teams: true },
    });
    expect(visibleNav(withTeams, teamMember).map((entry) => entry.id)).toEqual([
      "integrations",
      "teams",
      "roles",
    ]);

    const nonMember = operatorMe({ nav: { ...operatorMe().nav, integrations: true, teams: false } });
    expect(visibleNav(withTeams, nonMember).map((entry) => entry.id)).toEqual(["integrations"]);
  });
});
