import { KeyRound } from "lucide-react";

import type { FeatureModule } from "@/app/types";

const connectedApps: FeatureModule = {
  id: "connected_apps",
  routes: [
    {
      path: "/console/connected_apps",
      lazy: () => import("./pages/ConnectedApps").then((m) => ({ Component: m.default })),
    },
  ],
  nav: [
    {
      id: "connected_apps",
      label: "Connected Apps",
      to: "/console/connected_apps",
      icon: KeyRound,
      placement: "primary",
      order: 15,
      // Every active user manages their own grants; the API scopes them to the caller.
      visible: (me) => me.user.status === "active",
    },
  ],
};

export default connectedApps;
