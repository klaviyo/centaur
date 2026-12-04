import { Network } from "lucide-react";

import type { FeatureModule } from "@/app/types";

const page = (load: () => Promise<{ default: React.ComponentType }>) => () =>
  load().then((m) => ({ Component: m.default }));

const swarmBoards: FeatureModule = {
  id: "swarm_boards",
  routes: [
    { path: "/console/swarm_boards", lazy: page(() => import("./pages/SwarmBoardsList")) },
    { path: "/console/swarm_boards/:board", lazy: page(() => import("./pages/SwarmBoardDetail")) },
  ],
  nav: [
    {
      id: "swarm_boards",
      label: "Swarms",
      to: "/console/swarm_boards",
      icon: Network,
      placement: "group",
      order: 45,
      visible: (me) => me.nav.swarm_boards,
      match: ["/console/swarm_boards"],
    },
  ],
};

export default swarmBoards;
