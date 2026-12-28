import type { ComponentType } from "react";
import { Guard } from "./components/Guard";
import { ModalHost } from "./components/overlay";
import { Gate, Shell, Toast } from "./components/shell";
import { useRoute, type Page } from "./state/router";
import { useStore } from "./state/store";
import { Access } from "./views/access";
import { Backups } from "./views/backups";
import { ContainerDrawer, Containers } from "./views/containers";
import { ClusterPage, CreateCluster, Kubernetes } from "./views/kubernetes";
import { Network } from "./views/network";
import { NodeDrawer, Nodes } from "./views/nodes";
import { Observe } from "./views/observe";
import { Overview } from "./views/overview";
import { Pairing } from "./views/pairing";
import { Settings } from "./views/settings";
import { StackDrawer, Stacks } from "./views/stacks";
import { Storage } from "./views/storage";
import { VmDrawer, Vms } from "./views/vms";

const VIEW: Record<Page, ComponentType> = {
  home: Overview, machines: Nodes, ctrs: Containers, stacks: Stacks, vms: Vms, storage: Storage, backups: Backups, netcfg: Network,
  clusters: Kubernetes, cluster: ClusterPage, create: CreateCluster, media: Pairing, observe: Observe, access: Access, settings: Settings,
};

export function App() {
  const { phase } = useStore(), { page, tab, name, drawer } = useRoute();
  if (phase === "boot") return null;
  if (phase === "gate") return <><Gate /><Toast /></>;
  const View = VIEW[page];
  return (
    <>
      <Shell><Guard at={`${page}/${tab}/${name}`}><View /></Guard></Shell>
      <Guard panel at={drawer ? `${drawer.kind}/${drawer.id}/${drawer.tab}` : ""}>
        {drawer?.kind === "node" && <NodeDrawer key={drawer.id} id={drawer.id} tab={drawer.tab} />}
        {drawer?.kind === "vm" && <VmDrawer key={drawer.id} id={drawer.id} tab={drawer.tab} />}
        {drawer?.kind === "ctr" && <ContainerDrawer key={drawer.id} id={drawer.id} />}
        {drawer?.kind === "stack" && <StackDrawer key={drawer.id} name={drawer.id} tab={drawer.tab} />}
      </Guard>
      <ModalHost />
      <Toast />
    </>
  );
}
