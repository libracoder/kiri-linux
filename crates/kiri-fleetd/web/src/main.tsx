import { StrictMode } from "react";
import { createRoot } from "react-dom/client";
import "@fontsource/instrument-sans/latin-400.css";
import "@fontsource/instrument-sans/latin-500.css";
import "@fontsource/instrument-sans/latin-600.css";
import "@fontsource/instrument-sans/latin-ext-400.css";
import "@fontsource/instrument-sans/latin-ext-500.css";
import "@fontsource/instrument-sans/latin-ext-600.css";
import "@fontsource/jetbrains-mono/latin-400.css";
import "@fontsource/jetbrains-mono/latin-500.css";
import "@fontsource/jetbrains-mono/latin-600.css";
/* The order matters: later files refine earlier ones, and the small-screen rules sit in the last of the design's own. */
import "./styles/base.css";
import "./styles/shell.css";
import "./styles/layout.css";
import "./styles/overview.css";
import "./styles/controls.css";
import "./styles/nodes.css";
import "./styles/kubernetes.css";
import "./styles/overlays.css";
import "./styles/observe.css";
import "./styles/stacks.css";
import "./styles/auth.css";
import "./styles/extras.css";
import { App } from "./App";
import { boot } from "./state/store";

createRoot(document.getElementById("root")!).render(<StrictMode><App /></StrictMode>);
void boot();
