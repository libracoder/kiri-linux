import { Component, type ReactNode } from "react";
import { closeDrawer } from "../state/router";
import { SidePanel } from "./overlay";
import { Btn } from "./ui";

/* If a screen breaks while drawing, say so in its place instead of leaving the page blank. Moving to another page or panel clears it. */
export class Guard extends Component<{ at: string; panel?: boolean; children: ReactNode }, { error: string; at: string }> {
  state = { error: "", at: this.props.at };
  static getDerivedStateFromError(e: unknown): { error: string } { return { error: e instanceof Error ? e.message : String(e) }; }
  static getDerivedStateFromProps(p: { at: string }, s: { at: string }): { error: string; at: string } | null { return p.at === s.at ? null : { at: p.at, error: "" }; }
  render(): ReactNode {
    if (!this.state.error) return this.props.children;
    const note = <div className="card-b" role="alert"><h3 style={{ margin: "0 0 6px" }}>This screen could not be shown</h3><p className="muted" style={{ margin: "0 0 12px" }}>The rest of the console still works. The reason was: {this.state.error}</p><Btn small icon="refresh" onClick={() => this.setState({ error: "" })}>Try again</Btn></div>;
    return this.props.panel ? <SidePanel title="Details" onClose={closeDrawer}>{note}</SidePanel> : <div className="card">{note}</div>;
  }
}
