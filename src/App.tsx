import { useState } from "react";
import type { ApkData } from "./types";
import { Header } from "./components/Header";
import { Sidebar } from "./components/Sidebar";
import { DropZone } from "./components/DropZone";
import { Overview } from "./components/Overview";
import { Signing } from "./components/Signing";
import { Permissions } from "./components/Permissions";
import { Activities } from "./components/Activities";
import { Libraries } from "./components/Libraries";
import { Yara } from "./components/Yara";
import { Strings } from "./components/Strings";
import { Assets } from "./components/Assets";
import { Errors } from "./components/Errors";

export default function App() {
  const [data, setData] = useState<ApkData | null>(null);
  const [active, setActive] = useState("overview");
  const [showDrop, setShowDrop] = useState(true);

  const hasFile = data !== null;

  const renderSection = () => {
    if (!data) return null;
    switch (active) {
      case "overview":   return <Overview data={data} />;
      case "signing":    return <Signing data={data} />;
      case "perms":      return <Permissions data={data} />;
      case "activities": return <Activities data={data} />;
      case "libs":       return <Libraries data={data} />;
      case "yara":       return <Yara data={data} />;
      case "strings":    return <Strings data={data} />;
      case "assets":     return <Assets data={data} />;
      case "errors":     return <Errors data={data} />;
      default:           return <Overview data={data} />;
    }
  };

  return (
    <div className="app">
      <Header data={data} hasFile={hasFile} onNewScan={() => setShowDrop(true)} />
      <div className="shell" style={{ position: "relative" }}>
        {data ? <Sidebar active={active} onChange={setActive} data={data} /> : <div className="sidebar" />}
        <div className="main">
          {data ? renderSection() : <EmptyState />}
        </div>
        {showDrop && (
          <DropZone
            canClose={hasFile}
            onClose={() => setShowDrop(false)}
            onDone={(d) => {
              setData(d);
              setShowDrop(false);
              setActive("overview");
            }}
          />
        )}
      </div>
    </div>
  );
}

const EmptyState = () => (
  <div
    style={{
      color: "var(--dim)",
      fontFamily: "var(--mono)",
      fontSize: 12.5,
      textAlign: "center",
      marginTop: 80,
    }}
  >
    Drop an APK to begin.
  </div>
);
