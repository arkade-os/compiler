import { StrictMode } from "react";
import { createRoot } from "react-dom/client";
import "../../../playground/brand/brand.css";
import "@xyflow/react/dist/style.css";
import "./studio.css";
import { App } from "./App";

createRoot(document.getElementById("root")!).render(
  <StrictMode>
    <App />
  </StrictMode>,
);
