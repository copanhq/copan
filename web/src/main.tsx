// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Shyhyyev Shyhy

import "@/index.css";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { StrictMode } from "react";
import { createRoot } from "react-dom/client";
import { createBrowserRouter, RouterProvider } from "react-router";
import { Layout } from "@/components/layout";
import { Toaster } from "@/components/ui/sonner";
import { TooltipProvider } from "@/components/ui/tooltip";
import { ApiError } from "@/lib/api";
import { AlertsPage } from "@/pages/alerts";
import { ServerAuthLogsPage } from "@/pages/auth-logs";
import { EOLPage } from "@/pages/eol";
import { LoginPage } from "@/pages/login";
import { NotFound } from "@/pages/not-found";
import { OutdatedPage } from "@/pages/outdated";
import { OverviewPage } from "@/pages/overview";
import { PackagesPage } from "@/pages/packages";
import { ServerPage, ServersPage } from "@/pages/servers";
import { ServerLogsPage } from "@/pages/logs";
import { SettingsPage } from "@/pages/settings";
import { SitePage, SitesPage } from "@/pages/sites";
import { VulnsPage } from "@/pages/vulns";

const queryClient = new QueryClient({
  defaultOptions: {
    queries: {
      staleTime: 15_000,
      refetchOnWindowFocus: true,
      // Don't retry what retrying can't fix.
      retry: (n, err) => !(err instanceof ApiError && err.status < 500) && n < 2,
    },
  },
});

const router = createBrowserRouter([
  { path: "/login", element: <LoginPage /> },
  {
    path: "/",
    element: <Layout />,
    children: [
      { index: true, element: <OverviewPage /> },
      { path: "servers", element: <ServersPage /> },
      { path: "servers/:id", element: <ServerPage /> },
      { path: "servers/:id/logs", element: <ServerLogsPage /> },
      { path: "servers/:id/auth-logs", element: <ServerAuthLogsPage /> },
      { path: "sites", element: <SitesPage /> },
      { path: "sites/:id", element: <SitePage /> },
      { path: "alerts", element: <AlertsPage /> },
      { path: "vulns", element: <VulnsPage /> },
      { path: "eol", element: <EOLPage /> },
      { path: "packages", element: <PackagesPage /> },
      { path: "outdated", element: <OutdatedPage /> },
      { path: "settings", element: <SettingsPage /> },
      { path: "*", element: <NotFound /> },
    ],
  },
]);

createRoot(document.getElementById("root")!).render(
  <StrictMode>
    <QueryClientProvider client={queryClient}>
      <TooltipProvider>
        <RouterProvider router={router} />
        <Toaster position="bottom-right" />
      </TooltipProvider>
    </QueryClientProvider>
  </StrictMode>,
);
