import { BrowserRouter, Navigate, Route, Routes } from "react-router-dom";
import { ThemeProvider } from "./theme/ThemeProvider";
import { AuthProvider } from "./auth/AuthProvider";
import { ProtectedRoute } from "./auth/ProtectedRoute";
import { AppShell } from "./layout/AppShell";

import { Login } from "./pages/Login";
import { Overview } from "./pages/Overview";
import { SocDashboard } from "./pages/SocDashboard";
import { SecurityPosture } from "./pages/SecurityPosture";
import { Incidents } from "./pages/Incidents";
import { IncidentDetail } from "./pages/IncidentDetail";
import { Events } from "./pages/Events";
import { Alerts } from "./pages/Alerts";
import { Rules } from "./pages/Rules";
import { Assets } from "./pages/Assets";
import { DigitalTwin } from "./pages/twin/DigitalTwin";
import { SocAgent } from "./pages/soc/SocAgent";
import { Reports } from "./pages/Reports";
import { Commander } from "./pages/Commander";
import { LabModule } from "./pages/labs/LabModule";
import { WebSecurity } from "./pages/websec/WebSecurity";
import { Identity } from "./pages/identity/Identity";
import { Phishing } from "./pages/phishing/Phishing";
import { Malware } from "./pages/malware/Malware";
import { AuditLog } from "./pages/AuditLog";
import { Users } from "./pages/Users";
import { ResourceMonitor } from "./pages/ResourceMonitor";
import { Settings } from "./pages/Settings";
import { Forbidden } from "./pages/Forbidden";
import { NotFound } from "./pages/NotFound";

export function App() {
  return (
    <ThemeProvider>
      <BrowserRouter>
        <AuthProvider>
          <Routes>
            <Route path="/login" element={<Login />} />
            <Route
              element={
                <ProtectedRoute>
                  <AppShell />
                </ProtectedRoute>
              }
            >
              <Route path="/" element={<Overview />} />
              <Route path="/soc" element={<SocDashboard />} />
              <Route path="/posture" element={<SecurityPosture />} />
              <Route path="/events" element={<Events />} />
              <Route path="/alerts" element={<Alerts />} />
              <Route path="/rules" element={<Rules />} />
              <Route path="/incidents" element={<Incidents />} />
              <Route path="/incidents/:incidentId" element={<IncidentDetail />} />
              <Route path="/assets" element={<Assets />} />
              <Route path="/twin" element={<DigitalTwin />} />
              <Route path="/soc-agent" element={<SocAgent />} />
              <Route path="/reports" element={<Reports />} />
              <Route path="/commander" element={<Commander />} />
              <Route path="/labs/l1" element={<Identity />} />
              <Route path="/labs/l2" element={<WebSecurity />} />
              <Route path="/labs/l4" element={<Phishing />} />
              <Route path="/labs/l5" element={<Malware />} />
              <Route path="/labs/:labId" element={<LabModule />} />
              <Route
                path="/admin/users"
                element={
                  <ProtectedRoute minRole="admin">
                    <Users />
                  </ProtectedRoute>
                }
              />
              <Route
                path="/admin/audit"
                element={
                  <ProtectedRoute minRole="admin">
                    <AuditLog />
                  </ProtectedRoute>
                }
              />
              <Route path="/admin/resources" element={<ResourceMonitor />} />
              <Route path="/settings" element={<Settings />} />
              <Route path="/forbidden" element={<Forbidden />} />
              <Route path="/404" element={<NotFound />} />
              <Route path="*" element={<Navigate to="/404" replace />} />
            </Route>
          </Routes>
        </AuthProvider>
      </BrowserRouter>
    </ThemeProvider>
  );
}
