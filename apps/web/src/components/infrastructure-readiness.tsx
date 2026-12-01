"use client";

import { useEffect, useState } from "react";
import { useDashboard } from "@/components/dashboard-context";
import { apiRequest } from "@/lib/api";

type RequirementStatus =
  | "READY"
  | "CONFIGURED"
  | "MISSING_CONFIGURATION"
  | "BLOCKED"
  | "NOT_TESTED";

interface Requirement {
  readonly name: string;
  readonly status: RequirementStatus;
  readonly reason: string;
}

interface ReadinessResponse {
  readonly readiness: {
    readonly deploymentEnvironment: string;
    readonly remoteDeploymentEnabled: boolean;
    readonly requirements: readonly Requirement[];
  };
}

export function InfrastructureReadiness() {
  const { selectedOrganizationId } = useDashboard();
  const [readiness, setReadiness] =
    useState<ReadinessResponse["readiness"] | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState("");

  useEffect(() => {
    let active = true;
    async function load() {
      setLoading(true);
      setError("");
      try {
        const result = await apiRequest<ReadinessResponse>(
          "/infrastructure/readiness",
        );
        if (active) setReadiness(result.readiness);
      } catch (reason) {
        if (active) {
          setError(
            reason instanceof Error
              ? reason.message
              : "Could not load infrastructure readiness.",
          );
        }
      } finally {
        if (active) setLoading(false);
      }
    }
    void load();
    return () => {
      active = false;
    };
  }, [selectedOrganizationId]);

  return (
    <div className="dashboard-page">
      <div className="dashboard-page__heading">
        <p className="eyebrow">INFRASTRUCTURE CONFIGURATION</p>
        <h1>Readiness</h1>
        <p>
          Configuration status only. CONFIGURED and READY never imply that external
          infrastructure has been tested or deployed.
        </p>
      </div>

      {loading && <p role="status">Loading readiness…</p>}
      {error && <p className="form-alert" role="alert">{error}</p>}
      {readiness && (
        <>
          <section className="dashboard-card">
            <p className="eyebrow">DEPLOYMENT MODE</p>
            <h2>{readiness.deploymentEnvironment.replaceAll("_", " ")}</h2>
            <p>
              Remote deployment: {readiness.remoteDeploymentEnabled ? "Enabled" : "Disabled"}
            </p>
          </section>
          <section className="dashboard-card">
            <div className="dashboard-card__heading">
              <div>
                <p className="eyebrow">REQUIREMENTS</p>
                <h2>Infrastructure readiness</h2>
              </div>
            </div>
            <div className="dashboard-table-wrap">
              <table className="dashboard-table">
                <thead>
                  <tr>
                    <th scope="col">Requirement</th>
                    <th scope="col">Status</th>
                    <th scope="col">Evidence</th>
                  </tr>
                </thead>
                <tbody>
                  {readiness.requirements.map((requirement) => (
                    <tr key={requirement.name}>
                      <td><strong>{requirement.name.replaceAll("_", " ")}</strong></td>
                      <td>
                        <span className={`dashboard-badge infrastructure-status infrastructure-status--${requirement.status.toLowerCase()}`}>
                          {requirement.status}
                        </span>
                      </td>
                      <td>{requirement.reason}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </section>
        </>
      )}
    </div>
  );
}
