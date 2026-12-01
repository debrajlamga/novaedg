"use client";

import { useState, type FormEvent } from "react";
import {
  useDashboard,
  type DashboardOrganization,
  type DashboardProject,
} from "@/components/dashboard-context";
import { apiJson, apiRequest } from "@/lib/api";

export function DashboardHome() {
  const {
    organizations,
    selectedOrganizationId,
    projects,
    selectedProjectId,
    refreshOrganizations,
    refreshProjects,
  } = useDashboard();
  const [organizationName, setOrganizationName] = useState("");
  const [organizationSlug, setOrganizationSlug] = useState("");
  const [projectName, setProjectName] = useState("");
  const [projectSlug, setProjectSlug] = useState("");
  const [formError, setFormError] = useState("");
  const [submitting, setSubmitting] = useState(false);

  const selectedOrganization = organizations.find(
    (organization) => organization.id === selectedOrganizationId,
  );
  const selectedProject = projects.find(
    (project) => project.id === selectedProjectId,
  );
  const canCreateProjects = ["owner", "admin", "developer"].includes(
    selectedOrganization?.role ?? "",
  );

  async function createOrganization(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    setFormError("");
    setSubmitting(true);
    try {
      await apiRequest<{ organization: DashboardOrganization }>(
        "/organizations",
        apiJson("POST", { name: organizationName, slug: organizationSlug }),
      );
      setOrganizationName("");
      setOrganizationSlug("");
      await refreshOrganizations();
    } catch (reason) {
      setFormError(
        reason instanceof Error ? reason.message : "Could not create organization.",
      );
    } finally {
      setSubmitting(false);
    }
  }

  async function createProject(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    setFormError("");
    setSubmitting(true);
    try {
      await apiRequest<{ project: DashboardProject }>(
        `/organizations/${selectedOrganizationId}/projects`,
        apiJson("POST", { name: projectName, slug: projectSlug }),
      );
      setProjectName("");
      setProjectSlug("");
      await refreshProjects();
    } catch (reason) {
      setFormError(
        reason instanceof Error ? reason.message : "Could not create project.",
      );
    } finally {
      setSubmitting(false);
    }
  }

  return (
    <div className="dashboard-page">
      <div className="dashboard-page__heading">
        <p className="eyebrow">WORKSPACE</p>
        <h1>Overview</h1>
        <p>Manage your NOVAEDGE development workspace and project inventory.</p>
      </div>

      {organizations.length === 0 ? (
        <section className="dashboard-card">
          <p className="eyebrow">GET STARTED</p>
          <h2>Create your first organization</h2>
          <p>Organizations group your projects and their access controls.</p>
          <form className="dashboard-form" onSubmit={createOrganization}>
            <label htmlFor="organization-name">Organization name</label>
            <input
              id="organization-name"
              required
              minLength={2}
              maxLength={120}
              value={organizationName}
              onChange={(event) => setOrganizationName(event.target.value)}
            />
            <label htmlFor="organization-slug">URL identifier</label>
            <input
              id="organization-slug"
              required
              minLength={3}
              maxLength={63}
              pattern="[a-z0-9]+(-[a-z0-9]+)*"
              value={organizationSlug}
              onChange={(event) => setOrganizationSlug(event.target.value)}
              aria-describedby="organization-slug-help"
            />
            <p id="organization-slug-help" className="account-form__hint">
              Lowercase letters, numbers and hyphens.
            </p>
            {formError && <p className="form-alert" role="alert">{formError}</p>}
            <button className="button button--primary" disabled={submitting}>
              {submitting ? "Creating..." : "Create organization"}
            </button>
          </form>
        </section>
      ) : (
        <>
          <section className="dashboard-card">
            <div className="dashboard-card__heading">
              <div>
                <p className="eyebrow">PROJECT INVENTORY</p>
                <h2>{selectedOrganization?.name ?? "Select an organization"}</h2>
              </div>
              {selectedOrganization && (
                <span className="dashboard-badge">{selectedOrganization.role}</span>
              )}
            </div>
            {selectedProject ? (
              <div className="dashboard-project-focus">
                <span className="dashboard-project-focus__mark" aria-hidden="true">
                  {selectedProject.name.slice(0, 1).toUpperCase()}
                </span>
                <div>
                  <h3>{selectedProject.name}</h3>
                  <p>{selectedProject.description || "No project description provided."}</p>
                  <code>{selectedProject.slug}</code>
                </div>
                <span className="dashboard-badge dashboard-badge--planned">
                  Infrastructure not configured
                </span>
              </div>
            ) : (
              <div className="dashboard-empty">
                <h3>No projects in this organization</h3>
                <p>
                  Project records are available. Cloud infrastructure services
                  are not provisioned by this development platform.
                </p>
              </div>
            )}
            <div className="dashboard-table-wrap">
              <table className="dashboard-table">
                <thead>
                  <tr><th scope="col">Project</th><th scope="col">Identifier</th><th scope="col">Status</th></tr>
                </thead>
                <tbody>
                  {projects.map((project) => (
                    <tr key={project.id}>
                      <td>{project.name}</td>
                      <td><code>{project.slug}</code></td>
                      <td><span className="dashboard-badge dashboard-badge--planned">Inventory only</span></td>
                    </tr>
                  ))}
                  {projects.length === 0 && (
                    <tr><td colSpan={3}>No project records yet.</td></tr>
                  )}
                </tbody>
              </table>
            </div>
          </section>

          {canCreateProjects && selectedOrganizationId && (
            <section className="dashboard-card">
              <p className="eyebrow">PROJECTS</p>
              <h2>Create a project</h2>
              <form className="dashboard-form dashboard-form--inline" onSubmit={createProject}>
                <label htmlFor="project-name">Project name</label>
                <input
                  id="project-name"
                  required
                  minLength={2}
                  maxLength={120}
                  value={projectName}
                  onChange={(event) => setProjectName(event.target.value)}
                />
                <label htmlFor="project-slug">Identifier</label>
                <input
                  id="project-slug"
                  required
                  minLength={2}
                  maxLength={63}
                  pattern="[a-z0-9]+(-[a-z0-9]+)*"
                  value={projectSlug}
                  onChange={(event) => setProjectSlug(event.target.value)}
                />
                {formError && <p className="form-alert" role="alert">{formError}</p>}
                <button className="button button--primary" disabled={submitting}>
                  {submitting ? "Creating..." : "Create project"}
                </button>
              </form>
            </section>
          )}
        </>
      )}
    </div>
  );
}
