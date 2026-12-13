"use client";

import { useEffect, useState, type FormEvent } from "react";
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
    loadingProjects,
    refreshOrganizations,
    refreshProjects,
  } = useDashboard();
  const [organizationName, setOrganizationName] = useState("");
  const [organizationSlug, setOrganizationSlug] = useState("");
  const [projectName, setProjectName] = useState("");
  const [projectSlug, setProjectSlug] = useState("");
  const [formError, setFormError] = useState("");
  const [submitting, setSubmitting] = useState(false);
  const [editingOrganization, setEditingOrganization] = useState(false);
  const [organizationDraft, setOrganizationDraft] = useState({ name: "", slug: "" });
  const [organizationError, setOrganizationError] = useState("");
  const [organizationStatus, setOrganizationStatus] = useState("");
  const [savingOrganization, setSavingOrganization] = useState(false);
  const [editingProjectId, setEditingProjectId] = useState("");
  const [projectDraft, setProjectDraft] = useState({
    name: "",
    slug: "",
    description: "",
  });
  const [projectError, setProjectError] = useState("");
  const [projectStatus, setProjectStatus] = useState("");
  const [savingProject, setSavingProject] = useState(false);
  const [projectToArchive, setProjectToArchive] = useState<DashboardProject | null>(null);
  const [archiveError, setArchiveError] = useState("");
  const [archiveStatus, setArchiveStatus] = useState("");
  const [archivingProjectId, setArchivingProjectId] = useState("");

  const selectedOrganization = organizations.find(
    (organization) => organization.id === selectedOrganizationId,
  );
  const selectedProject = projects.find(
    (project) => project.id === selectedProjectId,
  );
  const canCreateProjects = ["owner", "admin", "developer"].includes(
    selectedOrganization?.role ?? "",
  );
  const canManageOrganization = ["owner", "admin"].includes(
    selectedOrganization?.role ?? "",
  );
  const canArchiveProjects = ["owner", "admin"].includes(
    selectedOrganization?.role ?? "",
  );

  useEffect(() => {
    setEditingOrganization(false);
    setOrganizationError("");
    setOrganizationStatus("");
    setEditingProjectId("");
    setProjectError("");
    setProjectStatus("");
    setProjectToArchive(null);
    setArchiveError("");
    setArchiveStatus("");
  }, [selectedOrganizationId]);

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

  async function updateOrganization(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (!selectedOrganizationId) return;
    setOrganizationError("");
    setOrganizationStatus("");
    setSavingOrganization(true);
    try {
      await apiRequest(
        `/organizations/${selectedOrganizationId}`,
        apiJson("PATCH", organizationDraft),
      );
      await refreshOrganizations();
      setEditingOrganization(false);
      setOrganizationStatus("Organization settings saved.");
    } catch (reason) {
      setOrganizationError(
        reason instanceof Error ? reason.message : "Could not update organization settings.",
      );
    } finally {
      setSavingOrganization(false);
    }
  }

  async function updateProject(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (!editingProjectId) return;
    setProjectError("");
    setProjectStatus("");
    setSavingProject(true);
    try {
      await apiRequest(
        `/projects/${editingProjectId}`,
        apiJson("PATCH", {
          ...projectDraft,
          description: projectDraft.description.trim() || null,
        }),
      );
      await refreshProjects();
      setEditingProjectId("");
      setProjectStatus("Project updated.");
    } catch (reason) {
      setProjectError(
        reason instanceof Error ? reason.message : "Could not update the project.",
      );
    } finally {
      setSavingProject(false);
    }
  }

  async function archiveProject() {
    if (!projectToArchive) return;
    setArchiveError("");
    setArchiveStatus("");
    setArchivingProjectId(projectToArchive.id);
    try {
      await apiRequest<void>(
        `/projects/${projectToArchive.id}`,
        apiJson("DELETE"),
      );
      await refreshProjects();
      setArchiveStatus(`Project "${projectToArchive.name}" archived.`);
      setProjectToArchive(null);
    } catch (reason) {
      setArchiveError(
        reason instanceof Error ? reason.message : "Could not archive the project.",
      );
    } finally {
      setArchivingProjectId("");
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
          {selectedOrganization && (
            <section className="dashboard-card" id="organization-settings">
              <div className="dashboard-card__heading">
                <div>
                  <p className="eyebrow">ORGANIZATION</p>
                  <h2>Organization settings</h2>
                </div>
                <span className="dashboard-badge">{selectedOrganization.role}</span>
              </div>
              <p>Update the organization name and URL identifier.</p>
              {editingOrganization ? (
                <form
                  className="dashboard-form"
                  onSubmit={updateOrganization}
                  aria-busy={savingOrganization}
                >
                  <label htmlFor="organization-settings-name">Organization name</label>
                  <input
                    id="organization-settings-name"
                    required
                    minLength={2}
                    maxLength={120}
                    value={organizationDraft.name}
                    onChange={(event) =>
                      setOrganizationDraft({ ...organizationDraft, name: event.target.value })
                    }
                  />
                  <label htmlFor="organization-settings-slug">URL identifier</label>
                  <input
                    id="organization-settings-slug"
                    required
                    minLength={3}
                    maxLength={63}
                    pattern="[a-z0-9]+(-[a-z0-9]+)*"
                    value={organizationDraft.slug}
                    onChange={(event) =>
                      setOrganizationDraft({ ...organizationDraft, slug: event.target.value })
                    }
                  />
                  {organizationError && <p className="form-alert" role="alert">{organizationError}</p>}
                  <div className="dashboard-actions">
                    <button className="button button--primary" disabled={savingOrganization}>
                      {savingOrganization ? "Saving..." : "Save organization settings"}
                    </button>
                    <button
                      className="button button--outline"
                      type="button"
                      disabled={savingOrganization}
                      onClick={() => setEditingOrganization(false)}
                    >
                      Cancel
                    </button>
                  </div>
                </form>
              ) : (
                <>
                  <dl className="dashboard-details">
                    <div><dt>Name</dt><dd>{selectedOrganization.name}</dd></div>
                    <div><dt>URL identifier</dt><dd><code>{selectedOrganization.slug}</code></dd></div>
                  </dl>
                  {canManageOrganization ? (
                    <button
                      className="button button--outline"
                      type="button"
                      onClick={() => {
                        setOrganizationDraft({
                          name: selectedOrganization.name,
                          slug: selectedOrganization.slug,
                        });
                        setOrganizationError("");
                        setOrganizationStatus("");
                        setEditingOrganization(true);
                      }}
                    >
                      Edit organization settings
                    </button>
                  ) : (
                    <p className="dashboard-note">
                      Only organization owners and admins can update these settings.
                    </p>
                  )}
                  {organizationStatus && <p className="form-success" role="status">{organizationStatus}</p>}
                </>
              )}
            </section>
          )}

          <section className="dashboard-card" id="project-management">
            <div className="dashboard-card__heading">
              <div>
                <p className="eyebrow">PROJECT MANAGEMENT</p>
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
            ) : loadingProjects ? (
              <p role="status">Loading projects...</p>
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
                  <tr>
                    <th scope="col">Project</th>
                    <th scope="col">Identifier</th>
                    <th scope="col">Status</th>
                    <th scope="col">Actions</th>
                  </tr>
                </thead>
                <tbody>
                  {projects.map((project) => (
                    <tr key={project.id}>
                      <td>{project.name}</td>
                      <td><code>{project.slug}</code></td>
                      <td><span className="dashboard-badge dashboard-badge--planned">Inventory only</span></td>
                      <td>
                        <div className="dashboard-actions">
                          {canCreateProjects && (
                            <button
                              className="button button--small button--outline"
                              type="button"
                              onClick={() => {
                                setEditingProjectId(project.id);
                                setProjectDraft({
                                  name: project.name,
                                  slug: project.slug,
                                  description: project.description ?? "",
                                });
                                setProjectError("");
                                setProjectStatus("");
                              }}
                            >
                              Edit {project.name}
                            </button>
                          )}
                          {canArchiveProjects && (
                            <button
                              className="button button--small button--outline"
                              type="button"
                              onClick={() => {
                                setProjectToArchive(project);
                                setArchiveError("");
                                setArchiveStatus("");
                              }}
                            >
                              Archive {project.name}
                            </button>
                          )}
                        </div>
                      </td>
                    </tr>
                  ))}
                  {!loadingProjects && projects.length === 0 && (
                    <tr><td colSpan={4}>No project records yet.</td></tr>
                  )}
                </tbody>
              </table>
            </div>
            {projectStatus && <p className="form-success" role="status">{projectStatus}</p>}
            {archiveStatus && <p className="form-success" role="status">{archiveStatus}</p>}
            {projectToArchive && (
              <div
                className="dashboard-confirmation"
                role="group"
                aria-labelledby="archive-project-heading"
                aria-live="polite"
              >
                <h3 id="archive-project-heading">Archive {projectToArchive.name}?</h3>
                <p>
                  This removes the project from active lists. It is archived, not permanently deleted.
                </p>
                {archiveError && <p className="form-alert" role="alert">{archiveError}</p>}
                <div className="dashboard-actions">
                  <button
                    className="button button--primary"
                    type="button"
                    disabled={archivingProjectId === projectToArchive.id}
                    onClick={() => void archiveProject()}
                  >
                    {archivingProjectId === projectToArchive.id ? "Archiving..." : "Confirm archive"}
                  </button>
                  <button
                    className="button button--outline"
                    type="button"
                    disabled={archivingProjectId === projectToArchive.id}
                    onClick={() => setProjectToArchive(null)}
                  >
                    Cancel
                  </button>
                </div>
              </div>
            )}
            {editingProjectId && (
              <form
                className="dashboard-form dashboard-form--inline"
                onSubmit={updateProject}
                aria-busy={savingProject}
              >
                <h3>Edit project</h3>
                <label htmlFor="project-edit-name">Project name</label>
                <input
                  id="project-edit-name"
                  required
                  minLength={2}
                  maxLength={120}
                  value={projectDraft.name}
                  onChange={(event) =>
                    setProjectDraft({ ...projectDraft, name: event.target.value })
                  }
                />
                <label htmlFor="project-edit-slug">URL identifier</label>
                <input
                  id="project-edit-slug"
                  required
                  minLength={2}
                  maxLength={63}
                  pattern="[a-z0-9]+(-[a-z0-9]+)*"
                  value={projectDraft.slug}
                  onChange={(event) =>
                    setProjectDraft({ ...projectDraft, slug: event.target.value })
                  }
                />
                <label htmlFor="project-edit-description">Description</label>
                <textarea
                  id="project-edit-description"
                  maxLength={500}
                  value={projectDraft.description}
                  onChange={(event) =>
                    setProjectDraft({ ...projectDraft, description: event.target.value })
                  }
                />
                {projectError && <p className="form-alert" role="alert">{projectError}</p>}
                <div className="dashboard-actions">
                  <button className="button button--primary" disabled={savingProject}>
                    {savingProject ? "Saving..." : "Save project"}
                  </button>
                  <button
                    className="button button--outline"
                    type="button"
                    disabled={savingProject}
                    onClick={() => setEditingProjectId("")}
                  >
                    Cancel
                  </button>
                </div>
              </form>
            )}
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
