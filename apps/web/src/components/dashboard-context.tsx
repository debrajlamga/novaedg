"use client";

import {
  createContext,
  useCallback,
  useContext,
  useEffect,
  useMemo,
  useState,
  type ReactNode,
} from "react";
import { useRouter } from "next/navigation";
import { ApiError, apiRequest } from "@/lib/api";

export interface DashboardUser {
  readonly id: string;
  readonly email: string;
  readonly createdAt: string;
}

export interface DashboardOrganization {
  readonly id: string;
  readonly name: string;
  readonly slug: string;
  readonly role: string;
}

export interface DashboardProject {
  readonly id: string;
  readonly organizationId: string;
  readonly name: string;
  readonly slug: string;
  readonly description: string | null;
}

interface DashboardState {
  readonly user: DashboardUser | null;
  readonly organizations: readonly DashboardOrganization[];
  readonly selectedOrganizationId: string;
  readonly projects: readonly DashboardProject[];
  readonly selectedProjectId: string;
  readonly loading: boolean;
  readonly loadingProjects: boolean;
  readonly error: string;
  readonly refreshOrganizations: () => Promise<void>;
  readonly refreshProjects: () => Promise<void>;
  readonly selectOrganization: (id: string) => void;
  readonly selectProject: (id: string) => void;
}

const DashboardContext = createContext<DashboardState | null>(null);

function messageFromError(error: unknown): string {
  return error instanceof Error
    ? error.message
    : "The dashboard request could not be completed.";
}

export function DashboardProvider({ children }: { readonly children: ReactNode }) {
  const router = useRouter();
  const [user, setUser] = useState<DashboardUser | null>(null);
  const [organizations, setOrganizations] = useState<readonly DashboardOrganization[]>([]);
  const [selectedOrganizationId, setSelectedOrganizationId] = useState("");
  const [projects, setProjects] = useState<readonly DashboardProject[]>([]);
  const [selectedProjectId, setSelectedProjectId] = useState("");
  const [loading, setLoading] = useState(true);
  const [loadingProjects, setLoadingProjects] = useState(false);
  const [error, setError] = useState("");

  const refreshOrganizations = useCallback(async () => {
    const result = await apiRequest<{ organizations: DashboardOrganization[] }>(
      "/organizations",
    );
    setOrganizations(result.organizations);
    const selectedExists = result.organizations.some(
      (organization) => organization.id === selectedOrganizationId,
    );
    if (!selectedExists) {
      const preferred = window.localStorage.getItem("novaedge.organization");
      const nextId = result.organizations.some(
        (organization) => organization.id === preferred,
      )
        ? preferred ?? ""
        : result.organizations[0]?.id ?? "";
      setSelectedOrganizationId(nextId);
    }
  }, [selectedOrganizationId]);

  const refreshProjects = useCallback(async () => {
    if (!selectedOrganizationId) {
      setProjects([]);
      setSelectedProjectId("");
      return;
    }
    const result = await apiRequest<{ projects: DashboardProject[] }>(
      `/organizations/${selectedOrganizationId}/projects`,
    );
    setProjects(result.projects);
    const preferred = window.localStorage.getItem(
      `novaedge.project.${selectedOrganizationId}`,
    );
    const nextId = result.projects.some((project) => project.id === preferred)
      ? preferred ?? ""
      : result.projects[0]?.id ?? "";
    setSelectedProjectId(nextId);
  }, [selectedOrganizationId]);

  useEffect(() => {
    let active = true;
    async function loadAccount() {
      setLoading(true);
      setError("");
      try {
        const account = await apiRequest<{ user: DashboardUser }>("/auth/me");
        const result = await apiRequest<{ organizations: DashboardOrganization[] }>(
          "/organizations",
        );
        if (!active) return;
        setUser(account.user);
        setOrganizations(result.organizations);
        const preferred = window.localStorage.getItem("novaedge.organization");
        const nextId = result.organizations.some(
          (organization) => organization.id === preferred,
        )
          ? preferred ?? ""
          : result.organizations[0]?.id ?? "";
        setSelectedOrganizationId(nextId);
      } catch (reason) {
        if (!active) return;
        if (reason instanceof ApiError && reason.status === 401) {
          router.replace("/login");
        } else {
          setError(messageFromError(reason));
        }
      } finally {
        if (active) setLoading(false);
      }
    }
    void loadAccount();
    return () => {
      active = false;
    };
  }, [router]);

  useEffect(() => {
    if (!selectedOrganizationId) {
      setProjects([]);
      setSelectedProjectId("");
      return;
    }
    let active = true;
    setLoadingProjects(true);
    setError("");
    apiRequest<{ projects: DashboardProject[] }>(
      `/organizations/${selectedOrganizationId}/projects`,
    )
      .then((result) => {
        if (!active) return;
        setProjects(result.projects);
        const preferred = window.localStorage.getItem(
          `novaedge.project.${selectedOrganizationId}`,
        );
        const nextId = result.projects.some((project) => project.id === preferred)
          ? preferred ?? ""
          : result.projects[0]?.id ?? "";
        setSelectedProjectId(nextId);
      })
      .catch((reason: unknown) => {
        if (active) setError(messageFromError(reason));
      })
      .finally(() => {
        if (active) setLoadingProjects(false);
      });
    return () => {
      active = false;
    };
  }, [selectedOrganizationId]);

  const selectOrganization = useCallback((id: string) => {
    window.localStorage.setItem("novaedge.organization", id);
    setSelectedOrganizationId(id);
    setSelectedProjectId("");
  }, []);

  const selectProject = useCallback(
    (id: string) => {
      if (selectedOrganizationId) {
        window.localStorage.setItem(
          `novaedge.project.${selectedOrganizationId}`,
          id,
        );
      }
      setSelectedProjectId(id);
    },
    [selectedOrganizationId],
  );

  const value = useMemo<DashboardState>(
    () => ({
      user,
      organizations,
      selectedOrganizationId,
      projects,
      selectedProjectId,
      loading,
      loadingProjects,
      error,
      refreshOrganizations,
      refreshProjects,
      selectOrganization,
      selectProject,
    }),
    [
      user,
      organizations,
      selectedOrganizationId,
      projects,
      selectedProjectId,
      loading,
      loadingProjects,
      error,
      refreshOrganizations,
      refreshProjects,
      selectOrganization,
      selectProject,
    ],
  );

  return (
    <DashboardContext.Provider value={value}>
      {children}
    </DashboardContext.Provider>
  );
}

export function useDashboard(): DashboardState {
  const context = useContext(DashboardContext);
  if (!context) {
    throw new Error("Dashboard components must be rendered inside DashboardProvider");
  }
  return context;
}
