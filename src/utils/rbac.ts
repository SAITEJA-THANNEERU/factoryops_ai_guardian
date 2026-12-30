/**
 * Centralized role-based access control (RBAC), navigation visibility,
 * and technician work-order transition definitions shared by client and server.
 *
 * Source of truth: authenticated database role (`ragRole`).
 * Do NOT collapse PRODUCTION_PLANNER into manager/supervisor.
 */

export type AppRole =
  | 'SUPER_ADMIN'
  | 'ADMIN'
  | 'MANAGER_SUPERVISOR'
  | 'PRODUCTION_PLANNER'
  | 'TECHNICIAN';

export type GuardianRole = 'manager' | 'planner' | 'technician';

export type NavTabKey =
  | 'overview'
  | 'chat'
  | 'investigations'
  | 'recommendations'
  | 'approvals'
  | 'technician'
  | 'resolutions'
  | 'activity'
  | 'schema';

export type TechTargetWorkflowStatus =
  | 'accepted'
  | 'in_progress'
  | 'on_hold'
  | 'completed_awaiting_verification';

export type WorkOrderLifecycleStatus =
  | 'assigned'
  | 'accepted'
  | 'in_progress'
  | 'on_hold'
  | 'completed_awaiting_verification'
  | 'verified'
  | 'reopened';

export interface RoleCapabilities {
  canViewOverview: boolean;
  canUseChat: boolean;
  canViewInvestigations: boolean;
  canViewRecommendations: boolean;
  canViewApprovals: boolean;
  canApproveDrafts: boolean;
  canEditDrafts: boolean;
  canCreateDrafts: boolean;
  canAssignTechnicians: boolean;
  canViewTechnicianWorkspace: boolean;
  /** True only for TECHNICIAN; ownership is additionally checked per work order. */
  canExecuteWorkOrders: boolean;
  /** True for oversight roles (SUPER_ADMIN, ADMIN, MANAGER_SUPERVISOR) viewing Technician Workspace read-only. */
  isTechnicianOversightReadOnly: boolean;
  canViewResolutions: boolean;
  canVerifyWorkOrders: boolean;
  canReturnForRework: boolean;
  canManageMonitoring: boolean;
  canManageNotifications: boolean;
  canViewActivity: boolean;
  canViewSchemaIntegrations: boolean;
  canProbeRag: boolean;
  canCrossFactoryAccess: boolean;
}

export const ALL_NAV_TABS: readonly NavTabKey[] = [
  'overview',
  'chat',
  'investigations',
  'recommendations',
  'approvals',
  'technician',
  'resolutions',
  'activity',
  'schema',
];

export const ROLE_NAV_TABS: Record<AppRole, readonly NavTabKey[]> = {
  SUPER_ADMIN: [
    'overview',
    'chat',
    'investigations',
    'recommendations',
    'approvals',
    'technician',
    'resolutions',
    'activity',
    'schema',
  ],
  ADMIN: [
    'overview',
    'chat',
    'investigations',
    'recommendations',
    'approvals',
    'technician',
    'resolutions',
    'activity',
    'schema',
  ],
  MANAGER_SUPERVISOR: [
    'overview',
    'chat',
    'investigations',
    'recommendations',
    'approvals',
    'technician',
    'resolutions',
    'activity',
  ],
  PRODUCTION_PLANNER: [
    'overview',
    'chat',
    'investigations',
    'recommendations',
    'resolutions',
    'activity',
  ],
  TECHNICIAN: [
    'overview',
    'chat',
    'technician',
    'investigations',
    'activity',
  ],
};

export function mapAppRoleToGuardianRole(ragRole: AppRole): GuardianRole {
  if (ragRole === 'TECHNICIAN') return 'technician';
  if (ragRole === 'PRODUCTION_PLANNER') return 'planner';
  return 'manager';
}

export function isAppRole(value: string | null | undefined): value is AppRole {
  return (
    value === 'SUPER_ADMIN' ||
    value === 'ADMIN' ||
    value === 'MANAGER_SUPERVISOR' ||
    value === 'PRODUCTION_PLANNER' ||
    value === 'TECHNICIAN'
  );
}

const NONE_CAPABILITIES: RoleCapabilities = {
  canViewOverview: true,
  canUseChat: false,
  canViewInvestigations: true,
  canViewRecommendations: false,
  canViewApprovals: false,
  canApproveDrafts: false,
  canEditDrafts: false,
  canCreateDrafts: false,
  canAssignTechnicians: false,
  canViewTechnicianWorkspace: false,
  canExecuteWorkOrders: false,
  isTechnicianOversightReadOnly: false,
  canViewResolutions: false,
  canVerifyWorkOrders: false,
  canReturnForRework: false,
  canManageMonitoring: false,
  canManageNotifications: false,
  canViewActivity: true,
  canViewSchemaIntegrations: false,
  canProbeRag: false,
  canCrossFactoryAccess: false,
};

export function resolveRoleCapabilities(
  ragRole?: string | null,
  authSource?: 'factoryops_bridge' | 'passcode' | 'claimed_passcode' | null,
  factoryScope?: 'GLOBAL' | 'SINGLE_FACTORY' | null
): RoleCapabilities {
  if (!isAppRole(ragRole)) {
    return { ...NONE_CAPABILITIES };
  }

  switch (ragRole) {
    case 'SUPER_ADMIN':
      return {
        canViewOverview: true,
        canUseChat: true,
        canViewInvestigations: true,
        canViewRecommendations: true,
        canViewApprovals: true,
        canApproveDrafts: true,
        canEditDrafts: true,
        canCreateDrafts: true,
        canAssignTechnicians: true,
        canViewTechnicianWorkspace: true,
        canExecuteWorkOrders: false,
        isTechnicianOversightReadOnly: true,
        canViewResolutions: true,
        canVerifyWorkOrders: true,
        canReturnForRework: true,
        canManageMonitoring: true,
        canManageNotifications: true,
        canViewActivity: true,
        canViewSchemaIntegrations: true,
        canProbeRag: true,
        canCrossFactoryAccess:
          authSource === 'factoryops_bridge' && factoryScope === 'GLOBAL',
      };
    case 'ADMIN':
      return {
        canViewOverview: true,
        canUseChat: true,
        canViewInvestigations: true,
        canViewRecommendations: true,
        canViewApprovals: true,
        canApproveDrafts: true,
        canEditDrafts: true,
        canCreateDrafts: true,
        canAssignTechnicians: true,
        canViewTechnicianWorkspace: true,
        canExecuteWorkOrders: false,
        isTechnicianOversightReadOnly: true,
        canViewResolutions: true,
        canVerifyWorkOrders: true,
        canReturnForRework: true,
        canManageMonitoring: true,
        canManageNotifications: true,
        canViewActivity: true,
        canViewSchemaIntegrations: true,
        canProbeRag: true,
        canCrossFactoryAccess: false,
      };
    case 'MANAGER_SUPERVISOR':
      return {
        canViewOverview: true,
        canUseChat: true,
        canViewInvestigations: true,
        canViewRecommendations: true,
        canViewApprovals: true,
        canApproveDrafts: true,
        canEditDrafts: true,
        canCreateDrafts: true,
        canAssignTechnicians: true,
        canViewTechnicianWorkspace: true,
        canExecuteWorkOrders: false,
        isTechnicianOversightReadOnly: true,
        canViewResolutions: true,
        canVerifyWorkOrders: true,
        canReturnForRework: true,
        canManageMonitoring: true,
        canManageNotifications: true,
        canViewActivity: true,
        canViewSchemaIntegrations: false,
        canProbeRag: false,
        canCrossFactoryAccess: false,
      };
    case 'PRODUCTION_PLANNER':
      return {
        canViewOverview: true,
        canUseChat: true,
        canViewInvestigations: true,
        canViewRecommendations: true,
        canViewApprovals: false,
        canApproveDrafts: false,
        canEditDrafts: false,
        canCreateDrafts: false,
        canAssignTechnicians: false,
        canViewTechnicianWorkspace: false,
        canExecuteWorkOrders: false,
        isTechnicianOversightReadOnly: false,
        canViewResolutions: true,
        canVerifyWorkOrders: false,
        canReturnForRework: false,
        canManageMonitoring: false,
        canManageNotifications: false,
        canViewActivity: true,
        canViewSchemaIntegrations: false,
        canProbeRag: false,
        canCrossFactoryAccess: false,
      };
    case 'TECHNICIAN':
      return {
        canViewOverview: true,
        canUseChat: true,
        canViewInvestigations: true,
        canViewRecommendations: false,
        canViewApprovals: false,
        canApproveDrafts: false,
        canEditDrafts: false,
        canCreateDrafts: false,
        canAssignTechnicians: false,
        canViewTechnicianWorkspace: true,
        canExecuteWorkOrders: true,
        isTechnicianOversightReadOnly: false,
        canViewResolutions: false,
        canVerifyWorkOrders: false,
        canReturnForRework: false,
        canManageMonitoring: false,
        canManageNotifications: false,
        canViewActivity: true,
        canViewSchemaIntegrations: false,
        canProbeRag: false,
        canCrossFactoryAccess: false,
      };
  }
}

export function getAllowedNavTabs(
  ragRole?: string | null,
  fallbackRole?: GuardianRole | null
): readonly NavTabKey[] {
  if (isAppRole(ragRole)) {
    return ROLE_NAV_TABS[ragRole];
  }
  if (fallbackRole === 'technician') {
    return ROLE_NAV_TABS.TECHNICIAN;
  }
  if (fallbackRole === 'planner') {
    return ROLE_NAV_TABS.PRODUCTION_PLANNER;
  }
  if (fallbackRole === 'manager') {
    return ROLE_NAV_TABS.MANAGER_SUPERVISOR;
  }
  // Unauthenticated dev guest preview — mutations remain disabled server-side.
  return ALL_NAV_TABS;
}

export function isNavTabAllowed(
  tab: string,
  ragRole?: string | null,
  fallbackRole?: GuardianRole | null
): boolean {
  const allowed = getAllowedNavTabs(ragRole, fallbackRole);
  return (allowed as readonly string[]).includes(tab);
}

export function getRoleDisplayLabel(
  ragRole?: string | null,
  fallbackRole?: GuardianRole | null
): string {
  switch (ragRole) {
    case 'SUPER_ADMIN':
      return 'Super Admin';
    case 'ADMIN':
      return 'Admin';
    case 'MANAGER_SUPERVISOR':
      return 'Manager/Supervisor';
    case 'PRODUCTION_PLANNER':
      return 'Production Planner';
    case 'TECHNICIAN':
      return 'Technician';
    default:
      if (fallbackRole === 'technician') return 'Technician';
      if (fallbackRole === 'planner') return 'Production Planner';
      if (fallbackRole === 'manager') return 'Manager/Supervisor';
      return 'Guest';
  }
}

export const ALLOWED_TECH_TRANSITIONS: Record<
  WorkOrderLifecycleStatus,
  readonly TechTargetWorkflowStatus[]
> = {
  assigned: ['accepted', 'on_hold'],
  accepted: ['in_progress', 'on_hold', 'completed_awaiting_verification'],
  in_progress: ['on_hold', 'completed_awaiting_verification'],
  on_hold: ['in_progress', 'completed_awaiting_verification'],
  reopened: ['accepted', 'in_progress', 'on_hold', 'completed_awaiting_verification'],
  completed_awaiting_verification: [],
  verified: [],
};

export function isValidTechTransition(
  fromStatus: WorkOrderLifecycleStatus | undefined | null,
  toStatus: TechTargetWorkflowStatus
): boolean {
  const current: WorkOrderLifecycleStatus = fromStatus ?? 'assigned';
  return ALLOWED_TECH_TRANSITIONS[current].includes(toStatus);
}
