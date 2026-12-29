import type { NotificationRecord, PriorityLevel } from '../../src/types/guardian.ts';
import { insertFactoryNotificationSafe } from '../integrations/supabase/factoryDataService.ts';
import {
  appendActivity,
  getNotificationById,
  makeId,
  saveNotification,
} from './guardianStore.ts';

export interface NotificationChannelAdapter {
  channel: 'in_app' | 'email' | 'webhook';
  enabled: boolean;
  note: string;
}

export function getNotificationChannels(): NotificationChannelAdapter[] {
  return [
    {
      channel: 'in_app',
      enabled: true,
      note: 'Active — delivers to Guardian Notification Center and syncs to FactoryOps Supabase notifications table when connected.',
    },
    {
      channel: 'email',
      enabled: false,
      note: 'Configurable future adapter — set SMTP / email provider credentials to enable external email alerts.',
    },
    {
      channel: 'webhook',
      enabled: false,
      note: 'Configurable future adapter — connect Slack/Teams/PagerDuty webhook endpoint to broadcast P1/P2 assignments.',
    },
  ];
}

export async function dispatchNotification(params: {
  recipientUserId?: string | null;
  recipientName: string;
  recipientRole: 'technician' | 'manager';
  factoryId?: string | null;
  title: string;
  message: string;
  priority: PriorityLevel;
  relatedResolutionId?: string | null;
  relatedWorkOrderId?: string | null;
  simulateFailureForTest?: boolean;
}): Promise<NotificationRecord> {
  const now = new Date().toISOString();
  const notifId = makeId('NTF');

  let status: NotificationRecord['status'] = 'delivered';
  let supabaseSynced = false;
  let failureReason: string | null = null;

  if (params.simulateFailureForTest) {
    status = 'failed';
    failureReason = 'Simulated notification delivery error requested during verification.';
  } else {
    try {
      const syncRes = await insertFactoryNotificationSafe({
        id: notifId,
        recipientUserId: params.recipientUserId ?? null,
        recipientRole: params.recipientRole === 'technician' ? 'Technician' : 'Manager',
        factoryId: params.factoryId ?? null,
        title: params.title,
        message: params.message,
        notificationType:
          params.recipientRole === 'technician' ? 'work_order_assigned' : 'guardian_alert',
        priority:
          params.priority === 'P1'
            ? 'Critical'
            : params.priority === 'P2'
              ? 'High'
              : params.priority === 'P3'
                ? 'Medium'
                : 'Low',
        relatedModule: 'guardian',
        relatedRecordId: params.relatedWorkOrderId ?? params.relatedResolutionId ?? null,
        targetPath:
          params.recipientRole === 'technician' ? '/technician' : '/approvals',
      });
      supabaseSynced = syncRes.synced;
      if (!syncRes.synced && syncRes.reason) {
        // Still delivered in-app inside Guardian; track external sync diagnostic honestly
        failureReason = syncRes.reason;
      }
    } catch (err: unknown) {
      status = 'failed';
      failureReason = err instanceof Error ? err.message : 'Notification dispatch failed.';
    }
  }

  const record: NotificationRecord = {
    id: notifId,
    recipientUserId: params.recipientUserId ?? null,
    recipientName: params.recipientName,
    recipientRole: params.recipientRole,
    factoryId: params.factoryId ?? null,
    channel: 'in_app',
    title: params.title,
    message: params.message,
    priority: params.priority,
    relatedResolutionId: params.relatedResolutionId ?? null,
    relatedWorkOrderId: params.relatedWorkOrderId ?? null,
    status,
    supabaseSynced,
    failureReason,
    isRead: false,
    readAt: null,
    createdAt: now,
  };

  saveNotification(record);

  appendActivity({
    category: 'notification',
    actor: 'Notification Service',
    title:
      status === 'delivered'
        ? `Notified ${params.recipientName}: ${params.title}`
        : `Notification failed for ${params.recipientName}: ${params.title}`,
    details: `${params.message}${supabaseSynced ? ' (Synced to Supabase notifications)' : failureReason ? ` (${failureReason})` : ''}`,
    relatedId: params.relatedWorkOrderId ?? params.relatedResolutionId ?? record.id,
    factoryId: params.factoryId ?? null,
    severity: status === 'delivered' ? 'info' : 'warning',
  });

  return record;
}

export async function retryNotification(notificationId: string): Promise<NotificationRecord> {
  const existing = getNotificationById(notificationId);
  if (!existing) {
    throw new Error(`Notification '${notificationId}' not found.`);
  }
  const syncRes = await insertFactoryNotificationSafe({
    id: existing.id,
    recipientUserId: existing.recipientUserId,
    recipientRole: existing.recipientRole === 'technician' ? 'Technician' : 'Manager',
    factoryId: existing.factoryId ?? null,
    title: existing.title,
    message: existing.message,
    notificationType:
      existing.recipientRole === 'technician' ? 'work_order_assigned' : 'guardian_alert',
    priority:
      existing.priority === 'P1'
        ? 'Critical'
        : existing.priority === 'P2'
          ? 'High'
          : existing.priority === 'P3'
            ? 'Medium'
            : 'Low',
    relatedModule: 'guardian',
    relatedRecordId: existing.relatedWorkOrderId ?? existing.relatedResolutionId,
    targetPath: existing.recipientRole === 'technician' ? '/technician' : '/approvals',
  });

  existing.status = syncRes.synced ? 'delivered' : 'failed';
  existing.supabaseSynced = syncRes.synced;
  existing.failureReason = syncRes.synced
    ? null
    : syncRes.reason ?? 'External Supabase notification sync failed.';
  saveNotification(existing);

  appendActivity({
    category: 'notification',
    actor: 'Notification Service',
    title: `Retried notification ${existing.id} (${existing.status})`,
    details: syncRes.synced
      ? 'Successfully synced to FactoryOps Supabase notifications table.'
      : `Retry failed to sync externally (${existing.failureReason}).`,
    relatedId: existing.relatedResolutionId ?? existing.id,
    factoryId: existing.factoryId ?? null,
    severity: syncRes.synced ? 'info' : 'warning',
  });

  return existing;
}
