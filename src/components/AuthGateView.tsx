import { useState } from 'react';
import { Lock, Shield, ShieldCheck, UserCheck, Wrench } from 'lucide-react';
import type { ManagerAuthStatus } from '../types/guardian';
import { guardianApi } from '../services/guardianApi';

interface AuthGateViewProps {
  authStatus: ManagerAuthStatus;
  onAuthenticated: (token: string, status: ManagerAuthStatus) => void;
}

export function AuthGateView({ authStatus, onAuthenticated }: AuthGateViewProps) {
  const [roleTab, setRoleTab] = useState<'manager' | 'technician'>('manager');
  const [operatorName, setOperatorName] = useState('');
  const [passcode, setPasscode] = useState('');
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const passcodeAllowed = authStatus.passcodeAuthAllowed !== false;
  const activeMode = roleTab === 'manager' ? authStatus.mode : authStatus.technicianMode;
  const isFirstRunSetup = activeMode === 'needs_setup';

  function handleRoleSwitch(nextRole: 'manager' | 'technician') {
    setRoleTab(nextRole);
    setError(null);
  }

  async function handleSubmit(e: React.FormEvent) {
    e.preventDefault();
    setError(null);
    setBusy(true);
    try {
      const cleanName = operatorName.trim();

      const res =
        roleTab === 'manager'
          ? isFirstRunSetup
            ? await guardianApi.claimManagerPasscode(passcode, cleanName || 'Operations Manager')
            : await guardianApi.loginManager(passcode, cleanName || 'Operations Manager')
          : isFirstRunSetup
            ? await guardianApi.claimTechnicianPasscode(passcode, cleanName || 'Maintenance Technician')
            : await guardianApi.loginTechnician(passcode, cleanName || 'Maintenance Technician');

      setPasscode('');
      onAuthenticated(res.token, {
        authenticated: true,
        role: res.role,
        operatorName: res.operatorName,
        userId: res.userId ?? null,
        ragRole: res.ragRole ?? null,
        factoryId: res.factoryId ?? null,
        factoryScope: res.factoryScope ?? null,
        authSource: res.authSource ?? null,
        bridgeConfigured: res.bridgeConfigured ?? authStatus.bridgeConfigured,
        requireAuth: res.requireAuth ?? authStatus.requireAuth,
        isProduction: res.isProduction ?? authStatus.isProduction,
        passcodeAuthAllowed: res.passcodeAuthAllowed ?? authStatus.passcodeAuthAllowed,
        mode: res.mode,
        technicianMode: res.technicianMode,
      });
    } catch (err: unknown) {
      setError(err instanceof Error ? err.message : 'Sign-in failed. Please verify your credentials.');
    } finally {
      setBusy(false);
    }
  }

  if (!passcodeAllowed) {
    return (
      <div className="mx-auto flex w-full max-w-md flex-col justify-center py-10 sm:py-16">
        <div className="rounded-xl border border-[#E5EAE8] bg-white p-6 sm:p-8 shadow-sm space-y-5">
          <div className="flex items-start gap-3">
            <span className="inline-flex h-10 w-10 shrink-0 items-center justify-center rounded-lg bg-[#EAF5FA] text-[#087EAF] border border-[#BAE6FD]">
              <ShieldCheck className="h-5 w-5" />
            </span>
            <div>
              <h1 className="text-[18px] font-bold tracking-tight text-[#17212B]">
                FactoryOps Sign-In Required
              </h1>
              <p className="mt-1 text-[13px] text-[#64748B] leading-relaxed">
                Guardian requires an authenticated FactoryOps SSO session in production. Open
                FactoryOps Guardian from inside the main FactoryOps application to sign in with
                your verified account.
              </p>
            </div>
          </div>

          <div className="rounded-lg border border-[#E5EAE8] bg-[#FAFCF9] px-4 py-3 text-[12px] text-[#475569] leading-relaxed space-y-1.5">
            <p className="font-semibold text-[#17212B]">Standalone passcode login is disabled</p>
            <p>
              Shared passcodes cannot establish an individual user identity or factory scope in
              production. Sessions are passed securely from FactoryOps via the verified SSO bridge
              and kept in memory only.
            </p>
            {!authStatus.bridgeConfigured && (
              <p className="pt-1 font-medium text-[#B45309]">
                Note: The server SSO bridge secret is not configured yet. Contact your FactoryOps
                administrator.
              </p>
            )}
          </div>
        </div>
      </div>
    );
  }

  return (
    <div className="mx-auto flex w-full max-w-md flex-col justify-center py-10 sm:py-16">
      <div className="rounded-xl border border-[#E5EAE8] bg-white p-6 sm:p-8 shadow-sm">
        <div className="mb-6 flex items-start gap-3">
          <span className="inline-flex h-10 w-10 shrink-0 items-center justify-center rounded-lg bg-[#EAF5FA] text-[#087EAF] border border-[#BAE6FD]">
            <Shield className="h-5 w-5" />
          </span>
          <div>
            <h1 className="text-[18px] font-bold tracking-tight text-[#17212B]">
              Sign in to FactoryOps Guardian
            </h1>
            <p className="mt-1 text-[13px] text-[#64748B] leading-relaxed">
              Development mode passcode sign-in is active. Individual user identity and factory
              access require the FactoryOps SSO bridge.
            </p>
          </div>
        </div>

        <div
          role="tablist"
          aria-label="Select sign-in role"
          className="mb-5 grid grid-cols-2 gap-1 rounded-lg bg-[#F4F7F6] p-1 border border-[#E5EAE8]"
        >
          <button
            type="button"
            role="tab"
            aria-selected={roleTab === 'manager'}
            onClick={() => handleRoleSwitch('manager')}
            className={`inline-flex items-center justify-center gap-1.5 rounded-md px-3 py-2 text-[13px] font-medium transition-colors ${
              roleTab === 'manager'
                ? 'bg-white text-[#087EAF] shadow-xs'
                : 'text-[#64748B] hover:text-[#17212B]'
            }`}
          >
            <UserCheck className="h-4 w-4" />
            Manager
          </button>
          <button
            type="button"
            role="tab"
            aria-selected={roleTab === 'technician'}
            onClick={() => handleRoleSwitch('technician')}
            className={`inline-flex items-center justify-center gap-1.5 rounded-md px-3 py-2 text-[13px] font-medium transition-colors ${
              roleTab === 'technician'
                ? 'bg-white text-[#087EAF] shadow-xs'
                : 'text-[#64748B] hover:text-[#17212B]'
            }`}
          >
            <Wrench className="h-4 w-4" />
            Technician
          </button>
        </div>

        <form onSubmit={handleSubmit} className="space-y-4">
          <div>
            <label
              htmlFor="auth-gate-name"
              className="mb-1.5 block text-[12px] font-semibold text-[#17212B]"
            >
              Operator label
            </label>
            <input
              id="auth-gate-name"
              type="text"
              value={operatorName}
              onChange={(e) => setOperatorName(e.target.value)}
              placeholder={roleTab === 'manager' ? 'Operations Manager' : 'Maintenance Technician'}
              autoComplete="name"
              className="w-full rounded-lg border border-[#E5EAE8] bg-[#FAFCF9] px-3 py-2 text-[13px] text-[#17212B] placeholder:text-[#94A3B8] focus:border-[#087EAF] focus:bg-white focus:outline-none focus:ring-2 focus:ring-[#087EAF]/15"
            />
          </div>

          <div>
            <label
              htmlFor="auth-gate-passcode"
              className="mb-1.5 block text-[12px] font-semibold text-[#17212B]"
            >
              {isFirstRunSetup ? `Set ${roleTab} passcode` : `${roleTab === 'manager' ? 'Manager' : 'Technician'} passcode`}
            </label>
            <div className="relative">
              <Lock className="pointer-events-none absolute left-3 top-1/2 h-4 w-4 -translate-y-1/2 text-[#94A3B8]" />
              <input
                id="auth-gate-passcode"
                type="password"
                required
                minLength={6}
                value={passcode}
                onChange={(e) => setPasscode(e.target.value)}
                placeholder="Enter passcode"
                autoComplete={isFirstRunSetup ? 'new-password' : 'current-password'}
                className="w-full rounded-lg border border-[#E5EAE8] bg-[#FAFCF9] pl-9 pr-3 py-2 text-[13px] text-[#17212B] placeholder:text-[#94A3B8] focus:border-[#087EAF] focus:bg-white focus:outline-none focus:ring-2 focus:ring-[#087EAF]/15"
              />
            </div>
          </div>

          {error && (
            <div
              role="alert"
              className="rounded-lg border border-[#FECDD3] bg-[#FFF1F2] px-3 py-2 text-[12px] font-medium text-[#E11D48]"
            >
              {error}
            </div>
          )}

          <button
            type="submit"
            disabled={busy || !passcode}
            className="w-full rounded-lg bg-[#087EAF] px-4 py-2.5 text-[13px] font-semibold text-white shadow-xs transition-colors hover:bg-[#086B96] disabled:opacity-50"
          >
            {busy
              ? 'Verifying...'
              : isFirstRunSetup
                ? `Claim & sign in as ${roleTab}`
                : `Sign in as ${roleTab}`}
          </button>
        </form>

        <div className="mt-5 rounded-lg border border-[#E5EAE8] bg-[#FAFCF9] px-3.5 py-2.5 text-[12px] text-[#64748B] leading-relaxed">
          {authStatus.bridgeConfigured ? (
            <span>
              FactoryOps SSO bridge is active. Opening Guardian from the main FactoryOps app
              authenticates your verified profile automatically.
            </span>
          ) : (
            <span>
              Development passcode sessions stay in memory only and have no access to factory-scoped
              operational records.
            </span>
          )}
        </div>
      </div>
    </div>
  );
}
