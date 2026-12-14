import { useState } from 'react';
import { Shield, Lock, Globe, Cpu, FileCheck2 } from 'lucide-react';
import { signInWithGoogle } from '../lib/firebase.ts';

export function AuthScreen() {
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState('');

  const handleLogin = async () => {
    setError('');
    setLoading(true);
    try {
      await signInWithGoogle();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Sign-in failed. Please try again.');
    } finally {
      setLoading(false);
    }
  };

  return (
    <div className="min-h-screen bg-[#0B0F17] text-slate-100 flex flex-col justify-center px-6 py-12">
      <div className="max-w-5xl w-full mx-auto grid lg:grid-cols-12 gap-8 items-stretch">
        <div className="lg:col-span-7 flex flex-col justify-between bg-[#111827] border border-slate-800 rounded-xl p-8">
          <div>
            <div className="flex items-center gap-3 mb-8">
              <div className="w-10 h-10 rounded-lg bg-blue-600/15 border border-blue-500/30 flex items-center justify-center">
                <Shield className="w-5 h-5 text-blue-400" />
              </div>
              <span className="font-display text-xl font-bold tracking-tight text-white">
                CyberMind AI
              </span>
            </div>

            <h1 className="font-display text-3xl lg:text-4xl font-bold text-white leading-tight mb-4">
              Unified Cybersecurity Assessment and Vulnerability Management
            </h1>
            <p className="text-slate-400 text-base leading-relaxed mb-8">
              One intelligent control plane for authorized web, API, network, mobile, binary, and cloud security posture assessments—backed by PostgreSQL persistence and Gemini AI analysis.
            </p>
          </div>

          <div className="grid sm:grid-cols-2 gap-4 pt-6 border-t border-slate-800">
            <div className="flex items-start gap-3">
              <Lock className="w-4 h-4 text-blue-400 mt-1 shrink-0" />
              <div>
                <div className="text-sm font-semibold text-slate-200">Mandatory Scope Guard</div>
                <p className="text-xs text-slate-400 mt-0.5">
                  Every scan validates project authorization evidence, scope expiration, and SSRF boundaries.
                </p>
              </div>
            </div>
            <div className="flex items-start gap-3">
              <Globe className="w-4 h-4 text-blue-400 mt-1 shrink-0" />
              <div>
                <div className="text-sm font-semibold text-slate-200">Live Protocol Inspection</div>
                <p className="text-xs text-slate-400 mt-0.5">
                  Real TLS, HTTP header, DNS, CT-log subdomain, TCP service, and OpenAPI schema auditing.
                </p>
              </div>
            </div>
            <div className="flex items-start gap-3">
              <Cpu className="w-4 h-4 text-blue-400 mt-1 shrink-0" />
              <div>
                <div className="text-sm font-semibold text-slate-200">AI Intelligence Engine</div>
                <p className="text-xs text-slate-400 mt-0.5">
                  Evidence-grounded vulnerability correlation, false-positive scoring, and remediation code.
                </p>
              </div>
            </div>
            <div className="flex items-start gap-3">
              <FileCheck2 className="w-4 h-4 text-blue-400 mt-1 shrink-0" />
              <div>
                <div className="text-sm font-semibold text-slate-200">Audit-Ready Reporting</div>
                <p className="text-xs text-slate-400 mt-0.5">
                  Export executive and technical findings in PDF, HTML, JSON, and CSV formats.
                </p>
              </div>
            </div>
          </div>
        </div>

        <div className="lg:col-span-5 bg-[#111827] border border-slate-800 rounded-xl p-8 flex flex-col justify-center">
          <h2 className="font-display text-xl font-semibold text-white mb-2">
            Sign in to Control Plane
          </h2>
          <p className="text-sm text-slate-400 mb-6">
            Authenticate with your authorized Google identity to access projects, vulnerability records, and assessment engines.
          </p>

          {error && (
            <div className="mb-4 p-3 rounded-lg bg-red-950/50 border border-red-800 text-xs text-red-300">
              {error}
            </div>
          )}

          <button
            onClick={handleLogin}
            disabled={loading}
            className="w-full py-3 px-4 rounded-lg bg-blue-600 hover:bg-blue-500 disabled:opacity-60 text-white font-medium text-sm transition-colors cursor-pointer whitespace-nowrap"
          >
            {loading ? 'Authenticating...' : 'Continue with Google'}
          </button>

          <p className="text-xs text-slate-500 mt-6 leading-relaxed">
            First workspace user is provisioned as Administrator. All actions are recorded in the immutable security audit log.
          </p>
        </div>
      </div>
    </div>
  );
}
