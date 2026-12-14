import { useEffect, useMemo, useState } from 'react';
import { Check, Copy, Wrench } from 'lucide-react';
import type { AppLanguage, ServerStack } from '../types.ts';

type ConfigPlatform = 'nginx' | 'apache' | 'cloudflare' | 'express' | 'wordpress';

interface Props {
  failedHeaders?: string[];
  detectedStack?: ServerStack;
  vulnTitle?: string;
  vulnRemediation?: string;
  lang?: AppLanguage;
}

function mapStackToTab(stack?: ServerStack): ConfigPlatform {
  if (stack === 'apache') return 'apache';
  if (stack === 'cloudflare') return 'cloudflare';
  if (stack === 'express' || stack === 'nextjs') return 'express';
  if (stack === 'wordpress') return 'wordpress';
  return 'nginx';
}

function normalizeMissingHeaders(failedHeaders?: string[], vulnTitle?: string): Set<string> {
  const set = new Set<string>();
  for (const h of failedHeaders ?? []) {
    const low = h.toLowerCase();
    if (low.includes('strict-transport')) set.add('hsts');
    if (low.includes('content-security-policy')) set.add('csp');
    if (low.includes('x-frame-options') || low.includes('frame-ancestors')) set.add('xfo');
    if (low.includes('x-content-type-options')) set.add('xcto');
    if (low.includes('referrer-policy')) set.add('referrer');
    if (low.includes('permissions-policy')) set.add('permissions');
  }
  const title = (vulnTitle ?? '').toLowerCase();
  if (title.includes('strict-transport') || title.includes('hsts')) set.add('hsts');
  if (title.includes('content-security-policy') || title.includes('csp')) set.add('csp');
  if (title.includes('clickjacking') || title.includes('x-frame-options')) set.add('xfo');
  if (title.includes('x-content-type-options')) set.add('xcto');
  if (title.includes('referrer-policy')) set.add('referrer');
  if (title.includes('permissions-policy')) set.add('permissions');
  if (title.includes('version') || title.includes('x-powered-by')) set.add('server-tokens');
  if (title.includes('cookie')) set.add('cookies');
  if (title.includes('cors')) set.add('cors');
  if (title.includes('.env') || title.includes('.git')) set.add('dotfiles');
  return set;
}

function buildConfigSnippet(platform: ConfigPlatform, missing: Set<string>): string {
  const includeAllHeaders =
    missing.size === 0 ||
    missing.has('hsts') ||
    missing.has('csp') ||
    missing.has('xfo') ||
    missing.has('xcto') ||
    missing.has('referrer') ||
    missing.has('permissions');

  if (platform === 'nginx') {
    const lines: string[] = ['# Add inside your HTTPS server { ... } block in /etc/nginx/sites-available/site.conf'];
    if (includeAllHeaders || missing.has('server-tokens')) {
      lines.push('server_tokens off;');
    }
    if (includeAllHeaders || missing.has('hsts')) {
      lines.push('add_header Strict-Transport-Security "max-age=31536000; includeSubDomains" always;');
    }
    if (includeAllHeaders || missing.has('csp')) {
      lines.push(
        'add_header Content-Security-Policy "default-src \'self\'; script-src \'self\' \'unsafe-inline\'; style-src \'self\' \'unsafe-inline\'; img-src \'self\' data: https:; frame-ancestors \'self\'; upgrade-insecure-requests;" always;',
      );
    }
    if (includeAllHeaders || missing.has('xfo')) {
      lines.push('add_header X-Frame-Options "SAMEORIGIN" always;');
    }
    if (includeAllHeaders || missing.has('xcto')) {
      lines.push('add_header X-Content-Type-Options "nosniff" always;');
    }
    if (includeAllHeaders || missing.has('referrer')) {
      lines.push('add_header Referrer-Policy "strict-origin-when-cross-origin" always;');
    }
    if (includeAllHeaders || missing.has('permissions')) {
      lines.push('add_header Permissions-Policy "camera=(), microphone=(), geolocation=()" always;');
    }
    if (missing.has('dotfiles')) {
      lines.push('', '# Block public access to .env and .git metadata', 'location ~ /\\.(env|git) {', '  deny all;', '  return 404;', '}');
    }
    lines.push('', '# Reload Nginx after testing syntax:', '# sudo nginx -t && sudo systemctl reload nginx');
    return lines.join('\n');
  }

  if (platform === 'apache') {
    const lines: string[] = [
      '# Add to your .htaccess (or VirtualHost) — requires mod_headers enabled:',
      '<IfModule mod_headers.c>',
    ];
    if (includeAllHeaders || missing.has('hsts')) {
      lines.push('  Header always set Strict-Transport-Security "max-age=31536000; includeSubDomains"');
    }
    if (includeAllHeaders || missing.has('csp')) {
      lines.push(
        '  Header always set Content-Security-Policy "default-src \'self\'; script-src \'self\' \'unsafe-inline\'; style-src \'self\' \'unsafe-inline\'; img-src \'self\' data: https:; frame-ancestors \'self\'; upgrade-insecure-requests;"',
      );
    }
    if (includeAllHeaders || missing.has('xfo')) {
      lines.push('  Header always set X-Frame-Options "SAMEORIGIN"');
    }
    if (includeAllHeaders || missing.has('xcto')) {
      lines.push('  Header always set X-Content-Type-Options "nosniff"');
    }
    if (includeAllHeaders || missing.has('referrer')) {
      lines.push('  Header always set Referrer-Policy "strict-origin-when-cross-origin"');
    }
    if (includeAllHeaders || missing.has('permissions')) {
      lines.push('  Header always set Permissions-Policy "camera=(), microphone=(), geolocation=()"');
    }
    if (missing.has('server-tokens')) {
      lines.push('  Header always unset X-Powered-By');
    }
    lines.push('</IfModule>');
    if (missing.has('dotfiles')) {
      lines.push('', '# Block .env and .git exposure', '<FilesMatch "^\\.(env|git)">', '  Require all denied', '</FilesMatch>');
    }
    return lines.join('\n');
  }

  if (platform === 'cloudflare') {
    return [
      '# Cloudflare Dashboard -> Rules -> Transform Rules -> Modify Response Header',
      '# Create rule matching: Hostname equals yourdomain.com (or All incoming requests)',
      '',
      '1. Strict-Transport-Security  =  max-age=31536000; includeSubDomains',
      '2. Content-Security-Policy    =  default-src \'self\'; script-src \'self\' \'unsafe-inline\'; style-src \'self\' \'unsafe-inline\'; img-src \'self\' data: https:; frame-ancestors \'self\'; upgrade-insecure-requests;',
      '3. X-Frame-Options            =  SAMEORIGIN',
      '4. X-Content-Type-Options     =  nosniff',
      '5. Referrer-Policy            =  strict-origin-when-cross-origin',
      '6. Permissions-Policy         =  camera=(), microphone=(), geolocation=()',
      '',
      '# Also in Cloudflare -> SSL/TLS -> Edge Certificates:',
      '# - Enable "Always Use HTTPS"',
      '# - Enable "Automatic HTTPS Rewrites"',
      '# - Minimum TLS Version: TLS 1.2',
    ].join('\n');
  }

  if (platform === 'express') {
    return [
      "// Node.js / Express — install helmet: npm install helmet",
      "import helmet from 'helmet';",
      '',
      "app.disable('x-powered-by');",
      'app.use(',
      '  helmet({',
      '    hsts: { maxAge: 31536000, includeSubDomains: true },',
      "    frameguard: { action: 'sameorigin' },",
      "    referrerPolicy: { policy: 'strict-origin-when-cross-origin' },",
      '    contentSecurityPolicy: {',
      '      directives: {',
      "        defaultSrc: [\"'self'\"],",
      "        scriptSrc: [\"'self'\"],",
      "        styleSrc: [\"'self'\", \"'unsafe-inline'\"],",
      "        imgSrc: [\"'self'\", 'data:', 'https:'],",
      "        frameAncestors: [\"'self'\"],",
      '      },',
      '    },',
      '  }),',
      ');',
      '',
      '// Permissions-Policy header middleware:',
      'app.use((_req, res, next) => {',
      "  res.setHeader('Permissions-Policy', 'camera=(), microphone=(), geolocation=()');",
      '  next();',
      '});',
    ].join('\n');
  }

  return [
    '// WordPress: Option A (Recommended) — add to active theme functions.php or a mu-plugin:',
    "add_action('send_headers', function () {",
    "  header('Strict-Transport-Security: max-age=31536000; includeSubDomains');",
    "  header(\"Content-Security-Policy: default-src 'self' https: data: 'unsafe-inline' 'unsafe-eval'; frame-ancestors 'self'; upgrade-insecure-requests;\");",
    "  header('X-Frame-Options: SAMEORIGIN');",
    "  header('X-Content-Type-Options: nosniff');",
    "  header('Referrer-Policy: strict-origin-when-cross-origin');",
    "  header('Permissions-Policy: camera=(), microphone=(), geolocation=()');",
    '});',
    '',
    '// Option B: If hosted on Apache, paste the Apache (.htaccess) tab above before "# BEGIN WordPress".',
  ].join('\n');
}

export function RemediationConfigPanel({
  failedHeaders,
  detectedStack,
  vulnTitle,
  vulnRemediation,
  lang = 'en',
}: Props) {
  const [tab, setTab] = useState<ConfigPlatform>(() => mapStackToTab(detectedStack));
  const [copied, setCopied] = useState(false);

  useEffect(() => {
    setTab(mapStackToTab(detectedStack));
  }, [detectedStack]);

  const missingSet = useMemo(
    () => normalizeMissingHeaders(failedHeaders, vulnTitle),
    [failedHeaders, vulnTitle],
  );

  const snippet = useMemo(() => buildConfigSnippet(tab, missingSet), [tab, missingSet]);

  const handleCopy = () => {
    navigator.clipboard.writeText(snippet);
    setCopied(true);
    setTimeout(() => setCopied(false), 2000);
  };

  const tabs: Array<{ id: ConfigPlatform; label: string }> = [
    { id: 'nginx', label: 'Nginx' },
    { id: 'apache', label: 'Apache (.htaccess)' },
    { id: 'cloudflare', label: 'Cloudflare' },
    { id: 'express', label: 'Node / Express' },
    { id: 'wordpress', label: 'WordPress' },
  ];

  const isAr = lang === 'ar';

  return (
    <div className="bg-[#111827] border border-slate-800 rounded-lg p-5 space-y-4">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h3 className="font-display text-sm font-semibold text-white flex items-center gap-2">
            <Wrench className="w-4 h-4 text-blue-400" />
            <span>
              {isAr
                ? 'مولد إعدادات الحماية والإصلاح الفوري'
                : 'Ready-to-Deploy Remediation Configuration'}
            </span>
          </h3>
          <p className="text-xs text-slate-400 mt-0.5">
            {isAr
              ? `اختر نوع الخادم أو المنصة لنسخ إعدادات الإصلاح مباشرة${detectedStack && detectedStack !== 'generic' ? ` (تم رصد: ${detectedStack})` : ''}.`
              : `Select your server or edge stack to copy defensive hardening rules${detectedStack && detectedStack !== 'generic' ? ` (detected: ${detectedStack})` : ''}.`}
          </p>
        </div>

        <button
          type="button"
          onClick={handleCopy}
          className="px-3 py-1.5 rounded-md bg-blue-600 hover:bg-blue-500 text-xs font-medium text-white inline-flex items-center gap-1.5 cursor-pointer"
        >
          {copied ? <Check className="w-3.5 h-3.5" /> : <Copy className="w-3.5 h-3.5" />}
          <span>{copied ? (isAr ? 'تم النسخ' : 'Copied') : isAr ? 'نسخ الإعدادات' : 'Copy Config'}</span>
        </button>
      </div>

      <div className="flex flex-wrap gap-2">
        {tabs.map((t) => (
          <button
            key={t.id}
            type="button"
            onClick={() => setTab(t.id)}
            className={`px-3 py-1.5 rounded-md text-xs font-medium border cursor-pointer transition-colors ${
              tab === t.id
                ? 'bg-blue-600/20 border-blue-500 text-blue-300'
                : 'bg-[#0B0F17] border-slate-800 text-slate-400 hover:text-slate-200'
            }`}
          >
            {t.label}
          </button>
        ))}
      </div>

      <pre
        dir="ltr"
        className="p-3.5 rounded-md bg-[#0B0F17] border border-slate-800 font-mono text-[11px] text-emerald-300 overflow-x-auto leading-relaxed"
      >
        {snippet}
      </pre>

      {vulnRemediation && (
        <div className="text-xs text-slate-400 border-t border-slate-800 pt-3">
          <span className="font-semibold text-slate-300">{isAr ? 'ملاحظة تقنية: ' : 'Technical Note: '}</span>
          {vulnRemediation}
        </div>
      )}
    </div>
  );
}
