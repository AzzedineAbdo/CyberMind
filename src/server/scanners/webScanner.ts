import tls from 'node:tls';
import { validateAuthorizedTarget, type ProjectScope } from '../scopeGuard.ts';

export interface NormalizedFinding {
  title: string;
  severity: 'Critical' | 'High' | 'Medium' | 'Low' | 'Informational';
  cvssScore: string;
  cveId: string;
  cweId: string;
  owaspCategory: string;
  affectedAsset: string;
  module: string;
  sourceTool: string;
  description: string;
  technicalDetails: string;
  evidence: string;
  reproductionSteps: string;
  remediation: string;
  references: string[];
}

export interface WebScanResult {
  target: string;
  finalUrl: string;
  statusCode: number;
  responseTimeMs: number;
  headers: Record<string, string>;
  technologies: string[];
  tlsInfo: {
    enabled: boolean;
    protocol?: string;
    cipher?: string;
    authorized?: boolean;
    authorizationError?: string;
    subjectCN?: string;
    issuer?: string;
    validFrom?: string;
    validTo?: string;
    daysRemaining?: number;
    sanCount?: number;
  };
  discoveredPaths: Array<{ path: string; status: number; contentType: string }>;
  headerChecks: Array<{ header: string; present: boolean; value: string; status: 'Pass' | 'Warn' | 'Fail' }>;
  detectedServerStack: 'nginx' | 'apache' | 'cloudflare' | 'express' | 'nextjs' | 'wordpress' | 'generic';
  findings: NormalizedFinding[];
  rawOutput: string;
}

async function inspectTls(hostname: string, port: number): Promise<WebScanResult['tlsInfo']> {
  return new Promise((resolve) => {
    const socket = tls.connect(
      {
        host: hostname,
        port,
        servername: hostname,
        rejectUnauthorized: false,
        timeout: 6000,
      },
      () => {
        try {
          const cert = socket.getPeerCertificate(false);
          const protocol = socket.getProtocol() ?? undefined;
          const cipherInfo = socket.getCipher();
          const authorized = socket.authorized;
          const authorizationError = socket.authorizationError
            ? String(socket.authorizationError)
            : undefined;

          let daysRemaining: number | undefined;
          if (cert && cert.valid_to) {
            const expiry = new Date(cert.valid_to).getTime();
            daysRemaining = Math.floor((expiry - Date.now()) / (1000 * 60 * 60 * 24));
          }

          const sanRaw = cert?.subjectaltname ?? '';
          const sanCount = sanRaw ? sanRaw.split(',').length : 0;

          const toStr = (v: string | string[] | undefined) =>
            Array.isArray(v) ? v[0] : v;

          socket.end();
          resolve({
            enabled: true,
            protocol,
            cipher: cipherInfo?.name,
            authorized,
            authorizationError,
            subjectCN: toStr(cert?.subject?.CN),
            issuer: toStr(cert?.issuer?.O) || toStr(cert?.issuer?.CN),
            validFrom: cert?.valid_from,
            validTo: cert?.valid_to,
            daysRemaining,
            sanCount,
          });
        } catch {
          socket.destroy();
          resolve({ enabled: true });
        }
      },
    );

    socket.on('error', (err) => {
      resolve({
        enabled: false,
        authorizationError: err.message,
      });
    });

    socket.on('timeout', () => {
      socket.destroy();
      resolve({ enabled: false, authorizationError: 'TLS handshake timed out' });
    });
  });
}

function detectTechnologies(headers: Record<string, string>, html: string): string[] {
  const techs = new Set<string>();
  const server = headers['server'];
  const poweredBy = headers['x-powered-by'];
  if (server) techs.add(`Server: ${server}`);
  if (poweredBy) techs.add(`Runtime: ${poweredBy}`);
  if (headers['cf-ray']) techs.add('Cloudflare CDN/WAF');
  if (headers['x-amz-cf-id'] || headers['x-amz-request-id']) techs.add('AWS CloudFront / S3');
  if (headers['x-vercel-id']) techs.add('Vercel Edge');
  if (headers['x-nextjs-cache']) techs.add('Next.js');
  if (html.includes('__NEXT_DATA__')) techs.add('Next.js');
  if (html.includes('wp-content/') || html.includes('wp-includes/')) techs.add('WordPress');
  if (html.includes('ng-version=')) techs.add('Angular');
  if (html.includes('data-reactroot') || html.includes('__REACT_DEVTOOLS_GLOBAL_HOOK__')) techs.add('React');
  return Array.from(techs);
}

export async function runWebSecurityAssessment(
  project: ProjectScope,
  rawTarget: string,
  options: { checkPassivePaths?: boolean; checkTls?: boolean; checkHttpRedirect?: boolean } = {},
): Promise<WebScanResult> {
  const validated = await validateAuthorizedTarget(project, rawTarget, 'Web Assessment');
  const findings: NormalizedFinding[] = [];
  const start = Date.now();

  let currentUrl = validated.normalizedUrl;
  let finalResponse: Response | null = null;
  let redirects = 0;

  while (redirects <= 3) {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), 10000);
    try {
      const resp = await fetch(currentUrl, {
        method: 'GET',
        redirect: 'manual',
        signal: controller.signal,
        headers: {
          'User-Agent': 'CyberMind-AI-Security-Assessment/1.0',
          Accept: 'text/html,application/xhtml+xml,application/json;q=0.9,*/*;q=0.8',
        },
      });

      if (resp.status >= 300 && resp.status < 400) {
        const location = resp.headers.get('location');
        if (location && redirects < 3) {
          const nextUrl = new URL(location, currentUrl).toString();
          await validateAuthorizedTarget(project, nextUrl, 'Web Assessment');
          currentUrl = nextUrl;
          redirects += 1;
          continue;
        }
      }

      finalResponse = resp;
      break;
    } finally {
      clearTimeout(timer);
    }
  }

  if (!finalResponse) {
    throw new Error('Failed to receive HTTP response from target.');
  }

  const responseTimeMs = Date.now() - start;
  const headers: Record<string, string> = {};
  finalResponse.headers.forEach((value, key) => {
    headers[key.toLowerCase()] = value;
  });

  const bodyText = (await finalResponse.text()).slice(0, 120000);
  const technologies = detectTechnologies(headers, bodyText);
  const finalParsed = new URL(currentUrl);

  let tlsInfo: WebScanResult['tlsInfo'] = { enabled: false };
  if (finalParsed.protocol === 'https:' && options.checkTls !== false) {
    tlsInfo = await inspectTls(
      finalParsed.hostname,
      finalParsed.port ? Number(finalParsed.port) : 443,
    );
  }

  if (finalParsed.protocol === 'http:') {
    findings.push({
      title: 'Unencrypted HTTP Transport Used Without HTTPS',
      severity: 'High',
      cvssScore: '7.4',
      cveId: '',
      cweId: 'CWE-319',
      owaspCategory: 'A02:2021 - Cryptographic Failures',
      affectedAsset: currentUrl,
      module: 'Web Security',
      sourceTool: 'CyberMind Web Inspector',
      description: 'The target responded over plaintext HTTP without enforcing an HTTPS redirect.',
      technicalDetails: `GET ${currentUrl} returned HTTP ${finalResponse.status} directly over cleartext transport.`,
      evidence: `Final URL: ${currentUrl}\nHTTP Status: ${finalResponse.status}`,
      reproductionSteps: `1. Request ${currentUrl} over HTTP.\n2. Observe HTTP ${finalResponse.status} response without 301/308 redirect to HTTPS.`,
      remediation: 'Configure TLS 1.2/1.3 and enforce permanent HTTPS redirects (301/308) across all endpoints.',
      references: ['https://owasp.org/Top10/A02_2021-Cryptographic_Failures/'],
    });
  } else if (options.checkHttpRedirect !== false) {
    try {
      const httpCheckUrl = `http://${finalParsed.hostname}/`;
      const ctrl = new AbortController();
      const t = setTimeout(() => ctrl.abort(), 5000);
      try {
        const httpResp = await fetch(httpCheckUrl, { redirect: 'manual', signal: ctrl.signal });
        const loc = httpResp.headers.get('location') ?? '';
        if (httpResp.status < 300 || !loc.toLowerCase().startsWith('https://')) {
          findings.push({
            title: 'Cleartext HTTP Port Accepts Connections Without Redirecting to HTTPS',
            severity: 'Medium',
            cvssScore: '5.3',
            cveId: '',
            cweId: 'CWE-319',
            owaspCategory: 'A02:2021 - Cryptographic Failures',
            affectedAsset: httpCheckUrl,
            module: 'Web Security',
            sourceTool: 'CyberMind Web Inspector',
            description: 'HTTP requests on port 80 did not redirect clients to HTTPS.',
            technicalDetails: `GET ${httpCheckUrl} returned status ${httpResp.status} (Location: ${loc || 'none'}).`,
            evidence: `HTTP ${httpResp.status} | Location: ${loc || 'None'}`,
            reproductionSteps: `1. Send GET request to ${httpCheckUrl}.\n2. Verify Location header points to https://.`,
            remediation: 'Redirect all port 80 HTTP traffic to HTTPS with a 301 status and enable HSTS.',
            references: ['https://cheatsheetseries.owasp.org/cheatsheets/Transport_Layer_Security_Cheat_Sheet.html'],
          });
        }
      } finally {
        clearTimeout(t);
      }
    } catch {
      // Port 80 closed/filtered is good
    }
  }

  // TLS Assessments
  if (tlsInfo.enabled) {
    if (tlsInfo.authorized === false) {
      findings.push({
        title: 'TLS Certificate Validation Failure',
        severity: 'High',
        cvssScore: '7.5',
        cveId: '',
        cweId: 'CWE-295',
        owaspCategory: 'A02:2021 - Cryptographic Failures',
        affectedAsset: finalParsed.hostname,
        module: 'Web Security',
        sourceTool: 'CyberMind TLS Auditor',
        description: 'The TLS certificate chain could not be verified against trusted root authorities.',
        technicalDetails: `TLS authorization error: ${tlsInfo.authorizationError ?? 'Unknown certificate error'}.`,
        evidence: `Subject: ${tlsInfo.subjectCN ?? 'N/A'}\nIssuer: ${tlsInfo.issuer ?? 'N/A'}\nError: ${tlsInfo.authorizationError ?? 'Untrusted'}`,
        reproductionSteps: `1. Connect via TLS to ${finalParsed.hostname}:${validated.port}.\n2. Inspect certificate chain validation status.`,
        remediation: 'Install a valid certificate signed by a trusted CA with complete intermediate chain certificates.',
        references: ['https://cwe.mitre.org/data/definitions/295.html'],
      });
    }
    if (tlsInfo.daysRemaining !== undefined && tlsInfo.daysRemaining < 15) {
      findings.push({
        title:
          tlsInfo.daysRemaining <= 0
            ? 'Expired TLS Certificate'
            : 'TLS Certificate Expiring Within 15 Days',
        severity: tlsInfo.daysRemaining <= 0 ? 'High' : 'Medium',
        cvssScore: tlsInfo.daysRemaining <= 0 ? '7.4' : '4.8',
        cveId: '',
        cweId: 'CWE-298',
        owaspCategory: 'A02:2021 - Cryptographic Failures',
        affectedAsset: finalParsed.hostname,
        module: 'Web Security',
        sourceTool: 'CyberMind TLS Auditor',
        description: `The server TLS certificate has ${tlsInfo.daysRemaining} days remaining before expiration.`,
        technicalDetails: `Valid To: ${tlsInfo.validTo} | Days Remaining: ${tlsInfo.daysRemaining}`,
        evidence: `Subject: ${tlsInfo.subjectCN}\nValid To: ${tlsInfo.validTo}`,
        reproductionSteps: `1. Inspect X.509 certificate validity dates on ${finalParsed.hostname}.`,
        remediation: 'Renew and automate TLS certificate rotation (e.g., ACME / managed certificates).',
        references: ['https://cwe.mitre.org/data/definitions/298.html'],
      });
    }
    if (tlsInfo.protocol && (tlsInfo.protocol === 'TLSv1' || tlsInfo.protocol === 'TLSv1.1')) {
      findings.push({
        title: `Deprecated TLS Protocol Negotiated (${tlsInfo.protocol})`,
        severity: 'High',
        cvssScore: '7.4',
        cveId: '',
        cweId: 'CWE-326',
        owaspCategory: 'A02:2021 - Cryptographic Failures',
        affectedAsset: finalParsed.hostname,
        module: 'Web Security',
        sourceTool: 'CyberMind TLS Auditor',
        description: `The server negotiated deprecated protocol ${tlsInfo.protocol}.`,
        technicalDetails: `Negotiated protocol: ${tlsInfo.protocol} | Cipher: ${tlsInfo.cipher ?? 'unknown'}`,
        evidence: `Protocol: ${tlsInfo.protocol}\nCipher: ${tlsInfo.cipher ?? 'unknown'}`,
        reproductionSteps: `1. Perform TLS handshake with ${finalParsed.hostname}.\n2. Observe negotiated TLS version.`,
        remediation: 'Disable TLS 1.0 and TLS 1.1; enforce TLS 1.2 and TLS 1.3 with AEAD cipher suites.',
        references: ['https://datatracker.ietf.org/doc/html/rfc8996'],
      });
    }
  }

  // Security Header Assessment
  const headerChecks: WebScanResult['headerChecks'] = [];
  const evalHeader = (
    header: string,
    present: boolean,
    value: string,
    severity: 'Medium' | 'Low',
    cweId: string,
    title: string,
    remediation: string,
  ) => {
    headerChecks.push({ header, present, value: value || 'Missing', status: present ? 'Pass' : 'Fail' });
    if (!present) {
      findings.push({
        title,
        severity,
        cvssScore: severity === 'Medium' ? '5.3' : '3.1',
        cveId: '',
        cweId,
        owaspCategory: 'A05:2021 - Security Misconfiguration',
        affectedAsset: currentUrl,
        module: 'Web Security',
        sourceTool: 'CyberMind Header Analyzer',
        description: `The HTTP response from ${currentUrl} is missing the ${header} security header.`,
        technicalDetails: `Response status ${finalResponse!.status} omitted "${header}".`,
        evidence: `Observed Headers:\n${Object.entries(headers)
          .slice(0, 15)
          .map(([k, v]) => `${k}: ${v}`)
          .join('\n')}`,
        reproductionSteps: `1. Send GET ${currentUrl}\n2. Inspect response headers for "${header}".`,
        remediation,
        references: ['https://owasp.org/www-project-secure-headers/'],
      });
    }
  };

  if (finalParsed.protocol === 'https:') {
    evalHeader(
      'strict-transport-security',
      Boolean(headers['strict-transport-security']),
      headers['strict-transport-security'] ?? '',
      'Medium',
      'CWE-523',
      'Missing HTTP Strict-Transport-Security (HSTS) Header',
      'Add "Strict-Transport-Security: max-age=31536000; includeSubDomains" to all HTTPS responses.',
    );
  }

  evalHeader(
    'content-security-policy',
    Boolean(headers['content-security-policy']),
    headers['content-security-policy'] ?? '',
    'Medium',
    'CWE-693',
    'Missing Content-Security-Policy (CSP) Header',
    'Define a restrictive Content-Security-Policy limiting script, style, object, and frame-ancestors sources.',
  );

  const hasFrameProtection =
    Boolean(headers['x-frame-options']) ||
    (headers['content-security-policy'] ?? '').toLowerCase().includes('frame-ancestors');
  headerChecks.push({
    header: 'x-frame-options / frame-ancestors',
    present: hasFrameProtection,
    value: headers['x-frame-options'] || ((headers['content-security-policy'] ?? '').includes('frame-ancestors') ? 'CSP frame-ancestors' : 'Missing'),
    status: hasFrameProtection ? 'Pass' : 'Fail',
  });
  if (!hasFrameProtection) {
    findings.push({
      title: 'Missing Clickjacking Protection (X-Frame-Options / CSP frame-ancestors)',
      severity: 'Medium',
      cvssScore: '4.3',
      cveId: '',
      cweId: 'CWE-1021',
      owaspCategory: 'A05:2021 - Security Misconfiguration',
      affectedAsset: currentUrl,
      module: 'Web Security',
      sourceTool: 'CyberMind Header Analyzer',
      description: 'The application does not prevent embedding inside third-party frames.',
      technicalDetails: 'Neither X-Frame-Options nor CSP frame-ancestors directive was present.',
      evidence: `x-frame-options: ${headers['x-frame-options'] ?? 'missing'}`,
      reproductionSteps: `1. Request ${currentUrl}\n2. Check X-Frame-Options and CSP frame-ancestors.`,
      remediation: "Set Content-Security-Policy: frame-ancestors 'none' (or 'self') and X-Frame-Options: DENY.",
      references: ['https://owasp.org/www-community/attacks/Clickjacking'],
    });
  }

  evalHeader(
    'x-content-type-options',
    headers['x-content-type-options']?.toLowerCase() === 'nosniff',
    headers['x-content-type-options'] ?? '',
    'Low',
    'CWE-16',
    'Missing X-Content-Type-Options: nosniff Header',
    'Send "X-Content-Type-Options: nosniff" on all responses to prevent MIME-type sniffing.',
  );

  evalHeader(
    'referrer-policy',
    Boolean(headers['referrer-policy']),
    headers['referrer-policy'] ?? '',
    'Low',
    'CWE-200',
    'Missing Referrer-Policy Header',
    'Configure "Referrer-Policy: strict-origin-when-cross-origin" or "no-referrer".',
  );

  evalHeader(
    'permissions-policy',
    Boolean(headers['permissions-policy']),
    headers['permissions-policy'] ?? '',
    'Low',
    'CWE-16',
    'Missing Permissions-Policy Header',
    'Configure "Permissions-Policy: camera=(), microphone=(), geolocation=()" to restrict browser feature access.',
  );

  // Mixed content detection on HTTPS pages
  if (finalParsed.protocol === 'https:' && /<(?:script|iframe|link|img)[^>]+(?:src|href)=["']http:\/\/[^"']+["']/i.test(bodyText)) {
    findings.push({
      title: 'Mixed Content Referenced Over Cleartext HTTP Inside HTTPS Page',
      severity: 'Medium',
      cvssScore: '5.3',
      cveId: '',
      cweId: 'CWE-319',
      owaspCategory: 'A02:2021 - Cryptographic Failures',
      affectedAsset: currentUrl,
      module: 'Web Security',
      sourceTool: 'CyberMind HTML Inspector',
      description: 'The HTTPS response HTML references sub-resources using insecure http:// URLs.',
      technicalDetails: 'Detected <script>, <iframe>, <link>, or <img> tag loading over http://.',
      evidence: (bodyText.match(/<(?:script|iframe|link|img)[^>]+(?:src|href)=["']http:\/\/[^"']+["']/i)?.[0] ?? '').slice(0, 200),
      reproductionSteps: `1. Inspect HTML source of ${currentUrl} for http:// asset URLs.`,
      remediation: 'Update all embedded asset URLs to https:// and enforce CSP upgrade-insecure-requests.',
      references: ['https://developer.mozilla.org/en-US/docs/Web/Security/Mixed_content'],
    });
  }

  // Server Version / Stack Disclosure
  if (headers['x-powered-by'] || (headers['server'] && /\d+\.\d+/.test(headers['server']))) {
    findings.push({
      title: 'Technology & Version Information Disclosure in HTTP Headers',
      severity: 'Low',
      cvssScore: '3.1',
      cveId: '',
      cweId: 'CWE-200',
      owaspCategory: 'A05:2021 - Security Misconfiguration',
      affectedAsset: currentUrl,
      module: 'Web Security',
      sourceTool: 'CyberMind Header Analyzer',
      description: 'HTTP response headers reveal server software or framework version details.',
      technicalDetails: `Server: ${headers['server'] ?? 'N/A'} | X-Powered-By: ${headers['x-powered-by'] ?? 'N/A'}`,
      evidence: `server: ${headers['server'] ?? 'none'}\nx-powered-by: ${headers['x-powered-by'] ?? 'none'}`,
      reproductionSteps: `1. Issue GET ${currentUrl}\n2. Inspect Server and X-Powered-By response headers.`,
      remediation: 'Suppress X-Powered-By and strip detailed software version tokens from Server headers.',
      references: ['https://cwe.mitre.org/data/definitions/200.html'],
    });
  }

  // CORS Wildcard + Credentials Check
  const acao = headers['access-control-allow-origin'];
  const acac = headers['access-control-allow-credentials'];
  if (acao === '*' && acac?.toLowerCase() === 'true') {
    findings.push({
      title: 'Permissive Cross-Origin Resource Sharing (CORS) Policy',
      severity: 'High',
      cvssScore: '7.5',
      cveId: '',
      cweId: 'CWE-942',
      owaspCategory: 'A01:2021 - Broken Access Control',
      affectedAsset: currentUrl,
      module: 'Web Security',
      sourceTool: 'CyberMind Header Analyzer',
      description: 'Access-Control-Allow-Origin: * combined with Access-Control-Allow-Credentials: true.',
      technicalDetails: `acao=${acao}, acac=${acac}`,
      evidence: `Access-Control-Allow-Origin: ${acao}\nAccess-Control-Allow-Credentials: ${acac}`,
      reproductionSteps: `1. Inspect CORS response headers on ${currentUrl}.`,
      remediation: 'Restrict Access-Control-Allow-Origin to an explicit allowlist of trusted origins.',
      references: ['https://portswigger.net/web-security/cors'],
    });
  }

  // Cookie Security Flags
  const getSetCookie = (finalResponse.headers as unknown as { getSetCookie?: () => string[] }).getSetCookie;
  const setCookies = typeof getSetCookie === 'function' ? getSetCookie.call(finalResponse.headers) : [];
  for (const cookieStr of setCookies) {
    const lower = cookieStr.toLowerCase();
    const cookieName = cookieStr.split('=')[0]?.trim() || 'cookie';
    const missingFlags: string[] = [];
    if (!lower.includes('httponly')) missingFlags.push('HttpOnly');
    if (finalParsed.protocol === 'https:' && !lower.includes('secure')) missingFlags.push('Secure');
    if (!lower.includes('samesite')) missingFlags.push('SameSite');

    if (missingFlags.length > 0) {
      findings.push({
        title: `Cookie "${cookieName}" Missing Security Attributes (${missingFlags.join(', ')})`,
        severity: missingFlags.includes('HttpOnly') ? 'Medium' : 'Low',
        cvssScore: missingFlags.includes('HttpOnly') ? '5.4' : '3.7',
        cveId: '',
        cweId: 'CWE-614',
        owaspCategory: 'A07:2021 - Identification and Authentication Failures',
        affectedAsset: currentUrl,
        module: 'Web Security',
        sourceTool: 'CyberMind Cookie Inspector',
        description: `Set-Cookie header for "${cookieName}" omits ${missingFlags.join(', ')}.`,
        technicalDetails: `Cookie flags observed: ${cookieStr.replace(/=[^;]+/, '=<redacted>')}`,
        evidence: `Set-Cookie: ${cookieStr.replace(/=[^;]+/, '=<redacted>')}`,
        reproductionSteps: `1. Inspect Set-Cookie header returned by ${currentUrl}.`,
        remediation: 'Set HttpOnly, Secure, and SameSite=Lax/Strict attributes on session and sensitive cookies.',
        references: ['https://owasp.org/www-community/controls/SecureCookieAttribute'],
      });
    }
  }

  // Passive Endpoint & Safe Signature Exposure Checks
  const discoveredPaths: WebScanResult['discoveredPaths'] = [];
  if (options.checkPassivePaths !== false) {
    const passivePaths = ['/robots.txt', '/sitemap.xml', '/.well-known/security.txt'];
    for (const p of passivePaths) {
      try {
        const probeUrl = new URL(p, finalParsed.origin).toString();
        const ctrl = new AbortController();
        const t = setTimeout(() => ctrl.abort(), 4000);
        try {
          const r = await fetch(probeUrl, { method: 'GET', redirect: 'manual', signal: ctrl.signal });
          discoveredPaths.push({
            path: p,
            status: r.status,
            contentType: r.headers.get('content-type') ?? 'unknown',
          });
        } finally {
          clearTimeout(t);
        }
      } catch {
        // Ignore timeout on passive endpoint
      }
    }

    const sensitiveChecks: Array<{ path: string; sig: RegExp; title: string; sev: 'Critical' | 'High'; cwe: string }> = [
      { path: '/.env', sig: /^[A-Z0-9_]+=/m, title: 'Exposed Environment File (/.env)', sev: 'Critical', cwe: 'CWE-200' },
      { path: '/.git/HEAD', sig: /^ref:\s+refs\//m, title: 'Exposed Git Repository Metadata (/.git/HEAD)', sev: 'High', cwe: 'CWE-538' },
    ];
    for (const sc of sensitiveChecks) {
      try {
        const probeUrl = new URL(sc.path, finalParsed.origin).toString();
        const ctrl = new AbortController();
        const t = setTimeout(() => ctrl.abort(), 3500);
        try {
          const r = await fetch(probeUrl, { method: 'GET', redirect: 'manual', signal: ctrl.signal });
          if (r.status === 200) {
            const ct = (r.headers.get('content-type') ?? '').toLowerCase();
            const txt = (await r.text()).slice(0, 2048);
            if (!ct.includes('text/html') && sc.sig.test(txt)) {
              findings.push({
                title: sc.title,
                severity: sc.sev,
                cvssScore: sc.sev === 'Critical' ? '9.1' : '7.5',
                cveId: '',
                cweId: sc.cwe,
                owaspCategory: 'A05:2021 - Security Misconfiguration',
                affectedAsset: probeUrl,
                module: 'Web Security',
                sourceTool: 'CyberMind Exposure Inspector',
                description: `Sensitive file ${sc.path} returned HTTP 200 with matching non-HTML content signature.`,
                technicalDetails: `Content-Type: ${ct || 'none'}`,
                evidence: `GET ${probeUrl} -> HTTP 200 (signature matched, content redacted)`,
                reproductionSteps: `1. Verify web server rewrite/deny rules for ${sc.path}.`,
                remediation: `Block public web access to dotfiles (${sc.path}) at the reverse proxy/web server and rotate any exposed secrets.`,
                references: ['https://owasp.org/Top10/A05_2021-Security_Misconfiguration/'],
              });
            }
          }
        } finally {
          clearTimeout(t);
        }
      } catch {
        // Ignore timeout
      }
    }
  }

  const serverLower = (headers['server'] ?? '').toLowerCase();
  const poweredLower = (headers['x-powered-by'] ?? '').toLowerCase();
  const detectedServerStack: WebScanResult['detectedServerStack'] =
    headers['cf-ray'] || serverLower.includes('cloudflare')
      ? 'cloudflare'
      : technologies.includes('WordPress')
        ? 'wordpress'
        : serverLower.includes('nginx')
          ? 'nginx'
          : serverLower.includes('apache') || serverLower.includes('litespeed')
            ? 'apache'
            : technologies.includes('Next.js')
              ? 'nextjs'
              : poweredLower.includes('express')
                ? 'express'
                : 'generic';

  const rawOutput = [
    `[CyberMind Web Security Assessment]`,
    `Target: ${validated.normalizedUrl}`,
    `Final URL: ${currentUrl} (HTTP ${finalResponse.status}, ${responseTimeMs}ms)`,
    `Resolved IP: ${validated.resolvedIp}`,
    `Detected Stack: ${detectedServerStack} (${technologies.join(', ') || 'Minimal headers'})`,
    `TLS: ${tlsInfo.enabled ? `${tlsInfo.protocol ?? 'Unknown'} / ${tlsInfo.cipher ?? ''} / Authorized=${tlsInfo.authorized}` : 'Disabled / N/A'}`,
    `Header Checks Passed: ${headerChecks.filter((h) => h.status === 'Pass').length}/${headerChecks.length}`,
    `Findings Detected: ${findings.length}`,
  ].join('\n');

  return {
    target: validated.normalizedUrl,
    finalUrl: currentUrl,
    statusCode: finalResponse.status,
    responseTimeMs,
    headers,
    technologies,
    tlsInfo,
    discoveredPaths,
    headerChecks,
    detectedServerStack,
    findings,
    rawOutput,
  };
}
