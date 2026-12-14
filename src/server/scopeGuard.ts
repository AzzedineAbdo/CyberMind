import dns from 'node:dns/promises';
import net from 'node:net';
import { db } from '../db/index.ts';
import { auditLogs } from '../db/schema.ts';

export interface ProjectScope {
  id: number;
  name: string;
  status: string;
  authorizedDomains: string[];
  authorizedIpRanges: string[];
  approvedMethods: string[];
  authorizationEvidence: string;
  scopeExpiresAt: Date | string;
}

export function isPrivateOrLoopbackIp(ip: string): boolean {
  const clean = ip.replace(/^\[|\]$/g, '').split('%')[0];
  if (net.isIPv4(clean)) {
    const parts = clean.split('.').map(Number);
    const [a, b] = parts;
    if (a === 0) return true; // 0.0.0.0/8
    if (a === 10) return true; // 10.0.0.0/8
    if (a === 127) return true; // 127.0.0.0/8
    if (a === 169 && b === 254) return true; // 169.254.0.0/16 link-local / cloud metadata
    if (a === 172 && b >= 16 && b <= 31) return true; // 172.16.0.0/12
    if (a === 192 && b === 168) return true; // 192.168.0.0/16
    if (a === 100 && b >= 64 && b <= 127) return true; // 100.64.0.0/10 CGNAT
    if (a >= 224) return true; // Multicast / reserved
    return false;
  }
  if (net.isIPv6(clean)) {
    const lower = clean.toLowerCase();
    if (lower === '::1' || lower === '::') return true;
    if (lower.startsWith('fe80:') || lower.startsWith('fc') || lower.startsWith('fd')) return true;
    if (lower.startsWith('::ffff:')) {
      return isPrivateOrLoopbackIp(lower.slice('::ffff:'.length));
    }
    return false;
  }
  return true;
}

function ipv4ToInt(ip: string): number {
  return ip
    .split('.')
    .map(Number)
    .reduce((acc, octet) => ((acc << 8) | octet) >>> 0, 0);
}

function ipMatchesCidr(ip: string, cidrOrIp: string): boolean {
  const trimmed = cidrOrIp.trim();
  if (!trimmed) return false;
  if (!trimmed.includes('/')) {
    return ip === trimmed;
  }
  const [network, prefixStr] = trimmed.split('/');
  const prefix = Number(prefixStr);
  if (!net.isIPv4(ip) || !net.isIPv4(network) || Number.isNaN(prefix) || prefix < 0 || prefix > 32) {
    return false;
  }
  const mask = prefix === 0 ? 0 : (~0 << (32 - prefix)) >>> 0;
  return (ipv4ToInt(ip) & mask) === (ipv4ToInt(network) & mask);
}

function hostMatchesDomainPattern(hostname: string, pattern: string): boolean {
  const host = hostname.toLowerCase().trim();
  const pat = pattern.toLowerCase().trim().replace(/^https?:\/\//, '').split('/')[0].split(':')[0];
  if (!pat) return false;
  if (pat.startsWith('*.')) {
    const base = pat.slice(2);
    return host === base || host.endsWith('.' + base);
  }
  return host === pat;
}

export interface ValidatedTarget {
  hostname: string;
  resolvedIp: string;
  normalizedUrl: string;
  port: number;
  protocol: string;
}

export async function validateAuthorizedTarget(
  project: ProjectScope,
  rawTarget: string,
  requiredMethod?: string,
): Promise<ValidatedTarget> {
  if (!project) {
    throw new Error('Project context is required for scope validation.');
  }
  if (project.status !== 'Active') {
    throw new Error(`Project "${project.name}" is ${project.status}. Active authorization is required.`);
  }
  const expires = new Date(project.scopeExpiresAt);
  if (Number.isNaN(expires.getTime()) || expires.getTime() < Date.now()) {
    throw new Error(`Authorization scope for "${project.name}" has expired. Renew scope before scanning.`);
  }
  if (!project.authorizationEvidence || project.authorizationEvidence.trim().length < 5) {
    throw new Error('Authorization evidence is missing on this project.');
  }
  if (
    requiredMethod &&
    project.approvedMethods.length > 0 &&
    !project.approvedMethods.includes(requiredMethod) &&
    !project.approvedMethods.includes('Full Authorized Assessment')
  ) {
    throw new Error(
      `Method "${requiredMethod}" is not in project's approved testing methods (${project.approvedMethods.join(', ')}).`,
    );
  }

  const trimmed = rawTarget.trim();
  if (!trimmed) {
    throw new Error('Target URL, domain, or IP address is required.');
  }

  let parsed: URL;
  try {
    parsed = new URL(trimmed.includes('://') ? trimmed : `https://${trimmed}`);
  } catch {
    throw new Error('Invalid target format. Provide a valid domain, IP, or HTTP/HTTPS URL.');
  }

  if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
    throw new Error('Only http:// and https:// schemes are permitted.');
  }

  const hostname = parsed.hostname.toLowerCase();
  if (
    hostname === 'localhost' ||
    hostname.endsWith('.local') ||
    hostname.endsWith('.internal') ||
    hostname === 'metadata.google.internal'
  ) {
    throw new Error('Loopback, internal, and cloud metadata hostnames are strictly blocked.');
  }

  const isIpLiteral = net.isIP(hostname) !== 0;
  let inScope = false;

  if (isIpLiteral) {
    if (isPrivateOrLoopbackIp(hostname)) {
      throw new Error('Private, loopback, and link-local IP ranges are blocked for security.');
    }
    inScope = (project.authorizedIpRanges ?? []).some((range) => ipMatchesCidr(hostname, range));
  } else {
    inScope = (project.authorizedDomains ?? []).some((pat) => hostMatchesDomainPattern(hostname, pat));
  }

  if (!inScope) {
    throw new Error(
      `Target "${hostname}" is OUT OF SCOPE for project "${project.name}". Add it to Authorized Domains or IP Ranges first.`,
    );
  }

  let resolvedIp = hostname;
  if (!isIpLiteral) {
    try {
      const lookup = await dns.lookup(hostname, { family: 4 });
      resolvedIp = lookup.address;
    } catch {
      try {
        const lookup6 = await dns.lookup(hostname);
        resolvedIp = lookup6.address;
      } catch {
        throw new Error(`DNS resolution failed for authorized target "${hostname}".`);
      }
    }
  }

  if (isPrivateOrLoopbackIp(resolvedIp)) {
    throw new Error(
      `Target "${hostname}" resolved to restricted address ${resolvedIp}. Assessment aborted by SSRF guard.`,
    );
  }

  const defaultPort = parsed.protocol === 'https:' ? 443 : 80;
  const port = parsed.port ? Number(parsed.port) : defaultPort;

  return {
    hostname,
    resolvedIp,
    normalizedUrl: parsed.toString(),
    port,
    protocol: parsed.protocol,
  };
}

export async function recordAuditLog(params: {
  userId?: number | null;
  userEmail: string;
  action: string;
  resourceType: string;
  resourceId?: string | number;
  details?: Record<string, unknown>;
  ipAddress?: string;
}): Promise<void> {
  try {
    await db.insert(auditLogs).values({
      userId: params.userId ?? null,
      userEmail: params.userEmail,
      action: params.action,
      resourceType: params.resourceType,
      resourceId: params.resourceId !== undefined ? String(params.resourceId) : '',
      details: params.details ?? {},
      ipAddress: params.ipAddress ?? '',
    });
  } catch (error) {
    console.error('Failed to persist audit log:', error);
  }
}
