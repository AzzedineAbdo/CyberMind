import dns from 'node:dns/promises';
import net from 'node:net';
import { validateAuthorizedTarget, type ProjectScope } from '../scopeGuard.ts';
import type { NormalizedFinding } from './webScanner.ts';

export interface DnsReconResult {
  domain: string;
  resolvedIp: string;
  aRecords: string[];
  aaaaRecords: string[];
  mxRecords: Array<{ exchange: string; priority: number }>;
  nsRecords: string[];
  txtRecords: string[];
  spfConfigured: boolean;
  dmarcConfigured: boolean;
  subdomains: string[];
  findings: NormalizedFinding[];
  rawOutput: string;
}

export async function runAssetDiscovery(
  project: ProjectScope,
  rawDomain: string,
  options: { queryCtLogs?: boolean } = {},
): Promise<DnsReconResult> {
  const validated = await validateAuthorizedTarget(project, rawDomain, 'Passive Reconnaissance');
  const domain = validated.hostname;
  const findings: NormalizedFinding[] = [];

  const [aRecords, aaaaRecords, mxRecords, nsRecords, txtRaw] = await Promise.all([
    dns.resolve4(domain).catch(() => []),
    dns.resolve6(domain).catch(() => []),
    dns.resolveMx(domain).catch(() => []),
    dns.resolveNs(domain).catch(() => []),
    dns.resolveTxt(domain).catch(() => []),
  ]);

  const txtRecords = txtRaw.map((chunks) => chunks.join(''));
  const spfConfigured = txtRecords.some((t) => t.toLowerCase().startsWith('v=spf1'));

  const dmarcRaw = await dns.resolveTxt(`_dmarc.${domain}`).catch(() => []);
  const dmarcRecords = dmarcRaw.map((chunks) => chunks.join(''));
  const dmarcConfigured = dmarcRecords.some((t) => t.toLowerCase().startsWith('v=dmarc1'));

  if (!spfConfigured) {
    findings.push({
      title: 'Missing SPF DNS Record for Email Authentication',
      severity: 'Low',
      cvssScore: '3.7',
      cveId: '',
      cweId: 'CWE-290',
      owaspCategory: 'A05:2021 - Security Misconfiguration',
      affectedAsset: domain,
      module: 'Asset Discovery',
      sourceTool: 'CyberMind DNS Inspector',
      description: `No TXT record starting with "v=spf1" was found on ${domain}.`,
      technicalDetails: `TXT records observed: ${txtRecords.length ? txtRecords.join(' | ') : 'None'}`,
      evidence: `Domain: ${domain}\nSPF Record: Missing`,
      reproductionSteps: `1. Query TXT records for ${domain}.\n2. Verify presence of v=spf1 policy.`,
      remediation: 'Publish a strict SPF TXT record authorizing only legitimate mail senders.',
      references: ['https://datatracker.ietf.org/doc/html/rfc7208'],
    });
  }

  if (!dmarcConfigured) {
    findings.push({
      title: 'Missing DMARC Policy Record (_dmarc)',
      severity: 'Medium',
      cvssScore: '4.3',
      cveId: '',
      cweId: 'CWE-290',
      owaspCategory: 'A05:2021 - Security Misconfiguration',
      affectedAsset: `_dmarc.${domain}`,
      module: 'Asset Discovery',
      sourceTool: 'CyberMind DNS Inspector',
      description: `No DMARC TXT record was found at _dmarc.${domain}, increasing domain spoofing exposure.`,
      technicalDetails: `Queried _dmarc.${domain} TXT records and found none starting with v=DMARC1.`,
      evidence: `Target: _dmarc.${domain}\nDMARC Record: Missing`,
      reproductionSteps: `1. Query TXT records for _dmarc.${domain}.`,
      remediation: 'Publish a DMARC record (starting with p=quarantine or p=reject) with aggregate reporting (rua).',
      references: ['https://datatracker.ietf.org/doc/html/rfc7489'],
    });
  }

  let subdomains: string[] = [];
  if (options.queryCtLogs !== false) {
    try {
      const ctrl = new AbortController();
      const timer = setTimeout(() => ctrl.abort(), 8000);
      try {
        const resp = await fetch(
          `https://crt.sh/?q=${encodeURIComponent(`%.${domain}`)}&output=json`,
          {
            signal: ctrl.signal,
            headers: { 'User-Agent': 'CyberMind-AI-Asset-Discovery/1.0' },
          },
        );
        if (resp.ok) {
          const rows = (await resp.json()) as Array<{ name_value?: string }>;
          const unique = new Set<string>();
          for (const row of rows.slice(0, 500)) {
            if (!row.name_value) continue;
            for (const line of row.name_value.split('\n')) {
              const clean = line.trim().toLowerCase().replace(/^\*\./, '');
              if (clean.endsWith(domain) && clean !== domain && !clean.includes(' ')) {
                unique.add(clean);
              }
            }
          }
          subdomains = Array.from(unique).sort().slice(0, 100);
        }
      } finally {
        clearTimeout(timer);
      }
    } catch {
      // Certificate transparency lookup unavailable or timed out
    }
  }

  const rawOutput = [
    `[CyberMind Asset Discovery & DNS Reconnaissance]`,
    `Domain: ${domain} (Primary IP: ${validated.resolvedIp})`,
    `A Records: ${aRecords.join(', ') || 'None'}`,
    `AAAA Records: ${aaaaRecords.join(', ') || 'None'}`,
    `MX Records: ${mxRecords.map((m) => `${m.exchange} (prio ${m.priority})`).join(', ') || 'None'}`,
    `NS Records: ${nsRecords.join(', ') || 'None'}`,
    `SPF: ${spfConfigured ? 'Configured' : 'Missing'} | DMARC: ${dmarcConfigured ? 'Configured' : 'Missing'}`,
    `CT-Log Subdomains Discovered: ${subdomains.length}`,
  ].join('\n');

  return {
    domain,
    resolvedIp: validated.resolvedIp,
    aRecords,
    aaaaRecords,
    mxRecords,
    nsRecords,
    txtRecords,
    spfConfigured,
    dmarcConfigured,
    subdomains,
    findings,
    rawOutput,
  };
}

export interface PortProbeResult {
  target: string;
  resolvedIp: string;
  portsScanned: number[];
  openPorts: Array<{ port: number; service: string; state: 'open'; banner: string }>;
  findings: NormalizedFinding[];
  rawOutput: string;
}

const KNOWN_SERVICES: Record<number, { service: string; risky?: boolean; severity?: 'Critical' | 'High' | 'Medium'; cwe?: string }> = {
  21: { service: 'FTP', risky: true, severity: 'Medium', cwe: 'CWE-319' },
  22: { service: 'SSH' },
  23: { service: 'Telnet', risky: true, severity: 'High', cwe: 'CWE-319' },
  25: { service: 'SMTP' },
  53: { service: 'DNS' },
  80: { service: 'HTTP' },
  110: { service: 'POP3', risky: true, severity: 'Medium', cwe: 'CWE-319' },
  143: { service: 'IMAP' },
  443: { service: 'HTTPS' },
  445: { service: 'SMB', risky: true, severity: 'High', cwe: 'CWE-284' },
  3306: { service: 'MySQL', risky: true, severity: 'High', cwe: 'CWE-284' },
  3389: { service: 'RDP', risky: true, severity: 'High', cwe: 'CWE-284' },
  5432: { service: 'PostgreSQL', risky: true, severity: 'High', cwe: 'CWE-284' },
  6379: { service: 'Redis', risky: true, severity: 'Critical', cwe: 'CWE-306' },
  8080: { service: 'HTTP-Alt' },
  8443: { service: 'HTTPS-Alt' },
  27017: { service: 'MongoDB', risky: true, severity: 'Critical', cwe: 'CWE-306' },
};

function probeTcpPort(host: string, port: number, timeoutMs = 1800): Promise<{ open: boolean; banner: string }> {
  return new Promise((resolve) => {
    const socket = new net.Socket();
    let banner = '';
    let settled = false;

    const finish = (open: boolean) => {
      if (settled) return;
      settled = true;
      socket.destroy();
      resolve({ open, banner: banner.trim().slice(0, 160) });
    };

    socket.setTimeout(timeoutMs);
    socket.connect(port, host, () => {
      // Wait briefly for greeting banner (SSH, FTP, SMTP)
      setTimeout(() => finish(true), 300);
    });
    socket.on('data', (chunk) => {
      banner += chunk.toString('utf8').replace(/[^\x20-\x7e]/g, ' ');
      if (banner.length > 120) finish(true);
    });
    socket.on('timeout', () => finish(false));
    socket.on('error', () => finish(false));
  });
}

export async function runNetworkPortAssessment(
  project: ProjectScope,
  rawTarget: string,
  portsInput: number[],
  concurrency = 5,
  rateDelayMs = 50,
): Promise<PortProbeResult> {
  const validated = await validateAuthorizedTarget(project, rawTarget, 'Network Scanning');
  const uniquePorts = Array.from(
    new Set(portsInput.filter((p) => Number.isInteger(p) && p >= 1 && p <= 65535)),
  ).slice(0, 30);

  if (uniquePorts.length === 0) {
    throw new Error('At least one valid TCP port (1-65535) is required.');
  }

  const safeConcurrency = Math.min(Math.max(1, concurrency), 8);
  const openPorts: PortProbeResult['openPorts'] = [];
  const findings: NormalizedFinding[] = [];

  for (let i = 0; i < uniquePorts.length; i += safeConcurrency) {
    const batch = uniquePorts.slice(i, i + safeConcurrency);
    const results = await Promise.all(
      batch.map(async (port) => {
        const res = await probeTcpPort(validated.resolvedIp, port);
        return { port, ...res };
      }),
    );

    for (const r of results) {
      if (r.open) {
        const meta = KNOWN_SERVICES[r.port];
        const service = meta?.service ?? `TCP/${r.port}`;
        openPorts.push({ port: r.port, service, state: 'open', banner: r.banner });

        if (meta?.risky) {
          findings.push({
            title: `Publicly Exposed Sensitive Service: ${service} (Port ${r.port})`,
            severity: meta.severity ?? 'High',
            cvssScore: meta.severity === 'Critical' ? '9.1' : meta.severity === 'High' ? '7.5' : '5.3',
            cveId: '',
            cweId: meta.cwe ?? 'CWE-284',
            owaspCategory: 'A05:2021 - Security Misconfiguration',
            affectedAsset: `${validated.hostname}:${r.port}`,
            module: 'Network Security',
            sourceTool: 'CyberMind TCP Probe',
            description: `TCP port ${r.port} (${service}) accepted an external connection from the assessment host.`,
            technicalDetails: `Target IP: ${validated.resolvedIp}, Port: ${r.port}/tcp, Banner: ${r.banner || 'None'}`,
            evidence: `TCP Connect to ${validated.resolvedIp}:${r.port} succeeded.${r.banner ? `\nBanner: ${r.banner}` : ''}`,
            reproductionSteps: `1. Attempt TCP handshake to ${validated.hostname}:${r.port}.\n2. Observe SYN-ACK response.`,
            remediation: `Restrict ${service} (port ${r.port}) via firewall/security groups to trusted internal VPN or Bastion IPs only.`,
            references: ['https://cwe.mitre.org/data/definitions/284.html'],
          });
        }
      }
    }

    if (rateDelayMs > 0 && i + safeConcurrency < uniquePorts.length) {
      await new Promise((r) => setTimeout(r, Math.min(rateDelayMs, 500)));
    }
  }

  const rawOutput = [
    `[CyberMind Authorized Network Assessment]`,
    `Host: ${validated.hostname} (${validated.resolvedIp})`,
    `Ports Probed (${uniquePorts.length}): ${uniquePorts.join(', ')}`,
    `Open Ports (${openPorts.length}):`,
    ...openPorts.map((p) => `  - ${p.port}/tcp open (${p.service}) ${p.banner ? `| ${p.banner}` : ''}`),
  ].join('\n');

  return {
    target: validated.hostname,
    resolvedIp: validated.resolvedIp,
    portsScanned: uniquePorts,
    openPorts,
    findings,
    rawOutput,
  };
}
