import { execFile } from 'node:child_process';
import { promisify } from 'node:util';
import type { NormalizedFinding } from './webScanner.ts';

const execFileAsync = promisify(execFile);

export interface ToolAdapterStatus {
  toolKey: string;
  displayName: string;
  category: string;
  binaryName: string;
  installed: boolean;
  version: string;
  integrationMode: 'Local Binary' | 'API Connector' | 'Report Import';
  notes: string;
}

const TOOL_CATALOG: Array<{
  toolKey: string;
  displayName: string;
  category: string;
  binaryName: string;
  versionArg: string;
  integrationMode: 'Local Binary' | 'API Connector' | 'Report Import';
  notes: string;
}> = [
  { toolKey: 'nmap', displayName: 'Nmap', category: 'Network Security', binaryName: 'nmap', versionArg: '--version', integrationMode: 'Local Binary', notes: 'XML import supported; binary requires worker container.' },
  { toolKey: 'nuclei', displayName: 'Nuclei', category: 'Web / Bug Bounty', binaryName: 'nuclei', versionArg: '-version', integrationMode: 'Local Binary', notes: 'JSONL output import supported; binary requires worker container.' },
  { toolKey: 'owasp_zap', displayName: 'OWASP ZAP', category: 'Web Security', binaryName: 'zap.sh', versionArg: '-version', integrationMode: 'API Connector', notes: 'Connect via ZAP Daemon API URL or import ZAP JSON report.' },
  { toolKey: 'burp_suite', displayName: 'Burp Suite Professional', category: 'Web / API Security', binaryName: 'burpsuite', versionArg: '--version', integrationMode: 'Report Import', notes: 'Official Burp XML export import and REST API connector.' },
  { toolKey: 'subfinder', displayName: 'Subfinder', category: 'Bug Bounty', binaryName: 'subfinder', versionArg: '-version', integrationMode: 'Local Binary', notes: 'Passive CT-log discovery runs natively; Subfinder CLI optional.' },
  { toolKey: 'httpx', displayName: 'httpx', category: 'Bug Bounty', binaryName: 'httpx', versionArg: '-version', integrationMode: 'Local Binary', notes: 'Native Node HTTP prober active; httpx CLI optional.' },
  { toolKey: 'amass', displayName: 'OWASP Amass', category: 'Asset Discovery', binaryName: 'amass', versionArg: 'version', integrationMode: 'Local Binary', notes: 'Requires Go/Amass binary in scanning worker.' },
  { toolKey: 'ghidra', displayName: 'Ghidra Headless', category: 'Reverse Engineering', binaryName: 'analyzeHeadless', versionArg: '-help', integrationMode: 'Local Binary', notes: 'Built-in ELF/PE/APK static parser active; Ghidra headless optional.' },
  { toolKey: 'jadx', displayName: 'JADX', category: 'Mobile / Reverse Engineering', binaryName: 'jadx', versionArg: '--version', integrationMode: 'Local Binary', notes: 'Native AXML/DEX analyzer active; JADX CLI optional for decompilation.' },
  { toolKey: 'semgrep', displayName: 'Semgrep', category: 'SAST / Mobile', binaryName: 'semgrep', versionArg: '--version', integrationMode: 'Local Binary', notes: 'Semgrep JSON/SARIF report ingestion supported.' },
  { toolKey: 'mobsf', displayName: 'MobSF', category: 'Mobile Security', binaryName: 'mobsf', versionArg: '--version', integrationMode: 'API Connector', notes: 'Connect MobSF REST API or use built-in APK static analyzer.' },
  { toolKey: 'yara', displayName: 'YARA', category: 'Malware Analysis', binaryName: 'yara', versionArg: '--version', integrationMode: 'Local Binary', notes: 'Isolated malware worker binary; native string/IOC/entropy active.' },
  { toolKey: 'clamav', displayName: 'ClamAV', category: 'Malware Analysis', binaryName: 'clamscan', versionArg: '--version', integrationMode: 'Local Binary', notes: 'Isolated malware worker binary.' },
];

export async function inspectInstalledTools(): Promise<ToolAdapterStatus[]> {
  const results = await Promise.all(
    TOOL_CATALOG.map(async (tool) => {
      let installed = false;
      let version = 'Not Installed';
      try {
        await execFileAsync('which', [tool.binaryName], { timeout: 1500 });
        installed = true;
        try {
          const { stdout, stderr } = await execFileAsync(tool.binaryName, [tool.versionArg], { timeout: 2000 });
          const line = (stdout || stderr || '').split('\n')[0]?.trim();
          version = line || 'Installed';
        } catch {
          version = 'Installed';
        }
      } catch {
        installed = false;
      }

      return {
        toolKey: tool.toolKey,
        displayName: tool.displayName,
        category: tool.category,
        binaryName: tool.binaryName,
        installed,
        version,
        integrationMode: tool.integrationMode,
        notes: tool.notes,
      };
    }),
  );
  return results;
}

function mapSeverity(raw: string): NormalizedFinding['severity'] {
  const s = raw.toLowerCase();
  if (s.includes('crit')) return 'Critical';
  if (s.includes('high') || s === '3') return 'High';
  if (s.includes('med') || s.includes('warn') || s === '2') return 'Medium';
  if (s.includes('low') || s === '1') return 'Low';
  return 'Informational';
}

export function parseExternalToolReport(
  toolFormat: 'nuclei' | 'zap' | 'burp_xml' | 'nmap_xml' | 'semgrep',
  rawContent: string,
): NormalizedFinding[] {
  const text = rawContent.trim();
  if (!text) throw new Error('Report content cannot be empty.');
  const findings: NormalizedFinding[] = [];

  if (toolFormat === 'nuclei') {
    const lines = text.startsWith('[')
      ? (JSON.parse(text) as Array<Record<string, unknown>>)
      : text
          .split('\n')
          .map((l) => l.trim())
          .filter(Boolean)
          .map((l) => JSON.parse(l) as Record<string, unknown>);

    for (const item of lines) {
      const info = (item.info as Record<string, unknown>) ?? {};
      const classification = (info.classification as Record<string, unknown>) ?? {};
      const cveRaw = classification['cve-id'];
      const cweRaw = classification['cwe-id'];
      findings.push({
        title: String(info.name ?? item['template-id'] ?? 'Nuclei Finding'),
        severity: mapSeverity(String(info.severity ?? 'info')),
        cvssScore: String(classification['cvss-score'] ?? '0.0'),
        cveId: Array.isArray(cveRaw) ? String(cveRaw[0] ?? '') : String(cveRaw ?? ''),
        cweId: Array.isArray(cweRaw) ? String(cweRaw[0] ?? '') : String(cweRaw ?? ''),
        owaspCategory: 'Imported Web/Template Finding',
        affectedAsset: String(item['matched-at'] ?? item.host ?? 'Unknown'),
        module: 'Web Security',
        sourceTool: 'Nuclei (Imported)',
        description: String(info.description ?? `Matched template ${String(item['template-id'] ?? '')}`),
        technicalDetails: `Template ID: ${String(item['template-id'] ?? 'N/A')} | Matcher: ${String(item['matcher-name'] ?? 'N/A')}`,
        evidence: String(item['curl-command'] ?? item['matched-at'] ?? ''),
        reproductionSteps: String(item['curl-command'] ?? 'Re-run Nuclei template against authorized target.'),
        remediation: String(info.remediation ?? 'Review template match and apply vendor/framework security controls.'),
        references: Array.isArray(info.reference) ? info.reference.map(String) : [],
      });
    }
    return findings;
  }

  if (toolFormat === 'zap') {
    const parsed = JSON.parse(text) as { site?: Array<{ '@name'?: string; alerts?: Array<Record<string, unknown>> }> };
    for (const site of parsed.site ?? []) {
      const host = site['@name'] ?? 'ZAP Target';
      for (const alert of site.alerts ?? []) {
        findings.push({
          title: String(alert.name ?? alert.alert ?? 'OWASP ZAP Alert'),
          severity: mapSeverity(String(alert.riskdesc ?? alert.riskcode ?? 'low')),
          cvssScore: '0.0',
          cveId: '',
          cweId: alert.cweid ? `CWE-${alert.cweid}` : '',
          owaspCategory: 'Web Security (OWASP ZAP)',
          affectedAsset: host,
          module: 'Web Security',
          sourceTool: 'OWASP ZAP (Imported)',
          description: String(alert.desc ?? '').replace(/<[^>]+>/g, ''),
          technicalDetails: `Plugin ID: ${String(alert.pluginid ?? '')} | Instances: ${String(alert.count ?? 1)}`,
          evidence: JSON.stringify((alert.instances as Array<unknown>)?.slice(0, 2) ?? [], null, 2),
          reproductionSteps: 'Verify alert URI and method from OWASP ZAP evidence.',
          remediation: String(alert.solution ?? '').replace(/<[^>]+>/g, ''),
          references: alert.reference ? [String(alert.reference).replace(/<[^>]+>/g, '')] : [],
        });
      }
    }
    return findings;
  }

  if (toolFormat === 'burp_xml') {
    const issueBlocks = text.match(/<issue>[\s\S]*?<\/issue>/g) ?? [];
    const extractTag = (block: string, tag: string) => {
      const m = block.match(new RegExp(`<${tag}>(?:<!\\[CDATA\\[)?([\\s\\S]*?)(?:\\]\\]>)?<\\/${tag}>`, 'i'));
      return (m?.[1] ?? '').replace(/<[^>]+>/g, '').trim();
    };
    for (const block of issueBlocks) {
      findings.push({
        title: extractTag(block, 'name') || 'Burp Suite Issue',
        severity: mapSeverity(extractTag(block, 'severity')),
        cvssScore: '0.0',
        cveId: '',
        cweId: '',
        owaspCategory: 'Web Security (Burp Suite)',
        affectedAsset: `${extractTag(block, 'host')}${extractTag(block, 'path')}`,
        module: 'Web Security',
        sourceTool: 'Burp Suite (XML Import)',
        description: extractTag(block, 'issueBackground') || extractTag(block, 'issueDetail') || 'Imported Burp Suite finding.',
        technicalDetails: extractTag(block, 'issueDetail'),
        evidence: extractTag(block, 'requestresponse').slice(0, 800),
        reproductionSteps: 'Replay captured request against authorized target in Burp Repeater.',
        remediation: extractTag(block, 'remediationBackground') || 'Apply recommended mitigation.',
        references: [],
      });
    }
    return findings;
  }

  if (toolFormat === 'nmap_xml') {
    const hostBlocks = text.match(/<host[\s\S]*?<\/host>/g) ?? [];
    for (const hb of hostBlocks) {
      const addrMatch = hb.match(/<address addr="([^"]+)"/);
      const host = addrMatch?.[1] ?? 'Unknown Host';
      const portMatches = hb.matchAll(/<port protocol="([^"]+)" portid="(\d+)">[\s\S]*?<state state="([^"]+)"[\s\S]*?(?:<service name="([^"]*)"(?:[^>]*product="([^"]*)")?(?:[^>]*version="([^"]*)")?)?/g);
      for (const pm of portMatches) {
        const [, proto, portId, state, svc, prod, ver] = pm;
        if (state !== 'open') continue;
        findings.push({
          title: `Open Network Service: ${svc || 'unknown'} on ${portId}/${proto}`,
          severity: ['23', '445', '3389', '6379', '27017'].includes(portId) ? 'High' : 'Informational',
          cvssScore: ['23', '445', '3389', '6379', '27017'].includes(portId) ? '7.5' : '0.0',
          cveId: '',
          cweId: 'CWE-284',
          owaspCategory: 'Network Exposure',
          affectedAsset: `${host}:${portId}`,
          module: 'Network Security',
          sourceTool: 'Nmap (XML Import)',
          description: `Nmap reported port ${portId}/${proto} open running ${svc || 'unknown'} ${prod || ''} ${ver || ''}.`.trim(),
          technicalDetails: `Host: ${host} | Port: ${portId}/${proto} | Service: ${svc || 'N/A'} | Product: ${prod || 'N/A'} ${ver || ''}`,
          evidence: pm[0].slice(0, 400),
          reproductionSteps: `1. Verify firewall policy for ${host}:${portId}/${proto}.`,
          remediation: 'Confirm port exposure is business-required and restrict access with firewall allowlists.',
          references: [],
        });
      }
    }
    return findings;
  }

  if (toolFormat === 'semgrep') {
    const parsed = JSON.parse(text) as { results?: Array<Record<string, unknown>> };
    for (const r of parsed.results ?? []) {
      const extra = (r.extra as Record<string, unknown>) ?? {};
      const metadata = (extra.metadata as Record<string, unknown>) ?? {};
      findings.push({
        title: String(r.check_id ?? 'Semgrep Rule Match'),
        severity: mapSeverity(String(extra.severity ?? 'warning')),
        cvssScore: '0.0',
        cveId: '',
        cweId: Array.isArray(metadata.cwe) ? String(metadata.cwe[0] ?? '') : String(metadata.cwe ?? ''),
        owaspCategory: Array.isArray(metadata.owasp) ? String(metadata.owasp[0] ?? '') : 'SAST / Code Security',
        affectedAsset: `${String(r.path ?? 'source')}:${String((r.start as Record<string, unknown>)?.line ?? 1)}`,
        module: 'Mobile Security',
        sourceTool: 'Semgrep (Imported)',
        description: String(extra.message ?? 'Static analysis rule matched.'),
        technicalDetails: `Check ID: ${String(r.check_id ?? '')}`,
        evidence: String(extra.lines ?? ''),
        reproductionSteps: `1. Inspect ${String(r.path ?? '')} at line ${String((r.start as Record<string, unknown>)?.line ?? 1)}.`,
        remediation: 'Refactor code pattern according to secure coding guidelines.',
        references: Array.isArray(metadata.references) ? metadata.references.map(String) : [],
      });
    }
    return findings;
  }

  throw new Error(`Unsupported report format: ${toolFormat}`);
}
