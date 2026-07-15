export interface TrivyResult {
  id: string;
  target: string;
  scanType: 'image' | 'filesystem' | 'repository' | 'config';
  startTime: Date;
  endTime?: Date;
  duration?: number;
  vulnerabilities: TrivyVulnerability[];
  status: 'running' | 'completed' | 'stopped' | 'error';
  progress: number;
  error?: string;
}

export interface TrivyVulnerability {
  vulnerabilityID: string;
  pkgName: string;
  installedVersion: string;
  fixedVersion?: string;
  severity: 'CRITICAL' | 'HIGH' | 'MEDIUM' | 'LOW' | 'UNKNOWN';
  title: string;
  description: string;
  primaryURL?: string;
  publishedDate?: Date;
  lastModifiedDate?: Date;
  cvss?: {
    v2?: number;
    v3?: number;
  };
  cweIDs?: string[];
  references?: string[];
}

export interface TrivyOptions {
  target: string;
  scanType: 'image' | 'filesystem' | 'repository' | 'config';
  format?: 'table' | 'json' | 'sarif';
  severity?: string[];
  exitCode?: number;
  skipFiles?: string[];
  skipDirs?: string[];
  timeout?: number;
  noProgress?: boolean;
  ignoreUnfixed?: boolean;
  ignoreFile?: string;
  cacheDir?: string;
  quiet?: boolean;
  debug?: boolean;
  insecure?: boolean;
  vulnType?: string;
  securityChecks?: string;
  listAllPkgs?: boolean;
}

