import React from 'react';
import './ResultsPanel.css';

interface ResultsPanelProps {
  result: any;
}

export const ResultsPanel: React.FC<ResultsPanelProps> = ({ result }) => {
  if (!result) {
    return (
      <div className="results-panel glass-panel">
        <div className="empty-state">
          <div className="empty-icon">🛡️</div>
          <h3>Ready to Scan</h3>
          <p>Configure and start a Nuclei scan to discover vulnerabilities</p>
        </div>
      </div>
    );
  }

  const findingsBySeverity = result.vulnerabilities?.reduce((acc: any, v: any) => {
    acc[v.severity] = (acc[v.severity] || 0) + 1;
    return acc;
  }, {}) || {};

  return (
    <div className="results-panel glass-panel">
      <div className="results-header">
          <h2 className="panel-title">Vulnerability Scan Results</h2>
        <div className="scan-info">
          <span className="info-item">
            <span className="info-label">Target:</span>
            <span className="info-value">{result.target}</span>
          </span>
          <span className="info-item">
            <span className="info-label">Type:</span>
            <span className="info-value">{result.scanType}</span>
          </span>
          <span className="info-item">
            <span className="info-label">Vulnerabilities:</span>
            <span className="info-value">{result.vulnerabilities?.length || 0}</span>
          </span>
        </div>
        {Object.keys(findingsBySeverity).length > 0 && (
          <div className="severity-summary">
            {Object.entries(findingsBySeverity).map(([sev, count]: [string, any]) => (
              <div key={sev} className={`severity-badge severity-${sev.toLowerCase()}`}>
                <span className="severity-label">{sev}</span>
                <span className="severity-count">{count}</span>
              </div>
            ))}
          </div>
        )}
      </div>

      <div className="results-content">
        {result.vulnerabilities && result.vulnerabilities.length > 0 ? (
          <div className="findings-list">
            {result.vulnerabilities.map((vuln: any, index: number) => (
              <div key={index} className={`finding-card glass-card severity-${vuln.severity.toLowerCase()}`}>
                <div className="finding-header">
                  <div className="finding-title">
                    <span className="finding-name">{vuln.vulnerabilityID}</span>
                    <span className={`severity-tag severity-${vuln.severity.toLowerCase()}`}>{vuln.severity}</span>
                  </div>
                </div>
                <div className="finding-details">
                  <div className="detail-row">
                    <span className="detail-label">Package:</span>
                    <span className="detail-value">{vuln.pkgName} ({vuln.installedVersion})</span>
                  </div>
                  {vuln.fixedVersion && (
                    <div className="detail-row">
                      <span className="detail-label">Fixed Version:</span>
                      <span className="detail-value">{vuln.fixedVersion}</span>
                    </div>
                  )}
                  {vuln.cvss?.v3 && (
                    <div className="detail-row">
                      <span className="detail-label">CVSS v3:</span>
                      <span className="detail-value">{vuln.cvss.v3}</span>
                    </div>
                  )}
                </div>
                {vuln.description && (
                  <div className="finding-description">{vuln.description}</div>
                )}
                {vuln.references && vuln.references.length > 0 && (
                  <div className="finding-references">
                    <strong>References:</strong>
                    <ul>
                      {vuln.references.map((ref: string, i: number) => (
                        <li key={i}><a href={ref} target="_blank" rel="noopener noreferrer">{ref}</a></li>
                      ))}
                    </ul>
                  </div>
                )}
              </div>
            ))}
          </div>
        ) : (
          <div className="empty-state">
            <div className="empty-icon">✅</div>
            <h3>No Vulnerabilities Found</h3>
            <p>The scan completed successfully with no vulnerabilities detected</p>
          </div>
        )}
      </div>
    </div>
  );
};


