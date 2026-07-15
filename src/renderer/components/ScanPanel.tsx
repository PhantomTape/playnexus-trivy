import React, { useState } from 'react';
import './ScanPanel.css';

interface ScanPanelProps {
  onScanStart: (options: any) => void;
  onScanStop: () => void;
  isScanning: boolean;
  progress: number;
}

export const ScanPanel: React.FC<ScanPanelProps> = ({ onScanStart, onScanStop, isScanning, progress }) => {
  const [target, setTarget] = useState('');
  const [scanType, setScanType] = useState('filesystem');
  const [severity, setSeverity] = useState<string[]>([]);
  const [ignoreUnfixed, setIgnoreUnfixed] = useState(false);
  const [timeout, setTimeout] = useState(5);

  const handleSubmit = (e: React.FormEvent) => {
    e.preventDefault();
    if (isScanning) {
      onScanStop();
    } else {
      onScanStart({
        target,
        scanType,
        severity: severity.length > 0 ? severity : undefined,
        timeout,
        ignoreUnfixed,
        format: 'json'
      });
    }
  };

  const toggleSeverity = (sev: string) => {
    setSeverity(prev => 
      prev.includes(sev) 
        ? prev.filter(s => s !== sev)
        : [...prev, sev]
    );
  };

  return (
    <div className="scan-panel glass-panel">
      <h2 className="panel-title">Trivy Configuration</h2>
      <form onSubmit={handleSubmit} className="scan-form">
        <div className="form-group">
          <label className="form-label">Scan Type</label>
          <select value={scanType} onChange={(e) => setScanType(e.target.value)} className="glass-input neon-input" disabled={isScanning}>
            <option value="filesystem">Filesystem</option>
            <option value="image">Container Image</option>
            <option value="repository">Repository</option>
            <option value="config">Config File</option>
          </select>
        </div>
        <div className="form-group">
          <label className="form-label">Target</label>
          <input type="text" value={target} onChange={(e) => setTarget(e.target.value)} placeholder="/path/to/scan or image:tag" className="glass-input neon-input" disabled={isScanning} />
        </div>
        <div className="form-group">
          <label className="form-label">Severity</label>
          <div className="severity-buttons">
            {['critical', 'high', 'medium', 'low', 'info'].map(sev => (
              <button
                key={sev}
                type="button"
                className={`severity-btn ${severity.includes(sev) ? 'active' : ''} severity-${sev}`}
                onClick={() => toggleSeverity(sev)}
                disabled={isScanning}
              >
                {sev}
              </button>
            ))}
          </div>
        </div>
        <div className="form-group">
          <label className="form-label">Timeout: {timeout}s</label>
          <input type="range" min="1" max="60" value={timeout} onChange={(e) => setTimeout(parseInt(e.target.value))} className="neon-slider" disabled={isScanning} />
        </div>
        <div className="form-group checkbox-group">
          <label className="checkbox-label">
            <input type="checkbox" checked={ignoreUnfixed} onChange={(e) => setIgnoreUnfixed(e.target.checked)} disabled={isScanning} className="neon-checkbox" />
            <span>Ignore Unfixed</span>
          </label>
        </div>
        {isScanning && (
          <div className="progress-container">
            <div className="progress-bar">
              <div className="progress-fill" style={{ width: `${progress}%` }}></div>
            </div>
            <span className="progress-text">{progress}%</span>
          </div>
        )}
        <button type="submit" className={`scan-button neon-button ${isScanning ? 'pulsing' : ''}`}>
          {isScanning ? 'Stop Scan' : 'Start Trivy Scan'}
        </button>
      </form>
    </div>
  );
};

