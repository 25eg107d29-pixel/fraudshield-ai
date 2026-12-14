import { Download, FileUp, MapPin, Plus, Trash2 } from 'lucide-react';
import { useCallback, useEffect, useState, type ChangeEvent, type FormEvent } from 'react';
import { HorizontalDistributionBar, HourlyActivityChart } from '../components/Charts.tsx';
import { ConfirmDialog } from '../components/ConfirmDialog.tsx';
import {
  EmptyState,
  ErrorBanner,
  LoadingState,
  MetricCard,
  NoticeBanner,
  PageHeader,
  StatusBadge,
  safeJsonParse
} from '../components/UiPrimitives.tsx';
import { apiRequest, formatDateTime, formatMoney } from '../lib/api.ts';
import type { DeviceRecord, EvidenceRecord, LocationEventRecord } from '../types.ts';

const inputCls =
  'mt-1 w-full rounded-md border border-slate-300 bg-white px-3 py-2 text-sm text-slate-900 placeholder:text-slate-400 focus:border-blue-600 focus:outline-none dark:border-slate-700 dark:bg-slate-950 dark:text-slate-100 dark:placeholder:text-slate-500';
const labelCls = 'block text-xs font-medium text-slate-700 dark:text-slate-300';

export function EvidenceVaultPage() {
  const [items, setItems] = useState<EvidenceRecord[]>([]);
  const [loading, setLoading] = useState(true);
  const [title, setTitle] = useState('');
  const [fileName, setFileName] = useState('');
  const [mimeType, setMimeType] = useState('text/plain');
  const [contentBase64, setContentBase64] = useState('');
  const [sampleText, setSampleText] = useState('');
  const [busy, setBusy] = useState(false);
  const [deleting, setDeleting] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);
  const [deleteTarget, setDeleteTarget] = useState<EvidenceRecord | null>(null);

  const loadEvidence = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const res = await apiRequest<{ items: EvidenceRecord[] }>('/api/evidence');
      setItems(res.items);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Unable to load evidence vault.');
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    void loadEvidence();
  }, [loadEvidence]);

  function handleFilePick(e: ChangeEvent<HTMLInputElement>) {
    const file = e.target.files?.[0];
    if (!file) return;
    if (file.size > 5 * 1024 * 1024) {
      setError('Maximum upload size is 5 MB.');
      return;
    }
    setFileName(file.name);
    setMimeType(file.type || 'application/octet-stream');
    if (!title) setTitle(file.name);

    const reader = new FileReader();
    reader.onload = () => {
      const result = String(reader.result || '');
      const base64 = result.includes(',') ? result.split(',')[1] : result;
      setContentBase64(base64);
      setError(null);
    };
    reader.readAsDataURL(file);
  }

  async function handleUpload(e: FormEvent) {
    e.preventDefault();
    setBusy(true);
    setError(null);
    setNotice(null);
    try {
      let b64 = contentBase64;
      let fName = fileName;
      if (!b64 && sampleText.trim()) {
        b64 = btoa(unescape(encodeURIComponent(sampleText)));
        fName = fName || 'pasted-artifact.txt';
      }
      if (!b64) {
        throw new Error('Select a file or paste artifact text to analyze statically.');
      }

      await apiRequest('/api/evidence', {
        method: 'POST',
        body: JSON.stringify({
          title,
          fileName: fName,
          mimeType,
          contentBase64: b64
        })
      });
      setTitle('');
      setFileName('');
      setContentBase64('');
      setSampleText('');
      setNotice('Artifact hashed and stored statically in the Evidence Vault.');
      await loadEvidence();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Static upload failed.');
    } finally {
      setBusy(false);
    }
  }

  function downloadEvidenceManifest(ev: EvidenceRecord) {
    const blob = new Blob([JSON.stringify(ev, null, 2)], { type: 'application/json' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `${ev.file_name}.manifest.json`;
    a.click();
    URL.revokeObjectURL(url);
  }

  async function confirmDelete() {
    if (!deleteTarget) return;
    setDeleting(true);
    setError(null);
    try {
      await apiRequest(`/api/evidence/${deleteTarget.id}`, { method: 'DELETE' });
      setDeleteTarget(null);
      setNotice('Evidence artifact removed.');
      await loadEvidence();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Unable to delete evidence artifact.');
      setDeleteTarget(null);
    } finally {
      setDeleting(false);
    }
  }

  return (
    <div className="space-y-6">
      <PageHeader
        title="Evidence Vault (Static Custody)"
        subtitle="Files are analyzed purely statically in memory for SHA-256 integrity, magic-byte signatures, Shannon entropy, and embedded IOC strings. Uploaded files are never executed."
      />

      {notice && <NoticeBanner variant="success" message={notice} onDismiss={() => setNotice(null)} />}
      {error && <ErrorBanner message={error} onRetry={() => void loadEvidence()} onDismiss={() => setError(null)} />}

      <div className="grid grid-cols-1 gap-6 lg:grid-cols-12">
        <form
          onSubmit={handleUpload}
          className="rounded-lg border border-slate-200 bg-white p-6 space-y-4 lg:col-span-5 dark:border-slate-800 dark:bg-slate-900"
        >
          <div className="flex items-center gap-2">
            <FileUp className="h-4 w-4 text-blue-700 dark:text-blue-400" />
            <h2 className="text-base font-semibold text-slate-900 dark:text-slate-100">Ingest Evidence Artifact</h2>
          </div>

          <div>
            <label htmlFor="ev-title" className={labelCls}>
              Evidence Title *
            </label>
            <input
              id="ev-title"
              type="text"
              required
              value={title}
              onChange={(e) => setTitle(e.target.value)}
              className={inputCls}
              placeholder="Suspicious wire invoice header"
            />
          </div>

          <div>
            <label htmlFor="ev-file" className={labelCls}>
              Select File (Max 5 MB)
            </label>
            <input
              id="ev-file"
              type="file"
              onChange={handleFilePick}
              className="mt-1 block w-full text-xs text-slate-600 file:mr-3 file:rounded-md file:border file:border-slate-300 file:bg-slate-50 file:px-3 file:py-1.5 file:text-xs file:font-medium file:text-slate-700 hover:file:bg-slate-100 dark:text-slate-300 dark:file:border-slate-700 dark:file:bg-slate-800 dark:file:text-slate-200 dark:hover:file:bg-slate-700"
            />
            {fileName && <p className="mt-1 font-mono text-xs text-slate-500 dark:text-slate-400">Loaded: {fileName}</p>}
          </div>

          <div>
            <label htmlFor="ev-text" className={labelCls}>
              Or Paste Raw Email / Log Text
            </label>
            <textarea
              id="ev-text"
              rows={4}
              value={sampleText}
              onChange={(e) => setSampleText(e.target.value)}
              className={`${inputCls} font-mono text-xs`}
              placeholder="Paste raw headers, log lines, or suspicious script snippet for static hashing..."
            />
          </div>

          <button
            type="submit"
            disabled={busy}
            className="w-full rounded-md bg-blue-700 px-4 py-2.5 text-sm font-semibold text-white hover:bg-blue-800 disabled:bg-blue-400"
          >
            {busy ? 'Computing Hash & Inspecting...' : 'Hash & Store Statically'}
          </button>
        </form>

        <div className="space-y-4 lg:col-span-7">
          {loading ? (
            <LoadingState message="Loading evidence vault items..." />
          ) : items.length === 0 ? (
            <EmptyState
              title="No evidence artifacts stored yet"
              description="Upload a file or paste raw headers/logs on the left to compute static SHA-256 custody hashes."
            />
          ) : (
            items.map((ev) => {
              const findings = safeJsonParse<string[]>(ev.static_findings_json, []);
              const strings = safeJsonParse<string[]>(ev.extracted_strings_json, []);
              return (
                <div
                  key={ev.id}
                  className="rounded-lg border border-slate-200 bg-white p-5 space-y-3 dark:border-slate-800 dark:bg-slate-900"
                >
                  <div className="flex items-start justify-between gap-4">
                    <div>
                      <div className="flex flex-wrap items-center gap-2">
                        <StatusBadge status={ev.integrity_status} />
                        <span className="font-mono text-xs text-slate-500 dark:text-slate-400">
                          {ev.detected_format} · {ev.file_size} bytes · Entropy {ev.entropy_score}/8.00
                        </span>
                      </div>
                      <h3 className="mt-1.5 text-base font-semibold text-slate-900 dark:text-slate-100">{ev.title}</h3>
                      <p className="font-mono text-xs text-slate-500 dark:text-slate-400">
                        {ev.file_name} · {formatDateTime(ev.created_at)}
                      </p>
                    </div>
                    <div className="flex items-center gap-2 shrink-0">
                      <button
                        type="button"
                        onClick={() => downloadEvidenceManifest(ev)}
                        className="rounded border border-slate-300 p-1.5 text-slate-600 hover:bg-slate-50 dark:border-slate-700 dark:text-slate-300 dark:hover:bg-slate-800"
                        title="Download Integrity Manifest JSON"
                        aria-label={`Download manifest for ${ev.title}`}
                      >
                        <Download className="h-4 w-4" />
                      </button>
                      <button
                        type="button"
                        onClick={() => setDeleteTarget(ev)}
                        className="rounded border border-slate-200 p-1.5 text-slate-400 hover:text-red-700 dark:border-slate-700 dark:hover:text-red-400"
                        title="Delete Evidence"
                        aria-label={`Delete evidence ${ev.title}`}
                      >
                        <Trash2 className="h-4 w-4" />
                      </button>
                    </div>
                  </div>

                  <div className="rounded border border-slate-200 bg-slate-50 px-3 py-2 font-mono text-[11px] text-slate-700 break-all dark:border-slate-700 dark:bg-slate-950 dark:text-slate-300">
                    SHA-256: {ev.sha256_hash}
                    <br />
                    Magic Bytes: {ev.magic_bytes_hex || 'N/A'}
                  </div>

                  <div className="text-xs text-slate-700 space-y-1 dark:text-slate-300">
                    {findings.map((f, idx) => (
                      <p key={idx}>• {f}</p>
                    ))}
                  </div>

                  {strings.length > 0 && (
                    <div>
                      <p className="text-[11px] font-semibold text-slate-500 dark:text-slate-400">
                        Extracted Static IOCs ({strings.length})
                      </p>
                      <p className="mt-1 font-mono text-[11px] text-slate-600 break-all dark:text-slate-300">
                        {strings.join(' · ')}
                      </p>
                    </div>
                  )}
                </div>
              );
            })
          )}
        </div>
      </div>

      <ConfirmDialog
        open={Boolean(deleteTarget)}
        title="Delete Evidence Artifact?"
        description={`Remove "${deleteTarget?.title}" (${deleteTarget?.file_name}) from the Evidence Vault? This action is logged.`}
        confirmLabel="Delete Evidence"
        busy={deleting}
        onConfirm={() => void confirmDelete()}
        onCancel={() => setDeleteTarget(null)}
      />
    </div>
  );
}

export function LocationIntelPage() {
  const [events, setEvents] = useState<LocationEventRecord[]>([]);
  const [loading, setLoading] = useState(true);
  const [city, setCity] = useState('London');
  const [country, setCountry] = useState('United Kingdom');
  const [lat, setLat] = useState('51.5072');
  const [lng, setLng] = useState('-0.1276');
  const [ipAddress, setIpAddress] = useState('198.51.100.88');
  const [hoursSinceLast, setHoursSinceLast] = useState('1.5');
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);

  const load = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const res = await apiRequest<{ items: LocationEventRecord[] }>('/api/locations');
      setEvents(res.items);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Unable to load location checkpoints.');
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    void load();
  }, [load]);

  async function handleLog(e: FormEvent) {
    e.preventDefault();
    setBusy(true);
    setError(null);
    setNotice(null);
    try {
      const res = await apiRequest<{ impossibleTravel?: boolean; velocityKmh?: number }>('/api/locations', {
        method: 'POST',
        body: JSON.stringify({
          city,
          country,
          lat: Number(lat),
          lng: Number(lng),
          ipAddress,
          hoursSinceLast: Number(hoursSinceLast)
        })
      });
      setNotice(
        res.impossibleTravel
          ? `Checkpoint logged: Impossible travel flagged (${Math.round(res.velocityKmh || 0).toLocaleString()} km/h).`
          : 'Location checkpoint recorded.'
      );
      await load();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to log location checkpoint.');
    } finally {
      setBusy(false);
    }
  }

  const mapW = 720;
  const mapH = 320;
  const project = (la: number, ln: number) => ({
    x: ((ln + 180) / 360) * mapW,
    y: ((90 - la) / 180) * mapH
  });

  return (
    <div className="space-y-6">
      <PageHeader
        title="Location Intelligence & Impossible Travel"
        subtitle="Computes Haversine geodesic distance and travel velocity across persisted login/transaction coordinates. Velocities > 900 km/h trigger alerts."
      />

      {notice && <NoticeBanner variant="info" message={notice} onDismiss={() => setNotice(null)} />}
      {error && <ErrorBanner message={error} onRetry={() => void load()} onDismiss={() => setError(null)} />}

      <div className="grid grid-cols-1 gap-6 lg:grid-cols-12">
        <div className="rounded-lg border border-slate-200 bg-white p-5 lg:col-span-8 dark:border-slate-800 dark:bg-slate-900">
          <h2 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
            Coordinate Corridor Map (SQLite Location Checkpoints)
          </h2>
          <div className="mt-3 overflow-hidden rounded-md border border-slate-200 bg-slate-950 dark:border-slate-800">
            <svg viewBox={`0 0 ${mapW} ${mapH}`} className="w-full" role="img" aria-label="Global coordinate corridor map">
              {[-120, -60, 0, 60, 120].map((lon) => {
                const x = ((lon + 180) / 360) * mapW;
                return <line key={lon} x1={x} y1={0} x2={x} y2={mapH} stroke="#1e293b" strokeWidth="1" />;
              })}
              {[-45, 0, 45].map((la) => {
                const y = ((90 - la) / 180) * mapH;
                return <line key={la} x1={0} y1={y} x2={mapW} y2={y} stroke="#1e293b" strokeWidth="1" />;
              })}

              {events.slice(0, -1).map((ev, idx) => {
                const next = events[idx + 1];
                const p1 = project(ev.lat, ev.lng);
                const p2 = project(next.lat, next.lng);
                return (
                  <line
                    key={`${ev.id}-${next.id}`}
                    x1={p1.x}
                    y1={p1.y}
                    x2={p2.x}
                    y2={p2.y}
                    stroke={ev.impossible_travel ? '#ef4444' : '#3b82f6'}
                    strokeWidth="1.8"
                    strokeDasharray={ev.impossible_travel ? '4 3' : undefined}
                  />
                );
              })}

              {events.map((ev) => {
                const p = project(ev.lat, ev.lng);
                return (
                  <g key={ev.id}>
                    <circle
                      cx={p.x}
                      cy={p.y}
                      r="6"
                      fill={ev.impossible_travel ? '#dc2626' : '#2563eb'}
                      stroke="#ffffff"
                      strokeWidth="1.5"
                    />
                    <text x={p.x + 9} y={p.y + 4} className="fill-slate-200 text-[10px] font-mono">
                      {ev.city}
                    </text>
                  </g>
                );
              })}
            </svg>
          </div>
        </div>

        <form
          onSubmit={handleLog}
          className="rounded-lg border border-slate-200 bg-white p-5 space-y-3 lg:col-span-4 dark:border-slate-800 dark:bg-slate-900"
        >
          <div className="flex items-center gap-2">
            <MapPin className="h-4 w-4 text-blue-700 dark:text-blue-400" />
            <h2 className="text-sm font-semibold text-slate-900 dark:text-slate-100">Check Location Velocity</h2>
          </div>
          <div className="grid grid-cols-2 gap-2">
            <div>
              <label htmlFor="loc-city" className={labelCls}>
                City
              </label>
              <input
                id="loc-city"
                type="text"
                required
                value={city}
                onChange={(e) => setCity(e.target.value)}
                className={inputCls}
              />
            </div>
            <div>
              <label htmlFor="loc-country" className={labelCls}>
                Country
              </label>
              <input
                id="loc-country"
                type="text"
                required
                value={country}
                onChange={(e) => setCountry(e.target.value)}
                className={inputCls}
              />
            </div>
          </div>
          <div className="grid grid-cols-2 gap-2">
            <div>
              <label htmlFor="loc-lat" className={labelCls}>
                Latitude
              </label>
              <input
                id="loc-lat"
                type="number"
                step="any"
                min={-90}
                max={90}
                required
                value={lat}
                onChange={(e) => setLat(e.target.value)}
                className={`${inputCls} font-mono`}
              />
            </div>
            <div>
              <label htmlFor="loc-lng" className={labelCls}>
                Longitude
              </label>
              <input
                id="loc-lng"
                type="number"
                step="any"
                min={-180}
                max={180}
                required
                value={lng}
                onChange={(e) => setLng(e.target.value)}
                className={`${inputCls} font-mono`}
              />
            </div>
          </div>
          <div className="grid grid-cols-2 gap-2">
            <div>
              <label htmlFor="loc-ip" className={labelCls}>
                IP Address
              </label>
              <input
                id="loc-ip"
                type="text"
                value={ipAddress}
                onChange={(e) => setIpAddress(e.target.value)}
                className={`${inputCls} font-mono`}
              />
            </div>
            <div>
              <label htmlFor="loc-hours" className={labelCls}>
                Hours Elapsed
              </label>
              <input
                id="loc-hours"
                type="number"
                step="0.1"
                min="0.1"
                max="10000"
                value={hoursSinceLast}
                onChange={(e) => setHoursSinceLast(e.target.value)}
                className={`${inputCls} font-mono`}
              />
            </div>
          </div>
          <button
            type="submit"
            disabled={busy}
            className="w-full rounded-md bg-blue-700 px-4 py-2 text-xs font-semibold text-white hover:bg-blue-800 disabled:bg-blue-400"
          >
            {busy ? 'Computing...' : 'Record & Compute Velocity'}
          </button>
        </form>
      </div>

      {loading ? (
        <LoadingState message="Loading location checkpoints..." />
      ) : events.length === 0 ? (
        <EmptyState
          title="No location checkpoints recorded yet"
          description="Submit a location coordinate pair above to compute geodesic velocity."
        />
      ) : (
        <div className="overflow-x-auto rounded-lg border border-slate-200 bg-white dark:border-slate-800 dark:bg-slate-900">
          <table className="w-full text-left text-sm">
            <thead className="border-b border-slate-200 bg-slate-50 text-xs font-semibold text-slate-600 dark:border-slate-800 dark:bg-slate-950/60 dark:text-slate-300">
              <tr>
                <th className="px-4 py-3">Location</th>
                <th className="px-4 py-3">Coordinates</th>
                <th className="px-4 py-3">IP Address</th>
                <th className="px-4 py-3 text-right">Computed Velocity</th>
                <th className="px-4 py-3">Recorded</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-200 dark:divide-slate-800">
              {events.map((ev) => (
                <tr key={ev.id} className="hover:bg-slate-50/60 dark:hover:bg-slate-800/40">
                  <td className="px-4 py-3 font-medium text-slate-900 dark:text-slate-100">
                    {ev.city}, {ev.country}
                  </td>
                  <td className="px-4 py-3 font-mono text-xs text-slate-600 tabular-nums dark:text-slate-300">
                    {ev.lat.toFixed(4)}, {ev.lng.toFixed(4)}
                  </td>
                  <td className="px-4 py-3 font-mono text-xs text-slate-600 dark:text-slate-300">{ev.ip_address}</td>
                  <td
                    className={`px-4 py-3 text-right font-mono text-xs tabular-nums ${
                      ev.impossible_travel
                        ? 'text-red-700 font-semibold dark:text-red-400'
                        : 'text-slate-700 dark:text-slate-300'
                    }`}
                  >
                    {ev.velocity_kmh.toLocaleString()} km/h {ev.impossible_travel ? '· IMPOSSIBLE TRAVEL' : ''}
                  </td>
                  <td className="px-4 py-3 text-xs text-slate-500 dark:text-slate-400">{formatDateTime(ev.recorded_at)}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </div>
  );
}

export function DeviceMonitoringPage() {
  const [devices, setDevices] = useState<DeviceRecord[]>([]);
  const [loading, setLoading] = useState(true);
  const [deviceName, setDeviceName] = useState('');
  const [deviceType, setDeviceType] = useState('Desktop');
  const [os, setOs] = useState('Windows 11');
  const [browser, setBrowser] = useState('Chrome 131');
  const [location, setLocation] = useState('Seattle, US');
  const [confirmDev, setConfirmDev] = useState<{ dev: DeviceRecord; nextStatus: 'TRUSTED' | 'QUARANTINED' | 'REVOKED' } | null>(null);
  const [adding, setAdding] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);

  const load = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const res = await apiRequest<{ items: DeviceRecord[] }>('/api/devices');
      setDevices(res.items);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Unable to load devices.');
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    void load();
  }, [load]);

  async function addDevice(e: FormEvent) {
    e.preventDefault();
    setAdding(true);
    setError(null);
    setNotice(null);
    try {
      await apiRequest('/api/devices', {
        method: 'POST',
        body: JSON.stringify({ deviceName, deviceType, os, browser, location })
      });
      setDeviceName('');
      setNotice('Device fingerprint registered and evaluated.');
      await load();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to register device.');
    } finally {
      setAdding(false);
    }
  }

  async function applyStatus() {
    if (!confirmDev) return;
    setBusy(true);
    setError(null);
    try {
      await apiRequest(`/api/devices/${confirmDev.dev.id}`, {
        method: 'PATCH',
        body: JSON.stringify({ trustStatus: confirmDev.nextStatus })
      });
      setNotice(`Device "${confirmDev.dev.device_name}" updated to ${confirmDev.nextStatus}.`);
      setConfirmDev(null);
      await load();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Unable to update device status.');
      setConfirmDev(null);
    } finally {
      setBusy(false);
    }
  }

  return (
    <div className="space-y-6">
      <PageHeader
        title="Device Monitoring & Trust Posture"
        subtitle="Inspect endpoint fingerprints and trust states. Quarantining or revoking a device elevates transaction risk rules automatically and requires confirmation."
      />

      {notice && <NoticeBanner variant="success" message={notice} onDismiss={() => setNotice(null)} />}
      {error && <ErrorBanner message={error} onRetry={() => void load()} onDismiss={() => setError(null)} />}

      <form
        onSubmit={addDevice}
        className="grid grid-cols-1 gap-3 rounded-lg border border-slate-200 bg-white p-4 sm:grid-cols-6 dark:border-slate-800 dark:bg-slate-900"
      >
        <input
          type="text"
          required
          aria-label="Device label"
          value={deviceName}
          onChange={(e) => setDeviceName(e.target.value)}
          placeholder="Register device label..."
          className="rounded border border-slate-300 bg-white px-3 py-2 text-xs text-slate-900 placeholder:text-slate-400 sm:col-span-2 dark:border-slate-700 dark:bg-slate-950 dark:text-slate-100"
        />
        <select
          aria-label="Device type"
          value={deviceType}
          onChange={(e) => setDeviceType(e.target.value)}
          className="rounded border border-slate-300 bg-white px-2.5 py-2 text-xs text-slate-900 dark:border-slate-700 dark:bg-slate-950 dark:text-slate-100"
        >
          <option value="Desktop">Desktop</option>
          <option value="Mobile">Mobile</option>
          <option value="Server/VM">Server/VM</option>
        </select>
        <input
          type="text"
          aria-label="Operating system"
          value={os}
          onChange={(e) => setOs(e.target.value)}
          placeholder="OS"
          className="rounded border border-slate-300 bg-white px-2.5 py-2 text-xs text-slate-900 dark:border-slate-700 dark:bg-slate-950 dark:text-slate-100"
        />
        <input
          type="text"
          aria-label="Browser"
          value={browser}
          onChange={(e) => setBrowser(e.target.value)}
          placeholder="Browser"
          className="rounded border border-slate-300 bg-white px-2.5 py-2 text-xs text-slate-900 dark:border-slate-700 dark:bg-slate-950 dark:text-slate-100"
        />
        <button
          type="submit"
          disabled={adding}
          className="inline-flex items-center justify-center gap-1 rounded bg-blue-700 px-3 py-2 text-xs font-semibold text-white hover:bg-blue-800 disabled:bg-blue-400"
        >
          <Plus className="h-3.5 w-3.5" />
          {adding ? 'Checking...' : 'Check Device'}
        </button>
      </form>

      {loading ? (
        <LoadingState message="Loading monitored devices..." />
      ) : devices.length === 0 ? (
        <EmptyState
          title="No devices registered"
          description="Register an endpoint label above to evaluate device fingerprint trust posture."
        />
      ) : (
        <div className="grid grid-cols-1 gap-4 md:grid-cols-2">
          {devices.map((d) => (
            <div
              key={d.id}
              className="rounded-lg border border-slate-200 bg-white p-5 space-y-3 dark:border-slate-800 dark:bg-slate-900"
            >
              <div className="flex items-start justify-between gap-3">
                <div>
                  <p className="font-mono text-xs text-slate-500 dark:text-slate-400">
                    {d.fingerprint} · {d.device_type} · {d.location}
                  </p>
                  <h3 className="mt-1 text-base font-semibold text-slate-900 dark:text-slate-100">{d.device_name}</h3>
                  <p className="text-xs text-slate-600 dark:text-slate-300">
                    {d.os} · {d.browser} · IP {d.ip_address}
                  </p>
                </div>
                <div className="text-right space-y-1 shrink-0">
                  <StatusBadge status={d.trust_status} />
                  <p className="font-mono text-[11px] text-slate-500 dark:text-slate-400">{d.risk_score}/100</p>
                </div>
              </div>

              <div className="flex flex-wrap items-center justify-between gap-2 border-t border-slate-100 pt-3 dark:border-slate-800">
                <span className="text-xs text-slate-400 dark:text-slate-500">Seen {formatDateTime(d.last_seen_at)}</span>
                <div className="flex gap-2">
                  {d.trust_status !== 'TRUSTED' && (
                    <button
                      type="button"
                      onClick={() => setConfirmDev({ dev: d, nextStatus: 'TRUSTED' })}
                      className="rounded border border-emerald-300 px-2.5 py-1 text-xs font-medium text-emerald-700 hover:bg-emerald-50 dark:border-emerald-800 dark:text-emerald-300 dark:hover:bg-emerald-950/60"
                    >
                      Mark Trusted
                    </button>
                  )}
                  {d.trust_status !== 'QUARANTINED' && (
                    <button
                      type="button"
                      onClick={() => setConfirmDev({ dev: d, nextStatus: 'QUARANTINED' })}
                      className="rounded border border-red-300 bg-red-50 px-2.5 py-1 text-xs font-medium text-red-700 hover:bg-red-100 dark:border-red-900 dark:bg-red-950/60 dark:text-red-300 dark:hover:bg-red-950"
                    >
                      Quarantine
                    </button>
                  )}
                  {d.trust_status !== 'REVOKED' && (
                    <button
                      type="button"
                      onClick={() => setConfirmDev({ dev: d, nextStatus: 'REVOKED' })}
                      className="rounded bg-red-700 px-2.5 py-1 text-xs font-medium text-white hover:bg-red-800"
                    >
                      Revoke
                    </button>
                  )}
                </div>
              </div>
            </div>
          ))}
        </div>
      )}

      <ConfirmDialog
        open={Boolean(confirmDev)}
        title={`Set Device "${confirmDev?.dev.device_name}" to ${confirmDev?.nextStatus}?`}
        description="Changing device trust status directly affects transaction rule evaluation and records an audit log entry."
        confirmLabel={`Confirm ${confirmDev?.nextStatus}`}
        variant={confirmDev?.nextStatus === 'TRUSTED' ? 'primary' : 'danger'}
        busy={busy}
        onConfirm={() => void applyStatus()}
        onCancel={() => setConfirmDev(null)}
      />
    </div>
  );
}

interface BehavioralPayload {
  baseline: { transactionCount: number; avgAmount: number; stdDev: number; outlierThreshold: number };
  channels: Array<{ channel: string; count: number }>;
  hourlyDistribution: Array<{ hour: number; count: number }>;
  outliers: Array<{ merchant: string; amount: number; zScore: number; occurredAt: string }>;
}

export function BehavioralAnalysisPage() {
  const [data, setData] = useState<BehavioralPayload | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  const loadBehavioral = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const res = await apiRequest<BehavioralPayload>('/api/behavioral');
      setData(res);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Unable to load behavioral analysis.');
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    void loadBehavioral();
  }, [loadBehavioral]);

  if (loading) {
    return <LoadingState message="Computing behavioral baseline..." />;
  }

  if (error || !data) {
    return (
      <div className="space-y-4">
        <PageHeader title="Behavioral Baseline & Anomaly Analysis" />
        <ErrorBanner message={error || 'Behavioral baseline data unavailable.'} onRetry={() => void loadBehavioral()} />
      </div>
    );
  }

  return (
    <div className="space-y-6">
      <PageHeader
        title="Behavioral Baseline & Anomaly Analysis"
        subtitle="Statistical spend baseline, channel habits, 24-hour UTC execution cadence, and standard-deviation outliers computed from SQLite transactions."
      />

      <div className="grid grid-cols-1 gap-4 sm:grid-cols-2 lg:grid-cols-4">
        <MetricCard label="Evaluated Transactions" value={data.baseline.transactionCount} />
        <MetricCard label="Mean Spend" value={formatMoney(data.baseline.avgAmount)} />
        <MetricCard label="Std Deviation (σ)" value={formatMoney(data.baseline.stdDev)} />
        <MetricCard label="1.5σ Outlier Threshold" value={formatMoney(data.baseline.outlierThreshold)} tone="amber" />
      </div>

      <div className="grid grid-cols-1 gap-6 lg:grid-cols-12">
        <div className="rounded-lg border border-slate-200 bg-white p-6 lg:col-span-7 dark:border-slate-800 dark:bg-slate-900">
          <h2 className="text-base font-semibold text-slate-900 dark:text-slate-100">24-Hour UTC Activity Cadence</h2>
          <p className="text-xs text-slate-500 dark:text-slate-400">
            Amber bars indicate off-hour UTC window (00:00–04:59 UTC)
          </p>
          <div className="mt-4">
            <HourlyActivityChart data={data.hourlyDistribution} />
          </div>
        </div>

        <div className="rounded-lg border border-slate-200 bg-white p-6 lg:col-span-5 dark:border-slate-800 dark:bg-slate-900">
          <h2 className="text-base font-semibold text-slate-900 dark:text-slate-100">Channel Utilization</h2>
          <p className="text-xs text-slate-500 dark:text-slate-400">Observed distribution across transaction rails</p>
          <div className="mt-4">
            {data.channels.length === 0 ? (
              <p className="text-xs text-slate-500 dark:text-slate-400">No channel telemetry recorded yet.</p>
            ) : (
              <HorizontalDistributionBar
                items={data.channels.map((c) => ({ label: c.channel, count: c.count, colorClass: 'bg-blue-700 dark:bg-blue-500' }))}
              />
            )}
          </div>
        </div>
      </div>

      <div className="rounded-lg border border-slate-200 bg-white dark:border-slate-800 dark:bg-slate-900">
        <div className="border-b border-slate-200 px-6 py-4 dark:border-slate-800">
          <h2 className="text-base font-semibold text-slate-900 dark:text-slate-100">
            Statistical Spend Outliers (Z-Score ≥ 1.20)
          </h2>
        </div>
        {data.outliers.length === 0 ? (
          <div className="p-6">
            <EmptyState
              title="No statistical outliers detected"
              description="No persisted transactions exceed 1.20 standard deviations above mean spend."
            />
          </div>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-left text-sm">
              <thead className="border-b border-slate-200 bg-slate-50 text-xs font-semibold text-slate-600 dark:border-slate-800 dark:bg-slate-950/60 dark:text-slate-300">
                <tr>
                  <th className="px-6 py-3">Merchant</th>
                  <th className="px-6 py-3 text-right">Amount</th>
                  <th className="px-6 py-3 text-right">Z-Score</th>
                  <th className="px-6 py-3">Occurred</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-200 dark:divide-slate-800">
                {data.outliers.map((o, idx) => (
                  <tr key={idx}>
                    <td className="px-6 py-3 font-medium text-slate-900 dark:text-slate-100">{o.merchant}</td>
                    <td className="px-6 py-3 text-right font-mono tabular-nums text-slate-900 dark:text-slate-100">
                      {formatMoney(o.amount)}
                    </td>
                    <td className="px-6 py-3 text-right font-mono text-amber-700 font-semibold tabular-nums dark:text-amber-400">
                      +{o.zScore}σ
                    </td>
                    <td className="px-6 py-3 text-xs text-slate-500 dark:text-slate-400">{formatDateTime(o.occurredAt)}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>
    </div>
  );
}
