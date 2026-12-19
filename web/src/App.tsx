import React, { useMemo, useRef, useState } from "react";
import {
  AlertTriangle,
  Check,
  CheckCircle2,
  Copy,
  Download,
  FileCheck2,
  FileSearch,
  Github,
  KeyRound,
  Lock,
  RefreshCw,
  Shield,
  ShieldAlert,
  ShieldCheck,
  Sparkles,
  Upload,
} from "lucide-react";

import {
  type BrowserAuditReport,
  type DetectedEntityItem,
  type ParsedPdfState,
  type RedactionStyle,
  analyzeParsedPdf,
  auditPdfInBrowser,
  createDemoContractPdf,
  exportRedactedPdf,
  parsePdfFile,
} from "./lib/pdfProcessor";
import { TokenVault } from "./lib/vault";

type ActiveTab = "sanitize" | "restore" | "audit";

function triggerDownload(blob: Blob, filename: string): void {
  const url = URL.createObjectURL(blob);
  const a = document.createElement("a");
  a.href = url;
  a.download = filename;
  a.click();
  URL.revokeObjectURL(url);
}

function renderHighlightedTokens(text: string): React.ReactNode {
  const parts = text.split(/(\[[A-Z_]+_\d+\])/g);
  return parts.map((part, i) =>
    /^\[[A-Z_]+_\d+\]$/.test(part) ? (
      <span key={i} className="hl-token">
        {part}
      </span>
    ) : (
      <React.Fragment key={i}>{part}</React.Fragment>
    )
  );
}

export default function App() {
  const [tab, setTab] = useState<ActiveTab>("sanitize");

  // Sanitize state
  const [parsed, setParsed] = useState<ParsedPdfState | null>(null);
  const [entities, setEntities] = useState<DetectedEntityItem[]>([]);
  const [activeVault, setActiveVault] = useState<TokenVault | null>(null);
  const [includeAmounts, setIncludeAmounts] = useState(true);
  const [style, setStyle] = useState<RedactionStyle>("token");
  const [customRedactInput, setCustomRedactInput] = useState("");
  const [vaultPassphrase, setVaultPassphrase] = useState("");
  const [busy, setBusy] = useState(false);
  const [copied, setCopied] = useState(false);
  const [statusMsg, setStatusMsg] = useState<string | null>(null);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);
  const [dragging, setDragging] = useState(false);

  // Restore state
  const [aiReplyInput, setAiReplyInput] = useState("");
  const [restorePassphrase, setRestorePassphrase] = useState("");
  const [restoredOutput, setRestoredOutput] = useState("");
  const [restoredCount, setRestoredCount] = useState<number | null>(null);
  const [restoreError, setRestoreError] = useState<string | null>(null);
  const [copiedRestored, setCopiedRestored] = useState(false);

  // Audit state
  const [auditReport, setAuditReport] = useState<BrowserAuditReport | null>(null);
  const [auditBusy, setAuditBusy] = useState(false);

  const fileInputRef = useRef<HTMLInputElement>(null);
  const auditInputRef = useRef<HTMLInputElement>(null);
  const vaultInputRef = useRef<HTMLInputElement>(null);

  const runAnalysis = (
    pdfState: ParsedPdfState,
    opts?: { amounts?: boolean; customStr?: string }
  ) => {
    const useAmounts = opts?.amounts ?? includeAmounts;
    const customRaw = opts?.customStr ?? customRedactInput;
    const alwaysRedact = customRaw
      .split(",")
      .map((s) => s.trim())
      .filter(Boolean);

    const result = analyzeParsedPdf(pdfState, {
      includeAmounts: useAmounts,
      alwaysRedact,
    });
    setEntities(result.entities);
    setActiveVault(result.vault);
  };

  const handleLoadPdfBytes = async (name: string, bytes: Uint8Array) => {
    setBusy(true);
    setErrorMsg(null);
    setStatusMsg(null);
    try {
      const state = await parsePdfFile(name, bytes);
      setParsed(state);
      runAnalysis(state);
      setStatusMsg(
        `Parsed ${state.pageCount} page(s) 100% locally in your browser (0 bytes sent).`
      );
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : "Failed to parse PDF file.");
    } finally {
      setBusy(false);
    }
  };

  const handleFileSelected = async (file: File | undefined) => {
    if (!file) return;
    const buf = await file.arrayBuffer();
    await handleLoadPdfBytes(file.name, new Uint8Array(buf));
  };

  const handleLoadDemoContract = async () => {
    const bytes = await createDemoContractPdf(false);
    await handleLoadPdfBytes("sample_contract.pdf", bytes);
    setAiReplyInput(
      "Review Summary:\n1. [PERSON_1] (FIN [AZ_FIN_1], VOEN [AZ_VOEN_1]) is the contracting party.\n2. Payment of [AMOUNT_1] must be wired to [IBAN_1].\n3. Send signed invoice to [EMAIL_1] or call [PHONE_1]."
    );
  };

  // Recompute sanitized prompt text whenever entity toggles change
  const sanitizedPrompt = useMemo(() => {
    if (!parsed) return "";
    let text = parsed.pageTexts.join("\n\n");
    const enabled = entities
      .filter((e) => e.enabled)
      .sort((a, b) => b.value.length - a.value.length);
    for (const ent of enabled) {
      text = text.split(ent.value).join(ent.token);
    }
    return text;
  }, [parsed, entities]);

  const toggleEntity = (id: string) => {
    setEntities((prev) =>
      prev.map((item) => (item.id === id ? { ...item, enabled: !item.enabled } : item))
    );
  };

  const handleToggleAmounts = (checked: boolean) => {
    setIncludeAmounts(checked);
    if (parsed) runAnalysis(parsed, { amounts: checked });
  };

  const handleApplyCustom = () => {
    if (parsed) runAnalysis(parsed, { customStr: customRedactInput });
  };

  const handleCopyPrompt = async () => {
    if (!sanitizedPrompt) return;
    await navigator.clipboard.writeText(sanitizedPrompt);
    setCopied(true);
    setTimeout(() => setCopied(false), 1800);
  };

  const handleDownloadRedactedPdf = async () => {
    if (!parsed) return;
    setBusy(true);
    setErrorMsg(null);
    try {
      const pdfBytes = await exportRedactedPdf(parsed, entities, style);
      const safeName = parsed.fileName.replace(/\.pdf$/i, "") + ".safe.pdf";
      triggerDownload(new Blob([pdfBytes as BlobPart], { type: "application/pdf" }), safeName);
      setStatusMsg(
        `Exported ${safeName} (flattened zero-leak pages, all PDF metadata stripped).`
      );
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : "Failed to export redacted PDF.");
    } finally {
      setBusy(false);
    }
  };

  const handleDownloadVault = async () => {
    if (!parsed) return;
    const vault = new TokenVault();
    for (const ent of entities.filter((e) => e.enabled)) {
      vault.register(ent.entityType, ent.value);
    }
    const json = await vault.exportJson(vaultPassphrase || undefined);
    const name = parsed.fileName.replace(/\.pdf$/i, "") + ".veil";
    triggerDownload(new Blob([json], { type: "application/json" }), name);
    setStatusMsg(
      vaultPassphrase
        ? `Saved AES-256-GCM encrypted vault (${name}) — compatible with VeilPDF Python CLI.`
        : `Saved local vault (${name}). Add a passphrase for AES-256-GCM encryption.`
    );
  };

  const handleUploadVaultFile = async (file: File | undefined) => {
    if (!file) return;
    setRestoreError(null);
    try {
      const text = await file.text();
      const loaded = await TokenVault.importJson(text, restorePassphrase || undefined);
      setActiveVault(loaded);
      setStatusMsg(`Loaded ${loaded.size} vaulted token(s) from ${file.name}.`);
    } catch (err) {
      setRestoreError(err instanceof Error ? err.message : "Failed to unlock .veil vault.");
    }
  };

  const handleRestoreNow = () => {
    setRestoreError(null);
    if (!activeVault || activeVault.size === 0) {
      setRestoreError("No active vault loaded. Sanitize a PDF first or upload a .veil file.");
      return;
    }
    const { restored, count } = activeVault.restoreText(aiReplyInput);
    setRestoredOutput(restored);
    setRestoredCount(count);
  };

  const handleRunAuditBytes = async (name: string, bytes: Uint8Array) => {
    setAuditBusy(true);
    setErrorMsg(null);
    try {
      const report = await auditPdfInBrowser(name, bytes);
      setAuditReport(report);
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : "Audit failed.");
    } finally {
      setAuditBusy(false);
    }
  };

  const handleAuditFileSelected = async (file: File | undefined) => {
    if (!file) return;
    const buf = await file.arrayBuffer();
    await handleRunAuditBytes(file.name, new Uint8Array(buf));
  };

  const handleLoadFakeTrapAudit = async () => {
    const trapBytes = await createDemoContractPdf(true);
    await handleRunAuditBytes("badly_redacted_contract.pdf", trapBytes);
  };

  const enabledCount = entities.filter((e) => e.enabled).length;

  return (
    <div className="app-shell">
      <header className="topbar">
        <div className="brand">
          <div className="brand-icon">
            <Shield size={22} />
          </div>
          <div>
            <h1>VeilPDF</h1>
            <p>Local PDF Sanitizer, Leak Auditor & Reversible AI Vault</p>
          </div>
        </div>
        <div className="topbar-right">
          <span className="pill-offline" title="Verify in DevTools -> Network tab">
            <span className="pulse-dot" />
            100% Offline · 0 Outbound Bytes
          </span>
          <a
            className="gh-link"
            href="https://github.com/serxan22/veilpdf"
            target="_blank"
            rel="noreferrer"
          >
            <Github size={16} />
            GitHub
          </a>
        </div>
      </header>

      <nav className="tabs">
        <button
          className={`tab-btn ${tab === "sanitize" ? "active" : ""}`}
          onClick={() => setTab("sanitize")}
        >
          <ShieldCheck size={17} />
          1. Sanitize & Safe Prompt
        </button>
        <button
          className={`tab-btn ${tab === "restore" ? "active" : ""}`}
          onClick={() => setTab("restore")}
        >
          <RefreshCw size={17} />
          2. Restore AI Reply
          {activeVault && activeVault.size > 0 && (
            <span className="token-badge">{activeVault.size}</span>
          )}
        </button>
        <button
          className={`tab-btn ${tab === "audit" ? "active" : ""}`}
          onClick={() => setTab("audit")}
        >
          <FileSearch size={17} />
          3. Fake-Redaction Leak Auditor
        </button>
      </nav>

      {/* TAB 1: SANITIZE */}
      {tab === "sanitize" && (
        <section>
          <div
            className={`dropzone ${dragging ? "dragging" : ""}`}
            onClick={() => fileInputRef.current?.click()}
            onDragOver={(e) => {
              e.preventDefault();
              setDragging(true);
            }}
            onDragLeave={() => setDragging(false)}
            onDrop={(e) => {
              e.preventDefault();
              setDragging(false);
              void handleFileSelected(e.dataTransfer.files?.[0]);
            }}
          >
            <Upload size={28} color="#38bdf8" />
            <h2>Drop any PDF contract, bank statement, or CV here</h2>
            <p>
              Everything executes locally inside your browser. Open DevTools → Network tab to
              verify 0 bytes leave your device.
            </p>
            <input
              ref={fileInputRef}
              type="file"
              accept="application/pdf"
              hidden
              onChange={(e) => void handleFileSelected(e.target.files?.[0])}
            />
            <div className="demo-actions" onClick={(e) => e.stopPropagation()}>
              <button className="btn btn-primary" onClick={() => void handleLoadDemoContract()}>
                <Sparkles size={15} />
                Load Sample Contract
              </button>
            </div>
          </div>

          {statusMsg && <div className="status-toast">{statusMsg}</div>}
          {errorMsg && <div className="error-toast">{errorMsg}</div>}

          {parsed && (
            <div className="grid-2">
              {/* Left Sidebar: Controls & Detected Entities */}
              <div className="card">
                <div className="card-header">
                  <h3 className="card-title">
                    <Lock size={16} color="#38bdf8" />
                    Detected PII ({enabledCount}/{entities.length})
                  </h3>
                  <span className="entity-val">{parsed.fileName}</span>
                </div>

                <div className="control-row">
                  <span>Include currency amounts</span>
                  <input
                    type="checkbox"
                    checked={includeAmounts}
                    onChange={(e) => handleToggleAmounts(e.target.checked)}
                  />
                </div>

                <div className="control-row">
                  <span>PDF redaction style</span>
                  <select
                    className="input-field"
                    style={{ width: "auto", padding: "5px 8px" }}
                    value={style}
                    onChange={(e) => setStyle(e.target.value as RedactionStyle)}
                  >
                    <option value="token">[TOKEN] Pill</option>
                    <option value="black">Solid Black</option>
                  </select>
                </div>

                <div style={{ marginTop: 10 }}>
                  <label style={{ fontSize: "0.78rem", color: "#94a3b8" }}>
                    Custom terms to always redact (comma-separated)
                  </label>
                  <div style={{ display: "flex", gap: 6, marginTop: 5 }}>
                    <input
                      className="input-field"
                      placeholder="e.g. Acme LLC, Project Orion"
                      value={customRedactInput}
                      onChange={(e) => setCustomRedactInput(e.target.value)}
                    />
                    <button className="btn" onClick={handleApplyCustom}>
                      Apply
                    </button>
                  </div>
                </div>

                <div className="entity-list">
                  {entities.length === 0 ? (
                    <p style={{ color: "#94a3b8", fontSize: "0.82rem" }}>
                      No sensitive entities detected with current rules.
                    </p>
                  ) : (
                    entities.map((ent) => (
                      <label key={ent.id} className="entity-item" style={{ cursor: "pointer" }}>
                        <div className="entity-left">
                          <input
                            type="checkbox"
                            checked={ent.enabled}
                            onChange={() => toggleEntity(ent.id)}
                          />
                          <span className="token-badge">{ent.token}</span>
                          <span className="entity-val" title={ent.value}>
                            {ent.value}
                          </span>
                        </div>
                        <span style={{ fontSize: "0.72rem", color: "#64748b" }}>
                          ×{ent.occurrences}
                        </span>
                      </label>
                    ))
                  )}
                </div>

                <div style={{ marginTop: 14 }}>
                  <label style={{ fontSize: "0.78rem", color: "#94a3b8" }}>
                    Optional Vault Passphrase (AES-256-GCM)
                  </label>
                  <input
                    type="password"
                    className="input-field"
                    style={{ marginTop: 5 }}
                    placeholder="Leave blank for local JSON vault"
                    value={vaultPassphrase}
                    onChange={(e) => setVaultPassphrase(e.target.value)}
                  />
                </div>
              </div>

              {/* Right Panel: Safe AI Prompt & Export Actions */}
              <div className="card">
                <div className="card-header">
                  <h3 className="card-title">
                    <FileCheck2 size={16} color="#22c55e" />
                    Sanitized Text (Ready for ChatGPT / Claude)
                  </h3>
                  <button className="btn btn-green" onClick={() => void handleCopyPrompt()}>
                    {copied ? <Check size={15} /> : <Copy size={15} />}
                    {copied ? "Copied!" : "Copy Safe Prompt"}
                  </button>
                </div>

                <div className="preview-box">{renderHighlightedTokens(sanitizedPrompt)}</div>

                <div className="action-bar">
                  <button
                    className="btn btn-primary"
                    disabled={busy}
                    onClick={() => void handleDownloadRedactedPdf()}
                  >
                    <Download size={15} />
                    {busy ? "Building Zero-Leak PDF..." : "Download Redacted PDF"}
                  </button>
                  <button className="btn" onClick={() => void handleDownloadVault()}>
                    <KeyRound size={15} />
                    Download .veil Vault
                  </button>
                  <button className="btn" onClick={() => setTab("restore")}>
                    <RefreshCw size={15} />
                    Go to Restore AI Reply →
                  </button>
                </div>
              </div>
            </div>
          )}
        </section>
      )}

      {/* TAB 2: RESTORE */}
      {tab === "restore" && (
        <section className="grid-2">
          <div className="card">
            <div className="card-header">
              <h3 className="card-title">
                <KeyRound size={16} color="#38bdf8" />
                Local Vault Session
              </h3>
            </div>
            <p style={{ fontSize: "0.84rem", color: "#94a3b8", marginTop: 0 }}>
              Use the vault from Step 1 automatically, or load a saved <code>.veil</code> file
              (including encrypted vaults created by the Python CLI).
            </p>

            <label style={{ fontSize: "0.78rem", color: "#94a3b8" }}>
              Passphrase (if .veil file is encrypted)
            </label>
            <input
              type="password"
              className="input-field"
              style={{ marginTop: 5, marginBottom: 12 }}
              placeholder="Enter passphrase before selecting .veil"
              value={restorePassphrase}
              onChange={(e) => setRestorePassphrase(e.target.value)}
            />

            <button className="btn" onClick={() => vaultInputRef.current?.click()}>
              <Upload size={15} />
              Upload .veil Vault File
            </button>
            <input
              ref={vaultInputRef}
              type="file"
              accept=".veil,application/json"
              hidden
              onChange={(e) => void handleUploadVaultFile(e.target.files?.[0])}
            />

            {activeVault && activeVault.size > 0 && (
              <div className="entity-list" style={{ marginTop: 14 }}>
                {Object.entries(activeVault.entries).map(([tok, val]) => (
                  <div key={tok} className="entity-item">
                    <span className="token-badge">{tok}</span>
                    <span className="entity-val">{val}</span>
                  </div>
                ))}
              </div>
            )}
            {restoreError && <div className="error-toast">{restoreError}</div>}
          </div>

          <div className="card">
            <div className="card-header">
              <h3 className="card-title">
                <RefreshCw size={16} color="#22c55e" />
                Paste AI Response with Tokens
              </h3>
              <button className="btn btn-primary" onClick={handleRestoreNow}>
                Restore Real Values Locally
              </button>
            </div>
            <textarea
              className="textarea-field"
              placeholder="Paste ChatGPT/Claude reply containing [PERSON_1], [IBAN_1], [EMAIL_1]..."
              value={aiReplyInput}
              onChange={(e) => setAiReplyInput(e.target.value)}
            />

            {restoredCount !== null && (
              <div style={{ marginTop: 16 }}>
                <div className="card-header">
                  <h4 className="card-title" style={{ color: "#4ade80" }}>
                    <CheckCircle2 size={16} />
                    Restored Output ({restoredCount} token(s) replaced)
                  </h4>
                  <button
                    className="btn btn-green"
                    onClick={async () => {
                      await navigator.clipboard.writeText(restoredOutput);
                      setCopiedRestored(true);
                      setTimeout(() => setCopiedRestored(false), 1800);
                    }}
                  >
                    {copiedRestored ? <Check size={14} /> : <Copy size={14} />}
                    {copiedRestored ? "Copied!" : "Copy"}
                  </button>
                </div>
                <div className="preview-box">{restoredOutput}</div>
              </div>
            )}
          </div>
        </section>
      )}

      {/* TAB 3: AUDIT */}
      {tab === "audit" && (
        <section>
          <div className="dropzone" onClick={() => auditInputRef.current?.click()}>
            <FileSearch size={28} color="#38bdf8" />
            <h2>Audit any PDF for Fake Black-Box Redactions & Metadata Leaks</h2>
            <p>
              Detects selectable text still sitting underneath black rectangles, unredacted PII,
              and hidden author/creator metadata.
            </p>
            <input
              ref={auditInputRef}
              type="file"
              accept="application/pdf"
              hidden
              onChange={(e) => void handleAuditFileSelected(e.target.files?.[0])}
            />
            <div className="demo-actions" onClick={(e) => e.stopPropagation()}>
              <button
                className="btn btn-primary"
                disabled={auditBusy}
                onClick={() => void handleLoadFakeTrapAudit()}
              >
                <ShieldAlert size={15} />
                {auditBusy ? "Auditing..." : "Test Fake-Redaction Trap PDF"}
              </button>
            </div>
          </div>

          {auditReport && (
            <>
              <div className={`score-banner ${auditReport.passed ? "pass" : "fail"}`}>
                <div>
                  <div style={{ display: "flex", alignItems: "center", gap: 8, fontWeight: 700 }}>
                    {auditReport.passed ? (
                      <CheckCircle2 size={20} color="#4ade80" />
                    ) : (
                      <AlertTriangle size={20} color="#f87171" />
                    )}
                    <span>
                      {auditReport.fileName} — {auditReport.passed ? "PASS" : "FAIL"}
                    </span>
                  </div>
                  <p style={{ margin: "6px 0 0", fontSize: "0.84rem", color: "#cbd5e1" }}>
                    {auditReport.pagesScanned} page(s) scanned · {auditReport.fakeLeaks.length} fake
                    redaction leak(s) · {auditReport.exposedPII.length} exposed PII item(s) ·{" "}
                    {Object.keys(auditReport.metadataExposed).length} metadata field(s)
                  </p>
                </div>
                <div className="score-num">{auditReport.privacyScore}/100</div>
              </div>

              {auditReport.fakeLeaks.length > 0 && (
                <div className="card" style={{ marginTop: 16 }}>
                  <h3 className="card-title" style={{ color: "#f87171", marginBottom: 12 }}>
                    <ShieldAlert size={16} />
                    CRITICAL: Fake Black-Box Redaction Leaks
                  </h3>
                  <table className="audit-table">
                    <thead>
                      <tr>
                        <th>Page</th>
                        <th>Leaked Selectable Text (Preview)</th>
                        <th>Box Overlap</th>
                        <th>Severity</th>
                      </tr>
                    </thead>
                    <tbody>
                      {auditReport.fakeLeaks.map((leak, idx) => (
                        <tr key={idx}>
                          <td>{leak.page}</td>
                          <td style={{ fontFamily: "var(--font-mono)" }}>{leak.textPreview}</td>
                          <td>{leak.overlapPct}%</td>
                          <td>
                            <span className="badge-crit">CRITICAL LEAK</span>
                          </td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              )}

              {auditReport.exposedPII.length > 0 && (
                <div className="card" style={{ marginTop: 16 }}>
                  <h3 className="card-title" style={{ color: "#fbbf24", marginBottom: 12 }}>
                    Exposed PII in Selectable Text
                  </h3>
                  <table className="audit-table">
                    <thead>
                      <tr>
                        <th>Page</th>
                        <th>Entity</th>
                        <th>Preview</th>
                        <th>Validator</th>
                      </tr>
                    </thead>
                    <tbody>
                      {auditReport.exposedPII.map((item, idx) => (
                        <tr key={idx}>
                          <td>{item.page}</td>
                          <td>
                            <span className="badge-warn">{item.entityType}</span>
                          </td>
                          <td style={{ fontFamily: "var(--font-mono)" }}>{item.preview}</td>
                          <td style={{ color: "#94a3b8" }}>{item.rule}</td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              )}

              {Object.keys(auditReport.metadataExposed).length > 0 && (
                <div className="card" style={{ marginTop: 16 }}>
                  <h3 className="card-title" style={{ marginBottom: 12 }}>
                    Exposed PDF Metadata
                  </h3>
                  <table className="audit-table">
                    <thead>
                      <tr>
                        <th>Field</th>
                        <th>Value</th>
                      </tr>
                    </thead>
                    <tbody>
                      {Object.entries(auditReport.metadataExposed).map(([k, v]) => (
                        <tr key={k}>
                          <td>{k}</td>
                          <td style={{ fontFamily: "var(--font-mono)", color: "#cbd5e1" }}>{v}</td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              )}
            </>
          )}
        </section>
      )}

      <footer className="footer-note">
        VeilPDF runs 100% client-side via Web Crypto (AES-256-GCM) & PDF.js. Zero servers. Zero
        telemetry. MIT Licensed.
      </footer>
    </div>
  );
}
