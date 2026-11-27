import React, { useState, useEffect } from 'react';
import {
  X, CheckSquare, Square, Network, FileDown, FolderPlus, Activity,
  Shield, HelpCircle, ChevronDown, ChevronUp, Send, History, Link2
} from 'lucide-react';
import { apiClient } from '../api/client';

const ALERT_LIFECYCLE_STATUSES = ['New', 'Triaged', 'Investigating', 'Resolved', 'Closed'];

export default function AlertDetailModal({
  alert,
  onClose,
  onInspectEvent,
  onNavigateTraceback,
  onCreateCase,
  onOpenPlaybooks,
  onDownloadPdf,
  onAlertUpdated,
}) {
  const [localAlert, setLocalAlert] = useState(alert);
  const [checklist, setChecklist] = useState({});
  const [showPriorityBreakdown, setShowPriorityBreakdown] = useState(false);

  // Investigation Lifecycle Workflow State
  const [workflowStatus, setWorkflowStatus] = useState(alert?.status || 'New');
  const [assignedTo, setAssignedTo] = useState(alert?.assigned_to || 'Unassigned');
  const [noteText, setNoteText] = useState('');
  const [savingWorkflow, setSavingWorkflow] = useState(false);
  const [workflowMessage, setWorkflowMessage] = useState('');

  useEffect(() => {
    setLocalAlert(alert);
    setWorkflowStatus(alert?.status || 'New');
    setAssignedTo(alert?.assigned_to || 'Unassigned');
  }, [alert?.id, alert?.status, alert?.assigned_to]);

  useEffect(() => {
    setChecklist({});
    setNoteText('');
    setWorkflowMessage('');
  }, [alert?.id]);

  const activeAlert = localAlert || alert;
  if (!activeAlert) return null;

  const toggleCheck = (idx) => {
    setChecklist(prev => ({ ...prev, [idx]: !prev[idx] }));
  };

  const handleSaveWorkflow = async (e) => {
    if (e) e.preventDefault();
    setSavingWorkflow(true);
    setWorkflowMessage('');
    try {
      const res = await apiClient.updateAlertWorkflow(activeAlert.id, {
        status: workflowStatus,
        assigned_to: assignedTo,
        note: noteText.trim() || undefined,
        author: assignedTo && assignedTo !== 'Unassigned' ? assignedTo : 'SOC Tier 2 Analyst',
      });
      if (res?.alert) {
        setLocalAlert(res.alert);
      }
      setNoteText('');
      setWorkflowMessage('Investigation workflow saved & hash-chained in audit log.');
      if (onAlertUpdated) onAlertUpdated(res?.alert);
    } catch (err) {
      setWorkflowMessage(`Error: ${err.message}`);
    } finally {
      setSavingWorkflow(false);
    }
  };

  const breakdown = activeAlert.priority_breakdown || activeAlert.metadata?.risk_assessment?.priority_breakdown || {};
  const mitreList = (activeAlert.mitre_mappings && activeAlert.mitre_mappings.length > 0)
    ? activeAlert.mitre_mappings
    : (activeAlert.mitre_tactics || []);

  const sevScore = activeAlert.severity_score ?? activeAlert.risk_score ?? 60;
  const confScore = activeAlert.confidence_score ?? 70;
  const confLabel = activeAlert.confidence || 'Medium';
  const prioTier = activeAlert.priority || 'P2';
  const prioScore = activeAlert.priority_score ?? activeAlert.risk_score ?? 60;

  return (
    <div className="fixed inset-0 z-50 flex items-center justify-center p-4 bg-black/60 backdrop-blur-sm overflow-y-auto">
      <div className="bg-white border border-[#DDE3EA] rounded-2xl w-full max-w-5xl max-h-[92vh] overflow-y-auto shadow-2xl flex flex-col my-auto text-[#252B33]">
        {/* Modal Header */}
        <div className="p-5 border-b border-[#DDE3EA] flex items-start justify-between gap-4 sticky top-0 bg-white/95 backdrop-blur-md z-10">
          <div className="space-y-1.5">
            <div className="flex flex-wrap items-center gap-2">
              <span className={`text-[10px] font-mono px-2 py-0.5 rounded font-bold uppercase ${
                activeAlert.severity === 'Critical' ? 'bg-[#FDE8E8] text-[#C53030] border border-[#F8B4B4]' :
                activeAlert.severity === 'High' ? 'bg-[#FEEBC8] text-[#DD6B20] border border-[#FBD38D]' :
                activeAlert.severity === 'Low' ? 'bg-[#EAF3FB] text-[#1677C8] border border-[#BFDBFE]' :
                'bg-[#FEFCBF] text-[#B7791F] border border-[#FAF089]'
              }`}>
                Severity: {activeAlert.severity} ({sevScore}/100)
              </span>
              <span className="text-[10px] font-mono px-2 py-0.5 rounded font-bold uppercase bg-[#EAF3FB] text-[#1677C8] border border-[#BFDBFE]">
                Confidence: {confLabel} ({confScore}%)
              </span>
              <span className="text-[10px] font-mono px-2 py-0.5 rounded font-bold uppercase bg-purple-50 text-[#6B46C1] border border-purple-200">
                Priority: {prioTier} ({prioScore}/100)
              </span>
              <span className="font-mono text-xs text-[#1677C8] font-semibold">{activeAlert.id}</span>
              <span className="text-xs text-[#657180] font-mono">Rule: {activeAlert.rule_id}</span>
            </div>
            <h2 className="text-lg font-bold text-[#252B33] tracking-tight">
              {activeAlert.title}
            </h2>
          </div>

          <button
            onClick={onClose}
            className="p-1.5 rounded-md text-[#657180] hover:text-[#252B33] bg-[#F0F3F6] hover:bg-[#E2E8F0] transition"
          >
            <X className="w-5 h-5" />
          </button>
        </div>

        {/* Modal Body */}
        <div className="p-6 space-y-5 flex-1 text-xs">
          {/* Metadata Pill Banner */}
          <div className="grid grid-cols-2 sm:grid-cols-4 gap-3 p-3 rounded-xl bg-[#F8FAFC] border border-[#DDE3EA]">
            <div>
              <span className="text-[10px] text-[#657180] uppercase font-mono block font-semibold">Target User</span>
              <span className="font-mono text-[#1677C8] font-semibold">{activeAlert.primary_user || 'Not specified'}</span>
            </div>
            <div>
              <span className="text-[10px] text-[#657180] uppercase font-mono block font-semibold">Origin Address</span>
              <span className="font-mono text-[#252B33] font-semibold">{activeAlert.primary_ip || 'Not recorded'}</span>
            </div>
            <div>
              <span className="text-[10px] text-[#657180] uppercase font-mono block font-semibold">Initial Asset</span>
              <span className="font-mono text-[#252B33] font-semibold">{activeAlert.primary_host || 'Not recorded'}</span>
            </div>
            <div>
              <span className="text-[10px] text-[#657180] uppercase font-mono block font-semibold">Observation Window (UTC)</span>
              <span className="font-mono text-[#DD6B20] font-semibold">
                {activeAlert.first_seen ? `${activeAlert.first_seen.substring(11, 19)}` : 'N/A'} - {activeAlert.last_seen ? `${activeAlert.last_seen.substring(11, 19)} UTC` : 'N/A'}
              </span>
            </div>
          </div>

          {/* Transparent Severity / Confidence / Priority Model Breakdown */}
          {breakdown && breakdown.contributions && (
            <div className="rounded-xl border border-[#DDE3EA] bg-[#F8FAFC] p-3">
              <button
                type="button"
                onClick={() => setShowPriorityBreakdown(v => !v)}
                className="w-full flex items-center justify-between text-xs font-bold text-[#1677C8]"
              >
                <span>Transparent Prioritization Model Breakdown (Severity / Confidence / Priority)</span>
                {showPriorityBreakdown ? <ChevronUp className="w-4 h-4" /> : <ChevronDown className="w-4 h-4" />}
              </button>
              {showPriorityBreakdown && (
                <div className="mt-3 pt-3 border-t border-[#DDE3EA] space-y-2.5 text-[11px]">
                  <p className="font-mono text-[#475569]">{breakdown.formula}</p>
                  <div className="grid grid-cols-2 sm:grid-cols-5 gap-2">
                    {Object.entries(breakdown.contributions).map(([k, val]) => (
                      <div key={k} className="p-2 rounded bg-white border border-[#E2E8F0]">
                        <div className="text-[10px] text-[#657180] uppercase">{k.replace('_', ' ')}</div>
                        <div className="font-mono font-bold text-[#0F172A]">+{val} pts</div>
                        <div className="text-[10px] font-mono text-[#64748B]">
                          Input: {breakdown.inputs?.[k]} × {(breakdown.weights?.[k] * 100).toFixed(0)}%
                        </div>
                      </div>
                    ))}
                  </div>
                  {breakdown.asset_rationale && (
                    <div className="text-[#475569]"><strong>Asset Context:</strong> {breakdown.asset_rationale}</div>
                  )}
                  {(breakdown.confidence_factors || []).length > 0 && (
                    <div>
                      <strong className="text-[#1677C8]">Confidence Calculation Factors:</strong>
                      <ul className="list-disc pl-5 text-[#475569] mt-0.5">
                        {breakdown.confidence_factors.map((f, i) => <li key={i}>{f}</li>)}
                      </ul>
                    </div>
                  )}
                  <div className="text-[10px] text-[#B45309] italic">{breakdown.epistemic_note}</div>
                </div>
              )}
            </div>
          )}

          {/* Investigation Lifecycle Workflow Panel */}
          <form onSubmit={handleSaveWorkflow} className="rounded-xl border border-[#BFDBFE] bg-[#EAF3FB]/40 p-3.5 space-y-3">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <h3 className="text-xs font-bold text-[#1677C8] uppercase tracking-wider">
                SOC Investigation Lifecycle (New → Triaged → Investigating → Resolved → Closed)
              </h3>
              <span className="text-[10px] font-mono text-[#475569]">Current State: <strong>{activeAlert.status || 'New'}</strong></span>
            </div>

            <div className="grid grid-cols-1 sm:grid-cols-3 gap-2.5">
              <div>
                <label className="text-[10px] font-semibold uppercase text-[#657180] block mb-1">Workflow Status</label>
                <select
                  value={workflowStatus}
                  onChange={(e) => setWorkflowStatus(e.target.value)}
                  className="w-full bg-white border border-[#DDE3EA] rounded-md px-2.5 py-1.5 text-xs font-semibold text-[#252B33]"
                >
                  {ALERT_LIFECYCLE_STATUSES.map(st => (
                    <option key={st} value={st}>{st}</option>
                  ))}
                </select>
              </div>
              <div>
                <label className="text-[10px] font-semibold uppercase text-[#657180] block mb-1">Assigned Analyst</label>
                <input
                  type="text"
                  value={assignedTo}
                  onChange={(e) => setAssignedTo(e.target.value)}
                  placeholder="SOC Tier 2 Analyst"
                  className="w-full bg-white border border-[#DDE3EA] rounded-md px-2.5 py-1.5 text-xs text-[#252B33]"
                />
              </div>
              <div>
                <label className="text-[10px] font-semibold uppercase text-[#657180] block mb-1">Add Analyst Note</label>
                <div className="flex gap-1.5">
                  <input
                    type="text"
                    value={noteText}
                    onChange={(e) => setNoteText(e.target.value)}
                    placeholder="Record triage observation..."
                    className="flex-1 bg-white border border-[#DDE3EA] rounded-md px-2.5 py-1.5 text-xs text-[#252B33]"
                  />
                  <button
                    type="submit"
                    disabled={savingWorkflow}
                    className="px-3 py-1.5 rounded-md bg-[#1677C8] hover:bg-[#1366AC] text-white font-semibold flex items-center gap-1"
                  >
                    <Send className="w-3 h-3" />
                    <span>Save</span>
                  </button>
                </div>
              </div>
            </div>

            {workflowMessage && (
              <div className={`text-[11px] font-medium ${workflowMessage.startsWith('Error') ? 'text-[#C53030]' : 'text-[#15803D]'}`}>
                {workflowMessage}
              </div>
            )}

            {(activeAlert.notes?.length > 0 || activeAlert.audit_logs?.length > 0) && (
              <div className="grid grid-cols-1 md:grid-cols-2 gap-2.5 pt-2 border-t border-[#BFDBFE]/60">
                {activeAlert.notes?.length > 0 && (
                  <div className="space-y-1 max-h-24 overflow-y-auto">
                    <span className="text-[10px] font-mono uppercase text-[#657180] font-semibold">Analyst Notes</span>
                    {activeAlert.notes.map(n => (
                      <div key={n.id} className="p-2 rounded bg-white border border-[#E2E8F0] text-[11px]">
                        <span className="font-mono text-[10px] text-[#1677C8] font-bold">{n.author}</span>: {n.content}
                      </div>
                    ))}
                  </div>
                )}
                {activeAlert.audit_logs?.length > 0 && (
                  <div className="space-y-1 max-h-24 overflow-y-auto">
                    <span className="text-[10px] font-mono uppercase text-[#657180] font-semibold flex items-center gap-1">
                      <History className="w-3 h-3" /> Alert Audit Trail
                    </span>
                    {activeAlert.audit_logs.map(au => (
                      <div key={au.id} className="p-1.5 rounded bg-white border border-[#E2E8F0] font-mono text-[10px] text-[#475569]">
                        <strong className="text-[#6B46C1]">{au.action}</strong>: {au.details}
                      </div>
                    ))}
                  </div>
                )}
              </div>
            )}
          </form>

          {/* 1. What Happened */}
          <div className="space-y-1.5">
            <h3 className="text-xs font-bold text-[#1677C8] uppercase tracking-wider">1. What Happened</h3>
            <div className="p-3.5 rounded-xl bg-[#F8FAFC] border border-[#DDE3EA] text-[#252B33] leading-relaxed">
              {activeAlert.what_happened}
            </div>
          </div>

          {/* 2. Why Correlated */}
          <div className="space-y-1.5">
            <h3 className="text-xs font-bold text-[#1677C8] uppercase tracking-wider">2. Why Events Were Correlated</h3>
            <div className="p-3.5 rounded-xl bg-[#F8FAFC] border border-[#DDE3EA] text-[#252B33] leading-relaxed">
              {activeAlert.why_correlated}
            </div>
          </div>

          {/* 3. What Remains Uncertain */}
          <div className="space-y-1.5">
            <h3 className="text-xs font-bold text-[#DD6B20] uppercase tracking-wider flex items-center gap-1.5">
              <HelpCircle className="w-3.5 h-3.5" />
              <span>3. What Remains Uncertain (False Positive Considerations)</span>
            </h3>
            <div className="p-3.5 rounded-xl bg-[#FFFAF0] border border-[#FEEBC8] text-[#7B341E] leading-relaxed">
              {activeAlert.what_remains_uncertain}
            </div>
          </div>

          {/* 4. Supporting Evidence Telemetry */}
          <div className="space-y-2">
            <div className="flex items-center justify-between">
              <h3 className="text-xs font-bold text-[#6B46C1] uppercase tracking-wider">
                4. Supporting Telemetry Evidence ({activeAlert.supporting_events?.length || activeAlert.supporting_event_ids?.length || 0} Events)
              </h3>
              <span className="text-[11px] text-[#657180] font-mono">Click event to view in Evidence Inspector</span>
            </div>

            <div className="space-y-1.5 max-h-48 overflow-y-auto pr-1">
              {activeAlert.supporting_events ? (
                activeAlert.supporting_events.map((ev) => (
                  <div
                    key={ev.id}
                    onClick={() => onInspectEvent(ev)}
                    className="p-2.5 rounded-lg bg-[#F8FAFC] hover:bg-[#F1F5F9] border border-[#DDE3EA] hover:border-[#1677C8]/40 cursor-pointer transition flex items-center justify-between gap-3 text-xs"
                  >
                    <div className="flex items-center gap-2">
                      <span className="font-mono text-[10px] text-[#1677C8] font-semibold">
                        {ev.timestamp ? `${ev.timestamp.substring(11, 19)} UTC` : 'Unrecorded'}
                      </span>
                      <span className={`text-[9px] font-mono px-1 py-0.2 rounded font-bold uppercase ${
                        ev.category === 'AUTHENTICATION' ? 'bg-[#EAF3FB] text-[#1677C8]' :
                        ev.category === 'NETWORK' ? 'bg-purple-50 text-[#6B46C1]' : 'bg-[#FEEBC8] text-[#DD6B20]'
                      }`}>
                        {ev.category}
                      </span>
                      <span className="font-mono text-[#252B33]">{ev.event_type}</span>
                    </div>

                    <div className="flex items-center gap-2">
                      <span className="text-[#657180] font-mono text-[11px]">
                        {ev.host || 'Unrecorded'} {ev.dest_host ? `-> ${ev.dest_host}` : ''}
                      </span>
                      <span className={`text-[10px] font-bold ${(ev.action || '').toLowerCase().includes('fail') ? 'text-[#C53030]' : 'text-[#16A34A]'}`}>
                        {ev.action}
                      </span>
                    </div>
                  </div>
                ))
              ) : (
                <div className="text-[#657180] text-xs py-2">
                  Event IDs: {activeAlert.supporting_event_ids?.join(', ')}
                </div>
              )}
            </div>
          </div>

          {/* 5. Evidence-Grounded MITRE ATT&CK STIX Context */}
          {mitreList.length > 0 && (
            <div className="space-y-2">
              <div className="flex items-center justify-between">
                <h3 className="text-xs font-bold text-[#16A34A] uppercase tracking-wider flex items-center gap-1.5">
                  <Shield className="w-3.5 h-3.5" />
                  <span>5. MITRE ATT&amp;CK STIX Mapping &amp; Evidence Grounding (v{activeAlert.mitre_version || '16.1'})</span>
                </h3>
              </div>
              <div className="grid grid-cols-1 md:grid-cols-2 gap-2.5">
                {mitreList.map((m) => (
                  <div key={m.id} className="p-3 rounded-lg bg-[#F8FAFC] border border-[#DDE3EA] space-y-1.5">
                    <div className="flex items-center justify-between gap-2">
                      <span className="font-mono text-[#1677C8] font-bold">{m.id} - {m.name}</span>
                      <span className={`text-[10px] font-mono px-1.5 py-0.5 rounded font-bold border ${
                        m.validation_status === 'Validated'
                          ? 'bg-emerald-50 text-[#15803D] border-emerald-200'
                          : m.validation_status === 'Insufficient Evidence'
                          ? 'bg-red-50 text-[#C53030] border-red-200'
                          : 'bg-amber-50 text-[#B45309] border-amber-200'
                      }`}>
                        {m.validation_status || 'Candidate'} ({m.mapping_confidence || 60}%)
                      </span>
                    </div>
                    <div className="text-[10px] font-mono text-[#657180]">Tactic: {m.tactic}</div>
                    {m.detection_strategies?.length > 0 && (
                      <div className="text-[10px] font-mono text-[#0F172A]">
                        DET: {m.detection_strategies.map(d => d.id).join(', ')}
                        {m.analytics?.length > 0 ? ` → AN: ${m.analytics.map(a => a.id).join(', ')}` : ''}
                      </div>
                    )}
                    {m.available_telemetry?.length > 0 && (
                      <div className="text-[10px] text-[#15803D]">
                        <strong>Available Telemetry:</strong> {m.available_telemetry.join(', ')}
                      </div>
                    )}
                    {m.missing_telemetry?.length > 0 && (
                      <div className="text-[10px] text-[#C53030]">
                        <strong>Missing Telemetry:</strong> {m.missing_telemetry.join(', ')}
                      </div>
                    )}
                    {m.reasoning && (
                      <p className="text-[11px] text-[#475569] leading-snug">{m.reasoning}</p>
                    )}
                    {m.benign_explanations && (
                      <div className="text-[10px] text-[#657180] pt-1 border-t border-[#DDE3EA]">
                        <span className="text-[#252B33] font-semibold">Benign Alternative:</span> {m.benign_explanations[0]}
                      </div>
                    )}
                  </div>
                ))}
              </div>
            </div>
          )}

          {/* Related Alerts */}
          {activeAlert.related_alerts && activeAlert.related_alerts.length > 0 && (
            <div className="space-y-1.5">
              <h3 className="text-xs font-bold text-[#6B46C1] uppercase tracking-wider flex items-center gap-1.5">
                <Link2 className="w-3.5 h-3.5" />
                <span>Related Correlated Alerts ({activeAlert.related_alerts.length})</span>
              </h3>
              <div className="space-y-1">
                {activeAlert.related_alerts.map(ral => (
                  <div key={ral.id} className="p-2 rounded-lg bg-[#F8FAFC] border border-[#DDE3EA] flex items-center justify-between text-[11px]">
                    <div>
                      <span className="font-mono font-bold text-[#1677C8] mr-2">{ral.id}</span>
                      <span className="font-medium text-[#252B33]">{ral.title}</span>
                      <span className="text-[#657180] ml-2">({ral.relation_basis})</span>
                    </div>
                    <span className="font-mono text-[#6B46C1] font-semibold">{ral.priority || ral.severity}</span>
                  </div>
                ))}
              </div>
            </div>
          )}

          {/* 6. Recommended Analyst Actions Checklist */}
          {activeAlert.recommended_actions && activeAlert.recommended_actions.length > 0 && (
            <div className="space-y-2">
              <h3 className="text-xs font-bold text-[#1677C8] uppercase tracking-wider">
                6. Recommended Analyst Investigation Checklist
              </h3>
              <div className="space-y-1.5 bg-[#F8FAFC] p-3 rounded-xl border border-[#DDE3EA]">
                {activeAlert.recommended_actions.map((act, idx) => (
                  <div
                    key={idx}
                    onClick={() => toggleCheck(idx)}
                    className="flex items-start gap-2.5 cursor-pointer text-[#475569] hover:text-[#252B33] transition"
                  >
                    <div className="mt-0.5 text-[#1677C8]">
                      {checklist[idx] ? <CheckSquare className="w-4 h-4 text-[#16A34A]" /> : <Square className="w-4 h-4" />}
                    </div>
                    <span className={checklist[idx] ? 'line-through text-[#94A3B8]' : ''}>
                      {act}
                    </span>
                  </div>
                ))}
              </div>
            </div>
          )}
        </div>

        {/* Modal Footer Quick Actions */}
        <div className="p-4 border-t border-[#DDE3EA] bg-white flex flex-wrap items-center justify-between gap-3 sticky bottom-0">
          <div className="flex flex-wrap items-center gap-2">
            <button
              onClick={() => {
                onCreateCase(activeAlert);
                onClose();
              }}
              className="flex items-center gap-1.5 px-3 py-1.5 rounded-md text-xs font-semibold bg-[#1677C8] hover:bg-[#1366AC] text-white transition shadow-sm"
            >
              <FolderPlus className="w-3.5 h-3.5" />
              <span>Create Investigation Case</span>
            </button>

            <button
              onClick={() => {
                onOpenPlaybooks();
                onClose();
              }}
              className="flex items-center gap-1.5 px-3 py-1.5 rounded-md text-xs font-semibold bg-[#F0F3F6] hover:bg-[#E2E8F0] text-[#6B46C1] border border-[#DDE3EA] transition shadow-subtle"
            >
              <Activity className="w-3.5 h-3.5 text-[#6B46C1]" />
              <span>Simulated Playbook</span>
            </button>

            <button
              onClick={() => {
                onNavigateTraceback(activeAlert);
                onClose();
              }}
              className="flex items-center gap-1.5 px-3 py-1.5 rounded-md text-xs font-semibold bg-[#F0F3F6] hover:bg-[#E2E8F0] text-[#252B33] border border-[#DDE3EA] transition shadow-subtle"
            >
              <Network className="w-3.5 h-3.5 text-[#1677C8]" />
              <span>Traceback Graph</span>
            </button>
          </div>

          <div className="flex items-center gap-2">
            <button
              onClick={() => onDownloadPdf(activeAlert.id)}
              className="flex items-center gap-1.5 px-3 py-1.5 rounded-md text-xs font-semibold bg-[#F0F3F6] hover:bg-[#E2E8F0] text-[#16A34A] border border-[#DDE3EA] transition shadow-subtle"
            >
              <FileDown className="w-3.5 h-3.5" />
              <span>Download PDF Dossier</span>
            </button>

            <button
              onClick={onClose}
              className="px-3 py-1.5 rounded-md text-xs font-medium text-[#657180] hover:text-[#252B33] bg-[#F0F3F6] hover:bg-[#E2E8F0] transition shadow-subtle"
            >
              Close
            </button>
          </div>
        </div>
      </div>
    </div>
  );
}
