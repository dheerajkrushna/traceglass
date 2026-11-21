const CURRENT = "traceglass_events";
const HISTORY = "traceglass_history";
const LATEST_AUDIT = "traceglass_latest_audit";
const AUDIT_HISTORY = "traceglass_audit_history";

function caseRecord(events) {
  return {
    id: events[0]?.id ?? crypto.randomUUID(),
    scenario: events[0]?.scenario ?? "Unknown",
    outcome: events.at(-1)?.outcome ?? "Observed",
    closedAt: Date.now(),
    events,
  };
}

function mergeHistory(history, events) {
  if (!events.length) return history;
  const record = caseRecord(events);
  return [record, ...history.filter((item) => item.id !== record.id)].slice(0, 10);
}

function updateBadge(event) {
  if (event?.type === "mitigation") {
    chrome.action.setBadgeBackgroundColor({
      color: event.outcome === "Contained" ? "#147D64" : "#2855D9",
    });
    chrome.action.setBadgeText({ text: event.outcome === "Contained" ? "OK" : "!" });
    return;
  }

  if (event?.title === "Rule matched") {
    chrome.action.setBadgeBackgroundColor({ color: "#F05A36" });
    chrome.action.setBadgeText({ text: "1" });
  }
}

function clearBadge() {
  chrome.action.setBadgeText({ text: "" });
}

function updateAuditBadge(audit) {
  const actionable = audit.findings.filter((finding) =>
    ["high", "medium"].includes(finding.severity),
  ).length;
  chrome.action.setBadgeBackgroundColor({ color: actionable ? "#F05A36" : "#147D64" });
  chrome.action.setBadgeText({ text: actionable ? String(Math.min(actionable, 99)) : "OK" });
}

chrome.runtime.onMessage.addListener((message, _sender, respond) => {
  if (message.type === "SAVE_AUDIT") {
    chrome.storage.local.get({ [AUDIT_HISTORY]: [] }, (data) => {
      const history = [
        message.audit,
        ...data[AUDIT_HISTORY].filter((item) => item.id !== message.audit.id),
      ].slice(0, 20);
      chrome.storage.local.set(
        { [LATEST_AUDIT]: message.audit, [AUDIT_HISTORY]: history },
        () => {
          updateAuditBadge(message.audit);
          respond({ audit: message.audit, auditHistory: history });
        },
      );
    });
    return true;
  }

  if (message.type === "GET_LATEST_AUDIT") {
    chrome.storage.local.get({ [LATEST_AUDIT]: null }, (data) =>
      respond({ audit: data[LATEST_AUDIT] }),
    );
    return true;
  }

  if (message.type === "GET_AUDIT_HISTORY") {
    chrome.storage.local.get({ [AUDIT_HISTORY]: [] }, (data) =>
      respond({ auditHistory: data[AUDIT_HISTORY] }),
    );
    return true;
  }

  if (message.type === "CLEAR_AUDITS") {
    chrome.storage.local.set({ [LATEST_AUDIT]: null, [AUDIT_HISTORY]: [] }, () => {
      clearBadge();
      respond({ audit: null, auditHistory: [] });
    });
    return true;
  }

  if (message.type === "START_CASE") {
    chrome.storage.local.get({ [CURRENT]: [], [HISTORY]: [] }, (data) => {
      const history = data[CURRENT].length
        ? mergeHistory(data[HISTORY], data[CURRENT])
        : data[HISTORY];
      chrome.storage.local.set({ [CURRENT]: [], [HISTORY]: history }, () => {
        clearBadge();
        respond({ events: [], history });
      });
    });
    return true;
  }

  if (message.type === "ADD_EVENT") {
    chrome.storage.local.get({ [CURRENT]: [], [HISTORY]: [] }, (data) => {
      const events = [...data[CURRENT], message.event].slice(-80);
      const history =
        message.event.type === "mitigation"
          ? mergeHistory(data[HISTORY], events)
          : data[HISTORY];
      chrome.storage.local.set({ [CURRENT]: events, [HISTORY]: history }, () => {
        updateBadge(message.event);
        respond({ events, history });
      });
    });
    return true;
  }

  if (message.type === "RESTORE_CASE") {
    chrome.storage.local.get({ [HISTORY]: [] }, (data) => {
      const record = data[HISTORY].find((item) => item.id === message.id);
      if (!record) {
        respond({ error: "Case not found", history: data[HISTORY] });
        return;
      }
      const events = Array.isArray(record.events) ? record.events : [];
      chrome.storage.local.set({ [CURRENT]: events }, () => {
        clearBadge();
        updateBadge(events.at(-1));
        respond({ events, history: data[HISTORY] });
      });
    });
    return true;
  }

  if (message.type === "GET_EVENTS") {
    chrome.storage.local.get({ [CURRENT]: [] }, (data) => respond({ events: data[CURRENT] }));
    return true;
  }

  if (message.type === "GET_HISTORY") {
    chrome.storage.local.get({ [HISTORY]: [] }, (data) =>
      respond({ history: data[HISTORY] }),
    );
    return true;
  }

  if (message.type === "CLEAR_EVENTS") {
    chrome.storage.local.set({ [CURRENT]: [] }, () => {
      clearBadge();
      respond({ events: [] });
    });
    return true;
  }

  if (message.type === "CLEAR_HISTORY") {
    chrome.storage.local.set({ [HISTORY]: [] }, () => respond({ history: [] }));
    return true;
  }

  return false;
});
