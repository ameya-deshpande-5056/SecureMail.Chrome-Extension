// popup.js — reads counters from background/storage and displays them
async function getCounters() {
  return new Promise((r) =>
    chrome.runtime.sendMessage({ action: "getCounters" }, (resp) => r(resp))
  );
}

async function refresh() {
  const res = await getCounters();
  if (!res || !res.success) {
    document.getElementById("status").innerText = "Failed to read counters";
    return;
  }
  const c = res.counters || {};
  document.getElementById("totalScanned").innerText = c.scanned || 0;
  document.getElementById("totalSafe").innerText = c.safe || 0;
  document.getElementById("totalSuspicious").innerText = c.suspicious || 0;
  document.getElementById("totalThreat").innerText = c.threat || 0;
  document.getElementById("status").innerText = "";
}

document.getElementById("btnRefresh").addEventListener("click", refresh);
document.getElementById("btnLogout").addEventListener("click", () => {
  chrome.runtime.sendMessage({ action: "logout" }, () => {
    document.getElementById("status").innerText = "Logged out";
    setTimeout(refresh, 500);
  });
});

// auto refresh on open
refresh();
