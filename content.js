/* content.js
   - Detects opened message in OWA
   - Sends messageId to background
   - Receives threat result and shows toast
*/

// Show Loading indicator
function showLoading() {
  removeLoading(); // cleanup old one if any
  const loader = document.createElement("div");
  loader.id = "phishguard-loading";
  loader.innerHTML = `
    <div style="position:fixed;top:0;left:0;width:100%;height:3px;background:#22cbff;z-index:999999;">
      <div style="width:0%;height:100%;background:#2ecc71;transition:width 0.3s;" id="phishguard-progress"></div>
    </div>
    <div style="position:fixed;top:12px;right:40%;left:40%;background:#22cbff;text-align:center;color:white;padding:10px 16px;border-radius:8px;font-size:13px;box-shadow:0 4px 12px rgba(0,0,0,0.3);z-index:999999;">
      Scanning email for threats…
    </div>
  `;
  document.body.appendChild(loader);

  // Animate progress bar (fake progress → looks responsive)
  let width = 0;
  const interval = setInterval(() => {
    if (width >= 90) return;
    width += Math.random() * 15;
    document.getElementById("phishguard-progress").style.width = width + "%";
  }, 400);

  // Store interval ID so we can clear it later
  window.phishGuardLoadingInterval = interval;
}

// Remove Loading indicator
function removeLoading() {
  const loader = document.getElementById("phishguard-loading");
  if (loader) loader.remove();
  if (window.phishGuardLoadingInterval) {
    clearInterval(window.phishGuardLoadingInterval);
    window.phishGuardLoadingInterval = null;
  }
  // Finish the bar smoothly
  const bar = document.getElementById("phishguard-progress");
  if (bar) bar.style.width = "100%";
}

// Create container once
function ensureToastContainer() {
  let c = document.getElementById("extensionToastContainer");
  if (!c) {
    c = document.createElement("div");
    c.id = "extensionToastContainer";
    c.style.position = "fixed";
    c.style.top = "20px";
    c.style.right = "20px";
    c.style.display = "flex";
    c.style.flexDirection = "column";
    c.style.gap = "10px";
    c.style.zIndex = 999999;
    document.body.appendChild(c);
  }
  return c;
}

// toast UI
function showToast(msg, type = "info", duration = 10000) {
  const container = ensureToastContainer();

  // Create new toast
  const t = document.createElement("div");
  t.innerText = msg;
  t.style.padding = "12px 18px";
  t.style.borderRadius = "8px";
  t.style.color = "#fff";
  t.style.fontSize = "13px";
  t.style.boxShadow = "0 2px 6px rgba(0,0,0,0.3)";
  t.style.maxWidth = "320px";
  t.style.wordBreak = "break-word";
  t.style.opacity = "0";
  t.style.transition = "opacity 0.3s ease";
  t.style.transform = "translateY(-10px)";

  // color coding
  t.style.backgroundColor =
    type === "success"
      ? "#2ecc71"
      : type === "warning"
      ? "#ffae00"
      : type === "error"
      ? "#e74c3c"
      : "#22cbff";

  // Add to TOP of stack (newest first)
  container.prepend(t);

  // Fade in
  requestAnimationFrame(() => {
    t.style.opacity = "1";
    t.style.transform = "translateY(0)";
  });

  // Fade out & remove
  setTimeout(() => {
    t.style.opacity = "0";
    t.style.transform = "translateY(-10px)";
    setTimeout(() => {
      try {
        t.remove();
      } catch (e) {}
    }, 300);
  }, duration);
}

// listen for background messages
chrome.runtime.onMessage.addListener((msg, sender, sendResponse) => {
  if (msg.action === "showToast") {
    showToast(msg.message, msg.type || "info");
  } else if (msg.action === "threatResult") {
    const r = msg.result || {};
    const cat = r.category || "";
    if (cat === "High-Risk") {
      showToast("🛑 HIGH RISK: \n" + (r.explanation || ""), "error");
    } else if (cat === "Suspicious") {
      showToast("⚠️ Suspicious email: \n" + (r.explanation || ""), "warning");
    } else if (cat === "Safe") {
      showToast("✔️ Email safe: \n" + (r.explanation || ""), "success");
    } else {
      showToast(`${cat}:\n ${r.explanation}`, "error");
    }
  }
  if (msg.action === "downloadJson") {
    const blob = new Blob([JSON.stringify(msg.data, null, 2)], {
      type: "application/json",
    });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = msg.filename || "email_meta.json";
    a.click();
    setTimeout(() => URL.revokeObjectURL(url), 30 * 1000);
  }
});

// extract message id from URL
function getMessageIdFromUrl(u = window.location.href) {
  try {
    const url = new URL(u);
    if (url.searchParams.has("id")) return url.searchParams.get("id");
    const m = u.match(/\/id\/([A-Za-z0-9_\-.\%]+)/);
    if (m && m[1]) return decodeURIComponent(m[1]);
    const p = url.pathname.split("/");
    for (let i = 0; i < p.length; i++)
      if (p[i] === "id" && p[i + 1]) return decodeURIComponent(p[i + 1]);
  } catch (e) {
    console.warn(e);
  }
  return null;
}

let lastId = null;
function checkLoop() {
  const id = getMessageIdFromUrl();
  if (id && id !== lastId) {
    lastId = id;
    showLoading(); // show persistent loader immediately
    chrome.runtime.sendMessage(
      { action: "scanEmail", messageId: id, sourceUrl: window.location.href },
      (resp) => {
        removeLoading(); // always remove loading
        if (!resp) return showToast("No response from background", "error", 15000);
        if (resp.success) {
          console.log("Email scanned successfully");
        } else {
          console.error("Scan error: " + (resp.error || "unknown"));
        }
      }
    );
  }
}

// lightweight polling — reliable across OWA DOM/route changes
setInterval(checkLoop, 1200);
