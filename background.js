// background.js
import "./pkce.js"; // pkce attaches itself to globalThis in pkce.js

// ---------- CONFIG ----------
import {
  CLIENT_ID,
  SCOPES,
  AUTH_ENDPOINT,
  TOKEN_ENDPOINT,
  AI_SCAN_URL,
  REPORT_URL,
} from "./config.js";

// ---------- HELPERS ----------
function getRedirectUri() {
  return chrome.identity.getRedirectURL(); // must match Azure SPA redirect
}

function logTokenPayload(accessToken) {
  if (!accessToken) return null;
  try {
    const parts = accessToken.split(".");
    if (parts.length < 2) return null;
    const payload = JSON.parse(
      atob(parts[1].replace(/-/g, "+").replace(/_/g, "/"))
    );
    return payload;
  } catch (e) {
    console.warn("Failed to decode token payload", e);
    return null;
  }
}

function buildAuthUrl(code_challenge, state) {
  const redirect_uri = encodeURIComponent(getRedirectUri());
  const scope = encodeURIComponent(SCOPES.join(" "));
  const url =
    `${AUTH_ENDPOINT}?client_id=${CLIENT_ID}` +
    `&response_type=code` +
    `&redirect_uri=${redirect_uri}` +
    `&response_mode=query` +
    `&scope=${scope}` +
    `&code_challenge=${code_challenge}` +
    `&code_challenge_method=S256` +
    `&state=${state}` +
    `&prompt=select_account`;
  return url;
}

function storeToken(data) {
  const toStore = {
    access_token: data.access_token,
    refresh_token: data.refresh_token,
    expires_at: Date.now() + Number(data.expires_in || 3600) * 1000 - 60000, // minus 60s jitter
  };
  return new Promise((resolve) =>
    chrome.storage.local.set({ oauth: toStore }, () => resolve())
  );
}

function getStoredToken() {
  return new Promise((resolve) => {
    chrome.storage.local.get("oauth", (items) => resolve(items.oauth));
  });
}

async function refreshAccessToken(refresh_token) {
  const body = new URLSearchParams({
    client_id: CLIENT_ID,
    grant_type: "refresh_token",
    refresh_token,
  });

  const resp = await fetch(TOKEN_ENDPOINT, {
    method: "POST",
    headers: { "Content-Type": "application/x-www-form-urlencoded" },
    body: body.toString(),
  });

  const text = await resp.text();
  let data;
  try {
    data = JSON.parse(text);
  } catch (e) {
    data = null;
  }

  if (!resp.ok) {
    console.error("Refresh token failed:", resp.status, text);
    throw new Error(
      "refresh failed: " + (data?.error_description || resp.status)
    );
  }
  await storeToken(data);
  return data.access_token;
}

async function ensureAccessToken() {
  const stored = await getStoredToken();
  if (stored && stored.access_token && stored.expires_at > Date.now()) {
    console.log("Using cached access token");
    logTokenPayload(stored.access_token);
    return stored.access_token;
  }
  if (stored && stored.refresh_token) {
    try {
      console.log("Refreshing access token using refresh_token");
      const access = await refreshAccessToken(stored.refresh_token);
      logTokenPayload(access);
      return access;
    } catch (e) {
      console.warn("Refresh failed", e);
      await new Promise(r => chrome.storage.local.remove("oauth", r));
      // fallthrough to interactive login
    }
  }
  // Need interactive login
  return await interactiveLogin();
}

async function interactiveLogin() {
  // pkce must be globally available from pkce.js
  if (!globalThis.pkce || !globalThis.pkce.randomString || !globalThis.pkce.pkceChallengeFromVerifier) {
    throw new Error("PKCE library not available - pkce.js failed to load");
  }

  const code_verifier = globalThis.pkce.randomString(96);
  const code_challenge = await globalThis.pkce.pkceChallengeFromVerifier(code_verifier);
  const state = Math.random().toString(36).substring(2);

  // Save verifier & state temporarily
  await new Promise((r) =>
    chrome.storage.local.set({ code_verifier, state }, r)
  );

  const authUrl = buildAuthUrl(code_challenge, state);

  return new Promise((resolve, reject) => {
    chrome.identity.launchWebAuthFlow(
      { url: authUrl, interactive: true },
      async (redirectUrl) => {
        try {
          if (chrome.runtime.lastError) {
            return reject(new Error(chrome.runtime.lastError.message));
          }

          if (!redirectUrl) {
            return reject(
              new Error("No redirect URL returned by launchWebAuthFlow")
            );
          }

          const u = new URL(redirectUrl);
          const code = u.searchParams.get("code");
          const returnedState = u.searchParams.get("state");
          if (!code) {
            return reject(new Error("No code in redirectUrl: " + redirectUrl));
          }

          const stored = await new Promise((r) =>
            chrome.storage.local.get(["code_verifier", "state"], (s) => r(s))
          );
          if (!stored || !stored.code_verifier || !stored.state) {
            return reject(
              new Error("Missing stored PKCE state (code_verifier/state)")
            );
          }
          if (returnedState !== stored.state) {
            // cleanup
            chrome.storage.local.remove(["code_verifier", "state"]);
            return reject(
              new Error("Invalid state returned from auth provider")
            );
          }

          // Exchange code for token
          const body = new URLSearchParams({
            client_id: CLIENT_ID,
            code,
            redirect_uri: getRedirectUri(),
            grant_type: "authorization_code",
            code_verifier: stored.code_verifier,
          });

          const resp = await fetch(TOKEN_ENDPOINT, {
            method: "POST",
            headers: { "Content-Type": "application/x-www-form-urlencoded" },
            body: body.toString(),
          });

          const respText = await resp.text();
          let data;
          try {
            data = JSON.parse(respText);
          } catch (e) {
            data = null;
          }

          if (!resp.ok) {
            console.error("Token exchange failed:", resp.status, respText);
            // cleanup
            chrome.storage.local.remove(["code_verifier", "state"]);
            const errMsg = data?.error_description || resp.statusText || "Unknown error";
            if (sender.tab?.id) {
              chrome.tabs.sendMessage(sender.tab.id, {
                action: "showToast",
                message: "Login failed - please try again",
                type: "error"
              });
            }
            return reject(new Error("Token exchange failed: " + errMsg));
          }

          await storeToken(data);
          // cleanup
          chrome.storage.local.remove(["code_verifier", "state"]);
          console.log("Token exchange successful. Token stored.");
          logTokenPayload(data.access_token);
          resolve(data.access_token);
        } catch (err) {
          console.error("interactiveLogin error:", err);
          // cleanup
          chrome.storage.local.remove(["code_verifier", "state"]);
          reject(err);
        }
      }
    );
  });
}

// Redaction helper
function redactSensitiveData(text) {
  if (!text || typeof text !== "string") return text;
  const patterns = [
    {
      name: "EMAIL",
      regex: /\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b/gi,
    },
    {
      name: "PHONE",
      regex:
        /\b(?:\+?\d{1,3}[-.\s]?)?(?:\(?\d{3,5}\)?[-.\s]?)\d{3}[-.\s]?\d{4}\b/g,
    },
    {
      name: "JWT",
      regex: /\beyJ[A-Za-z0-9_-]+\.[A-Za-z0-9._-]+\.[A-Za-z0-9._-]+\b/g,
    },
    {
      name: "API_KEY",
      regex: /\b(?:key|api|secret|token)[=:]\s*[A-Za-z0-9_\-]{16,}\b/gi,
    },
    { name: "CREDIT_CARD", regex: /\b(?:\d[ -]?){13,16}\b/g },
    {
      name: "IP_ADDRESS",
      regex:
        /\b(?:(?:25[0-5]|2[0-4]\d|1?\d{1,2})\.){3}(?:25[0-5]|2[0-4]\d|1?\d{1,2})\b/g,
    },
    { name: "AADHAAR", regex: /\b\d{4}\s?\d{4}\s?\d{4}\b/g },
    { name: "PAN", regex: /\b[A-Z]{5}[0-9]{4}[A-Z]\b/g },
    { name: "PASSPORT", regex: /\b[A-Z][0-9]{7}\b/g },
    {
      name: "GUID",
      regex:
        /\b[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}\b/g,
    },
    {
      name: "PASSWORD",
      regex:
        /\b(?:password|pwd|passcode|otp|pin)\b[\s:]*([A-Za-z0-9!@#$%^&*()_\-+=]{4,})/gi,
    },
    {
      name: "URL_TOKEN_PARAM",
      regex:
        /\bhttps?:\/\/[^\s]*[?&](?:token|verify|reset|auth|session|code|magic|signin|access_token|id_token|sig|signature)=[A-Za-z0-9._\-]{6,}\b/gi,
    },
    {
      name: "URL_GUID",
      regex:
        /\bhttps?:\/\/[^\s]*[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}\b/gi,
    },
  ];

  let redactedText = text;

  const alreadyRedacted = /\[REDACTED-[A-Z_]+\]/g;

  for (const { name, regex } of patterns) {
    // Reset lastIndex for global regexes
    regex.lastIndex = 0;
    redactedText = redactedText.replace(regex, (match) => {
      if (alreadyRedacted.test(match)) return match;
      return `[REDACTED-${name}]`;
    });
  }

  return redactedText;
}

function htmlToCleanText(html) {
  let text = html
    .replace(/&nbsp;/gi, " ")
    .replace(/&amp;/gi, "&")
    .replace(/&lt;/gi, "<")
    .replace(/&gt;/gi, ">")
    .replace(/&quot;/gi, '"')
    .replace(/&#39;/gi, "'")
    .replace(/&#x3A;/gi, ":")
    .replace(/&#x3D;/gi, "=");

  text = text
    .replace(/<style[^>]*>[\s\S]*?<\/style>/gi, " ")
    .replace(/<script[^>]*>[\s\S]*?<\/script>/gi, " ")
    .replace(/<!--[\s\S]*?-->/g, " ");

  text = text.replace(/<[^>]+>/g, "  ");

  text = text.replace(/&#(\d+);/g, (match, dec) => String.fromCharCode(dec));
  text = text.replace(/&#x([a-fA-F0-9]+);/g, (match, hex) =>
    String.fromCharCode(parseInt(hex, 16))
  );

  return text
    .replace(/\s+/g, " ") // collapse spaces, newlines, tabs
    .replace(/ \./g, ".") // " ." → "."
    .replace(/ ,/g, ",") // " ," → ","
    .trim();
}

// ---------- Graph call ----------
async function fetchMessageMetadata(access_token, messageId) {
  if (!access_token)
    throw new Error("No access token provided to fetchMessageMetadata");

  const url = `https://graph.microsoft.com/v1.0/me/mailFolders('Inbox')/messages?$filter=conversationId eq '${encodeURIComponent(
    messageId
  )}'&$top=1&$select=subject,from,toRecipients,receivedDateTime,body,bodyPreview,internetMessageId,hasAttachments,importance`;

  const resp = await fetch(url, {
    headers: {
      Authorization: `Bearer ${access_token}`,
      Accept: "application/json",
    },
  });

  const text = await resp.text();
  console.log(text);
  let json;
  try {
    json = JSON.parse(text);
  } catch (e) {
    json = null;
  }


  if (!resp.ok) {
    console.error("Graph returned non-ok:", resp.status, text);
    // If Graph returns JSON error, include it
    const errMsg =
      json && json.error && (json.error.message || json.error.code)
        ? JSON.stringify(json.error)
        : `HTTP ${resp.status}`;
    throw new Error("Graph error: " + errMsg);
  }

  if (!json || !json.value || json.value.length === 0) {
    console.warn("Message not found — likely wrong account. Clearing stored token.");
    await new Promise(r => chrome.storage.local.remove("oauth", r));
    return await interactiveLogin();
  }

  return json;
}

// counters
async function incrementCounter(key) {
  const cur = await new Promise((r) =>
    chrome.storage.local.get(key, (s) => r(s[key] || 0))
  );
  await new Promise((r) => chrome.storage.local.set({ [key]: cur + 1 }, r));
}

async function getCounters() {
  return new Promise((r) =>
    chrome.storage.local.get(["scanned", "safe", "suspicious", "threat"], (s) =>
      r(s)
    )
  );
}

// send to threat engine
async function sendToThreatEngine(meta, sender, retries = 0) {
  try {
    const resp = await fetch(AI_SCAN_URL, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(meta),
    });
    // Network-level failure? Fetch would throw → caught by catch()
    // HTTP-level failure?
    if (!resp.ok) {
      // Try parse JSON error (validation, etc.)
      let errorBody = null;
      try {
        errorBody = await resp.json();
      } catch (_) { }

      throw {
        type: "http_error",
        status: resp.status,
        body: errorBody,
        message: errorBody?.title || `HTTP ${resp.status}`,
      };
    }
    const text = await resp.text();
    let json;
    try {
      json = JSON.parse(text);
    } catch {
      json = { error: text };
    }
    if (!resp.ok) throw new Error("Threat engine error: " + text);
    return json;
  } catch (err) {
    console.error("Threat engine failed:", err);

    // Auto-retry up to 3 times for network errors
    if (
      (err.type === "network_error" || err instanceof TypeError) &&
      retries < 3
    ) {
      retries++;
      console.warn(`Retrying threat engine... (${retries}/3)`);

      // Send retry toast to user
      if (sender.tab?.id) {
        chrome.tabs.sendMessage(sender.tab.id, {
          action: "showToast",
          message: `Connection issue – retrying (${retries}/3)…`,
          type: "warning",
          duration: 8000,
        });
      }

      // Wait progressively longer
      await new Promise((r) => setTimeout(r, 1000 * retries * 2));
      return sendToThreatEngine(meta, sender, retries); // retry
    }

    // Final failure – better message
    const userMessage =
      err.type === "network_error"
        ? "No internet – check your connection"
        : err.message?.includes("timeout") || err.message?.includes("fetch")
          ? "Threat scanner could not be reached at the moment – try again later"
          : "Scan failed – try again";

    if (sender.tab?.id) {
      chrome.tabs.sendMessage(sender.tab.id, {
        action: "showToast",
        message: userMessage,
        type: "error",
        duration: 15000,
      });
    }

    throw err; // let outer catch handle final failure
  }
}

// ---------- Message handling from content script ----------
chrome.runtime.onMessage.addListener((msg, sender, sendResponse) => {
  (async () => {
    try {
      let perf = {};
      console.log(`Message: ${JSON.stringify(msg)}`);
      if (msg.action === "scanEmail") {
        const messageId = msg.messageId;

        const tokenStart = performance.now();
        let token = await ensureAccessToken();
        perf.tokenMs = performance.now() - tokenStart;
        if (!token) throw new Error("Unable to obtain access token");

        const graphStart = performance.now();
        let meta = await fetchMessageMetadata(token, messageId);
        perf.graphMs = performance.now() - graphStart;

        // Safety fallback (shouldn't trigger after above change)
        if (!meta.value || meta.value.length === 0) {
          token = await ensureAccessToken();
          meta = await fetchMessageMetadata(token, messageId);
        }

        // Add a timestamp & url
        meta._scrapedAt = new Date().toISOString();
        meta._sourceUrl = msg.sourceUrl || "";

        perf.graphPayloadBytes = new TextEncoder().encode(
          JSON.stringify(meta)
        ).length;

        // prepare input for threat engine
        const scanInput = {
          from:
            meta.value[0].from?.emailAddress?.address ||
            meta.value[0].from?.emailAddress ||
            "",
          to:
            meta.value[0].toRecipients[0].emailAddress?.address ||
            meta.value[0].toRecipients[0].emailAddress ||
            "",
          subject: redactSensitiveData(meta.value[0].subject || ""),
          bodyPreview: redactSensitiveData(
            htmlToCleanText(meta.value[0].body.content) || ""
          ),
          receivedAt: meta.value[0].receivedDateTime || "",
        };
        perf.enginePayloadBytes = new TextEncoder().encode(
          JSON.stringify(scanInput)
        ).length;

        // call threat engine
        const engineStart = performance.now();
        const threat = await sendToThreatEngine(scanInput, sender, 0);
        perf.engineMs = performance.now() - engineStart;

        // counters
        await incrementCounter("scanned");
        const cat = threat?.category || "";
        if (cat === "High-Risk") {
          await incrementCounter("threat");
        } else if (cat === "Suspicious") {
          await incrementCounter("suspicious");
        } else {
          await incrementCounter("safe");
        }

        // notify content script
        if (sender.tab && sender.tab.id) {
          chrome.tabs.sendMessage(sender.tab.id, {
            action: "threatResult",
            result: threat,
            duration: 12500,
          });
        }

        // send to Power Automate
        const paMeta = {
          Subject: scanInput.subject || "",
          Sender: scanInput.from,
          BodyPreview: (meta.value[0].bodyPreview || "").substring(0, 2000),
          ReceivedAt: scanInput.receivedAt || "",
          RiskScore:
            (threat &&
              (threat.risk_score ?? threat.riskScore ?? threat.RiskScore)) ||
            0,
        };
        perf.paPayloadBytes = new TextEncoder().encode(
          JSON.stringify(paMeta)
        ).length;

        let paResp;
        try {
          const paStart = performance.now();
          paResp = await fetch(REPORT_URL, {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify(paMeta),
          });
          perf.paMs = performance.now() - paStart;

          perf.totalMs = performance.now() - tokenStart;
          console.log("SCAN PERF:\n", perf);

          sendResponse({
            success: true,
            meta,
            threat,
            paStatus: paResp?.status || (paResp.status ?? 0),
          });
          if (sender.tab && sender.tab.id) {
            chrome.tabs.sendMessage(sender.tab.id, {
              action: "showToast",
              message: "Email scan data logged.",
              type: "info",
            });
          }
        } catch (err) {
          paResp = { ok: false, status: 0 };
          sendResponse({
            success: false,
            meta,
            threat,
            paStatus: paResp?.status || (paResp.status ?? 0),
          });
          if (sender.tab && sender.tab.id) {
            chrome.tabs.sendMessage(sender.tab.id, {
              action: "showToast",
              message: "Failed to report email.",
              type: "error",
              duration: 15000,
            });
          }
        }
      } else if (msg.action === "getCounters") {
        const counters = await getCounters();
        sendResponse({ success: true, counters });
      } else if (msg.action === "logout") {
        chrome.storage.local.remove("oauth", () =>
          sendResponse({ success: true })
        );
      } else if (msg.action === "ensureToken") {
        const token = await ensureAccessToken();
        sendResponse({ success: true, token: !!token });
      } else {
        sendResponse({ success: false, error: "unknown_action" });
      }
    } catch (err) {
      console.error("Background handler error:", err);

      let userError = "Something went wrong";
      if (err.message?.includes("refresh failed"))
        userError = "Session expired – re-login required";
      else if (err.message?.includes("Graph error"))
        userError = "Could not read email – try refreshing Outlook";
      else if (err.message?.includes("No access token"))
        userError = "Not signed in – click extension to login";
      else if (err.message?.includes("Network"))
        userError = "No internet connection";

      if (sender.tab?.id) {
        chrome.tabs.sendMessage(sender.tab.id, {
          action: "showToast",
          message: userError,
          type: "error",
          duration: 15000,
        });
      }

      sendResponse({ success: false, error: userError });
    }
  })();
  return true; // signals async sendResponse
});
