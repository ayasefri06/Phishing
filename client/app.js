// ---------------------------------------------------------------------------
// Client web - Plateforme de détection de phishing
// Communique uniquement avec l'API Gateway (point d'entrée unique).
// Le token est stocké en mémoire (variable JS), jamais en localStorage,
// pour limiter l'exposition en cas de XSS.
// ---------------------------------------------------------------------------

let TOKEN = null;
let CURRENT_USER = null;

const API = ""; // même origine que la gateway

// --- Helpers ---------------------------------------------------------------

async function apiCall(path, options = {}) {
  const headers = options.headers || {};
  if (TOKEN) headers["Authorization"] = `Bearer ${TOKEN}`;
  if (options.body) headers["Content-Type"] = "application/json";

  const resp = await fetch(API + path, { ...options, headers });
  let data = null;
  try { data = await resp.json(); } catch (e) { data = null; }

  if (!resp.ok) {
    const erreur = (data && data.erreur) || `Erreur ${resp.status}`;
    throw new Error(erreur);
  }
  return data;
}

function show(el) { el.classList.remove("hidden"); }
function hide(el) { el.classList.add("hidden"); }

// --- Connexion ---------------------------------------------------------------

const loginForm = document.getElementById("login-form");
const loginError = document.getElementById("login-error");

loginForm.addEventListener("submit", async (e) => {
  e.preventDefault();
  hide(loginError);

  const username = document.getElementById("login-username").value.trim();
  const password = document.getElementById("login-password").value;

  try {
    const data = await apiCall("/api/login", {
      method: "POST",
      body: JSON.stringify({ username, password }),
    });
    TOKEN = data.token;
    CURRENT_USER = { username: data.username, role: data.role };
    enterApp();
  } catch (err) {
    loginError.textContent = "Connexion refusée : " + err.message;
    show(loginError);
  }
});

document.getElementById("btn-logout").addEventListener("click", async () => {
  try { await apiCall("/api/logout", { method: "POST" }); } catch (e) {}
  TOKEN = null;
  CURRENT_USER = null;
  hide(document.getElementById("app"));
  hide(document.getElementById("user-bar"));
  show(document.getElementById("login-screen"));
  document.getElementById("login-username").value = "";
  document.getElementById("login-password").value = "";
});

function enterApp() {
  hide(document.getElementById("login-screen"));
  show(document.getElementById("app"));
  show(document.getElementById("user-bar"));

  document.getElementById("user-info").textContent =
    `Connecté : ${CURRENT_USER.username} (${CURRENT_USER.role})`;

  // RBAC côté interface : n'afficher l'onglet audit qu'aux administrateurs
  const auditTab = document.querySelector('.tab-btn[data-tab="audit"]');
  if (CURRENT_USER.role === "administrateur") {
    auditTab.classList.remove("hidden");
  } else {
    auditTab.classList.add("hidden");
  }

  refreshHealth();
  loadReports();
}

// --- Navigation par onglets ---------------------------------------------------

document.querySelectorAll(".tab-btn").forEach((btn) => {
  btn.addEventListener("click", () => {
    document.querySelectorAll(".tab-btn").forEach((b) => b.classList.remove("active"));
    document.querySelectorAll(".tab-content").forEach((c) => hide(c));

    btn.classList.add("active");
    show(document.getElementById(`tab-${btn.dataset.tab}`));

    if (btn.dataset.tab === "reports") loadReports();
    if (btn.dataset.tab === "audit") loadAuditLogs();
  });
});

// --- Soumission d'un signalement ---------------------------------------------

const submitForm = document.getElementById("submit-form");
const submitResult = document.getElementById("submit-result");

submitForm.addEventListener("submit", async (e) => {
  e.preventDefault();
  hide(submitResult);
  submitResult.className = "result hidden";

  const expediteur = document.getElementById("f-expediteur").value.trim();
  const objet = document.getElementById("f-objet").value.trim();
  const contenu = document.getElementById("f-contenu").value.trim();
  const urlsRaw = document.getElementById("f-urls").value;
  const urls = urlsRaw.split("\n").map((u) => u.trim()).filter((u) => u.length > 0);
  const aPieceJointe = document.getElementById("f-piece-jointe").checked;

  try {
    const data = await apiCall("/api/submit", {
      method: "POST",
      body: JSON.stringify({
        expediteur, objet, contenu, urls, a_piece_jointe: aPieceJointe,
      }),
    });

    submitResult.className = `result ${data.score_risque}`;
    submitResult.innerHTML = `
      <strong>Signalement #${data.id} enregistré</strong><br>
      Score de risque : <span class="badge ${data.score_risque}">${data.score_risque.toUpperCase()} (${data.score_numerique}/100)</span>
      <p style="margin-top:10px;"><strong>Justification :</strong> ${escapeHtml(data.justification)}</p>
    `;
    show(submitResult);
    submitForm.reset();
  } catch (err) {
    submitResult.className = "result";
    submitResult.innerHTML = `<span class="error">Erreur : ${escapeHtml(err.message)}</span>`;
    show(submitResult);
  }
});

// --- Liste & recherche des signalements ----------------------------------------

const searchForm = document.getElementById("search-form");
const reportsTbody = document.querySelector("#reports-table tbody");
const reportDetail = document.getElementById("report-detail");

searchForm.addEventListener("submit", (e) => {
  e.preventDefault();
  loadReports();
});

async function loadReports() {
  const expediteur = document.getElementById("s-expediteur").value.trim();
  const score = document.getElementById("s-score").value;
  const motcle = document.getElementById("s-motcle").value.trim();

  const params = new URLSearchParams();
  if (expediteur) params.set("expediteur", expediteur);
  if (score) params.set("score", score);
  if (motcle) params.set("motcle", motcle);

  try {
    const data = await apiCall("/api/reports?" + params.toString());
    reportsTbody.innerHTML = "";
    hide(reportDetail);

    if (data.reports.length === 0) {
      reportsTbody.innerHTML = `<tr><td colspan="7">Aucun signalement trouvé.</td></tr>`;
      return;
    }

    for (const r of data.reports) {
      const tr = document.createElement("tr");
      tr.innerHTML = `
        <td>${r.id}</td>
        <td>${formatDate(r.date_soumission)}</td>
        <td>${escapeHtml(r.expediteur)}</td>
        <td>${escapeHtml(r.objet)}</td>
        <td><span class="badge ${r.score_risque}">${(r.score_risque || "inconnu").toUpperCase()}</span></td>
        <td>${escapeHtml(r.soumis_par)}</td>
        <td><button data-id="${r.id}" class="btn-detail">Détail</button></td>
      `;
      reportsTbody.appendChild(tr);
    }

    document.querySelectorAll(".btn-detail").forEach((btn) => {
      btn.addEventListener("click", () => loadReportDetail(btn.dataset.id));
    });
  } catch (err) {
    reportsTbody.innerHTML = `<tr><td colspan="7" class="error">Erreur : ${escapeHtml(err.message)}</td></tr>`;
  }
}

async function loadReportDetail(id) {
  try {
    const r = await apiCall(`/api/reports/${id}`);
    reportDetail.innerHTML = `
      <h3>Signalement #${r.id}</h3>
      <dl>
        <dt>Date de soumission</dt><dd>${formatDate(r.date_soumission)}</dd>
        <dt>Soumis par</dt><dd>${escapeHtml(r.soumis_par)}</dd>
        <dt>Expéditeur déclaré</dt><dd>${escapeHtml(r.expediteur)}</dd>
        <dt>Objet</dt><dd>${escapeHtml(r.objet)}</dd>
        <dt>Contenu</dt><dd>${escapeHtml(r.contenu)}</dd>
        <dt>URLs détectées</dt><dd>${r.urls.length ? r.urls.map(escapeHtml).join("<br>") : "—"}</dd>
        <dt>Pièce jointe annoncée</dt><dd>${r.a_piece_jointe ? "Oui" : "Non"}</dd>
        <dt>Score de risque</dt><dd><span class="badge ${r.score_risque}">${(r.score_risque || "inconnu").toUpperCase()} (${r.score_numerique}/100)</span></dd>
        <dt>Justification</dt><dd>${escapeHtml(r.justification || "")}</dd>
      </dl>
    `;
    show(reportDetail);
  } catch (err) {
    reportDetail.innerHTML = `<span class="error">Erreur : ${escapeHtml(err.message)}</span>`;
    show(reportDetail);
  }
}

// --- Logs d'audit (admin) -------------------------------------------------------

const auditTbody = document.querySelector("#audit-table tbody");
const auditError = document.getElementById("audit-error");

document.getElementById("btn-refresh-logs").addEventListener("click", loadAuditLogs);

async function loadAuditLogs() {
  hide(auditError);
  try {
    const data = await apiCall("/api/audit/logs");
    auditTbody.innerHTML = "";
    for (const log of data.logs) {
      const tr = document.createElement("tr");
      tr.innerHTML = `
        <td>${log.id}</td>
        <td>${formatDate(log.horodatage)}</td>
        <td>${escapeHtml(log.utilisateur || "")}</td>
        <td>${escapeHtml(log.action)}</td>
        <td>${escapeHtml(log.details || "")}</td>
        <td>${escapeHtml(log.statut || "")}</td>
      `;
      auditTbody.appendChild(tr);
    }
  } catch (err) {
    auditError.textContent = "Erreur : " + err.message;
    show(auditError);
  }
}

// --- Tableau de bord santé des services -----------------------------------------

async function refreshHealth() {
  const healthInfo = document.getElementById("health-info");
  try {
    const data = await apiCall("/api/health");
    const labels = {
      gateway: "Gateway", auth_service: "Auth", analysis_service: "Analyse", audit_service: "Audit"
    };
    healthInfo.innerHTML = Object.entries(data).map(([k, v]) => {
      const cls = v === "up" ? "up" : "down";
      return `<span><span class="dot ${cls}"></span>${labels[k] || k}</span>`;
    }).join("");
  } catch (e) {
    healthInfo.textContent = "État des services indisponible";
  }
}

setInterval(() => { if (TOKEN) refreshHealth(); }, 15000);

// --- Utilitaires --------------------------------------------------------------

function escapeHtml(str) {
  if (str === null || str === undefined) return "";
  return String(str)
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;");
}

function formatDate(iso) {
  if (!iso) return "";
  try {
    const d = new Date(iso + "Z");
    return d.toLocaleString();
  } catch (e) {
    return iso;
  }
}
