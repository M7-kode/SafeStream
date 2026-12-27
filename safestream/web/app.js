const $ = (id) => document.getElementById(id);
let boxes = [];      // the wall, without any password
let current = null;  // the open box, password included: forgotten when the drawer closes
let isNew = true;    // first launch: no vault yet
const number = (n) => String(n).padStart(3, "0");

async function call(method, path, body) {
  let answer;
  try {
    answer = await fetch(`/api/${path}`, {
      method,
      headers: body ? { "Content-Type": "application/json" } : {},
      body: method === "GET" ? undefined : JSON.stringify(body ?? {}),
    });
  } catch {
    throw new Error("SafeStream ne répond plus. Relance-le dans le terminal.");
  }
  const data = await answer.json();
  if (answer.status === 401) showDoor("Le coffre s'est refermé.");
  if (!answer.ok) throw new Error(data.erreur);
  return data;
}

function make(tag, props = {}, ...children) {
  const node = Object.assign(document.createElement(tag), props);
  node.append(...children);
  return node;
}

let announceTimer;
function announce(text) {
  $("annonce").textContent = text;
  clearTimeout(announceTimer);
  announceTimer = setTimeout(() => { $("annonce").textContent = ""; }, 4000);
}

/* Run a form: button disabled meanwhile, error shown inside the form */
function onSubmit(form, action) {
  form.addEventListener("submit", async (event) => {
    event.preventDefault();
    const button = form.querySelector(".laiton");
    const error = form.querySelector(".erreur");
    error.textContent = "";
    button.disabled = true;
    try {
      await action();
    } catch (problem) {
      error.textContent = problem.message;
    } finally {
      button.disabled = false;
    }
  });
}

/* ---- The door ---- */
function showDoor(reason = "") {
  boxes = [];
  forget();
  for (const d of document.querySelectorAll("dialog")) d.close();
  for (const f of document.querySelectorAll("form")) f.reset();
  $("mur").replaceChildren();
  $("recherche").value = "";
  $("salle").hidden = true;
  $("porte").hidden = false;
  $("double").hidden = !isNew;
  $("maitre2").required = isNew;
  $("maitre").autocomplete = isNew ? "new-password" : "current-password";
  $("tourner").textContent = isNew ? "Créer le coffre" : "Ouvrir";
  $("consigne").textContent = isNew
    ? "Choisis un mot de passe maître d'au moins 12 caractères. Une phrase marche bien. Si tu l'oublies, personne ne pourra rouvrir le coffre."
    : reason || "Le coffre est fermé.";
  $("maitre").focus();
}

onSubmit($("entree"), async () => {
  const master = $("maitre").value;
  if (isNew && master !== $("maitre2").value) throw new Error("Les deux mots de passe sont différents.");
  const door = $("porte");
  door.classList.remove("refuse");
  door.classList.add("cherche-cle");
  try {
    await call("POST", isNew ? "creer" : "ouvrir", { maitre: master });
    isNew = false;
    $("entree").reset();
    await showRoom();
  } catch (problem) {
    door.classList.add("refuse");
    $("maitre").select();
    throw problem;
  } finally {
    door.classList.remove("cherche-cle");
  }
});

/* ---- The wall ---- */
async function showRoom() {
  $("porte").hidden = true;
  $("salle").hidden = false; // visible first: the wall measures its columns
  await refresh();
}

async function refresh() {
  boxes = (await call("GET", "casiers")).casiers;
  drawWall();
}

function drawWall() {
  const query = $("recherche").value.trim().toLocaleLowerCase("fr");
  const plain = (s) => s.normalize("NFD").replace(/\p{M}/gu, "").toLocaleLowerCase("fr");
  const found = boxes.filter((b) => plain(`${b.nom} ${b.identifiant} ${number(b.numero)}`).includes(plain(query)));
  const doors = found.map((b) => {
    const warning = b.repete ? "Mot de passe réutilisé" : b.faible ? "Mot de passe faible" : "";
    const button = make("button", { className: warning ? "revoir" : "" },
      make("span", { className: "plaque", textContent: number(b.numero) }),
      make("strong", { textContent: b.nom }),
      make("small", { textContent: warning || b.identifiant }));
    button.addEventListener("click", () => openBox(b.id));
    return [b.numero, button];
  });
  $("mur").hidden = false;
  if (!query) { // free boxes: every gap, then enough to finish the wall
    const taken = new Set(boxes.map((b) => b.numero));
    const columns = getComputedStyle($("mur")).gridTemplateColumns.split(" ").length;
    const last = Math.ceil(Math.max(20, Math.max(0, ...taken) + 1) / columns) * columns;
    for (let n = 1; n <= last; n++) {
      if (taken.has(n)) continue;
      const button = make("button", { className: "libre" },
        make("span", { className: "plaque", textContent: number(n) }), make("small", { textContent: "Libre" }));
      button.addEventListener("click", () => editBox(null, n));
      doors.push([n, button]);
    }
  }
  doors.sort((a, b) => a[0] - b[0]);
  $("mur").replaceChildren(...doors.map(([, button]) => make("li", {}, button)));
  $("mur").hidden = !doors.length;
  $("rien").hidden = doors.length > 0;
  $("rien").textContent = `Aucun casier ne correspond à « ${$("recherche").value} ».`;
  const review = boxes.filter((b) => b.repete || b.faible).length;
  $("constat").textContent = !boxes.length ? "Tous les casiers sont libres. Ouvre-en un pour y ranger ton premier identifiant."
    : `${boxes.length} casier${boxes.length > 1 ? "s" : ""} occupé${boxes.length > 1 ? "s" : ""}. ${review ? `${review} mot${review > 1 ? "s" : ""} de passe à changer.` : "Aucun mot de passe réutilisé ni trop court."}`;
}
$("recherche").addEventListener("input", drawWall);
addEventListener("resize", () => { if (!$("salle").hidden) drawWall(); });
document.addEventListener("keydown", (event) => {
  if (event.key === "/" && !$("salle").hidden && !event.target.closest("input, textarea, dialog")) {
    event.preventDefault();
    $("recherche").focus();
  }
});

/* ---- The drawer ---- */
function forget() {
  current = null;
  $("champs").replaceChildren();
  $("edition").reset();
}
$("tiroir").addEventListener("close", forget);
for (const b of document.querySelectorAll("[data-ferme]")) b.addEventListener("click", () => b.closest("dialog").close());

async function openBox(id) {
  try {
    current = await call("GET", `casiers/${id}`);
  } catch (problem) {
    return announce(problem.message);
  }
  $("lecture").hidden = false;
  $("edition").hidden = true;
  $("numero").textContent = number(current.numero);
  $("titre").textContent = current.nom;
  const line = boxes.find((b) => b.id === id);
  $("alerte").textContent = line?.repete ? "Ce mot de passe sert aussi dans un autre casier. Change-le." : line?.faible ? "Ce mot de passe est trop facile à deviner. Change-le." : "";
  $("vider").textContent = "Vider ce casier";
  $("vider").className = "";

  const rows = [];
  const row = (label, content, ...tools) => rows.push(make("div", {}, make("dt", { textContent: label }),
    content, make("dd", { className: "outils" }, ...tools)));
  const copier = (label, value, secret) => {
    const b = make("button", { textContent: "Copier", ariaLabel: `Copier ${label}` });
    b.addEventListener("click", () => copy(value, secret));
    return b;
  };
  if (current.identifiant) row("Identifiant", make("dd", { textContent: current.identifiant }), copier("l'identifiant", current.identifiant, false));
  if (current.secret) {
    const secret = current.secret;
    const hidden = "•".repeat(12); // always 12: the length stays private
    const text = make("dd", { className: "mono", textContent: hidden });
    const show = make("button", { textContent: "Voir" });
    show.addEventListener("click", () => {
      const reveal = show.textContent === "Voir";
      text.textContent = reveal ? secret : hidden;
      show.textContent = reveal ? "Cacher" : "Voir";
    });
    row("Mot de passe", text, show, copier("le mot de passe", secret, true));
  }
  if (/^https?:\/\//i.test(current.adresse)) row("Adresse", make("dd", {}, make("a", { href: current.adresse, target: "_blank", rel: "noopener noreferrer", textContent: current.adresse })));
  if (current.note) row("Note", make("dd", { textContent: current.note }));
  row("Dernier changement", make("dd", { textContent: new Date(current.modifie * 1000).toLocaleDateString("fr", { dateStyle: "long" }) }));
  $("champs").replaceChildren(...rows);
  if (!$("tiroir").open) $("tiroir").showModal();
}

function editBox(box, n) {
  const form = $("edition");
  form.reset();
  form.querySelector(".erreur").textContent = "";
  form.dataset.numero = n ?? "";
  $("lecture").hidden = true;
  form.hidden = false;
  const free = () => { for (let i = 1; ; i++) if (!boxes.some((b) => b.numero === i)) return i; };
  $("numero").textContent = number(box?.numero ?? n ?? free());
  if (box) for (const name of ["nom", "identifiant", "secret", "adresse", "note"]) form.elements[name].value = box[name];
  if (!$("tiroir").open) $("tiroir").showModal();
  form.elements.nom.focus();
}
$("ajouter").addEventListener("click", () => editBox(null));
$("modifier").addEventListener("click", () => editBox(current));
$("annuler").addEventListener("click", () => (current ? openBox(current.id) : $("tiroir").close()));

onSubmit($("edition"), async () => {
  const form = $("edition");
  const data = Object.fromEntries(["nom", "identifiant", "secret", "adresse", "note"].map((n) => [n, form.elements[n].value]));
  if (!current && form.dataset.numero) data.numero = Number(form.dataset.numero);
  const { id } = await (current ? call("PUT", `casiers/${current.id}`, data) : call("POST", "casiers", data));
  await refresh();
  await openBox(id);
  announce("Rangé et chiffré.");
});

$("generer").addEventListener("click", async () => {
  try {
    const { secret } = await call("POST", "generer", { longueur: $("longueur").valueAsNumber || 20, symboles: $("symboles").checked });
    $("secret").value = secret;
  } catch (problem) {
    $("edition").querySelector(".erreur").textContent = problem.message;
  }
});

$("vider").addEventListener("click", async () => {
  if (!$("vider").className) {
    $("vider").textContent = "Confirmer : tout effacer";
    $("vider").className = "danger";
    return;
  }
  try {
    await call("DELETE", `casiers/${current.id}`);
    $("tiroir").close();
    await refresh();
    announce("Casier vidé.");
  } catch (problem) {
    announce(problem.message);
  }
});

/* ---- Clipboard: a copied password is erased after 30 s ---- */
let eraseAt = 0;
async function copy(value, secret) {
  try {
    await navigator.clipboard.writeText(value);
  } catch {
    return announce("Le navigateur a refusé la copie.");
  }
  eraseAt = secret ? Date.now() + 30000 : 0;
  announce(secret ? "Copié. Effacé du presse-papiers dans 30 secondes." : "Copié.");
}
async function eraseClipboard() {
  // Browsers only allow this while the page has focus: otherwise it waits for your return.
  if (!eraseAt || Date.now() < eraseAt || !document.hasFocus()) return;
  try {
    await navigator.clipboard.writeText("");
    eraseAt = 0;
  } catch { /* tried again at the next tick */ }
}
setInterval(eraseClipboard, 1000);
addEventListener("focus", eraseClipboard);

/* ---- Settings ---- */
$("reglages").addEventListener("click", () => $("bureau").showModal());
onSubmit($("importer"), async () => {
  const file = $("importer").querySelector("[type=file]").files[0];
  const { ajoutes } = await call("POST", "importer", { csv: await file.text() });
  $("importer").reset();
  $("bureau").close();
  await refresh();
  announce(`${ajoutes} identifiant${ajoutes > 1 ? "s" : ""} rangé${ajoutes > 1 ? "s" : ""}. Efface maintenant le fichier CSV.`);
});
onSubmit($("changer"), async () => {
  const { ancien, nouveau, encore } = Object.fromEntries(new FormData($("changer")));
  if (nouveau !== encore) throw new Error("Les deux nouveaux mots de passe sont différents.");
  await call("POST", "maitre", { ancien, nouveau });
  $("changer").reset();
  $("bureau").close();
  announce("Mot de passe maître changé.");
});

/* ---- Closing ---- */
$("fermer").addEventListener("click", async () => {
  try {
    await call("POST", "fermer");
  } catch { /* already closed */ }
  showDoor();
});
setInterval(async () => { // asking for the state does not count as activity
  if ($("salle").hidden) return;
  try {
    const state = await call("GET", "etat");
    if (!state.ouvert) showDoor(`Le coffre s'est refermé. Il le fait après ${Math.round(state.delai / 60)} min sans activité.`);
  } catch {
    showDoor("SafeStream est arrêté. Relance-le dans le terminal.");
  }
}, 5000);

try {
  const state = await call("GET", "etat");
  isNew = !state.existe;
  await (state.ouvert ? showRoom() : showDoor());
} catch (problem) {
  showDoor(problem.message);
}
