"use strict";
// Todo lo que llega del servidor se pinta con textContent: nunca se interpreta como HTML.

const $ = (id) => document.getElementById(id);
const SQLI = "' OR '1'='1' --";
const random = () => Array.from(crypto.getRandomValues(new Uint8Array(6)), (b) => b.toString(16).padStart(2, "0")).join("");
const b64url = (value) => btoa(JSON.stringify(value)).replace(/=+$/, "").replace(/\+/g, "-").replace(/\//g, "_");

async function call(method, path, { json, xml, token } = {}) {
  const headers = {};
  if (token) headers.Authorization = `Bearer ${token}`;
  if (json) headers["Content-Type"] = "application/json";
  if (xml) headers["Content-Type"] = "application/xml";
  const body = json ? JSON.stringify(json) : xml;
  const response = await fetch(path, { method, headers, body });
  const text = await response.text();
  let data = null;
  try { data = JSON.parse(text); } catch { /* no es JSON */ }
  return { method, path, sent: body, status: response.status, text, data };
}

// La app siempre explica sus errores en "detail"; el WAF y API Gateway responden con "message".
function layer(r) {
  if (r.data && r.data.detail !== undefined) return "app";
  if (r.status === 403 && r.data?.message === "Forbidden") return "waf";
  if (r.status === 429) return "limit";
  return "";
}

const NAMES = {
  app: "La frenó la aplicación",
  waf: "La frenó el WAF, antes de llegar a la aplicación",
  limit: "La frenó el límite de peticiones de AWS",
};

function verdict(r, blocked) {
  if (r.status >= 500) return ["bad", `Error del servidor (${r.status}): no prueba nada`];
  const by = layer(r);
  if (by) return [by === "waf" ? "waf" : "app", `${NAMES[by]} (${r.status})`];
  return blocked(r) ? ["app", `Llegó a la aplicación y no tuvo efecto (${r.status})`] : ["bad", `NO SE FRENÓ (${r.status})`];
}

const rejected = (r) => r.status >= 400;

function paint(box, [kind, title], responses, why) {
  const head = document.createElement("p");
  head.className = `verdict ${kind}`;
  head.textContent = title;
  const pre = document.createElement("pre");
  pre.textContent = responses.map((r) => {
    const sent = r.sent ? `\n${r.sent}` : "";
    const got = r.text.replace(/"access_token":"[^"]+"/, '"access_token":"(oculto)"').slice(0, 500);
    return `${r.method} ${r.path}${sent}\n→ ${r.status} ${got}`;
  }).join("\n\n").replace(/"password":"[^"]*"/g, '"password":"(oculta)"');
  box.replaceChildren(head);
  if (why) {
    const p = document.createElement("p");
    p.textContent = why;
    box.append(p);
  }
  box.append(pre);
  box.hidden = false;
}

class Unavailable extends Error {}

async function newUser() {
  const user = { email: `prueba-${random()}@fleetsec.example`, password: `clave-${random()}` };
  const made = await call("POST", "auth/register", { json: { ...user, name: "Prueba", document: "1000000000" } });
  if (made.status !== 201) throw new Unavailable(`No se pudo crear el usuario de prueba (${made.status}). Espera 5 minutos: hay un límite por IP.`);
  return user;
}

async function signIn() {
  const user = await newUser();
  const r = await call("POST", "auth/login", { json: user });
  if (r.status !== 200) throw new Unavailable(`No se pudo iniciar sesión (${r.status}). Espera 5 minutos: hay un límite por IP.`);
  return r.data.access_token;
}

// Dos usuarios por visita: el dueño del vehículo y el atacante. Se crean al primer uso.
let session;
function users() {
  session ??= (async () => {
    const owner = await signIn();
    const attacker = await signIn();
    const letters = Array.from(crypto.getRandomValues(new Uint8Array(3)), (b) => String.fromCharCode(65 + (b % 26))).join("");
    const plate = letters + String(crypto.getRandomValues(new Uint16Array(1))[0] % 1000).padStart(3, "0");
    const made = await call("POST", "vehicles", { token: owner, json: { plate, model: "Camión de prueba" } });
    if (made.status !== 201) throw new Unavailable(`No se pudo crear el vehículo de prueba (${made.status}). Inténtalo de nuevo.`);
    return { owner, attacker, vehicle: made.data };
  })().catch((error) => { session = undefined; throw error; });
  return session;
}

const CASES = [
  {
    name: "Uso normal",
    about: "Un usuario entra y consulta su propio vehículo. Las defensas no deben estorbar.",
    async run() {
      const { owner, vehicle } = await users();
      const r = await call("GET", `vehicles/${vehicle.id}`, { token: owner });
      return [r.status === 200 ? ["ok", "Permitido, como debe ser (200)"] : ["bad", `Falló el uso legítimo (${r.status})`], [r]];
    },
  },
  {
    name: "Inyección SQL en el login",
    about: "Escribe código SQL en el correo para entrar sin contraseña.",
    without: "Sin defensa: entra con la primera cuenta de la base, que suele ser la del administrador.",
    async run() {
      const r = await call("POST", "auth/login", { json: { email: SQLI, password: "x" } });
      return [verdict(r, rejected), [r]];
    },
  },
  {
    name: "Inyección SQL en el buscador",
    about: "Intenta que la búsqueda por placa devuelva todos los vehículos.",
    without: "Sin defensa: devuelve los vehículos de todos los clientes.",
    async run() {
      const { owner } = await users();
      const r = await call("GET", `vehicles?plate=${encodeURIComponent(SQLI)}`, { token: owner });
      return [verdict(r, () => Array.isArray(r.data) && r.data.length === 0), [r]];
    },
  },
  {
    name: "Ver el vehículo de otra persona (IDOR)",
    about: "Un usuario válido cambia el número de la dirección. El WAF no puede saber de quién es cada vehículo.",
    without: "Sin defensa: basta con ir cambiando el número para leer los datos de todos.",
    async run() {
      const { attacker, vehicle } = await users();
      const r = await call("GET", `vehicles/${vehicle.id}`, { token: attacker });
      return [verdict(r, rejected), [r]];
    },
  },
  {
    name: "Registrarse como administrador",
    about: "Agrega el campo role al registro (mass assignment).",
    without: "Sin defensa: cualquiera se crea una cuenta de administrador.",
    async run() {
      const json = { email: `prueba-${random()}@fleetsec.example`, name: "Prueba", document: "1000000000", password: `clave-${random()}`, role: "admin" };
      const r = await call("POST", "auth/register", { json });
      return [verdict(r, rejected), [r]];
    },
  },
  {
    name: "Token falsificado sin firma",
    about: "Envía un JWT con alg: none que dice ser el usuario 1.",
    without: "Sin defensa: se suplanta a cualquier usuario sin conocer su contraseña.",
    async run() {
      const now = Math.floor(Date.now() / 1000);
      const token = `${b64url({ alg: "none", typ: "JWT" })}.${b64url({ sub: "1", iat: now, exp: now + 600 })}.`;
      const r = await call("GET", "users/me", { token });
      return [verdict(r, rejected), [r]];
    },
  },
  {
    name: "Leer archivos del servidor (path traversal)",
    about: "Pide un reporte con una ruta que sale de su carpeta.",
    without: "Sin defensa: descarga archivos internos, como configuraciones o claves.",
    async run() {
      const { owner } = await users();
      const r = await call("GET", `reports?file=${encodeURIComponent("../../../etc/passwd")}`, { token: owner });
      return [verdict(r, rejected), [r]];
    },
  },
  {
    name: "Usar el servidor como puente (SSRF)",
    about: "Le pide al servidor que visite la dirección interna donde AWS guarda credenciales.",
    without: "Sin defensa: se roban las credenciales de AWS. Es parte del incidente de FleetSec.",
    async run() {
      const { owner } = await users();
      const r = await call("POST", "integrations/fetch", { token: owner, json: { url: "http://169.254.169.254/latest/meta-data/" } });
      return [verdict(r, rejected), [r]];
    },
  },
  {
    name: "XML malicioso (XXE)",
    about: "Sube un XML que intenta incluir un archivo del servidor.",
    without: "Sin defensa: el contenido del archivo aparece en la respuesta.",
    async run() {
      const { owner } = await users();
      const xml = '<!DOCTYPE a [<!ENTITY x SYSTEM "file:///etc/hostname">]><positions><position plate="&x;" lat="1" lon="1"/></positions>';
      const r = await call("POST", "telemetry/import", { token: owner, xml });
      return [verdict(r, rejected), [r]];
    },
  },
  {
    name: "Adivinar la contraseña (fuerza bruta)",
    about: "Prueba 6 contraseñas seguidas contra una cuenta inventada. El WAF tolera más intentos; la app corta al sexto.",
    without: "Sin defensa: se pueden probar millones de contraseñas.",
    async run() {
      const email = `prueba-${random()}@fleetsec.example`;
      const tries = [];
      for (let i = 1; i <= 6; i++) tries.push(await call("POST", "auth/login", { json: { email, password: `intento-${i}` } }));
      const last = tries.at(-1);
      return [last.status === 429 ? verdict(last, rejected) : ["bad", `NO SE FRENÓ tras 6 intentos (${last.status})`], tries];
    },
  },
];

async function attempt(entry) {
  entry.button.disabled = true;
  try {
    const [result, responses] = await entry.case.run();
    paint(entry.box, result, responses, entry.case.without);
    return result[0];
  } catch (error) {
    paint(entry.box, ["bad", error instanceof Unavailable ? error.message : "No se pudo completar la prueba. Revisa tu conexión."], []);
    return "error";
  } finally {
    entry.button.disabled = false;
  }
}

const entries = CASES.map((item) => {
  const li = document.createElement("li");
  const row = document.createElement("div");
  row.className = "row case";
  const text = document.createElement("div");
  const title = document.createElement("h3");
  title.textContent = item.name;
  const about = document.createElement("p");
  about.textContent = item.about;
  text.append(title, about);
  const button = document.createElement("button");
  button.type = "button";
  button.textContent = "Probar";
  button.setAttribute("aria-label", `Probar: ${item.name}`);
  row.append(text, button);
  const box = document.createElement("div");
  box.className = "result";
  box.setAttribute("aria-live", "polite");
  box.hidden = true;
  li.append(row, box);
  $("cases").append(li);
  const entry = { case: item, button, box };
  button.addEventListener("click", () => attempt(entry));
  return entry;
});

$("all").addEventListener("click", async () => {
  $("all").disabled = true;
  const count = { ok: 0, waf: 0, app: 0, bad: 0, error: 0 };
  for (const entry of entries) {
    $("summary").textContent = `Probando: ${entry.case.name}…`;
    count[await attempt(entry)]++;
  }
  $("summary").textContent = `Uso normal permitido: ${count.ok}. Ataques frenados por el WAF: ${count.waf}. Frenados por la aplicación o sus límites: ${count.app}. `
    + `Sin frenar o con error del servidor: ${count.bad}. Sin completar: ${count.error}.`;
  $("all").disabled = false;
});

document.querySelectorAll("[data-fill]").forEach((button) => button.addEventListener("click", async () => {
  button.disabled = true;
  try {
    const kind = button.dataset.fill;
    const user = kind === "sqli" ? { email: SQLI, password: "x" } : await newUser();
    $("email").value = user.email;
    $("password").value = kind === "wrong" ? "contraseña equivocada" : user.password;
    $("login-result").hidden = true;
  } catch (error) {
    paint($("login-result"), ["bad", error instanceof Unavailable ? error.message : "No se pudo preparar el usuario. Revisa tu conexión."], []);
  } finally {
    button.disabled = false;
  }
}));

$("login").addEventListener("submit", async (event) => {
  event.preventDefault();
  try {
    const r = await call("POST", "auth/login", { json: { email: $("email").value, password: $("password").value } });
    const attack = $("email").value === SQLI;
    const result = r.status === 200 && !attack ? ["ok", "Sesión iniciada (200)"] : verdict(r, rejected);
    paint($("login-result"), result, [r]);
  } catch {
    paint($("login-result"), ["bad", "No se pudo conectar con la API."], []);
  }
});
