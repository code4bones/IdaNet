"use strict";

const element = id => document.getElementById(id);
const tabs = Array.from(document.querySelectorAll("[data-tab]"));
const jobFilters = Array.from(document.querySelectorAll("[data-job-filter]"));
const numberFormat = new Intl.NumberFormat("ru");
const timeFormat = new Intl.DateTimeFormat("ru-RU", { dateStyle: "short", timeStyle: "medium" });
const terminal = new Set(["succeeded", "failed", "cancelled", "timeout"]);
const jobLabels = {
  accepted: "Принято",
  queued: "В очереди",
  running: "Выполняется",
  succeeded: "Готово",
  failed: "Ошибка",
  cancelled: "Отменено",
  timeout: "Истёк срок",
};
const debugLabels = {
  notask: "Процесс не запущен",
  running: "Процесс запущен",
  suspended: "Процесс приостановлен",
};
const refreshButtons = {
  binary: element("binary-refresh"), jobs: element("jobs-refresh"), help: element("help-refresh"),
};
const refreshing = new Set();
const openGroups = new Set();
const methodDetails = new Map();

let route = { tab: "binary", item: "" };
let instanceId = "";
let instanceKey = "";
let binaryKey = "";
let jobs = [];
let jobSignature = null;
let deferredResult = null;
let jobFilter = "all";
let catalog = null;

function node(tag, className = "", text) {
  const item = document.createElement(tag);
  if (className) item.className = className;
  if (text !== undefined) item.textContent = text;
  return item;
}

function hashFor(tab, item = "") {
  return item ? "#" + tab + "/" + encodeURIComponent(item) : "#" + tab;
}

function link(text, tab, item, className = "") {
  const anchor = node("a", className, text);
  anchor.href = hashFor(tab, item);
  return anchor;
}

function notice(id, message = "", error = false) {
  const banner = element(id);
  banner.textContent = message;
  banner.classList.toggle("error", error);
  banner.hidden = !message;
}

function date(seconds) {
  return Number.isFinite(seconds) ? timeFormat.format(seconds * 1000) : "—";
}

function jsonBlock(value) {
  const pre = node("pre");
  pre.append(node("code", "", JSON.stringify(value, null, 2)));
  return pre;
}

function detailBlock(title, value) {
  const details = node("details", "schema");
  details.append(node("summary", "", title), jsonBlock(value));
  return details;
}

function facts(entries) {
  const list = node("dl", "facts");
  for (const [label, value, monospace] of entries) {
    const row = node("div", "fact");
    row.append(node("dt", "", label), node("dd", monospace ? "mono" : "", value ?? "—"));
    list.append(row);
  }
  return list;
}

function factPanel(title, entries) {
  const panel = node("section", "panel fact-panel");
  panel.append(node("h2", "", title), facts(entries));
  return panel;
}

async function request(path, rpcMethod, params) {
  const options = { signal: AbortSignal.timeout(24000) };
  if (rpcMethod) {
    options.method = "POST";
    options.headers = { "Content-Type": "application/json", "X-IDA-Instance": instanceId };
    options.body = JSON.stringify({ jsonrpc: "2.0", id: rpcMethod, method: rpcMethod, params });
  }
  const response = await fetch(path, options);
  const payload = await response.json();
  if (payload.error) {
    throw new Error(payload.error.message + " (" + payload.error.code + ")");
  }
  if (!response.ok) throw new Error("HTTP " + response.status);
  return rpcMethod ? payload.result : payload;
}

function rpc(method, params = {}) {
  return request("/rpc", method, params);
}

function changeInstance(health) {
  const key = JSON.stringify([health.instance_id, health.pid, health.started_at]);
  if (key !== instanceKey) {
    instanceKey = key;
    instanceId = health.instance_id;
    jobs = [];
    jobSignature = null;
    deferredResult = null;
    catalog = null;
    methodDetails.clear();
    openGroups.clear();
    if (instanceId) {
      element("binary-content").hidden = true;
      element("jobs-content").hidden = true;
      element("help-content").hidden = true;
      element("job-summary").hidden = true;
      element("help-summary").hidden = true;
    }
  }
}

async function connect() {
  const status = element("connection-state");
  try {
    const health = await request("/healthz");
    changeInstance(health);
    status.classList.remove("offline");
    status.classList.add("online");
    status.textContent = "Подключено";
    const label = element("connection-instance");
    label.textContent = health.instance_id;
    label.hidden = !health.instance_id;
    notice("connection-error");
    return health;
  } catch (error) {
    status.classList.remove("online");
    status.classList.add("offline");
    status.textContent = "Нет связи";
    element("connection-instance").hidden = true;
    notice("connection-error", "Сервис IdaNet недоступен. " + error.message, true);
    throw error;
  }
}

async function loadBinary(health) {
  const name = health.root_filename;
  const subtitle = element("binary-subtitle");
  const content = element("binary-content");
  element("binary-title").textContent = name || "Бинарник";
  if (!health.idb_path && !health.input_path) {
    subtitle.hidden = true;
    content.hidden = true;
    notice("binary-status", "В IDA не открыта база.");
    return;
  }

  const key = instanceKey;
  const [statusResult, databaseResult] = await Promise.allSettled([rpc("system.status"), rpc("idb.info")]);
  if (key !== instanceKey) return;
  const status = statusResult.value || health;
  const database = databaseResult.value || {};
  subtitle.textContent = [
    status.kernel_version && "IDA " + status.kernel_version,
    status.processor,
    status.server && status.server.host + ":" + status.server.port,
  ].filter(Boolean).join(" · ");
  subtitle.hidden = !subtitle.textContent;
  const metrics = [
    ["Функции", database.function_count], ["Сегменты", database.segment_count],
    ["Строки", database.string_count], ["Точки входа", database.entry_count],
    ["Модули импорта", database.import_module_count],
  ];
  element("binary-metrics").replaceChildren(...metrics.map(([label, count]) => {
    const tile = node("div", "metric");
    tile.append(node("dt", "", label), node("dd", "", count == null ? "—" : numberFormat.format(count)));
    return tile;
  }));
  const db = factPanel("База анализа", [
    ["Входной файл", status.input_path || null, true],
    ["Файл IDB", status.idb_path || null, true],
    ["Процессор", status.processor || null, true],
    ["Контекст IDB", status.dbctx_id, true],
  ]);
  const range = factPanel("Адреса", [
    ["Начало диапазона", status.min_ea, true], ["Конец диапазона", status.max_ea, true],
    ["Точка входа", status.start_ea, true], ["Функция main", status.main_ea, true],
  ]);
  const dbg = status.debugger;
  const runtime = factPanel("Сеанс IDA", [
    ["Инстанс", status.instance_id, true], ["PID IDA", status.pid, true],
    ["Методы RPC", status.method_count ?? status.methods, true],
    ["Отладчик", dbg?.loaded ? dbg.name : dbg && "Не загружен", true],
    ["Состояние", dbg && (debugLabels[dbg.process_state_name] || dbg.process_state_name)],
  ]);
  element("binary-facts").replaceChildren(db, range, runtime);
  content.hidden = false;
  const failures = [statusResult, databaseResult].filter(result => result.status === "rejected");
  notice("binary-status", failures.length ? "Часть данных недоступна. " + failures[0].reason.message : "", !!failures.length);
}

function badge(state) {
  const known = Object.hasOwn(jobLabels, state);
  return node("span", known ? "pill " + state : "pill", known ? jobLabels[state] : state);
}

function visibleJobs() {
  if (jobFilter === "active") return jobs.filter(job => !terminal.has(job.state));
  if (jobFilter === "finished") return jobs.filter(job => terminal.has(job.state));
  return jobs;
}

function markSelectedJob() {
  for (const row of element("job-rows").children) {
    const selected = row.dataset.job === route.item;
    row.classList.toggle("selected", selected);
    const anchor = row.querySelector("a");
    if (selected) anchor.setAttribute("aria-current", "true");
    else anchor.removeAttribute("aria-current");
  }
}

function renderJobList() {
  const active = jobs.filter(job => !terminal.has(job.state)).length;
  const summary = element("job-summary");
  summary.textContent = "Активных: " + numberFormat.format(active) +
    " · Завершённых: " + numberFormat.format(jobs.length - active);
  summary.hidden = false;
  const displayed = visibleJobs();
  element("job-table").hidden = !displayed.length;
  const empty = element("job-empty");
  empty.hidden = !!displayed.length;
  empty.textContent = jobs.length ? "В этой категории заданий нет." : "История заданий пуста.";
  const rows = displayed.map(job => {
    const row = node("tr");
    row.dataset.job = job.job_id;
    const method = node("td");
    const anchor = link(job.method, "jobs", job.job_id, "job-link mono");
    anchor.title = job.job_id;
    method.append(anchor);
    const status = node("td");
    status.append(badge(job.state));
    row.append(method, status, node("td", "job-date", date(job.created_at)));
    return row;
  });
  element("job-rows").replaceChildren(...rows);
  markSelectedJob();
}

function renderJobDetail() {
  const panel = element("job-detail");
  const job = jobs.find(candidate => candidate.job_id === route.item);
  if (!job) {
    panel.replaceChildren(node("p", "empty", route.item
      ? "Задание недоступно в истории этого сеанса."
      : "Выберите задание, чтобы увидеть его прогресс и результат."));
    return;
  }
  const heading = node("div", "detail-heading");
  const title = node("h2", "mono");
  title.append(link(job.method, "help", job.method, "method-link"));
  heading.append(title, badge(job.state));
  const rows = facts([
    ["Идентификатор", job.job_id, true], ["Создано", date(job.created_at)],
    ["Запущено", date(job.started_at)], ["Завершено", date(job.finished_at)],
  ]);
  const content = [heading, rows];
  if (job.progress) {
    const { message, done, total } = job.progress;
    const section = node("div", "section-inline");
    section.append(node("h3", "", "Прогресс"));
    if (Number.isFinite(done) && Number.isFinite(total) && total > 0) {
      const meter = node("progress", "progress");
      meter.setAttribute("aria-label", "Прогресс задания");
      meter.max = total;
      meter.value = done;
      section.append(meter, node("div", "descriptor", done + " / " + total));
    }
    if (message && message !== job.state) section.append(node("p", "subtitle", message));
    content.push(section);
  }
  if (job.error || job.result !== null && job.result !== undefined) {
    const section = node("div", "section-inline");
    section.append(node("h3", "", job.error ? "Ошибка" : "Результат"), jsonBlock(job.error || job.result));
    content.push(section);
  } else if (job.result_available) {
    content.push(deferredResultSection(job));
  }
  panel.replaceChildren(...content);
}

function deferredResultSection(job) {
  const section = node("div", "section-inline");
  section.append(node("h3", "", "Результат"));
  const current = deferredResult?.jobId === job.job_id ? deferredResult : null;
  if (current?.state === "ready") {
    section.append(jsonBlock(current.value));
    return section;
  }
  const button = node("button", "button", current?.state === "loading" ? "Загрузка…" : "Загрузить результат");
  button.type = "button";
  button.disabled = current?.state === "loading";
  button.addEventListener("click", async () => {
    const request = { jobId: job.job_id, state: "loading" };
    deferredResult = request;
    renderJobDetail();
    try {
      request.value = await rpc("jobs.result", { job_id: job.job_id });
      request.state = "ready";
    } catch (error) {
      request.state = "error";
      request.error = error.message;
    }
    if (deferredResult === request && route.tab === "jobs" && route.item === job.job_id) {
      renderJobDetail();
    }
  });
  section.append(button);
  if (current?.error) section.append(node("p", "doc-error", current.error));
  return section;
}

async function loadJobs() {
  const key = instanceKey;
  const result = await rpc("jobs.list", { limit: 1000 });
  if (key !== instanceKey) return;
  jobs = result.jobs;
  const signature = JSON.stringify(jobs);
  if (signature !== jobSignature) {
    jobSignature = signature;
    renderJobList();
    renderJobDetail();
  }
  element("jobs-content").hidden = false;
  notice("jobs-status");
}

function updateTocSelection() {
  for (const anchor of element("help-toc").querySelectorAll("a[data-method]")) {
    if (anchor.dataset.method === route.item) {
      anchor.setAttribute("aria-current", "page");
      anchor.closest("details").open = true;
    } else {
      anchor.removeAttribute("aria-current");
    }
  }
}

function renderToc() {
  if (!catalog) return;
  const filter = element("help-search").value.trim().toLowerCase();
  const toc = element("help-toc");
  const groups = [];
  for (const group of catalog.groups) {
    const methods = group.methods.filter(method =>
      !filter || (method.name + " " + method.summary).toLowerCase().includes(filter));
    if (!methods.length) continue;
    const details = node("details", "toc-group");
    details.dataset.group = group.name;
    details.open = Boolean(filter) || openGroups.has(group.name) || route.item === group.name ||
      methods.some(method => method.name === route.item);
    const summary = node("summary");
    summary.append(node("code", "", group.name), node("span", "toc-count", methods.length));
    const links = node("div", "toc-methods");
    for (const method of methods) {
      const anchor = link(method.name, "help", method.name, "toc-method mono");
      anchor.dataset.method = method.name;
      links.append(anchor);
    }
    details.append(summary, links);
    if (!filter) {
      details.addEventListener("toggle", () => {
        if (details.open) openGroups.add(group.name);
        else openGroups.delete(group.name);
      });
    }
    groups.push(details);
  }
  toc.replaceChildren(...(groups.length ? groups : [node("p", "empty", "Методы не найдены.")]));
  updateTocSelection();
}

function groupOverview() {
  const body = node("div", "group-grid");
  for (const group of catalog.groups) {
    const card = link("", "help", group.name, "group-card");
    const title = node("strong", "group-card-title");
    title.append(node("code", "", group.name), node("span", "", group.count));
    card.append(title, node("p", "", group.description));
    body.append(card);
  }
  const sections = [node("h2", "", "Группы методов"), body];
  if (catalog.conventions?.length) {
    const conventions = docSection("Соглашения RPC");
    const list = node("ul", "conventions");
    for (const line of catalog.conventions) list.append(node("li", "", line));
    conventions.append(list);
    sections.push(conventions);
  }
  return sections;
}

function breadcrumbs(group) {
  const nav = node("nav", "breadcrumbs");
  nav.setAttribute("aria-label", "Путь в справочнике");
  nav.append(link("Группы методов", "help"));
  if (group) {
    nav.append(node("span", "", "/"), link(group, "help", group, "mono"));
  }
  return nav;
}

function groupDoc(group) {
  const methods = node("div", "group-methods");
  for (const method of group.methods) {
    const anchor = link("", "help", method.name, "doc-method");
    anchor.append(node("code", "", method.name), node("p", "", method.summary));
    methods.append(anchor);
  }
  return [breadcrumbs(), node("h2", "mono", group.name), node("p", "", group.description), methods];
}

function docSection(title) {
  const section = node("section", "doc-section");
  section.append(node("h3", "", title));
  return section;
}

function paramsTable(items) {
  const wrap = node("div", "table-wrap");
  const table = node("table");
  const head = node("thead");
  const columns = node("tr");
  for (const label of ["Параметр", "Тип", "Описание"]) {
    const header = node("th", "", label);
    header.scope = "col";
    columns.append(header);
  }
  head.append(columns);
  const body = node("tbody");
  for (const param of items) {
    const row = node("tr");
    const description = node("td", "", param.description || "");
    const constraints = [];
    if (param.required) constraints.push("обязательный");
    if (Object.hasOwn(param, "default")) constraints.push("по умолчанию " + JSON.stringify(param.default));
    if (param.enum) constraints.push(param.enum.join(", "));
    if (param.minimum !== undefined) constraints.push("мин. " + param.minimum);
    if (param.maximum !== undefined) constraints.push("макс. " + param.maximum);
    if (param.pattern !== undefined) constraints.push(param.pattern);
    if (constraints.length) description.append(node("div", "descriptor", constraints.join(" · ")));
    row.append(node("td", "mono", param.name), node("td", "mono", param.type), description);
    body.append(row);
  }
  table.append(head, body);
  wrap.append(table);
  return wrap;
}

function methodDoc(doc) {
  const heading = node("div", "detail-heading");
  heading.append(node("h2", "mono", doc.name), node("span", "pill mono", doc.kind));
  const content = [breadcrumbs(doc.group), heading, node("p", "", doc.description || doc.summary)];

  const params = docSection("Параметры");
  if (doc.parameters.items.length) params.append(paramsTable(doc.parameters.items));
  else params.append(node("p", "", "Метод вызывается без параметров."));
  params.append(detailBlock("Схема параметров JSON", doc.parameters.schema));
  content.push(params);

  const returns = docSection("Результат");
  if (doc.returns.description) returns.append(node("p", "", doc.returns.description));
  if (Object.keys(doc.returns).length > 1 || !doc.returns.description) {
    returns.append(detailBlock("Поля результата JSON", doc.returns));
  }
  content.push(returns);

  if (doc.deferred) {
    const section = docSection("Отложенное чтение");
    section.append(node("p", "", doc.deferred.description));
    content.push(section);
  }

  if (doc.job) {
    const section = docSection("Job");
    const list = node("ul", "compact");
    for (const field of ["blocking", "poll", "wait", "result"]) {
      if (doc.job[field]) list.append(node("li", "", doc.job[field]));
    }
    section.append(list);
    content.push(section);
  }

  if (doc.errors.length) {
    const errors = docSection("Ошибки");
    const list = node("ul", "compact");
    for (const error of doc.errors) {
      const item = node("li");
      item.append(node("code", "", error.code + " " + error.name), " " + (error.description || error.message));
      list.append(item);
    }
    errors.append(list);
    content.push(errors);
  }
  return content;
}

async function loadHelpDetail() {
  if (!catalog) return;
  const item = route.item;
  const panel = element("help-doc");
  updateTocSelection();
  if (!item) {
    panel.replaceChildren(...groupOverview());
    return;
  }
  const group = catalog.groups.find(entry => entry.name === item);
  if (group) {
    panel.replaceChildren(...groupDoc(group));
    const active = Array.from(element("help-toc").querySelectorAll("details"))
      .find(entry => entry.dataset.group === group.name);
    if (active) active.open = true;
    return;
  }
  if (!catalog.methods.some(method => method.name === item)) {
    panel.replaceChildren(breadcrumbs(), node("p", "doc-error", "Метод " + item + " не найден."));
    return;
  }
  const key = instanceKey;
  if (!methodDetails.has(item)) {
    panel.replaceChildren(node("p", "", "Загружаем " + item + "…"));
    methodDetails.set(item, rpc("system.method_help", { name: item }));
  }
  try {
    const doc = await methodDetails.get(item);
    if (key === instanceKey && route.tab === "help" && route.item === item) {
      panel.replaceChildren(...methodDoc(doc));
    }
  } catch (error) {
    if (key === instanceKey) methodDetails.delete(item);
    if (key === instanceKey && route.tab === "help" && route.item === item) {
      panel.replaceChildren(breadcrumbs(), node("p", "doc-error", "Справка недоступна. " + error.message));
    }
  }
}

async function loadHelp() {
  const key = instanceKey;
  if (!catalog) {
    const result = await rpc("system.help");
    if (key !== instanceKey) return;
    catalog = result;
    const summary = element("help-summary");
    summary.textContent = numberFormat.format(catalog.count) + " методов в " +
      numberFormat.format(catalog.groups.length) + " группах";
    summary.hidden = false;
    renderToc();
  }
  element("help-content").hidden = false;
  notice("help-status");
  if (route.tab === "help") await loadHelpDetail();
}

async function refresh(tab, polling = false) {
  if (refreshing.has(tab)) return;
  refreshing.add(tab);
  if (!polling) refreshButtons[tab].disabled = true;
  try {
    const health = await connect();
    if (tab === "binary") {
      const currentKey = JSON.stringify([instanceKey, health.idb_path, health.input_path]);
      if (!polling || binaryKey !== currentKey) {
        await loadBinary(health);
        binaryKey = currentKey;
      }
    } else if (tab === "jobs") await loadJobs();
    else await loadHelp();
  } catch (error) {
    notice(tab + "-status", "Данные недоступны. " + error.message, true);
  } finally {
    refreshing.delete(tab);
    if (!polling) refreshButtons[tab].disabled = false;
  }
}

function readRoute() {
  const [tab, item] = location.hash.slice(1).split("/", 2);
  if (!["binary", "jobs", "help"].includes(tab)) return { tab: "binary", item: "" };
  try {
    return { tab, item: decodeURIComponent(item || "") };
  } catch {
    return { tab, item: "" };
  }
}

function navigate() {
  const previous = route;
  route = readRoute();
  for (const anchor of tabs) {
    const selected = anchor.dataset.tab === route.tab;
    element("view-" + anchor.dataset.tab).hidden = !selected;
    if (selected) anchor.setAttribute("aria-current", "page");
    else anchor.removeAttribute("aria-current");
  }
  if (route.tab === "jobs") {
    markSelectedJob();
    if (jobSignature !== null) renderJobDetail();
    if (route.item && previous.item !== route.item && matchMedia("(max-width: 930px)").matches) {
      element("job-detail").scrollIntoView({ block: "nearest" });
    }
  }
  if (route.tab === "help" && catalog) {
    loadHelpDetail();
    if (route.item && previous.item !== route.item && matchMedia("(max-width: 650px)").matches) {
      element("help-doc").scrollIntoView({ block: "start" });
    }
  }
  if (previous.tab !== route.tab || !instanceKey ||
      route.tab === "jobs" && jobSignature === null || route.tab === "help" && !catalog) {
    refresh(route.tab);
  }
}

for (const [tab, button] of Object.entries(refreshButtons)) {
  button.addEventListener("click", () => {
    if (tab === "help") {
      catalog = null;
      methodDetails.clear();
    }
    refresh(tab);
  });
}
for (const filter of jobFilters) {
  filter.addEventListener("click", () => {
    jobFilter = filter.dataset.jobFilter;
    for (const button of jobFilters) {
      button.setAttribute("aria-pressed", String(button === filter));
    }
    renderJobList();
  });
}
element("help-search").addEventListener("input", renderToc);
window.addEventListener("hashchange", navigate);
document.addEventListener("visibilitychange", () => {
  if (!document.hidden && route.tab !== "help") refresh(route.tab);
});
setInterval(() => {
  if (!document.hidden && route.tab !== "help") refresh(route.tab, true);
}, 4000);

navigate();
