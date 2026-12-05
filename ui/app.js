"use strict";
const el = id => document.getElementById(id);
const api = window.go?.main?.App;
const keys = ["Host", "Port", "User", "PeerCode"];
let latest;
function message(id, value) {
  const target = el(id);
  if (target.textContent === value) return;
  target.textContent = value;
  target.hidden = !value;
}
function action(fn) {
  return async (...args) => {
    message("error", "");
    try { await fn(...args); }
    catch (err) { message("error", String(err)); }
  };
}
const terminal = new Set(["Complete", "Canceled", "Declined", "Failed"]);
function render(state) {
  const p = state.Trust;
  const newPrompt = p && latest?.Trust?.ID !== p.ID;
  latest = state;
  el("trustPrompt").hidden = !p;
  if (p) {
    el("trustEndpoint").textContent = p.Endpoint;
    el("trustFingerprint").textContent = p.Fingerprint;
    el("trustRelay").onclick = action(() => api.DecideRelayTrust(p, true));
    el("cancelTrust").onclick = action(() => api.DecideRelayTrust(p, false));
    if (newPrompt) el("trustTitle").focus();
  }
  const offline = state.Relay === "Offline";
  const connected = state.Relay === "Connected";
  const t = state.Transfer;
  const busy = t.ID > 0 && !terminal.has(t.Phase);
  el("relay").textContent = "Relay · " + state.Relay;
  el("connection").textContent = offline ? "Connect to relay" : "Disconnect";
  el("connection").disabled = state.Relay === "Disconnecting";
  el("fields").disabled = !offline;
  el("chooseFolder").disabled = el("choose").disabled = !connected || busy;
  el("transfer").hidden = !t.ID;
  el("direction").textContent = (t.Direction === "Send" ? "Outgoing " : "Incoming ") + (t.Folder ? "folder" : "file");
  el("phase").textContent = t.Phase;
  el("name").textContent = t.Name;
  el("meter").value = t.Size ? t.Done / t.Size : Number(t.Phase === "Complete");
  el("count").textContent = t.Done.toLocaleString() + " / " + t.Size.toLocaleString() + " bytes";
  if (t.Folder) el("count").textContent += " · " + t.Entries.toLocaleString() + " entries";
  el("accept").textContent = t.Folder ? "Accept and choose location…" : "Accept and save…";
  el("detail").textContent = t.Detail;
  el("accept").hidden = el("decline").hidden = t.Phase !== "Offer";
  el("cancel").hidden = !busy || t.Phase === "Offer";
}
async function refresh() {
  try {
    const state = await api.State();
    if (JSON.stringify(state) !== JSON.stringify(latest)) render(state);
    message("relayError", state.Message);
  } catch {
    message("relayError", "Waiting for the app to report its status…");
  }
  setTimeout(refresh, 250);
}
async function start() {
  const setup = await api.Setup();
  for (const key of keys) el(key).value = setup.Config[key];
  for (const key of ["PairCode", "SSHKey"]) el(key).value = setup[key];
  el("settings").open = !setup.Config.PeerCode;
  for (const [button, key] of [["copyPair", "PairCode"], ["copySSH", "SSHKey"]]) {
    el(button).onclick = action(async () => {
      await window.runtime.ClipboardSetText(setup[key]);
      el(button).textContent = "Copied";
      setTimeout(() => { el(button).textContent = "Copy"; }, 1200);
    });
  }
  el("connection").onclick = action(async () => {
    if (latest.Relay !== "Offline") return api.Disconnect();
    const c = Object.fromEntries(keys.map(k => [k, el(k).value.trim()]));
    c.Port = Number(c.Port);
    await api.Connect(c);
    el("settings").open = false;
  });
  el("choose").onclick = action(() => api.ChooseFile());
  el("chooseFolder").onclick = action(() => api.ChooseFolder());
  el("accept").onclick = action(() => api.Accept(latest.Transfer.ID));
  el("decline").onclick = action(() => api.Decline(latest.Transfer.ID));
  el("cancel").onclick = action(() => api.Cancel(latest.Transfer.ID));
  window.runtime.OnFileDrop(action(async (_x, _y, paths) => {
    if (paths.length !== 1) throw Error("Drop one file or folder at a time.");
    await api.SendDropped(paths[0]);
  }), true);
  await refresh();
}
window.addEventListener("load", action(start));
