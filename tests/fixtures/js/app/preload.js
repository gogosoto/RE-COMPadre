const { contextBridge, ipcRenderer } = require("electron");
const ask = (channel, value) => ipcRenderer.invoke(channel, value);
contextBridge.exposeInMainWorld("tiny", {
  copy: (text) => ask("clipboard:copy", text),
  open(url) { ipcRenderer.send("link:open", url); },
  onTick: (f) => ipcRenderer.on("tick", (e, t) => f(t)),
  anything: (channel) => ipcRenderer.send(channel),
});
