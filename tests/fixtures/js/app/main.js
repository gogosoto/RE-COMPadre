const { app, BrowserWindow, ipcMain, clipboard, shell } = require("electron");
const path = require("node:path");
const { CHANNELS } = require("./channels");
const addon = require("./native/fast.node");
let win;
function copyText(event, text) { clipboard.writeText(text); return text.length; }
function openWindow() {
  win = new BrowserWindow({ width: 900, webPreferences: { preload: path.join(__dirname, "preload.js"), contextIsolation: true, nodeIntegration: false, sandbox: !1 } });
  win.loadFile("ui/index.html");
}
app.whenReady().then(openWindow);
ipcMain.handle("clipboard:copy", copyText);
ipcMain.on(CHANNELS.open, (event, url) => shell.openExternal(url));
ipcMain.on("note:" + process.platform, () => {});
setInterval(() => win.webContents.send("tick", Date.now()), 1000);
