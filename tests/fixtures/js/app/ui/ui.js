const api = "https://notes.example/api";
async function sync(id) { return fetch(`${api}/notes/${id}`, { method: "PUT" }); }
document.addEventListener("keydown", (e) => { if (e.key === "s") sync(7); });
