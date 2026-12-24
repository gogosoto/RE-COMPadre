exports.save = function (key, value) { localStorage.setItem("shop:" + key, JSON.stringify(value)); };
exports.load = (key) => JSON.parse(localStorage.getItem("shop:" + key) || "null");
