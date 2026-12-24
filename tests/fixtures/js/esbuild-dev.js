(() => {
  var __create = Object.create;
  var __defProp = Object.defineProperty;
  var __getOwnPropDesc = Object.getOwnPropertyDescriptor;
  var __getOwnPropNames = Object.getOwnPropertyNames;
  var __getProtoOf = Object.getPrototypeOf;
  var __hasOwnProp = Object.prototype.hasOwnProperty;
  var __commonJS = (cb, mod) => function __require() {
    try {
      return mod || (0, cb[__getOwnPropNames(cb)[0]])((mod = { exports: {} }).exports, mod), mod.exports;
    } catch (e) {
      throw mod = 0, e;
    }
  };
  var __copyProps = (to, from, except, desc) => {
    if (from && typeof from === "object" || typeof from === "function") {
      for (let key of __getOwnPropNames(from))
        if (!__hasOwnProp.call(to, key) && key !== except)
          __defProp(to, key, { get: () => from[key], enumerable: !(desc = __getOwnPropDesc(from, key)) || desc.enumerable });
    }
    return to;
  };
  var __toESM = (mod, isNodeMode, target) => (target = mod != null ? __create(__getProtoOf(mod)) : {}, __copyProps(
    // If the importer is in node compatibility mode or this is not an ESM
    // file that has been converted to a CommonJS file using a Babel-
    // compatible transform (i.e. "__esModule" has not been set), then set
    // "default" to the CommonJS "module.exports" for node compatibility.
    isNodeMode || !mod || !mod.__esModule ? __defProp(target, "default", { value: mod, enumerable: true }) : target,
    mod
  ));

  // src/disk.js
  var require_disk = __commonJS({
    "src/disk.js"(exports) {
      exports.save = function(key, value) {
        localStorage.setItem("shop:" + key, JSON.stringify(value));
      };
      exports.load = (key) => JSON.parse(localStorage.getItem("shop:" + key) || "null");
    }
  });

  // src/store.js
  var require_store = __commonJS({
    "src/store.js"(exports, module) {
      var { save } = require_disk();
      var cart = [];
      function addToCart(item) {
        if (!item) return false;
        cart.push(item);
        save("cart", cart);
        return true;
      }
      var Store = class {
        constructor(name) {
          this.name = name;
        }
        clear() {
          cart = [];
          save("cart", cart);
        }
        size() {
          return cart.length;
        }
      };
      module.exports = { addToCart, Store, items: () => cart };
    }
  });

  // src/math.js
  function add(a, b) {
    return a + b;
  }
  function total(items) {
    return items.reduce((sum, item) => add(sum, item.price), 0);
  }

  // src/index.js
  var import_store = __toESM(require_store());
  async function checkout(user) {
    const sum = total(import_store.default.items());
    const answer = await fetch("/api/checkout", { method: "POST", body: JSON.stringify({ user, sum }) });
    if (answer.ok) new import_store.default.Store("main").clear();
    else console.error("Checkout failed");
    return sum;
  }
  document.querySelector("#buy").addEventListener("click", () => checkout("ann"));
  import_store.default.addToCart({ price: 3 });
  var routes = [{ path: "/cart", view: checkout }, { path: "/help/:topic", view: null }];
})();
