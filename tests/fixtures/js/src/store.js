const { save } = require("./disk");
let cart = [];
function addToCart(item) {
  if (!item) return false;
  cart.push(item);
  save("cart", cart);
  return true;
}
class Store {
  constructor(name) { this.name = name; }
  clear() { cart = []; save("cart", cart); }
  size() { return cart.length; }
}
module.exports = { addToCart, Store, items: () => cart };
