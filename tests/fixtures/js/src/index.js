import { total } from "./math.js";
import store from "./store.js";
async function checkout(user) {
  const sum = total(store.items());
  const answer = await fetch("/api/checkout", { method: "POST", body: JSON.stringify({ user, sum }) });
  if (answer.ok) new store.Store("main").clear(); else console.error("Checkout failed");
  return sum;
}
document.querySelector("#buy").addEventListener("click", () => checkout("ann"));
store.addToCart({ price: 3 });
export const routes = [{ path: "/cart", view: checkout }, { path: "/help/:topic", view: null }];
